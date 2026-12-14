//! AGIOS decision interface: wire format, framing, authentication and transport.
//!
//! Vendored verbatim into every AGIOS layer as `src/agios_wire.rs`. Standard
//! library only. Do not edit a vendored copy; change the canonical file and
//! re-vendor it.
//!
//! Protocol (one request per connection, loopback TCP only):
//!   1. server -> client  hello    {"agios":1,"layer":L,"nonce":N,"instance":I}
//!   2. client -> server  request  MAC "\n" {"op":O,"request":R,"client_nonce":C}
//!   3. server -> client  response MAC "\n" {"ok":true,"result":X} | {"ok":false,"error":E}
//! Frames are a 4-byte big-endian length followed by the payload.
//! `instance` is the layer's epoch: 128 random bits drawn from the operating
//! system each time the layer starts. A request may add "epoch":I to name the
//! instance it was made for; a layer refuses a request made for another one,
//! and a layer that keeps used-once state requires the epoch. The reply of a
//! decision op adds "verdict":"approved" or "verdict":"denied".
//! Request MAC  = HMAC-SHA256(token, "AGIOS-REQ\n"  L "\n" N "\n" body)
//! Response MAC = HMAC-SHA256(token, "AGIOS-RESP\n" L "\n" N "\n" C "\n" body)
//! The shared token never crosses the wire, the response is bound to the
//! request, and a captured request cannot be replayed on a new connection.
#![allow(dead_code, unused_macros, unused_imports)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::Hash;
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

pub const PROTOCOL_VERSION: u64 = 1;
pub const TOKEN_ENV: &str = "AGIOS_GATE_TOKEN";
pub const MIN_TOKEN_BYTES: usize = 32;
pub const MAX_FRAME_BYTES: usize = 1 << 20;
pub const MAX_JSON_DEPTH: usize = 64;
pub const MAX_CONNECTIONS: usize = 64;
pub const IO_TIMEOUT: Duration = Duration::from_secs(10);
pub const ENDPOINT_PREFIX: &str = "AGIOS-ENDPOINT ";

// ---------------------------------------------------------------- JSON value

/// A JSON value. Numbers keep their exact text so u64/i64 values never lose
/// precision; object members keep their order.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

impl Value {
    pub fn kind(&self) -> &'static str {
        match self {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(_) => "number",
            Value::Str(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        }
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
}

/// Builds an object from (key, value) pairs.
pub fn obj(members: Vec<(&str, Value)>) -> Value {
    Value::Object(members.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

/// Parses one strict RFC 8259 JSON document. Duplicate keys, trailing data,
/// unescaped control characters and nesting deeper than MAX_JSON_DEPTH are
/// rejected.
pub fn parse(input: &str) -> Result<Value, String> {
    let mut p = Parser { b: input.as_bytes(), i: 0, depth: 0 };
    p.ws();
    let v = p.value()?;
    p.ws();
    if p.i != p.b.len() {
        return Err(format!("trailing data at byte {}", p.i));
    }
    Ok(v)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while let Some(c) = self.b.get(self.i) {
            if matches!(c, b' ' | b'\t' | b'\n' | b'\r') {
                self.i += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn lit(&mut self, word: &str, v: Value) -> Result<Value, String> {
        if self.b[self.i..].starts_with(word.as_bytes()) {
            self.i += word.len();
            Ok(v)
        } else {
            Err(format!("invalid literal at byte {}", self.i))
        }
    }

    fn value(&mut self) -> Result<Value, String> {
        match self.peek() {
            None => Err("unexpected end of input".to_string()),
            Some(b'n') => self.lit("null", Value::Null),
            Some(b't') => self.lit("true", Value::Bool(true)),
            Some(b'f') => self.lit("false", Value::Bool(false)),
            Some(b'"') => Ok(Value::Str(self.string()?)),
            Some(b'[') => self.array(),
            Some(b'{') => self.object(),
            Some(c) if c == b'-' || c.is_ascii_digit() => self.number(),
            Some(_) => Err(format!("unexpected character at byte {}", self.i)),
        }
    }

    fn enter(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            Err("JSON nesting too deep".to_string())
        } else {
            Ok(())
        }
    }

    fn array(&mut self) -> Result<Value, String> {
        self.enter()?;
        self.i += 1;
        let mut items = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            self.depth -= 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.ws();
            items.push(self.value()?);
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    break;
                }
                _ => return Err(format!("expected ',' or ']' at byte {}", self.i)),
            }
        }
        self.depth -= 1;
        Ok(Value::Array(items))
    }

    fn object(&mut self) -> Result<Value, String> {
        self.enter()?;
        self.i += 1;
        let mut members = Vec::new();
        let mut seen = BTreeSet::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            self.depth -= 1;
            return Ok(Value::Object(members));
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return Err(format!("expected object key at byte {}", self.i));
            }
            let key = self.string()?;
            if !seen.insert(key.clone()) {
                return Err(format!("duplicate key `{}`", key));
            }
            self.ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at byte {}", self.i));
            }
            self.i += 1;
            self.ws();
            let v = self.value()?;
            members.push((key, v));
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    break;
                }
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.i)),
            }
        }
        self.depth -= 1;
        Ok(Value::Object(members))
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let digits = self
            .b
            .get(self.i..self.i + 4)
            .ok_or_else(|| "truncated \\u escape".to_string())?;
        let text = std::str::from_utf8(digits).map_err(|_| "invalid \\u escape".to_string())?;
        if !text.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("invalid \\u escape".to_string());
        }
        self.i += 4;
        u32::from_str_radix(text, 16).map_err(|_| "invalid \\u escape".to_string())
    }

    fn string(&mut self) -> Result<String, String> {
        self.i += 1; // opening quote
        let mut out = String::new();
        loop {
            let start = self.i;
            while let Some(c) = self.peek() {
                if c == b'"' || c == b'\\' || c < 0x20 {
                    break;
                }
                self.i += 1;
            }
            // The input is a &str, so any run of bytes between ASCII
            // delimiters is valid UTF-8.
            out.push_str(std::str::from_utf8(&self.b[start..self.i]).map_err(|e| e.to_string())?);
            match self.peek() {
                None => return Err("unterminated string".to_string()),
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1;
                    let esc = self.peek().ok_or_else(|| "unterminated escape".to_string())?;
                    self.i += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let code = if (0xD800..0xDC00).contains(&hi) {
                                if self.b.get(self.i..self.i + 2) != Some(b"\\u".as_slice()) {
                                    return Err("unpaired surrogate".to_string());
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err("unpaired surrogate".to_string());
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err("unpaired surrogate".to_string());
                            } else {
                                hi
                            };
                            out.push(char::from_u32(code).ok_or_else(|| "invalid code point".to_string())?);
                        }
                        _ => return Err(format!("invalid escape at byte {}", self.i - 1)),
                    }
                }
                Some(_) => return Err(format!("unescaped control character at byte {}", self.i)),
            }
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.i;
        while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
            self.i += 1;
        }
        self.i - start
    }

    fn number(&mut self) -> Result<Value, String> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek() {
            Some(b'0') => self.i += 1,
            Some(c) if c.is_ascii_digit() => {
                self.digits();
            }
            _ => return Err(format!("invalid number at byte {}", start)),
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            if self.digits() == 0 {
                return Err(format!("invalid number at byte {}", start));
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.i += 1;
            }
            if self.digits() == 0 {
                return Err(format!("invalid number at byte {}", start));
            }
        }
        let text = std::str::from_utf8(&self.b[start..self.i]).map_err(|e| e.to_string())?;
        Ok(Value::Number(text.to_string()))
    }
}

/// Serializes a value as compact JSON with members in their stored order.
pub fn to_json(v: &Value) -> String {
    let mut out = String::new();
    write_json(&mut out, v);
    out
}

/// The path of the first number in `v` whose text is not a JSON number (a
/// non-finite float: "NaN", "inf", "-inf"), if there is one. JSON has no
/// non-finite numbers, so a reply or a request holding one is refused, never
/// sent.
pub fn non_finite(v: &Value) -> Option<String> {
    fn walk(v: &Value, path: &mut String) -> bool {
        match v {
            Value::Number(n) => !json_number(n),
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    let len = path.len();
                    let _ = write!(path, "[{}]", i);
                    if walk(item, path) {
                        return true;
                    }
                    path.truncate(len);
                }
                false
            }
            Value::Object(members) => {
                for (k, item) in members {
                    let len = path.len();
                    let _ = write!(path, ".{}", k);
                    if walk(item, path) {
                        return true;
                    }
                    path.truncate(len);
                }
                false
            }
            _ => false,
        }
    }
    let mut path = String::from("$");
    if walk(v, &mut path) {
        Some(path)
    } else {
        None
    }
}

/// Whether `text` is a JSON number: -?(0|[1-9][0-9]*)(.[0-9]+)?([eE][+-]?[0-9]+)?
fn json_number(text: &str) -> bool {
    let b = text.as_bytes();
    let digits = |i: &mut usize| {
        let start = *i;
        while b.get(*i).map_or(false, |c| c.is_ascii_digit()) {
            *i += 1;
        }
        *i > start
    };
    let mut i = 0;
    if b.first() == Some(&b'-') {
        i += 1;
    }
    match b.get(i) {
        Some(b'0') => i += 1,
        Some(c) if c.is_ascii_digit() => {
            digits(&mut i);
        }
        _ => return false,
    }
    if b.get(i) == Some(&b'.') {
        i += 1;
        if !digits(&mut i) {
            return false;
        }
    }
    if matches!(b.get(i), Some(b'e') | Some(b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+') | Some(b'-')) {
            i += 1;
        }
        if !digits(&mut i) {
            return false;
        }
    }
    i == b.len()
}

fn write_json(out: &mut String, v: &Value) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => out.push_str(n),
        Value::Str(s) => write_str(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json(out, item);
            }
            out.push(']');
        }
        Value::Object(members) => {
            out.push('{');
            for (i, (k, item)) in members.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_str(out, k);
                out.push(':');
                write_json(out, item);
            }
            out.push('}');
        }
    }
}

fn write_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

// ------------------------------------------------------------ wire mapping

/// Converts a Rust value into its wire form.
pub trait ToWire {
    fn to_wire(&self) -> Value;
}

/// Builds a Rust value from its wire form, rejecting anything malformed.
pub trait FromWire: Sized {
    fn from_wire(v: &Value) -> Result<Self, String>;
}

/// Prefixes a decoding error with the field or variant it occurred in.
pub fn ctx(at: &str, e: String) -> String {
    format!("{}: {}", at, e)
}

fn mismatch(expected: &str, v: &Value) -> String {
    format!("expected {}, found {}", expected, v.kind())
}

pub fn expect_object<'v>(v: &'v Value, what: &str) -> Result<&'v [(String, Value)], String> {
    match v {
        Value::Object(members) => Ok(members),
        other => Err(format!("{}: {}", what, mismatch("object", other))),
    }
}

/// Requires exactly the listed fields: none missing, none unknown.
pub fn check_fields(members: &[(String, Value)], fields: &[&str], what: &str) -> Result<(), String> {
    for (k, _) in members {
        if !fields.contains(&k.as_str()) {
            return Err(format!("{}: unknown field `{}`", what, k));
        }
    }
    for f in fields {
        if !members.iter().any(|(k, _)| k == f) {
            return Err(format!("{}: missing field `{}`", what, f));
        }
    }
    Ok(())
}

pub fn field<'v>(members: &'v [(String, Value)], name: &str) -> &'v Value {
    // check_fields has already proven presence; Null is unreachable here.
    members
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v)
        .unwrap_or(&Value::Null)
}

/// Splits an enum value into (variant, payload): "Unit" or {"Variant": payload}.
pub fn enum_parts<'v>(v: &'v Value, what: &str) -> Result<(&'v str, Option<&'v Value>), String> {
    match v {
        Value::Str(name) => Ok((name.as_str(), None)),
        Value::Object(members) if members.len() == 1 => Ok((members[0].0.as_str(), Some(&members[0].1))),
        other => Err(format!(
            "{}: expected a variant name or a single-key object, found {}",
            what,
            other.kind()
        )),
    }
}

impl ToWire for bool {
    fn to_wire(&self) -> Value {
        Value::Bool(*self)
    }
}

impl FromWire for bool {
    fn from_wire(v: &Value) -> Result<Self, String> {
        match v {
            Value::Bool(b) => Ok(*b),
            other => Err(mismatch("boolean", other)),
        }
    }
}

impl ToWire for String {
    fn to_wire(&self) -> Value {
        Value::Str(self.clone())
    }
}

impl ToWire for str {
    fn to_wire(&self) -> Value {
        Value::Str(self.to_string())
    }
}

impl FromWire for String {
    fn from_wire(v: &Value) -> Result<Self, String> {
        match v {
            Value::Str(s) => Ok(s.clone()),
            other => Err(mismatch("string", other)),
        }
    }
}

macro_rules! wire_integers {
    ($($t:ty),*) => {$(
        impl ToWire for $t {
            fn to_wire(&self) -> Value {
                Value::Number(self.to_string())
            }
        }
        impl FromWire for $t {
            fn from_wire(v: &Value) -> Result<Self, String> {
                match v {
                    Value::Number(n) if !n.contains(|c| c == '.' || c == 'e' || c == 'E') => n
                        .parse::<$t>()
                        .map_err(|_| format!("number {} is out of range for {}", n, stringify!($t))),
                    Value::Number(n) => Err(format!("expected an integer, found {}", n)),
                    other => Err(mismatch("number", other)),
                }
            }
        }
    )*};
}

wire_integers!(u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize);

macro_rules! wire_floats {
    ($($t:ty),*) => {$(
        impl ToWire for $t {
            fn to_wire(&self) -> Value {
                if self.is_finite() {
                    Value::Number(format!("{:?}", self))
                } else {
                    // JSON has no non-finite numbers. The value is held as a
                    // number whose text ("NaN", "inf", "-inf") is not JSON,
                    // so a reply or request holding it is refused (see
                    // non_finite); it is never sent.
                    Value::Number(format!("{}", self))
                }
            }
        }
        impl FromWire for $t {
            fn from_wire(v: &Value) -> Result<Self, String> {
                match v {
                    Value::Number(n) => n
                        .parse::<$t>()
                        .ok()
                        .filter(|x| x.is_finite())
                        .ok_or_else(|| format!("number {} is out of range for {}", n, stringify!($t))),
                    other => Err(mismatch("number", other)),
                }
            }
        }
    )*};
}

wire_floats!(f32, f64);

impl ToWire for () {
    fn to_wire(&self) -> Value {
        Value::Null
    }
}

impl FromWire for () {
    fn from_wire(v: &Value) -> Result<Self, String> {
        match v {
            Value::Null => Ok(()),
            other => Err(mismatch("null", other)),
        }
    }
}

impl<T: ToWire + ?Sized> ToWire for &T {
    fn to_wire(&self) -> Value {
        (**self).to_wire()
    }
}

impl<T: ToWire + ?Sized> ToWire for Box<T> {
    fn to_wire(&self) -> Value {
        (**self).to_wire()
    }
}

impl<T: FromWire> FromWire for Box<T> {
    fn from_wire(v: &Value) -> Result<Self, String> {
        T::from_wire(v).map(Box::new)
    }
}

impl<T: ToWire> ToWire for Option<T> {
    fn to_wire(&self) -> Value {
        match self {
            Some(x) => x.to_wire(),
            None => Value::Null,
        }
    }
}

impl<T: FromWire> FromWire for Option<T> {
    fn from_wire(v: &Value) -> Result<Self, String> {
        match v {
            Value::Null => Ok(None),
            other => T::from_wire(other).map(Some),
        }
    }
}

impl<T: ToWire> ToWire for Vec<T> {
    fn to_wire(&self) -> Value {
        Value::Array(self.iter().map(ToWire::to_wire).collect())
    }
}

impl<T: ToWire> ToWire for [T] {
    fn to_wire(&self) -> Value {
        Value::Array(self.iter().map(ToWire::to_wire).collect())
    }
}

impl<T: FromWire> FromWire for Vec<T> {
    fn from_wire(v: &Value) -> Result<Self, String> {
        match v {
            Value::Array(items) => items
                .iter()
                .enumerate()
                .map(|(i, x)| T::from_wire(x).map_err(|e| ctx(&format!("[{}]", i), e)))
                .collect(),
            other => Err(mismatch("array", other)),
        }
    }
}

impl<T: ToWire> ToWire for BTreeSet<T> {
    fn to_wire(&self) -> Value {
        Value::Array(self.iter().map(ToWire::to_wire).collect())
    }
}

impl<T: FromWire + Ord> FromWire for BTreeSet<T> {
    fn from_wire(v: &Value) -> Result<Self, String> {
        let items: Vec<T> = Vec::from_wire(v)?;
        let len = items.len();
        let set: BTreeSet<T> = items.into_iter().collect();
        if set.len() != len {
            return Err("duplicate set element".to_string());
        }
        Ok(set)
    }
}

/// Maps travel as arrays of [key, value] pairs so any key type round-trips.
impl<K: ToWire, V: ToWire> ToWire for BTreeMap<K, V> {
    fn to_wire(&self) -> Value {
        Value::Array(
            self.iter()
                .map(|(k, v)| Value::Array(vec![k.to_wire(), v.to_wire()]))
                .collect(),
        )
    }
}

impl<K: FromWire + Ord, V: FromWire> FromWire for BTreeMap<K, V> {
    fn from_wire(v: &Value) -> Result<Self, String> {
        let pairs = match v {
            Value::Array(items) => items,
            other => return Err(mismatch("array of [key, value] pairs", other)),
        };
        let mut map = BTreeMap::new();
        for (i, pair) in pairs.iter().enumerate() {
            match pair {
                Value::Array(kv) if kv.len() == 2 => {
                    let k = K::from_wire(&kv[0]).map_err(|e| ctx(&format!("[{}] key", i), e))?;
                    let val = V::from_wire(&kv[1]).map_err(|e| ctx(&format!("[{}] value", i), e))?;
                    if map.insert(k, val).is_some() {
                        return Err(format!("[{}]: duplicate map key", i));
                    }
                }
                other => return Err(ctx(&format!("[{}]", i), mismatch("[key, value] pair", other))),
            }
        }
        Ok(map)
    }
}

/// Hash maps travel like BTreeMaps, sorted by key so output is deterministic.
impl<K: ToWire + Ord, V: ToWire> ToWire for HashMap<K, V> {
    fn to_wire(&self) -> Value {
        let mut entries: Vec<(&K, &V)> = self.iter().collect();
        entries.sort_by(|a, b| a.0.cmp(b.0));
        Value::Array(
            entries
                .into_iter()
                .map(|(k, v)| Value::Array(vec![k.to_wire(), v.to_wire()]))
                .collect(),
        )
    }
}

impl<K: FromWire + Eq + Hash, V: FromWire> FromWire for HashMap<K, V> {
    fn from_wire(v: &Value) -> Result<Self, String> {
        let pairs = match v {
            Value::Array(items) => items,
            other => return Err(mismatch("array of [key, value] pairs", other)),
        };
        let mut map = HashMap::with_capacity(pairs.len());
        for (i, pair) in pairs.iter().enumerate() {
            match pair {
                Value::Array(kv) if kv.len() == 2 => {
                    let k = K::from_wire(&kv[0]).map_err(|e| ctx(&format!("[{}] key", i), e))?;
                    let val = V::from_wire(&kv[1]).map_err(|e| ctx(&format!("[{}] value", i), e))?;
                    if map.insert(k, val).is_some() {
                        return Err(format!("[{}]: duplicate map key", i));
                    }
                }
                other => return Err(ctx(&format!("[{}]", i), mismatch("[key, value] pair", other))),
            }
        }
        Ok(map)
    }
}

impl<T: ToWire + Ord> ToWire for HashSet<T> {
    fn to_wire(&self) -> Value {
        let mut items: Vec<&T> = self.iter().collect();
        items.sort();
        Value::Array(items.into_iter().map(ToWire::to_wire).collect())
    }
}

impl<T: FromWire + Eq + Hash> FromWire for HashSet<T> {
    fn from_wire(v: &Value) -> Result<Self, String> {
        let items: Vec<T> = Vec::from_wire(v)?;
        let len = items.len();
        let set: HashSet<T> = items.into_iter().collect();
        if set.len() != len {
            return Err("duplicate set element".to_string());
        }
        Ok(set)
    }
}

impl<A: ToWire, B: ToWire> ToWire for (A, B) {
    fn to_wire(&self) -> Value {
        Value::Array(vec![self.0.to_wire(), self.1.to_wire()])
    }
}

impl<A: FromWire, B: FromWire> FromWire for (A, B) {
    fn from_wire(v: &Value) -> Result<Self, String> {
        match v {
            Value::Array(items) if items.len() == 2 => Ok((
                A::from_wire(&items[0]).map_err(|e| ctx("[0]", e))?,
                B::from_wire(&items[1]).map_err(|e| ctx("[1]", e))?,
            )),
            other => Err(mismatch("2-element array", other)),
        }
    }
}

/// `wire_struct!(path::Type { field: FieldType, ... });` maps a struct with
/// named public fields to a JSON object. Listing every field is enforced by
/// the compiler in both directions.
macro_rules! wire_struct {
    ($t:ty { $( $f:ident : $fty:ty ),* $(,)? }) => {
        #[allow(deprecated)]
        impl $crate::agios_wire::ToWire for $t {
            fn to_wire(&self) -> $crate::agios_wire::Value {
                let Self { $( $f ),* } = self;
                $crate::agios_wire::Value::Object(vec![
                    $( (stringify!($f).to_string(), $crate::agios_wire::ToWire::to_wire($f)) ),*
                ])
            }
        }
        #[allow(deprecated)]
        impl $crate::agios_wire::FromWire for $t {
            fn from_wire(v: &$crate::agios_wire::Value) -> Result<Self, String> {
                let what = stringify!($t);
                let members = $crate::agios_wire::expect_object(v, what)?;
                $crate::agios_wire::check_fields(members, &[ $( stringify!($f) ),* ], what)?;
                Ok(Self {
                    $( $f: $crate::agios_wire::FromWire::from_wire(
                        $crate::agios_wire::field(members, stringify!($f)),
                    ).map_err(|e| $crate::agios_wire::ctx(stringify!($f), e))? ),*
                })
            }
        }
        impl $crate::agios_wire::WireSchema for $t {
            fn wire_schema() -> String {
                format!("struct {} {{ {} }}", stringify!($t), stringify!($( $f : $fty ),*))
            }
        }
    };
}
pub(crate) use wire_struct;

/// `wire_newtype!(path::Type: Inner);` maps a one-field tuple struct to its
/// inner value.
macro_rules! wire_newtype {
    ($t:ty : $inner:ty) => {
        impl $crate::agios_wire::ToWire for $t {
            fn to_wire(&self) -> $crate::agios_wire::Value {
                $crate::agios_wire::ToWire::to_wire(&self.0)
            }
        }
        impl $crate::agios_wire::FromWire for $t {
            fn from_wire(v: &$crate::agios_wire::Value) -> Result<Self, String> {
                $crate::agios_wire::FromWire::from_wire(v)
                    .map(Self)
                    .map_err(|e| $crate::agios_wire::ctx(stringify!($t), e))
            }
        }
        impl $crate::agios_wire::WireSchema for $t {
            fn wire_schema() -> String {
                format!("newtype {}({})", stringify!($t), stringify!($inner))
            }
        }
    };
}
pub(crate) use wire_newtype;

/// `wire_enum!(path::Type { Unit, Tuple(b0: T), Named { f: T } });`
/// Unit variants travel as "Unit"; data variants as {"Variant": payload}.
macro_rules! wire_enum {
    ($t:ty { $( $v:ident $( ( $( $b:ident : $bty:ty ),* ) )? $( { $( $sf:ident : $sfty:ty ),* } )? ),* $(,)? }) => {
        impl $crate::agios_wire::ToWire for $t {
            fn to_wire(&self) -> $crate::agios_wire::Value {
                match self {
                    $( Self::$v $( ( $( $b ),* ) )? $( { $( $sf ),* } )? => {
                        $crate::agios_wire::__wire_variant_out!(
                            stringify!($v) $( , tuple( $( $b ),* ) )? $( , named( $( $sf ),* ) )?
                        )
                    } )*
                }
            }
        }
        impl $crate::agios_wire::FromWire for $t {
            fn from_wire(v: &$crate::agios_wire::Value) -> Result<Self, String> {
                let what = stringify!($t);
                let (name, payload) = $crate::agios_wire::enum_parts(v, what)?;
                $(
                    if name == stringify!($v) {
                        let at = concat!(stringify!($t), "::", stringify!($v));
                        return $crate::agios_wire::__wire_variant_in!(
                            $v, at, payload $( , tuple( $( $b ),* ) )? $( , named( $( $sf ),* ) )?
                        );
                    }
                )*
                Err(format!("{}: unknown variant `{}`", what, name))
            }
        }
        impl $crate::agios_wire::WireSchema for $t {
            fn wire_schema() -> String {
                format!(
                    "enum {} {{ {} }}",
                    stringify!($t),
                    stringify!($( $v $( ( $( $bty ),* ) )? $( { $( $sf : $sfty ),* } )? ),*)
                )
            }
        }
    };
}
pub(crate) use wire_enum;

#[doc(hidden)]
macro_rules! __wire_variant_out {
    ($name:expr) => {
        $crate::agios_wire::Value::Str($name.to_string())
    };
    ($name:expr , tuple( $b:ident )) => {
        $crate::agios_wire::Value::Object(vec![(
            $name.to_string(),
            $crate::agios_wire::ToWire::to_wire($b),
        )])
    };
    ($name:expr , tuple( $( $b:ident ),+ )) => {
        $crate::agios_wire::Value::Object(vec![(
            $name.to_string(),
            $crate::agios_wire::Value::Array(vec![ $( $crate::agios_wire::ToWire::to_wire($b) ),+ ]),
        )])
    };
    ($name:expr , named( $( $sf:ident ),* )) => {
        $crate::agios_wire::Value::Object(vec![(
            $name.to_string(),
            $crate::agios_wire::Value::Object(vec![
                $( (stringify!($sf).to_string(), $crate::agios_wire::ToWire::to_wire($sf)) ),*
            ]),
        )])
    };
}
pub(crate) use __wire_variant_out;

#[doc(hidden)]
macro_rules! __wire_variant_in {
    ($v:ident, $at:expr, $payload:ident) => {
        match $payload {
            None => Ok(Self::$v),
            Some(_) => Err(format!("{}: unit variant takes no payload", $at)),
        }
    };
    ($v:ident, $at:expr, $payload:ident , tuple( $b:ident )) => {
        match $payload {
            Some(p) => $crate::agios_wire::FromWire::from_wire(p)
                .map(Self::$v)
                .map_err(|e| $crate::agios_wire::ctx($at, e)),
            None => Err(format!("{}: missing payload", $at)),
        }
    };
    ($v:ident, $at:expr, $payload:ident , tuple( $( $b:ident ),+ )) => {
        (|| -> Result<Self, String> {
            let items = match $payload {
                Some($crate::agios_wire::Value::Array(items)) => items,
                _ => return Err(format!("{}: expected an array payload", $at)),
            };
            let expected = [ $( stringify!($b) ),+ ].len();
            if items.len() != expected {
                return Err(format!("{}: expected {} elements, found {}", $at, expected, items.len()));
            }
            let mut it = items.iter();
            Ok(Self::$v( $( {
                let _ = stringify!($b);
                $crate::agios_wire::FromWire::from_wire(it.next().unwrap_or(&$crate::agios_wire::Value::Null))
                    .map_err(|e| $crate::agios_wire::ctx($at, e))?
            } ),+ ))
        })()
    };
    ($v:ident, $at:expr, $payload:ident , named( $( $sf:ident ),* )) => {
        (|| -> Result<Self, String> {
            let p = $payload.ok_or_else(|| format!("{}: missing payload", $at))?;
            let members = $crate::agios_wire::expect_object(p, $at)?;
            $crate::agios_wire::check_fields(members, &[ $( stringify!($sf) ),* ], $at)?;
            Ok(Self::$v {
                $( $sf: $crate::agios_wire::FromWire::from_wire(
                    $crate::agios_wire::field(members, stringify!($sf)),
                ).map_err(|e| $crate::agios_wire::ctx(stringify!($sf), e))? ),*
            })
        })()
    };
}
pub(crate) use __wire_variant_in;

/// Human-readable shape of a wire type, returned by the `describe` op.
pub trait WireSchema {
    fn wire_schema() -> String;
}

/// Decodes a request value into a typed request, naming the op on failure.
pub fn decode<T: FromWire>(op: &str, v: &Value) -> Result<T, String> {
    T::from_wire(v).map_err(|e| format!("bad `{}` request: {}", op, e))
}

/// The standard `describe` reply: the layer, its ops and its wire types.
pub fn describe(layer: &str, ops: &[(&str, &str, &str)], schemas: Vec<String>) -> Value {
    obj(vec![
        ("layer", Value::Str(layer.to_string())),
        ("protocol", PROTOCOL_VERSION.to_wire()),
        (
            "ops",
            Value::Array(
                ops.iter()
                    .map(|(op, req, resp)| {
                        obj(vec![
                            ("op", Value::Str(op.to_string())),
                            ("request", Value::Str(req.to_string())),
                            ("response", Value::Str(resp.to_string())),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("types", Value::Array(schemas.into_iter().map(Value::Str).collect())),
    ])
}

// ------------------------------------------------------- SHA-256 and HMAC

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// SHA-256 over the concatenation of `parts`.
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let total: u64 = parts.iter().map(|p| p.len() as u64).sum();
    let mut block = [0u8; 64];
    let mut filled = 0usize;
    let compress = |block: &[u8; 64], h: &mut [u32; 8]| {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[4 * i], block[4 * i + 1], block[4 * i + 2], block[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K256[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, x) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(x);
        }
    };
    for part in parts {
        for &byte in *part {
            block[filled] = byte;
            filled += 1;
            if filled == 64 {
                compress(&block, &mut h);
                filled = 0;
            }
        }
    }
    block[filled] = 0x80;
    filled += 1;
    if filled > 56 {
        block[filled..].fill(0);
        compress(&block, &mut h);
        filled = 0;
    }
    block[filled..56].fill(0);
    block[56..].copy_from_slice(&(total.wrapping_mul(8)).to_be_bytes());
    compress(&block, &mut h);
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// HMAC-SHA256 (RFC 2104) over the concatenation of `parts`.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sha256(&[key]));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    let mut inner_parts: Vec<&[u8]> = Vec::with_capacity(parts.len() + 1);
    inner_parts.push(&ipad);
    inner_parts.extend_from_slice(parts);
    let inner = sha256(&inner_parts);
    sha256(&[&opad, &inner])
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{:02x}", b);
    }
    s
}

/// Compares two byte strings without an early exit on the first difference.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

static NONCE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A 128-bit nonce: unique per process (counter, pid, clock) and hard to
/// predict (mixed with the OS-seeded RandomState key).
pub fn fresh_nonce() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let count = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(count);
    hasher.write_u128(nanos);
    let secret = hasher.finish();
    let digest = sha256(&[
        &count.to_be_bytes(),
        &nanos.to_be_bytes(),
        &std::process::id().to_be_bytes(),
        &secret.to_be_bytes(),
    ]);
    hex(&digest[..16])
}

/// Reads the shared gate token from AGIOS_GATE_TOKEN. Returns None when it is
/// missing or shorter than MIN_TOKEN_BYTES, in which case no interface starts.
pub fn token_from_env() -> Option<Vec<u8>> {
    let token = std::env::var(TOKEN_ENV).ok()?;
    if token.len() < MIN_TOKEN_BYTES {
        return None;
    }
    Some(token.into_bytes())
}

// ------------------------------------------------------------------ epoch

/// Bytes in an epoch: 128 bits.
pub const EPOCH_BYTES: usize = 16;
const _: () = assert!(EPOCH_BYTES * 8 >= 128);

#[cfg(windows)]
mod os_random {
    use std::io;

    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(algorithm: *mut std::ffi::c_void, buffer: *mut u8, size: u32, flags: u32) -> i32;
    }

    /// Fills `out` from the system's cryptographic random generator.
    pub fn fill(out: &mut [u8]) -> io::Result<()> {
        let status = unsafe {
            BCryptGenRandom(std::ptr::null_mut(), out.as_mut_ptr(), out.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG)
        };
        if status == 0 {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::Other,
                format!("the system random generator failed (status {:#x})", status),
            ))
        }
    }
}

#[cfg(not(windows))]
mod os_random {
    use std::io::{self, Read};

    /// Fills `out` from /dev/urandom.
    pub fn fill(out: &mut [u8]) -> io::Result<()> {
        std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(out))
    }
}

/// A new epoch: EPOCH_BYTES from the operating system's cryptographic random
/// generator, as lowercase hex. Nothing else goes into it: no counter, no
/// clock and no stored value.
pub fn fresh_epoch() -> io::Result<String> {
    let mut bytes = [0u8; EPOCH_BYTES];
    os_random::fill(&mut bytes)?;
    Ok(hex(&bytes))
}

/// This process's epoch, drawn once when first asked for and never stored.
/// It is the `instance` of every hello. A restarted layer has a new epoch,
/// so anything bound to the old one is refused. If the random generator
/// fails, the draw is retried every LISTEN_RETRY: a layer never serves under
/// a weak epoch and never exits for want of one.
pub fn instance_epoch() -> &'static str {
    static EPOCH: OnceLock<String> = OnceLock::new();
    EPOCH.get_or_init(|| {
        retry_forever(fresh_epoch, LISTEN_RETRY, |error| {
            // stderr may be gone; a failed report must not end the process.
            let _ = writeln!(
                io::stderr(),
                "instance epoch unavailable, retrying in {} s: {}",
                LISTEN_RETRY.as_secs(),
                error
            );
        })
    })
}

// ------------------------------------------------------------------ rules

/// What a decision op decided. Only `Approved` lets an action run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Approved,
    Denied,
}

impl Verdict {
    /// The verdict as the reply carries it.
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Approved => "approved",
            Verdict::Denied => "denied",
        }
    }
}

/// The approve value of an op that refuses by error: any reply approves.
pub const ANY_REPLY: &str = "*";

/// What the protocol enforces for one layer on top of authentication.
#[derive(Debug, Clone, Copy)]
pub struct Rules {
    /// The layer's decision ops, as `(op, path, approve)`. `path` names the
    /// members to follow from the result to the verdict, joined by dots: a
    /// field name, or a position in an array or tuple; "" is the result
    /// itself. `approve` is a JSON value that approves, or ANY_REPLY. An op
    /// may have several entries: entries with the same path are alternatives
    /// (any one approves that path), and every path must be approved. Any
    /// other value, and a missing member, is a denial.
    pub verdicts: &'static [(&'static str, &'static str, &'static str)],
    /// The layer keeps used-once state in memory, so every op but
    /// `describe` must name the epoch it was made for.
    pub epoch_bound: bool,
}

/// A layer with no decision ops and no used-once state.
pub const NO_RULES: Rules = Rules { verdicts: &[], epoch_bound: false };

/// The verdict in a decision op's result: approved only when the value at
/// `path` is the approve value. An enum variant that carries a payload,
/// `{"Name": payload}`, approves by its name.
pub fn verdict_at(result: &Value, path: &str, approve: &str) -> Verdict {
    if approve == ANY_REPLY {
        return Verdict::Approved;
    }
    let mut at = result;
    for member in path.split('.').filter(|member| !member.is_empty()) {
        let next = match at {
            Value::Array(items) => member.parse::<usize>().ok().and_then(|position| items.get(position)),
            _ => at.get(member),
        };
        match next {
            Some(next) => at = next,
            None => return Verdict::Denied,
        }
    }
    let variant = match at {
        Value::Object(members) if members.len() == 1 => Some(to_json(&Value::Str(members[0].0.clone()))),
        _ => None,
    };
    if to_json(at) == approve || variant.as_deref() == Some(approve) {
        Verdict::Approved
    } else {
        Verdict::Denied
    }
}

impl Rules {
    /// The verdict of a decision op: approved only when every path of its
    /// rules holds one of that path's approve values. None for an op with
    /// no rule.
    fn verdict(&self, op: &str, result: &Value) -> Option<Verdict> {
        let rules: Vec<_> = self.verdicts.iter().filter(|(name, _, _)| *name == op).collect();
        if rules.is_empty() {
            return None;
        }
        let approved = rules.iter().all(|(_, path, _)| {
            rules
                .iter()
                .any(|(_, other, approve)| other == path && verdict_at(result, other, approve) == Verdict::Approved)
        });
        Some(if approved { Verdict::Approved } else { Verdict::Denied })
    }

    /// Adds the rules to the layer's `describe` reply, so a gate can read
    /// which ops decide and what approves: for each decision op, its
    /// conditions, each a path and the values that approve it.
    fn added_to(&self, mut description: Value) -> Value {
        if let Value::Object(members) = &mut description {
            if !self.verdicts.is_empty() {
                let mut verdicts: Vec<(String, Value)> = Vec::new();
                for (op, _, _) in self.verdicts {
                    if verdicts.iter().any(|(listed, _)| listed == op) {
                        continue;
                    }
                    let rules: Vec<_> = self.verdicts.iter().filter(|(name, _, _)| name == op).collect();
                    let mut conditions = Vec::new();
                    for (index, (_, path, _)) in rules.iter().enumerate() {
                        if rules[..index].iter().any(|(_, earlier, _)| earlier == path) {
                            continue;
                        }
                        let values: Vec<&str> =
                            rules.iter().filter(|(_, other, _)| other == path).map(|(_, _, approve)| *approve).collect();
                        let rule = if values.contains(&ANY_REPLY) {
                            ("any_reply", Value::Bool(true))
                        } else {
                            let approve = values
                                .iter()
                                .map(|value| parse(value).unwrap_or_else(|_| Value::Str(value.to_string())))
                                .collect();
                            ("approve", Value::Array(approve))
                        };
                        conditions.push(obj(vec![("path", Value::Str(path.to_string())), rule]));
                    }
                    verdicts.push((op.to_string(), Value::Array(conditions)));
                }
                members.push(("verdicts".to_string(), Value::Object(verdicts)));
            }
            if self.epoch_bound {
                members.push(("epoch_bound".to_string(), Value::Bool(true)));
            }
        }
        description
    }
}

// ---------------------------------------------------------------- framing

pub fn write_frame(w: &mut impl Write, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "frame too large"));
    }
    w.write_all(&(payload.len() as u32).to_be_bytes())?;
    w.write_all(payload)?;
    w.flush()
}

/// Reads one frame. Ok(None) means the peer closed before sending anything.
pub fn read_frame(r: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        match r.read(&mut len[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated frame header")),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)?;
    Ok(Some(payload))
}

fn split_mac(frame: &[u8]) -> Option<(&[u8], &[u8])> {
    let nl = frame.iter().position(|b| *b == b'\n')?;
    let (mac, rest) = frame.split_at(nl);
    let ok = mac == b"-" || (mac.len() == 64 && mac.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));
    ok.then(|| (mac, &rest[1..]))
}

fn request_mac(token: &[u8], layer: &str, nonce: &str, body: &[u8]) -> String {
    hex(&hmac_sha256(
        token,
        &[b"AGIOS-REQ\n", layer.as_bytes(), b"\n", nonce.as_bytes(), b"\n", body],
    ))
}

fn response_mac(token: &[u8], layer: &str, nonce: &str, client_nonce: &str, body: &[u8]) -> String {
    hex(&hmac_sha256(
        token,
        &[
            b"AGIOS-RESP\n",
            layer.as_bytes(),
            b"\n",
            nonce.as_bytes(),
            b"\n",
            client_nonce.as_bytes(),
            b"\n",
            body,
        ],
    ))
}

// ----------------------------------------------------------------- server

/// Delay between attempts to start the decision listener.
pub const LISTEN_RETRY: Duration = Duration::from_secs(5);

/// Calls `attempt` until it succeeds, reporting each failure and waiting
/// `delay` between tries.
fn retry_forever<T>(
    mut attempt: impl FnMut() -> io::Result<T>,
    delay: Duration,
    mut report: impl FnMut(&io::Error),
) -> T {
    loop {
        match attempt() {
            Ok(value) => return value,
            Err(error) => {
                report(&error);
                std::thread::sleep(delay);
            }
        }
    }
}

fn bind_and_announce() -> io::Result<TcpListener> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let addr = listener.local_addr()?;
    let mut out = io::stdout().lock();
    writeln!(out, "{}{}", ENDPOINT_PREFIX, addr)?;
    out.flush()?;
    Ok(listener)
}

/// Binds 127.0.0.1 on an ephemeral port, announces it on stdout as
/// `AGIOS-ENDPOINT 127.0.0.1:<port>` for the supervisor, and serves forever.
/// A listener that cannot start is retried every LISTEN_RETRY, never fatal:
/// a layer process does not exit for want of its listener, so a Core layer
/// never makes aigosd restart the whole mesh. Until it starts, the layer has
/// no endpoint and the gate's calls fail closed.
pub fn serve<H>(layer: &'static str, token: Vec<u8>, handler: H) -> io::Result<()>
where
    H: FnMut(&str, &Value) -> Result<Value, String> + Send + 'static,
{
    serve_rules(layer, token, NO_RULES, handler)
}

/// `serve` for a layer with decision ops or used-once state: the protocol
/// adds each decision op's verdict to its reply and enforces the epoch.
pub fn serve_rules<H>(layer: &'static str, token: Vec<u8>, rules: Rules, handler: H) -> io::Result<()>
where
    H: FnMut(&str, &Value) -> Result<Value, String> + Send + 'static,
{
    // The epoch comes first: no endpoint is announced without one.
    let instance = instance_epoch().to_string();
    let listener = retry_forever(bind_and_announce, LISTEN_RETRY, |error| {
        // stderr may be gone; a failed report must not end the process.
        let _ = writeln!(
            io::stderr(),
            "{} decision listener unavailable, retrying in {} s: {}",
            layer,
            LISTEN_RETRY.as_secs(),
            error
        );
    });
    serve_on_rules(listener, layer, token, instance, rules, handler)
}

struct ActiveGuard(Arc<AtomicUsize>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Serves an already-bound listener. Requests run one at a time against the
/// layer's state, so ledgers and limits stay consistent.
pub fn serve_on<H>(
    listener: TcpListener,
    layer: &'static str,
    token: Vec<u8>,
    instance: String,
    handler: H,
) -> io::Result<()>
where
    H: FnMut(&str, &Value) -> Result<Value, String> + Send + 'static,
{
    serve_on_rules(listener, layer, token, instance, NO_RULES, handler)
}

/// `serve_on` with the layer's rules. `instance` is the epoch the hello
/// announces and every named epoch is checked against.
pub fn serve_on_rules<H>(
    listener: TcpListener,
    layer: &'static str,
    token: Vec<u8>,
    instance: String,
    rules: Rules,
    handler: H,
) -> io::Result<()>
where
    H: FnMut(&str, &Value) -> Result<Value, String> + Send + 'static,
{
    let handler = Arc::new(Mutex::new(handler));
    let token = Arc::new(token);
    let instance = Arc::new(instance);
    let active = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let stream = match conn {
            Ok(stream) => stream,
            Err(_) => continue,
        };
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            drop(stream);
            continue;
        }
        let guard = ActiveGuard(Arc::clone(&active));
        let (handler, token, instance) = (Arc::clone(&handler), Arc::clone(&token), Arc::clone(&instance));
        std::thread::spawn(move || {
            let _guard = guard;
            let _ = handle_connection(stream, layer, &token, &instance, rules, &handler);
        });
    }
    Ok(())
}

fn finish(stream: &mut TcpStream) {
    // Half-close, then drain until the client closes, so no unread data
    // turns our close into a reset that could discard the response.
    let _ = stream.shutdown(Shutdown::Write);
    let mut sink = [0u8; 256];
    while let Ok(n) = stream.read(&mut sink) {
        if n == 0 {
            break;
        }
    }
}

fn handle_connection<H>(
    mut stream: TcpStream,
    layer: &str,
    token: &[u8],
    instance: &str,
    rules: Rules,
    handler: &Mutex<H>,
) -> io::Result<()>
where
    H: FnMut(&str, &Value) -> Result<Value, String>,
{
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let _ = stream.set_nodelay(true);
    let nonce = fresh_nonce();
    let hello = obj(vec![
        ("agios", PROTOCOL_VERSION.to_wire()),
        ("layer", Value::Str(layer.to_string())),
        ("nonce", Value::Str(nonce.clone())),
        ("instance", Value::Str(instance.to_string())),
    ]);
    write_frame(&mut stream, to_json(&hello).as_bytes())?;
    let frame = match read_frame(&mut stream)? {
        Some(frame) => frame,
        None => return Ok(()),
    };
    let reject = |stream: &mut TcpStream, error: &str| -> io::Result<()> {
        let body = to_json(&obj(vec![("ok", Value::Bool(false)), ("error", Value::Str(error.to_string()))]));
        write_frame(stream, format!("-\n{}", body).as_bytes())?;
        finish(stream);
        Ok(())
    };
    let (mac, body) = match split_mac(&frame) {
        Some(parts) => parts,
        None => return reject(&mut stream, "malformed request frame"),
    };
    if !ct_eq(mac, request_mac(token, layer, &nonce, body).as_bytes()) {
        return reject(&mut stream, "unauthenticated");
    }
    let parsed = std::str::from_utf8(body).map_err(|e| e.to_string()).and_then(parse);
    let (op, request, client_nonce, epoch) = match parsed {
        Ok(v) => {
            let members = match &v {
                Value::Object(members) => members.len(),
                _ => 0,
            };
            match (v.get("op"), v.get("request"), v.get("client_nonce"), v.get("epoch")) {
                (Some(Value::Str(op)), Some(req), Some(Value::Str(cn)), None) if members == 3 => {
                    (op.clone(), req.clone(), cn.clone(), None)
                }
                (Some(Value::Str(op)), Some(req), Some(Value::Str(cn)), Some(Value::Str(epoch))) if members == 4 => {
                    (op.clone(), req.clone(), cn.clone(), Some(epoch.clone()))
                }
                _ => {
                    return reject(
                        &mut stream,
                        "request must be {op, request, client_nonce} with an optional epoch",
                    )
                }
            }
        }
        Err(e) => return reject(&mut stream, &format!("invalid JSON: {}", e)),
    };
    // The epoch is checked before the layer sees the request: nothing made
    // for an earlier instance reaches this instance's state.
    let refusal = match &epoch {
        Some(named) if named != instance => Some(format!(
            "wrong epoch: the request was made for layer instance {}, and this is instance {}; \
             the layer restarted and holds none of the earlier state",
            named, instance
        )),
        None if rules.epoch_bound && op != "describe" => Some(format!(
            "epoch required: {} keeps used-once state, so `{}` must name the epoch (the hello's instance) \
             it was made for",
            layer, op
        )),
        _ => None,
    };
    let reply = match refusal {
        Some(error) => obj(vec![("ok", Value::Bool(false)), ("error", Value::Str(error))]),
        None => match handler.lock() {
            Ok(mut h) => match (*h)(&op, &request) {
                // JSON has no non-finite numbers: a result holding one is
                // refused, never sent, and the gate runs nothing.
                Ok(result) => match non_finite(&result) {
                    Some(at) => obj(vec![
                        ("ok", Value::Bool(false)),
                        ("error", Value::Str(format!("the reply cannot be sent: {} is not a finite number", at))),
                    ]),
                    None => {
                        let result = if op == "describe" { rules.added_to(result) } else { result };
                        let verdict = rules.verdict(&op, &result);
                        let mut members = vec![("ok", Value::Bool(true)), ("result", result)];
                        if let Some(verdict) = verdict {
                            members.push(("verdict", Value::Str(verdict.as_str().to_string())));
                        }
                        obj(members)
                    }
                },
                Err(error) => obj(vec![("ok", Value::Bool(false)), ("error", Value::Str(error))]),
            },
            // A panic mid-request may have left state half-updated: refuse all.
            Err(_) => obj(vec![
                ("ok", Value::Bool(false)),
                ("error", Value::Str("layer state unavailable after an internal failure".to_string())),
            ]),
        },
    };
    let body = to_json(&reply);
    let mac = response_mac(token, layer, &nonce, &client_nonce, body.as_bytes());
    write_frame(&mut stream, format!("{}\n{}", mac, body).as_bytes())?;
    finish(&mut stream);
    Ok(())
}

// ----------------------------------------------------------------- client

/// A verified reply from a layer.
#[derive(Debug, Clone, PartialEq)]
pub struct Reply {
    /// The layer's epoch. It changes whenever the layer process restarts
    /// (its in-memory state is new).
    pub instance: String,
    pub result: Value,
    /// The layer's verdict when the op is a decision op. None for a lookup
    /// or a registration, which approves nothing.
    pub verdict: Option<Verdict>,
}

/// Start of the error `call` returns for a denied decision. The layer's
/// result, with its reasons, follows as JSON.
pub const DENIED_PREFIX: &str = "denied: ";

/// Proof that a layer approved one decision. Only `decide` makes one, and
/// only from a verified reply whose verdict is "approved".
#[derive(Debug, Clone, PartialEq)]
pub struct Approved {
    layer: String,
    op: String,
    instance: String,
    result: Value,
}

impl Approved {
    pub fn layer(&self) -> &str {
        &self.layer
    }

    pub fn op(&self) -> &str {
        &self.op
    }

    /// The layer instance that approved.
    pub fn instance(&self) -> &str {
        &self.instance
    }

    pub fn result(&self) -> &Value {
        &self.result
    }
}

/// Why `decide` returned no approval. Every case means: do not act.
#[derive(Debug, Clone, PartialEq)]
pub enum Refusal {
    /// The layer decided against the action. `result` holds its reasons.
    Denied { result: Value },
    /// The layer restarted. It is `instance` now and holds none of the
    /// state registered before; the request was not sent.
    Restarted { instance: String },
    /// No decision was made: an error reply, a timeout, a reply that failed
    /// its checks, or an op that carries no verdict.
    Failed(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Denied { result } => write!(f, "{}{}", DENIED_PREFIX, to_json(result)),
            Refusal::Restarted { instance } => write!(f, "layer restarted: this is instance {}", instance),
            Refusal::Failed(error) => f.write_str(error),
        }
    }
}

enum Answer {
    Reply(Reply),
    /// The hello's instance is not the epoch the request was made for.
    Restarted(String),
}

/// One request and its verified reply. `epoch` names the layer instance the
/// request was made for. With `pin`, the hello is checked against it first,
/// so nothing made for an earlier instance is sent to a restarted layer.
fn exchange(
    addr: &str,
    layer: &str,
    token: &[u8],
    op: &str,
    request: &Value,
    epoch: Option<&str>,
    pin: bool,
) -> Result<Answer, String> {
    if let Some(at) = non_finite(request) {
        return Err(format!("the request cannot be sent: {} is not a finite number", at));
    }
    let target = addr
        .to_socket_addrs()
        .map_err(|e| format!("bad address {}: {}", addr, e))?
        .find(|a| a.ip().is_loopback())
        .ok_or_else(|| format!("{} is not a loopback address", addr))?;
    let mut stream = TcpStream::connect_timeout(&target, IO_TIMEOUT).map_err(|e| format!("connect {}: {}", addr, e))?;
    stream.set_read_timeout(Some(IO_TIMEOUT)).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(IO_TIMEOUT)).map_err(|e| e.to_string())?;
    let _ = stream.set_nodelay(true);

    let hello = read_frame(&mut stream)
        .map_err(|e| format!("hello: {}", e))?
        .ok_or_else(|| "layer closed before hello".to_string())?;
    let hello = parse(std::str::from_utf8(&hello).map_err(|e| e.to_string())?)?;
    if hello.get("agios") != Some(&PROTOCOL_VERSION.to_wire()) {
        return Err("unsupported protocol version".to_string());
    }
    if hello.get("layer").and_then(Value::as_str) != Some(layer) {
        return Err(format!("endpoint is not layer {}", layer));
    }
    let nonce = hello.get("nonce").and_then(Value::as_str).ok_or("hello without nonce")?.to_string();
    let instance = hello.get("instance").and_then(Value::as_str).ok_or("hello without instance")?.to_string();
    if pin && epoch.map_or(false, |epoch| epoch != instance) {
        return Ok(Answer::Restarted(instance));
    }

    let client_nonce = fresh_nonce();
    let mut members = vec![
        ("op", Value::Str(op.to_string())),
        ("request", request.clone()),
        ("client_nonce", Value::Str(client_nonce.clone())),
    ];
    if let Some(epoch) = epoch {
        members.push(("epoch", Value::Str(epoch.to_string())));
    }
    let body = to_json(&obj(members));
    let mac = request_mac(token, layer, &nonce, body.as_bytes());
    write_frame(&mut stream, format!("{}\n{}", mac, body).as_bytes()).map_err(|e| format!("send: {}", e))?;

    let frame = read_frame(&mut stream)
        .map_err(|e| format!("response: {}", e))?
        .ok_or_else(|| "layer closed without a response".to_string())?;
    let _ = stream.shutdown(Shutdown::Write);
    let (mac, body) = split_mac(&frame).ok_or("malformed response frame")?;
    let expected = response_mac(token, layer, &nonce, &client_nonce, body);
    if !ct_eq(mac, expected.as_bytes()) {
        // Unsigned replies (for example "unauthenticated") are reported but
        // never trusted.
        let detail = std::str::from_utf8(body).unwrap_or("").to_string();
        return Err(format!("unverified response: {}", detail));
    }
    let reply = parse(std::str::from_utf8(body).map_err(|e| e.to_string())?)?;
    let verdict = match reply.get("verdict") {
        None => None,
        Some(Value::Str(verdict)) if verdict == Verdict::Approved.as_str() => Some(Verdict::Approved),
        Some(Value::Str(verdict)) if verdict == Verdict::Denied.as_str() => Some(Verdict::Denied),
        Some(_) => return Err("malformed response body".to_string()),
    };
    match (reply.get("ok"), reply.get("result"), reply.get("error")) {
        (Some(Value::Bool(true)), Some(result), None) => {
            Ok(Answer::Reply(Reply { instance, result: result.clone(), verdict }))
        }
        (Some(Value::Bool(false)), None, Some(Value::Str(error))) if verdict.is_none() => Err(error.clone()),
        _ => Err("malformed response body".to_string()),
    }
}

fn settle(answer: Answer, epoch: Option<&str>) -> Result<Reply, String> {
    match answer {
        Answer::Reply(reply) if reply.verdict == Some(Verdict::Denied) => {
            Err(format!("{}{}", DENIED_PREFIX, to_json(&reply.result)))
        }
        Answer::Reply(reply) => Ok(reply),
        Answer::Restarted(instance) => Err(format!(
            "layer restarted: this is instance {}, and the request was made for instance {}",
            instance,
            epoch.unwrap_or("")
        )),
    }
}

/// Calls one op on a layer and verifies the layer's identity and response
/// MAC. Any failure is an error; a gate must treat errors as denials. A
/// decision the layer denied is an error too, starting DENIED_PREFIX, so a
/// successful call to a decision op is an approval and carries
/// `verdict: Some(Verdict::Approved)`. A lookup or a registration returns
/// with no verdict and approves nothing.
pub fn call(addr: &str, layer: &str, token: &[u8], op: &str, request: &Value) -> Result<Reply, String> {
    settle(exchange(addr, layer, token, op, request, None, false)?, None)
}

/// `call` for a request made for the layer instance `epoch`. The request is
/// sent only while the layer is still that instance, and the layer checks
/// the epoch as well.
pub fn call_in(
    addr: &str,
    layer: &str,
    token: &[u8],
    op: &str,
    request: &Value,
    epoch: &str,
) -> Result<Reply, String> {
    settle(exchange(addr, layer, token, op, request, Some(epoch), true)?, Some(epoch))
}

/// Asks a layer for one decision, for a gate. An approval comes back only
/// when the verified reply carries the verdict "approved". Everything else
/// is a refusal, and a gate must not act on a refusal: a denial, an error,
/// a timeout, a restarted layer, and an op that carries no verdict (a
/// lookup, a registration, or a layer that predates verdicts).
pub fn decide(
    addr: &str,
    layer: &str,
    token: &[u8],
    op: &str,
    request: &Value,
    epoch: &str,
) -> Result<Approved, Refusal> {
    match exchange(addr, layer, token, op, request, Some(epoch), true) {
        Ok(Answer::Reply(reply)) => match reply.verdict {
            Some(Verdict::Approved) => Ok(Approved {
                layer: layer.to_string(),
                op: op.to_string(),
                instance: reply.instance,
                result: reply.result,
            }),
            Some(Verdict::Denied) => Err(Refusal::Denied { result: reply.result }),
            None => Err(Refusal::Failed(format!(
                "`{}` of layer {} returned no verdict: it is not a decision op",
                op, layer
            ))),
        },
        Ok(Answer::Restarted(instance)) => Err(Refusal::Restarted { instance }),
        Err(error) => Err(Refusal::Failed(error)),
    }
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod wire_tests {
    use super::*;

    #[test]
    fn sha256_and_hmac_match_published_vectors() {
        assert_eq!(
            hex(&sha256(&[b"abc"])),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(&[b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"])),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(hex(&sha256(&[b"ab", b"c"])), hex(&sha256(&[b"abc"])));
        // RFC 4231 test cases 2 and 6 (key longer than one block).
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", &[b"what do ya want for nothing?"])),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex(&hmac_sha256(&[0xaa; 131], &[b"Test Using Larger Than Block-Size Key - Hash Key First"])),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn json_round_trips_and_rejects_malformed_input() {
        let text = r#"{"a":[1,-2.5e3,true,null,"x\né😀"],"b":{"c":18446744073709551615}}"#;
        let v = parse(text).expect("parse");
        assert_eq!(parse(&to_json(&v)).expect("reparse"), v);
        assert_eq!(u64::from_wire(v.get("b").unwrap().get("c").unwrap()), Ok(u64::MAX));
        for bad in [
            r#"{"a":1,"a":2}"#,
            "[1,]",
            "01",
            "1.",
            r#""\ud800""#,
            "\"tab\there\"",
            "{} x",
            "",
            "nul",
        ] {
            assert!(parse(bad).is_err(), "accepted {:?}", bad);
        }
        let deep = "[".repeat(MAX_JSON_DEPTH + 1) + &"]".repeat(MAX_JSON_DEPTH + 1);
        assert!(parse(&deep).is_err());
    }

    #[test]
    fn integers_and_floats_decode_strictly() {
        assert!(u8::from_wire(&Value::Number("256".into())).is_err());
        assert!(u64::from_wire(&Value::Number("1.0".into())).is_err());
        assert!(u64::from_wire(&Value::Number("-1".into())).is_err());
        assert_eq!(f64::from_wire(&Value::Number("2.5".into())), Ok(2.5));
        assert!(f64::from_wire(&Value::Number("1e999".into())).is_err());
        assert_eq!(0.1f64.to_wire(), Value::Number("0.1".into()));
        // JSON has no non-finite numbers: a value holding one is found and
        // refused, never sent as text.
        assert_eq!(non_finite(&0.1f64.to_wire()), None);
        assert_eq!(non_finite(&f64::NAN.to_wire()), Some("$".to_string()));
        let held = obj(vec![("a", Value::Array(vec![1.5f64.to_wire(), f64::NEG_INFINITY.to_wire()]))]);
        assert_eq!(non_finite(&held), Some("$.a[1]".to_string()));
        assert!(f64::from_wire(&f64::INFINITY.to_wire()).is_err());
        for text in ["0", "-0", "12", "1.5", "-2.25e-3", "1E+9"] {
            assert!(json_number(text), "{}", text);
        }
        for text in ["NaN", "inf", "-inf", "01", "1.", ".5", "1e", "-", ""] {
            assert!(!json_number(text), "{}", text);
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
    struct Id(String);
    #[derive(Debug, Clone, PartialEq)]
    struct Item {
        id: Id,
        qty: u32,
        tags: Vec<String>,
        note: Option<String>,
    }
    #[derive(Debug, Clone, PartialEq)]
    enum Shape {
        Empty,
        One(u32),
        Pair(u32, String),
        Named { item: Item, at: i64 },
    }
    wire_newtype!(Id: String);
    wire_struct!(Item { id: Id, qty: u32, tags: Vec<String>, note: Option<String> });
    wire_enum!(Shape { Empty, One(b0: u32), Pair(b0: u32, b1: String), Named { item: Item, at: i64 } });

    #[test]
    fn macros_round_trip_every_shape_and_reject_bad_fields() {
        let item = Item { id: Id("i-1".into()), qty: 3, tags: vec!["a".into()], note: None };
        for shape in [
            Shape::Empty,
            Shape::One(7),
            Shape::Pair(1, "x".into()),
            Shape::Named { item: item.clone(), at: -4 },
        ] {
            let text = to_json(&shape.to_wire());
            assert_eq!(Shape::from_wire(&parse(&text).unwrap()), Ok(shape));
        }
        assert_eq!(to_json(&item.to_wire()), r#"{"id":"i-1","qty":3,"tags":["a"],"note":null}"#);
        let missing = parse(r#"{"id":"i","qty":1,"tags":[]}"#).unwrap();
        assert!(Item::from_wire(&missing).unwrap_err().contains("missing field `note`"));
        let extra = parse(r#"{"id":"i","qty":1,"tags":[],"note":null,"admin":true}"#).unwrap();
        assert!(Item::from_wire(&extra).unwrap_err().contains("unknown field `admin`"));
        assert!(Shape::from_wire(&parse(r#""Bogus""#).unwrap()).is_err());
        assert!(Shape::from_wire(&parse(r#"{"Empty":1}"#).unwrap()).is_err());
        assert!(Shape::from_wire(&parse(r#"{"Pair":[1]}"#).unwrap()).is_err());
        assert!(Item::wire_schema().contains("qty : u32"));
        let map: BTreeMap<Id, u32> = [(Id("k".into()), 1)].into_iter().collect();
        assert_eq!(BTreeMap::<Id, u32>::from_wire(&map.to_wire()), Ok(map));
        let hashed: HashMap<String, u32> = [("b".to_string(), 2), ("a".to_string(), 1)].into_iter().collect();
        assert_eq!(to_json(&hashed.to_wire()), r#"[["a",1],["b",2]]"#);
        assert_eq!(HashMap::<String, u32>::from_wire(&hashed.to_wire()), Ok(hashed));
        assert!(HashMap::<String, u32>::from_wire(&parse(r#"[["a",1],["a",2]]"#).unwrap()).is_err());
    }

    fn test_server(token: &'static [u8]) -> String {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        let mut calls = 0u64;
        std::thread::spawn(move || {
            serve_on(listener, "testlayer", token.to_vec(), "inst-1".into(), move |op, req| {
                calls += 1;
                match op {
                    "echo" => Ok(obj(vec![("calls", calls.to_wire()), ("req", req.clone())])),
                    "nan" => Ok(obj(vec![("x", f64::NAN.to_wire())])),
                    "boom" => panic!("handler failure"),
                    _ => Err(format!("unknown op `{}`", op)),
                }
            })
        });
        addr
    }

    const TOKEN: &[u8] = b"0123456789abcdef0123456789abcdef";

    #[test]
    fn authenticated_round_trip_and_failure_modes() {
        let addr = test_server(TOKEN);
        let reply = call(&addr, "testlayer", TOKEN, "echo", &Value::Str("hi".into())).expect("call");
        assert_eq!(reply.instance, "inst-1");
        assert_eq!(reply.result.get("req"), Some(&Value::Str("hi".into())));
        let second = call(&addr, "testlayer", TOKEN, "echo", &Value::Null).expect("second call");
        assert_eq!(second.result.get("calls"), Some(&Value::Number("2".into())));

        let wrong = call(&addr, "testlayer", b"ffffffffffffffffffffffffffffffff", "echo", &Value::Null);
        assert!(wrong.unwrap_err().contains("unauthenticated"));
        assert!(call(&addr, "otherlayer", TOKEN, "echo", &Value::Null).unwrap_err().contains("not layer"));
        assert!(call(&addr, "testlayer", TOKEN, "nope", &Value::Null).unwrap_err().contains("unknown op"));

        // A reply holding a non-finite number is refused, never sent; a
        // request holding one is never sent either.
        let refused = call(&addr, "testlayer", TOKEN, "nan", &Value::Null).unwrap_err();
        assert!(refused.contains("the reply cannot be sent: $.x is not a finite number"), "{}", refused);
        let unsent = call(&addr, "testlayer", TOKEN, "echo", &f64::INFINITY.to_wire()).unwrap_err();
        assert!(unsent.contains("the request cannot be sent: $ is not a finite number"), "{}", unsent);

        // A handler panic poisons state: that call fails and so do later ones.
        assert!(call(&addr, "testlayer", TOKEN, "boom", &Value::Null).is_err());
        let after = call(&addr, "testlayer", TOKEN, "echo", &Value::Null).unwrap_err();
        assert!(after.contains("layer state unavailable"), "{}", after);
    }

    #[test]
    fn non_loopback_and_closed_endpoints_fail() {
        assert!(call("8.8.8.8:1", "testlayer", TOKEN, "echo", &Value::Null).is_err());
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        drop(listener);
        assert!(call(&addr, "testlayer", TOKEN, "echo", &Value::Null).is_err());
    }

    #[test]
    fn a_listener_that_cannot_start_is_retried_not_fatal() {
        let (mut attempts, mut reported) = (0, 0);
        let value = retry_forever(
            || {
                attempts += 1;
                if attempts < 3 {
                    Err(io::Error::new(io::ErrorKind::AddrInUse, "no port"))
                } else {
                    Ok(attempts)
                }
            },
            Duration::from_millis(1),
            |_| reported += 1,
        );
        assert_eq!((value, reported), (3, 2));
    }

    const JUDGE: Rules = Rules {
        verdicts: &[
            ("judge", "status", "\"Approved\""),
            ("spend", "", ANY_REPLY),
            // Two values approve the decision, and nothing may block it.
            ("weigh", "decision", "\"Allow\""),
            ("weigh", "decision", "\"AllowWithWarnings\""),
            ("weigh", "blocked", "false"),
        ],
        epoch_bound: false,
    };
    const ONCE: Rules = Rules { verdicts: &[], epoch_bound: true };
    const WRONG_TOKEN: &[u8] = b"ffffffffffffffffffffffffffffffff";

    fn rules_server(rules: Rules) -> String {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        std::thread::spawn(move || {
            serve_on_rules(listener, "testlayer", TOKEN.to_vec(), "epoch-1".into(), rules, |op, req| match op {
                "describe" => Ok(describe("testlayer", &[("describe", "null", "description")], Vec::new())),
                "judge" => Ok(obj(vec![("status", req.clone()), ("reasons", Value::Array(Vec::new()))])),
                "spend" if *req == Value::Null => Ok(Value::Null),
                "spend" => Err("already spent".to_string()),
                "peek" | "weigh" => Ok(req.clone()),
                _ => Err(format!("unknown op `{}`", op)),
            })
        });
        addr
    }

    #[test]
    fn the_epoch_is_128_bits_from_the_operating_system() {
        let (a, b) = (fresh_epoch().expect("epoch"), fresh_epoch().expect("epoch"));
        assert_ne!(a, b);
        for epoch in [a.as_str(), b.as_str(), instance_epoch()] {
            assert_eq!(epoch.len(), 32, "{}", epoch);
            assert!(epoch.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')), "{}", epoch);
        }
        // One epoch for the life of the process.
        assert_eq!(instance_epoch(), instance_epoch());
    }

    #[test]
    fn a_request_made_for_another_epoch_is_refused() {
        let addr = rules_server(ONCE);
        // A layer with used-once state needs the epoch on every op but describe.
        let described = call(&addr, "testlayer", TOKEN, "describe", &Value::Null).expect("describe");
        assert_eq!(described.instance, "epoch-1");
        assert_eq!(described.result.get("epoch_bound"), Some(&Value::Bool(true)));
        let unnamed = call(&addr, "testlayer", TOKEN, "peek", &Value::Null).unwrap_err();
        assert!(unnamed.starts_with("epoch required"), "{}", unnamed);
        let pinned = call_in(&addr, "testlayer", TOKEN, "peek", &Value::Str("x".into()), "epoch-1").expect("pinned");
        assert_eq!(pinned.result, Value::Str("x".into()));
        // A request made for an earlier instance is not sent to this one.
        let stale = call_in(&addr, "testlayer", TOKEN, "peek", &Value::Null, "epoch-0").unwrap_err();
        assert!(stale.starts_with("layer restarted"), "{}", stale);
        assert_eq!(
            decide(&addr, "testlayer", TOKEN, "peek", &Value::Null, "epoch-0"),
            Err(Refusal::Restarted { instance: "epoch-1".into() })
        );
        // A client that sends it anyway is refused by the layer, and so is
        // one that names an earlier epoch to a layer that does not require one.
        for server in [addr, rules_server(JUDGE)] {
            match exchange(&server, "testlayer", TOKEN, "peek", &Value::Null, Some("epoch-0"), false) {
                Err(error) => assert!(error.starts_with("wrong epoch"), "{}", error),
                Ok(_) => panic!("a request made for an earlier epoch was accepted"),
            }
        }
        assert!(call(&rules_server(JUDGE), "testlayer", TOKEN, "peek", &Value::Null).is_ok());
    }

    #[test]
    fn only_an_explicit_approval_is_a_successful_decision() {
        let addr = rules_server(JUDGE);
        let text = |json: &str| parse(json).expect("json");
        let approved = call(&addr, "testlayer", TOKEN, "judge", &text(r#""Approved""#)).expect("approved");
        assert_eq!(approved.verdict, Some(Verdict::Approved));
        // A denial is an error for the caller and carries the layer's result.
        let denied = call(&addr, "testlayer", TOKEN, "judge", &text(r#""Denied""#)).unwrap_err();
        assert_eq!(denied, r#"denied: {"status":"Denied","reasons":[]}"#);
        for other in [r#""Escalated""#, r#"{"Denied":["NoAuthority"]}"#, "null", "true", r#""approved""#] {
            let error = call(&addr, "testlayer", TOKEN, "judge", &text(other)).unwrap_err();
            assert!(error.starts_with(DENIED_PREFIX), "{}: {}", other, error);
        }
        // An op with several conditions: one of the values approves each
        // path, and every path must be approved.
        for (result, approves) in [
            (r#"{"decision":"Allow","blocked":false}"#, true),
            (r#"{"decision":"AllowWithWarnings","blocked":false}"#, true),
            (r#"{"decision":"Allow","blocked":true}"#, false),
            (r#"{"decision":"AllowWithReview","blocked":false}"#, false),
            (r#"{"decision":"Allow"}"#, false),
        ] {
            let weighed = call(&addr, "testlayer", TOKEN, "weigh", &text(result));
            assert_eq!(weighed.is_ok(), approves, "{}: {:?}", result, weighed);
        }
        // A lookup has no verdict: `call` returns it, `decide` refuses it.
        let lookup = call(&addr, "testlayer", TOKEN, "peek", &text(r#""Denied""#)).expect("lookup");
        assert_eq!(lookup.verdict, None);
        match decide(&addr, "testlayer", TOKEN, "peek", &Value::Null, "epoch-1") {
            Err(Refusal::Failed(error)) => assert!(error.contains("no verdict"), "{}", error),
            other => panic!("{:?}", other),
        }
        // `decide` hands out an approval only for the verdict "approved".
        let token = decide(&addr, "testlayer", TOKEN, "judge", &text(r#""Approved""#), "epoch-1").expect("decide");
        assert_eq!((token.layer(), token.op(), token.instance()), ("testlayer", "judge", "epoch-1"));
        assert_eq!(token.result(), &text(r#"{"status":"Approved","reasons":[]}"#));
        assert_eq!(
            decide(&addr, "testlayer", TOKEN, "judge", &text(r#""Denied""#), "epoch-1"),
            Err(Refusal::Denied { result: text(r#"{"status":"Denied","reasons":[]}"#) })
        );
        // An op that refuses by error approves with any reply.
        assert!(decide(&addr, "testlayer", TOKEN, "spend", &Value::Null, "epoch-1").is_ok());
        assert_eq!(
            decide(&addr, "testlayer", TOKEN, "spend", &Value::Bool(true), "epoch-1"),
            Err(Refusal::Failed("already spent".to_string()))
        );
        // A wrong token and a closed endpoint are refusals, never approvals.
        match decide(&addr, "testlayer", WRONG_TOKEN, "judge", &text(r#""Approved""#), "epoch-1") {
            Err(Refusal::Failed(error)) => assert!(error.contains("unauthenticated"), "{}", error),
            other => panic!("{:?}", other),
        }
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let closed = listener.local_addr().expect("addr").to_string();
        drop(listener);
        assert!(matches!(
            decide(&closed, "testlayer", TOKEN, "judge", &text(r#""Approved""#), "epoch-1"),
            Err(Refusal::Failed(_))
        ));
        // describe lists the decision ops and what approves.
        let described = call(&addr, "testlayer", TOKEN, "describe", &Value::Null).expect("describe");
        assert_eq!(
            to_json(described.result.get("verdicts").expect("verdicts")),
            concat!(
                r#"{"judge":[{"path":"status","approve":["Approved"]}],"spend":[{"path":"","any_reply":true}],"#,
                r#""weigh":[{"path":"decision","approve":["Allow","AllowWithWarnings"]},"#,
                r#"{"path":"blocked","approve":[false]}]}"#
            )
        );
        assert_eq!(described.result.get("epoch_bound"), None);
    }

    #[test]
    fn verdict_rules_read_every_result_shape() {
        let at = |json: &str, path: &str, approve: &str| verdict_at(&parse(json).expect("json"), path, approve);
        assert_eq!(at(r#""Approved""#, "", r#""Approved""#), Verdict::Approved);
        assert_eq!(at(r#"{"Approved":{"until":5}}"#, "", r#""Approved""#), Verdict::Approved);
        assert_eq!(at(r#"{"Denied":["x"]}"#, "", r#""Approved""#), Verdict::Denied);
        assert_eq!(at(r#""approved""#, "", r#""Approved""#), Verdict::Denied);
        assert_eq!(at(r#"{"decision":{"status":"Allow"}}"#, "decision.status", r#""Allow""#), Verdict::Approved);
        assert_eq!(at(r#"{"decision":{"status":"Deny"}}"#, "decision.status", r#""Allow""#), Verdict::Denied);
        assert_eq!(at(r#"{"decision":null}"#, "decision.status", r#""Allow""#), Verdict::Denied);
        assert_eq!(at(r#"{"allowed":true}"#, "allowed", "true"), Verdict::Approved);
        assert_eq!(at(r#"{"allowed":false}"#, "allowed", "true"), Verdict::Denied);
        assert_eq!(at(r#"{"allowed":"true"}"#, "allowed", "true"), Verdict::Denied);
        assert_eq!(at(r#"{"other":true}"#, "allowed", "true"), Verdict::Denied);
        assert_eq!(at("[]", "", "[]"), Verdict::Approved);
        assert_eq!(at(r#"["violation"]"#, "", "[]"), Verdict::Denied);
        assert_eq!(at("null", "", "null"), Verdict::Approved);
        assert_eq!(at(r#""Denied""#, "", ANY_REPLY), Verdict::Approved);
        // A position in a tuple or an array.
        assert_eq!(at(r#"["Approved",{"n":1}]"#, "0", r#""Approved""#), Verdict::Approved);
        assert_eq!(at(r#"[{"decision":"Denied"},7]"#, "0.decision", r#""Approved""#), Verdict::Denied);
        assert_eq!(at(r#"["Approved"]"#, "1", r#""Approved""#), Verdict::Denied);
        assert_eq!(at(r#"{"0":"Approved"}"#, "0", r#""Approved""#), Verdict::Approved);
    }
}
