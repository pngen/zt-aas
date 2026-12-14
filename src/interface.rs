//! Decision interface for the ZT-AAS layer: the ops a gate may call over the
//! AGIOS wire protocol, and the daemon entry point that serves them. The
//! sandbox runtime, its capabilities and its audit chain live in this process.
//!
//! `execute_action` authorizes against the runtime and records the outcome in
//! the audit chain. The action body is the runtime's simulation: the client
//! performs the real operation only after an `Allowed` outcome.

use std::collections::HashMap;

use crate::agios_wire::{self, decode, wire_struct, ToWire, Value, WireSchema};
use crate::{ActionContext, ActionRequest, AgentHandle, Capability, SandboxRuntime};

pub const LAYER: &str = env!("CARGO_PKG_NAME");

/// Request body for the ops that name one agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AgentRef {
    pub agent_id: String,
}
wire_struct!(AgentRef { agent_id: String });

/// Request body for `revoke_capability`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CapabilityRef {
    pub capability_id: String,
}
wire_struct!(CapabilityRef { capability_id: String });

/// Request body for `execute_action`: the request (its `agent_id` names the
/// registered agent) and the host-observed context the constraints check.
#[derive(Debug, Clone)]
pub(crate) struct ExecuteRequest {
    pub request: ActionRequest,
    pub context: ActionContext,
}
wire_struct!(ExecuteRequest { request: ActionRequest, context: ActionContext });

const OPS: &[(&str, &str, &str)] = &[
    ("describe", "null", "description"),
    ("register_agent", "AgentRef", "null"),
    ("issue_capability", "Capability", "null"),
    ("execute_action", "ExecuteRequest", "ActionOutcome"),
    ("revoke_capability", "CapabilityRef", "bool"),
    ("quarantine_agent", "AgentRef", "null"),
    ("deactivate_agent", "AgentRef", "bool"),
    ("audit_trace", "AgentRef", "Vec<ActionOutcome>"),
    ("audit_head_hash", "null", "String"),
];

/// What the protocol enforces for this layer. Each decision op's verdict:
/// where it sits in the result, and the one value that approves.
/// The layer keeps state between calls, so every request must name the
/// epoch it was made for.
const RULES: agios_wire::Rules = agios_wire::Rules {
    verdicts: &[
        ("execute_action", "status", "\"Allowed\""),
    ],
    epoch_bound: true,
};

pub(crate) struct State {
    runtime: SandboxRuntime,
    /// Handles the runtime issued at registration. Only an agent registered
    /// through this interface can act.
    handles: HashMap<String, AgentHandle>,
}

impl State {
    pub(crate) fn new() -> Self {
        Self { runtime: SandboxRuntime::new(), handles: HashMap::new() }
    }
}

pub(crate) fn handle(state: &mut State, op: &str, request: &Value) -> Result<Value, String> {
    match op {
        "describe" => {
            decode::<()>(op, request)?;
            let mut schemas = crate::wire_impls::wire_schemas();
            schemas.push(AgentRef::wire_schema());
            schemas.push(CapabilityRef::wire_schema());
            schemas.push(ExecuteRequest::wire_schema());
            schemas.extend(crate::agios_wire_json::json_schemas());
            Ok(agios_wire::describe(LAYER, OPS, schemas))
        }
        "register_agent" => {
            let r: AgentRef = decode(op, request)?;
            let agent = state.runtime.register_agent(&r.agent_id).map_err(|e| e.to_string())?;
            state.handles.insert(r.agent_id, agent);
            Ok(Value::Null)
        }
        "issue_capability" => {
            let capability: Capability = decode(op, request)?;
            state.runtime.issue_capability(capability).map(|()| Value::Null).map_err(|e| e.to_string())
        }
        "execute_action" => {
            let r: ExecuteRequest = decode(op, request)?;
            let agent = state
                .handles
                .get(&r.request.agent_id)
                .ok_or_else(|| format!("agent `{}` is not registered with this layer", r.request.agent_id))?;
            Ok(state.runtime.execute_action_with_context(agent, r.request, r.context).to_wire())
        }
        "revoke_capability" => {
            let r: CapabilityRef = decode(op, request)?;
            state.runtime.revoke_capability(&r.capability_id).map(|b| b.to_wire()).map_err(|e| e.to_string())
        }
        "quarantine_agent" => {
            let r: AgentRef = decode(op, request)?;
            state.runtime.quarantine_agent(&r.agent_id).map(|()| Value::Null).map_err(|e| e.to_string())
        }
        "deactivate_agent" => {
            let r: AgentRef = decode(op, request)?;
            state.runtime.deactivate_agent(&r.agent_id).map(|b| b.to_wire()).map_err(|e| e.to_string())
        }
        "audit_trace" => {
            let r: AgentRef = decode(op, request)?;
            Ok(state.runtime.get_audit_trace(&r.agent_id).to_wire())
        }
        "audit_head_hash" => {
            decode::<()>(op, request)?;
            Ok(state.runtime.get_audit_head_hash().to_wire())
        }
        _ => Err(format!("unknown op `{}`", op)),
    }
}

/// Runs the layer process. With AGIOS_GATE_TOKEN set it serves decisions on
/// a loopback endpoint announced to aigosd; without it no interface starts.
pub fn run() -> ! {
    println!("{} layer running...", LAYER);
    match agios_wire::token_from_env() {
        Some(token) => {
            let mut state = State::new();
            if let Err(error) = agios_wire::serve_rules(LAYER, token, RULES, move |op, request| handle(&mut state, op, request)) {
                // serve() retries its listener; it never ends while the layer can serve.
                eprintln!("{} decision interface stopped: {}", LAYER, error);
            }
        }
        None => eprintln!(
            "{} decision interface disabled: {} must hold at least {} bytes",
            LAYER,
            agios_wire::TOKEN_ENV,
            agios_wire::MIN_TOKEN_BYTES
        ),
    }
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

#[cfg(test)]
mod interface_tests {
    use super::*;
    use crate::agios_wire::{call, obj, parse, serve_on};
    use std::net::TcpListener;

    const TOKEN: &[u8] = b"pilot-token-0123456789abcdefghijkl";

    fn agent(id: &str) -> Value {
        obj(vec![("agent_id", Value::Str(id.to_string()))])
    }

    fn read_capability(id: &str, agent_id: &str, target: &str) -> Value {
        parse(&format!(
            r#"{{"id":"{}","agent_id":"{}","action_type":"Read","target":"{}","constraints":[],
                "duration":null,"issued_at":0,"revoked":false}}"#,
            id, agent_id, target
        ))
        .unwrap()
    }

    fn read_request(capability_id: &str, agent_id: &str, target: &str) -> Value {
        parse(&format!(
            r#"{{"request":{{"capability_id":"{}","agent_id":"{}","action_type":"Read","target":"{}","timestamp":0}},
                "context":{{"payload_size":null,"method":null,"resolved_target":"{}"}}}}"#,
            capability_id, agent_id, target, target
        ))
        .unwrap()
    }

    fn status(outcome: &Value) -> &Value {
        outcome.get("status").expect("status")
    }

    #[test]
    fn capability_lifecycle_follows_the_runtime() {
        let mut state = State::new();
        assert_eq!(handle(&mut state, "register_agent", &agent("a1")), Ok(Value::Null));
        assert!(handle(&mut state, "register_agent", &agent("a1")).unwrap_err().contains("already registered"));
        assert_eq!(handle(&mut state, "issue_capability", &read_capability("c1", "a1", "/tmp/x.txt")), Ok(Value::Null));

        let allowed = handle(&mut state, "execute_action", &read_request("c1", "a1", "/tmp/x.txt")).unwrap();
        assert_eq!(status(&allowed), &Value::Str("Allowed".to_string()));
        let wrong_target = handle(&mut state, "execute_action", &read_request("c1", "a1", "/tmp/y.txt")).unwrap();
        assert_eq!(status(&wrong_target), &Value::Str("Denied".to_string()));

        let cap = obj(vec![("capability_id", Value::Str("c1".to_string()))]);
        assert_eq!(handle(&mut state, "revoke_capability", &cap), Ok(Value::Bool(true)));
        let revoked = handle(&mut state, "execute_action", &read_request("c1", "a1", "/tmp/x.txt")).unwrap();
        assert_eq!(status(&revoked), &Value::Str("Denied".to_string()));

        let trace = handle(&mut state, "audit_trace", &agent("a1")).unwrap();
        assert_eq!(trace, state.runtime.get_audit_trace("a1").to_wire());
        assert!(matches!(&trace, Value::Array(items) if items.len() == 3));
        assert_eq!(handle(&mut state, "audit_head_hash", &Value::Null), Ok(state.runtime.get_audit_head_hash().to_wire()));
    }

    #[test]
    fn unregistered_agents_and_bad_capabilities_are_refused() {
        let mut state = State::new();
        let err = handle(&mut state, "execute_action", &read_request("c1", "ghost", "/tmp/x.txt")).unwrap_err();
        assert!(err.contains("not registered"), "{}", err);
        handle(&mut state, "register_agent", &agent("a1")).unwrap();
        // Outside the allowed file prefixes, and for an unknown agent.
        assert!(handle(&mut state, "issue_capability", &read_capability("c1", "a1", "/etc/passwd")).is_err());
        assert!(handle(&mut state, "issue_capability", &read_capability("c2", "nobody", "/tmp/x")).is_err());
        let revoked = agios_wire::to_json(&read_capability("c3", "a1", "/tmp/x")).replace("\"revoked\":false", "\"revoked\":true");
        assert!(handle(&mut state, "issue_capability", &parse(&revoked).unwrap()).is_err());

        assert_eq!(handle(&mut state, "quarantine_agent", &agent("a1")), Ok(Value::Null));
        assert!(handle(&mut state, "issue_capability", &read_capability("c4", "a1", "/tmp/x")).unwrap_err().contains("quarantined"));
        assert_eq!(handle(&mut state, "deactivate_agent", &agent("a1")), Ok(Value::Bool(true)));
        assert_eq!(handle(&mut state, "deactivate_agent", &agent("nobody")), Ok(Value::Bool(false)));

        assert!(handle(&mut state, "grant_all", &Value::Null).unwrap_err().contains("unknown op"));
        let extra = parse(r#"{"agent_id":"a1","admin":true}"#).unwrap();
        assert!(handle(&mut state, "register_agent", &extra).unwrap_err().contains("unknown field `admin`"));
    }

    #[test]
    fn describe_lists_ops_and_wire_types() {
        let out = handle(&mut State::new(), "describe", &Value::Null).expect("describe");
        assert_eq!(out.get("layer"), Some(&Value::Str("zt-aas".to_string())));
        let text = agios_wire::to_json(&out);
        assert!(text.contains("struct crate::Capability") && text.contains("ExecuteRequest"));
    }

    #[test]
    fn network_round_trip_through_the_decision_interface() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        let mut state = State::new();
        std::thread::spawn(move || {
            serve_on(listener, LAYER, TOKEN.to_vec(), "test".to_string(), move |op, r| handle(&mut state, op, r))
        });
        call(&addr, LAYER, TOKEN, "register_agent", &agent("a1")).expect("register");
        call(&addr, LAYER, TOKEN, "issue_capability", &read_capability("c1", "a1", "/data/report.csv")).expect("issue");
        let outcome = call(&addr, LAYER, TOKEN, "execute_action", &read_request("c1", "a1", "/data/report.csv")).expect("execute");
        assert_eq!(status(&outcome.result), &Value::Str("Allowed".to_string()));
        let forged = call(&addr, LAYER, b"wrong-token-wrong-token-wrong-token!", "audit_head_hash", &Value::Null);
        assert!(forged.unwrap_err().contains("unauthenticated"));
    }
}

#[cfg(test)]
mod rules_tests {
    use super::{LAYER, OPS, RULES};
    use crate::agios_wire::{call, call_in, describe, serve_on_rules, Value};
    use std::net::TcpListener;

    const TOKEN: &[u8] = b"pilot-token-0123456789abcdefghijkl";

    #[test]
    fn the_protocol_applies_this_layers_rules() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        std::thread::spawn(move || {
            serve_on_rules(listener, LAYER, TOKEN.to_vec(), "epoch-a".to_string(), RULES, |op, _| match op {
                "describe" => Ok(describe(LAYER, OPS, Vec::new())),
                _ => Err(format!("unknown op `{}`", op)),
            })
        });
        let described = call(&addr, LAYER, TOKEN, "describe", &Value::Null).expect("describe").result;
        // Every decision op is one of the layer's ops, and describe lists it.
        for (op, _, _) in RULES.verdicts {
            assert!(OPS.iter().any(|(name, _, _)| name == op), "{} is not an op", op);
            assert!(described.get("verdicts").and_then(|v| v.get(op)).is_some(), "describe omits {}", op);
        }
        // The layer keeps state between calls: a request must name the epoch
        // it was made for, and one made for an earlier instance is refused.
        assert_eq!(described.get("epoch_bound"), Some(&Value::Bool(true)));
        let unnamed = call(&addr, LAYER, TOKEN, "no_such_op", &Value::Null).unwrap_err();
        assert!(unnamed.starts_with("epoch required"), "{}", unnamed);
        let stale = call_in(&addr, LAYER, TOKEN, "no_such_op", &Value::Null, "epoch-0").unwrap_err();
        assert!(stale.starts_with("layer restarted"), "{}", stale);
        let named = call_in(&addr, LAYER, TOKEN, "no_such_op", &Value::Null, "epoch-a").unwrap_err();
        assert!(named.contains("unknown op"), "{}", named);
    }
}
