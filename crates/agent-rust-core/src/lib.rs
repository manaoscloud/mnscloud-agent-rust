//! Protocol-shaped foundations shared by the Agent and its handlers.

pub mod release_keys;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentIdentity {
    pub uuid: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Heartbeat {
    pub identity: AgentIdentity,
    pub implementation: String,
    #[serde(rename = "protocolVersion")]
    pub protocol_version: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobLease {
    pub id: String,
    pub capability: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobLeaseResult {
    pub lease_id: String,
    pub ok: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_uses_protocol_field_name() {
        let heartbeat = Heartbeat {
            identity: AgentIdentity {
                uuid: "u".into(),
                name: "n".into(),
            },
            implementation: "rust".into(),
            protocol_version: 1,
        };
        let json = serde_json::to_string(&heartbeat).unwrap();
        assert!(json.contains("protocolVersion"));
    }
}
