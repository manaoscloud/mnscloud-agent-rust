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

/// Flat heartbeat body sent to `/api/v1/agent/heartbeat`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct HeartbeatRequest {
    pub name: Option<String>,
    pub hostname: Option<String>,
    pub version: Option<String>,
    #[serde(rename = "buildRef")]
    pub build_ref: Option<String>,
    #[serde(rename = "buildDate")]
    pub build_date: Option<String>,
    #[serde(rename = "updateChannel")]
    pub update_channel: Option<String>,
    #[serde(rename = "uptimeSeconds")]
    pub uptime_seconds: Option<u64>,
    #[serde(default)]
    pub capabilities: Option<std::collections::BTreeMap<String, bool>>,
    #[serde(default)]
    pub private_addresses: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobLease {
    pub id: String,
    pub capability: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeasedJob {
    #[serde(rename = "jobUUID")]
    pub job_uuid: String,
    #[serde(rename = "jobType")]
    pub job_type: String,
    #[serde(rename = "leaseToken")]
    pub lease_token: Option<String>,
    pub attempt: Option<u32>,
    pub payload: Option<serde_json::Value>,
    pub capability: Option<String>,
    pub product: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobLeaseResponse {
    pub status: String,
    pub data: JobLeaseData,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobLeaseData {
    #[serde(rename = "waitSeconds")]
    pub wait_seconds: Option<u32>,
    pub jobs: Vec<LeasedJob>,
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
