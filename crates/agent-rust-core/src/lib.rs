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
#[serde(rename_all = "camelCase")]
pub struct HeartbeatRequest {
    pub name: Option<String>,
    pub hostname: Option<String>,
    pub version: Option<String>,
    pub build_ref: Option<String>,
    pub build_date: Option<String>,
    pub update_channel: Option<String>,
    pub uptime_seconds: Option<u64>,
    pub capabilities: Option<std::collections::BTreeMap<String, bool>>,
    pub os: Option<String>,
    pub recordings_roots: Option<Vec<String>>,
    pub recording_mounts: Option<Vec<Mount>>,
    pub media_roots: Option<Vec<String>>,
    pub media_mounts: Option<Vec<Mount>>,
    pub runtime_versions: Option<Vec<serde_json::Value>>,
    pub webapps: Option<serde_json::Value>,
    pub sbc_runtime: Option<serde_json::Value>,
    pub softswitch_runtime: Option<serde_json::Value>,
    pub pabx_presence: Option<serde_json::Value>,
    pub security_inventory: Option<serde_json::Value>,
    pub cyber_security_status: Option<serde_json::Value>,
    pub host_metrics: Option<serde_json::Value>,
    pub host_snapshot: Option<serde_json::Value>,
    pub voip_load: Option<Vec<serde_json::Value>>,
    pub openvault_status: Option<serde_json::Value>,
    pub private_addresses: Option<Vec<String>>,
    pub public_ipv6_addresses: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Mount {
    pub host_root: String,
    pub container_root: String,
}

/// Untyped envelope used until a capability phase supplies its typed payload/result.
/// serde_json::Value is intentional: protocol envelopes preserve unknown fields.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(transparent)]
pub struct ProtocolEnvelope(pub serde_json::Value);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CompleteRequest {
    pub job_type: String,
    pub lease_token: Option<String>,
    pub result: Option<serde_json::Value>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct FailRequest {
    pub job_type: String,
    pub lease_token: Option<String>,
    pub error_code: Option<String>,
    pub message: Option<String>,
    pub result: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ProgressRequest {
    pub job_type: String,
    pub lease_token: Option<String>,
    pub step: Option<String>,
    pub percent: Option<u8>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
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
#[serde(rename_all = "camelCase")]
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
