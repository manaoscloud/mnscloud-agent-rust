//! Protocol-shaped foundations shared by the Agent and its handlers.

pub mod client;
pub mod config;
pub mod helper_client;
pub mod identity;
pub mod installer;
pub mod release_keys;
pub mod systemd;
pub mod update;

#[cfg(test)]
pub(crate) mod test_support;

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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub implementation: Option<String>,
    #[serde(rename = "protocolVersion")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardening: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub libc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_channel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<std::collections::BTreeMap<String, bool>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recordings_roots: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recording_mounts: Option<Vec<Mount>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_roots: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_mounts: Option<Vec<Mount>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_versions: Option<Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webapps: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sbc_runtime: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub softswitch_runtime: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pabx_presence: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security_inventory: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cyber_security_status: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_metrics: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_snapshot: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub voip_load: Option<Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub openvault_status: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_addresses: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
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
    #[serde(skip)]
    pub job_uuid: String,
    pub job_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub extra: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct FailRequest {
    #[serde(skip)]
    pub job_uuid: String,
    pub job_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ProgressRequest {
    #[serde(skip)]
    pub job_uuid: String,
    pub job_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub percent: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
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
    #[serde(rename = "leaseToken", skip_serializing_if = "Option::is_none")]
    pub lease_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capability: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(rename = "targetRef", skip_serializing_if = "Option::is_none")]
    pub target_ref: Option<String>,
    #[serde(rename = "targetVersion", skip_serializing_if = "Option::is_none")]
    pub target_version: Option<String>,
    #[serde(rename = "targetBuildRef", skip_serializing_if = "Option::is_none")]
    pub target_build_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(rename = "schemaSha256", skip_serializing_if = "Option::is_none")]
    pub schema_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes_json: Option<String>,
    #[serde(rename = "dbReleaseTag", skip_serializing_if = "Option::is_none")]
    pub db_release_tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_delivery: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobLeaseResponse {
    pub status: String,
    pub data: JobLeaseData,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobLeaseData {
    #[serde(rename = "waitSeconds", skip_serializing_if = "Option::is_none")]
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
