mod checks;
mod clamav;
mod facts;
mod state;

use agent_rust_core::helper_client::HelperClient;
use agent_rust_handlers_base::{
    CapabilityHandler, HandlerError, HandlerFuture, HandlerJob, ProgressReporter,
};
use agent_rust_helper::CyberSecurityAntivirusAction;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

pub use checks::{evaluate_linux, parse_sshd_config};
pub use clamav::{parse_clam_findings, parse_clam_version, threat_key};
pub use facts::{LinuxFacts, SYSCTL_KEYS, WATCHED_UNITS};

pub const POSTURE_COMMAND: &str = "cyber.security.posture.collect";
pub const ANTIVIRUS_COMMAND: &str = "cyber.security.antivirus.run";
pub const POSTURE_CAPABILITY: &str = "cyber.security.posture.v1";
pub const CLAMAV_MIN_TOTAL_MEMORY_KB: u64 = 1_900_000;
pub const CLAMAV_MIN_AVAILABLE_MEMORY_KB: u64 = 1_200_000;
pub const MAX_THREATS: usize = 200;
pub const DEFAULT_STATE_DIR: &str = "/var/lib/mnscloud";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Fail,
    NotApplicable,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HardeningCheck {
    pub code: String,
    pub benchmark: String,
    pub severity: String,
    pub status: CheckStatus,
    pub evidence: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AntivirusState {
    pub engine: String,
    pub installed: u8,
    #[serde(rename = "serviceRunning")]
    pub service_running: u8,
    pub realtime: Option<u8>,
    pub mode: Option<String>,
    #[serde(rename = "engineVersion")]
    pub engine_version: Option<String>,
    #[serde(rename = "signatureVersion")]
    pub signature_version: Option<String>,
    #[serde(rename = "signatureUpdatedAt")]
    pub signature_updated_at: Option<String>,
    #[serde(rename = "quickScanAt")]
    pub quick_scan_at: Option<String>,
    #[serde(rename = "fullScanAt")]
    pub full_scan_at: Option<String>,
    pub installable: u8,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Threat {
    pub key: String,
    pub engine: String,
    pub name: String,
    pub severity: String,
    pub path: Option<String>,
    pub status: String,
    pub action: Option<String>,
    #[serde(rename = "detectedAt")]
    pub detected_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActionResult {
    pub action: String,
    pub outcome: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub infected: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PostureResult {
    pub posture: u8,
    pub platform: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checks: Option<Vec<HardeningCheck>>,
    pub antivirus: AntivirusState,
    pub threats: Vec<Threat>,
    #[serde(rename = "actionResult", skip_serializing_if = "Option::is_none")]
    pub action_result: Option<ActionResult>,
    #[serde(rename = "durationMs")]
    pub duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AntivirusRequestError(pub String);
impl std::fmt::Display for AntivirusRequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for AntivirusRequestError {}

pub struct PostureHandler {
    helper: HelperClient,
    state_dir: PathBuf,
}
impl PostureHandler {
    pub fn new(socket: impl AsRef<Path>) -> Self {
        Self::new_with_state_dir(socket, Path::new(DEFAULT_STATE_DIR))
    }
    pub fn new_with_state_dir(socket: impl AsRef<Path>, state_dir: impl AsRef<Path>) -> Self {
        Self {
            helper: HelperClient::new(socket, Duration::from_secs(160 * 60 + 60)),
            state_dir: state_dir.as_ref().to_path_buf(),
        }
    }
}
impl CapabilityHandler for PostureHandler {
    fn id(&self) -> &'static str {
        "cyber.security.posture"
    }
    fn capability(&self) -> &'static str {
        POSTURE_CAPABILITY
    }
    fn execute(&self, job: HandlerJob, progress: Arc<dyn ProgressReporter>) -> HandlerFuture {
        let helper = self.helper.clone();
        let state_dir = self.state_dir.clone();
        Box::pin(async move {
            match job.action.as_deref() {
                Some(POSTURE_COMMAND) => collect_posture_inner(helper, state_dir).await,
                Some(ANTIVIRUS_COMMAND) => {
                    run_antivirus_inner(job.payload, helper, state_dir, progress).await
                }
                _ => Err(HandlerError::Message(
                    "unsupported cyber security posture command".into(),
                )),
            }
        })
    }
}

fn invalid_request(message: &str) -> HandlerError {
    HandlerError::Coded {
        code: "CYBER_ANTIVIRUS_INVALID_REQUEST".into(),
        message: message.into(),
    }
}

fn parse_antivirus_action(raw: &Value) -> Result<CyberSecurityAntivirusAction, HandlerError> {
    let action = raw
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_request("action is required"))?;
    match action {
        "update" => Ok(CyberSecurityAntivirusAction::Update),
        "quick_scan" => Ok(CyberSecurityAntivirusAction::QuickScan),
        "full_scan" => Ok(CyberSecurityAntivirusAction::FullScan),
        "install" => Ok(CyberSecurityAntivirusAction::Install),
        _ => Err(invalid_request("unsupported action")),
    }
}

fn cap_action_message(message: &str) -> String {
    message.chars().take(500).collect()
}

async fn collect_posture_inner(
    helper: HelperClient,
    state_dir: PathBuf,
) -> Result<Value, HandlerError> {
    let started = Instant::now();
    let facts = facts::collect(&helper).await?;
    let clam_state = state::read(&state::state_path(&state_dir));
    let (antivirus, threats) = clamav::collect_state(&helper, &facts, &clam_state).await;
    let result = PostureResult {
        posture: 1,
        platform: "linux".into(),
        checks: Some(evaluate_linux(&facts)),
        antivirus,
        threats,
        action_result: None,
        duration_ms: started.elapsed().as_millis() as u64,
    };
    serde_json::to_value(result).map_err(|error| HandlerError::Message(error.to_string()))
}

async fn run_antivirus_inner(
    raw: Value,
    helper: HelperClient,
    state_dir: PathBuf,
    progress: Arc<dyn ProgressReporter>,
) -> Result<Value, HandlerError> {
    let started = Instant::now();
    let action = raw.get("action").and_then(Value::as_str).unwrap_or("");
    let action_value = parse_antivirus_action(&raw)?;
    progress
        .report("antivirus", 5, Some("Starting ClamAV action"))
        .await?;
    let path = state::state_path(&state_dir);
    let mut clam_state = state::read(&path);
    let mut persistence_failed = false;
    let step = match clamav::run_action(&helper, action_value, &mut clam_state).await {
        Ok(step) => {
            if state::write(&path, &clam_state).is_err() {
                persistence_failed = true;
            }
            step
        }
        Err(error) => clamav::ActionStep {
            outcome: "failed".into(),
            message: error.to_string(),
            infected: None,
        },
    };
    let facts = facts::collect(&helper)
        .await
        .unwrap_or_else(|_| empty_facts());
    let (antivirus, threats) = clamav::collect_state(&helper, &facts, &clam_state).await;
    progress
        .report("antivirus", 95, Some("ClamAV state refreshed"))
        .await?;
    let action_result = ActionResult {
        action: action.into(),
        outcome: if persistence_failed {
            "failed".into()
        } else {
            step.outcome
        },
        message: cap_action_message(&step.message),
        infected: step.infected,
    };
    let result = PostureResult {
        posture: 1,
        platform: "linux".into(),
        checks: None,
        antivirus,
        threats,
        action_result: Some(action_result),
        duration_ms: started.elapsed().as_millis() as u64,
    };
    serde_json::to_value(result).map_err(|error| HandlerError::Message(error.to_string()))
}

fn empty_facts() -> facts::LinuxFacts {
    facts::LinuxFacts {
        sshd: None,
        passwd: None,
        shadow: None,
        login_defs: None,
        shadow_stat: None,
        passwd_stat: None,
        sysctl: HashMap::new(),
        active_units: HashSet::new(),
        firewall: None,
    }
}

pub async fn collect_posture(helper: HelperClient) -> Result<Value, HandlerError> {
    collect_posture_inner(helper, PathBuf::from(DEFAULT_STATE_DIR)).await
}
pub async fn run_antivirus_action(raw: Value, helper: HelperClient) -> Result<Value, HandlerError> {
    run_antivirus_inner(
        raw,
        helper,
        PathBuf::from(DEFAULT_STATE_DIR),
        Arc::new(NoopProgress),
    )
    .await
}
struct NoopProgress;
impl ProgressReporter for NoopProgress {
    fn report(&self, _step: &str, _percent: u8, _message: Option<&str>) -> HandlerFuture {
        Box::pin(async { Ok(Value::Null) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_the_fixed_antivirus_actions() {
        for action in ["update", "quick_scan", "full_scan", "install"] {
            assert!(parse_antivirus_action(&serde_json::json!({ "action": action })).is_ok());
        }
        for payload in [
            serde_json::json!({}),
            serde_json::json!({ "action": "rm -rf /" }),
            serde_json::Value::Null,
            serde_json::json!(["update"]),
            serde_json::json!({ "action": "UPDATE" }),
        ] {
            let error = parse_antivirus_action(&payload).expect_err("invalid action");
            match error {
                HandlerError::Coded { code, .. } => {
                    assert_eq!(code, "CYBER_ANTIVIRUS_INVALID_REQUEST")
                }
                _ => panic!("unexpected error variant"),
            }
        }
    }

    #[test]
    fn action_result_omits_infected_for_install_and_caps_message_at_five_hundred_chars() {
        let result = ActionResult {
            action: "install".into(),
            outcome: "success".into(),
            message: cap_action_message(&"x".repeat(600)),
            infected: None,
        };
        let json = serde_json::to_value(result).expect("serialize action result");
        assert_eq!(
            json["message"].as_str().expect("message").chars().count(),
            500
        );
        assert!(json.get("infected").is_none());
    }
}
