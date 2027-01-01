use crate::policy;
use agent_rust_core::helper_client::HelperClient;
use agent_rust_handlers_base::{HandlerError, ProgressReporter};
use agent_rust_helper::{
    BouncerMode, CrowdSecQuery, FixedPackageSet, Operation, RepoFamily, ResultValue,
};
use serde_json::{json, Value};
use std::{collections::HashSet, fs, future::Future, pin::Pin, sync::Arc, time::Duration};
use tokio::process::Command;

pub const STATUS_COMMAND: &str = "cyber.security.status";
pub const INSTALL_COMMAND: &str = "cyber.security.install";
pub const PROFILE_APPLY_COMMAND: &str = "cyber.security.profile.apply";
pub const NFTABLES_CAPABILITY: &str = "security.nftables.manage";
pub const CROWDSEC_CAPABILITY: &str = "security.crowdsec.manage";
const UNSUPPORTED: &str = "Unsupported Linux distribution for automatic install: ";
const CYBER_COMMAND_FAILED: &str = "CYBER_COMMAND_FAILED";

/// Future returned by [`ApplyHelper`] calls.
pub type ApplyHelperFuture<'a> =
    Pin<Box<dyn Future<Output = Result<agent_rust_helper::Response, String>> + Send + 'a>>;

/// Helper calls used by profile apply and status, injectable in tests.
pub trait ApplyHelper: Send + Sync {
    fn call_with_timeout(&self, operation: Operation, timeout: Duration) -> ApplyHelperFuture<'_>;
    fn call(&self, operation: Operation) -> ApplyHelperFuture<'_>;
}

impl ApplyHelper for HelperClient {
    fn call_with_timeout(&self, operation: Operation, timeout: Duration) -> ApplyHelperFuture<'_> {
        Box::pin(async move {
            HelperClient::call_with_timeout(self, operation, timeout)
                .await
                .map_err(|error| error.to_string())
        })
    }
    fn call(&self, operation: Operation) -> ApplyHelperFuture<'_> {
        Box::pin(async move {
            HelperClient::call(self, operation)
                .await
                .map_err(|error| error.to_string())
        })
    }
}

impl<T: ApplyHelper + ?Sized> ApplyHelper for &T {
    fn call_with_timeout(&self, operation: Operation, timeout: Duration) -> ApplyHelperFuture<'_> {
        (**self).call_with_timeout(operation, timeout)
    }
    fn call(&self, operation: Operation) -> ApplyHelperFuture<'_> {
        (**self).call(operation)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallPlanStep {
    pub label: String,
    pub operation: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BouncerKeyDecision {
    Reuse,
    RemoveAndAdd,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusCompletionInput {
    pub hostname: String,
    pub private_ip: String,
    pub os_name: String,
    pub os_version: String,
    pub kernel_version: String,
    pub firewall_status: String,
    pub crowdsec_status: String,
    pub bouncer_status: String,
    pub protection_status: String,
    pub alerts: Vec<Value>,
    pub decisions: Vec<Value>,
    pub nft_binary: bool,
    pub crowdsec_binary: bool,
    pub cscli_binary: bool,
    pub bouncer_binary: bool,
}

pub async fn execute(
    action: &str,
    payload: Value,
    helper: HelperClient,
    progress: Arc<dyn ProgressReporter>,
) -> Result<Value, HandlerError> {
    match action {
        STATUS_COMMAND => status(&helper).await,
        INSTALL_COMMAND => install(payload, helper, progress).await,
        PROFILE_APPLY_COMMAND => apply_profile(payload, helper, progress).await,
        _ => Err(HandlerError::Message(
            "unsupported cyber security command".into(),
        )),
    }
}

async fn apply_profile<H: ApplyHelper>(
    payload: Value,
    helper: H,
    progress: Arc<dyn ProgressReporter>,
) -> Result<Value, HandlerError> {
    let timeout_ms = payload
        .get("timeoutMs")
        .and_then(Value::as_u64)
        .unwrap_or(600_000)
        .clamp(120_000, 1_800_000);
    let timeout = Duration::from_millis(timeout_ms);
    let profile_name = payload
        .get("profileName")
        .and_then(Value::as_str)
        .unwrap_or("Security profile")
        .to_owned();
    let bouncer_enabled = payload
        .get("bouncerEnabled")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if super::patch::find_executable_path("cscli").is_none() {
        return Err(HandlerError::Coded {
            code: CYBER_COMMAND_FAILED.into(),
            message: "CrowdSec cscli is not available. Install protection first.".into(),
        });
    }
    let level = policy::level(payload.get("level"));
    let mode = policy::mode(payload.get("mode"), bouncer_enabled);
    let decision_duration = policy::duration(payload.get("defaultDecisionDuration"));
    let source_services = payload
        .get("services")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let services = policy::selected_services(level, &source_services);
    let policy_services = policy::policy_services(&services);
    let collection_values = payload
        .get("collections")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let collections = policy::selected_collections(level, &collection_values);
    let allowlist = payload
        .get("allowlist")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let trusted = payload
        .get("trustedNetworks")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let blocklist = payload
        .get("blocklist")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let unsupported = payload
        .get("unsupported")
        .cloned()
        .unwrap_or_else(|| json!([]));
    progress
        .report(
            "Validate CrowdSec profile prerequisites",
            10,
            Some(&format!("Preparing to apply {profile_name}.")),
        )
        .await?;
    let (acquisition_content, acquisition) = policy::acquisition(&services);
    progress
        .report(
            "Configure CrowdSec log acquisition",
            22,
            Some("Writing log acquisition for selected services."),
        )
        .await?;
    let mut artifacts = policy::artifacts(
        &policy_services,
        level,
        mode,
        &decision_duration,
        policy::whitelist_content(&allowlist, &trusted),
    );
    artifacts.push((policy::ACQUISITION_PATH.into(), Some(acquisition_content)));
    let mut backups = Vec::new();
    for (path, _) in &artifacts {
        let response = helper
            .call_with_timeout(
                Operation::CyberSecurityCrowdSecReadOwnedFile { path: path.clone() },
                timeout,
            )
            .await
            .map_err(|error| HandlerError::Coded {
                code: CYBER_COMMAND_FAILED.into(),
                message: error.to_string(),
            })?;
        let backup = match response.result {
            Some(ResultValue::CyberSecurityQuery(step)) if step.code == 0 => Some(step.stdout),
            Some(ResultValue::CyberSecurityQuery(step)) if step.code == 1 => None,
            _ => {
                return Err(HandlerError::Coded {
                    code: CYBER_COMMAND_FAILED.into(),
                    message: "Unable to back up CrowdSec policy artifacts".into(),
                });
            }
        };
        backups.push((path.clone(), backup));
    }
    let write_result = write_artifacts(&helper, &artifacts, timeout).await;
    if let Err(error) = write_result {
        return Err(rollback_failure(&helper, &backups, timeout, &error.to_string()).await);
    }
    let policy_artifacts = artifacts
        .iter()
        .map(|(path, _)| path.clone())
        .collect::<Vec<_>>();
    let validation = match helper
        .call_with_timeout(Operation::CyberSecurityCrowdSecValidate, timeout)
        .await
    {
        Ok(response) => response,
        Err(error) => {
            return Err(rollback_failure(&helper, &backups, timeout, &error.to_string()).await);
        }
    };
    let mut steps = Vec::new();
    if let Some(ResultValue::CyberSecurityQuery(step)) = validation.result {
        steps.push(json!({"label": step.label, "code": step.code, "stdout": step.stdout, "stderr": step.stderr}));
        if step.code != 0 {
            return Err(rollback_failure(
                &helper,
                &backups,
                timeout,
                "CrowdSec policy validation failed",
            )
            .await);
        }
    } else {
        return Err(rollback_failure(
            &helper,
            &backups,
            timeout,
            "CrowdSec policy validation returned no result",
        )
        .await);
    }
    let hub = helper
        .call_with_timeout(
            Operation::CyberSecurityCrowdSecHubUpdate,
            timeout.min(Duration::from_secs(75)),
        )
        .await;
    let hub_step = match hub {
        Ok(response) => match response.result {
            Some(ResultValue::CyberSecurityQuery(step)) => step,
            None => {
                return Err(rollback_failure(
                    &helper,
                    &backups,
                    timeout,
                    "CrowdSec Hub update returned no result",
                )
                .await)
            }
            Some(_) => {
                return Err(rollback_failure(
                    &helper,
                    &backups,
                    timeout,
                    "CrowdSec Hub update returned an invalid result",
                )
                .await)
            }
        },
        Err(error) => {
            return Err(rollback_failure(&helper, &backups, timeout, &error.to_string()).await)
        }
    };
    steps.push(json!({"label": hub_step.label, "code": hub_step.code, "stdout": hub_step.stdout, "stderr": hub_step.stderr}));
    if hub_step.code != 0 {
        return Err(
            rollback_failure(&helper, &backups, timeout, "CrowdSec Hub update failed").await,
        );
    }
    let mut installed_collections = Vec::new();
    for collection in &collections {
        let response = helper
            .call_with_timeout(
                Operation::CyberSecurityCrowdSecInstallCollection {
                    collection: collection.clone(),
                },
                Duration::from_secs(60),
            )
            .await;
        let step = match response {
            Ok(response) => match response.result {
                Some(ResultValue::CyberSecurityQuery(step)) => step,
                None => {
                    return Err(rollback_failure(
                        &helper,
                        &backups,
                        timeout,
                        &format!("CrowdSec collection install returned no result: {collection}"),
                    )
                    .await)
                }
                Some(_) => {
                    return Err(rollback_failure(
                        &helper,
                        &backups,
                        timeout,
                        &format!(
                            "CrowdSec collection install returned an invalid result: {collection}"
                        ),
                    )
                    .await)
                }
            },
            Err(error) => {
                return Err(rollback_failure(&helper, &backups, timeout, &error.to_string()).await)
            }
        };
        steps.push(json!({"label": step.label, "code": step.code, "stdout": step.stdout, "stderr": step.stderr}));
        if step.code != 0 {
            return Err(rollback_failure(
                &helper,
                &backups,
                timeout,
                &format!("CrowdSec collection install failed: {collection}"),
            )
            .await);
        }
        installed_collections.push(collection.clone());
    }
    let reload = helper
        .call_with_timeout(
            Operation::CyberSecurityCrowdSecSystemdReloadRestart {
                unit: "crowdsec.service".into(),
            },
            Duration::from_secs(90),
        )
        .await;
    let reload_step = match reload {
        Ok(response) => match response.result {
            Some(ResultValue::CyberSecurityQuery(step)) => step,
            None => {
                return Err(rollback_failure(
                    &helper,
                    &backups,
                    timeout,
                    "CrowdSec reload returned no result",
                )
                .await)
            }
            Some(_) => {
                return Err(rollback_failure(
                    &helper,
                    &backups,
                    timeout,
                    "CrowdSec reload returned an invalid result",
                )
                .await)
            }
        },
        Err(error) => {
            return Err(rollback_failure(&helper, &backups, timeout, &error.to_string()).await)
        }
    };
    steps.push(json!({"label": reload_step.label, "code": reload_step.code, "stdout": reload_step.stdout, "stderr": reload_step.stderr}));
    if reload_step.code != 0 {
        return Err(rollback_failure(&helper, &backups, timeout, "CrowdSec reload failed").await);
    }
    let mut lists = match apply_blocklist(&blocklist, bouncer_enabled, &helper, timeout).await {
        Ok(value) => value,
        Err(error) => {
            return Err(rollback_failure(&helper, &backups, timeout, &error.to_string()).await)
        }
    };
    if let Some(object) = lists.as_object_mut() {
        object.insert("allowlistCount".into(), json!(allowlist.len()));
        object.insert("trustedNetworksCount".into(), json!(trusted.len()));
        object.insert("unsupported".into(), unsupported.clone());
    }
    let status = match status(&helper).await {
        Ok(value) => value,
        Err(error) => {
            return Err(rollback_failure(&helper, &backups, timeout, &error.to_string()).await)
        }
    };
    let mut output = status.as_object().cloned().unwrap_or_default();
    output.extend([
        ("profileName".into(), json!(profile_name)),
        ("mode".into(), json!(mode)),
        ("level".into(), json!(level)),
        ("decisionDuration".into(), json!(decision_duration)),
        ("bouncerEnabled".into(), json!(bouncer_enabled)),
        ("services".into(), Value::Array(services)),
        ("installedCollections".into(), json!(installed_collections)),
        ("policyArtifacts".into(), json!(policy_artifacts)),
        ("acquisitions".into(), json!(acquisition)),
        ("lists".into(), lists),
        ("steps".into(), Value::Array(steps)),
    ]);
    output.insert(
        "protectionStatus".into(),
        json!(if output.get("firewallStatus") == Some(&json!("running"))
            && output.get("crowdsecStatus") == Some(&json!("running"))
            && output.get("bouncerStatus") == Some(&json!("running"))
        {
            "protected"
        } else {
            output
                .get("protectionStatus")
                .and_then(Value::as_str)
                .unwrap_or("unprotected")
        }),
    );
    Ok(Value::Object(output))
}

async fn write_artifacts<H: ApplyHelper>(
    helper: &H,
    artifacts: &[(String, Option<String>)],
    timeout: Duration,
) -> Result<(), HandlerError> {
    for (path, content) in artifacts {
        let operation = match content {
            Some(content) => Operation::CyberSecurityCrowdSecWriteOwnedFile {
                path: path.clone(),
                content: content.clone(),
            },
            None => Operation::CyberSecurityCrowdSecRemoveOwnedFile { path: path.clone() },
        };
        let response = helper
            .call_with_timeout(operation, timeout)
            .await
            .map_err(|error| HandlerError::Coded {
                code: CYBER_COMMAND_FAILED.into(),
                message: error.to_string(),
            })?;
        if let Some(ResultValue::CyberSecurityQuery(step)) = response.result {
            if step.code != 0 {
                return Err(HandlerError::Coded {
                    code: CYBER_COMMAND_FAILED.into(),
                    message: "CrowdSec artifact write failed".into(),
                });
            }
        } else {
            return Err(HandlerError::Coded {
                code: CYBER_COMMAND_FAILED.into(),
                message: "CrowdSec artifact write returned no result".into(),
            });
        }
    }
    Ok(())
}

async fn restore_artifacts<H: ApplyHelper>(
    helper: &H,
    backups: &[(String, Option<String>)],
    timeout: Duration,
) -> Result<(), String> {
    let mut errors = Vec::new();
    for (path, content) in backups {
        let operation = match content {
            Some(content) => Operation::CyberSecurityCrowdSecWriteOwnedFile {
                path: path.clone(),
                content: content.clone(),
            },
            None => Operation::CyberSecurityCrowdSecRemoveOwnedFile { path: path.clone() },
        };
        match helper.call_with_timeout(operation, timeout).await {
            Ok(response) => match response.result {
                Some(ResultValue::CyberSecurityQuery(step)) if step.code == 0 => {}
                Some(ResultValue::CyberSecurityQuery(step)) => {
                    errors.push(format!("{path}: restore exited with code {}", step.code))
                }
                Some(_) | None => errors.push(format!("{path}: restore returned no result")),
            },
            Err(error) => errors.push(format!("{path}: {error}")),
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

async fn rollback_failure<H: ApplyHelper>(
    helper: &H,
    backups: &[(String, Option<String>)],
    timeout: Duration,
    original: &str,
) -> HandlerError {
    let restore = restore_artifacts(helper, backups, timeout).await;
    let diagnostics = collect_apply_diagnostics(helper, timeout).await;
    let mut message = original.to_owned();
    if let Err(error) = restore {
        message.push_str(&format!("; rollback failed: {error}"));
    }
    if !diagnostics.is_empty() {
        message.push_str(&format!("; diagnostics: {diagnostics}"));
    }
    HandlerError::Coded {
        code: CYBER_COMMAND_FAILED.into(),
        message,
    }
}

async fn collect_apply_diagnostics<H: ApplyHelper>(helper: &H, timeout: Duration) -> String {
    let mut parts = Vec::new();
    for unit in ["crowdsec-firewall-bouncer.service", "crowdsec.service"] {
        if let Ok(response) = helper
            .call_with_timeout(
                Operation::CyberSecurityCrowdSecJournalTail {
                    unit: unit.into(),
                    lines: if unit.starts_with("crowdsec-firewall") {
                        40
                    } else {
                        80
                    },
                },
                timeout.min(Duration::from_secs(20)),
            )
            .await
        {
            if let Some(ResultValue::CyberSecurityQuery(step)) = response.result {
                if !step.stdout.trim().is_empty() || !step.stderr.trim().is_empty() {
                    let output = format!("{}\n{}", step.stdout, step.stderr);
                    let excerpt = diagnostic_excerpt(&output, 2000);
                    parts.push(format!("{unit}: {excerpt}"));
                }
            }
        }
    }
    for query in [CrowdSecQuery::BouncerState, CrowdSecQuery::ServiceState] {
        if let Ok(response) = helper
            .call_with_timeout(
                Operation::CyberSecurityCrowdSecQuery { query },
                timeout.min(Duration::from_secs(20)),
            )
            .await
        {
            if let Some(ResultValue::CyberSecurityQuery(step)) = response.result {
                parts.push(format!(
                    "{:?}: {}",
                    query,
                    diagnostic_excerpt(&step.stdout, 500)
                ));
            }
        }
    }
    parts.join(" | ")
}

fn diagnostic_excerpt(value: &str, limit: usize) -> String {
    let redacted = value
        .lines()
        .map(|line| {
            if let Some(prefix) = line.find("api_key:") {
                format!("{}api_key: [REDACTED]", &line[..prefix])
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    redacted
        .chars()
        .rev()
        .take(limit)
        .collect::<String>()
        .chars()
        .rev()
        .collect()
}

async fn apply_blocklist<H: ApplyHelper>(
    blocklist: &[Value],
    enabled: bool,
    helper: &H,
    timeout: Duration,
) -> Result<Value, HandlerError> {
    if !enabled {
        return Ok(json!({"blocklistStatus":"skipped","blocked":[],"unblocked":[]}));
    }
    let response = helper
        .call_with_timeout(Operation::CyberSecurityCrowdSecDecisionsList, timeout)
        .await
        .map_err(|error| HandlerError::Coded {
            code: CYBER_COMMAND_FAILED.into(),
            message: error.to_string(),
        })?;
    let current = match response.result {
        Some(ResultValue::CyberSecurityQuery(step)) => {
            if step.code != 0 {
                return Err(HandlerError::Coded {
                    code: CYBER_COMMAND_FAILED.into(),
                    message: "CrowdSec decisions list failed".into(),
                });
            }
            policy::managed_decisions(&parse_json_list(&step.stdout, 500))
        }
        _ => {
            return Err(HandlerError::Coded {
                code: CYBER_COMMAND_FAILED.into(),
                message: "CrowdSec decisions list returned no result".into(),
            })
        }
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |value| {
            i64::try_from(value.as_millis()).unwrap_or(i64::MAX)
        });
    let (adds, deletes, removed, applied) = policy::blocklist_plan(blocklist, &current, now);
    for (value, cidr, duration) in adds {
        helper
            .call_with_timeout(
                Operation::CyberSecurityCrowdSecDecisionAdd {
                    value,
                    cidr,
                    duration,
                    reason: policy::LIST_REASON.into(),
                },
                timeout,
            )
            .await
            .map_err(|error| HandlerError::Coded {
                code: CYBER_COMMAND_FAILED.into(),
                message: error.to_string(),
            })
            .and_then(|response| check_decision_step(response, "CrowdSec decision add"))?;
    }
    for (id, _) in deletes {
        helper
            .call_with_timeout(
                Operation::CyberSecurityCrowdSecDecisionDelete { id },
                timeout,
            )
            .await
            .map_err(|error| HandlerError::Coded {
                code: CYBER_COMMAND_FAILED.into(),
                message: error.to_string(),
            })
            .and_then(|response| check_decision_step(response, "CrowdSec decision delete"))?;
    }
    Ok(json!({"blocklistStatus":"applied","blocked":applied,"unblocked":removed}))
}

fn check_decision_step(
    response: agent_rust_helper::Response,
    label: &str,
) -> Result<agent_rust_helper::Response, HandlerError> {
    match &response.result {
        Some(ResultValue::CyberSecurityQuery(step)) if step.code == 0 => Ok(response),
        _ => Err(HandlerError::Coded {
            code: CYBER_COMMAND_FAILED.into(),
            message: format!("{label} failed"),
        }),
    }
}

async fn fixed_text(name: &str, args: &[&str]) -> String {
    let Some(path) = super::patch::find_executable_path(name) else {
        return String::new();
    };
    Command::new(path)
        .args(args)
        .env_clear()
        .env("LANG", "C")
        .output()
        .await
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

pub fn parse_json_list(text: &str, limit: usize) -> Vec<Value> {
    let parsed = serde_json::from_str::<Value>(text).ok();
    let array = parsed.as_ref().and_then(|value| {
        if value.is_array() {
            value.as_array()
        } else {
            ["alerts", "decisions", "items", "data", "result", "rows"]
                .iter()
                .find_map(|key| value.get(*key).and_then(Value::as_array))
        }
    });
    array
        .map(|items| {
            items
                .iter()
                .filter(|item| item.is_object())
                .take(limit)
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

pub fn protection_status(
    firewall: &str,
    crowdsec: &str,
    bouncer: &str,
    nft: bool,
    cs: bool,
    b: bool,
) -> &'static str {
    if firewall == "running" && crowdsec == "running" && bouncer == "running" {
        "protected"
    } else if nft && cs && b {
        "partial"
    } else {
        "unprotected"
    }
}

pub fn valid_collection_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "._/:-".contains(character))
}

async fn status<H: ApplyHelper>(helper: &H) -> Result<Value, HandlerError> {
    let nft = super::patch::find_executable_path("nft").is_some();
    let crowdsec = super::patch::find_executable_path("crowdsec").is_some();
    let cscli = super::patch::find_executable_path("cscli").is_some();
    let bouncer = super::patch::find_executable_path("crowdsec-firewall-bouncer").is_some();
    let nft_result = helper.call(Operation::CyberSecurityNftListRuleset).await;
    let nft_code = nft_result
        .as_ref()
        .ok()
        .and_then(|response| match &response.result {
            Some(ResultValue::CyberSecurityQuery(step)) => Some(step.code),
            _ => None,
        });
    let firewall = if !nft {
        "missing"
    } else if nft_is_running(nft_code) {
        "running"
    } else {
        "error"
    };
    let crowdsec_state = query_text(&helper, CrowdSecQuery::ServiceState).await;
    let bouncer_state = query_text(&helper, CrowdSecQuery::BouncerState).await;
    let crowdsec_status = if crowdsec || cscli {
        if crowdsec_state == "active" {
            "running"
        } else {
            "stopped"
        }
    } else {
        "missing"
    };
    let bouncer_status = if bouncer {
        if bouncer_state == "active" {
            "running"
        } else {
            "stopped"
        }
    } else {
        "missing"
    };
    let alerts = query_text(&helper, CrowdSecQuery::Alerts).await;
    let decisions = query_text(&helper, CrowdSecQuery::Decisions).await;
    let release = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let fqdn = fixed_text("hostname", &["-f"]).await;
    let hostname = if fqdn.is_empty() {
        fixed_text("hostname", &[]).await
    } else {
        fqdn
    };
    let result = json!({
        "hostname": hostname,
        "privateIP": fixed_text("ip", &["-4", "route", "get", "1.1.1.1"]).await.split_whitespace().collect::<Vec<_>>().windows(2).find(|pair| pair[0] == "src").map(|pair| pair[1]).unwrap_or(""),
        "osName": release.lines().find_map(|line| line.strip_prefix("NAME=")).unwrap_or("Linux").trim_matches('"'),
        "osVersion": release.lines().find_map(|line| line.strip_prefix("VERSION_ID=")).unwrap_or("").trim_matches('"'),
        "kernelVersion": fixed_text("uname", &["-r"]).await,
        "firewallBackend": "nftables",
        "firewallStatus": firewall,
        "crowdsecStatus": crowdsec_status,
        "bouncerStatus": bouncer_status,
        "protectionStatus": protection_status(firewall, crowdsec_status, bouncer_status, nft, crowdsec || cscli, bouncer),
        "crowdsecAlerts": parse_json_list(&alerts, 200),
        "crowdsecDecisions": parse_json_list(&decisions, 500),
        "binaries": { "nft": nft, "crowdsec": crowdsec, "cscli": cscli, "bouncer": bouncer }
    });
    Ok(result)
}

async fn query_text<H: ApplyHelper>(helper: &H, query: CrowdSecQuery) -> String {
    match helper
        .call(Operation::CyberSecurityCrowdSecQuery { query })
        .await
    {
        Ok(response) => match response.result {
            Some(ResultValue::CyberSecurityQuery(step)) if step.code == 0 => step.stdout,
            _ => String::new(),
        },
        Err(_) => String::new(),
    }
}

fn package_family() -> Result<(RepoFamily, String), HandlerError> {
    let release = fs::read_to_string("/etc/os-release").unwrap_or_default();
    package_family_from_os_release(&release).map_err(|message| HandlerError::Coded {
        code: CYBER_COMMAND_FAILED.into(),
        message,
    })
}

pub fn package_family_from_os_release(text: &str) -> Result<(RepoFamily, String), String> {
    let id = text
        .lines()
        .find_map(|line| line.strip_prefix("ID="))
        .unwrap_or("")
        .trim_matches('"')
        .to_ascii_lowercase();
    let version = text
        .lines()
        .find_map(|line| line.strip_prefix("VERSION_ID="))
        .unwrap_or("")
        .trim_matches('"')
        .to_string();
    let ok = match id.as_str() {
        "debian" => matches!(version.as_str(), "12" | "13"),
        "ubuntu" => matches!(version.as_str(), "22.04" | "24.04"),
        "rhel" | "rocky" | "almalinux" => matches!(version.as_str(), "9" | "10"),
        _ => false,
    };
    if !ok {
        return Err(format!(
            "{UNSUPPORTED}{}. Supported automatic Linux cyber security install requires Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL 9/10, Rocky Linux 9/10, or AlmaLinux 9/10.",
            if id.is_empty() { "unknown" } else { &id }
        ));
    }
    Ok((
        if id == "rhel" || id == "rocky" || id == "almalinux" {
            RepoFamily::Rhel
        } else {
            RepoFamily::Debian
        },
        id,
    ))
}

fn clamp_timeout(value: Option<&Value>) -> u64 {
    value
        .and_then(Value::as_u64)
        .unwrap_or(900_000)
        .clamp(120_000, 1_800_000)
}

pub fn install_plan(family: RepoFamily, collections: &[String]) -> Vec<InstallPlanStep> {
    let security = if family == RepoFamily::Rhel {
        "rhel_security"
    } else {
        "debian_security"
    };
    let mode = if family == RepoFamily::Rhel {
        "iptables"
    } else {
        "nftables"
    };
    let mut plan = vec![
        ("Refresh package metadata", "package_metadata_refresh"),
        ("Install base packages", "install_base_packages"),
        (
            "Add CrowdSec package repository",
            "install_pinned_repository",
        ),
        (
            "Refresh CrowdSec package metadata",
            "package_metadata_refresh",
        ),
        ("Install CrowdSec and firewall bouncer", security),
        ("Enable nftables", "enable nftables.service"),
        ("Configure CrowdSec local API", "configure_local_api"),
        ("Enable CrowdSec", "enable crowdsec.service"),
        (
            "Configure CrowdSec firewall bouncer",
            if mode == "nftables" {
                "configure_bouncer:nftables"
            } else {
                "configure_bouncer:iptables"
            },
        ),
        ("Update CrowdSec Hub", "hub_update"),
    ]
    .into_iter()
    .map(|(label, operation)| InstallPlanStep {
        label: label.into(),
        operation: operation.into(),
    })
    .collect::<Vec<_>>();
    for collection in collections {
        plan.push(InstallPlanStep {
            label: format!("Install CrowdSec collection {collection}"),
            operation: format!("install_collection:{collection}"),
        });
    }
    plan.extend([
        InstallPlanStep {
            label: "Validate CrowdSec configuration".into(),
            operation: "validate_crowdsec".into(),
        },
        InstallPlanStep {
            label: "Restart CrowdSec".into(),
            operation: "restart crowdsec.service".into(),
        },
        InstallPlanStep {
            label: "Restart CrowdSec firewall bouncer".into(),
            operation: "restart crowdsec-firewall-bouncer.service".into(),
        },
    ]);
    plan
}

pub fn evaluate_step(label: &str, code: i32) -> Result<(), String> {
    if code == 0 {
        return Ok(());
    }
    let allowed = matches!(
        label,
        "Refresh package metadata"
            | "Refresh CrowdSec package metadata"
            | "Enable nftables"
            | "Update CrowdSec Hub"
    );
    if allowed {
        Ok(())
    } else {
        Err(format!("{CYBER_COMMAND_FAILED}: {label}"))
    }
}

pub fn stale_bouncer_names(existing: &[&str]) -> Vec<String> {
    existing
        .iter()
        .filter(|name| {
            name.starts_with("mnscloud-firewall-bouncer-") && name.ends_with("-$(date +%s)")
        })
        .map(|name| (*name).to_string())
        .collect()
}

pub fn bouncer_key_decision(
    configured_key_present: bool,
    api_accepted: bool,
    existing_bouncer_names: &[&str],
) -> BouncerKeyDecision {
    if !configured_key_present
        || !api_accepted
        || !stale_bouncer_names(existing_bouncer_names).is_empty()
    {
        BouncerKeyDecision::RemoveAndAdd
    } else {
        BouncerKeyDecision::Reuse
    }
}

pub fn build_status_completion(input: StatusCompletionInput) -> Value {
    json!({
        "hostname": input.hostname,
        "privateIP": input.private_ip,
        "osName": input.os_name,
        "osVersion": input.os_version,
        "kernelVersion": input.kernel_version,
        "firewallBackend": "nftables",
        "firewallStatus": input.firewall_status,
        "crowdsecStatus": input.crowdsec_status,
        "bouncerStatus": input.bouncer_status,
        "protectionStatus": input.protection_status,
        "crowdsecAlerts": input.alerts,
        "crowdsecDecisions": input.decisions,
        "binaries": {
            "nft": input.nft_binary,
            "crowdsec": input.crowdsec_binary,
            "cscli": input.cscli_binary,
            "bouncer": input.bouncer_binary,
        },
    })
}

pub fn nft_is_running(exit_code: Option<i32>) -> bool {
    exit_code == Some(0)
}

pub fn command_text_if_success(exit_code: i32, stdout: &str) -> String {
    if exit_code == 0 {
        stdout.trim().to_string()
    } else {
        String::new()
    }
}

pub fn repository_content_matches(expected: &str, actual: &str) -> bool {
    expected == actual
}

pub fn build_install_completion(
    status: Value,
    os_id: &str,
    timeout_ms: u64,
    bouncer: &str,
    collections: &[String],
    steps: Vec<Value>,
) -> Value {
    let mut output = status
        .as_object()
        .map_or_else(serde_json::Map::new, Clone::clone);
    output.insert("status".into(), json!("success"));
    output.insert("osID".into(), json!(os_id));
    output.insert("timeoutMs".into(), json!(timeout_ms));
    output.insert(
        "installedPackages".into(),
        json!(["nftables", "crowdsec", bouncer]),
    );
    output.insert("installedCollections".into(), json!(collections));
    output.insert("steps".into(), Value::Array(steps));
    Value::Object(output)
}

type HelperResult =
    Result<agent_rust_helper::Response, agent_rust_core::helper_client::HelperClientError>;

async fn run_step(
    progress: &dyn ProgressReporter,
    steps: &mut Vec<Value>,
    label: &str,
    result: HelperResult,
) -> Result<(), HandlerError> {
    progress.report(label, 50, Some(label)).await?;
    let response = result.map_err(|error| HandlerError::Coded {
        code: "CYBER_COMMAND_FAILED".into(),
        message: error.to_string(),
    })?;
    if let Some(ResultValue::CyberSecurityQuery(value)) = response.result {
        steps.push(json!({"label": value.label, "code": value.code, "stdout": value.stdout, "stderr": value.stderr}));
        if let Err(message) = evaluate_step(label, value.code) {
            let detail = if value.stderr.trim().is_empty() {
                value.stdout.trim()
            } else {
                value.stderr.trim()
            };
            return Err(HandlerError::Coded {
                code: CYBER_COMMAND_FAILED.into(),
                message: if detail.is_empty() {
                    message
                } else {
                    format!("{message}: {detail}")
                },
            });
        }
    }
    Ok(())
}

async fn install(
    payload: Value,
    helper: HelperClient,
    progress: Arc<dyn ProgressReporter>,
) -> Result<Value, HandlerError> {
    let (family, os_id) = package_family()?;
    let timeout = clamp_timeout(payload.get("timeoutMs"));
    let collections = payload
        .get("collections")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|item| valid_collection_name(item))
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .filter(|items| !items.is_empty())
        .unwrap_or_else(|| vec!["crowdsecurity/linux".into(), "crowdsecurity/sshd".into()]);
    let mut collections = collections;
    let mut seen = HashSet::new();
    collections.retain(|collection| seen.insert(collection.clone()));
    let base_set = if family == RepoFamily::Rhel {
        FixedPackageSet::RhelBase
    } else {
        FixedPackageSet::DebianBase
    };
    let mut steps = Vec::new();
    run_step(
        progress.as_ref(),
        &mut steps,
        "Refresh package metadata",
        helper
            .call_with_timeout(
                Operation::CyberSecurityPackageMetadataRefresh { family },
                Duration::from_millis(timeout),
            )
            .await,
    )
    .await?;
    run_step(
        progress.as_ref(),
        &mut steps,
        "Install base packages",
        helper
            .call_with_timeout(
                Operation::CyberSecurityPackageInstallFixed {
                    family,
                    package_set: base_set,
                },
                Duration::from_millis(timeout),
            )
            .await,
    )
    .await?;
    run_step(
        progress.as_ref(),
        &mut steps,
        "Add CrowdSec package repository",
        helper
            .call_with_timeout(
                Operation::CyberSecurityRepoKeyInstallPinned { family },
                Duration::from_millis(timeout),
            )
            .await,
    )
    .await?;
    run_step(
        progress.as_ref(),
        &mut steps,
        "Refresh CrowdSec package metadata",
        helper
            .call_with_timeout(
                Operation::CyberSecurityPackageMetadataRefresh { family },
                Duration::from_millis(timeout),
            )
            .await,
    )
    .await?;
    let bouncer = if family == RepoFamily::Rhel {
        "crowdsec-firewall-bouncer-iptables"
    } else {
        "crowdsec-firewall-bouncer-nftables"
    };
    run_step(
        progress.as_ref(),
        &mut steps,
        "Install CrowdSec and firewall bouncer",
        helper
            .call_with_timeout(
                Operation::CyberSecurityPackageInstallFixed {
                    family,
                    package_set: if family == RepoFamily::Rhel {
                        FixedPackageSet::RhelSecurity
                    } else {
                        FixedPackageSet::DebianSecurity
                    },
                },
                Duration::from_millis(timeout),
            )
            .await,
    )
    .await?;
    run_step(
        progress.as_ref(),
        &mut steps,
        "Enable nftables",
        helper
            .call_with_timeout(
                Operation::CyberSecuritySystemdEnableStart {
                    unit: "nftables.service".into(),
                },
                Duration::from_millis(timeout),
            )
            .await,
    )
    .await?;
    run_step(
        progress.as_ref(),
        &mut steps,
        "Configure CrowdSec local API",
        helper
            .call_with_timeout(
                Operation::CyberSecurityConfigureLocalApi,
                Duration::from_millis(timeout),
            )
            .await,
    )
    .await?;
    run_step(
        progress.as_ref(),
        &mut steps,
        "Enable CrowdSec",
        helper
            .call_with_timeout(
                Operation::CyberSecuritySystemdEnableStart {
                    unit: "crowdsec.service".into(),
                },
                Duration::from_millis(timeout),
            )
            .await,
    )
    .await?;
    run_step(
        progress.as_ref(),
        &mut steps,
        "Configure CrowdSec firewall bouncer",
        helper
            .call_with_timeout(
                Operation::CyberSecurityConfigureBouncer {
                    mode: if family == RepoFamily::Rhel {
                        BouncerMode::Iptables
                    } else {
                        BouncerMode::Nftables
                    },
                },
                Duration::from_millis(timeout),
            )
            .await,
    )
    .await?;
    run_step(
        progress.as_ref(),
        &mut steps,
        "Update CrowdSec Hub",
        helper
            .call_with_timeout(
                Operation::CyberSecurityCrowdSecHubUpdate,
                Duration::from_millis(timeout),
            )
            .await,
    )
    .await?;
    for collection in &collections {
        let label = format!("Install CrowdSec collection {collection}");
        run_step(
            progress.as_ref(),
            &mut steps,
            &label,
            helper
                .call_with_timeout(
                    Operation::CyberSecurityCrowdSecInstallCollection {
                        collection: collection.clone(),
                    },
                    Duration::from_millis(timeout),
                )
                .await,
        )
        .await?;
    }
    run_step(
        progress.as_ref(),
        &mut steps,
        "Validate CrowdSec configuration",
        helper
            .call_with_timeout(
                Operation::CyberSecurityCrowdSecValidate,
                Duration::from_millis(timeout),
            )
            .await,
    )
    .await?;
    run_step(
        progress.as_ref(),
        &mut steps,
        "Restart CrowdSec",
        helper
            .call_with_timeout(
                Operation::CyberSecuritySystemdRestartValidate {
                    unit: "crowdsec.service".into(),
                },
                Duration::from_millis(timeout),
            )
            .await,
    )
    .await?;
    run_step(
        progress.as_ref(),
        &mut steps,
        "Restart CrowdSec firewall bouncer",
        helper
            .call_with_timeout(
                Operation::CyberSecuritySystemdRestartValidate {
                    unit: "crowdsec-firewall-bouncer.service".into(),
                },
                Duration::from_millis(timeout),
            )
            .await,
    )
    .await?;
    let status = status(&helper).await?;
    Ok(build_install_completion(
        status,
        &os_id,
        timeout,
        bouncer,
        &collections,
        steps,
    ))
}

pub fn parse_install_timeout(payload: &Value) -> u64 {
    clamp_timeout(payload.get("timeoutMs"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status_fixture() -> StatusCompletionInput {
        StatusCompletionInput {
            hostname: "host.example".into(),
            private_ip: "192.0.2.10".into(),
            os_name: "Debian GNU/Linux".into(),
            os_version: "12".into(),
            kernel_version: "6.1.0".into(),
            firewall_status: "running".into(),
            crowdsec_status: "running".into(),
            bouncer_status: "running".into(),
            protection_status: "protected".into(),
            alerts: vec![json!({"id": 1})],
            decisions: vec![json!({"id": 2})],
            nft_binary: true,
            crowdsec_binary: true,
            cscli_binary: true,
            bouncer_binary: true,
        }
    }

    #[test]
    fn timeout_is_clamped() {
        assert_eq!(parse_install_timeout(&json!({"timeoutMs": 1})), 120_000);
        assert_eq!(
            parse_install_timeout(&json!({"timeoutMs": 9_000_000})),
            1_800_000
        );
    }
    #[test]
    fn protection_matches_deno() {
        assert_eq!(
            protection_status("running", "running", "running", true, true, true),
            "protected"
        );
        assert_eq!(
            protection_status("stopped", "running", "running", true, true, true),
            "partial"
        );
    }
    #[test]
    fn json_lists_are_bounded() {
        assert_eq!(parse_json_list(r#"{"alerts":[{"x":1}]}"#, 200).len(), 1);
    }
    #[test]
    fn collection_names_are_restricted_to_deno_characters() {
        assert!(valid_collection_name("crowdsecurity/linux"));
        assert!(valid_collection_name("../../etc/passwd"));
        assert!(!valid_collection_name("collection;id"));
    }

    #[test]
    fn distribution_gating_matches_deno() {
        for (text, family) in [
            ("ID=debian\nVERSION_ID=12\n", RepoFamily::Debian),
            ("ID=debian\nVERSION_ID=13\n", RepoFamily::Debian),
            ("ID=ubuntu\nVERSION_ID=22.04\n", RepoFamily::Debian),
            ("ID=ubuntu\nVERSION_ID=24.04\n", RepoFamily::Debian),
            ("ID=rhel\nVERSION_ID=9\n", RepoFamily::Rhel),
            ("ID=rocky\nVERSION_ID=10\n", RepoFamily::Rhel),
            ("ID=almalinux\nVERSION_ID=9\n", RepoFamily::Rhel),
        ] {
            assert_eq!(
                package_family_from_os_release(text).map(|value| value.0),
                Ok(family)
            );
        }
        for text in ["ID=centos\nVERSION_ID=7\n", "ID=issabel\nVERSION_ID=4\n"] {
            let error = package_family_from_os_release(text).expect_err("unsupported distro");
            assert!(error.starts_with(UNSUPPORTED));
            assert!(!error.contains("CYBER_COMMAND_FAILED"));
        }
    }

    #[test]
    fn install_plan_is_ordered_and_collection_aware() {
        let plan = install_plan(
            RepoFamily::Debian,
            &["crowdsecurity/linux".into(), "crowdsecurity/sshd".into()],
        );
        let labels = plan
            .iter()
            .map(|step| step.label.as_str())
            .collect::<Vec<_>>();
        assert_eq!(labels[0], "Refresh package metadata");
        assert_eq!(labels[9], "Update CrowdSec Hub");
        assert_eq!(
            labels[10],
            "Install CrowdSec collection crowdsecurity/linux"
        );
        assert_eq!(labels[11], "Install CrowdSec collection crowdsecurity/sshd");
        assert_eq!(labels[12], "Validate CrowdSec configuration");
        assert_eq!(labels[14], "Restart CrowdSec firewall bouncer");
        assert_eq!(plan[8].operation, "configure_bouncer:nftables");
    }

    #[test]
    fn step_evaluation_allows_only_deno_warning_steps() {
        assert!(evaluate_step("Refresh package metadata", 1).is_ok());
        assert!(evaluate_step("Update CrowdSec Hub", 1).is_ok());
        assert_eq!(
            evaluate_step("Install CrowdSec collection x", 1),
            Err("CYBER_COMMAND_FAILED: Install CrowdSec collection x".into())
        );
    }

    #[test]
    fn stale_key_decision_matches_deno_names() {
        let stale = "mnscloud-firewall-bouncer-host-$(date +%s)";
        assert_eq!(
            bouncer_key_decision(true, true, &[stale]),
            BouncerKeyDecision::RemoveAndAdd
        );
        assert_eq!(
            bouncer_key_decision(true, true, &["mnscloud-firewall-bouncer-host-123"]),
            BouncerKeyDecision::Reuse
        );
        assert_eq!(
            bouncer_key_decision(true, false, &[]),
            BouncerKeyDecision::RemoveAndAdd
        );
    }

    #[test]
    fn completion_json_matches_fixtures_exactly() {
        let status = build_status_completion(status_fixture());
        assert_eq!(
            status,
            json!({
                "hostname": "host.example",
                "privateIP": "192.0.2.10",
                "osName": "Debian GNU/Linux",
                "osVersion": "12",
                "kernelVersion": "6.1.0",
                "firewallBackend": "nftables",
                "firewallStatus": "running",
                "crowdsecStatus": "running",
                "bouncerStatus": "running",
                "protectionStatus": "protected",
                "crowdsecAlerts": [{"id": 1}],
                "crowdsecDecisions": [{"id": 2}],
                "binaries": {"nft": true, "crowdsec": true, "cscli": true, "bouncer": true}
            })
        );
        let installed = build_install_completion(
            status,
            "debian",
            900_000,
            "crowdsec-firewall-bouncer-nftables",
            &["crowdsecurity/linux".into()],
            vec![json!({"label": "Refresh package metadata", "code": 0})],
        );
        assert_eq!(installed["status"], json!("success"));
        assert_eq!(installed["timeoutMs"], json!(900_000));
        assert_eq!(
            installed["installedCollections"],
            json!(["crowdsecurity/linux"])
        );
    }

    #[test]
    fn parsing_fixtures_reject_failed_commands_and_bounds_lists() {
        assert!(nft_is_running(Some(0)));
        assert!(!nft_is_running(Some(1)));
        assert_eq!(command_text_if_success(1, "active\n"), "");
        assert_eq!(command_text_if_success(0, "active\n"), "active");
        assert!(parse_json_list(r#"{"alerts":[{"id":1},{"id":2}],"ignored":"x"}"#, 1).len() == 1);
    }

    #[test]
    fn repository_readback_mismatch_is_rejected() {
        assert!(repository_content_matches("repo\n", "repo\n"));
        assert!(!repository_content_matches("repo\n", "repo"));
    }
}
