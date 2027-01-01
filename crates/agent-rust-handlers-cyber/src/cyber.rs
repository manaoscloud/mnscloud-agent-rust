use agent_rust_core::helper_client::HelperClient;
use agent_rust_handlers_base::{HandlerError, ProgressReporter};
use agent_rust_helper::{
    BouncerMode, CrowdSecQuery, FixedPackageSet, Operation, RepoFamily, ResultValue,
};
use serde_json::{json, Value};
use std::{collections::HashSet, fs, sync::Arc, time::Duration};
use tokio::process::Command;

pub const STATUS_COMMAND: &str = "cyber.security.status";
pub const INSTALL_COMMAND: &str = "cyber.security.install";
pub const NFTABLES_CAPABILITY: &str = "security.nftables.manage";
pub const CROWDSEC_CAPABILITY: &str = "security.crowdsec.manage";
const UNSUPPORTED: &str = "Unsupported Linux distribution for automatic install: ";

pub async fn execute(
    action: &str,
    payload: Value,
    helper: HelperClient,
    progress: Arc<dyn ProgressReporter>,
) -> Result<Value, HandlerError> {
    match action {
        STATUS_COMMAND => status(helper).await,
        INSTALL_COMMAND => install(payload, helper, progress).await,
        _ => Err(HandlerError::Message(
            "unsupported cyber security command".into(),
        )),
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

async fn status(helper: HelperClient) -> Result<Value, HandlerError> {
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
    } else if nft_code == Some(0) {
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

async fn query_text(helper: &HelperClient, query: CrowdSecQuery) -> String {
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
    let id = release
        .lines()
        .find_map(|line| line.strip_prefix("ID="))
        .unwrap_or("")
        .trim_matches('"')
        .to_ascii_lowercase();
    let version = release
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
        return Err(HandlerError::Coded { code: "CYBER_COMMAND_FAILED".into(), message: format!("{UNSUPPORTED}{}. Supported automatic Linux cyber security install requires Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL 9/10, Rocky Linux 9/10, or AlmaLinux 9/10.", if id.is_empty() { "unknown" } else { &id }) });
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
        let allow_failure = matches!(
            label,
            "Refresh package metadata"
                | "Refresh CrowdSec package metadata"
                | "Enable nftables"
                | "Update CrowdSec Hub"
        );
        if value.code != 0 && !allow_failure {
            let detail = if value.stderr.trim().is_empty() {
                value.stdout.trim()
            } else {
                value.stderr.trim()
            };
            return Err(HandlerError::Coded {
                code: "CYBER_COMMAND_FAILED".into(),
                message: format!("{label} failed: {detail}"),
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
    let status = status(helper).await?;
    let mut output = status.as_object().cloned().unwrap_or_default();
    output.insert("status".into(), json!("success"));
    output.insert("osID".into(), json!(os_id));
    output.insert("timeoutMs".into(), json!(timeout));
    output.insert(
        "installedPackages".into(),
        json!(["nftables", "crowdsec", bouncer]),
    );
    output.insert("installedCollections".into(), json!(collections));
    output.insert("steps".into(), Value::Array(steps));
    Ok(Value::Object(output))
}

pub fn parse_install_timeout(payload: &Value) -> u64 {
    clamp_timeout(payload.get("timeoutMs"))
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
