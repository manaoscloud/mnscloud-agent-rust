use super::{
    facts::LinuxFacts,
    state::{ClamState, StoredThreat},
    AntivirusState, Threat, CLAMAV_MIN_AVAILABLE_MEMORY_KB, CLAMAV_MIN_TOTAL_MEMORY_KB,
    MAX_THREATS,
};
use agent_rust_core::helper_client::HelperClient;
use agent_rust_handlers_base::HandlerError;
use agent_rust_helper::{CyberSecurityAntivirusAction, Operation, ResultValue};
use sha2::{Digest, Sha256};
use std::{
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{process::Command, time::timeout};

const CLAM_SCAN_COMMANDS: [&str; 2] = ["clamscan", "clamdscan"];

fn executable(name: &str) -> Option<PathBuf> {
    super::super::patch::find_executable_path(name)
}

#[derive(Debug)]
pub struct ActionStep {
    pub outcome: String,
    pub message: String,
    pub infected: Option<usize>,
}

pub fn parse_clam_version(text: &str) -> (Option<String>, Option<String>) {
    let Some(value) = text.trim().strip_prefix("ClamAV ") else {
        return (None, None);
    };
    let mut parts = value.splitn(3, '/');
    let engine = parts
        .next()
        .filter(|item| !item.is_empty() && !item.contains(char::is_whitespace));
    let signature = parts
        .next()
        .filter(|item| !item.is_empty() && item.chars().all(|c| c.is_ascii_digit()));
    (engine.map(str::to_string), signature.map(str::to_string))
}
pub fn parse_clam_findings(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            let (path, name) = line.rsplit_once(": ")?;
            let name = name.strip_suffix(" FOUND")?;
            (!path.is_empty() && !name.is_empty()).then(|| (path.to_string(), name.to_string()))
        })
        .take(MAX_THREATS)
        .collect()
}
pub fn threat_key(engine: &str, name: &str, path: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(format!("{engine}|{name}|{path}"));
    digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn now_at(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = seconds.div_euclid(86_400);
    let day_seconds = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_date(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.000Z",
        day_seconds / 3600,
        (day_seconds / 60) % 60,
        day_seconds % 60
    )
}

fn civil_date(days_since_epoch: i64) -> (i64, i64, i64) {
    let z = days_since_epoch + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    (year + i64::from(month <= 2), month, day)
}
pub(crate) fn memory_ok_from_text(text: &str, require_available: bool) -> bool {
    let total = super::facts::parse_meminfo_kb(text, "MemTotal").unwrap_or(0);
    let available = super::facts::parse_meminfo_kb(text, "MemAvailable").unwrap_or(0);
    total >= CLAMAV_MIN_TOTAL_MEMORY_KB
        && (!require_available || available >= CLAMAV_MIN_AVAILABLE_MEMORY_KB)
}
fn memory_ok(require_available: bool) -> bool {
    std::fs::read_to_string("/proc/meminfo")
        .map(|text| memory_ok_from_text(&text, require_available))
        .unwrap_or(false)
}

fn memory_failure_step(memory_is_sufficient: bool) -> Option<ActionStep> {
    (!memory_is_sufficient).then_some(ActionStep {
        outcome: "failed".into(),
        message: "Insufficient memory for ClamAV".into(),
        infected: None,
    })
}
fn installed() -> bool {
    CLAM_SCAN_COMMANDS
        .iter()
        .any(|name| executable(name).is_some())
}

pub async fn collect_state(
    _helper: &HelperClient,
    facts: &LinuxFacts,
    state: &ClamState,
) -> (AntivirusState, Vec<Threat>) {
    let installed = installed();
    let service_running = u8::from(
        installed
            && (facts.active_units.contains("clamav-freshclam")
                || process_running("freshclam").await),
    );
    let realtime = u8::from(
        installed
            && (facts.active_units.contains("clamav-clamonacc")
                || facts.active_units.contains("clamonacc")
                || process_running("clamonacc").await),
    );
    let version = version_output().await;
    let (engine_version, signature_version) = parse_clam_version(&version);
    let state_value = AntivirusState {
        engine: if installed {
            "clamav".into()
        } else {
            "none".into()
        },
        installed: u8::from(installed),
        service_running,
        realtime: installed.then_some(realtime),
        mode: installed.then_some(
            if facts.active_units.contains("clamav-daemon")
                || facts.active_units.contains("clamd@scan")
                || facts.active_units.contains("clamd")
            {
                "clamd".into()
            } else {
                "on-demand".into()
            },
        ),
        engine_version,
        signature_version,
        signature_updated_at: parse_signature_updated_at(&version),
        quick_scan_at: state.quick_scan_at.clone(),
        full_scan_at: state.full_scan_at.clone(),
        installable: u8::from(
            !installed
                && memory_ok(false)
                && super::super::patch::linux_package_manager().is_some(),
        ),
        note: (!installed).then_some("ClamAV is not installed".into()),
    };
    (state_value, super::state::restore_threats(state))
}

fn parse_signature_updated_at(text: &str) -> Option<String> {
    let date = text.trim().splitn(3, '/').nth(2)?.trim();
    if date.is_empty() {
        return None;
    }
    // ClamAV emits an English `ctime` date. Keep the strict format and UTC conversion
    // equivalent to Date.toISOString for the supported output.
    let parts: Vec<&str> = date.split_whitespace().collect();
    if parts.len() != 5 {
        return None;
    }
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|item| *item == parts[1])? as i64
        + 1;
    let day = parts[2].parse::<i64>().ok()?;
    let time: Vec<i64> = parts[3]
        .split(':')
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    let year = parts[4].parse::<i64>().ok()?;
    if !(1970..=9999).contains(&year)
        || !(1..=days_in_month(year, month)).contains(&day)
        || time.len() != 3
        || !(0..=23).contains(&time[0])
        || !(0..=59).contains(&time[1])
        || !(0..=59).contains(&time[2])
    {
        return None;
    }
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.000Z",
        time[0], time[1], time[2]
    ))
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

async fn process_running(name: &str) -> bool {
    let Some(pgrep) = executable("pgrep") else {
        return false;
    };
    Command::new(pgrep)
        .args(["-x", name])
        .output()
        .await
        .map(|output| output.status.success())
        .unwrap_or(false)
}

async fn version_output() -> String {
    for name in CLAM_SCAN_COMMANDS {
        let Some(path) = executable(name) else {
            continue;
        };
        let Ok(result) = timeout(
            Duration::from_secs(10),
            Command::new(path).arg("--version").output(),
        )
        .await
        else {
            continue;
        };
        let Ok(output) = result else { continue };
        if output.status.success() {
            return String::from_utf8_lossy(&output.stdout).into();
        }
    }
    String::new()
}

async fn invoke(
    helper: &HelperClient,
    action: CyberSecurityAntivirusAction,
) -> Result<(i32, String, String), HandlerError> {
    let timeout_seconds = match action {
        CyberSecurityAntivirusAction::FullScan => 160 * 60 + 60,
        _ => 30 * 60,
    };
    let response = helper
        .call_with_timeout(
            Operation::CyberSecurityAntivirus {
                action,
                backend: super::super::patch::linux_package_manager()
                    .unwrap_or("unsupported")
                    .into(),
            },
            Duration::from_secs(timeout_seconds),
        )
        .await
        .map_err(|error| HandlerError::Message(error.to_string()))?;
    match response.result {
        Some(ResultValue::CyberSecurityAntivirus(step)) => {
            Ok((step.code, step.stdout, step.stderr))
        }
        _ => Err(HandlerError::Message(
            "helper returned unexpected antivirus result".into(),
        )),
    }
}

pub async fn run_action(
    helper: &HelperClient,
    action: CyberSecurityAntivirusAction,
    state: &mut ClamState,
) -> Result<ActionStep, HandlerError> {
    if matches!(action, CyberSecurityAntivirusAction::Install) && installed() {
        return Ok(ActionStep {
            outcome: "success".into(),
            message: "ClamAV is already installed".into(),
            infected: None,
        });
    }
    let daemon_active = if matches!(
        action,
        CyberSecurityAntivirusAction::QuickScan | CyberSecurityAntivirusAction::FullScan
    ) {
        daemon_running().await
    } else {
        false
    };
    let needs_available = matches!(
        action,
        CyberSecurityAntivirusAction::QuickScan | CyberSecurityAntivirusAction::FullScan
    ) && !daemon_active;
    if let Some(step) =
        memory_failure_step(if matches!(action, CyberSecurityAntivirusAction::Install) {
            memory_ok(false)
        } else if needs_available {
            memory_ok(true)
        } else {
            true
        })
    {
        return Ok(step);
    }
    let (code, stdout, stderr) = invoke(helper, action).await?;
    Ok(run_action_with_response(
        action,
        state,
        code,
        &stdout,
        &stderr,
        SystemTime::now(),
    ))
}

async fn daemon_running() -> bool {
    let Some(systemctl) = executable("systemctl") else {
        return false;
    };
    for unit in ["clamav-daemon", "clamd@scan", "clamd"] {
        let Ok(output) = Command::new(&systemctl)
            .args(["is-active", unit])
            .output()
            .await
        else {
            continue;
        };
        if output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "active" {
            return true;
        }
    }
    false
}

pub(crate) fn run_action_with_response(
    action: CyberSecurityAntivirusAction,
    state: &mut ClamState,
    code: i32,
    stdout: &str,
    stderr: &str,
    clock: SystemTime,
) -> ActionStep {
    let findings = parse_clam_findings(stdout);
    let is_scan = matches!(
        action,
        CyberSecurityAntivirusAction::QuickScan | CyberSecurityAntivirusAction::FullScan
    );
    let failed_empty_scan =
        is_scan && code != 0 && code != 1 && findings.is_empty() && stdout.trim().is_empty();
    if failed_empty_scan {
        return ActionStep {
            outcome: "failed".into(),
            message: if stderr.trim().is_empty() {
                format!("ClamAV scan failed (exit {code})")
            } else {
                format!("ClamAV scan failed: {stderr}")
            },
            infected: Some(0),
        };
    }
    if is_scan {
        let timestamp = now_at(clock);
        let is_full = matches!(action, CyberSecurityAntivirusAction::FullScan);
        if is_full {
            state.full_scan_at = Some(timestamp.clone())
        } else {
            state.quick_scan_at = Some(timestamp.clone())
        }
        let detected: Vec<StoredThreat> = findings
            .iter()
            .map(|(path, name)| StoredThreat {
                name: name.clone(),
                path: path.clone(),
                detected_at: state
                    .threats
                    .iter()
                    .find(|old| old.path == *path && old.name == *name)
                    .map(|old| old.detected_at.clone())
                    .unwrap_or_else(|| timestamp.clone()),
            })
            .collect();
        if is_full {
            state.threats = detected
        } else {
            state.threats.retain(|item| {
                ![
                    "/tmp",
                    "/var/tmp",
                    "/dev/shm",
                    "/home",
                    "/root",
                    "/var/www",
                    "/srv",
                    "/usr/local/bin",
                ]
                .iter()
                .any(|root| item.path == *root || item.path.starts_with(&format!("{root}/")))
            });
            state.threats.extend(detected);
        }
        state.threats.truncate(MAX_THREATS);
    }
    let outcome = if code == 0 || code == 1 {
        "success"
    } else if !findings.is_empty() || !stdout.trim().is_empty() || !stderr.trim().is_empty() {
        "partial"
    } else {
        "failed"
    };
    let message = if !findings.is_empty() {
        format!("{} infected file(s) found", findings.len())
    } else if code == 1 {
        "Signatures already up to date".into()
    } else if stderr.trim().is_empty() {
        "No threats found".into()
    } else {
        stderr.to_string()
    };
    ActionStep {
        outcome: outcome.into(),
        message,
        infected: matches!(
            action,
            CyberSecurityAntivirusAction::QuickScan | CyberSecurityAntivirusAction::FullScan
        )
        .then_some(findings.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn clock() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_794_312_000)
    }

    #[test]
    fn parses_versions_and_strict_found_lines_with_two_hundred_limit() {
        assert_eq!(CLAM_SCAN_COMMANDS[0], "clamscan");
        assert_eq!(
            parse_clam_version("ClamAV 1.0.7/27450/Sat Nov  9 08:21:26 2026\n"),
            (Some("1.0.7".into()), Some("27450".into()))
        );
        assert_eq!(
            parse_signature_updated_at("ClamAV 1.0.7/27500/Tue Dec 30 09:31:22 2025\n"),
            Some("2025-12-30T09:31:22.000Z".into())
        );
        for invalid in [
            "ClamAV 1.0.7/27500/Tue Feb 29 09:31:22 2025",
            "ClamAV 1.0.7/27500/Tue Apr 31 09:31:22 2025",
            "ClamAV 1.0.7/27500/Tue Dec 30 24:00:00 2025",
            "ClamAV 1.0.7/27500/Tue Dec 30 23:60:00 2025",
            "ClamAV 1.0.7/27500/Tue Dec 30 23:59:60 2025",
            "ClamAV 1.0.7/27500/Tue Dec 30 23:59:59 1969",
        ] {
            assert_eq!(parse_signature_updated_at(invalid), None);
        }
        assert_eq!(
            parse_signature_updated_at("ClamAV 1.0.7/27500/Thu Feb 29 23:59:59 2024"),
            Some("2024-02-29T23:59:59.000Z".into())
        );
        assert_eq!(
            parse_clam_version("ClamAV 1.0.7"),
            (Some("1.0.7".into()), None)
        );
        assert_eq!(parse_clam_findings("/home/u/eicar.txt: Win.Test.EICAR_HDB-1 FOUND\n/tmp/ok: OK\n/tmp/not-found: X FOUND extra\n"), vec![("/home/u/eicar.txt".into(), "Win.Test.EICAR_HDB-1".into())]);
        let many = (0..205)
            .map(|index| format!("/tmp/{index}: Test FOUND\n"))
            .collect::<String>();
        assert_eq!(parse_clam_findings(&many).len(), MAX_THREATS);
    }

    #[test]
    fn memory_gate_accepts_large_hosts_and_rejects_low_available_memory() {
        assert!(memory_ok_from_text(
            "MemTotal: 4000000 kB\nMemAvailable: 2500000 kB\n",
            true
        ));
        assert!(!memory_ok_from_text(
            "MemTotal: 2000000 kB\nMemAvailable: 300000 kB\n",
            true
        ));
        assert_eq!(
            memory_failure_step(false).expect("memory gate").outcome,
            "failed"
        );
        assert!(memory_failure_step(true).is_none());
    }

    #[test]
    fn scan_exit_codes_distinguish_success_partial_and_failed() {
        let mut state = ClamState::default();
        assert_eq!(
            run_action_with_response(
                CyberSecurityAntivirusAction::QuickScan,
                &mut state,
                0,
                "",
                "",
                clock()
            )
            .outcome,
            "success"
        );
        assert_eq!(
            run_action_with_response(
                CyberSecurityAntivirusAction::QuickScan,
                &mut state,
                1,
                "/tmp/eicar: Test FOUND\n",
                "",
                clock()
            )
            .outcome,
            "success"
        );
        assert_eq!(
            run_action_with_response(
                CyberSecurityAntivirusAction::QuickScan,
                &mut state,
                2,
                "warning\n",
                "",
                clock()
            )
            .outcome,
            "partial"
        );
        assert_eq!(
            run_action_with_response(
                CyberSecurityAntivirusAction::QuickScan,
                &mut state,
                2,
                "",
                "",
                clock()
            )
            .outcome,
            "failed"
        );
    }

    #[test]
    fn scans_persist_detected_at_and_preserve_out_of_scope_threats() {
        let mut state = ClamState {
            threats: vec![
                StoredThreat {
                    name: "Elsewhere".into(),
                    path: "/opt/app/x".into(),
                    detected_at: "old".into(),
                },
                StoredThreat {
                    name: "Old".into(),
                    path: "/home/u/old.bin".into(),
                    detected_at: "old".into(),
                },
            ],
            ..ClamState::default()
        };
        let result = run_action_with_response(
            CyberSecurityAntivirusAction::QuickScan,
            &mut state,
            1,
            "/home/u/eicar: Test FOUND\n",
            "",
            clock(),
        );
        assert_eq!(result.infected, Some(1));
        assert_eq!(
            state
                .threats
                .iter()
                .map(|item| item.name.as_str())
                .collect::<Vec<_>>(),
            vec!["Elsewhere", "Test"]
        );
        assert!(state.threats[1].detected_at.ends_with(".000Z"));
        let full = run_action_with_response(
            CyberSecurityAntivirusAction::FullScan,
            &mut state,
            0,
            "",
            "",
            clock(),
        );
        assert_eq!(full.infected, Some(0));
        assert!(state.threats.is_empty());
    }

    #[test]
    fn install_and_update_have_no_infected_count() {
        let mut state = ClamState::default();
        for action in [
            CyberSecurityAntivirusAction::Install,
            CyberSecurityAntivirusAction::Update,
        ] {
            assert_eq!(
                run_action_with_response(action, &mut state, 0, "", "", clock()).infected,
                None
            );
        }
    }

    #[test]
    fn failed_empty_scan_does_not_change_state() {
        let mut state = ClamState {
            quick_scan_at: Some("old".into()),
            threats: vec![StoredThreat {
                name: "old".into(),
                path: "/tmp/old".into(),
                detected_at: "when".into(),
            }],
            ..ClamState::default()
        };
        let before = state.clone();
        let result = run_action_with_response(
            CyberSecurityAntivirusAction::QuickScan,
            &mut state,
            2,
            "",
            "",
            clock(),
        );
        assert_eq!(result.outcome, "failed");
        assert_eq!(state, before);
    }
}
