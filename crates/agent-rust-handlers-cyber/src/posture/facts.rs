use super::parse_sshd_config;
use agent_rust_core::helper_client::HelperClient;
use agent_rust_handlers_base::HandlerError;
use agent_rust_helper::{Operation, ResultValue, SecurityPostureFacts};
use std::{
    collections::{HashMap, HashSet},
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};
use tokio::{
    process::Command,
    time::{timeout, Duration},
};

pub const SYSCTL_KEYS: [&str; 10] = [
    "kernel.randomize_va_space",
    "fs.suid_dumpable",
    "kernel.dmesg_restrict",
    "net.ipv4.ip_forward",
    "net.ipv4.conf.all.accept_redirects",
    "net.ipv4.conf.all.send_redirects",
    "net.ipv4.conf.all.accept_source_route",
    "net.ipv4.conf.all.rp_filter",
    "net.ipv4.tcp_syncookies",
    "net.ipv6.conf.all.accept_redirects",
];
pub const WATCHED_UNITS: [&str; 15] = [
    "chrony",
    "chronyd",
    "systemd-timesyncd",
    "ntp",
    "ntpd",
    "ntpsec",
    "auditd",
    "ufw",
    "firewalld",
    "clamav-freshclam",
    "clamav-daemon",
    "clamd@scan",
    "clamd",
    "clamav-clamonacc",
    "clamonacc",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxFacts {
    pub sshd: Option<HashMap<String, String>>,
    pub passwd: Option<String>,
    pub shadow: Option<SecurityPostureFacts>,
    pub login_defs: Option<String>,
    pub shadow_stat: Option<(u32, u32)>,
    pub passwd_stat: Option<(u32, u32)>,
    pub sysctl: HashMap<String, Option<String>>,
    pub active_units: HashSet<String>,
    pub firewall: Option<String>,
}

pub(crate) fn parse_meminfo_kb(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .find_map(|line| line.split_once(':').filter(|(name, _)| *name == key))
        .and_then(|(_, value)| value.split_whitespace().next())
        .and_then(|value| value.parse().ok())
}

pub(crate) fn parse_sysctl_value(text: &str) -> Option<String> {
    text.lines()
        .next()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

async fn command(program: &Path, args: &[&str]) -> Option<(i32, String, String)> {
    let output = timeout(
        Duration::from_secs(120),
        Command::new(program).args(args).output(),
    )
    .await
    .ok()?
    .ok()?;
    Some((
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into(),
        String::from_utf8_lossy(&output.stderr).into(),
    ))
}

fn executable(name: &str) -> Option<PathBuf> {
    super::super::patch::find_executable_path(name)
}

async fn command_named(name: &str, args: &[&str]) -> Option<(i32, String, String)> {
    let program = executable(name)?;
    command(&program, args).await
}

fn stat(path: &str) -> Option<(u32, u32)> {
    let metadata = fs::symlink_metadata(path).ok()?;
    Some((metadata.permissions().mode() & 0o7777, metadata.uid()))
}

pub async fn collect(helper: &HelperClient) -> Result<LinuxFacts, HandlerError> {
    let passwd = fs::read_to_string("/etc/passwd").ok();
    let login_defs = fs::read_to_string("/etc/login.defs").ok();
    let response = helper
        .call(Operation::CyberSecurityPostureFacts)
        .await
        .map_err(|error| HandlerError::Message(error.to_string()))?;
    let shadow = match response.result {
        Some(ResultValue::SecurityPostureFacts(value)) if value.shadow_readable => Some(value),
        Some(ResultValue::SecurityPostureFacts(_)) => None,
        _ => {
            return Err(HandlerError::Message(
                "helper returned unexpected posture facts".into(),
            ))
        }
    };
    let mut sysctl = HashMap::new();
    for key in SYSCTL_KEYS {
        let path = format!("/proc/sys/{}", key.replace('.', "/"));
        let value = command_named("cat", &[&path])
            .await
            .and_then(|(code, stdout, _)| {
                if code == 0 {
                    parse_sysctl_value(&stdout)
                } else {
                    None
                }
            });
        sysctl.insert(key.into(), value);
    }
    let mut active_units = HashSet::new();
    for unit in WATCHED_UNITS {
        if let Some((code, stdout, _)) = command_named("systemctl", &["is-active", unit]).await {
            if code == 0 && stdout.trim() == "active" {
                active_units.insert(unit.into());
            }
        }
    }
    let firewall = if active_units.contains("ufw") {
        Some("ufw active".into())
    } else if active_units.contains("firewalld") {
        Some("firewalld active".into())
    } else if let Some((code, stdout, _)) = command_named("nft", &["list", "ruleset"]).await {
        if code == 0 && nft_input_sufficient(&stdout) {
            Some("nftables input hook".into())
        } else {
            iptables_firewall().await
        }
    } else if let Some((code, stdout, _)) = command_named("iptables", &["-S", "INPUT"]).await {
        if code == 0 && iptables_input_sufficient(&stdout) {
            Some("iptables INPUT rules".into())
        } else {
            None
        }
    } else {
        None
    };
    let sshd = command_named("sshd", &["-T"])
        .await
        .and_then(|(code, stdout, _)| (code == 0).then(|| parse_sshd_config(&stdout)));
    Ok(LinuxFacts {
        sshd,
        passwd,
        shadow,
        login_defs,
        shadow_stat: stat("/etc/shadow"),
        passwd_stat: stat("/etc/passwd"),
        sysctl,
        active_units,
        firewall,
    })
}

fn nft_input_sufficient(text: &str) -> bool {
    let input = text
        .lines()
        .filter(|line| line.contains("hook input"))
        .count();
    input > 0
        && (text.lines().any(|line| line.contains("policy drop"))
            || text.lines().filter(|line| !line.trim().is_empty()).count() > 1)
}

fn iptables_input_sufficient(text: &str) -> bool {
    let rules = text.lines().filter(|line| line.starts_with('-')).count();
    rules > 0 && (rules > 1 || text.lines().any(|line| line.contains("-P INPUT DROP")))
}

async fn iptables_firewall() -> Option<String> {
    command_named("iptables", &["-S", "INPUT"])
        .await
        .and_then(|(code, stdout, _)| {
            (code == 0 && iptables_input_sufficient(&stdout))
                .then_some("iptables INPUT rules".into())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_meminfo_in_kilobytes() {
        let text = "MemTotal:        4000000 kB\nMemAvailable:    2500000 kB\n";
        assert_eq!(parse_meminfo_kb(text, "MemTotal"), Some(4_000_000));
        assert_eq!(parse_meminfo_kb(text, "MemAvailable"), Some(2_500_000));
        assert_eq!(parse_meminfo_kb(text, "Missing"), None);
    }

    #[test]
    fn parses_sysctl_output_and_rejects_empty_output() {
        assert_eq!(parse_sysctl_value("2\n"), Some("2".into()));
        assert_eq!(parse_sysctl_value("  1  \nextra\n"), Some("1".into()));
        assert_eq!(parse_sysctl_value("\n"), None);
    }

    #[test]
    fn firewall_requires_a_sufficient_input_policy() {
        assert!(!nft_input_sufficient(
            "chain input { type filter hook input priority 0; }"
        ));
        assert!(nft_input_sufficient(
            "table inet filter {\n  chain input {\n    type filter hook input priority filter; policy drop;\n  }\n}"
        ));
        assert!(!iptables_input_sufficient("-P INPUT ACCEPT\n"));
        assert!(iptables_input_sufficient(
            "-P INPUT ACCEPT\n-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n"
        ));
        assert!(iptables_input_sufficient("-P INPUT DROP\n"));
    }
}
