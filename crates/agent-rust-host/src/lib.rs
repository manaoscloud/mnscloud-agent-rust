//! Best-effort Linux host observations for the Agent heartbeat.
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, io, path::Path};

pub const OS_RELEASE_PATH: &str = "/etc/os-release";
pub const KERNEL_RELEASE_PATH: &str = "/proc/sys/kernel/osrelease";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsRelease {
    pub id: Option<String>,
    pub version_id: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LibcKind {
    Glibc,
    Musl,
    Unknown,
}

pub fn parse_os_release(input: &str) -> OsRelease {
    let get = |name: &str| {
        input.lines().find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key.trim() == name).then(|| value.trim().trim_matches('"').to_string())
        })
    };
    OsRelease {
        id: get("ID"),
        version_id: get("VERSION_ID"),
    }
}
pub fn kernel_release_from(path: impl AsRef<Path>) -> io::Result<String> {
    fs::read_to_string(path).map(|v| v.trim().to_string())
}
pub fn kernel_release() -> io::Result<String> {
    kernel_release_from(KERNEL_RELEASE_PATH)
}
pub fn os_release() -> io::Result<OsRelease> {
    fs::read_to_string(OS_RELEASE_PATH).map(|v| parse_os_release(&v))
}
pub fn detect_libc() -> (LibcKind, Option<String>) {
    #[cfg(target_env = "musl")]
    {
        return (LibcKind::Musl, None);
    }
    #[cfg(target_env = "gnu")]
    {
        return (LibcKind::Glibc, None);
    }
    #[allow(unreachable_code)]
    (LibcKind::Unknown, None)
}
pub fn parse_libc_version(output: &str) -> (LibcKind, Option<String>) {
    let lower = output.to_ascii_lowercase();
    let kind = if lower.contains("musl") {
        LibcKind::Musl
    } else if lower.contains("glibc") || lower.contains("gnu libc") {
        LibcKind::Glibc
    } else {
        LibcKind::Unknown
    };
    let version = output
        .split_whitespace()
        .find(|v| v.contains('.') && v.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .map(str::to_owned);
    (kind, version)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ResourceSample {
    pub kind: String,
    pub name: String,
    pub values: BTreeMap<String, f64>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct HostService {
    pub name: String,
    pub display_name: String,
    pub start_type: String,
    pub state: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TopProcess {
    pub pid: u32,
    pub name: String,
    pub cpu_percent: Option<f64>,
    pub memory_bytes: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct HostMetrics {
    pub v: u8,
    pub observed_at: String,
    pub boot_time: String,
    pub uptime_seconds: u64,
    pub cpu: CpuMetrics,
    pub memory: MemoryMetrics,
    pub volumes: Vec<Volume>,
    pub physical_disks: Vec<serde_json::Value>,
    pub nics: Vec<serde_json::Value>,
    pub services: Vec<HostService>,
    pub top_processes: Vec<TopProcess>,
    #[serde(skip)]
    pub resources: Vec<ResourceSample>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CpuMetrics {
    pub usage_percent: Option<f64>,
    pub queue_length: Option<f64>,
    pub cores: Vec<serde_json::Value>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct MemoryMetrics {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub pagefile_total_bytes: Option<u64>,
    pub pagefile_used_bytes: Option<u64>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Volume {
    pub name: String,
    pub label: Option<String>,
    pub file_system: Option<String>,
    pub total_bytes: u64,
    pub free_bytes: u64,
}

pub fn parse_network_counters(text: &str) -> Vec<ResourceSample> {
    text.lines()
        .filter_map(|line| {
            let (name, rest) = line.trim().split_once(':')?;
            if name == "lo" {
                return None;
            }
            let fields: Vec<u64> = rest
                .split_whitespace()
                .filter_map(|v| v.parse().ok())
                .collect();
            if fields.len() < 16 {
                return None;
            }
            let mut values = BTreeMap::new();
            values.insert("rx_bytes".into(), fields[0] as f64);
            values.insert("tx_bytes".into(), fields[8] as f64);
            values.insert("rx_packets".into(), fields[1] as f64);
            values.insert("tx_packets".into(), fields[9] as f64);
            Some(ResourceSample {
                kind: "network".into(),
                name: name.into(),
                values,
            })
        })
        .take(32)
        .collect()
}
pub fn parse_private_addresses(text: &str) -> Vec<String> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return vec![];
    };
    let mut out = Vec::new();
    for link in value.as_array().into_iter().flatten() {
        for e in link
            .get("addr_info")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            let Some(address) = e
                .get("local")
                .and_then(|v| v.as_str())
                .map(str::to_ascii_lowercase)
            else {
                continue;
            };
            if is_private(&address) && !out.contains(&address) {
                out.push(address);
            }
            if out.len() == 16 {
                return out;
            }
        }
    }
    out
}
pub fn parse_public_ipv6_addresses(text: &str) -> Vec<String> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return vec![];
    };
    let mut out = Vec::new();
    for link in value.as_array().into_iter().flatten() {
        for e in link
            .get("addr_info")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            let Some(a) = e
                .get("local")
                .and_then(|v| v.as_str())
                .map(str::to_ascii_lowercase)
            else {
                continue;
            };
            if e.get("family").and_then(|v| v.as_str()) == Some("inet6")
                && e.get("scope").and_then(|v| v.as_str()) == Some("global")
                && e.get("temporary") != Some(&serde_json::Value::Bool(true))
                && e.get("deprecated") != Some(&serde_json::Value::Bool(true))
                && (a.starts_with('2') || a.starts_with('3'))
                && !out.contains(&a)
            {
                out.push(a);
            }
            if out.len() == 8 {
                return out;
            }
        }
    }
    out
}
fn is_private(a: &str) -> bool {
    let parts: Vec<u8> = a.split('.').filter_map(|v| v.parse().ok()).collect();
    if parts.len() == 4 {
        return parts[0] == 10
            || (parts[0] == 172 && (16..=31).contains(&parts[1]))
            || (parts[0] == 192 && parts[1] == 168)
            || (parts[0] == 100 && (64..=127).contains(&parts[1]));
    }
    a.starts_with("fc") || a.starts_with("fd")
}

pub fn collect() -> HostMetrics {
    let uptime_seconds = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|v| v.split_whitespace().next()?.parse::<f64>().ok())
        .unwrap_or(0.0) as u64;
    let mut total = 0;
    let mut available = 0;
    if let Ok(mem) = fs::read_to_string("/proc/meminfo") {
        for line in mem.lines() {
            let mut p = line.split_whitespace();
            match p.next() {
                Some("MemTotal:") => {
                    total = p.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0) * 1024
                }
                Some("MemAvailable:") => {
                    available = p.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0) * 1024
                }
                _ => {}
            }
        }
    }
    let now = "1970-01-01T00:00:00Z".to_string();
    HostMetrics {
        v: 1,
        observed_at: now.clone(),
        boot_time: now,
        uptime_seconds,
        cpu: CpuMetrics {
            usage_percent: None,
            queue_length: fs::read_to_string("/proc/loadavg")
                .ok()
                .and_then(|v| v.split_whitespace().next()?.parse().ok()),
            cores: vec![],
        },
        memory: MemoryMetrics {
            total_bytes: total,
            available_bytes: available,
            pagefile_total_bytes: None,
            pagefile_used_bytes: None,
        },
        volumes: vec![],
        physical_disks: vec![],
        nics: vec![],
        services: vec![],
        top_processes: vec![],
        resources: parse_network_counters(&fs::read_to_string("/proc/net/dev").unwrap_or_default()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixture_os_release() {
        let o = parse_os_release("NAME=Debian\nID=debian\nVERSION_ID=\"13\"\n");
        assert_eq!(o.id.as_deref(), Some("debian"));
        assert_eq!(o.version_id.as_deref(), Some("13"));
    }
    #[test]
    fn network_and_addresses_match_deno_fixtures() {
        assert_eq!(
            parse_network_counters("eth0: 100 10 0 0 0 0 0 0 100 20 0 0 0 0 0 0").len(),
            1
        );
        let x = r#"[{"addr_info":[{"local":"172.31.1.2"},{"local":"203.0.113.1"},{"local":"fd00::1"}]}]"#;
        assert_eq!(parse_private_addresses(x), vec!["172.31.1.2", "fd00::1"]);
    }
}
