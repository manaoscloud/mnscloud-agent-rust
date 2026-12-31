//! Bounded, best-effort Linux host observations for the Agent heartbeat.
use nix::sys::statvfs::statvfs;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    fs, io,
    path::Path,
    sync::{Mutex, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};

pub const OS_RELEASE_PATH: &str = "/etc/os-release";
pub const KERNEL_RELEASE_PATH: &str = "/proc/sys/kernel/osrelease";

pub fn hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .map(|value| value.trim().to_owned())
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "mnscloud-agent-rust".into())
}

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

pub fn load_average() -> [f64; 3] {
    let values = fs::read_to_string("/proc/loadavg")
        .ok()
        .map(|value| {
            value
                .split_whitespace()
                .take(3)
                .filter_map(|part| part.parse::<f64>().ok())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    [
        values.first().copied().unwrap_or(0.0),
        values.get(1).copied().unwrap_or(0.0),
        values.get(2).copied().unwrap_or(0.0),
    ]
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
pub struct HostSnapshot {
    pub observed_at: String,
    pub boot_time: Option<String>,
    pub services: Vec<HostService>,
    pub top_processes: Vec<TopProcess>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct HostMetrics {
    pub observed_at: String,
    pub cpu_usage_percent: Option<f64>,
    pub memory_total_bytes: u64,
    pub memory_available_bytes: u64,
    pub disk_total_bytes: u64,
    pub disk_available_bytes: u64,
    pub resources: Vec<ResourceSample>,
    pub host_snapshot: HostSnapshot,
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

#[derive(Default)]
pub struct CounterSample {
    at_ms: u64,
    values: [u64; 8],
    identity: Option<u64>,
}
#[derive(Default)]
struct CollectorState {
    cpu: Option<(u64, u64)>,
    network: HashMap<String, CounterSample>,
}
static STATE: OnceLock<Mutex<CollectorState>> = OnceLock::new();

pub fn parse_linux_cpu(value: &str) -> Option<(u64, u64)> {
    let fields: Vec<u64> = value
        .lines()
        .next()?
        .split_whitespace()
        .skip(1)
        .take(8)
        .filter_map(|v| v.parse().ok())
        .collect();
    if fields.len() < 4 {
        return None;
    }
    Some((
        fields.iter().sum(),
        fields[3].saturating_add(*fields.get(4).unwrap_or(&0)),
    ))
}
pub fn cpu_usage(current: (u64, u64), previous: Option<(u64, u64)>) -> Option<f64> {
    let old = previous?;
    let total = current.0.checked_sub(old.0)?;
    let idle = current.1.checked_sub(old.1)?;
    (total > 0).then(|| (100.0 * (1.0 - idle as f64 / total as f64)).clamp(0.0, 100.0))
}
pub fn parse_network_links(text: &str) -> HashMap<String, (u64, Option<f64>)> {
    let mut result = HashMap::new();
    let Ok(rows) = serde_json::from_str::<Vec<serde_json::Value>>(text) else {
        return result;
    };
    for row in rows.into_iter().take(128) {
        let Some(name) = row.get("ifname").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(index) = row.get("ifindex").and_then(|v| v.as_u64()) else {
            continue;
        };
        let up = match row.get("operstate").and_then(|v| v.as_str()) {
            Some("UP") => Some(1.0),
            Some("DOWN" | "LOWERLAYERDOWN" | "NOTPRESENT" | "DORMANT") => Some(0.0),
            _ => None,
        };
        result.insert(name.to_owned(), (index, up));
    }
    result
}

pub fn parse_network_counters_at(
    text: &str,
    at_ms: u64,
    cache: &mut HashMap<String, CounterSample>,
    links: &HashMap<String, (u64, Option<f64>)>,
) -> Vec<ResourceSample> {
    let mut found = std::collections::HashSet::new();
    let mut result = Vec::new();
    for line in text.lines() {
        let Some((name, rest)) = line.trim().split_once(':') else {
            continue;
        };
        if name == "lo" || result.len() >= 32 {
            continue;
        }
        let fields: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|v| v.parse().ok())
            .collect();
        if fields.len() < 16 {
            continue;
        }
        let values = [
            fields[0], fields[8], fields[1], fields[9], fields[2], fields[10], fields[3],
            fields[11],
        ];
        found.insert(name.to_owned());
        let link = links.get(name);
        let old = cache.insert(
            name.to_owned(),
            CounterSample {
                at_ms,
                values,
                identity: link.map(|v| v.0),
            },
        );
        let mut metrics = BTreeMap::new();
        if let Some((_, Some(up))) = link {
            metrics.insert("link_up".into(), *up);
        }
        if let Some(old) = old {
            let elapsed = at_ms.saturating_sub(old.at_ms) as f64 / 1000.0;
            if (1.0..=300.0).contains(&elapsed)
                && old.identity == link.map(|v| v.0)
                && values.iter().zip(old.values).all(|(a, b)| *a >= b)
            {
                let keys = [
                    "rx_bps",
                    "tx_bps",
                    "rx_pps",
                    "tx_pps",
                    "rx_errors_ps",
                    "tx_errors_ps",
                    "rx_drops_ps",
                    "tx_drops_ps",
                ];
                for (i, key) in keys.iter().enumerate() {
                    metrics.insert(
                        (*key).into(),
                        (values[i] - old.values[i]) as f64 / elapsed
                            * if i < 2 { 8.0 } else { 1.0 },
                    );
                }
            }
        }
        result.push(ResourceSample {
            kind: "network".into(),
            name: name.into(),
            values: metrics,
        });
    }
    cache.retain(|name, _| found.contains(name));
    result
}
pub fn parse_network_counters(text: &str) -> Vec<ResourceSample> {
    let mut cache = HashMap::new();
    parse_network_counters_at(text, 0, &mut cache, &HashMap::new())
}
pub fn parse_filesystems(text: &str) -> Vec<ResourceSample> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 6 {
                return None;
            }
            let total = fields[1].parse::<u64>().ok()?.checked_mul(1024)?;
            let available = fields[3].parse::<u64>().ok()?.checked_mul(1024)?;
            let name = line
                .split_whitespace()
                .skip(5)
                .collect::<Vec<_>>()
                .join(" ");
            (name.starts_with('/') && name.len() <= 190 && total > 0 && available <= total).then(
                || ResourceSample {
                    kind: "filesystem".into(),
                    name,
                    values: BTreeMap::from([
                        ("total_bytes".into(), total as f64),
                        ("available_bytes".into(), available as f64),
                        (
                            "usage_percent".into(),
                            100.0 * (total - available) as f64 / total as f64,
                        ),
                    ]),
                },
            )
        })
        .take(32)
        .collect()
}

pub fn parse_private_addresses(text: &str) -> Vec<String> {
    parse_addresses(text, false)
}
pub fn parse_public_ipv6_addresses(text: &str) -> Vec<String> {
    parse_addresses(text, true)
}
fn parse_addresses(text: &str, public_v6: bool) -> Vec<String> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return vec![];
    };
    let mut out = Vec::new();
    for entry in value.as_array().into_iter().flatten().flat_map(|v| {
        v.get("addr_info")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
    }) {
        let Some(address) = entry
            .get("local")
            .and_then(|v| v.as_str())
            .map(str::to_ascii_lowercase)
        else {
            continue;
        };
        let allowed = if public_v6 {
            entry.get("family").and_then(|v| v.as_str()) == Some("inet6")
                && entry.get("scope").and_then(|v| v.as_str()) == Some("global")
                && entry.get("temporary") != Some(&serde_json::Value::Bool(true))
                && entry.get("deprecated") != Some(&serde_json::Value::Bool(true))
                && (address.starts_with('2') || address.starts_with('3'))
        } else {
            is_private(&address)
        };
        if allowed && !out.contains(&address) {
            out.push(address);
        }
        if out.len() == if public_v6 { 8 } else { 16 } {
            return out;
        }
    }
    out
}
fn is_private(address: &str) -> bool {
    let p: Vec<u8> = address.split('.').filter_map(|v| v.parse().ok()).collect();
    (p.len() == 4
        && (p[0] == 10
            || (p[0] == 172 && (16..=31).contains(&p[1]))
            || (p[0] == 192 && p[1] == 168)
            || (p[0] == 100 && (64..=127).contains(&p[1]))))
        || address.starts_with("fc")
        || address.starts_with("fd")
}
pub fn parse_linux_processes(text: &str) -> Vec<TopProcess> {
    let mut processes = Vec::new();
    for line in text.lines().take(5000) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let (Ok(pid), Ok(rss)) = (
            fields[0].parse::<u32>(),
            fields.last().unwrap().parse::<u64>(),
        ) else {
            continue;
        };
        let cpu = fields[fields.len() - 2]
            .parse::<f64>()
            .ok()
            .map(|v| v.clamp(0.0, 100.0));
        let name = fields[1..fields.len() - 2].join(" ");
        if pid > 0 && !name.is_empty() {
            processes.push(TopProcess {
                pid,
                name,
                cpu_percent: cpu,
                memory_bytes: rss.saturating_mul(1024),
            });
        }
    }
    let mut by_cpu = processes.clone();
    by_cpu.sort_by(|a, b| {
        b.cpu_percent
            .partial_cmp(&a.cpu_percent)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.memory_bytes.cmp(&a.memory_bytes))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    by_cpu.truncate(20);
    let mut by_memory = processes;
    by_memory.sort_by(|a, b| {
        b.memory_bytes
            .cmp(&a.memory_bytes)
            .then_with(|| a.pid.cmp(&b.pid))
    });
    by_memory.truncate(20);
    let mut union = BTreeMap::new();
    for p in by_cpu.into_iter().chain(by_memory) {
        union.insert(p.pid, p);
    }
    union.into_values().take(40).collect()
}

fn iso_from_unix(seconds: u64) -> String {
    let days = seconds / 86_400;
    let rem = seconds % 86_400;
    let (year, month, day) = civil_from_days(days as i64);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}
fn now_iso() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| iso_from_unix(d.as_secs()))
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}
fn volumes() -> Vec<Volume> {
    let mut out = Vec::new();
    let Ok(mounts) = fs::read_to_string("/proc/mounts") else {
        return out;
    };
    for line in mounts.lines().take(128) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 || ["tmpfs", "devtmpfs", "overlay", "squashfs"].contains(&fields[2]) {
            continue;
        }
        let mount = fields[1].replace("\\040", " ");
        if !mount.starts_with('/') || mount.len() > 190 {
            continue;
        }
        if let Ok(stat) = statvfs(Path::new(&mount)) {
            let total = stat.blocks().saturating_mul(stat.fragment_size());
            let free = stat.blocks_available().saturating_mul(stat.fragment_size());
            if total > 0 && free <= total {
                out.push(Volume {
                    name: mount,
                    label: None,
                    file_system: Some(fields[2].into()),
                    total_bytes: total,
                    free_bytes: free,
                });
            }
        }
        if out.len() >= 64 {
            break;
        }
    }
    out
}

fn network_links_from_sys() -> HashMap<String, (u64, Option<f64>)> {
    let mut links = HashMap::new();
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return links;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(index) = fs::read_to_string(entry.path().join("ifindex"))
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
        else {
            continue;
        };
        let up = match fs::read_to_string(entry.path().join("operstate"))
            .ok()
            .as_deref()
            .map(str::trim)
        {
            Some("up") => Some(1.0),
            Some("down" | "lowerlayerdown" | "notpresent" | "dormant") => Some(0.0),
            _ => None,
        };
        links.insert(name, (index, up));
    }
    links
}
fn process_snapshot() -> Vec<TopProcess> {
    let mut rows = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return rows;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Ok(pid) = name.to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some(end) = stat.rfind(')') else { continue };
        let fields: Vec<&str> = stat[end + 2..].split_whitespace().collect();
        if fields.len() < 22 {
            continue;
        };
        let rss = fields[21].parse::<u64>().unwrap_or(0);
        let comm = stat[stat.find('(').unwrap_or(0) + 1..end].to_string();
        if !comm.is_empty() {
            rows.push(TopProcess {
                pid,
                name: comm,
                cpu_percent: None,
                memory_bytes: rss.saturating_mul(4096),
            });
        }
    }
    rows.sort_by(|a, b| {
        b.memory_bytes
            .cmp(&a.memory_bytes)
            .then_with(|| a.pid.cmp(&b.pid))
    });
    rows.truncate(40);
    rows
}

pub fn collect() -> HostMetrics {
    let state = STATE.get_or_init(|| Mutex::new(CollectorState::default()));
    let mut state = state.lock().expect("host collector state");
    let now = now_iso();
    let stat = fs::read_to_string("/proc/stat").unwrap_or_default();
    let current_cpu = parse_linux_cpu(&stat);
    let usage = current_cpu.and_then(|v| cpu_usage(v, state.cpu));
    state.cpu = current_cpu;
    let uptime = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|v| v.split_whitespace().next()?.parse::<f64>().ok())
        .unwrap_or(0.0)
        .floor() as u64;
    let boot = stat
        .lines()
        .find_map(|l| l.strip_prefix("btime ")?.trim().parse::<u64>().ok())
        .map(iso_from_unix);
    let mut total = 0;
    let mut available = 0;
    if let Ok(mem) = fs::read_to_string("/proc/meminfo") {
        for l in mem.lines() {
            let mut p = l.split_whitespace();
            match p.next() {
                Some("MemTotal:") => {
                    total = p.next().and_then(|v| v.parse().ok()).unwrap_or(0) * 1024
                }
                Some("MemAvailable:") => {
                    available = p.next().and_then(|v| v.parse().ok()).unwrap_or(0) * 1024
                }
                _ => {}
            }
        }
    }
    let at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let network = parse_network_counters_at(
        &fs::read_to_string("/proc/net/dev").unwrap_or_default(),
        at,
        &mut state.network,
        &network_links_from_sys(),
    );
    let mut resources = vec![ResourceSample {
        kind: "system".into(),
        name: "host".into(),
        values: BTreeMap::from([("uptime_seconds".into(), uptime as f64)]),
    }];
    resources.extend(network);
    resources.extend(volumes().into_iter().map(|v| ResourceSample {
        kind: "filesystem".into(),
        name: v.name,
        values: BTreeMap::from([
            ("total_bytes".into(), v.total_bytes as f64),
            ("available_bytes".into(), v.free_bytes as f64),
            (
                "usage_percent".into(),
                100.0 * (v.total_bytes - v.free_bytes) as f64 / v.total_bytes as f64,
            ),
        ]),
    }));
    resources.truncate(64);
    let disk_total = resources
        .iter()
        .find(|r| r.kind == "filesystem")
        .and_then(|r| r.values.get("total_bytes"))
        .copied()
        .unwrap_or(0.0) as u64;
    let disk_free = resources
        .iter()
        .find(|r| r.kind == "filesystem")
        .and_then(|r| r.values.get("available_bytes"))
        .copied()
        .unwrap_or(0.0) as u64;
    let snapshot = HostSnapshot {
        observed_at: now.clone(),
        boot_time: boot,
        services: Vec::new(),
        top_processes: process_snapshot(),
    };
    HostMetrics {
        observed_at: now,
        cpu_usage_percent: usage,
        memory_total_bytes: total,
        memory_available_bytes: available,
        disk_total_bytes: disk_total,
        disk_available_bytes: disk_free,
        resources,
        host_snapshot: snapshot,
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
    fn deno_network_delta_rules() {
        let mut c = HashMap::new();
        let links = HashMap::from([("eth0".into(), (1, Some(1.0)))]);
        let line = |n| format!("eth0: {n} 10 0 0 0 0 0 0 {n} 20 0 0 0 0 0 0");
        assert!(
            !parse_network_counters_at(&line(100), 1000, &mut c, &links)[0]
                .values
                .contains_key("rx_bps")
        );
        assert_eq!(
            parse_network_counters_at(&line(1100), 11000, &mut c, &links)[0].values["rx_bps"],
            800.0
        );
        assert!(
            !parse_network_counters_at(&line(0), 21000, &mut c, &links)[0]
                .values
                .contains_key("rx_bps")
        );
    }
    #[test]
    fn deno_filesystems_and_processes() {
        assert_eq!(parse_filesystems("Filesystem Blocks Used Available Capacity Mounted\n/dev/sda 100 40 60 40% /data files").len(), 1);
        assert_eq!(
            parse_linux_processes("12 worker 2.5 100\n13 bad 1.0 nope")[0].memory_bytes,
            102400
        );
    }
}
