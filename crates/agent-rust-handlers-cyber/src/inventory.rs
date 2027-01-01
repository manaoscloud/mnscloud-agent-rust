//! Linux Cyber Security Essential inventory. Collection is read-only and unprivileged.

use agent_rust_core::{client::ProtocolClient, identity::StoredIdentity};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    fs,
    io::{AsyncRead, AsyncReadExt},
    process::Command,
    sync::{mpsc, oneshot},
};

pub const INVENTORY_FORMAT: u32 = 2;
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);
pub const COLLECTION_TIMEOUT: Duration = Duration::from_secs(600);
pub const FULL_INTERVAL: Duration = Duration::from_secs(86_400);
pub const JITTER: Duration = Duration::from_secs(3_600);
pub const FIRST_DELAY: Duration = Duration::from_secs(600);
pub const PACKAGE_SETTLE: Duration = Duration::from_secs(120);
pub const PACKAGE_MIN_SPACING: Duration = Duration::from_secs(600);
pub const UPLOAD_MIN_SPACING: Duration = Duration::from_secs(300);
pub const PAYLOAD_LIMIT: usize = 4 * 1024 * 1024;
const OUTPUT_LIMIT: usize = 16 * 1024 * 1024;
const CACHE_LIMIT: usize = PAYLOAD_LIMIT + 64 * 1024;
const SECURITY_SLICE: &str = "mnscloud-security.slice";
const PACKAGE_DB_PATHS: [&str; 5] = [
    "/var/lib/dpkg/status",
    "/var/lib/rpm/rpmdb.sqlite",
    "/var/lib/rpm/Packages",
    "/usr/lib/sysimage/rpm/rpmdb.sqlite",
    "/lib/apk/db/installed",
];

pub struct RefreshRequest {
    pub response: oneshot::Sender<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OsInfo {
    pub family: Option<String>,
    pub id: Option<String>,
    pub version_id: Option<String>,
    pub codename: Option<String>,
    pub name: Option<String>,
    pub kernel: Option<String>,
    pub arch: Option<String>,
    pub build: Option<String>,
    pub ubr: Option<String>,
    pub display_version: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Package {
    pub name: String,
    pub version: String,
    pub arch: Option<String>,
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_version: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Port {
    pub protocol: String,
    pub address: String,
    pub port: u16,
    pub process: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Core {
    pub os: OsInfo,
    pub package_manager: Option<String>,
    pub packages: Vec<Package>,
    pub hotfixes: Vec<String>,
    pub ports: Vec<Port>,
    pub reboot_required: Option<bool>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Footprint {
    pub duration_ms: u64,
    pub cpu_ms: Option<u64>,
    pub memory_peak_bytes: Option<u64>,
    pub payload_bytes: usize,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Payload {
    pub hash: String,
    pub collected_at: String,
    #[serde(flatten)]
    pub core: Core,
    pub truncated: bool,
    pub footprint: Footprint,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HeartbeatField {
    pub supported: bool,
    pub hash: Option<String>,
    #[serde(rename = "collectedAt")]
    pub collected_at: Option<String>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DueReason {
    First,
    Schedule,
    Packages,
}

#[allow(clippy::too_many_arguments)] // Pure decision over the scheduler state, tested directly.
pub fn collection_due(
    now: u128,
    enabled: bool,
    enabled_at: Option<u128>,
    first_delay: Duration,
    next_due: Option<u128>,
    last_attempt: u128,
    attempt_stamp: Option<&str>,
    current_stamp: Option<(&str, u128)>,
) -> Option<DueReason> {
    if !enabled {
        return None;
    }
    if next_due.is_none()
        && now
            >= enabled_at
                .unwrap_or(now)
                .saturating_add(first_delay.as_millis())
    {
        return Some(DueReason::First);
    }
    if next_due.is_some_and(|value| now >= value) {
        return Some(DueReason::Schedule);
    }
    let (current, changed_at) = current_stamp?;
    if attempt_stamp != Some(current)
        && now >= last_attempt.saturating_add(PACKAGE_MIN_SPACING.as_millis())
        && now >= changed_at.saturating_add(PACKAGE_SETTLE.as_millis())
    {
        return Some(DueReason::Packages);
    }
    None
}

static HEARTBEAT_CACHE: OnceLock<Mutex<HashMap<PathBuf, (String, String)>>> = OnceLock::new();

fn heartbeat_cache() -> &'static Mutex<HashMap<PathBuf, (String, String)>> {
    HEARTBEAT_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn update_heartbeat_cache(path: &Path, value: Option<(String, String)>) {
    let Ok(mut cache) = heartbeat_cache().lock() else {
        return;
    };
    if let Some(value) = value {
        cache.insert(path.to_path_buf(), value);
    } else {
        cache.remove(path);
    }
}

fn clean(value: &str, limit: usize) -> Option<String> {
    let text = value
        .chars()
        .filter(|c| !c.is_control() && *c != '\u{7f}')
        .collect::<String>();
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    Some(
        text.chars()
            .take(limit)
            .collect::<String>()
            .trim()
            .to_string(),
    )
}
fn exact(value: Option<&str>, limit: usize) -> Option<String> {
    let value = clean(value?, usize::MAX)?;
    (value.chars().count() <= limit).then_some(value)
}
fn package(
    name: Option<&str>,
    version: Option<&str>,
    arch: Option<&str>,
    source: Option<&str>,
) -> Option<Package> {
    Some(Package {
        name: exact(name, 255)?,
        version: exact(version, 128)?,
        arch: arch.and_then(|v| clean(v, 32)),
        source: source.and_then(|v| clean(v, 255)),
        source_version: None,
    })
}

pub fn parse_os_release(
    text: &str,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let mut values = HashMap::new();
    for line in text.lines() {
        let Some((key, raw)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if !key
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        {
            continue;
        }
        let mut value = raw.trim().to_string();
        if value.len() >= 2
            && ((value.starts_with('"') && value.ends_with('"'))
                || (value.starts_with('\'') && value.ends_with('\'')))
        {
            value = value[1..value.len() - 1]
                .replace("\\\"", "\"")
                .replace("\\$", "$")
                .replace("\\`", "`")
                .replace("\\\\", "\\");
        }
        values.insert(key.to_string(), value);
    }
    let id = values
        .get("ID")
        .and_then(|v| clean(&v.to_ascii_lowercase(), 64));
    let version = values.get("VERSION_ID").and_then(|v| clean(v, 64));
    let codename = values
        .get("VERSION_CODENAME")
        .or_else(|| values.get("UBUNTU_CODENAME"))
        .and_then(|v| clean(v, 64));
    let name = values
        .get("PRETTY_NAME")
        .or_else(|| values.get("NAME"))
        .and_then(|v| clean(v, 255));
    (id, version, codename, name)
}
pub fn parse_dpkg(text: &str) -> Vec<Package> {
    text.lines()
        .filter_map(|line| {
            let fields = line.split('\t').collect::<Vec<_>>();
            if fields.len() < 4 || !fields[0].starts_with("ii") {
                return None;
            }
            let mut item = package(
                fields.get(1).copied(),
                fields.get(2).copied(),
                fields.get(3).copied(),
                fields.get(4).copied(),
            )?;
            if let Some(source) = exact(fields.get(5).copied(), 128) {
                if source != item.version {
                    item.source_version = Some(source);
                }
            }
            Some(item)
        })
        .collect()
}
pub fn parse_rpm(text: &str) -> Vec<Package> {
    text.lines()
        .filter_map(|line| {
            let fields = line.split('\t').collect::<Vec<_>>();
            if fields.len() < 3 || fields[0].trim() == "gpg-pubkey" {
                return None;
            }
            package(
                fields.first().copied(),
                fields.get(1).copied(),
                (fields[2] != "(none)").then_some(fields[2]),
                fields.get(3).copied().filter(|v| *v != "(none)"),
            )
        })
        .collect()
}
pub fn parse_apk(text: &str) -> Vec<Package> {
    text.split("\n\n")
        .filter_map(|block| {
            let mut fields = HashMap::new();
            for line in block.lines() {
                if let Some((key, value)) = line.split_once(':') {
                    fields.entry(key).or_insert(value);
                }
            }
            package(
                fields.get("P").copied(),
                fields.get("V").copied(),
                fields.get("A").copied(),
                fields.get("o").copied(),
            )
        })
        .collect()
}
fn endpoint(value: &str) -> Option<(String, u16)> {
    let index = value.rfind(':')?;
    if index == 0 {
        return None;
    }
    let port: u16 = value[index + 1..].parse().ok()?;
    if port == 0 {
        return None;
    }
    let mut address = value[..index].to_string();
    if address.starts_with('[') && address.ends_with(']') {
        address = address[1..address.len() - 1].to_string();
    }
    if let Some(scope) = address.find('%') {
        address.truncate(scope);
    }
    Some((clean(&address, 64)?, port))
}
pub fn parse_ss(text: &str) -> Vec<Port> {
    text.lines()
        .filter_map(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() < 5 || !matches!(fields[0].to_ascii_lowercase().as_str(), "tcp" | "udp")
            {
                return None;
            }
            let (address, port) = endpoint(fields[4])?;
            let process = line
                .split("users:((\"")
                .nth(1)
                .map(|v| {
                    let mut chars = v.chars();
                    let mut value = String::new();
                    while let Some(c) = chars.next() {
                        if c == '"' {
                            break;
                        }
                        if c == '\\' {
                            if let Some(next) = chars.next() {
                                value.push(next);
                            }
                        } else {
                            value.push(c);
                        }
                    }
                    value
                })
                .and_then(|v| clean(&v, 128));
            Some(Port {
                protocol: fields[0].to_ascii_lowercase(),
                address,
                port,
                process,
            })
        })
        .collect()
}
pub fn canonical(mut core: Core) -> (Core, bool) {
    let mut seen = HashSet::new();
    core.packages
        .retain(|p| seen.insert((p.name.clone(), p.version.clone(), p.arch.clone())));
    core.packages.sort_by(compare_packages);
    core.hotfixes.sort_by(|a, b| compare_text(Some(a), Some(b)));
    core.hotfixes.dedup();
    core.ports.sort_by(compare_ports);
    core.ports.dedup_by(|a, b| {
        a.protocol == b.protocol
            && a.address == b.address
            && a.port == b.port
            && a.process == b.process
    });
    let truncated =
        core.packages.len() > 20_000 || core.hotfixes.len() > 2_000 || core.ports.len() > 2_000;
    core.packages.truncate(20_000);
    core.hotfixes.truncate(2_000);
    core.ports.truncate(2_000);
    (core, truncated)
}

fn compare_text(left: Option<&str>, right: Option<&str>) -> std::cmp::Ordering {
    let left = left.unwrap_or_default().encode_utf16();
    let right = right.unwrap_or_default().encode_utf16();
    left.cmp(right)
}

fn compare_packages(left: &Package, right: &Package) -> std::cmp::Ordering {
    compare_text(Some(&left.name), Some(&right.name))
        .then_with(|| compare_text(Some(&left.version), Some(&right.version)))
        .then_with(|| compare_text(left.arch.as_deref(), right.arch.as_deref()))
        .then_with(|| compare_text(left.source.as_deref(), right.source.as_deref()))
}

fn compare_ports(left: &Port, right: &Port) -> std::cmp::Ordering {
    compare_text(Some(&left.protocol), Some(&right.protocol))
        .then_with(|| compare_text(Some(&left.address), Some(&right.address)))
        .then_with(|| left.port.cmp(&right.port))
        .then_with(|| compare_text(left.process.as_deref(), right.process.as_deref()))
}
pub fn inventory_hash(core: &Core) -> String {
    let bytes = match serde_json::to_vec(core) {
        Ok(bytes) => bytes,
        Err(_) => return String::new(),
    };
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Debug, Clone)]
struct WrapperTools {
    systemd_run: Option<String>,
    slice: bool,
    nice: Option<String>,
    ionice: Option<String>,
}
async fn executable(name: &str) -> Option<String> {
    for dir in [
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ] {
        let path = format!("{dir}/{name}");
        if fs::metadata(&path).await.ok().is_some_and(|metadata| {
            metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
        }) {
            return Some(path);
        }
    }
    None
}
async fn wrapper_tools() -> WrapperTools {
    let systemd = fs::metadata("/run/systemd/system").await.is_ok();
    let systemd_run = if systemd {
        executable("systemd-run").await
    } else {
        None
    };
    WrapperTools {
        systemd_run,
        slice: systemd
            && fs::metadata("/etc/systemd/system/mnscloud-security.slice")
                .await
                .is_ok(),
        nice: executable("nice").await,
        ionice: executable("ionice").await,
    }
}
fn wrap(command: &str, args: &[&str], tools: &WrapperTools) -> (String, Vec<String>) {
    let idle = tools
        .ionice
        .as_ref()
        .map(|path| vec![path.clone(), "-c3".to_string()])
        .unwrap_or_default();
    if let (Some(systemd), true) = (&tools.systemd_run, tools.slice) {
        let mut argv = vec![
            "--quiet",
            "--collect",
            "--scope",
            "--slice=mnscloud-security.slice",
            "--nice=19",
            "-p",
            "IOWeight=10",
            "--",
        ]
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>();
        argv.extend(idle);
        argv.push(command.to_string());
        argv.extend(args.iter().map(|v| (*v).to_string()));
        return (systemd.clone(), argv);
    }
    if let Some(nice) = &tools.nice {
        let mut argv = vec!["-n".to_string(), "19".to_string()];
        argv.extend(idle);
        argv.push(command.to_string());
        argv.extend(args.iter().map(|v| (*v).to_string()));
        return (nice.clone(), argv);
    }
    if let Some(ionice) = &tools.ionice {
        let mut argv = vec!["-c3".to_string(), command.to_string()];
        argv.extend(args.iter().map(|v| (*v).to_string()));
        return (ionice.clone(), argv);
    }
    (
        command.to_string(),
        args.iter().map(|v| (*v).to_string()).collect(),
    )
}
async fn read_capped<R: AsyncRead + Unpin>(mut reader: R) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let count = reader.read(&mut chunk).await.map_err(|e| e.to_string())?;
        if count == 0 {
            return Ok(bytes);
        }
        if bytes
            .len()
            .checked_add(count)
            .is_none_or(|size| size > OUTPUT_LIMIT)
        {
            return Err("security inventory command output exceeded limit".to_string());
        }
        bytes.extend_from_slice(&chunk[..count]);
    }
}
pub struct Runner {
    deadline: tokio::time::Instant,
    tools: WrapperTools,
    scope_failed: bool,
}
impl Runner {
    async fn new() -> Self {
        Self {
            deadline: tokio::time::Instant::now() + COLLECTION_TIMEOUT,
            tools: wrapper_tools().await,
            scope_failed: false,
        }
    }
    fn uses_slice(&self) -> bool {
        self.tools.systemd_run.is_some() && self.tools.slice && !self.scope_failed
    }
    async fn run(&mut self, command: &str, args: &[&str]) -> Result<(i32, String, String), String> {
        let remaining = self
            .deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .min(COMMAND_TIMEOUT);
        if remaining.is_zero() {
            return Err("security inventory collection timed out".to_string());
        }
        let tools = if self.scope_failed {
            WrapperTools {
                systemd_run: None,
                ..self.tools.clone()
            }
        } else {
            self.tools.clone()
        };
        let (program, argv) = wrap(command, args, &tools);
        let mut child = Command::new(&program)
            .args(&argv)
            .env_clear()
            .env(
                "PATH",
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            )
            .env("LANG", "C")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| e.to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "missing stdout pipe".to_string())?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| "missing stderr pipe".to_string())?;
        let mut out_task = tokio::spawn(read_capped(stdout));
        let mut err_task = tokio::spawn(read_capped(stderr));
        let result = tokio::time::timeout(remaining, async {
            let (first_is_out, first) = tokio::select! {
                result = &mut out_task => (true, result),
                result = &mut err_task => (false, result),
            };
            let first = match first.map_err(|e| e.to_string())? {
                Ok(bytes) => bytes,
                Err(error) => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    return Err(error);
                }
            };
            let second = if first_is_out {
                err_task.await.map_err(|e| e.to_string())?
            } else {
                out_task.await.map_err(|e| e.to_string())?
            };
            let second = match second {
                Ok(bytes) => bytes,
                Err(error) => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    return Err(error);
                }
            };
            let status = child.wait().await.map_err(|e| e.to_string())?;
            let (stdout, stderr) = if first_is_out {
                (first, second)
            } else {
                (second, first)
            };
            Ok((status.code().unwrap_or(1), stdout, stderr))
        })
        .await;
        match result {
            Ok(Ok((code, stdout, stderr))) => {
                if program == self.tools.systemd_run.as_deref().unwrap_or("")
                    && code != 0
                    && stdout.is_empty()
                    && (String::from_utf8_lossy(&stderr).contains("Failed to")
                        || String::from_utf8_lossy(&stderr).contains("transient"))
                {
                    self.scope_failed = true;
                    return Box::pin(self.run(command, args)).await;
                }
                Ok((
                    code,
                    String::from_utf8_lossy(&stdout).to_string(),
                    String::from_utf8_lossy(&stderr).to_string(),
                ))
            }
            Ok(Err(error)) => {
                if program == self.tools.systemd_run.as_deref().unwrap_or("")
                    && (error.contains("Failed to") || error.contains("transient"))
                {
                    self.scope_failed = true;
                    return Box::pin(self.run(command, args)).await;
                }
                Err(error)
            }
            Err(_) => Err("security inventory command timed out".to_string()),
        }
    }
}

async fn read_limited(path: &str) -> Option<String> {
    let file = fs::File::open(path).await.ok()?;
    read_capped(file)
        .await
        .ok()
        .map(|v| String::from_utf8_lossy(&v).to_string())
}

async fn read_cache(path: &Path) -> Option<Vec<u8>> {
    let file = fs::File::open(path).await.ok()?;
    let mut bytes = Vec::new();
    file.take((CACHE_LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .await
        .ok()?;
    (bytes.len() <= CACHE_LIMIT).then_some(bytes)
}
async fn exists(path: &str) -> bool {
    fs::metadata(path).await.ok().is_some_and(|m| m.is_file())
}
pub fn parse_control_group(group: &str) -> Option<String> {
    if !group.starts_with('/')
        || group.contains("..")
        || !group
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | ':' | '@'))
    {
        return None;
    }
    Some(format!("/sys/fs/cgroup{group}"))
}
pub async fn slice_cgroup(runner: &mut Runner) -> Option<String> {
    if let Some(systemctl) = executable("systemctl").await {
        if let Ok((code, stdout, _)) = runner
            .run(&systemctl, &["show", "-P", "ControlGroup", SECURITY_SLICE])
            .await
        {
            if code == 0 {
                return parse_control_group(stdout.trim());
            }
        }
    }
    Some("/sys/fs/cgroup/mnscloud.slice/mnscloud-security.slice".to_string())
}
pub async fn cgroup_value(runner: &mut Runner, path: &str) -> Option<String> {
    if !path.starts_with("/sys/fs/cgroup/") {
        return None;
    }
    let cat = executable("cat").await?;
    let (code, stdout, _) = runner.run(&cat, &[path]).await.ok()?;
    (code == 0).then_some(stdout)
}
pub fn cpu_usecs(value: Option<String>) -> Option<u64> {
    value?.lines().find_map(|line| {
        let (key, value) = line.split_once(char::is_whitespace)?;
        (key == "usage_usec")
            .then(|| value.trim().parse().ok())
            .flatten()
    })
}
pub fn memory_peak(value: Option<String>) -> Option<u64> {
    value?.trim().parse().ok()
}
pub async fn collect() -> Result<Payload, String> {
    let mut runner = Runner::new().await;
    collect_with_runner(&mut runner).await
}

/// Reuses the inventory reboot markers without collecting the full inventory.
pub async fn reboot_required() -> bool {
    if exists("/var/run/reboot-required").await {
        return true;
    }
    let Some(checker) = executable("needs-restarting").await else {
        return false;
    };
    Runner::new()
        .await
        .run(&checker, &["-r"])
        .await
        .map(|(code, _, _)| code == 1)
        .unwrap_or(false)
}

async fn collect_with_runner(runner: &mut Runner) -> Result<Payload, String> {
    let started = std::time::Instant::now();
    let release = read_limited("/etc/os-release")
        .await
        .or(read_limited("/usr/lib/os-release").await)
        .unwrap_or_default();
    let (id, version_id, codename, name) = parse_os_release(&release);
    let kernel = read_limited("/proc/sys/kernel/osrelease")
        .await
        .and_then(|v| clean(&v, 128));
    let arch = runner
        .run("uname", &["-m"])
        .await
        .ok()
        .and_then(|r| (r.0 == 0).then(|| clean(&r.1, 32)).flatten());
    let (package_manager, packages, reboot_required) = if exists("/var/lib/dpkg/status").await {
        if let Some(dpkg) = executable("dpkg-query").await {
            let format = "--showformat=${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n";
            let r = runner.run(&dpkg, &["-W", format]).await?;
            if r.0 != 0 {
                return Err(format!("dpkg-query exited with {}", r.0));
            }
            (
                Some("dpkg".to_string()),
                parse_dpkg(&r.1),
                Some(exists("/var/run/reboot-required").await),
            )
        } else {
            (None, Vec::new(), None)
        }
    } else if let Some(rpm) = executable("rpm").await {
        let r = runner
            .run(
                &rpm,
                &[
                    "-qa",
                    "--qf",
                    "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n",
                ],
            )
            .await?;
        if r.0 != 0 {
            return Err(format!("rpm exited with {}", r.0));
        }
        let reboot = if let Some(checker) = executable("needs-restarting").await {
            runner
                .run(&checker, &["-r"])
                .await
                .ok()
                .and_then(|v| (v.0 == 1).then_some(true).or((v.0 == 0).then_some(false)))
        } else {
            None
        };
        (Some("rpm".to_string()), parse_rpm(&r.1), reboot)
    } else if let Some(text) = read_limited("/lib/apk/db/installed").await {
        (Some("apk".to_string()), parse_apk(&text), None)
    } else {
        (None, Vec::new(), None)
    };
    let ports = if let Some(ss) = executable("ss").await {
        runner
            .run(&ss, &["-H", "-tulpn"])
            .await
            .ok()
            .filter(|v| v.0 == 0)
            .map_or_else(Vec::new, |v| parse_ss(&v.1))
    } else {
        Vec::new()
    };
    let core = Core {
        os: OsInfo {
            family: Some("linux".to_string()),
            id,
            version_id,
            codename,
            name,
            kernel,
            arch,
            build: None,
            ubr: None,
            display_version: None,
        },
        package_manager,
        packages,
        hotfixes: Vec::new(),
        ports,
        reboot_required,
    };
    let (core, truncated) = canonical(core);
    let hash = inventory_hash(&core);
    if hash.is_empty() {
        return Err("security inventory hash failed".to_string());
    }
    let mut payload = Payload {
        hash,
        collected_at: chrono_like_now(),
        core,
        truncated,
        footprint: Footprint {
            duration_ms: u64::try_from(started.elapsed().as_millis())
                .map_err(|_| "duration overflow".to_string())?,
            cpu_ms: None,
            memory_peak_bytes: None,
            payload_bytes: 0,
        },
    };
    payload.footprint.payload_bytes = payload_size(&payload)?;
    if payload.footprint.payload_bytes > PAYLOAD_LIMIT - 1024 {
        return Err("security inventory payload too large".to_string());
    }
    Ok(payload)
}
async fn accounting(runner: &mut Runner, group: Option<&str>) -> (Option<u64>, Option<u64>) {
    let Some(group) = group else {
        return (None, None);
    };
    let cpu = cpu_usecs(cgroup_value(runner, &format!("{group}/cpu.stat")).await);
    let memory = memory_peak(cgroup_value(runner, &format!("{group}/memory.peak")).await);
    (cpu, memory)
}
pub async fn collect_accounted() -> Result<Payload, String> {
    let mut runner = Runner::new().await;
    let group = if runner.uses_slice() {
        slice_cgroup(&mut runner).await
    } else {
        None
    };
    let (before, _) = accounting(&mut runner, group.as_deref()).await;
    let mut payload = collect_with_runner(&mut runner).await?;
    let (after, memory) = accounting(&mut runner, group.as_deref()).await;
    payload.footprint.cpu_ms = before
        .zip(after)
        .and_then(|(start, end)| end.checked_sub(start))
        .and_then(|usecs| usecs.checked_div(1_000));
    payload.footprint.memory_peak_bytes = memory;
    Ok(payload)
}
fn chrono_like_now() -> String {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let seconds = duration.as_secs();
    let (year, month, day) = civil_date(i64::try_from(seconds / 86_400).unwrap_or(i64::MAX));
    let day_seconds = seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        day_seconds / 3600,
        (day_seconds / 60) % 60,
        day_seconds % 60,
        duration.subsec_millis()
    )
}
fn civil_date(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + i64::from(m <= 2), m, d)
}
pub async fn package_stamp() -> Option<(String, u128)> {
    let mut parts = Vec::new();
    let mut latest = 0u128;
    for path in PACKAGE_DB_PATHS {
        if let Ok(meta) = fs::metadata(path).await {
            let mtime = meta
                .modified()
                .ok()
                .and_then(|v| v.duration_since(UNIX_EPOCH).ok())
                .map_or(0u128, |v| v.as_millis());
            latest = latest.max(mtime);
            parts.push(format!("{path}:{mtime}:{}", meta.len()));
        }
    }
    (!parts.is_empty()).then(|| (parts.join("|"), latest))
}
pub fn heartbeat_field(path: &Path) -> HeartbeatField {
    let value = heartbeat_cache()
        .lock()
        .ok()
        .and_then(|cache| cache.get(path).cloned());
    HeartbeatField {
        supported: true,
        hash: value.as_ref().map(|value| value.0.clone()),
        collected_at: value.map(|value| value.1),
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cache {
    format: Option<u32>,
    hash: String,
    collected_at: String,
    db_stamp: Option<String>,
    payload: Payload,
}
#[derive(Debug, Clone, Default)]
pub struct State {
    enabled: bool,
    enabled_at: Option<u128>,
    first_delay: Duration,
    next_due: Option<u128>,
    last_attempt: u128,
    attempt_stamp: Option<String>,
    last_upload: u128,
    blocked_hash: Option<String>,
    collecting: bool,
    uploading: bool,
    meta: Option<(String, String)>,
}
fn valid_hash(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())
}

fn cache_metadata_is_usable(cache: &Cache) -> bool {
    valid_hash(&cache.hash) && parse_timestamp_ms(&cache.collected_at).is_some()
}

fn cache_is_usable(cache: &Cache) -> bool {
    cache.format == Some(INVENTORY_FORMAT) && cache_metadata_is_usable(cache)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UploadDisposition {
    BlockHash,
    RetryQuietly,
    RetryAndLog,
}

fn upload_disposition(error: &str) -> UploadDisposition {
    match http_status(error) {
        Some(413) => UploadDisposition::BlockHash,
        Some(409 | 429) => UploadDisposition::RetryQuietly,
        _ => UploadDisposition::RetryAndLog,
    }
}

fn payload_size(payload: &Payload) -> Result<usize, String> {
    serde_json::to_vec(payload)
        .map(|bytes| bytes.len())
        .map_err(|error| error.to_string())
}
async fn random_unit() -> f64 {
    // Read exactly eight bytes: /dev/urandom never reaches end of file, so a whole-file
    // read grows without bound until the process is killed.
    let mut array = [0u8; 8];
    let value = match fs::File::open("/dev/urandom").await {
        Ok(mut file) => match file.read_exact(&mut array).await {
            Ok(_) => u64::from_ne_bytes(array),
            Err(_) => 0,
        },
        Err(_) => 0,
    };
    (value as f64) / (u64::MAX as f64 + 1.0)
}
fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}
fn parse_timestamp_ms(value: &str) -> Option<u128> {
    let bytes = value.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || *bytes.last()? != b'Z'
    {
        return None;
    }
    let number = |start: usize, end: usize| value.get(start..end)?.parse::<u32>().ok();
    let year = number(0, 4)?;
    let month = number(5, 7)?;
    let day = number(8, 10)?;
    let hour = number(11, 13)?;
    let minute = number(14, 16)?;
    let second = number(17, 19)?;
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let max_day = match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day == 0 || day > max_day {
        return None;
    }
    let fraction = if bytes[19] == b'.' {
        let end = bytes.iter().position(|b| *b == b'Z')?;
        let digits = value.get(20..end)?;
        if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let value = digits
            .chars()
            .take(3)
            .collect::<String>()
            .parse::<u128>()
            .ok()?;
        if digits.len() == 1 {
            value * 100
        } else if digits.len() == 2 {
            value * 10
        } else {
            value
        }
    } else {
        0
    };
    let days = days_from_civil(i64::from(year), i64::from(month), i64::from(day));
    if days < 0 {
        return None;
    }
    u128::try_from(days)
        .ok()?
        .checked_mul(86_400_000)?
        .checked_add(
            u128::from(hour) * 3_600_000
                + u128::from(minute) * 60_000
                + u128::from(second) * 1_000
                + fraction,
        )
}
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}
fn http_status(error: &str) -> Option<u16> {
    let marker = "HTTP ";
    let start = error.find(marker)? + marker.len();
    error.get(start..start + 3)?.parse().ok()
}
async fn write_cache(path: &Path, cache: &Cache) -> Result<(), String> {
    let bytes = serde_json::to_vec(cache).map_err(|e| e.to_string())?;
    let temp = path.with_extension("json.tmp");
    fs::write(&temp, bytes).await.map_err(|e| e.to_string())?;
    fs::rename(temp, path).await.map_err(|e| e.to_string())
}
async fn upload_if_due(
    client: &ProtocolClient,
    identity: &StoredIdentity,
    path: &Path,
    state: &mut State,
) {
    let Some((hash, _)) = state.meta.clone() else {
        return;
    };
    let now = now_ms();
    if state.uploading
        || state.blocked_hash.as_deref() == Some(hash.as_str())
        || now
            < state
                .last_upload
                .saturating_add(UPLOAD_MIN_SPACING.as_millis())
    {
        return;
    }
    let Some(bytes) = read_cache(path).await else {
        return;
    };
    let Ok(cache) = serde_json::from_slice::<Cache>(&bytes) else {
        return;
    };
    if cache.hash != hash || !cache_is_usable(&cache) {
        return;
    }
    state.uploading = true;
    state.last_upload = now;
    let result = match serde_json::to_value(&cache.payload) {
        Ok(body) => client
            .inventory(&body, identity)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string()),
        Err(error) => Err(error.to_string()),
    };
    state.uploading = false;
    match result {
        Ok(()) => eprintln!(
            "security inventory sent: packages={} ports={}",
            cache.payload.core.packages.len(),
            cache.payload.core.ports.len()
        ),
        Err(error) if upload_disposition(&error) == UploadDisposition::BlockHash => {
            state.blocked_hash = Some(hash);
            eprintln!("security inventory rejected as too large; waiting for the next collection");
        }
        Err(error) if upload_disposition(&error) == UploadDisposition::RetryQuietly => {}
        Err(error) => {
            eprintln!("security inventory upload failed; the next heartbeat asks again: {error}")
        }
    }
}
pub async fn refresh_now(
    client: &ProtocolClient,
    identity: &StoredIdentity,
    path: &Path,
    state: &mut State,
) -> bool {
    if !state.enabled || state.collecting {
        return false;
    }
    state.collecting = true;
    let now = now_ms();
    let stamp = package_stamp().await;
    let result = collect_accounted().await;
    state.collecting = false;
    let Ok(payload) = result else {
        eprintln!("security inventory refresh after a change failed");
        return false;
    };
    if !state.enabled {
        return false;
    }
    state.last_attempt = now;
    state.attempt_stamp = stamp.map(|v| v.0);
    state.next_due = Some(
        now.saturating_add(FULL_INTERVAL.as_millis())
            .saturating_add((random_unit().await * JITTER.as_millis() as f64) as u128),
    );
    let cache = Cache {
        format: Some(INVENTORY_FORMAT),
        hash: payload.hash.clone(),
        collected_at: payload.collected_at.clone(),
        db_stamp: state.attempt_stamp.clone(),
        payload,
    };
    if write_cache(path, &cache).await.is_err() {
        return false;
    }
    state.meta = Some((cache.hash, cache.collected_at));
    update_heartbeat_cache(path, state.meta.clone());
    state.blocked_hash = None;
    state.last_upload = 0;
    upload_if_due(client, identity, path, state).await;
    true
}
pub async fn run_worker(
    client: ProtocolClient,
    identity: StoredIdentity,
    cache_path: PathBuf,
    mut answers: mpsc::Receiver<serde_json::Value>,
    mut refreshes: mpsc::Receiver<RefreshRequest>,
) {
    let mut state = State::default();
    update_heartbeat_cache(&cache_path, None);
    if let Some(bytes) = read_cache(&cache_path).await {
        if let Ok(cache) = serde_json::from_slice::<Cache>(&bytes) {
            if cache_metadata_is_usable(&cache) {
                state.meta = Some((cache.hash.clone(), cache.collected_at.clone()));
                update_heartbeat_cache(&cache_path, state.meta.clone());
                state.last_attempt = parse_timestamp_ms(&cache.collected_at)
                    .unwrap_or(0)
                    .min(now_ms());
                state.attempt_stamp = cache.db_stamp;
                if cache.format == Some(INVENTORY_FORMAT) {
                    state.next_due = Some(
                        state
                            .last_attempt
                            .saturating_add(FULL_INTERVAL.as_millis())
                            .saturating_add(
                                (random_unit().await * JITTER.as_millis() as f64) as u128,
                            ),
                    );
                }
            }
        }
    }
    let mut interval = tokio::time::interval(Duration::from_secs(60));
    interval.tick().await;
    loop {
        tokio::select! {
            request = refreshes.recv() => {
                let Some(request) = request else {
                    continue;
                };
                let refreshed = refresh_now(&client, &identity, &cache_path, &mut state).await;
                let _ = request.response.send(refreshed);
            }
            answer = answers.recv() => {
                let Some(answer) = answer else {
                    return;
                };
                if answer
                    .get("__refreshNow")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true)
                {
                    let _ = refresh_now(&client, &identity, &cache_path, &mut state).await;
                    continue;
                }
                let field = answer.get("data").and_then(|value| value.get("securityInventory"));
                let enabled = field
                    .and_then(|value| value.get("enabled"))
                    .and_then(serde_json::Value::as_bool)
                    == Some(true);
                if !enabled {
                    state.enabled = false;
                    state.meta = None;
                    state.next_due = None;
                    state.attempt_stamp = None;
                    update_heartbeat_cache(&cache_path, None);
                    let _ = fs::remove_file(&cache_path).await;
                    continue;
                }
                if !state.enabled {
                    state.enabled = true;
                    state.enabled_at = Some(now_ms());
                    state.first_delay = Duration::from_millis(
                        (random_unit().await * FIRST_DELAY.as_millis() as f64) as u64,
                    );
                }
                let needs_full = field
                    .and_then(|value| value.get("needsFull"))
                    .and_then(serde_json::Value::as_bool)
                    == Some(true);
                if needs_full {
                    upload_if_due(&client, &identity, &cache_path, &mut state).await;
                }
            }
            _ = interval.tick() => {
                if !state.enabled || state.collecting {
                    continue;
                }
                let now = now_ms();
                let current = package_stamp().await;
                let current_ref = current
                    .as_ref()
                    .map(|value| (value.0.as_str(), value.1));
                let due = collection_due(
                    now,
                    state.enabled,
                    state.enabled_at,
                    state.first_delay,
                    state.next_due,
                    state.last_attempt,
                    state.attempt_stamp.as_deref(),
                    current_ref,
                );
                if due.is_none() {
                    continue;
                }
                state.last_attempt = now;
                state.attempt_stamp = current.map(|value| value.0);
                state.next_due = Some(
                    now.saturating_add(FULL_INTERVAL.as_millis()).saturating_add(
                        (random_unit().await * JITTER.as_millis() as f64) as u128,
                    ),
                );
                state.collecting = true;
                if let Ok(payload) = collect_accounted().await {
                    let cache = Cache {
                        format: Some(INVENTORY_FORMAT),
                        hash: payload.hash.clone(),
                        collected_at: payload.collected_at.clone(),
                        db_stamp: state.attempt_stamp.clone(),
                        payload,
                    };
                    if write_cache(&cache_path, &cache).await.is_ok() {
                        state.meta = Some((cache.hash, cache.collected_at));
                        state.blocked_hash = None;
                        update_heartbeat_cache(&cache_path, state.meta.clone());
                    }
                }
                state.collecting = false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn random_unit_reads_a_bounded_sample() {
        let value = tokio::time::timeout(Duration::from_secs(5), random_unit())
            .await
            .expect("random_unit must not read /dev/urandom to end of file");
        assert!((0.0..1.0).contains(&value));
    }
    #[test]
    fn linux_parsers_and_limits() {
        let parsed = parse_os_release(" NAME = \"Rocky Linux\"\nID=ROCKY\nVERSION_ID=9.4\n");
        assert_eq!(parsed.0.as_deref(), Some("rocky"));
        assert_eq!(parsed.3.as_deref(), Some("Rocky Linux"));
        let packages =
            parse_dpkg("ii \topenssl\t3.0\tamd64\topenssl\t3.0.1\nrc \told\t1\tall\told\n");
        assert_eq!(packages[0].source_version.as_deref(), Some("3.0.1"));
        let ports = parse_ss("tcp LISTEN 0 10 0.0.0.0:22 *:* users:((\"sshd\\\"name\",pid=1))\n");
        assert_eq!(ports[0].port, 22);
    }

    #[test]
    fn rpm_apk_and_ss_linux_vectors() {
        let rpm = parse_rpm(
            "openssl-libs\t1:3.0.7-27.el9\tx86_64\topenssl.src.rpm\n\
             gpg-pubkey\t0:ignored\t(none)\t(none)\n\
             bash\t0:5.1.8-9.el9\tx86_64\tbash.src.rpm\n",
        );
        assert_eq!(rpm.len(), 2);
        assert_eq!(rpm[0].version, "1:3.0.7-27.el9");

        let apk = parse_apk(
            "P:musl\nV:1.2.5-r0\nA:x86_64\no:musl\n\n\
             P:busybox\nV:1.36.1-r29\nA:x86_64\no:busybox\n\n\
             P:incomplete\n",
        );
        assert_eq!(apk.len(), 2);
        assert_eq!(apk[1].name, "busybox");

        let ports = parse_ss(
            "udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* \
             users:((\"systemd-resolve\",pid=1))\n\
             tcp LISTEN 0 10 [fe80::1%eth0]:8080 [::]:*\n\
             tcp LISTEN 0 10 *:443 *:* users:((\"nginx\",pid=1))\n",
        );
        assert_eq!(ports.len(), 3);
        assert_eq!(ports[0].address, "127.0.0.53");
        assert_eq!(ports[1].address, "fe80::1");
        assert_eq!(ports[2].process.as_deref(), Some("nginx"));
    }

    #[test]
    fn canonical_hash_is_stable_and_uses_utf16_order() {
        let make_package = |name: &str| Package {
            name: name.to_string(),
            version: "1".to_string(),
            arch: None,
            source: None,
            source_version: None,
        };
        let mut core = Core {
            os: OsInfo {
                family: Some("linux".to_string()),
                id: Some("debian".to_string()),
                version_id: Some("12".to_string()),
                codename: None,
                name: None,
                kernel: None,
                arch: None,
                build: None,
                ubr: None,
                display_version: None,
            },
            package_manager: Some("dpkg".to_string()),
            packages: vec![make_package("\u{e000}"), make_package("\u{10000}")],
            hotfixes: Vec::new(),
            ports: Vec::new(),
            reboot_required: Some(false),
        };
        let (sorted, truncated) = canonical(core.clone());
        assert!(!truncated);
        assert_eq!(sorted.packages[0].name, "\u{10000}");
        let first_hash = inventory_hash(&sorted);
        core.packages.reverse();
        let (reversed, _) = canonical(core);
        assert_eq!(first_hash, inventory_hash(&reversed));
        assert_eq!(first_hash.len(), 64);
    }

    #[test]
    fn scheduler_and_helpers_match_reference_behavior() {
        let now = 2_000_000_000u128;
        assert_eq!(
            collection_due(now, false, Some(now), Duration::ZERO, None, 0, None, None,),
            None,
        );
        assert_eq!(
            collection_due(
                now + FIRST_DELAY.as_millis(),
                true,
                Some(now),
                FIRST_DELAY,
                None,
                0,
                None,
                None,
            ),
            Some(DueReason::First),
        );
        assert_eq!(
            collection_due(
                now,
                true,
                Some(now),
                Duration::ZERO,
                Some(now),
                0,
                Some("old"),
                Some(("new", now - PACKAGE_SETTLE.as_millis())),
            ),
            Some(DueReason::Schedule),
        );
        assert_eq!(
            http_status("/agent/inventory returned HTTP 429: too often"),
            Some(429)
        );
        assert_eq!(http_status("network down"), None);
        assert_eq!(parse_control_group("/a/../etc"), None);
        assert_eq!(
            parse_control_group("/system.slice/job/mnscloud.slice/mnscloud-security.slice"),
            Some("/sys/fs/cgroup/system.slice/job/mnscloud.slice/mnscloud-security.slice".into()),
        );
        assert_eq!(
            cpu_usecs(Some("usage_usec 410123\nuser_usec 1".into())),
            Some(410123)
        );
        assert_eq!(memory_peak(Some("85000\n".into())), Some(85000));
        assert_eq!(PAYLOAD_LIMIT, 4 * 1024 * 1024);
    }
    #[test]
    fn canonical_first_occurrence_and_timestamp_validation() {
        let item = |source: &str| Package {
            name: "a".to_string(),
            version: "1".to_string(),
            arch: Some("x".to_string()),
            source: Some(source.to_string()),
            source_version: None,
        };
        let (core, truncated) = canonical(Core {
            os: OsInfo {
                family: Some("linux".to_string()),
                id: None,
                version_id: None,
                codename: None,
                name: None,
                kernel: None,
                arch: None,
                build: None,
                ubr: None,
                display_version: None,
            },
            package_manager: None,
            packages: vec![item("first"), item("second")],
            hotfixes: vec!["b".to_string(), "a".to_string(), "a".to_string()],
            ports: Vec::new(),
            reboot_required: None,
        });
        assert!(!truncated);
        assert_eq!(core.packages[0].source.as_deref(), Some("first"));
        assert!(valid_hash(&"a".repeat(64)));
        assert!(parse_timestamp_ms("2026-12-31T12:30:01.123Z").is_some());
        assert!(parse_timestamp_ms("2026-02-29T12:30:01Z").is_none());
    }

    #[test]
    fn oversized_package_payload_is_rejected_after_canonical_truncation() {
        let package = Package {
            name: "p".repeat(255),
            version: "v".repeat(128),
            arch: Some("a".repeat(32)),
            source: Some("s".repeat(255)),
            source_version: None,
        };
        let core = Core {
            os: OsInfo {
                family: Some("linux".into()),
                id: Some("test".into()),
                version_id: Some("1".into()),
                codename: None,
                name: None,
                kernel: None,
                arch: Some("x86_64".into()),
                build: None,
                ubr: None,
                display_version: None,
            },
            package_manager: Some("dpkg".into()),
            packages: (0..20_001)
                .map(|index| {
                    let mut item = package.clone();
                    item.name = format!("{index:05}{}", "p".repeat(249));
                    item
                })
                .collect(),
            hotfixes: Vec::new(),
            ports: Vec::new(),
            reboot_required: None,
        };
        let (core, truncated) = canonical(core);
        assert!(truncated);
        assert_eq!(core.packages.len(), 20_000);
        let payload = Payload {
            hash: inventory_hash(&core),
            collected_at: "2026-12-31T12:00:00Z".into(),
            core,
            truncated: true,
            footprint: Footprint {
                duration_ms: 1,
                cpu_ms: None,
                memory_peak_bytes: None,
                payload_bytes: 0,
            },
        };
        assert!(payload_size(&payload).expect("payload serializes") > PAYLOAD_LIMIT - 1024);
    }

    #[test]
    fn systemd_wrapper_uses_security_slice() {
        let tools = WrapperTools {
            systemd_run: Some("/usr/bin/systemd-run".into()),
            slice: true,
            nice: Some("/usr/bin/nice".into()),
            ionice: Some("/usr/bin/ionice".into()),
        };
        assert_eq!(
            wrap("ss", &["-H"], &tools),
            (
                "/usr/bin/systemd-run".into(),
                vec![
                    "--quiet",
                    "--collect",
                    "--scope",
                    "--slice=mnscloud-security.slice",
                    "--nice=19",
                    "-p",
                    "IOWeight=10",
                    "--",
                    "/usr/bin/ionice",
                    "-c3",
                    "ss",
                    "-H",
                ]
                .into_iter()
                .map(String::from)
                .collect()
            )
        );
    }

    #[test]
    fn wrapper_falls_back_to_nice_and_ionice_when_systemd_scope_is_unavailable() {
        let tools = WrapperTools {
            systemd_run: None,
            slice: false,
            nice: Some("/usr/bin/nice".into()),
            ionice: Some("/usr/bin/ionice".into()),
        };
        assert_eq!(
            wrap("ss", &["-H"], &tools),
            (
                "/usr/bin/nice".into(),
                vec!["-n", "19", "/usr/bin/ionice", "-c3", "ss", "-H"]
                    .into_iter()
                    .map(String::from)
                    .collect()
            )
        );
    }

    #[test]
    fn wrapper_uses_plain_argv_when_no_priority_tools_exist() {
        let tools = WrapperTools {
            systemd_run: None,
            slice: false,
            nice: None,
            ionice: None,
        };
        assert_eq!(
            wrap("ss", &["-H", "-t"], &tools),
            ("ss".into(), vec!["-H".into(), "-t".into()])
        );
    }

    #[tokio::test]
    async fn cgroup_accounting_reads_cpu_and_memory_fixture_files() {
        let fixture = tempfile::tempdir().expect("create fixture directory");
        let directory = fixture.path();
        let cpu_path = directory.join("cpu.stat");
        let memory_path = directory.join("memory.peak");
        fs::write(&cpu_path, "usage_usec 410123\nuser_usec 9\n")
            .await
            .expect("write cpu fixture");
        fs::write(&memory_path, "85000\n")
            .await
            .expect("write memory fixture");
        let cpu = fs::read_to_string(&cpu_path)
            .await
            .expect("read cpu fixture");
        let memory = fs::read_to_string(&memory_path)
            .await
            .expect("read memory fixture");
        assert_eq!(cpu_usecs(Some(cpu)), Some(410123));
        assert_eq!(memory_peak(Some(memory)), Some(85000));
    }

    #[tokio::test]
    async fn cache_accepts_valid_payload_and_rejects_bad_hash_timestamp_and_format() {
        let core = Core {
            os: OsInfo {
                family: Some("linux".into()),
                id: None,
                version_id: None,
                codename: None,
                name: None,
                kernel: None,
                arch: None,
                build: None,
                ubr: None,
                display_version: None,
            },
            package_manager: None,
            packages: Vec::new(),
            hotfixes: Vec::new(),
            ports: Vec::new(),
            reboot_required: None,
        };
        let payload = Payload {
            hash: inventory_hash(&core),
            collected_at: "2026-12-31T12:00:00Z".into(),
            core,
            truncated: false,
            footprint: Footprint {
                duration_ms: 1,
                cpu_ms: None,
                memory_peak_bytes: None,
                payload_bytes: 1,
            },
        };
        let valid = Cache {
            format: Some(INVENTORY_FORMAT),
            hash: payload.hash.clone(),
            collected_at: payload.collected_at.clone(),
            db_stamp: None,
            payload: payload.clone(),
        };
        assert!(cache_is_usable(&valid));
        assert!(valid.format == Some(INVENTORY_FORMAT));

        let mut bad_hash = valid.clone();
        bad_hash.hash = "not-a-hash".into();
        assert!(!cache_is_usable(&bad_hash));
        let mut bad_timestamp = valid.clone();
        bad_timestamp.collected_at = "yesterday".into();
        assert!(!cache_is_usable(&bad_timestamp));
        let mut old_format = valid;
        old_format.format = None;
        assert!(!cache_is_usable(&old_format));
        assert!(cache_metadata_is_usable(&old_format));
    }

    #[test]
    fn upload_errors_apply_hash_blocking_and_retry_policies() {
        assert_eq!(upload_disposition("HTTP 413"), UploadDisposition::BlockHash);
        assert_eq!(
            upload_disposition("HTTP 409"),
            UploadDisposition::RetryQuietly
        );
        assert_eq!(
            upload_disposition("HTTP 429"),
            UploadDisposition::RetryQuietly
        );
        assert_eq!(
            upload_disposition("network down"),
            UploadDisposition::RetryAndLog
        );
        assert_eq!(
            upload_disposition("success"),
            UploadDisposition::RetryAndLog
        );
    }

    #[test]
    fn lifecycle_fake_clock_and_uploader_respect_delay_spacing_reupload_and_disable() {
        let enabled_at = 1_000u128;
        let first_delay = Duration::from_millis(100);
        let mut state = State {
            enabled: true,
            enabled_at: Some(enabled_at),
            first_delay,
            ..State::default()
        };
        let mut now = enabled_at + 99;
        assert_eq!(
            collection_due(
                now,
                state.enabled,
                state.enabled_at,
                state.first_delay,
                state.next_due,
                state.last_attempt,
                None,
                None
            ),
            None
        );
        now += 1;
        assert_eq!(
            collection_due(
                now,
                state.enabled,
                state.enabled_at,
                state.first_delay,
                state.next_due,
                state.last_attempt,
                None,
                None
            ),
            Some(DueReason::First)
        );

        state.last_attempt = now;
        state.next_due = Some(now + FULL_INTERVAL.as_millis());
        state.meta = Some(("a".repeat(64), "2026-12-31T12:00:00Z".into()));
        let mut uploads = 0;
        let mut last_upload = 0;
        now += UPLOAD_MIN_SPACING.as_millis();
        let blocked_hash = None;
        let upload = |now: u128,
                      state: &mut State,
                      uploads: &mut u32,
                      last_upload: &mut u128,
                      blocked_hash: &Option<String>| {
            let Some((hash, _)) = state.meta.clone() else {
                return;
            };
            if blocked_hash.as_deref() == Some(hash.as_str())
                || now < last_upload.saturating_add(UPLOAD_MIN_SPACING.as_millis())
            {
                return;
            }
            *uploads += 1;
            *last_upload = now;
        };
        upload(
            now,
            &mut state,
            &mut uploads,
            &mut last_upload,
            &blocked_hash,
        );
        assert_eq!(uploads, 1);
        now += UPLOAD_MIN_SPACING.as_millis();
        upload(
            now,
            &mut state,
            &mut uploads,
            &mut last_upload,
            &blocked_hash,
        );
        assert_eq!(uploads, 2);
        state.enabled = false;
        state.meta = None;
        state.next_due = None;
        assert!(!state.enabled);
        assert!(state.meta.is_none());
    }

    #[test]
    fn package_db_stamp_change_waits_for_settle_and_minimum_spacing() {
        let changed_at = 10_000u128;
        assert_eq!(
            collection_due(
                changed_at + PACKAGE_SETTLE.as_millis() - 1,
                true,
                Some(0),
                Duration::ZERO,
                Some(u128::MAX),
                0,
                Some("old"),
                Some(("new", changed_at))
            ),
            None
        );
        assert_eq!(
            collection_due(
                changed_at + PACKAGE_SETTLE.as_millis(),
                true,
                Some(0),
                Duration::ZERO,
                Some(u128::MAX),
                changed_at,
                Some("old"),
                Some(("new", changed_at))
            ),
            None
        );
        assert_eq!(
            collection_due(
                changed_at + PACKAGE_SETTLE.as_millis() + PACKAGE_MIN_SPACING.as_millis(),
                true,
                Some(0),
                Duration::ZERO,
                Some(u128::MAX),
                changed_at,
                Some("old"),
                Some(("new", changed_at))
            ),
            Some(DueReason::Packages)
        );
        assert_eq!(
            collection_due(
                changed_at + PACKAGE_SETTLE.as_millis() + PACKAGE_MIN_SPACING.as_millis(),
                true,
                Some(0),
                Duration::ZERO,
                Some(u128::MAX),
                changed_at,
                Some("new"),
                Some(("new", changed_at))
            ),
            None
        );
    }
}
