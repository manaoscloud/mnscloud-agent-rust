//! Bounded journald-to-Logs-node shipping. This runs in the unprivileged Agent.

use crate::{crypto, CapabilityHandler, HandlerError, HandlerFuture, HandlerJob, ProgressReporter};
use base64::{engine::general_purpose::STANDARD, Engine};
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, LazyLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    process::Command,
    sync::watch,
    time,
};
use tokio_rustls::rustls::{
    pki_types::{CertificateDer, ServerName},
    ClientConfig, RootCertStore,
};

pub const JOURNAL_SHIP_CAPABILITY: &str = "mnscloud.logs.journal.ship.v1";
pub const JOURNAL_CONFIG_PATH: &str = "/agent/logs/journal-config";
pub const LOGS_REFRESH_JOB_TYPE: &str = "logs.config.refresh";
const UNIT_PATTERN: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789@._:-";
const MAX_LINE_BYTES: usize = 256 * 1024;
const MAX_MESSAGE_BYTES: usize = 64 * 1024;
const MAX_CONFIG_BYTES: usize = 2 * 1024 * 1024;
const MAX_SOURCES: usize = 128;
const MAX_CA_PEM_BYTES: usize = 128 * 1024;
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

struct MaskRegexes {
    scheme: Regex,
    quoted_double: Regex,
    quoted_single: Regex,
    unquoted: Regex,
    private_key: Regex,
}

static MASK_REGEXES: LazyLock<MaskRegexes> = LazyLock::new(|| {
    let keys = r"password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?token|client[_-]?secret|authorization";
    MaskRegexes {
        scheme: Regex::new(r"(?i)(bearer|basic)\s+[A-Za-z0-9._~+/-]+=*").unwrap(),
        quoted_double: Regex::new(&format!(
            r#"(?i)((?:["']?)(?:{keys})(?:["']?\s*[:=]\s*)("))[^"']*"#
        ))
        .unwrap(),
        quoted_single: Regex::new(&format!(
            r#"(?i)((?:["']?)(?:{keys})(?:["']?\s*[:=]\s*)('))[^"']*'"#
        ))
        .unwrap(),
        unquoted: Regex::new(&format!(
            r#"(?i)((?:["']?)(?:{keys})(?:["']?\s*[:=]\s*))([^\s,;}}]*)"#
        ))
        .unwrap(),
        private_key: Regex::new(r"(?s)-----BEGIN [^-]+-----.*?-----END [^-]+-----").unwrap(),
    }
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalSourceConfig {
    pub source_uuid: String,
    pub source_address: String,
    pub node_address: String,
    pub node_port: u16,
    pub ca_pem: String,
    pub ca_fingerprint: String,
    pub min_priority: u8,
    pub units_allow: Vec<String>,
    pub units_deny: Vec<String>,
    pub rate_limit: u32,
    pub source_revision: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JournalConfig {
    pub revision: String,
    pub sources: Vec<JournalSourceConfig>,
    pub unavailable: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct JournalShipperStats {
    pub sent: u64,
    pub dropped: u64,
    pub errors: u64,
}

fn string(value: Option<&Value>) -> String {
    value
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_owned()
}

fn safe_host(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && !value
            .chars()
            .any(|c| c.is_whitespace() || c == '/' || c == '\\')
}

fn valid_unit(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| UNIT_PATTERN.as_bytes().contains(&byte))
}

fn filtered_units(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .take(256)
                .map(|item| string(Some(item)))
                .filter(|item| valid_unit(item))
                .collect()
        })
        .unwrap_or_default()
}

fn parse_source(value: &Value) -> Option<JournalSourceConfig> {
    let row = value.as_object()?;
    let uuid = string(row.get("sourceUUID"));
    let source_address = string(row.get("sourceAddress"));
    let node_address = string(row.get("nodeAddress"));
    let port = row.get("nodePort").and_then(Value::as_u64)?;
    let priority = numeric_value(row.get("minPriority")).unwrap_or(6.0);
    let rate = row.get("rateLimit").and_then(Value::as_u64).unwrap_or(200);
    let ca_pem = string(row.get("caPem"));
    let fingerprint = string(row.get("caFingerprint"))
        .to_ascii_lowercase()
        .replace(':', "");
    if uuid.len() < 8
        || uuid.len() > 128
        || !uuid.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        || !safe_host(&source_address)
        || !safe_host(&node_address)
        || !(1..=65535).contains(&port)
        || !(0.0..=7.0).contains(&priority)
        || priority.fract() != 0.0
        || rate == 0
        || rate > 5000
        || ca_pem.is_empty()
        || ca_pem.len() > MAX_CA_PEM_BYTES
        || fingerprint.len() != 64
        || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    Some(JournalSourceConfig {
        source_uuid: uuid,
        source_address,
        node_address,
        node_port: port as u16,
        ca_pem,
        ca_fingerprint: fingerprint,
        min_priority: priority as u8,
        units_allow: filtered_units(row.get("unitsAllow")),
        units_deny: filtered_units(row.get("unitsDeny")),
        rate_limit: rate as u32,
        source_revision: string(row.get("sourceRevision")),
    })
}

pub fn parse_journal_config(payload: &Value) -> Result<JournalConfig, String> {
    let root = payload
        .as_object()
        .ok_or_else(|| "Journal config must be an object.".to_owned())?;
    let data = root.get("data").and_then(Value::as_object).unwrap_or(root);
    let rows = data
        .get("sources")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if rows.len() > MAX_SOURCES {
        return Err("Journal config contains too many sources.".into());
    }
    if rows.iter().any(|row| {
        row.get("caPem")
            .and_then(Value::as_str)
            .is_some_and(|ca| ca.len() > MAX_CA_PEM_BYTES)
    }) {
        return Err("Journal config contains an oversized CA certificate.".into());
    }
    Ok(JournalConfig {
        revision: string(data.get("revision")),
        sources: rows.iter().filter_map(parse_source).collect(),
        unavailable: false,
    })
}

fn numeric_value(value: Option<&Value>) -> Option<f64> {
    match value {
        Some(Value::Number(value)) => value.as_f64(),
        Some(Value::String(value)) => value.parse().ok().filter(|value: &f64| value.is_finite()),
        Some(Value::Null) => Some(0.0),
        _ => None,
    }
}

pub fn priority_of(entry: &Value) -> i64 {
    numeric_value(entry.get("PRIORITY"))
        .filter(|value| value.is_finite())
        .filter(|value| value.fract() == 0.0)
        .map(|value| value as i64)
        .unwrap_or(6)
}

pub fn mask_journal_message(message: &str, agent_token: &str) -> String {
    let mut masked = if agent_token.is_empty() {
        message.to_owned()
    } else {
        message.replace(agent_token, "[REDACTED]")
    };
    let patterns = &*MASK_REGEXES;
    masked = patterns
        .scheme
        .replace_all(&masked, "${1} [REDACTED]")
        .into_owned();
    masked = patterns
        .quoted_double
        .replace_all(&masked, "${1}[REDACTED]${2}")
        .into_owned();
    masked = patterns
        .quoted_single
        .replace_all(&masked, "${1}[REDACTED]${2}")
        .into_owned();
    masked = patterns
        .unquoted
        .replace_all(&masked, "${1}[REDACTED]")
        .into_owned();
    patterns
        .private_key
        .replace_all(&masked, "[REDACTED_KEY]")
        .into_owned()
}

fn timestamp(entry: &Value) -> String {
    entry
        .get("__REALTIME_TIMESTAMP")
        .and_then(Value::as_u64)
        .filter(|v| *v > 0)
        .and_then(|v| std::time::UNIX_EPOCH.checked_add(Duration::from_micros(v)))
        .map(chrono_like)
        .unwrap_or_else(|| chrono_like(SystemTime::now()))
}

fn chrono_like(time: SystemTime) -> String {
    let duration = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = duration.as_secs() as i64;
    let days = seconds.div_euclid(86_400);
    let day_seconds = seconds.rem_euclid(86_400);
    let z = days + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }).div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096).div_euclid(365);
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let month = (5 * doy + 2).div_euclid(153);
    let day = doy - (153 * month + 2).div_euclid(5) + 1;
    let year = year + if month < 10 { 0 } else { 1 };
    let month = month + if month < 10 { 3 } else { -9 };
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        day_seconds / 3600,
        (day_seconds / 60) % 60,
        day_seconds % 60,
        duration.subsec_millis()
    )
}

pub fn journal_entry_to_frame(
    entry: &Value,
    source: &JournalSourceConfig,
    agent_token: &str,
) -> Option<(String, String)> {
    let unit = string(
        entry
            .get("SYSTEMD_UNIT")
            .or_else(|| entry.get("_SYSTEMD_UNIT")),
    );
    if !unit.is_empty() && !valid_unit(&unit)
        || !source.units_allow.is_empty() && !source.units_allow.contains(&unit)
        || source.units_deny.contains(&unit)
        || priority_of(entry) > i64::from(source.min_priority)
    {
        return None;
    }
    let message = collapse_newlines(&mask_journal_message(
        &string(entry.get("MESSAGE")),
        agent_token,
    ));
    let message = message
        .char_indices()
        .take_while(|(index, _)| *index < MAX_MESSAGE_BYTES)
        .map(|(_, character)| character)
        .collect::<String>();
    let app = string(entry.get("SYSLOG_IDENTIFIER"))
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect::<String>();
    let procid = string(entry.get("_PID"))
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(32)
        .collect::<String>();
    let host = source
        .source_address
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(255)
        .collect::<String>();
    let frame = format!(
        "<{}>1 {} {} {} {} - {}\n",
        priority_of(entry).clamp(0, 191),
        timestamp(entry),
        if host.is_empty() { "-" } else { &host },
        if app.is_empty() {
            "mnscloud-agent"
        } else {
            &app
        },
        if procid.is_empty() { "-" } else { &procid },
        message
    );
    let cursor = string(entry.get("__CURSOR"));
    Some((format!("{}:{}", frame.len(), frame), cursor))
}

fn collapse_newlines(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut in_newline_run = false;
    for character in value.chars() {
        if matches!(character, '\r' | '\n') {
            if !in_newline_run {
                output.push(' ');
                in_newline_run = true;
            }
        } else {
            output.push(character);
            in_newline_run = false;
        }
    }
    output
}

fn pem_der(pem: &str) -> Result<Vec<u8>, String> {
    let body = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<String>();
    STANDARD
        .decode(body)
        .map_err(|_| "invalid CA certificate".to_owned())
}

fn verify_ca(source: &JournalSourceConfig) -> Result<RootCertStore, String> {
    let der = pem_der(&source.ca_pem).unwrap_or_default();
    let fingerprint = Sha256::digest(&der)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    if fingerprint != source.ca_fingerprint {
        return Err("Logs node CA fingerprint mismatch.".into());
    }
    if der.is_empty() {
        return Err("invalid CA certificate".into());
    }
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(der))
        .map_err(|_| "invalid CA certificate".to_owned())?;
    Ok(roots)
}

async fn connect(
    source: &JournalSourceConfig,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let roots = verify_ca(source)?;
    let config = ClientConfig::builder_with_provider(crypto::provider_arc())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let stream = time::timeout(
        Duration::from_secs(10),
        TcpStream::connect((source.node_address.as_str(), source.node_port)),
    )
    .await
    .map_err(|_| "Logs node connection timed out.".to_owned())?
    .map_err(|e| e.to_string())?;
    let name = ServerName::try_from(source.node_address.clone())
        .map_err(|_| "invalid Logs node TLS name".to_owned())?;
    time::timeout(
        Duration::from_secs(10),
        tokio_rustls::TlsConnector::from(Arc::new(config)).connect(name, stream),
    )
    .await
    .map_err(|_| "Logs node TLS connection timed out.".to_owned())?
    .map_err(|e| e.to_string())
}

enum Line {
    Eof,
    Data(Vec<u8>),
    Oversized,
}
async fn bounded_line<R: AsyncBufRead + Unpin>(reader: &mut R) -> io::Result<Line> {
    let mut bytes = Vec::new();
    let mut oversized = false;
    loop {
        let buffer = reader.fill_buf().await?;
        if buffer.is_empty() {
            return Ok(if bytes.is_empty() {
                Line::Eof
            } else {
                Line::Data(bytes)
            });
        }
        let newline = buffer.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(buffer.len(), |position| position + 1);
        if !oversized {
            if bytes.len() + take > MAX_LINE_BYTES {
                oversized = true;
            } else {
                bytes.extend_from_slice(&buffer[..take]);
            }
        }
        reader.consume(take);
        if newline.is_some() {
            return Ok(if oversized {
                Line::Oversized
            } else {
                Line::Data(bytes)
            });
        }
    }
}

async fn write_cursor(path: &Path, cursor: &str) -> io::Result<()> {
    ensure_cursor_path(path)?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temp = path.with_extension(format!("cursor.{}.{}.tmp", std::process::id(), nonce));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    file.write_all(format!("{cursor}\n").as_bytes())?;
    file.sync_all()?;
    fs::rename(&temp, path)?;
    let _ =
        fs::File::open(path.parent().unwrap_or(Path::new("."))).and_then(|file| file.sync_all());
    Ok(())
}

fn ensure_directory(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "journal state directory must not be a symlink",
        )),
        Ok(metadata) if !metadata.is_dir() => Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            "journal state path is not a directory",
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(path)?;
            ensure_directory(path)
        }
        Err(error) => Err(error),
    }
}

fn ensure_cursor_path(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "journal cursor must not be a symlink",
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

async fn ship_once(
    source: JournalSourceConfig,
    cursor_path: PathBuf,
    command: String,
    agent_token: String,
    mut stop: watch::Receiver<bool>,
) -> JournalShipperStats {
    let mut stats = JournalShipperStats::default();
    if ensure_cursor_path(&cursor_path).is_err() {
        stats.errors += 1;
        return stats;
    }
    let cursor = fs::read_to_string(&cursor_path)
        .unwrap_or_default()
        .trim()
        .to_owned();
    if cursor_path.is_file() {
        let _ = fs::set_permissions(&cursor_path, fs::Permissions::from_mode(0o600));
    }
    let mut args = vec!["--follow".into(), "--output=json".into()];
    if !cursor.is_empty() {
        args.extend(["--after-cursor".into(), cursor]);
    }
    let mut tls = match connect(&source).await {
        Ok(value) => value,
        Err(_) => {
            stats.errors += 1;
            return stats;
        }
    };
    let mut child = match Command::new(command)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .process_group(0)
        .spawn()
    {
        Ok(value) => value,
        Err(_) => {
            stats.errors += 1;
            return stats;
        }
    };
    let Some(stdout) = child.stdout.take() else {
        stats.errors += 1;
        return stats;
    };
    let mut reader = BufReader::new(stdout);
    let mut tokens = source.rate_limit as f64;
    let mut last = std::time::Instant::now();
    loop {
        let line = tokio::select! { result = bounded_line(&mut reader) => result, changed = stop.changed() => { let _ = changed; break; } };
        let Ok(line) = line else {
            stats.errors += 1;
            break;
        };
        let line = match line {
            Line::Eof => break,
            Line::Oversized => {
                stats.dropped += 1;
                continue;
            }
            Line::Data(line) => line,
        };
        let Ok(value) = serde_json::from_slice::<Value>(&line) else {
            stats.dropped += 1;
            continue;
        };
        let Some((frame, cursor)) = journal_entry_to_frame(&value, &source, &agent_token) else {
            continue;
        };
        let elapsed = last.elapsed().as_secs_f64();
        tokens = (tokens + elapsed * source.rate_limit as f64).min(source.rate_limit as f64);
        last = std::time::Instant::now();
        if tokens < 1.0 {
            stats.dropped += 1;
            continue;
        }
        let write = time::timeout(WRITE_TIMEOUT, tls.write_all(frame.as_bytes()));
        let write_result = tokio::select! {
            result = write => result,
            changed = stop.changed() => {
                let _ = changed;
                let _ = tls.shutdown().await;
                break;
            }
        };
        if !matches!(write_result, Ok(Ok(()))) {
            stats.errors += 1;
            break;
        }
        tokens -= 1.0;
        stats.sent += 1;
        if !cursor.is_empty() && write_cursor(&cursor_path, &cursor).await.is_err() {
            stats.errors += 1;
            break;
        }
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
    let _ = tls.shutdown().await;
    stats
}

pub async fn fetch_journal_config(
    api_base: &str,
    token: &str,
    agent_uuid: &str,
    timeout_ms: u64,
) -> Result<JournalConfig, String> {
    let base = api_base
        .trim_end_matches('/')
        .strip_suffix("/api/v1")
        .unwrap_or(api_base.trim_end_matches('/'));
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(timeout_ms))
        .build()
        .map_err(|e| e.to_string())?;
    let response = client
        .get(format!("{base}/api/v1{JOURNAL_CONFIG_PATH}"))
        .bearer_auth(token)
        .header("x-mnscloud-agent-uuid", agent_uuid)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(JournalConfig {
            unavailable: true,
            ..Default::default()
        });
    }
    if !response.status().is_success() {
        return Err(format!(
            "Journal config returned HTTP {}.",
            response.status()
        ));
    }
    if response
        .content_length()
        .is_some_and(|length| length as usize > MAX_CONFIG_BYTES)
    {
        return Err("Journal config response is too large.".into());
    }
    let mut body = Vec::new();
    let mut response = response;
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        if body.len() + chunk.len() > MAX_CONFIG_BYTES {
            return Err("Journal config response is too large.".into());
        }
        body.extend_from_slice(&chunk);
    }
    parse_journal_config(&serde_json::from_slice(&body).map_err(|e| e.to_string())?)
}

pub fn cursor_path(state_dir: &Path, source_uuid: &str) -> PathBuf {
    state_dir
        .join("journal-cursors")
        .join(format!("{source_uuid}.cursor"))
}

pub struct JournalShipManager {
    revision: Option<String>,
    stop: watch::Sender<bool>,
    tasks: HashMap<String, tokio::task::JoinHandle<()>>,
    state_dir: PathBuf,
    command: String,
    agent_token: String,
}
impl JournalShipManager {
    pub fn new(state_dir: impl Into<PathBuf>, agent_token: String) -> Self {
        let (stop, _) = watch::channel(false);
        Self {
            revision: None,
            stop,
            tasks: HashMap::new(),
            state_dir: state_dir.into(),
            command: "journalctl".into(),
            agent_token,
        }
    }
    pub async fn apply(&mut self, config: JournalConfig) -> io::Result<bool> {
        if config.unavailable {
            self.revision = None;
            self.stop_tasks().await;
            return Ok(true);
        }
        if self.revision.as_deref() == Some(config.revision.as_str()) {
            return Ok(false);
        }
        self.revision = Some(config.revision);
        self.stop_tasks().await;
        let dir = self.state_dir.join("journal-cursors");
        ensure_directory(&self.state_dir)?;
        ensure_directory(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        let (stop, _) = watch::channel(false);
        self.stop = stop;
        for source in config.sources {
            let source_id = source.source_uuid.clone();
            let path = cursor_path(&self.state_dir, &source_id);
            let token = self.agent_token.clone();
            let command = self.command.clone();
            let mut receiver = self.stop.subscribe();
            let task = tokio::spawn(async move {
                let mut backoff = Duration::from_secs(1);
                loop {
                    let result = ship_once(
                        source.clone(),
                        path.clone(),
                        command.clone(),
                        token.clone(),
                        receiver.clone(),
                    )
                    .await;
                    if *receiver.borrow() {
                        break;
                    }
                    if result.errors > 0 {
                        backoff = (backoff * 2).min(Duration::from_secs(60));
                    } else {
                        backoff = Duration::from_secs(1);
                    }
                    tokio::select! { _ = time::sleep(backoff) => {}, _ = receiver.changed() => break }
                }
            });
            self.tasks.insert(source_id, task);
        }
        Ok(true)
    }
    async fn stop_tasks(&mut self) {
        let _ = self.stop.send(true);
        for (_, task) in self.tasks.drain() {
            task.abort();
            let _ = task.await;
        }
    }
}
pub struct JournalShipDeclaration;
impl CapabilityHandler for JournalShipDeclaration {
    fn id(&self) -> &'static str {
        JOURNAL_SHIP_CAPABILITY
    }
    fn execute(&self, _job: HandlerJob, _progress: Arc<dyn ProgressReporter>) -> HandlerFuture {
        Box::pin(async {
            Err(HandlerError::Message(
                "journal shipping is not a leased job".to_owned(),
            ))
        })
    }
}

pub struct LogsConfigRefreshHandler;
impl CapabilityHandler for LogsConfigRefreshHandler {
    fn id(&self) -> &'static str {
        LOGS_REFRESH_JOB_TYPE
    }
    fn capability(&self) -> &'static str {
        "security.logs.read"
    }
    fn execute(&self, _job: HandlerJob, _progress: Arc<dyn ProgressReporter>) -> HandlerFuture {
        Box::pin(async move {
            let unit = "mnscloud-logs-config.service";
            let installed = [
                format!("/etc/systemd/system/{unit}"),
                format!("/lib/systemd/system/{unit}"),
                format!("/usr/lib/systemd/system/{unit}"),
            ]
            .iter()
            .any(|path| Path::new(path).is_file());
            if !installed {
                return Ok(serde_json::json!({"started": false}));
            }
            let started = Command::new("systemctl")
                .args(["start", "--no-block", unit])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await
                .map(|status| status.success())
                .unwrap_or(false);
            Ok(serde_json::json!({"started": started}))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn source() -> JournalSourceConfig {
        JournalSourceConfig {
            source_uuid: "11111111-1111-1111-1111-111111111111".into(),
            source_address: "127.0.0.1".into(),
            node_address: "localhost".into(),
            node_port: 6514,
            ca_pem: "ca".into(),
            ca_fingerprint: "a".repeat(64),
            min_priority: 6,
            units_allow: vec![],
            units_deny: vec![],
            rate_limit: 200,
            source_revision: "r1".into(),
        }
    }
    #[test]
    fn malformed_config_is_fail_closed() {
        let value = serde_json::json!({"data":{"revision":"r","sources":[{"sourceUUID":"bad"}, {"sourceUUID":"11111111-1111-1111-1111-111111111111","sourceAddress":"a","nodeAddress":"b","nodePort":443,"caPem":"x","caFingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}});
        assert_eq!(parse_journal_config(&value).unwrap().sources.len(), 1);
    }
    #[test]
    fn masking_and_filters_match_deno_shape() {
        assert_eq!(
            mask_journal_message(
                "{\"password\":\"s3cret\",\"token\":\"agent-token\"} Bearer abc.def",
                "agent-token"
            ),
            "{\"password\":[REDACTED],\"token\":[REDACTED]} Bearer [REDACTED]"
        );
        assert_eq!(
            mask_journal_message("Basic fake.value~not-base64", ""),
            "Basic [REDACTED]"
        );
        assert_eq!(
            mask_journal_message("'password'=s3cret", ""),
            "'password'=[REDACTED]"
        );
        assert_eq!(
            mask_journal_message("api-key: xyz", ""),
            "api-key: [REDACTED]"
        );
        // Built at runtime so secret scanners do not flag a test fixture.
        let kind = ["PRIVATE", "KEY"].join(" ");
        let pem = format!("-----BEGIN {kind}-----fixture-----END {kind}-----");
        assert_eq!(
            mask_journal_message(&format!("private key: {pem}"), ""),
            "private key: [REDACTED_KEY]"
        );
        let mut s = source();
        s.units_allow = vec!["allowed.service".into()];
        s.min_priority = 4;
        assert!(journal_entry_to_frame(
            &serde_json::json!({"SYSTEMD_UNIT":"other.service","PRIORITY":3}),
            &s,
            ""
        )
        .is_none());
        assert!(journal_entry_to_frame(
            &serde_json::json!({"SYSTEMD_UNIT":"allowed.service","PRIORITY":4,"MESSAGE":"password=s3cret"}),
            &s,
            ""
        )
        .is_some());
    }

    #[test]
    fn newlines_collapse_and_priority_matches_deno() {
        assert_eq!(collapse_newlines("a\r\n\n\rb"), "a b");
        assert_eq!(priority_of(&serde_json::json!({"PRIORITY":"9"})), 9);
        let mut s = source();
        let frame =
            journal_entry_to_frame(&serde_json::json!({"PRIORITY":-5,"MESSAGE":"x"}), &s, "")
                .unwrap()
                .0;
        assert!(frame.split_once(':').unwrap().1.starts_with("<0>1 "));
        assert!(
            journal_entry_to_frame(&serde_json::json!({"PRIORITY":200,"MESSAGE":"x"}), &s, "")
                .is_none()
        );
        s.min_priority = 7;
        assert!(journal_entry_to_frame(&serde_json::json!({"PRIORITY":"8"}), &s, "").is_none());
    }

    #[test]
    fn symlinked_cursor_directory_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("journal-cursors")).unwrap();
        assert!(ensure_directory(&dir.path().join("journal-cursors")).is_err());
    }

    #[tokio::test]
    async fn unavailable_config_stops_existing_tasks_before_revision_checks() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = JournalShipManager::new(dir.path(), "token".into());
        assert!(manager
            .apply(JournalConfig {
                revision: "r1".into(),
                sources: vec![source()],
                ..JournalConfig::default()
            })
            .await
            .unwrap());
        assert_eq!(manager.tasks.len(), 1);
        assert!(manager
            .apply(JournalConfig {
                unavailable: true,
                ..JournalConfig::default()
            })
            .await
            .unwrap());
        assert!(manager.tasks.is_empty());
    }

    #[tokio::test]
    async fn valid_empty_revision_restarts_after_unavailable_config() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = JournalShipManager::new(dir.path(), "token".into());
        manager
            .apply(JournalConfig {
                unavailable: true,
                ..JournalConfig::default()
            })
            .await
            .unwrap();
        assert!(manager
            .apply(JournalConfig {
                sources: vec![source()],
                ..JournalConfig::default()
            })
            .await
            .unwrap());
        assert_eq!(manager.tasks.len(), 1);
    }
    #[test]
    fn fingerprint_is_checked_before_tls() {
        assert!(verify_ca(&source()).is_err());
    }
}
