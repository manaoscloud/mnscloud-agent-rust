//! Typed privileged root helper for the unprivileged agent.

use minisign_verify::{PublicKey, Signature};
use rustix::net::sockopt::socket_peercred;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::Command,
    time::Duration,
};
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};

pub const DEFAULT_SOCKET: &str = "/run/mnscloud-agent-rust/helper.sock";
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
pub const MAX_OUTPUT_BYTES: usize = MAX_RESPONSE_BYTES;

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("failed to serialize helper frame: {0}")]
    Serialize(#[source] serde_json::Error),
    #[error("failed to deserialize helper frame: {0}")]
    Deserialize(#[source] serde_json::Error),
    #[error("helper frame body is {length} bytes, exceeding the {limit}-byte limit")]
    BodyTooLarge { length: usize, limit: usize },
    #[error("helper frame body length {length} cannot fit in a u32 length prefix")]
    LengthOverflow { length: usize },
    #[error("helper frame has a truncated length prefix: {actual} of 4 bytes")]
    TruncatedLengthPrefix { actual: usize },
    #[error("helper frame declares a {length}-byte body, exceeding the {limit}-byte limit")]
    DeclaredBodyTooLarge { length: usize, limit: usize },
    #[error("helper frame body is truncated: expected {expected} bytes, got {actual}")]
    TruncatedBody { expected: usize, actual: usize },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub enum Operation {
    Ping,
    ActivateRelease { version: String },
    RollbackRelease,
    RestartAgent,
    UnitStatus { unit: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub operation: Operation,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnitStatus {
    #[serde(rename = "activeState")]
    pub active_state: String,
    #[serde(rename = "subState")]
    pub sub_state: String,
    #[serde(rename = "mainPID")]
    pub main_pid: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ResultValue {
    Version(String),
    Activated(String),
    RolledBack(String),
    Restarted,
    Status(UnitStatus),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ErrorCode {
    InvalidRequest,
    Unauthorized,
    InvalidVersion,
    InvalidUnit,
    VerificationFailed,
    NotFound,
    RollbackUnavailable,
    OperationFailed,
    Timeout,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorValue {
    pub code: ErrorCode,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Response {
    pub result: Option<ResultValue>,
    pub error: Option<ErrorValue>,
}

pub fn encode_frame<T: Serialize>(value: &T, limit: usize) -> Result<Vec<u8>, FrameError> {
    let body = serde_json::to_vec(value).map_err(FrameError::Serialize)?;
    if body.len() > limit {
        return Err(FrameError::BodyTooLarge {
            length: body.len(),
            limit,
        });
    }
    let length =
        u32::try_from(body.len()).map_err(|_| FrameError::LengthOverflow { length: body.len() })?;
    let mut frame = length.to_be_bytes().to_vec();
    frame.extend(body);
    Ok(frame)
}
pub fn decode_frame<T: DeserializeOwned>(frame: &[u8], limit: usize) -> Result<T, FrameError> {
    if frame.len() < 4 {
        return Err(FrameError::TruncatedLengthPrefix {
            actual: frame.len(),
        });
    }
    let length = u32::from_be_bytes(frame[..4].try_into().expect("four bytes")) as usize;
    if length > limit {
        return Err(FrameError::DeclaredBodyTooLarge { length, limit });
    }
    if frame.len() - 4 < length {
        return Err(FrameError::TruncatedBody {
            expected: length,
            actual: frame.len() - 4,
        });
    }
    serde_json::from_slice(&frame[4..4 + length]).map_err(FrameError::Deserialize)
}
pub fn encode_request(request: &Request) -> Result<Vec<u8>, FrameError> {
    encode_frame(request, MAX_REQUEST_BYTES)
}
pub fn encode_response(response: &Response) -> Result<Vec<u8>, FrameError> {
    encode_frame(response, MAX_RESPONSE_BYTES)
}

#[derive(Debug, Clone)]
pub struct HelperConfig {
    pub socket: PathBuf,
    pub agent_user: String,
    pub releases_root: PathBuf,
    pub state_dir: PathBuf,
    pub trusted_keys: Vec<String>,
    pub operation_timeout: Duration,
    pub version: String,
}
impl Default for HelperConfig {
    fn default() -> Self {
        Self {
            socket: DEFAULT_SOCKET.into(),
            agent_user: "mnscloud-agent".into(),
            releases_root: "/opt/mnscloud/agent-rust/releases".into(),
            state_dir: "/var/lib/mnscloud/agent-rust".into(),
            trusted_keys: Vec::new(),
            operation_timeout: Duration::from_secs(30),
            version: env!("CARGO_PKG_VERSION").into(),
        }
    }
}

#[derive(Debug, Error)]
pub enum HelperError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("configured agent user does not exist: {0}")]
    User(String),
    #[error("helper server error: {0}")]
    Message(String),
}

pub async fn serve(config: HelperConfig) -> Result<(), HelperError> {
    let agent_uid = nix::unistd::User::from_name(&config.agent_user)
        .map_err(|e| HelperError::Message(e.to_string()))?
        .ok_or_else(|| HelperError::User(config.agent_user.clone()))?
        .uid
        .as_raw();
    if let Some(parent) = config.socket.parent() {
        fs::create_dir_all(parent)?;
    }
    let _ = fs::remove_file(&config.socket);
    let listener = UnixListener::bind(&config.socket)?;
    fs::set_permissions(&config.socket, fs::Permissions::from_mode(0o660))?;
    loop {
        let (stream, _) = listener.accept().await?;
        let cfg = config.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, cfg, agent_uid).await {
                eprintln!("helper connection: {e}");
            }
        });
    }
}

async fn handle_connection(
    mut stream: UnixStream,
    config: HelperConfig,
    agent_uid: u32,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let uid = socket_peercred(&stream)?.uid.as_raw();
    if uid != 0 && uid != agent_uid {
        eprintln!("helper rejected peer uid {uid}");
        return Ok(());
    }
    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix).await?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length > MAX_REQUEST_BYTES {
        return Err(FrameError::DeclaredBodyTooLarge {
            length,
            limit: MAX_REQUEST_BYTES,
        }
        .into());
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await?;
    let request: Request = serde_json::from_slice(&body)?;
    let response = match tokio::time::timeout(
        config.operation_timeout,
        execute(&request.operation, &config),
    )
    .await
    {
        Ok(r) => r,
        Err(_) => Response::error(ErrorCode::Timeout, "operation timed out"),
    };
    stream.write_all(&encode_response(&response)?).await?;
    Ok(())
}

impl Response {
    fn ok(result: ResultValue) -> Self {
        Self {
            result: Some(result),
            error: None,
        }
    }
    fn error(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            result: None,
            error: Some(ErrorValue {
                code,
                message: message.into(),
            }),
        }
    }
}
async fn execute(operation: &Operation, config: &HelperConfig) -> Response {
    match operation {
        Operation::Ping => Response::ok(ResultValue::Version(config.version.clone())),
        Operation::ActivateRelease { version } => match activate(version, config) {
            Ok(()) => Response::ok(ResultValue::Activated(version.clone())),
            Err((c, m)) => Response::error(c, m),
        },
        Operation::RollbackRelease => match rollback(config) {
            Ok(v) => Response::ok(ResultValue::RolledBack(v)),
            Err((c, m)) => Response::error(c, m),
        },
        Operation::RestartAgent => command("restart", "mnscloud-agent-rust.service")
            .map(|_| Response::ok(ResultValue::Restarted))
            .unwrap_or_else(|e| Response::error(ErrorCode::OperationFailed, e)),
        Operation::UnitStatus { unit } => match unit_status(unit) {
            Ok(v) => Response::ok(ResultValue::Status(v)),
            Err((c, m)) => Response::error(c, m),
        },
    }
}

pub fn valid_version(version: &str) -> bool {
    semver::Version::parse(version).is_ok()
}
fn activate(version: &str, config: &HelperConfig) -> Result<(), (ErrorCode, String)> {
    if !valid_version(version) {
        return Err((ErrorCode::InvalidVersion, "version must be semver".into()));
    }
    let release = config.releases_root.join(version);
    let binary = release.join("mnscloud-agent-rust");
    if !release.is_dir() || !binary.is_file() {
        return Err((ErrorCode::NotFound, "release is missing".into()));
    }
    let sums = release.join("SHA256SUMS");
    let sig = release.join("SHA256SUMS.minisig");
    let sum_bytes = fs::read(&sums).map_err(|e| (ErrorCode::VerificationFailed, e.to_string()))?;
    let signature =
        Signature::from_file(&sig).map_err(|e| (ErrorCode::VerificationFailed, e.to_string()))?;
    let verified = config
        .trusted_keys
        .iter()
        .filter_map(|k| PublicKey::from_base64(k).ok())
        .any(|k| k.verify(&sum_bytes, &signature, false).is_ok());
    if !verified {
        return Err((
            ErrorCode::VerificationFailed,
            "SHA256SUMS signature is not trusted".into(),
        ));
    }
    let expected = String::from_utf8_lossy(&sum_bytes)
        .lines()
        .find_map(|line| {
            let mut p = line.split_whitespace();
            let hash = p.next()?;
            let name = p.next()?.trim_start_matches('*');
            (name == "mnscloud-agent-rust").then(|| hash.to_owned())
        })
        .ok_or_else(|| {
            (
                ErrorCode::VerificationFailed,
                "binary hash is absent".into(),
            )
        })?;
    let mut file =
        File::open(&binary).map_err(|e| (ErrorCode::VerificationFailed, e.to_string()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0; 8192];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| (ErrorCode::VerificationFailed, e.to_string()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    if format!("{:x}", hasher.finalize()) != expected {
        return Err((ErrorCode::VerificationFailed, "binary hash mismatch".into()));
    }
    fs::create_dir_all(&config.state_dir)
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    let min = config.state_dir.join("min-version");
    if min.is_file() {
        let floor =
            fs::read_to_string(&min).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
        if version < floor.trim() {
            return Err((
                ErrorCode::InvalidVersion,
                "release is below anti-rollback floor".into(),
            ));
        }
    }
    let current = config.releases_root.join("current");
    let previous = config.releases_root.join("previous");
    let tmp = config
        .releases_root
        .join(format!(".current-{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    std::os::unix::fs::symlink(version, &tmp)
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    if current.exists() {
        let old =
            fs::read_link(&current).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
        let _ = fs::remove_file(&previous);
        std::os::unix::fs::symlink(old, &previous)
            .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    }
    fs::rename(&tmp, &current).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    File::open(&config.releases_root)
        .and_then(|f| f.sync_all())
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    Ok(())
}
fn rollback(config: &HelperConfig) -> Result<String, (ErrorCode, String)> {
    let target = fs::read_link(config.releases_root.join("previous")).map_err(|_| {
        (
            ErrorCode::RollbackUnavailable,
            "previous release is unavailable".into(),
        )
    })?;
    let tmp = config
        .releases_root
        .join(format!(".current-{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    std::os::unix::fs::symlink(&target, &tmp)
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    fs::rename(&tmp, config.releases_root.join("current"))
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    File::open(&config.releases_root)
        .and_then(|f| f.sync_all())
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    Ok(target.to_string_lossy().into())
}
fn command(action: &str, unit: &str) -> Result<(), String> {
    Command::new("systemctl")
        .arg(action)
        .arg(unit)
        .status()
        .map_err(|e| e.to_string())
        .and_then(|s| {
            s.success()
                .then_some(())
                .ok_or_else(|| format!("systemctl exited {s}"))
        })
}
fn unit_status(unit: &str) -> Result<UnitStatus, (ErrorCode, String)> {
    if unit.len() > 128
        || !unit.ends_with(".service")
        || !unit[..unit.len() - 8]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "@._-".contains(c))
    {
        return Err((
            ErrorCode::InvalidUnit,
            "unit name is not allowlisted".into(),
        ));
    }
    let out = Command::new("systemctl")
        .args(["show", unit, "--property=ActiveState,SubState,MainPID"])
        .output()
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    if !out.status.success() {
        return Err((ErrorCode::OperationFailed, "systemctl show failed".into()));
    }
    let mut active = String::new();
    let mut sub = String::new();
    let mut pid = 0;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(v) = line.strip_prefix("ActiveState=") {
            active = v.into();
        } else if let Some(v) = line.strip_prefix("SubState=") {
            sub = v.into();
        } else if let Some(v) = line.strip_prefix("MainPID=") {
            pid = v.parse().unwrap_or(0);
        }
    }
    Ok(UnitStatus {
        active_state: active,
        sub_state: sub,
        main_pid: pid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn version_rejects_paths() {
        assert!(valid_version("1.2.3"));
        assert!(!valid_version("../x"));
        assert!(!valid_version("1.2.3/../../x"));
    }
    #[test]
    fn unknown_operations_are_rejected() {
        assert!(serde_json::from_str::<Request>(r#"{"operation":"Nope"}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"Ping","extra":1}"#).is_err());
    }
}

#[cfg(test)]
mod framing_tests {
    use super::*;

    #[test]
    fn request_limit_is_enforced_before_decode() {
        let length = (MAX_REQUEST_BYTES + 1) as u32;
        assert!(matches!(
            decode_frame::<Request>(&length.to_be_bytes(), MAX_REQUEST_BYTES),
            Err(FrameError::DeclaredBodyTooLarge { .. })
        ));
    }

    #[test]
    fn response_limit_is_one_mib() {
        assert_eq!(MAX_RESPONSE_BYTES, 1024 * 1024);
    }
}
