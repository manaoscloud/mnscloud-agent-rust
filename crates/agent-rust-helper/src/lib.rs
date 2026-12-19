//! Typed privileged root helper for the unprivileged agent.

use flate2::read::GzDecoder;
use minisign_verify::{PublicKey, Signature};
use rustix::fs::{fstat, openat, Mode, OFlags, CWD};
use rustix::net::sockopt::socket_peercred;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::Cursor,
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    process::Command,
    time::Duration,
};
use tar::Archive;
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};

pub const DEFAULT_SOCKET: &str = "/run/mnscloud-agent-rust/helper.sock";
pub const DEFAULT_ROOT_STATE_DIR: &str = "/var/lib/mnscloud/agent-rust-helper";
pub const BUILD_TARGET: &str = env!("BUILD_TARGET");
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
    ConfirmUpdate { version: String },
    PeekUpdateOutcome,
    AckUpdateOutcome { version: String },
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
    Version {
        version: String,
        #[serde(rename = "updateInProgress")]
        update_in_progress: bool,
    },
    Activated(String),
    RolledBack(String),
    Restarted,
    Confirmed(String),
    Status(UnitStatus),
    UpdateOutcome(Option<UpdateOutcome>),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateOutcome {
    pub version: String,
    pub outcome: String,
    pub reason: String,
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
    pub agent_uid: u32,
    pub releases_root: PathBuf,
    pub state_dir: PathBuf,
    pub root_state_dir: PathBuf,
    pub staging_dir: PathBuf,
    pub target: String,
    pub trusted_keys: Vec<String>,
    pub operation_timeout: Duration,
    pub request_deadline: Duration,
    pub version: String,
    pub watchdog_deadline_secs: u64,
    pub systemctl_path: PathBuf,
}
impl Default for HelperConfig {
    fn default() -> Self {
        Self {
            socket: DEFAULT_SOCKET.into(),
            agent_user: "mnscloud-agent".into(),
            agent_uid: 0,
            releases_root: "/opt/mnscloud/agent-rust/releases".into(),
            state_dir: "/var/lib/mnscloud/agent-rust".into(),
            root_state_dir: DEFAULT_ROOT_STATE_DIR.into(),
            staging_dir: "/var/lib/mnscloud/agent-rust/staging".into(),
            target: BUILD_TARGET.into(),
            trusted_keys: Vec::new(),
            operation_timeout: Duration::from_secs(30),
            request_deadline: Duration::from_secs(5),
            version: env!("MNSCLOUD_AGENT_VERSION").into(),
            watchdog_deadline_secs: 180,
            systemctl_path: "systemctl".into(),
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
    if !nix::unistd::geteuid().is_root() {
        return Err(HelperError::Message(
            "the helper must run as root (mnscloud-agent-rust-helper.service)".into(),
        ));
    }
    let agent_uid = nix::unistd::User::from_name(&config.agent_user)
        .map_err(|e| HelperError::Message(e.to_string()))?
        .ok_or_else(|| HelperError::User(config.agent_user.clone()))?;
    serve_impl(config, agent_uid.uid.as_raw(), agent_uid.gid.as_raw()).await
}

/// Serve the helper while accepting the supplied uid. This entry point also
/// makes the socket protocol testable without requiring a configured system user.
pub async fn serve_with_uid(config: HelperConfig, agent_uid: u32) -> Result<(), HelperError> {
    serve_impl(config, agent_uid, nix::unistd::getegid().as_raw()).await
}

fn ensure_root_state_dir(path: &Path) -> Result<(), HelperError> {
    if fs::symlink_metadata(path).is_err() {
        fs::create_dir_all(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(HelperError::Message(
            "root state directory must be a real directory".into(),
        ));
    }
    let mode = metadata.permissions().mode() & 0o777;
    let uid = nix::sys::stat::stat(path)
        .map_err(|e| HelperError::Message(e.to_string()))?
        .st_uid;
    let gid = nix::sys::stat::stat(path)
        .map_err(|e| HelperError::Message(e.to_string()))?
        .st_gid;
    let expected_uid = nix::unistd::geteuid().as_raw();
    let expected_gid = nix::unistd::getegid().as_raw();
    if mode & 0o077 != 0 || uid != expected_uid || gid != expected_gid {
        return Err(HelperError::Message(
            "root state directory has unsafe ownership or mode".into(),
        ));
    }
    Ok(())
}

async fn serve_impl(
    mut config: HelperConfig,
    agent_uid: u32,
    agent_gid: u32,
) -> Result<(), HelperError> {
    config.agent_uid = agent_uid;
    ensure_root_state_dir(&config.root_state_dir)?;
    if let Some(parent) = config.socket.parent() {
        fs::create_dir_all(parent)?;
        if nix::unistd::geteuid().is_root() {
            nix::unistd::chown(
                parent,
                Some(nix::unistd::Uid::from_raw(0)),
                Some(nix::unistd::Gid::from_raw(agent_gid)),
            )
            .map_err(|e| HelperError::Message(e.to_string()))?;
        }
        fs::set_permissions(parent, fs::Permissions::from_mode(0o750))?;
    }
    let _ = fs::remove_file(&config.socket);
    let listener = UnixListener::bind(&config.socket)?;
    if nix::unistd::geteuid().is_root() {
        nix::unistd::chown(
            &config.socket,
            Some(nix::unistd::Uid::from_raw(0)),
            Some(nix::unistd::Gid::from_raw(agent_gid)),
        )
        .map_err(|e| HelperError::Message(e.to_string()))?;
    }
    fs::set_permissions(&config.socket, fs::Permissions::from_mode(0o660))?;
    let connections = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
    let state_lock = std::sync::Arc::new(tokio::sync::Mutex::new(()));
    resume_watchdog(&config, state_lock.clone());
    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            continue;
        };
        let cfg = config.clone();
        let lock = state_lock.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle_connection(stream, cfg, agent_uid, lock).await {
                eprintln!("helper connection: {e}");
            }
        });
    }
}

async fn handle_connection(
    mut stream: UnixStream,
    config: HelperConfig,
    agent_uid: u32,
    state_lock: std::sync::Arc<tokio::sync::Mutex<()>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let uid = socket_peercred(&stream)?.uid.as_raw();
    if uid != 0 && uid != agent_uid {
        eprintln!("helper rejected peer uid {uid}");
        return Ok(());
    }
    let request = tokio::time::timeout(config.request_deadline, async {
        let mut prefix = [0; 4];
        stream.read_exact(&mut prefix).await?;
        let length = u32::from_be_bytes(prefix) as usize;
        if length > MAX_REQUEST_BYTES {
            return Err::<Request, Box<dyn std::error::Error + Send + Sync>>(
                FrameError::DeclaredBodyTooLarge {
                    length,
                    limit: MAX_REQUEST_BYTES,
                }
                .into(),
            );
        }
        let mut body = vec![0; length];
        stream.read_exact(&mut body).await?;
        Ok(serde_json::from_slice(&body)?)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "request deadline exceeded"))??;
    let response = match tokio::time::timeout(
        config.operation_timeout,
        execute(&request.operation, &config, state_lock),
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
async fn execute(
    operation: &Operation,
    config: &HelperConfig,
    state_lock: std::sync::Arc<tokio::sync::Mutex<()>>,
) -> Response {
    let serialized = matches!(
        operation,
        Operation::ActivateRelease { .. }
            | Operation::RollbackRelease
            | Operation::ConfirmUpdate { .. }
            | Operation::PeekUpdateOutcome
            | Operation::AckUpdateOutcome { .. }
    );
    let guard = if serialized {
        Some(state_lock.clone().lock_owned().await)
    } else {
        None
    };
    let watchdog_version = match &operation {
        Operation::ActivateRelease { version } => Some(version.clone()),
        _ => None,
    };
    let operation = operation.clone();
    let config = config.clone();
    let watchdog_config = config.clone();
    let response = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        match operation {
            Operation::Ping => Response::ok(ResultValue::Version {
                version: config.version.clone(),
                update_in_progress: config.root_state_dir.join("update-watchdog.json").is_file(),
            }),
            Operation::ActivateRelease { version } => {
                let links = activation_links(&config);
                match activate_release(&version, &config) {
                    Ok(()) => match arm_watchdog(&config, &version) {
                        Ok(()) => Response::ok(ResultValue::Activated(version)),
                        Err((code, message)) => {
                            let _ = restore_activation(&config, &links);
                            Response::error(code, message)
                        }
                    },
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::RollbackRelease => match rollback_release(&config) {
                Ok(v) => Response::ok(ResultValue::RolledBack(v)),
                Err((c, m)) => Response::error(c, m),
            },
            Operation::RestartAgent => command(&config, "restart", "mnscloud-agent-rust.service")
                .map(|_| Response::ok(ResultValue::Restarted))
                .unwrap_or_else(|e| Response::error(ErrorCode::OperationFailed, e)),
            Operation::ConfirmUpdate { version } => match confirm_update(&config, &version) {
                Ok(()) => Response::ok(ResultValue::Confirmed(version)),
                Err((code, message)) => Response::error(code, message),
            },
            Operation::PeekUpdateOutcome => {
                let path = config.root_state_dir.join("self-update-result.json");
                let outcome = fs::read(&path)
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<UpdateOutcome>(&bytes).ok());
                Response::ok(ResultValue::UpdateOutcome(outcome))
            }
            Operation::AckUpdateOutcome { version } => {
                let path = config.root_state_dir.join("self-update-result.json");
                let matches = fs::read(&path)
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<UpdateOutcome>(&bytes).ok())
                    .is_some_and(|outcome| outcome.version == version);
                if matches {
                    match fs::remove_file(path) {
                        Ok(()) => Response::ok(ResultValue::UpdateOutcome(None)),
                        Err(e) => Response::error(ErrorCode::OperationFailed, e.to_string()),
                    }
                } else {
                    Response::ok(ResultValue::UpdateOutcome(None))
                }
            }
            Operation::UnitStatus { unit } => match unit_status(&unit) {
                Ok(v) => Response::ok(ResultValue::Status(v)),
                Err((c, m)) => Response::error(c, m),
            },
        }
    })
    .await
    .unwrap_or_else(|e| Response::error(ErrorCode::OperationFailed, e.to_string()));
    if let Some(version) = watchdog_version {
        if response.error.is_none() {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                spawn_watchdog(watchdog_config, version, state_lock, &handle);
            }
        }
    }
    response
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UpdateWatchdog {
    version: String,
    previous: String,
    #[serde(rename = "deadlineUnix")]
    deadline_unix: u64,
}

fn atomic_json(path: &Path, value: impl Serialize) -> io::Result<()> {
    atomic_bytes(path, &serde_json::to_vec(&value).map_err(io::Error::other)?)
}

fn atomic_bytes(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "state path has no parent"))?;
    create_dir_mode_if_missing(parent, 0o700)?;
    let tmp = parent.join(format!(
        ".{}.tmp-{}",
        path.file_name().unwrap().to_string_lossy(),
        uuid::Uuid::new_v4()
    ));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&tmp, path)?;
    File::open(parent)?.sync_all()
}

fn create_dir_mode(path: &Path, mode: u32) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "directory already exists",
            ))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut missing = Vec::new();
    let mut current = path;
    loop {
        match fs::symlink_metadata(current) {
            Ok(_) => break,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                missing.push(current);
                current = current.parent().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "directory path has no parent")
                })?;
            }
            Err(error) => return Err(error),
        }
    }
    for (index, directory) in missing.iter().rev().enumerate() {
        let directory_mode = if index + 1 == missing.len() {
            mode
        } else {
            0o755
        };
        fs::DirBuilder::new()
            .mode(directory_mode)
            .create(directory)?;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(directory)?;
        file.set_permissions(fs::Permissions::from_mode(directory_mode))?;
    }
    Ok(())
}

fn create_dir_mode_if_missing(path: &Path, mode: u32) -> io::Result<()> {
    match create_dir_mode(path, mode) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

fn arm_watchdog(config: &HelperConfig, version: &str) -> Result<(), (ErrorCode, String)> {
    ensure_root_state_dir(&config.root_state_dir)
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    let previous = fs::read_link(config.releases_root.join("previous"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let watchdog = UpdateWatchdog {
        version: version.into(),
        previous,
        deadline_unix: unix_now() + config.watchdog_deadline_secs,
    };
    atomic_json(
        &config.root_state_dir.join("update-watchdog.json"),
        watchdog,
    )
    .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))
}

#[derive(Debug)]
struct ActivationLinks {
    current: Option<PathBuf>,
    previous: Option<PathBuf>,
}

fn activation_links(config: &HelperConfig) -> ActivationLinks {
    ActivationLinks {
        current: fs::read_link(config.releases_root.join("current")).ok(),
        previous: fs::read_link(config.releases_root.join("previous")).ok(),
    }
}

fn restore_activation(config: &HelperConfig, links: &ActivationLinks) -> Result<(), io::Error> {
    let current = config.releases_root.join("current");
    let previous = config.releases_root.join("previous");
    for (path, target) in [(&current, &links.current), (&previous, &links.previous)] {
        let tmp = config.releases_root.join(format!(
            ".restore-{}-{}",
            path.file_name().unwrap().to_string_lossy(),
            uuid::Uuid::new_v4()
        ));
        match target {
            Some(target) => {
                std::os::unix::fs::symlink(target, &tmp)?;
                fs::rename(tmp, path)?;
            }
            None => {
                let _ = fs::remove_file(path);
            }
        }
    }
    fs::File::open(&config.releases_root)?.sync_all()
}

fn spawn_watchdog(
    config: HelperConfig,
    version: String,
    state_lock: std::sync::Arc<tokio::sync::Mutex<()>>,
    handle: &tokio::runtime::Handle,
) {
    handle.spawn(async move {
        let delay = fs::read_to_string(config.root_state_dir.join("update-watchdog.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<UpdateWatchdog>(&s).ok())
            .filter(|w| w.version == version)
            .map(|w| w.deadline_unix.saturating_sub(unix_now()))
            .unwrap_or(config.watchdog_deadline_secs);
        tokio::time::sleep(Duration::from_secs(delay)).await;
        let _guard = state_lock.lock().await;
        let cfg = config.clone();
        let _ = tokio::task::spawn_blocking(move || expire_watchdog(&cfg)).await;
    });
}

fn resume_watchdog(config: &HelperConfig, state_lock: std::sync::Arc<tokio::sync::Mutex<()>>) {
    if let Ok(bytes) = fs::read(config.root_state_dir.join("update-watchdog.json")) {
        if let Ok(watchdog) = serde_json::from_slice::<UpdateWatchdog>(&bytes) {
            if watchdog.deadline_unix <= unix_now() {
                // Runs at start, before the socket accepts connections: nothing can race it.
                expire_watchdog(config);
            } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
                spawn_watchdog(config.clone(), watchdog.version, state_lock, &handle);
            }
        }
    }
}

fn expire_watchdog(config: &HelperConfig) {
    let path = config.root_state_dir.join("update-watchdog.json");
    let Ok(bytes) = fs::read(&path) else {
        return;
    };
    let Ok(watchdog) = serde_json::from_slice::<UpdateWatchdog>(&bytes) else {
        return;
    };
    if watchdog.deadline_unix > unix_now() {
        return;
    }
    if rollback_release(config).is_ok() {
        let result = UpdateOutcome {
            version: watchdog.version,
            outcome: "rolled_back".into(),
            reason: "confirmation deadline exceeded".into(),
        };
        let _ = atomic_json(
            &config.root_state_dir.join("self-update-result.json"),
            result,
        );
        let _ = fs::remove_file(path);
        let _ = command(config, "restart", "mnscloud-agent-rust.service");
    }
}

fn confirm_update(config: &HelperConfig, version: &str) -> Result<(), (ErrorCode, String)> {
    if !valid_version(version) {
        return Err((ErrorCode::InvalidVersion, "version must be semver".into()));
    }
    let path = config.root_state_dir.join("update-watchdog.json");
    let watchdog: UpdateWatchdog = serde_json::from_slice(&fs::read(&path).map_err(|_| {
        (
            ErrorCode::InvalidVersion,
            "no update is awaiting confirmation".into(),
        )
    })?)
    .map_err(|_| (ErrorCode::InvalidVersion, "invalid watchdog state".into()))?;
    if watchdog.version != version {
        return Err((
            ErrorCode::InvalidVersion,
            "confirmation version does not match watchdog".into(),
        ));
    }
    let floor = read_floor(config)?;
    let previous = semver::Version::parse(&watchdog.previous).map_err(|_| {
        (
            ErrorCode::InvalidVersion,
            "watchdog previous release is invalid".into(),
        )
    })?;
    let next_floor = floor.map_or(previous.clone(), |current| current.max(previous));
    atomic_bytes(
        &config.root_state_dir.join("min-version"),
        next_floor.to_string().as_bytes(),
    )
    .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    fs::remove_file(path).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn valid_version(version: &str) -> bool {
    semver::Version::parse(version).is_ok()
}
pub fn activate_release(version: &str, config: &HelperConfig) -> Result<(), (ErrorCode, String)> {
    let parsed_version = semver::Version::parse(version)
        .map_err(|_| (ErrorCode::InvalidVersion, "version must be semver".into()))?;
    // Every byte installed or kept for audit comes from this single verified read (no TOCTOU).
    let VerifiedRelease {
        binary,
        sums: sum_bytes,
        signature: sig_bytes,
    } = verify_staged_release(version, config)?;
    let floor = read_floor(config)?;
    if floor.as_ref().is_some_and(|floor| parsed_version < *floor) {
        return Err((
            ErrorCode::InvalidVersion,
            "release is below anti-rollback floor".into(),
        ));
    }
    let release = config.releases_root.join(version);
    install_release(&release, &binary, &sum_bytes, &sig_bytes, config)?;
    let current = config.releases_root.join("current");
    let previous = config.releases_root.join("previous");
    let tmp = config
        .releases_root
        .join(format!(".current-{}", uuid::Uuid::new_v4()));
    std::os::unix::fs::symlink(version, &tmp)
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    if fs::symlink_metadata(&current).is_ok() {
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

/// Bytes of a staged release that passed every verification, read once from disk.
#[derive(Debug)]
pub struct VerifiedRelease {
    pub binary: Vec<u8>,
    pub sums: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Verify every release property checked by activation without changing host state.
pub fn verify_staged_release(
    version: &str,
    config: &HelperConfig,
) -> Result<VerifiedRelease, (ErrorCode, String)> {
    semver::Version::parse(version)
        .map_err(|_| (ErrorCode::InvalidVersion, "version must be semver".into()))?;
    let staging = open_staging_dir(config, version)?;
    let sum_bytes = read_capped_at(&staging, "SHA256SUMS", 64 * 1024, config.agent_uid)?;
    let sig_bytes = read_capped_at(&staging, "SHA256SUMS.minisig", 4 * 1024, config.agent_uid)?;
    let tarball_name = format!("mnscloud-agent-rust-{version}-{}.tar.gz", config.target);
    let tarball = read_capped_at(&staging, &tarball_name, 64 * 1024 * 1024, config.agent_uid)?;
    let signature = Signature::decode(std::str::from_utf8(&sig_bytes).map_err(|_| {
        (
            ErrorCode::VerificationFailed,
            "signature is not UTF-8".into(),
        )
    })?)
    .map_err(|e| (ErrorCode::VerificationFailed, e.to_string()))?;
    if signature.trusted_comment() != format!("mnscloud-agent-rust {version}") {
        return Err((
            ErrorCode::VerificationFailed,
            "trusted comment does not bind this version".into(),
        ));
    }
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
    let expected = String::from_utf8(sum_bytes.clone())
        .map_err(|_| {
            (
                ErrorCode::VerificationFailed,
                "SHA256SUMS is not UTF-8".into(),
            )
        })?
        .lines()
        .find_map(|line| {
            let mut p = line.split_whitespace();
            let hash = p.next()?;
            let name = p.next()?.trim_start_matches('*');
            (name == tarball_name).then(|| hash.to_owned())
        })
        .ok_or_else(|| {
            (
                ErrorCode::VerificationFailed,
                "target tarball hash is absent".into(),
            )
        })?;
    let mut hasher = Sha256::new();
    hasher.update(&tarball);
    if format!("{:x}", hasher.finalize()) != expected {
        return Err((
            ErrorCode::VerificationFailed,
            "tarball hash mismatch".into(),
        ));
    }
    let binary = extract_binary(&tarball).map_err(|m| (ErrorCode::VerificationFailed, m))?;
    Ok(VerifiedRelease {
        binary,
        sums: sum_bytes,
        signature: sig_bytes,
    })
}
pub fn rollback_release(config: &HelperConfig) -> Result<String, (ErrorCode, String)> {
    let target = fs::read_link(config.releases_root.join("previous")).map_err(|_| {
        (
            ErrorCode::RollbackUnavailable,
            "previous release is unavailable".into(),
        )
    })?;
    let target_version = target.to_str().ok_or_else(|| {
        (
            ErrorCode::InvalidVersion,
            "previous release path is not UTF-8".into(),
        )
    })?;
    let floor = read_floor(config)?;
    let target_parsed = semver::Version::parse(target_version).map_err(|_| {
        (
            ErrorCode::InvalidVersion,
            "previous release path is not a semver version".into(),
        )
    })?;
    if floor.as_ref().is_some_and(|floor| target_parsed < *floor) {
        return Err((
            ErrorCode::InvalidVersion,
            "previous release is below anti-rollback floor".into(),
        ));
    }
    let tmp = config
        .releases_root
        .join(format!(".current-{}", uuid::Uuid::new_v4()));
    std::os::unix::fs::symlink(&target, &tmp)
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    fs::rename(&tmp, config.releases_root.join("current"))
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    File::open(&config.releases_root)
        .and_then(|f| f.sync_all())
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    Ok(target_version.into())
}

fn open_staging_dir(
    config: &HelperConfig,
    version: &str,
) -> Result<std::os::fd::OwnedFd, (ErrorCode, String)> {
    let parent = open_dir_nofollow(&config.staging_dir)?;
    openat(
        &parent,
        version,
        OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| (ErrorCode::NotFound, e.to_string()))
}

fn open_dir_nofollow(path: &Path) -> Result<std::os::fd::OwnedFd, (ErrorCode, String)> {
    openat(
        CWD,
        path,
        OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| (ErrorCode::NotFound, e.to_string()))
}

fn read_capped_at(
    dir: &std::os::fd::OwnedFd,
    name: &str,
    cap: usize,
    agent_uid: u32,
) -> Result<Vec<u8>, (ErrorCode, String)> {
    let fd = openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| (ErrorCode::NotFound, e.to_string()))?;
    let stat = fstat(&fd).map_err(|e| (ErrorCode::VerificationFailed, e.to_string()))?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile {
        return Err((
            ErrorCode::VerificationFailed,
            "staging member is not a regular file".into(),
        ));
    }
    if stat.st_uid != 0 && stat.st_uid != agent_uid {
        return Err((
            ErrorCode::VerificationFailed,
            "staging member has unsafe ownership".into(),
        ));
    }
    if stat.st_size < 0 || stat.st_size as usize > cap {
        return Err((
            ErrorCode::VerificationFailed,
            "staging member exceeds size limit".into(),
        ));
    }
    let file = File::from(fd);
    let mut bytes = Vec::new();
    file.take((cap + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| (ErrorCode::VerificationFailed, e.to_string()))?;
    if bytes.len() > cap {
        return Err((
            ErrorCode::VerificationFailed,
            format!("staging member exceeds {}-byte limit", cap),
        ));
    }
    Ok(bytes)
}

fn extract_binary(tarball: &[u8]) -> Result<Vec<u8>, String> {
    let decoder = GzDecoder::new(Cursor::new(tarball));
    let mut archive = Archive::new(decoder);
    let mut found = None;
    for item in archive.entries().map_err(|e| e.to_string())? {
        let entry = item.map_err(|e| e.to_string())?;
        if !entry.header().entry_type().is_file() {
            return Err("release archive contains a non-regular member".into());
        }
        let path = entry.path().map_err(|e| e.to_string())?;
        let mut components = path.components();
        if components.next()
            != Some(Component::Normal(std::ffi::OsStr::new(
                "mnscloud-agent-rust",
            )))
            || components.next().is_some()
        {
            return Err("release archive contains an unexpected path".into());
        }
        if found.is_some() {
            return Err("release archive contains an extra member".into());
        }
        let mut bytes = Vec::new();
        entry
            .take((64 * 1024 * 1024 + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() > 64 * 1024 * 1024 {
            return Err("release binary exceeds 64 MiB".into());
        }
        found = Some(bytes);
    }
    found.ok_or_else(|| "release archive does not contain mnscloud-agent-rust".into())
}

fn install_release(
    release: &Path,
    binary: &[u8],
    sums: &[u8],
    signature: &[u8],
    config: &HelperConfig,
) -> Result<(), (ErrorCode, String)> {
    create_dir_mode_if_missing(&config.releases_root, 0o755)
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    let binary_path = release.join("mnscloud-agent-rust");
    let release_exists = fs::symlink_metadata(release).is_ok();
    if release_exists {
        if !fs::symlink_metadata(release)
            .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?
            .file_type()
            .is_dir()
        {
            return Err((
                ErrorCode::OperationFailed,
                "installed release is not a directory".into(),
            ));
        }
        if !fs::symlink_metadata(&binary_path)
            .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?
            .file_type()
            .is_file()
        {
            return Err((
                ErrorCode::OperationFailed,
                "installed release binary is not a regular file".into(),
            ));
        }
        let existing =
            fs::read(&binary_path).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
        if existing != binary {
            return Err((
                ErrorCode::OperationFailed,
                "installed release differs from staged release".into(),
            ));
        }
        fs::set_permissions(&binary_path, fs::Permissions::from_mode(0o755))
            .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
        own_root(&binary_path)?;
    } else {
        let version = release.file_name().ok_or_else(|| {
            (
                ErrorCode::OperationFailed,
                "release path has no version".into(),
            )
        })?;
        let temporary = config.releases_root.join(format!(
            "{}.tmp-{}",
            version.to_string_lossy(),
            uuid::Uuid::new_v4()
        ));
        if fs::symlink_metadata(&temporary).is_ok() {
            fs::remove_dir_all(&temporary)
                .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
        }
        fs::create_dir(&temporary).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o755))
            .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
        own_root(&temporary)?;
        let path = temporary.join("mnscloud-agent-rust");
        write_release_file(&path, binary, 0o755)?;
        own_root(&path)?;

        write_release_file(&temporary.join("SHA256SUMS"), sums, 0o644)?;
        write_release_file(&temporary.join("SHA256SUMS.minisig"), signature, 0o644)?;
        File::open(&temporary)
            .and_then(|f| f.sync_all())
            .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
        fs::rename(&temporary, release).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    }
    if release_exists {
        write_release_file(&release.join("SHA256SUMS"), sums, 0o644)?;
        write_release_file(&release.join("SHA256SUMS.minisig"), signature, 0o644)?;
    }
    fs::set_permissions(release, fs::Permissions::from_mode(0o755))
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    own_root(release)?;
    Ok(())
}

fn write_release_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), (ErrorCode, String)> {
    let mut file = fs::OpenOptions::new()
        .mode(mode)
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    file.write_all(bytes)
        .and_then(|_| file.set_permissions(fs::Permissions::from_mode(mode)))
        .and_then(|_| file.sync_all())
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))
}

fn own_root(path: &Path) -> Result<(), (ErrorCode, String)> {
    nix::unistd::chown(
        path,
        // Owned by the helper's own identity: root in production (serve refuses anything else).
        Some(nix::unistd::geteuid()),
        Some(nix::unistd::getegid()),
    )
    .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    Ok(())
}

fn read_floor(config: &HelperConfig) -> Result<Option<semver::Version>, (ErrorCode, String)> {
    let path = config.root_state_dir.join("min-version");
    match fs::symlink_metadata(&path) {
        Err(_) => return Ok(None),
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err((
                ErrorCode::OperationFailed,
                "anti-rollback floor must not be a symlink".into(),
            ))
        }
        Ok(_) => {}
    }
    let text =
        fs::read_to_string(&path).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    semver::Version::parse(text.trim()).map(Some).map_err(|e| {
        (
            ErrorCode::InvalidVersion,
            format!("invalid anti-rollback floor: {e}"),
        )
    })
}

pub fn write_initial_floor(
    config: &HelperConfig,
    version: &str,
) -> Result<(), (ErrorCode, String)> {
    let parsed = semver::Version::parse(version)
        .map_err(|_| (ErrorCode::InvalidVersion, "version must be semver".into()))?;
    atomic_bytes(
        &config.root_state_dir.join("min-version"),
        parsed.to_string().as_bytes(),
    )
    .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))
}
fn command(config: &HelperConfig, action: &str, unit: &str) -> Result<(), String> {
    Command::new(&config.systemctl_path)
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
    use std::os::unix::fs::PermissionsExt;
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

    fn test_config(root: &Path) -> HelperConfig {
        let command = root.join("systemctl");
        fs::write(
            &command,
            format!(
                "#!/bin/sh\nprintf '%s %s\\n' \"$1\" \"$2\" >> '{}/restart.log'\n",
                root.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&command, fs::Permissions::from_mode(0o755)).unwrap();
        HelperConfig {
            socket: root.join("socket"),
            agent_user: String::new(),
            agent_uid: nix::unistd::geteuid().as_raw(),
            releases_root: root.join("releases"),
            state_dir: root.join("state"),
            root_state_dir: root.join("root-state"),
            staging_dir: root.join("staging"),
            target: BUILD_TARGET.into(),
            trusted_keys: Vec::new(),
            operation_timeout: Duration::from_secs(1),
            request_deadline: Duration::from_secs(1),
            version: "test".into(),
            watchdog_deadline_secs: 1,
            systemctl_path: command,
        }
    }

    #[test]
    fn watchdog_expiry_rolls_back_and_writes_result() {
        let temp = tempfile::tempdir().unwrap();
        let config = test_config(temp.path());
        fs::create_dir_all(&config.releases_root).unwrap();
        fs::create_dir_all(&config.root_state_dir).unwrap();
        fs::set_permissions(&config.root_state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink("0.1.0", config.releases_root.join("previous")).unwrap();
        std::os::unix::fs::symlink("0.2.0", config.releases_root.join("current")).unwrap();
        arm_watchdog(&config, "0.2.0").unwrap();
        let path = config.root_state_dir.join("update-watchdog.json");
        let mut watchdog: UpdateWatchdog =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        watchdog.deadline_unix = 0;
        atomic_json(&path, watchdog).unwrap();
        expire_watchdog(&config);
        assert!(!path.exists());
        assert_eq!(
            fs::read_link(config.releases_root.join("current")).unwrap(),
            Path::new("0.1.0")
        );
        assert!(config
            .root_state_dir
            .join("self-update-result.json")
            .exists());
        assert!(fs::read_to_string(temp.path().join("restart.log"))
            .unwrap()
            .contains("restart mnscloud-agent-rust.service"));
    }

    #[test]
    fn confirmation_requires_matching_semver_and_cancels_watchdog() {
        let temp = tempfile::tempdir().unwrap();
        let config = test_config(temp.path());
        fs::create_dir_all(&config.releases_root).unwrap();
        std::os::unix::fs::symlink("1.2.2", config.releases_root.join("previous")).unwrap();
        arm_watchdog(&config, "1.2.3").unwrap();
        assert_eq!(
            confirm_update(&config, "9.9.9").unwrap_err().0,
            ErrorCode::InvalidVersion
        );
        confirm_update(&config, "1.2.3").unwrap();
        assert!(!config.root_state_dir.join("update-watchdog.json").exists());
    }

    #[test]
    fn activation_arming_removes_stale_confirmation() {
        let temp = tempfile::tempdir().unwrap();
        let config = test_config(temp.path());
        fs::create_dir_all(&config.root_state_dir).unwrap();
        fs::set_permissions(&config.root_state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        arm_watchdog(&config, "1.2.3").unwrap();
        assert!(!config.state_dir.join("update-confirmed").exists());
    }

    #[test]
    fn watchdog_arming_failure_is_reported_for_unwritable_state() {
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let config = test_config(temp.path());
        fs::create_dir_all(&config.root_state_dir).unwrap();
        fs::set_permissions(&config.root_state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&config.root_state_dir, fs::Permissions::from_mode(0o500)).unwrap();
        assert_eq!(
            arm_watchdog(&config, "1.2.3").unwrap_err().0,
            ErrorCode::OperationFailed
        );
    }

    #[test]
    fn initial_floor_is_installed_version() {
        let temp = tempfile::tempdir().unwrap();
        let config = test_config(temp.path());
        write_initial_floor(&config, "1.2.3").unwrap();
        assert_eq!(
            fs::read_to_string(config.root_state_dir.join("min-version")).unwrap(),
            "1.2.3"
        );
        assert_eq!(
            fs::metadata(config.root_state_dir.join("min-version"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn activation_paths_are_explicit_under_umask_077() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::{Mutex, OnceLock};
        static UMASK_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        let _lock = UMASK_LOCK.get_or_init(|| Mutex::new(())).lock().unwrap();
        let old = nix::sys::stat::umask(nix::sys::stat::Mode::from_bits_truncate(0o077));
        let temp = tempfile::tempdir().unwrap();
        let config = test_config(temp.path());
        let release = config.releases_root.join("1.2.3");
        install_release(&release, b"binary", b"sums", b"signature", &config).unwrap();
        nix::sys::stat::umask(old);
        assert_eq!(
            fs::metadata(&config.releases_root)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(&release).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(release.join("mnscloud-agent-rust"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(release.join("SHA256SUMS"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
    }

    #[test]
    fn expired_watchdog_is_resumed_and_processed_on_start() {
        let temp = tempfile::tempdir().unwrap();
        let config = test_config(temp.path());
        fs::create_dir_all(&config.releases_root).unwrap();
        fs::create_dir_all(&config.root_state_dir).unwrap();
        fs::set_permissions(&config.root_state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink("0.1.0", config.releases_root.join("previous")).unwrap();
        std::os::unix::fs::symlink("0.2.0", config.releases_root.join("current")).unwrap();
        arm_watchdog(&config, "0.2.0").unwrap();
        let path = config.root_state_dir.join("update-watchdog.json");
        let mut watchdog: UpdateWatchdog =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        watchdog.deadline_unix = 0;
        atomic_json(&path, watchdog).unwrap();
        let lock = std::sync::Arc::new(tokio::sync::Mutex::new(()));
        resume_watchdog(&config, lock);
        assert!(!path.exists());
        assert!(config
            .root_state_dir
            .join("self-update-result.json")
            .exists());
    }

    #[test]
    fn staging_fifo_symlink_oversize_and_directory_are_rejected_quickly() {
        let temp = tempfile::tempdir().unwrap();
        let config = test_config(temp.path());
        let version_dir = config.staging_dir.join("1.2.3");
        fs::create_dir_all(&version_dir).unwrap();
        fs::write(version_dir.join("regular"), b"ok").unwrap();
        fs::write(version_dir.join("oversize"), [0u8; 9]).unwrap();
        fs::create_dir(version_dir.join("directory")).unwrap();
        std::os::unix::fs::symlink("regular", version_dir.join("symlink")).unwrap();
        nix::unistd::mkfifo(&version_dir.join("fifo"), nix::sys::stat::Mode::S_IRUSR).unwrap();
        let dir = open_staging_dir(&config, "1.2.3").unwrap();
        assert_eq!(
            read_capped_at(&dir, "regular", 2, config.agent_uid).unwrap(),
            b"ok"
        );
        for name in ["oversize", "directory", "symlink", "fifo"] {
            assert!(
                read_capped_at(&dir, name, 8, config.agent_uid).is_err(),
                "{name}"
            );
        }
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
