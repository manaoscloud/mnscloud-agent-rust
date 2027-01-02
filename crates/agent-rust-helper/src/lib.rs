//! Typed privileged root helper for the unprivileged agent.

use agent_rust_handlers_runtime::database_principal::{
    AuthenticationHelperRequest, PrincipalHelperRequest,
};
use agent_rust_handlers_runtime::{
    alias_webapp, product_spec, validate_artifact_url, validate_target_ref, validate_webapp,
    ProductUpdate as RuntimeProductUpdate, RuntimeProduct,
};
use agent_rust_handlers_runtime::{NginxEdgeConfig, NginxEdgeRequest};
use agent_rust_handlers_runtime::{
    RuntimeReconcileRequest, SchemaReconcileRequest, TableMaintenanceRequest,
};
use flate2::read::GzDecoder;
use minisign_verify::{PublicKey, Signature};
use nix::{
    fcntl::{fcntl, FcntlArg, OFlag},
    poll::{poll, PollFd, PollFlags, PollTimeout},
    sys::signal::{killpg, Signal},
    sys::statvfs::statvfs,
    unistd::{fchown, Gid, Pid, Uid},
};
use rustix::fs::{
    fchmod, fstat, fsync, mkdirat, openat, renameat, statat, unlinkat, AtFlags, Mode, OFlags, CWD,
};
use rustix::io::Errno;
use rustix::net::sockopt::socket_peercred;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Cursor,
    io::{self, Read, Seek, Write},
    os::fd::{AsFd, OwnedFd},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tar::Archive;
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};

pub mod diagnostics;

pub const DEFAULT_SOCKET: &str = "/run/mnscloud-agent-rust/helper.sock";
pub const DEFAULT_ROOT_STATE_DIR: &str = "/var/lib/mnscloud/agent-rust-helper";
pub const BUILD_TARGET: &str = env!("BUILD_TARGET");
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
pub const DNS_UPDATE_TIMEOUT: Duration = Duration::from_secs(3600);
pub const DATABASE_MAINTENANCE_TIMEOUT: Duration = Duration::from_secs(6 * 3_600);
const HOUSEKEEPING_TIMEOUT_SECS: u64 = 600;
pub const MAX_OUTPUT_BYTES: usize = 256 * 1024;
pub const MAX_OUTPUT_TOTAL_BYTES: usize = MAX_OUTPUT_BYTES * 2;
pub const MAX_ADAPTER_INPUT_BYTES: usize = 64 * 1024;
pub const FILESYSTEM_TRANSFER_MAX_BYTES: u64 = 1024 * 1024 * 1024;
pub const FILESYSTEM_TRANSFER_CHUNK_BYTES: u64 = 64 * 1024;
const RUNTIME_RECONCILE_TIMEOUT: Duration = Duration::from_secs(900);
const RUNTIME_RECONCILE_MAX_RESULT_BYTES: u64 = 1024 * 1024;

/// Units reachable through the standalone linux.service.manage operation.
/// These are the only Linux services managed by the Deno cyber.security flow.
pub const ALLOWED_SERVICE_UNITS: &[&str] = &[
    "nftables.service",
    "crowdsec.service",
    "crowdsec-firewall-bouncer.service",
];
pub const SYSTEMCTL_PATH: &str = "/usr/bin/systemctl";
const GIT_PATH: &str = "/usr/bin/git";
const SCHEMA_RECONCILE_RESOURCES: &[&str] = &["mariadb.server"];
const GIT_HOME: &str = "/run/mnscloud-agent-rust-git-home";
const AGENT_STATE_PREFIXES: &[&str] = &[
    "/var/lib/mnscloud/agent-rust/",
    "/var/lib/mnscloud/agent-rust-shadow/",
];

const AGENT_STATUS_UNITS: &[&str] = &[
    "mnscloud-agent-rust.service",
    "mnscloud-agent-rust-helper.service",
];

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
    ActivateRelease {
        version: String,
    },
    RollbackRelease,
    RestartAgent,
    ConfirmUpdate {
        version: String,
    },
    PeekUpdateOutcome,
    AckUpdateOutcome {
        version: String,
    },
    UnitStatus {
        unit: String,
    },
    Service {
        action: ServiceAction,
        unit: String,
    },
    Package {
        action: PackageAction,
        packages: Vec<String>,
    },
    Filesystem {
        action: FilesystemAction,
        source: String,
        relative_path: String,
        offset: u64,
        length: u64,
        expected_sha256: Option<String>,
    },
    DnsProductUpdate {
        job_uuid: String,
        target_ref: String,
        bundle_path: Option<String>,
        bundle_sha256: Option<String>,
    },
    ProductUpdate {
        job_uuid: String,
        product: RuntimeProduct,
        target_ref: String,
        target_version: Option<String>,
        artifact_sha256: Option<String>,
        artifact_name: Option<String>,
        artifact_url: Option<String>,
        artifact_size_bytes: Option<u64>,
        app: Option<agent_rust_handlers_runtime::Webapp>,
        app_ref: Option<String>,
        app_artifact_sha256: Option<String>,
        bundle_path: Option<String>,
        bundle_sha256: Option<String>,
    },
    RuntimeDiskCheck {
        product: RuntimeProduct,
        required_bytes: u64,
    },
    RuntimeHousekeeping {
        product: RuntimeProduct,
    },
    RuntimeReconcile {
        request: RuntimeReconcileRequest,
    },
    NginxEdge {
        request: NginxEdgeRequest,
    },
    NginxEdgeRerender,
    NginxEdgeRenderRevision,
    CertbotIssue {
        domain: String,
        email: String,
    },
    CertbotRenew,
    CertbotInspect {
        domain: String,
    },
    WebsiteEdgeExpiry {
        base: String,
    },
    WebsiteEdgeActivate {
        base: String,
        ssl: bool,
    },
    WebsiteWildcardStart {
        base: String,
        email: String,
    },
    WebsiteWildcardPoll {
        run_id: String,
    },
    WebsiteWildcardAnswer {
        run_id: String,
        id: String,
        ok: bool,
        message: String,
    },
    WebsiteSite {
        command: String,
        site: String,
        version: String,
        sha256: String,
        hosts: Vec<String>,
        archive: Option<String>,
    },
    SchemaReleasePrepare {
        request: SchemaReconcileRequest,
    },
    SchemaReconcile {
        request: SchemaReconcileRequest,
    },
    TableMaintenance {
        request: TableMaintenanceRequest,
    },
    DatabasePrincipal {
        request: PrincipalHelperRequest,
    },
    AuthenticationDatabasePrincipal {
        request: AuthenticationHelperRequest,
    },
    AuthenticationLifecycle {
        action: String,
        server_uuid: String,
        installation_uuid: String,
        lease_uuid: String,
        api_base: String,
    },
    OpenVaultTls {
        rotate: bool,
    },
    LogsRefresh,
    CyberSecurity {
        action: CyberSecurityAction,
        backend: String,
        scope: CyberSecurityScope,
        packages: Vec<String>,
        timeout_seconds: u64,
    },
    CyberSecurityPostureFacts,
    CyberSecurityAntivirus {
        action: CyberSecurityAntivirusAction,
        backend: String,
    },
    CyberSecurityNftListRuleset,
    CyberSecurityCrowdSecQuery {
        query: CrowdSecQuery,
    },
    CyberSecurityCrowdSecJournalTail {
        unit: String,
        lines: u16,
    },
    CyberSecurityPackageInstallFixed {
        family: RepoFamily,
        package_set: FixedPackageSet,
    },
    CyberSecurityRepoKeyInstallPinned {
        family: RepoFamily,
    },
    CyberSecurityPackageMetadataRefresh {
        family: RepoFamily,
    },
    CyberSecurityConfigureLocalApi,
    CyberSecurityConfigureBouncer {
        mode: BouncerMode,
    },
    CyberSecurityCrowdSecHubUpdate,
    CyberSecuritySystemdRestartValidate {
        unit: String,
    },
    CyberSecuritySystemdEnableStart {
        unit: String,
    },
    CyberSecurityCrowdSecValidate,
    CyberSecurityCrowdSecInstallCollection {
        collection: String,
    },
    CyberSecurityCrowdSecWriteOwnedFile {
        path: String,
        content: String,
    },
    CyberSecurityCrowdSecReadOwnedFile {
        path: String,
    },
    CyberSecurityCrowdSecRemoveOwnedFile {
        path: String,
    },
    CyberSecurityCrowdSecDecisionsList,
    CyberSecurityCrowdSecDecisionAdd {
        value: String,
        cidr: bool,
        duration: String,
        reason: String,
    },
    CyberSecurityCrowdSecDecisionDelete {
        id: u64,
    },
    CyberSecurityCrowdSecSystemdReloadRestart {
        unit: String,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CyberSecurityAction {
    Upgrade,
    Simulate,
    Audit,
    ConfigureRecover,
    Versions,
    FreeDisk,
    ScheduleReboot,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CyberSecurityScope {
    All,
    Security,
    Packages,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CyberSecurityAntivirusAction {
    Update,
    QuickScan,
    FullScan,
    Install,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CrowdSecQuery {
    ServiceState,
    BouncerState,
    Alerts,
    Decisions,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RepoFamily {
    Debian,
    Rhel,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FixedPackageSet {
    DebianBase,
    RhelBase,
    DebianSecurity,
    RhelSecurity,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BouncerMode {
    Nftables,
    Iptables,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    Enable,
    EnableNow,
    Start,
    Stop,
    Restart,
    Reload,
    Status,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PackageAction {
    Install,
    Check,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FilesystemAction {
    Read,
    Inspect,
    Delete,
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
pub struct CommandStep {
    pub label: String,
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Facts derived from root-only files. Secret contents never leave the helper.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecurityPostureFacts {
    pub empty_password_accounts: Vec<String>,
    #[serde(default)]
    pub shadow_readable: bool,
    #[serde(rename = "shadowMode")]
    pub shadow_mode: Option<u32>,
    #[serde(rename = "shadowUid")]
    pub shadow_uid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceResult {
    pub unit: String,
    pub action: ServiceAction,
    pub status: UnitStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageResult {
    pub family: String,
    pub action: PackageAction,
    pub packages: Vec<String>,
    pub installed: BTreeMap<String, bool>,
    pub steps: Vec<CommandStep>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FilesystemResult {
    pub exists: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dev: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ino: Option<u64>,
    #[serde(rename = "sizeBytes", skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Vec<u8>>,
    #[serde(rename = "mtimeNs", skip_serializing_if = "Option::is_none")]
    pub mtime_ns: Option<i64>,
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
    Service(ServiceResult),
    Packages(PackageResult),
    Filesystem(FilesystemResult),
    ProductUpdate(CommandStep),
    DiskCheck(agent_rust_handlers_runtime::DiskCheck),
    Housekeeping(Option<agent_rust_handlers_runtime::HousekeepingReport>),
    RuntimeReconcile(serde_json::Value),
    NginxEdge(serde_json::Value),
    Certbot(serde_json::Value),
    WebsiteSite(serde_json::Value),
    DatabasePrincipal(serde_json::Value),
    AuthenticationDatabasePrincipal(serde_json::Value),
    AuthenticationLifecycle,
    OpenVaultTls(serde_json::Value),
    LogsRefresh(bool),
    CyberSecurity(CommandStep),
    SecurityPostureFacts(SecurityPostureFacts),
    CyberSecurityAntivirus(CommandStep),
    CyberSecurityQuery(CommandStep),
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
    DatabaseMaintenanceNothingOptimized,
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
    encode_frame(&bounded_response(response), MAX_RESPONSE_BYTES)
}

const MAX_RESPONSE_STRING_JSON_BYTES: usize = 2048;

fn truncate_json_string(value: &mut String) {
    if serde_json::to_string(value)
        .map(|encoded| encoded.len() <= MAX_RESPONSE_STRING_JSON_BYTES)
        .unwrap_or(false)
    {
        return;
    }
    let boundaries: Vec<usize> = value
        .char_indices()
        .map(|(index, _)| index)
        .chain(std::iter::once(value.len()))
        .collect();
    let mut low = 0;
    let mut high = boundaries.len() - 1;
    while low < high {
        let mid = low + (high - low).div_ceil(2);
        let encoded_len = serde_json::to_string(&value[..boundaries[mid]])
            .expect("strings are serializable")
            .len();
        if encoded_len <= MAX_RESPONSE_STRING_JSON_BYTES {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    value.truncate(boundaries[low]);
}

fn bounded_response(response: &Response) -> Response {
    let mut response = response.clone();
    if let Some(error) = &mut response.error {
        truncate_json_string(&mut error.message);
    }
    if let Some(result) = &mut response.result {
        match result {
            ResultValue::Version { version, .. }
            | ResultValue::Activated(version)
            | ResultValue::RolledBack(version)
            | ResultValue::Confirmed(version) => truncate_json_string(version),
            ResultValue::Status(status) => {
                truncate_json_string(&mut status.active_state);
                truncate_json_string(&mut status.sub_state);
            }
            ResultValue::Service(service) => {
                truncate_json_string(&mut service.unit);
                truncate_json_string(&mut service.status.active_state);
                truncate_json_string(&mut service.status.sub_state);
            }
            ResultValue::Packages(packages) => {
                truncate_json_string(&mut packages.family);
                for package in &mut packages.packages {
                    truncate_json_string(package);
                }
                let installed = std::mem::take(&mut packages.installed);
                packages.installed = installed
                    .into_iter()
                    .map(|(mut package, installed)| {
                        truncate_json_string(&mut package);
                        (package, installed)
                    })
                    .collect();
                for step in &mut packages.steps {
                    truncate_json_string(&mut step.label);
                    truncate_json_string(&mut step.stdout);
                    truncate_json_string(&mut step.stderr);
                }
            }
            ResultValue::Restarted => {}
            ResultValue::UpdateOutcome(outcome) => {
                if let Some(outcome) = outcome {
                    truncate_json_string(&mut outcome.version);
                    truncate_json_string(&mut outcome.outcome);
                    truncate_json_string(&mut outcome.reason);
                }
            }
            ResultValue::Filesystem(result) => {
                if let Some(hash) = &mut result.sha256 {
                    truncate_json_string(hash);
                }
            }
            ResultValue::ProductUpdate(step) => {
                truncate_json_string(&mut step.label);
                truncate_json_string(&mut step.stdout);
                truncate_json_string(&mut step.stderr);
            }
            ResultValue::DiskCheck(check) => {
                truncate_json_string(&mut check.path);
                if let Some(report) = &mut check.housekeeping {
                    truncate_json_string(&mut report.product);
                    if let Some(message) = &mut report.message {
                        truncate_json_string(message);
                    }
                }
            }
            ResultValue::Housekeeping(report) => {
                if let Some(report) = report {
                    truncate_json_string(&mut report.product);
                    if let Some(message) = &mut report.message {
                        truncate_json_string(message);
                    }
                }
            }
            ResultValue::RuntimeReconcile(_)
            | ResultValue::NginxEdge(_)
            | ResultValue::Certbot(_)
            | ResultValue::WebsiteSite(_) => {}
            ResultValue::DatabasePrincipal(_) | ResultValue::AuthenticationDatabasePrincipal(_) => {
            }
            ResultValue::AuthenticationLifecycle | ResultValue::OpenVaultTls(_) => {}
            ResultValue::LogsRefresh(_) => {}
            ResultValue::CyberSecurity(step) => {
                truncate_json_string(&mut step.label);
                truncate_json_string(&mut step.stdout);
                truncate_json_string(&mut step.stderr);
            }
            ResultValue::SecurityPostureFacts(facts) => {
                for account in &mut facts.empty_password_accounts {
                    truncate_json_string(account);
                }
            }
            ResultValue::CyberSecurityAntivirus(step) => {
                truncate_json_string(&mut step.label);
                truncate_json_string(&mut step.stdout);
                truncate_json_string(&mut step.stderr);
            }
            ResultValue::CyberSecurityQuery(step) => {
                truncate_json_string(&mut step.label);
                if step.label != "Read CrowdSec managed file" {
                    truncate_json_string(&mut step.stdout);
                }
                truncate_json_string(&mut step.stderr);
            }
        }
    }
    response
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
    pub website_wildcard_limit_secs: u64,
    pub systemctl_path: PathBuf,
    pub nginx_path: PathBuf,
    pub certbot_path: PathBuf,
    pub openssl_path: PathBuf,
    pub website_acme_dir: PathBuf,
    pub os_release_path: PathBuf,
    pub apt_get_path: PathBuf,
    pub dpkg_query_path: PathBuf,
    pub dnf_path: PathBuf,
    pub yum_path: PathBuf,
    pub rpm_path: PathBuf,
    pub filesystem_files_root: PathBuf,
    pub filesystem_freeswitch_root: PathBuf,
    pub filesystem_asterisk_root: PathBuf,
    pub python3_path: PathBuf,
    pub authentication_lifecycle_adapter_path: PathBuf,
    pub bash_path: PathBuf,
    pub openvault_tls_script_path: PathBuf,
    pub openvault_env_path: PathBuf,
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
            website_wildcard_limit_secs: 30 * 60,
            systemctl_path: "/usr/bin/systemctl".into(),
            nginx_path: "/usr/sbin/nginx".into(),
            certbot_path: "/usr/bin/certbot".into(),
            openssl_path: "/usr/bin/openssl".into(),
            website_acme_dir: agent_rust_handlers_runtime::website_edge::WEBSITE_ACME_DIR.into(),
            os_release_path: "/etc/os-release".into(),
            apt_get_path: "/usr/bin/apt-get".into(),
            dpkg_query_path: "/usr/bin/dpkg-query".into(),
            dnf_path: "/usr/bin/dnf".into(),
            yum_path: "/usr/bin/yum".into(),
            rpm_path: "/usr/bin/rpm".into(),
            filesystem_files_root: "/var/lib/mnscloud/files".into(),
            filesystem_freeswitch_root: "/var/lib/freeswitch/recordings".into(),
            filesystem_asterisk_root: "/var/spool/asterisk/monitor".into(),
            python3_path: "/usr/bin/python3".into(),
            authentication_lifecycle_adapter_path:
                "/opt/mnscloud/mnscloud-authentication/scripts/lifecycle-authentication.py".into(),
            bash_path: "/bin/bash".into(),
            openvault_tls_script_path:
                "/opt/mnscloud/mnscloud-openvault/scripts/generate-openvault-tls.sh".into(),
            openvault_env_path: "/etc/mnscloud/openvault.env".into(),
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
    let service_lock = std::sync::Arc::new(tokio::sync::Mutex::new(()));
    let package_lock = std::sync::Arc::new(tokio::sync::Mutex::new(()));
    resume_watchdog(&config, state_lock.clone());
    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            continue;
        };
        let cfg = config.clone();
        let state_lock = state_lock.clone();
        let service_lock = service_lock.clone();
        let package_lock = package_lock.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle_connection(
                stream,
                cfg,
                agent_uid,
                state_lock,
                service_lock,
                package_lock,
            )
            .await
            {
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
    service_lock: std::sync::Arc<tokio::sync::Mutex<()>>,
    package_lock: std::sync::Arc<tokio::sync::Mutex<()>>,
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
        operation_timeout(&request.operation, config.operation_timeout),
        execute(
            &request.operation,
            &config,
            state_lock,
            service_lock,
            package_lock,
        ),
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
    service_lock: std::sync::Arc<tokio::sync::Mutex<()>>,
    package_lock: std::sync::Arc<tokio::sync::Mutex<()>>,
) -> Response {
    let operation_deadline =
        Instant::now() + operation_timeout(operation, config.operation_timeout);
    let operation_lock = match operation {
        Operation::ActivateRelease { .. }
        | Operation::RollbackRelease
        | Operation::ConfirmUpdate { .. }
        | Operation::PeekUpdateOutcome
        | Operation::AckUpdateOutcome { .. } => Some(state_lock.clone()),
        Operation::Service { .. } => Some(service_lock.clone()),
        Operation::Package { .. } => Some(package_lock.clone()),
        Operation::Filesystem {
            action: FilesystemAction::Delete,
            ..
        } => Some(service_lock.clone()),
        Operation::DnsProductUpdate { .. } => Some(service_lock.clone()),
        Operation::ProductUpdate { .. }
        | Operation::RuntimeDiskCheck { .. }
        | Operation::RuntimeHousekeeping { .. }
        | Operation::RuntimeReconcile { .. }
        | Operation::SchemaReleasePrepare { .. }
        | Operation::SchemaReconcile { .. }
        | Operation::TableMaintenance { .. }
        | Operation::DatabasePrincipal { .. }
        | Operation::AuthenticationDatabasePrincipal { .. }
        | Operation::AuthenticationLifecycle { .. }
        | Operation::OpenVaultTls { .. }
        | Operation::LogsRefresh => Some(service_lock.clone()),
        Operation::CyberSecurity { .. } => Some(package_lock.clone()),
        Operation::CyberSecurityPackageInstallFixed { .. }
        | Operation::CyberSecurityRepoKeyInstallPinned { .. }
        | Operation::CyberSecurityPackageMetadataRefresh { .. }
        | Operation::CyberSecurityConfigureLocalApi
        | Operation::CyberSecurityConfigureBouncer { .. }
        | Operation::CyberSecurityCrowdSecHubUpdate
        | Operation::CyberSecuritySystemdEnableStart { .. }
        | Operation::CyberSecuritySystemdRestartValidate { .. }
        | Operation::CyberSecurityCrowdSecValidate
        | Operation::CyberSecurityCrowdSecInstallCollection { .. } => Some(package_lock.clone()),
        Operation::CyberSecurityCrowdSecWriteOwnedFile { .. }
        | Operation::CyberSecurityCrowdSecReadOwnedFile { .. }
        | Operation::CyberSecurityCrowdSecRemoveOwnedFile { .. }
        | Operation::CyberSecurityCrowdSecDecisionsList
        | Operation::CyberSecurityCrowdSecDecisionAdd { .. }
        | Operation::CyberSecurityCrowdSecDecisionDelete { .. }
        | Operation::CyberSecurityCrowdSecJournalTail { .. }
        | Operation::CyberSecurityCrowdSecSystemdReloadRestart { .. } => Some(package_lock.clone()),
        _ => None,
    };
    let guard = if let Some(lock) = operation_lock {
        Some(lock.lock_owned().await)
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
                    Ok(()) => {
                        diagnostics::converge();
                        match arm_watchdog(&config, &version) {
                            Ok(()) => Response::ok(ResultValue::Activated(version)),
                            Err((code, message)) => {
                                let _ = restore_activation(&config, &links);
                                Response::error(code, message)
                            }
                        }
                    }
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
            Operation::UnitStatus { unit } => match unit_status(&config, &unit) {
                Ok(v) => Response::ok(ResultValue::Status(v)),
                Err((c, m)) => Response::error(c, m),
            },
            Operation::Service { action, unit } => {
                match service_operation(&config, action, &unit, operation_deadline) {
                    Ok(v) => Response::ok(ResultValue::Service(v)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::Package { action, packages } => {
                match package_operation(&config, action, &packages, operation_deadline) {
                    Ok(v) => Response::ok(ResultValue::Packages(v)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::Filesystem {
                action,
                source,
                relative_path,
                offset,
                length,
                expected_sha256,
            } => match filesystem_operation(
                &config,
                action,
                &source,
                &relative_path,
                offset,
                length,
                expected_sha256.as_deref(),
                operation_deadline,
            ) {
                Ok(v) => Response::ok(ResultValue::Filesystem(v)),
                Err((c, m)) => Response::error(c, m),
            },
            Operation::DnsProductUpdate {
                job_uuid,
                target_ref,
                bundle_path,
                bundle_sha256,
            } => {
                match product_update(
                    &config,
                    RuntimeProductUpdate {
                        product: RuntimeProduct::Dns,
                        target_ref,
                        target_version: None,
                        artifact_sha256: None,
                        artifact_name: None,
                        artifact_url: None,
                        artifact_size_bytes: None,
                        app: None,
                        app_ref: None,
                        app_artifact_sha256: None,
                        bundle_path,
                        bundle_sha256,
                        job_uuid,
                    },
                    operation_deadline,
                ) {
                    Ok(v) => Response::ok(ResultValue::ProductUpdate(v)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::ProductUpdate {
                job_uuid,
                product,
                target_ref,
                target_version,
                artifact_sha256,
                artifact_name,
                artifact_url,
                artifact_size_bytes,
                app,
                app_ref,
                app_artifact_sha256,
                bundle_path,
                bundle_sha256,
            } => match product_update(
                &config,
                RuntimeProductUpdate {
                    product,
                    target_ref,
                    target_version,
                    artifact_sha256,
                    artifact_name,
                    artifact_url,
                    artifact_size_bytes,
                    app,
                    app_ref,
                    app_artifact_sha256,
                    bundle_path,
                    bundle_sha256,
                    job_uuid,
                },
                operation_deadline,
            ) {
                Ok(v) => Response::ok(ResultValue::ProductUpdate(v)),
                Err((c, m)) => Response::error(c, m),
            },
            Operation::RuntimeDiskCheck {
                product,
                required_bytes,
            } => match runtime_disk_check(&config, product, required_bytes, operation_deadline) {
                Ok(v) => Response::ok(ResultValue::DiskCheck(v)),
                Err((c, m)) => Response::error(c, m),
            },
            Operation::RuntimeHousekeeping { product } => {
                match runtime_housekeeping(&config, product, operation_deadline) {
                    Ok(v) => Response::ok(ResultValue::Housekeeping(v)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::RuntimeReconcile { request } => {
                match runtime_reconcile(&config, &request, operation_deadline) {
                    Ok(value) => Response::ok(ResultValue::RuntimeReconcile(value)),
                    Err((code, message)) => Response::error(code, message),
                }
            }
            Operation::NginxEdge { request } => {
                match nginx_edge_operation(&config, &request, operation_deadline) {
                    Ok(value) => Response::ok(ResultValue::NginxEdge(value)),
                    Err((code, message)) => Response::error(code, message),
                }
            }
            Operation::NginxEdgeRerender => {
                match nginx_edge_rerender(&config, operation_deadline) {
                    Ok(value) => Response::ok(ResultValue::NginxEdge(value)),
                    Err((code, message)) => Response::error(code, message),
                }
            }
            Operation::NginxEdgeRenderRevision => {
                match nginx_edge_render_revision(&config, operation_deadline) {
                    Ok(value) => Response::ok(ResultValue::NginxEdge(value)),
                    Err((code, message)) => Response::error(code, message),
                }
            }
            Operation::CertbotIssue { domain, email } => {
                match certbot_issue(&config, &domain, &email, operation_deadline) {
                    Ok(value) => Response::ok(ResultValue::Certbot(value)),
                    Err((code, message)) => Response::error(code, message),
                }
            }
            Operation::CertbotRenew => match certbot_renew(&config, operation_deadline) {
                Ok(value) => Response::ok(ResultValue::Certbot(value)),
                Err((code, message)) => Response::error(code, message),
            },
            Operation::CertbotInspect { domain } => match certbot_inspect(&config, &domain) {
                Ok(value) => Response::ok(ResultValue::Certbot(value)),
                Err((code, message)) => Response::error(code, message),
            },
            Operation::WebsiteEdgeExpiry { base } => match website_edge_expiry(&config, &base) {
                Ok(value) => Response::ok(ResultValue::Certbot(value)),
                Err((code, message)) => Response::error(code, message),
            },
            Operation::WebsiteEdgeActivate { base, ssl } => {
                match website_edge_activate(&config, &base, ssl, operation_deadline) {
                    Ok(value) => Response::ok(ResultValue::Certbot(value)),
                    Err((code, message)) => Response::error(code, message),
                }
            }
            Operation::WebsiteWildcardStart { base, email } => {
                match website_wildcard_start(&config, &base, &email) {
                    Ok(value) => Response::ok(ResultValue::Certbot(value)),
                    Err((code, message)) => Response::error(code, message),
                }
            }
            Operation::WebsiteWildcardPoll { run_id } => {
                match website_wildcard_poll(&config, &run_id) {
                    Ok(value) => Response::ok(ResultValue::Certbot(value)),
                    Err((code, message)) => Response::error(code, message),
                }
            }
            Operation::WebsiteWildcardAnswer {
                run_id,
                id,
                ok,
                message,
            } => match website_wildcard_answer(&config, &run_id, &id, ok, &message) {
                Ok(value) => Response::ok(ResultValue::Certbot(value)),
                Err((code, message)) => Response::error(code, message),
            },
            Operation::WebsiteSite {
                command,
                site,
                version,
                sha256,
                hosts,
                archive,
            } => match website_site(
                &config,
                WebsiteSiteInput {
                    command: &command,
                    site: &site,
                    version: &version,
                    sha256: &sha256,
                    hosts: &hosts,
                    archive: archive.as_deref().map(Path::new),
                },
                operation_deadline,
            ) {
                Ok(value) => Response::ok(ResultValue::WebsiteSite(value)),
                Err((code, message)) => Response::error(code, message),
            },
            Operation::SchemaReleasePrepare { request }
            | Operation::SchemaReconcile { request } => {
                match schema_reconcile(&config, &request, operation_deadline) {
                    Ok(value) => Response::ok(ResultValue::RuntimeReconcile(value)),
                    Err((code, message)) => Response::error(code, message),
                }
            }
            Operation::TableMaintenance { request } => {
                match table_maintenance(&config, &request, operation_deadline) {
                    Ok(value) => Response::ok(ResultValue::RuntimeReconcile(value)),
                    Err((code, message)) => Response::error(code, message),
                }
            }
            Operation::DatabasePrincipal { request } => {
                match database_principal(&config, &request, operation_deadline) {
                    Ok(value) => Response::ok(ResultValue::DatabasePrincipal(value)),
                    Err((code, message)) => Response::error(code, message),
                }
            }
            Operation::AuthenticationDatabasePrincipal { request } => {
                match authentication_database_principal(&config, &request, operation_deadline) {
                    Ok(value) => Response::ok(ResultValue::AuthenticationDatabasePrincipal(value)),
                    Err((code, message)) => Response::error(code, message),
                }
            }
            Operation::AuthenticationLifecycle {
                action,
                server_uuid,
                installation_uuid,
                lease_uuid,
                api_base,
            } => match authentication_lifecycle(
                &config,
                &action,
                &server_uuid,
                &installation_uuid,
                &lease_uuid,
                &api_base,
                operation_deadline,
            ) {
                Ok(()) => Response::ok(ResultValue::AuthenticationLifecycle),
                Err((code, message)) => Response::error(code, message),
            },
            Operation::OpenVaultTls { rotate } => {
                match openvault_tls(&config, rotate, operation_deadline) {
                    Ok(value) => Response::ok(ResultValue::OpenVaultTls(value)),
                    Err((code, message)) => Response::error(code, message),
                }
            }
            Operation::LogsRefresh => match logs_refresh(&config, operation_deadline) {
                Ok(v) => Response::ok(ResultValue::LogsRefresh(v)),
                Err((c, m)) => Response::error(c, m),
            },
            Operation::CyberSecurity {
                action,
                backend,
                scope,
                packages,
                timeout_seconds,
            } => match cyber_security_operation(
                &config,
                action,
                &backend,
                scope,
                &packages,
                operation_deadline.min(Instant::now() + Duration::from_secs(timeout_seconds)),
            ) {
                Ok(step) => Response::ok(ResultValue::CyberSecurity(step)),
                Err((c, m)) => Response::error(c, m),
            },
            Operation::CyberSecurityPostureFacts => match security_posture_facts() {
                Ok(facts) => Response::ok(ResultValue::SecurityPostureFacts(facts)),
                Err((c, m)) => Response::error(c, m),
            },
            Operation::CyberSecurityAntivirus { action, backend } => {
                match cyber_security_antivirus(&config, action, &backend, operation_deadline) {
                    Ok(step) => Response::ok(ResultValue::CyberSecurityAntivirus(step)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::CyberSecurityNftListRuleset => {
                match cyber_security_nft_list(&config, operation_deadline) {
                    Ok(step) => Response::ok(ResultValue::CyberSecurityQuery(step)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::CyberSecurityCrowdSecQuery { query } => {
                match cyber_security_crowdsec_query(&config, query, operation_deadline) {
                    Ok(step) => Response::ok(ResultValue::CyberSecurityQuery(step)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::CyberSecurityCrowdSecJournalTail { unit, lines } => {
                match cyber_security_crowdsec_journal_tail(
                    &config,
                    &unit,
                    lines,
                    operation_deadline,
                ) {
                    Ok(step) => Response::ok(ResultValue::CyberSecurityQuery(step)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::CyberSecurityPackageInstallFixed {
                family,
                package_set,
            } => {
                match cyber_security_package_install_fixed(
                    &config,
                    &family,
                    package_set,
                    operation_deadline,
                ) {
                    Ok(step) => Response::ok(ResultValue::CyberSecurityQuery(step)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::CyberSecurityRepoKeyInstallPinned { family } => {
                match cyber_security_repo_key_install_pinned(&config, &family, operation_deadline) {
                    Ok(step) => Response::ok(ResultValue::CyberSecurityQuery(step)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::CyberSecurityPackageMetadataRefresh { family } => {
                match cyber_security_package_metadata_refresh(&config, family, operation_deadline) {
                    Ok(step) => Response::ok(ResultValue::CyberSecurityQuery(step)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::CyberSecurityConfigureLocalApi => {
                match cyber_security_configure_local_api() {
                    Ok(step) => Response::ok(ResultValue::CyberSecurityQuery(step)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::CyberSecurityConfigureBouncer { mode } => {
                match cyber_security_configure_bouncer(&config, mode, operation_deadline) {
                    Ok(step) => Response::ok(ResultValue::CyberSecurityQuery(step)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::CyberSecurityCrowdSecHubUpdate => {
                match cyber_security_crowdsec_hub_update(&config, operation_deadline) {
                    Ok(step) => Response::ok(ResultValue::CyberSecurityQuery(step)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::CyberSecuritySystemdEnableStart { unit } => {
                match cyber_security_systemd_enable_start(&config, &unit, operation_deadline) {
                    Ok(step) => Response::ok(ResultValue::CyberSecurityQuery(step)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::CyberSecuritySystemdRestartValidate { unit } => {
                match cyber_security_systemd_restart_validate(&config, &unit, operation_deadline) {
                    Ok(step) => Response::ok(ResultValue::CyberSecurityQuery(step)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::CyberSecurityCrowdSecValidate => {
                match cyber_security_crowdsec_validate(&config, operation_deadline) {
                    Ok(step) => Response::ok(ResultValue::CyberSecurityQuery(step)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::CyberSecurityCrowdSecInstallCollection { collection } => {
                match cyber_security_crowdsec_install_collection(
                    &config,
                    &collection,
                    operation_deadline,
                ) {
                    Ok(step) => Response::ok(ResultValue::CyberSecurityQuery(step)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::CyberSecurityCrowdSecWriteOwnedFile { path, content } => {
                match cyber_security_crowdsec_write_owned_file(&path, &content) {
                    Ok(step) => Response::ok(ResultValue::CyberSecurityQuery(step)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::CyberSecurityCrowdSecReadOwnedFile { path } => {
                match cyber_security_crowdsec_read_owned_file(&path) {
                    Ok(step) => Response::ok(ResultValue::CyberSecurityQuery(step)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::CyberSecurityCrowdSecRemoveOwnedFile { path } => {
                match cyber_security_crowdsec_remove_owned_file(&path) {
                    Ok(step) => Response::ok(ResultValue::CyberSecurityQuery(step)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::CyberSecurityCrowdSecDecisionsList => {
                match cyber_security_crowdsec_decisions_list(&config, operation_deadline) {
                    Ok(step) => Response::ok(ResultValue::CyberSecurityQuery(step)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::CyberSecurityCrowdSecDecisionAdd {
                value,
                cidr,
                duration,
                reason,
            } => match cyber_security_crowdsec_decision_add(
                &config,
                &value,
                cidr,
                &duration,
                &reason,
                operation_deadline,
            ) {
                Ok(step) => Response::ok(ResultValue::CyberSecurityQuery(step)),
                Err((c, m)) => Response::error(c, m),
            },
            Operation::CyberSecurityCrowdSecDecisionDelete { id } => {
                match cyber_security_crowdsec_decision_delete(&config, id, operation_deadline) {
                    Ok(step) => Response::ok(ResultValue::CyberSecurityQuery(step)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
            Operation::CyberSecurityCrowdSecSystemdReloadRestart { unit } => {
                match cyber_security_crowdsec_systemd_reload_restart(
                    &config,
                    &unit,
                    operation_deadline,
                ) {
                    Ok(step) => Response::ok(ResultValue::CyberSecurityQuery(step)),
                    Err((c, m)) => Response::error(c, m),
                }
            }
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

/// Ordered nginx edge file changes: target path and new bytes (`None` removes the file).
type NginxChanges = Vec<(PathBuf, Option<Vec<u8>>)>;

#[derive(Debug, Clone)]
struct NginxEdgeInputs {
    agent_config_text: String,
    nginx_env_text: String,
    nginx_path: PathBuf,
}

/// `nginx-edge.manage` is inferred from host state (the Rust Agent has no `[capabilities]` flags):
/// the same rule as the agent's handler registration, re-checked by the helper at every entry.
fn nginx_edge_enabled() -> bool {
    fs::symlink_metadata("/etc/nginx/mnscloud")
        .map(|metadata| {
            metadata.file_type().is_dir() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0
        })
        .unwrap_or(false)
}

fn real_nginx_edge_inputs(config: &HelperConfig) -> Result<NginxEdgeInputs, (ErrorCode, String)> {
    if !nginx_edge_enabled() {
        return Err((
            ErrorCode::InvalidRequest,
            "Agent capability is disabled: nginx-edge.manage.".into(),
        ));
    }
    Ok(NginxEdgeInputs {
        agent_config_text: fs::read_to_string(
            agent_rust_handlers_runtime::nginx_edge::AGENT_CONFIG_PATH,
        )
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?,
        nginx_env_text: fs::read_to_string("/etc/mnscloud/nginx.env").unwrap_or_default(),
        nginx_path: config.nginx_path.clone(),
    })
}

fn nginx_edge_operation(
    config: &HelperConfig,
    request: &NginxEdgeRequest,
    deadline: Instant,
) -> Result<Value, (ErrorCode, String)> {
    let inputs = real_nginx_edge_inputs(config)?;
    nginx_edge_operation_with_inputs(config, request, deadline, &inputs)
}

fn nginx_edge_operation_with_inputs(
    config: &HelperConfig,
    request: &NginxEdgeRequest,
    deadline: Instant,
    inputs: &NginxEdgeInputs,
) -> Result<Value, (ErrorCode, String)> {
    use agent_rust_handlers_runtime::nginx_edge::{
        config_path, render_domain, site_domains_file, validate_domain,
    };
    let allowed = [
        "website.edge.domains",
        "nginx.edge.domain.activate",
        "nginx.edge.domain.remove",
        "nginx.edge.domain.inspect",
        "nginx.edge.config.test",
        "nginx.edge.reload",
    ];
    if !allowed.contains(&request.command.as_str()) {
        return Err((
            ErrorCode::InvalidRequest,
            format!(
                "{} is not implemented by this agent version.",
                if request.command.is_empty() {
                    "unknown"
                } else {
                    &request.command
                }
            ),
        ));
    }
    let nginx_config = load_nginx_edge_config_with_inputs(inputs)?;
    match request.command.as_str() {
        "nginx.edge.config.test" => {
            run_nginx_command_with_inputs(config, false, deadline, &request.command, inputs)
        }
        "nginx.edge.reload" => {
            run_nginx_command_with_inputs(config, true, deadline, &request.command, inputs)
        }
        "nginx.edge.domain.inspect" => {
            let domain = validate_domain(request.domain.as_deref().unwrap_or_default())
                .map_err(|message| (ErrorCode::InvalidRequest, message))?;
            let path = config_path(&nginx_config, &domain);
            let exists = fs::symlink_metadata(&path)
                .map(|m| m.file_type().is_file())
                .unwrap_or(false);
            Ok(
                serde_json::json!({"domain": domain, "configPath": path, "configExists": exists, "sslEnabled": agent_rust_handlers_runtime::nginx_edge::has_certificate(&nginx_config.ssl_live_dir, &domain)}),
            )
        }
        "nginx.edge.domain.activate" => {
            let domain = validate_domain(request.domain.as_deref().unwrap_or_default())
                .map_err(|message| (ErrorCode::InvalidRequest, message))?;
            let path = config_path(&nginx_config, &domain);
            let ssl = agent_rust_handlers_runtime::nginx_edge::has_certificate(
                &nginx_config.ssl_live_dir,
                &domain,
            );
            let state = fs::read_to_string(site_domains_file(&nginx_config.website_dir)).ok();
            let site_domains =
                agent_rust_handlers_runtime::nginx_edge::parse_website_site_domains_state(
                    state.as_deref(),
                );
            let root_domains =
                agent_rust_handlers_runtime::nginx_edge::parse_website_root_domains_state(
                    state.as_deref(),
                );
            let site_domains = site_domains.into_iter().collect::<BTreeSet<_>>();
            let root_domains = root_domains.into_iter().collect::<BTreeSet<_>>();
            let content = render_domain(
                &nginx_config,
                &domain,
                ssl,
                agent_rust_handlers_runtime::nginx_edge::root_mode(
                    &domain,
                    &site_domains,
                    &root_domains,
                ),
            )
            .map_err(|message| (ErrorCode::InvalidRequest, message))?;
            // Deno activate creates the ThemeDomain and ACME directories when missing.
            for dir in [&nginx_config.config_dir, &nginx_config.acme_root] {
                ensure_nginx_directory(Path::new(dir))
                    .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
            }
            apply_nginx_change_with_inputs(
                config,
                &nginx_config,
                vec![(PathBuf::from(&path), Some(content.into_bytes()))],
                deadline,
                true,
                inputs,
            )?;
            Ok(serde_json::json!({"domain": domain, "path": path, "sslEnabled": ssl}))
        }
        "nginx.edge.domain.remove" => {
            let domain = validate_domain(request.domain.as_deref().unwrap_or_default())
                .map_err(|message| (ErrorCode::InvalidRequest, message))?;
            let path = config_path(&nginx_config, &domain);
            let previous = read_optional_nginx_file(Path::new(&path))
                .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
            apply_nginx_change_with_inputs(
                config,
                &nginx_config,
                vec![(PathBuf::from(&path), None)],
                deadline,
                true,
                inputs,
            )?;
            for path in [
                Path::new(&nginx_config.ssl_live_dir).join(&domain),
                Path::new(&nginx_config.ssl_archive_dir).join(&domain),
            ] {
                remove_path_nofollow(&path)
                    .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
            }
            // Deno removes the renewal file non-recursively: never delete a directory here.
            remove_file_nofollow(
                &Path::new(&nginx_config.ssl_renewal_dir).join(format!("{domain}.conf")),
            )
            .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
            Ok(serde_json::json!({"domain": domain, "path": path, "removed": previous.is_some()}))
        }
        "website.edge.domains" => {
            let domains = agent_rust_handlers_runtime::nginx_edge::parse_website_domains(
                request.domains.as_ref(),
            )
            .map_err(|message| (ErrorCode::InvalidRequest, message))?;
            let root_domains = agent_rust_handlers_runtime::nginx_edge::parse_website_root_domains(
                request.root_domains.as_ref(),
            )
            .map_err(|message| (ErrorCode::InvalidRequest, message))?;
            let file = Path::new(&nginx_config.website_dir).join("site-domains.json");
            let previous = read_optional_nginx_file(&file)
                .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
            let state_text = previous
                .as_deref()
                .and_then(|bytes| std::str::from_utf8(bytes).ok());
            let old_domains =
                agent_rust_handlers_runtime::nginx_edge::parse_website_site_domains_state(
                    state_text,
                );
            let old_roots =
                agent_rust_handlers_runtime::nginx_edge::parse_website_root_domains_state(
                    state_text,
                );
            if old_domains == domains && old_roots == root_domains {
                return Ok(
                    serde_json::json!({"command": request.command, "domains": domains.len(), "rootDomains": root_domains.len(), "changed": false}),
                );
            }
            let state = serde_json::to_string_pretty(
                &serde_json::json!({"domains": &domains, "rootDomains": &root_domains}),
            )
            .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
            let (changes, served) = render_theme_changes(
                &nginx_config,
                &domains,
                &root_domains,
                Some((file.clone(), format!("{state}\n").into_bytes())),
            )?;
            apply_nginx_change_with_inputs(config, &nginx_config, changes, deadline, true, inputs)?;
            let site_mode = domains
                .iter()
                .filter(|v| served.contains(*v))
                .cloned()
                .collect::<Vec<_>>();
            let website_mode = root_domains
                .iter()
                .filter(|v| served.contains(*v) && !domains.contains(v))
                .cloned()
                .collect::<Vec<_>>();
            let pending = domains
                .iter()
                .chain(root_domains.iter())
                .filter(|v| !served.contains(*v))
                .cloned()
                .collect::<Vec<_>>();
            Ok(
                serde_json::json!({"command": request.command, "domains": domains.len(), "rootDomains": root_domains.len(), "changed": true, "siteMode": site_mode, "websiteMode": website_mode, "pending": pending}),
            )
        }
        _ => unreachable!(),
    }
}

fn trusted_command(path: &Path) -> Result<(), (ErrorCode, String)> {
    verify_nginx_ancestors(path)?;
    let metadata =
        fs::symlink_metadata(path).map_err(|error| (ErrorCode::NotFound, error.to_string()))?;
    if !metadata.file_type().is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.mode() & 0o111 == 0
    {
        return Err((
            ErrorCode::VerificationFailed,
            format!("configured executable is not trusted: {}", path.display()),
        ));
    }
    Ok(())
}

fn certbot_path(config: &HelperConfig) -> Result<PathBuf, (ErrorCode, String)> {
    if config.certbot_path != Path::new("/usr/bin/certbot") {
        trusted_command(&config.certbot_path)?;
        return Ok(config.certbot_path.clone());
    }
    let text = fs::read_to_string(agent_rust_handlers_runtime::nginx_edge::AGENT_CONFIG_PATH)
        .unwrap_or_default();
    let configured = agent_rust_handlers_runtime::nginx_edge::ini_section(&text, "certbot")
        .remove("command")
        .unwrap_or_else(|| "certbot".into());
    let path = match configured.as_str() {
        "certbot" => ["/usr/bin/certbot", "/snap/bin/certbot"]
            .iter()
            .map(PathBuf::from)
            .find(|p| p.is_file()),
        "/usr/bin/certbot" | "/snap/bin/certbot" => Some(configured.into()),
        _ => None,
    }
    .ok_or_else(|| {
        (
            ErrorCode::VerificationFailed,
            "certbot executable is not allowlisted".into(),
        )
    })?;
    trusted_command(&path)?;
    Ok(path)
}

fn certbot_run(
    config: &HelperConfig,
    args: &[String],
    deadline: Instant,
) -> Result<std::process::Output, (ErrorCode, String)> {
    let path = certbot_path(config)?;
    run_bounded_until(config, &path, args, deadline, false)
}

fn output_text(bytes: &[u8], limit: usize) -> String {
    String::from_utf8_lossy(bytes).chars().take(limit).collect()
}

fn certbot_issue(
    config: &HelperConfig,
    domain: &str,
    email: &str,
    deadline: Instant,
) -> Result<Value, (ErrorCode, String)> {
    let domain = agent_rust_handlers_runtime::nginx_edge::validate_domain(domain)
        .map_err(|message| (ErrorCode::InvalidRequest, message))?;
    if email.trim().is_empty() {
        return Err((
            ErrorCode::InvalidRequest,
            "Certificate email is required.".into(),
        ));
    }
    let request = NginxEdgeRequest {
        command: "nginx.edge.domain.activate".into(),
        domain: Some(domain.clone()),
        domains: None,
        root_domains: None,
    };
    nginx_edge_operation(config, &request, deadline)?;
    let nginx = load_nginx_edge_config()?;
    let args = vec![
        "certonly".into(),
        "--webroot".into(),
        "-w".into(),
        nginx.acme_root,
        "-d".into(),
        domain.clone(),
        "--email".into(),
        email.trim().into(),
        "--agree-tos".into(),
        "--non-interactive".into(),
        "--keep-until-expiring".into(),
    ];
    let output = certbot_run(config, &args, deadline)?;
    if !output.status.success() {
        return Err((
            ErrorCode::OperationFailed,
            output_text(
                if output.stderr.is_empty() {
                    &output.stdout
                } else {
                    &output.stderr
                },
                2_000,
            ),
        ));
    }
    nginx_edge_operation(config, &request, deadline)?;
    let path =
        agent_rust_handlers_runtime::nginx_edge::config_path(&load_nginx_edge_config()?, &domain);
    Ok(
        serde_json::json!({"domain": domain, "path": path, "sslEnabled": true, "email": email.trim(), "stdout": output_text(&output.stdout, MAX_OUTPUT_BYTES)}),
    )
}

fn certbot_renew(config: &HelperConfig, deadline: Instant) -> Result<Value, (ErrorCode, String)> {
    let nginx = load_nginx_edge_config()?;
    let inputs = real_nginx_edge_inputs(config)?;
    let (_, test_args) = configured_nginx_command_with_inputs(config, false, &inputs)?;
    let (_, reload_args) = configured_nginx_command_with_inputs(config, true, &inputs)?;
    let fixed = format!(
        "{} && {}",
        test_args
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join(" "),
        reload_args
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join(" ")
    );
    let args = vec![
        "renew".into(),
        "--webroot".into(),
        "-w".into(),
        nginx.acme_root,
        "--deploy-hook".into(),
        fixed,
    ];
    let output = certbot_run(config, &args, deadline)?;
    if !output.status.success() {
        return Err((
            ErrorCode::OperationFailed,
            output_text(
                if output.stderr.is_empty() {
                    &output.stdout
                } else {
                    &output.stderr
                },
                2_000,
            ),
        ));
    }
    Ok(
        serde_json::json!({"stdout": output_text(&output.stdout, MAX_OUTPUT_BYTES), "stderr": output_text(&output.stderr, MAX_OUTPUT_BYTES)}),
    )
}

fn certbot_inspect(_config: &HelperConfig, domain: &str) -> Result<Value, (ErrorCode, String)> {
    let domain = agent_rust_handlers_runtime::nginx_edge::validate_domain(domain)
        .map_err(|message| (ErrorCode::InvalidRequest, message))?;
    let nginx = load_nginx_edge_config()?;
    Ok(
        serde_json::json!({"domain": domain, "sslEnabled": agent_rust_handlers_runtime::nginx_edge::has_certificate(&nginx.ssl_live_dir, &domain), "livePath": format!("{}/{domain}", nginx.ssl_live_dir.trim_end_matches('/')), "renewalPath": format!("{}/{domain}.conf", nginx.ssl_renewal_dir.trim_end_matches('/'))}),
    )
}

struct WildcardRun {
    id: String,
    base: String,
    dir: PathBuf,
    stdout: PathBuf,
    stderr: PathBuf,
    child: std::process::Child,
    started: Instant,
}

static WILDCARD_RUN: OnceLock<Mutex<Option<WildcardRun>>> = OnceLock::new();

/// Serializes the tests that use the process-wide wildcard run slot.
#[cfg(test)]
static WILDCARD_TEST_LOCK: Mutex<()> = Mutex::new(());

fn wildcard_run() -> &'static Mutex<Option<WildcardRun>> {
    WILDCARD_RUN.get_or_init(|| Mutex::new(None))
}

fn bounded_id(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn prepare_website_acme_dir(config: &HelperConfig) -> Result<PathBuf, (ErrorCode, String)> {
    let dir = &config.website_acme_dir;
    ensure_nginx_directory(dir).map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    let metadata = fs::symlink_metadata(dir)
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    if !metadata.file_type().is_dir() || metadata.uid() != 0 {
        return Err((
            ErrorCode::VerificationFailed,
            "website ACME directory must be a root-owned directory".into(),
        ));
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    let hook = dir.join("hook.sh");
    for entry in
        fs::read_dir(dir).map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?
    {
        let entry = entry.map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
        if entry.file_name() != "hook.sh" {
            fs::remove_file(entry.path())
                .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
        }
    }
    let script = agent_rust_handlers_runtime::website_edge::website_acme_hook_script();
    if let Ok(metadata) = fs::symlink_metadata(&hook) {
        if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
            fs::remove_file(&hook)
                .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
        }
    }
    let temporary = dir.join(format!(".hook.sh.tmp-{}", uuid::Uuid::new_v4()));
    let mut file = fs::OpenOptions::new();
    file.write(true)
        .create_new(true)
        .mode(0o700)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let mut file = file
        .open(&temporary)
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    file.write_all(script.as_bytes())
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    file.sync_all()
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o700))
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    fs::rename(&temporary, &hook)
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    Ok(hook)
}

fn website_edge_expiry(config: &HelperConfig, base: &str) -> Result<Value, (ErrorCode, String)> {
    let base = agent_rust_handlers_runtime::website_edge::website_base(base)
        .map_err(|message| (ErrorCode::InvalidRequest, message))?;
    let nginx = load_nginx_edge_config()?;
    let path = Path::new(&nginx.ssl_live_dir)
        .join(
            agent_rust_handlers_runtime::website_edge::wildcard_cert_name(&base)
                .map_err(|message| (ErrorCode::InvalidRequest, message))?,
        )
        .join("fullchain.pem");
    if !path.is_file() {
        return Ok(serde_json::json!({"expiresAt": null}));
    }
    trusted_command(&config.openssl_path)?;
    let output = Command::new(&config.openssl_path)
        .args(["x509", "-enddate", "-noout", "-in"])
        .arg(&path)
        .output()
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    if !output.status.success() {
        return Err((ErrorCode::OperationFailed, output_text(&output.stderr, 500)));
    }
    let expires = agent_rust_handlers_runtime::website_edge::parse_openssl_end_date(&output_text(
        &output.stdout,
        2_000,
    ))
    .ok_or_else(|| {
        (
            ErrorCode::OperationFailed,
            "invalid openssl certificate date".into(),
        )
    })?;
    Ok(
        serde_json::json!({"expiresAt": expires.format(&time::format_description::well_known::Rfc3339).unwrap_or_default()}),
    )
}

fn website_edge_activate(
    config: &HelperConfig,
    base: &str,
    ssl: bool,
    deadline: Instant,
) -> Result<Value, (ErrorCode, String)> {
    let base = agent_rust_handlers_runtime::website_edge::website_base(base)
        .map_err(|message| (ErrorCode::InvalidRequest, message))?;
    let inputs = real_nginx_edge_inputs(config)?;
    let nginx = load_nginx_edge_config_with_inputs(&inputs)?;
    let path =
        agent_rust_handlers_runtime::nginx_edge::website_config_file(&nginx.website_dir, &base)
            .map_err(|message| (ErrorCode::InvalidRequest, message))?;
    let rendered = agent_rust_handlers_runtime::nginx_edge::render_website_edge(&nginx, &base, ssl)
        .map_err(|message| (ErrorCode::OperationFailed, message))?;
    for directory in [&nginx.website_dir, &nginx.acme_root] {
        ensure_nginx_directory(Path::new(directory))
            .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    }
    let previous = read_optional_nginx_file(Path::new(&path))
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    if previous.as_deref() == Some(rendered.as_bytes()) {
        return Ok(serde_json::json!({"path": path, "changed": false}));
    }
    apply_nginx_change_with_inputs(
        config,
        &nginx,
        vec![(PathBuf::from(&path), Some(rendered.into_bytes()))],
        deadline,
        true,
        &inputs,
    )?;
    Ok(serde_json::json!({"path": path, "changed": true}))
}

fn website_wildcard_start(
    config: &HelperConfig,
    base: &str,
    email: &str,
) -> Result<Value, (ErrorCode, String)> {
    let base = agent_rust_handlers_runtime::website_edge::website_base(base)
        .map_err(|message| (ErrorCode::InvalidRequest, message))?;
    let mut active = wildcard_run().lock().map_err(|_| {
        (
            ErrorCode::OperationFailed,
            "wildcard run lock poisoned".into(),
        )
    })?;
    if let Some(run) = active.as_mut() {
        let exited = run
            .child
            .try_wait()
            .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?
            .is_some();
        if exited
            || run.started.elapsed() >= Duration::from_secs(config.website_wildcard_limit_secs)
        {
            if !exited {
                let _ = killpg(Pid::from_raw(run.child.id() as i32), Signal::SIGKILL);
                let _ = run.child.wait();
            }
            *active = None;
        } else {
            return Err((
                ErrorCode::OperationFailed,
                "a wildcard certbot run is already in progress".into(),
            ));
        }
    }
    let hook = prepare_website_acme_dir(config)?;
    let id = uuid::Uuid::new_v4().simple().to_string();
    let stdout = config.website_acme_dir.join(format!("stdout.{id}"));
    let stderr = config.website_acme_dir.join(format!("stderr.{id}"));
    let stdout_file =
        File::create(&stdout).map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    let stderr_file =
        File::create(&stderr).map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    let args = agent_rust_handlers_runtime::website_edge::certbot_wildcard_args(
        &base,
        &hook.to_string_lossy(),
        Some(email),
    )
    .map_err(|message| (ErrorCode::InvalidRequest, message))?;
    let path = certbot_path(config)?;
    let setsid = Path::new("/usr/bin/setsid");
    trusted_command(setsid)?;
    let child = Command::new(setsid)
        .arg(&path)
        .args(&args)
        .stdout(stdout_file)
        .stderr(stderr_file)
        .spawn()
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    let child_pid = child.id();
    *active = Some(WildcardRun {
        id: id.clone(),
        base,
        dir: config.website_acme_dir.clone(),
        stdout,
        stderr,
        child,
        started: Instant::now(),
    });
    let run_id = id.clone();
    let limit = Duration::from_secs(config.website_wildcard_limit_secs);
    std::thread::spawn(move || {
        std::thread::sleep(limit);
        let Ok(mut active) = wildcard_run().lock() else {
            return;
        };
        let Some(run) = active.as_mut().filter(|run| run.id == run_id) else {
            return;
        };
        if run.child.try_wait().ok().flatten().is_none() {
            let _ = killpg(Pid::from_raw(child_pid as i32), Signal::SIGKILL);
            let _ = run.child.wait();
        }
    });
    Ok(serde_json::json!({"runId": id}))
}

fn atomic_answer(path: &Path, content: &str) -> Result<(), (ErrorCode, String)> {
    let temporary = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4()));
    let mut options = fs::OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let mut file = options
        .open(&temporary)
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    file.write_all(content.as_bytes())
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    file.sync_all()
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    fs::rename(temporary, path).map_err(|error| (ErrorCode::OperationFailed, error.to_string()))
}

fn website_wildcard_poll(
    config: &HelperConfig,
    run_id: &str,
) -> Result<Value, (ErrorCode, String)> {
    let mut active = wildcard_run().lock().map_err(|_| {
        (
            ErrorCode::OperationFailed,
            "wildcard run lock poisoned".into(),
        )
    })?;
    let run = active
        .as_mut()
        .ok_or_else(|| (ErrorCode::NotFound, "wildcard run not found".into()))?;
    if run.id != run_id {
        return Err((ErrorCode::NotFound, "wildcard run not found".into()));
    }
    if run.started.elapsed() >= Duration::from_secs(config.website_wildcard_limit_secs)
        && run.child.try_wait().ok().flatten().is_none()
    {
        let _ = killpg(Pid::from_raw(run.child.id() as i32), Signal::SIGKILL);
        let _ = run.child.wait();
    }
    let mut requests = Vec::new();
    for entry in
        fs::read_dir(&run.dir).map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?
    {
        let entry = entry.map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
        let name = entry.file_name().to_string_lossy().to_string();
        let Some(id) = name.strip_prefix("req.") else {
            continue;
        };
        if !bounded_id(id) {
            continue;
        }
        let text = fs::read_to_string(entry.path()).unwrap_or_default();
        let _ = fs::remove_file(entry.path());
        match agent_rust_handlers_runtime::website_edge::parse_hook_request(&text, &run.base) {
            Ok((name, value)) => {
                requests.push(serde_json::json!({"id": id, "name": name, "value": value}))
            }
            Err(message) => {
                atomic_answer(
                    &run.dir.join(format!("err.{id}")),
                    &format!("{}\n", message.chars().take(500).collect::<String>()),
                )?;
                requests.push(serde_json::json!({"id": id, "error": message}));
            }
        }
    }
    let mut cleanup = Vec::new();
    for entry in
        fs::read_dir(&run.dir).map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?
    {
        let entry = entry.map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
        let name = entry.file_name().to_string_lossy().to_string();
        let Some(id) = name.strip_prefix("cleanup.") else {
            continue;
        };
        if !bounded_id(id) {
            continue;
        }
        let _ = fs::remove_file(entry.path());
        cleanup.push(id.to_owned());
    }
    let exit_code = run
        .child
        .try_wait()
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?
        .map(|status| status.code().unwrap_or(-1));
    let stdout = output_text(&fs::read(&run.stdout).unwrap_or_default(), 2_000);
    let stderr = output_text(&fs::read(&run.stderr).unwrap_or_default(), 2_000);
    let result = serde_json::json!({"requests": requests, "cleanup": cleanup, "exitCode": exit_code, "stdout": stdout, "stderr": stderr});
    if exit_code.is_some() {
        *active = None;
    }
    Ok(result)
}

fn website_wildcard_answer(
    _config: &HelperConfig,
    run_id: &str,
    id: &str,
    ok: bool,
    message: &str,
) -> Result<Value, (ErrorCode, String)> {
    if !bounded_id(id) {
        return Err((ErrorCode::InvalidRequest, "invalid hook request id".into()));
    }
    let active = wildcard_run().lock().map_err(|_| {
        (
            ErrorCode::OperationFailed,
            "wildcard run lock poisoned".into(),
        )
    })?;
    let run = active
        .as_ref()
        .filter(|run| run.id == run_id)
        .ok_or_else(|| (ErrorCode::NotFound, "wildcard run not found".into()))?;
    let path = run.dir.join(if ok {
        format!("ok.{id}")
    } else {
        format!("err.{id}")
    });
    let content = if ok {
        "ok\n".to_owned()
    } else {
        format!("{}\n", message.chars().take(500).collect::<String>())
    };
    atomic_answer(&path, &content)?;
    Ok(serde_json::json!({"id": id, "ok": ok}))
}

struct WebsiteSiteInput<'a> {
    command: &'a str,
    site: &'a str,
    version: &'a str,
    sha256: &'a str,
    hosts: &'a [String],
    archive: Option<&'a Path>,
}

struct RemoveDirectoryOnDrop(PathBuf);

impl Drop for RemoveDirectoryOnDrop {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn copy_website_archive(source: &Path, target: &Path) -> Result<(), (ErrorCode, String)> {
    let src = open_verified_regular_file(source)?;
    let stat = fstat(&src).map_err(|e| (ErrorCode::VerificationFailed, e.to_string()))?;
    if stat.st_size < 0
        || stat.st_size as u64
            > agent_rust_handlers_runtime::website_edge::WEBSITE_SITE_MAX_ARCHIVE_BYTES
    {
        return Err((
            ErrorCode::VerificationFailed,
            "Website snapshot exceeds 100 MB".into(),
        ));
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let mut dst = options
        .open(target)
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    let copied = io::copy(
        &mut src
            .take(agent_rust_handlers_runtime::website_edge::WEBSITE_SITE_MAX_ARCHIVE_BYTES + 1),
        &mut dst,
    )
    .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    if copied > agent_rust_handlers_runtime::website_edge::WEBSITE_SITE_MAX_ARCHIVE_BYTES {
        return Err((
            ErrorCode::VerificationFailed,
            "Website snapshot exceeds 100 MB".into(),
        ));
    }
    dst.sync_all()
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))
}

fn website_site(
    config: &HelperConfig,
    input: WebsiteSiteInput<'_>,
    deadline: Instant,
) -> Result<Value, (ErrorCode, String)> {
    let script_name = if input.command == "install" {
        "site-install.sh"
    } else if input.command == "remove" {
        "site-remove.sh"
    } else {
        return Err((
            ErrorCode::InvalidRequest,
            format!("Unknown website site command: {}", input.command),
        ));
    };
    if input.site.len() != 32 || !input.site.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err((
            ErrorCode::InvalidRequest,
            "Website site id must be 32 hex characters".into(),
        ));
    }
    if input.command == "install" {
        if input.version.is_empty()
            || input.version.len() > 64
            || !input.version.bytes().enumerate().all(|(index, byte)| {
                (index == 0 && byte.is_ascii_alphanumeric())
                    || (index > 0
                        && (byte.is_ascii_alphanumeric()
                            || byte == b'.'
                            || byte == b'_'
                            || byte == b'-'))
            })
        {
            return Err((
                ErrorCode::InvalidRequest,
                "Website snapshot version is invalid".into(),
            ));
        }
        if input.sha256.len() != 64
            || !input.sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
            || input.sha256.bytes().any(|byte| byte.is_ascii_uppercase())
        {
            return Err((
                ErrorCode::InvalidRequest,
                "Website snapshot SHA-256 is invalid".into(),
            ));
        }
        if input.hosts.is_empty()
            || input.hosts.len() > 20
            || input
                .hosts
                .iter()
                .any(|host| agent_rust_handlers_runtime::nginx_edge::validate_domain(host).is_err())
        {
            return Err((
                ErrorCode::InvalidRequest,
                "Website snapshot hosts are invalid".into(),
            ));
        }
    }
    let script = Path::new("/opt/mnscloud/mnscloud-webapps/scripts").join(script_name);
    trusted_command(&script).map_err(|_| {
        (
            ErrorCode::NotFound,
            format!("{script_name} is missing; update mnscloud-webapps first"),
        )
    })?;
    let work = config
        .root_state_dir
        .join(format!("website-site-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&work).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    let _work_guard = RemoveDirectoryOnDrop(work.clone());
    fs::set_permissions(&work, fs::Permissions::from_mode(0o700))
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    let result = (|| {
        let mut args = vec![
            script.to_string_lossy().into_owned(),
            "--env".into(),
            "/etc/mnscloud/webapps/webapps.env".into(),
            "--site".into(),
            input.site.into(),
        ];
        if input.command == "install" {
            args.extend([
                "--version".into(),
                input.version.into(),
                "--sha256".into(),
                input.sha256.into(),
            ]);
            for host in input.hosts {
                args.extend(["--host".into(), host.clone()]);
            }
            let source = input.archive.ok_or_else(|| {
                (
                    ErrorCode::InvalidRequest,
                    "Website snapshot archive is required".into(),
                )
            })?;
            let target = work.join("site.tar.gz");
            copy_website_archive(source, &target)?;
            let actual = sha256_file(&target)?;
            if actual != input.sha256 {
                return Err((
                    ErrorCode::VerificationFailed,
                    format!("Website snapshot checksum mismatch: got {actual}"),
                ));
            }
            args.extend(["--archive".into(), target.to_string_lossy().into_owned()]);
        }
        let output = run_bounded_until(config, Path::new("/bin/bash"), &args, deadline, false)?;
        if !output.status.success() {
            return Err((
                ErrorCode::OperationFailed,
                output_text(
                    if output.stderr.is_empty() {
                        &output.stdout
                    } else {
                        &output.stderr
                    },
                    2_000,
                ),
            ));
        }
        Ok(
            serde_json::json!({"command": input.command, "output": output_text(&output.stdout, 2_000)}),
        )
    })();
    result
}

fn sha256_file(path: &Path) -> Result<String, (ErrorCode, String)> {
    let mut file = File::open(path).map_err(|e| (ErrorCode::VerificationFailed, e.to_string()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; 8192];
    loop {
        let size = file
            .read(&mut buf)
            .map_err(|e| (ErrorCode::VerificationFailed, e.to_string()))?;
        if size == 0 {
            break;
        }
        hasher.update(&buf[..size]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn verify_nginx_ancestors(path: &Path) -> Result<(), (ErrorCode, String)> {
    let file =
        fs::symlink_metadata(path).map_err(|error| (ErrorCode::NotFound, error.to_string()))?;
    if !file.file_type().is_file() || file.file_type().is_symlink() {
        return Err((
            ErrorCode::VerificationFailed,
            format!(
                "configured executable is not a regular file: {}",
                path.display()
            ),
        ));
    }
    let mut current = path.parent().ok_or_else(|| {
        (
            ErrorCode::VerificationFailed,
            "configured executable has no parent".into(),
        )
    })?;
    loop {
        let metadata = fs::symlink_metadata(current)
            .map_err(|error| (ErrorCode::NotFound, error.to_string()))?;
        if !metadata.file_type().is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
        {
            return Err((
                ErrorCode::VerificationFailed,
                format!("unsafe nginx ancestor: {}", current.display()),
            ));
        }
        if current == Path::new("/") {
            break;
        }
        current = current.parent().ok_or_else(|| {
            (
                ErrorCode::VerificationFailed,
                "nginx path is not absolute".into(),
            )
        })?;
    }
    Ok(())
}

#[allow(dead_code)]
fn run_nginx_command(
    config: &HelperConfig,
    reload: bool,
    deadline: Instant,
    command: &str,
) -> Result<Value, (ErrorCode, String)> {
    let inputs = real_nginx_edge_inputs(config)?;
    run_nginx_command_with_inputs(config, reload, deadline, command, &inputs)
}

fn run_nginx_command_with_inputs(
    config: &HelperConfig,
    reload: bool,
    deadline: Instant,
    command: &str,
    inputs: &NginxEdgeInputs,
) -> Result<Value, (ErrorCode, String)> {
    let (program, argv) = configured_nginx_command_with_inputs(config, reload, inputs)?;
    let output = run_bounded_until(config, &program, &argv, deadline, false)?;
    let stdout = String::from_utf8_lossy(&output.stdout)
        .chars()
        .take(MAX_OUTPUT_BYTES)
        .collect::<String>();
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let stdout_error = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let message = if !stderr.is_empty() {
            stderr
        } else if !stdout_error.is_empty() {
            stdout_error
        } else {
            format!("Command failed: {}", program.display())
        };
        return Err((
            ErrorCode::OperationFailed,
            message.chars().take(2_000).collect(),
        ));
    }
    Ok(serde_json::json!({
        "command": command,
        "exitCode": output.status.code().unwrap_or(0),
        "stdout": stdout
    }))
}

#[allow(dead_code)]
fn configured_nginx_command(
    config: &HelperConfig,
    reload: bool,
) -> Result<(PathBuf, Vec<String>), (ErrorCode, String)> {
    let inputs = real_nginx_edge_inputs(config)?;
    configured_nginx_command_with_inputs(config, reload, &inputs)
}

fn configured_nginx_command_with_inputs(
    config: &HelperConfig,
    reload: bool,
    inputs: &NginxEdgeInputs,
) -> Result<(PathBuf, Vec<String>), (ErrorCode, String)> {
    let ini = agent_rust_handlers_runtime::nginx_edge::ini_section(
        &inputs.agent_config_text,
        "nginx.edge",
    );
    let key = if reload {
        "reload_command"
    } else {
        "test_command"
    };
    let configured = ini.get(key).map(String::as_str).unwrap_or(if reload {
        "systemctl reload nginx"
    } else {
        "nginx -t"
    });
    let accepted = if !reload {
        matches!(configured, "nginx -t" | "/usr/sbin/nginx -t")
    } else {
        matches!(
            configured,
            "systemctl reload nginx"
                | "/usr/bin/systemctl reload nginx"
                | "/bin/systemctl reload nginx"
                | "nginx -s reload"
                | "/usr/sbin/nginx -s reload"
        )
    };
    if !accepted {
        return Err((
            ErrorCode::InvalidRequest,
            format!("unsupported nginx {key}: {configured}"),
        ));
    }
    let (program, argv) = if !reload {
        (inputs.nginx_path.clone(), vec!["-t".into()])
    } else if configured.contains("systemctl") {
        (
            config.systemctl_path.clone(),
            vec!["reload".into(), "nginx".into()],
        )
    } else {
        (
            inputs.nginx_path.clone(),
            vec!["-s".into(), "reload".into()],
        )
    };
    trusted_command(&program)?;
    Ok((program, argv))
}

fn render_theme_changes(
    config: &NginxEdgeConfig,
    site_domains: &[String],
    root_domains: &[String],
    state: Option<(PathBuf, Vec<u8>)>,
) -> Result<(NginxChanges, BTreeSet<String>), (ErrorCode, String)> {
    let domains = collect_theme_domains(config)?;
    let site = site_domains.iter().cloned().collect::<BTreeSet<_>>();
    let roots = root_domains.iter().cloned().collect::<BTreeSet<_>>();
    let mut changes = Vec::new();
    if let Some(state) = state {
        changes.push((state.0, Some(state.1)));
    }
    for domain in &domains {
        let content = agent_rust_handlers_runtime::nginx_edge::render_domain(
            config,
            domain,
            agent_rust_handlers_runtime::nginx_edge::has_certificate(&config.ssl_live_dir, domain),
            agent_rust_handlers_runtime::nginx_edge::root_mode(domain, &site, &roots),
        )
        .map_err(|message| (ErrorCode::OperationFailed, message))?;
        changes.push((
            PathBuf::from(agent_rust_handlers_runtime::nginx_edge::config_path(
                config, domain,
            )),
            Some(content.into_bytes()),
        ));
    }
    Ok((changes, domains.into_iter().collect()))
}

fn collect_theme_domains(config: &NginxEdgeConfig) -> Result<Vec<String>, (ErrorCode, String)> {
    // A missing directory means no vhost yet (Deno: NotFound -> []); never create it here.
    if fs::symlink_metadata(&config.config_dir).is_err() {
        return Ok(Vec::new());
    }
    ensure_nginx_directory(Path::new(&config.config_dir))
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    let mut domains = Vec::new();
    for entry in fs::read_dir(&config.config_dir)
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?
    {
        let entry = entry.map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
        if !entry
            .file_type()
            .map(|kind| kind.is_file())
            .unwrap_or(false)
        {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(domain) = name
            .strip_suffix(".conf")
            .and_then(|value| agent_rust_handlers_runtime::nginx_edge::validate_domain(value).ok())
        {
            domains.push(domain);
        }
    }
    domains.sort();
    Ok(domains)
}

fn apply_nginx_change(
    config: &HelperConfig,
    nginx_paths: &NginxEdgeConfig,
    changes: NginxChanges,
    deadline: Instant,
    reload: bool,
) -> Result<(), (ErrorCode, String)> {
    let inputs = real_nginx_edge_inputs(config)?;
    apply_nginx_change_with_inputs(config, nginx_paths, changes, deadline, reload, &inputs)
}

fn apply_nginx_change_with_inputs(
    config: &HelperConfig,
    nginx_paths: &NginxEdgeConfig,
    changes: NginxChanges,
    deadline: Instant,
    reload: bool,
    inputs: &NginxEdgeInputs,
) -> Result<(), (ErrorCode, String)> {
    // Nothing to write: Deno returns before testing nginx. Each target's parent is verified (and
    // created 0755 when missing) by ensure_nginx_target; certificate directories are left to certbot.
    let _ = nginx_paths;
    if changes.is_empty() {
        return Ok(());
    }
    let mut snapshots = Vec::with_capacity(changes.len());
    for (path, bytes) in &changes {
        if let Err(error) = ensure_nginx_target(path) {
            rollback_nginx_changes(&snapshots);
            return Err((ErrorCode::OperationFailed, error.to_string()));
        }
        let previous = match read_optional_nginx_file(path) {
            Ok(previous) => previous,
            Err(error) => {
                rollback_nginx_changes(&snapshots);
                return Err((ErrorCode::OperationFailed, error.to_string()));
            }
        };
        snapshots.push((path.clone(), previous));
        let result = match bytes {
            Some(bytes) => write_nginx_bytes(path, bytes),
            None => remove_file_nofollow(path),
        };
        if let Err(error) = result {
            rollback_nginx_changes(&snapshots);
            return Err((ErrorCode::OperationFailed, error.to_string()));
        }
    }
    if let Err(error) =
        run_nginx_command_with_inputs(config, false, deadline, "nginx.edge.config.test", inputs)
    {
        rollback_nginx_changes(&snapshots);
        return Err(error);
    }
    if reload && !changes.is_empty() {
        run_nginx_command_with_inputs(config, true, deadline, "nginx.edge.reload", inputs)
            .map(|_| ())?;
    }
    Ok(())
}

fn read_optional_nginx_file(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn rollback_nginx_changes(snapshots: &[(PathBuf, Option<Vec<u8>>)]) {
    for (path, previous) in snapshots {
        match previous {
            Some(bytes) => {
                let _ = write_nginx_bytes(path, bytes);
            }
            None => {
                let _ = remove_file_nofollow(path);
            }
        }
    }
}

fn load_nginx_edge_config() -> Result<NginxEdgeConfig, (ErrorCode, String)> {
    let config = HelperConfig::default();
    let inputs = real_nginx_edge_inputs(&config)?;
    load_nginx_edge_config_with_inputs(&inputs)
}

fn load_nginx_edge_config_with_inputs(
    inputs: &NginxEdgeInputs,
) -> Result<NginxEdgeConfig, (ErrorCode, String)> {
    let ini = agent_rust_handlers_runtime::nginx_edge::ini_section(
        &inputs.agent_config_text,
        "nginx.edge",
    );
    let mut config = NginxEdgeConfig::default();
    for (key, target) in [
        ("config_dir", &mut config.config_dir),
        ("website_dir", &mut config.website_dir),
        ("acme_root", &mut config.acme_root),
        ("ssl_live_dir", &mut config.ssl_live_dir),
        ("ssl_archive_dir", &mut config.ssl_archive_dir),
        ("ssl_renewal_dir", &mut config.ssl_renewal_dir),
        ("app_upstream", &mut config.app_upstream),
        ("api_upstream", &mut config.api_upstream),
    ] {
        if let Some(value) = ini.get(key) {
            *target = value.clone();
        }
    }
    let env = agent_rust_handlers_runtime::nginx_edge::parse_key_value_env(&inputs.nginx_env_text);
    agent_rust_handlers_runtime::nginx_edge::merge_webapps(&mut config, &ini, &env);
    for path in [
        &config.config_dir,
        &config.website_dir,
        &config.acme_root,
        &config.ssl_live_dir,
        &config.ssl_archive_dir,
        &config.ssl_renewal_dir,
    ] {
        validate_nginx_configured_dir(Path::new(path))?;
    }
    config.capabilities.insert(
        "mnscloud.nginx.update".into(),
        fs::symlink_metadata("/opt/mnscloud/mnscloud-nginx/scripts/update-nginx.sh")
            .map(|m| m.file_type().is_file())
            .unwrap_or(false),
    );
    Ok(config)
}

fn nginx_edge_rerender(
    config: &HelperConfig,
    deadline: Instant,
) -> Result<Value, (ErrorCode, String)> {
    // Deno rerenderNginxEdgeDomains returns [] when nginx-edge.manage is off.
    if !nginx_edge_enabled() {
        return Ok(serde_json::json!({"themeDomains": []}));
    }
    rerender_theme_domains(config, deadline)
}

fn rerender_theme_domains(
    config: &HelperConfig,
    deadline: Instant,
) -> Result<Value, (ErrorCode, String)> {
    let nginx_config = load_nginx_edge_config()?;
    let state = fs::read_to_string(agent_rust_handlers_runtime::nginx_edge::site_domains_file(
        &nginx_config.website_dir,
    ))
    .ok();
    let sites =
        agent_rust_handlers_runtime::nginx_edge::parse_website_site_domains_state(state.as_deref());
    let roots =
        agent_rust_handlers_runtime::nginx_edge::parse_website_root_domains_state(state.as_deref());
    let (changes, domains) = render_theme_changes(&nginx_config, &sites, &roots, None)?;
    apply_nginx_change(config, &nginx_config, changes, deadline, true)?;
    Ok(serde_json::json!({"themeDomains": domains}))
}

fn rerender_edge_vhosts_with_inputs(
    config: &HelperConfig,
    deadline: Instant,
    inputs: &NginxEdgeInputs,
) -> Result<Value, (ErrorCode, String)> {
    let nginx_config = load_nginx_edge_config_with_inputs(inputs)?;
    let state = fs::read_to_string(agent_rust_handlers_runtime::nginx_edge::site_domains_file(
        &nginx_config.website_dir,
    ))
    .ok();
    let sites =
        agent_rust_handlers_runtime::nginx_edge::parse_website_site_domains_state(state.as_deref());
    let roots =
        agent_rust_handlers_runtime::nginx_edge::parse_website_root_domains_state(state.as_deref());
    let (mut changes, domains) = render_theme_changes(&nginx_config, &sites, &roots, None)?;
    let website_bases = collect_website_bases(&nginx_config)?;
    for base in &website_bases {
        let path = agent_rust_handlers_runtime::nginx_edge::website_config_file(
            &nginx_config.website_dir,
            base,
        )
        .map_err(|message| (ErrorCode::InvalidRequest, message))?;
        let content = agent_rust_handlers_runtime::nginx_edge::render_website_edge(
            &nginx_config,
            base,
            agent_rust_handlers_runtime::nginx_edge::has_certificate(
                &nginx_config.ssl_live_dir,
                &agent_rust_handlers_runtime::nginx_edge::wildcard_cert_name(base)
                    .map_err(|message| (ErrorCode::InvalidRequest, message))?,
            ),
        )
        .map_err(|message| (ErrorCode::OperationFailed, message))?;
        changes.push((PathBuf::from(path), Some(content.into_bytes())));
    }
    apply_nginx_change_with_inputs(config, &nginx_config, changes, deadline, true, inputs)?;
    Ok(serde_json::json!({"themeDomains": domains, "websiteBases": website_bases}))
}

fn collect_website_bases(config: &NginxEdgeConfig) -> Result<Vec<String>, (ErrorCode, String)> {
    // A missing directory means no vhost yet (Deno: NotFound -> []); never create it here.
    if fs::symlink_metadata(&config.website_dir).is_err() {
        return Ok(Vec::new());
    }
    ensure_nginx_directory(Path::new(&config.website_dir))
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    let mut bases = Vec::new();
    for entry in fs::read_dir(&config.website_dir)
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?
    {
        let entry = entry.map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
        if !entry
            .file_type()
            .map(|kind| kind.is_file())
            .unwrap_or(false)
        {
            continue;
        }
        if let Some(base) = entry.file_name().to_string_lossy().strip_suffix(".conf") {
            if let Ok(base) = agent_rust_handlers_runtime::nginx_edge::website_base(base) {
                bases.push(base);
            }
        }
    }
    bases.sort();
    Ok(bases)
}

fn nginx_edge_render_revision(
    config: &HelperConfig,
    deadline: Instant,
) -> Result<Value, (ErrorCode, String)> {
    // Deno ensureNginxEdgeRenderRevision does nothing when nginx-edge.manage is off.
    if !nginx_edge_enabled() {
        return Ok(serde_json::json!({"changed": false}));
    }
    let inputs = real_nginx_edge_inputs(config)?;
    nginx_edge_render_revision_with_inputs(config, deadline, &inputs)
}

fn nginx_edge_render_revision_with_inputs(
    config: &HelperConfig,
    deadline: Instant,
    inputs: &NginxEdgeInputs,
) -> Result<Value, (ErrorCode, String)> {
    let nginx_config = load_nginx_edge_config_with_inputs(inputs)?;
    let marker = Path::new(&nginx_config.config_dir).join(".render-revision");
    if fs::read_to_string(&marker)
        .map(|value| {
            value.trim() == agent_rust_handlers_runtime::nginx_edge::NGINX_EDGE_RENDER_REVISION
        })
        .unwrap_or(false)
    {
        return Ok(serde_json::json!({"changed": false}));
    }
    let rendered = rerender_edge_vhosts_with_inputs(config, deadline, inputs)?;
    ensure_nginx_directory(Path::new(&nginx_config.config_dir))
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    ensure_nginx_target(&marker)
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    write_nginx_bytes(
        &marker,
        format!(
            "{}\n",
            agent_rust_handlers_runtime::nginx_edge::NGINX_EDGE_RENDER_REVISION
        )
        .as_bytes(),
    )
    .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    Ok(rendered)
}

fn operation_timeout(operation: &Operation, default: Duration) -> Duration {
    if matches!(operation, Operation::AuthenticationLifecycle { .. }) {
        Duration::from_secs(900).max(default)
    } else if matches!(operation, Operation::OpenVaultTls { .. }) {
        Duration::from_secs(180).max(default)
    } else if matches!(
        operation,
        Operation::DnsProductUpdate { .. }
            | Operation::ProductUpdate { .. }
            | Operation::RuntimeDiskCheck { .. }
            | Operation::RuntimeReconcile { .. }
            | Operation::NginxEdge { .. }
            | Operation::NginxEdgeRerender
            | Operation::NginxEdgeRenderRevision
            | Operation::CertbotIssue { .. }
            | Operation::CertbotRenew
            | Operation::CertbotInspect { .. }
            | Operation::WebsiteSite { .. }
            | Operation::SchemaReleasePrepare { .. }
            | Operation::SchemaReconcile { .. }
            | Operation::DatabasePrincipal { .. }
            | Operation::AuthenticationDatabasePrincipal { .. }
    ) {
        DNS_UPDATE_TIMEOUT.max(default)
    } else if matches!(operation, Operation::TableMaintenance { .. }) {
        DATABASE_MAINTENANCE_TIMEOUT.max(default)
    } else if matches!(operation, Operation::RuntimeHousekeeping { .. }) {
        Duration::from_secs(HOUSEKEEPING_TIMEOUT_SECS).max(default)
    } else if let Operation::CyberSecurity {
        timeout_seconds, ..
    } = operation
    {
        default.max(Duration::from_secs((*timeout_seconds).min(9_000)))
    } else if matches!(operation, Operation::CyberSecurityPostureFacts) {
        default.max(Duration::from_secs(120))
    } else if matches!(operation, Operation::CyberSecurityAntivirus { .. }) {
        default.max(Duration::from_secs(9_600))
    } else if matches!(
        operation,
        Operation::CyberSecurityPackageInstallFixed { .. }
            | Operation::CyberSecurityRepoKeyInstallPinned { .. }
            | Operation::CyberSecurityPackageMetadataRefresh { .. }
            | Operation::CyberSecurityConfigureLocalApi
            | Operation::CyberSecurityConfigureBouncer { .. }
            | Operation::CyberSecurityCrowdSecHubUpdate
            | Operation::CyberSecuritySystemdEnableStart { .. }
            | Operation::CyberSecuritySystemdRestartValidate { .. }
            | Operation::CyberSecurityCrowdSecValidate
            | Operation::CyberSecurityCrowdSecInstallCollection { .. }
            | Operation::CyberSecurityCrowdSecWriteOwnedFile { .. }
            | Operation::CyberSecurityCrowdSecReadOwnedFile { .. }
            | Operation::CyberSecurityCrowdSecRemoveOwnedFile { .. }
            | Operation::CyberSecurityCrowdSecDecisionsList
            | Operation::CyberSecurityCrowdSecDecisionAdd { .. }
            | Operation::CyberSecurityCrowdSecDecisionDelete { .. }
            | Operation::CyberSecurityCrowdSecJournalTail { .. }
            | Operation::CyberSecurityCrowdSecSystemdReloadRestart { .. }
    ) {
        default.max(Duration::from_secs(1_800))
    } else {
        default
    }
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

fn ensure_nginx_directory(path: &Path) -> io::Result<()> {
    validate_nginx_path(path)?;
    let mut missing = Vec::new();
    let mut current = path;
    loop {
        match fs::symlink_metadata(current) {
            Ok(metadata) => {
                check_nginx_directory_metadata(current, &metadata)?;
                // Every existing ancestor up to `/` must be a root-owned real directory too.
                let mut ancestor = current.parent();
                while let Some(directory) = ancestor {
                    let metadata = fs::symlink_metadata(directory)?;
                    check_nginx_directory_metadata(directory, &metadata)?;
                    ancestor = directory.parent();
                }
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                missing.push(current);
                current = current.parent().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "directory path has no parent")
                })?;
            }
            Err(error) => return Err(error),
        }
    }
    for directory in missing.iter().rev() {
        fs::DirBuilder::new().mode(0o755).create(directory)?;
        fs::set_permissions(directory, fs::Permissions::from_mode(0o755))?;
        let metadata = fs::symlink_metadata(directory)?;
        check_nginx_directory_metadata(directory, &metadata)?;
    }
    Ok(())
}

fn validate_nginx_configured_dir(path: &Path) -> Result<(), (ErrorCode, String)> {
    validate_nginx_path(path).map_err(|error| (ErrorCode::InvalidRequest, error.to_string()))
}

fn validate_nginx_path(path: &Path) -> io::Result<()> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "nginx paths must be absolute and contain no . or .. components",
        ));
    }
    let mut current = PathBuf::from("/");
    for component in path.components().skip(1) {
        current.push(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(metadata) => check_nginx_directory_metadata(&current, &metadata)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn check_nginx_directory_metadata(path: &Path, metadata: &fs::Metadata) -> io::Result<()> {
    if !metadata.file_type().is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("unsafe nginx directory: {}", path.display()),
        ));
    }
    Ok(())
}

fn ensure_nginx_target(path: &Path) -> io::Result<()> {
    let Some(parent) = path.parent() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "nginx target has no parent",
        ));
    };
    ensure_nginx_directory(parent)?;
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "nginx target is unsafe",
            ));
        }
    }
    Ok(())
}

fn remove_path_nofollow(path: &Path) -> io::Result<()> {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    if metadata.file_type().is_symlink() || metadata.file_type().is_file() {
        fs::remove_file(path)
    } else if metadata.file_type().is_dir() {
        fs::remove_dir_all(path)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsupported nginx path",
        ))
    }
}

fn remove_file_nofollow(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() || metadata.file_type().is_symlink() => {
            fs::remove_file(path)
        }
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "nginx target is not a regular file",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn write_nginx_bytes(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "nginx target has no parent"))?;
    ensure_nginx_directory(parent)?;
    let tmp = parent.join(format!(
        ".{}.tmp-{}",
        path.file_name().unwrap().to_string_lossy(),
        uuid::Uuid::new_v4()
    ));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))?;
    fs::rename(&tmp, path)?;
    File::open(parent)?.sync_all()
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

fn filesystem_root<'a>(config: &'a HelperConfig, source: &str) -> Option<&'a Path> {
    match source {
        "files" => Some(&config.filesystem_files_root),
        "freeswitch" => Some(&config.filesystem_freeswitch_root),
        "asterisk" => Some(&config.filesystem_asterisk_root),
        _ => None,
    }
}

fn valid_uuid(value: &str) -> bool {
    let compact = value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit());
    let dashed = value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        });
    compact || dashed
}

fn valid_files_canonical_path(path: &str) -> bool {
    let components: Vec<&str> = path.split('/').collect();
    if (components.len() != 8 && components.len() != 9)
        || components[0] != "tenants"
        || !valid_uuid(components[1])
        || components[2] != "voip-pabx"
        || !matches!(components[3], "recordings" | "media-files")
        || components[4] != "audio"
        || components[5].len() != 4
        || !components[5].bytes().all(|b| b.is_ascii_digit())
        || components[6].len() != 2
        || !components[6].bytes().all(|b| b.is_ascii_digit())
        || (components.len() == 9
            && (components[7].len() != 2 || !components[7].bytes().all(|b| b.is_ascii_digit())))
    {
        return false;
    }
    let file = components.last().unwrap_or(&"");
    file.contains('.')
        && file.split('.').next().is_some_and(|stem| {
            !stem.is_empty()
                && stem
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
}

fn filesystem_path(
    config: &HelperConfig,
    source: &str,
    relative: &str,
) -> Result<(PathBuf, PathBuf), (ErrorCode, String)> {
    let root = filesystem_root(config, source)
        .ok_or_else(|| (ErrorCode::InvalidRequest, "invalid audio source".into()))?;
    if relative.is_empty()
        || relative.len() > 1024
        || relative.contains('\0')
        || relative.starts_with('/')
        || relative.split('/').count() > 16
        || !relative
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b))
        || relative
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        || !relative.rsplit('/').next().is_some_and(|name| {
            let lower = name.to_ascii_lowercase();
            [
                ".wav", ".mp3", ".ogg", ".flac", ".gsm", ".ulaw", ".alaw", ".sln", ".sln16",
                ".opus",
            ]
            .iter()
            .any(|suffix| lower.ends_with(suffix))
        })
        || (source == "files" && !valid_files_canonical_path(relative))
    {
        return Err((ErrorCode::InvalidRequest, "invalid audio path".into()));
    }
    Ok((root.to_owned(), PathBuf::from(relative)))
}

fn open_filesystem_file(
    root: &Path,
    relative: &Path,
) -> Result<(File, rustix::fs::Stat, std::os::fd::OwnedFd), (ErrorCode, String)> {
    let mut parent = openat(
        CWD,
        "/",
        OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| (ErrorCode::NotFound, e.to_string()))?;
    for component in root.components() {
        let Component::Normal(name) = component else {
            continue;
        };
        let child: OwnedFd = openat(
            &parent,
            name,
            OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| (ErrorCode::NotFound, e.to_string()))?;
        parent = child;
    }
    let components: Vec<_> = relative.components().collect();
    for component in &components[..components.len().saturating_sub(1)] {
        let Component::Normal(name) = component else {
            return Err((ErrorCode::InvalidRequest, "invalid audio path".into()));
        };
        let child: OwnedFd = openat(
            &parent,
            *name,
            OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| (ErrorCode::NotFound, e.to_string()))?;
        parent = child;
    }
    let Component::Normal(name) = components
        .last()
        .ok_or_else(|| (ErrorCode::InvalidRequest, "invalid audio path".into()))?
    else {
        return Err((ErrorCode::InvalidRequest, "invalid audio path".into()));
    };
    let fd = openat(
        &parent,
        *name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| (ErrorCode::NotFound, e.to_string()))?;
    let stat = fstat(&fd).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile
        || stat.st_nlink != 1
    {
        return Err((ErrorCode::InvalidRequest, "unsafe audio file".into()));
    }
    if stat.st_size < 0 || stat.st_size as u64 > FILESYSTEM_TRANSFER_MAX_BYTES {
        return Err((
            ErrorCode::InvalidRequest,
            "audio file exceeds transfer budget".into(),
        ));
    }
    Ok((File::from(fd), stat, parent))
}

fn quarantine_delete(
    parent: &OwnedFd,
    name: &std::ffi::OsStr,
    before: &rustix::fs::Stat,
    original_relative: &Path,
) -> Result<(), (ErrorCode, String)> {
    quarantine_delete_with_unlink(parent, name, before, original_relative, |parent, name| {
        unlinkat(parent, name, AtFlags::empty())
    })
}

fn quarantine_delete_with_unlink<F>(
    parent: &OwnedFd,
    name: &std::ffi::OsStr,
    before: &rustix::fs::Stat,
    original_relative: &Path,
    unlink: F,
) -> Result<(), (ErrorCode, String)>
where
    F: Fn(&OwnedFd, &str) -> Result<(), rustix::io::Errno>,
{
    let current = statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|e| (ErrorCode::InvalidRequest, e.to_string()))?;
    if stat_identity(before) != stat_identity(&current) || current.st_nlink != 1 {
        return Err((ErrorCode::InvalidRequest, "audio identity changed".into()));
    }

    let quarantine = format!(".mnscloud-delete-{}", uuid::Uuid::new_v4());
    renameat(parent, name, parent, quarantine.as_str())
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    let checked = openat(
        parent,
        quarantine.as_str(),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    );
    let checked = match checked {
        Ok(fd) => fd,
        Err(error) => {
            return restore_quarantine(
                parent,
                &quarantine,
                name,
                original_relative,
                (ErrorCode::OperationFailed, error.to_string()),
            );
        }
    };
    let quarantined = match fstat(&checked) {
        Ok(stat) => stat,
        Err(error) => {
            return restore_quarantine(
                parent,
                &quarantine,
                name,
                original_relative,
                (ErrorCode::OperationFailed, error.to_string()),
            );
        }
    };
    if stat_identity(before) != stat_identity(&quarantined) || quarantined.st_nlink != 1 {
        return restore_quarantine(
            parent,
            &quarantine,
            name,
            original_relative,
            (ErrorCode::InvalidRequest, "audio identity changed".into()),
        );
    }
    if let Err(error) = unlink(parent, &quarantine) {
        return restore_quarantine(
            parent,
            &quarantine,
            name,
            original_relative,
            (ErrorCode::OperationFailed, error.to_string()),
        );
    }
    Ok(())
}

fn restore_quarantine(
    parent: &OwnedFd,
    quarantine: &str,
    original_name: &std::ffi::OsStr,
    original_relative: &Path,
    error: (ErrorCode, String),
) -> Result<(), (ErrorCode, String)> {
    match renameat(parent, quarantine, parent, original_name) {
        Ok(()) => Err(error),
        Err(restore_error) => Err((
            ErrorCode::OperationFailed,
            format!(
                "failed to restore original relative path '{}' from quarantine '{}': {}; {}",
                original_relative.display(),
                quarantine,
                error.1,
                restore_error
            ),
        )),
    }
}

fn stat_identity(stat: &rustix::fs::Stat) -> (u64, u64, i64, u64) {
    (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_nsec)
}

#[allow(clippy::too_many_arguments)]
fn filesystem_operation(
    config: &HelperConfig,
    action: FilesystemAction,
    source: &str,
    relative: &str,
    offset: u64,
    length: u64,
    expected_sha256: Option<&str>,
    deadline: Instant,
) -> Result<FilesystemResult, (ErrorCode, String)> {
    if matches!(action, FilesystemAction::Inspect | FilesystemAction::Delete) && source != "files" {
        return Err((
            ErrorCode::InvalidRequest,
            "Unsupported file lifecycle source".into(),
        ));
    }
    let (root, relative_path) = filesystem_path(config, source, relative)?;
    if length > FILESYSTEM_TRANSFER_CHUNK_BYTES {
        return Err((
            ErrorCode::InvalidRequest,
            "filesystem read chunk is too large".into(),
        ));
    }
    let expected = if matches!(action, FilesystemAction::Inspect | FilesystemAction::Delete) {
        Some(
            expected_sha256
                .filter(|value| {
                    value.len() == 64
                        && value
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                })
                .ok_or_else(|| {
                    (
                        ErrorCode::InvalidRequest,
                        "an immutable checksum is required".into(),
                    )
                })?,
        )
    } else {
        None
    };
    let (mut file, before, parent) = match open_filesystem_file(&root, &relative_path) {
        Ok(value) => value,
        Err((ErrorCode::NotFound, _))
            if matches!(action, FilesystemAction::Inspect | FilesystemAction::Delete) =>
        {
            return Ok(FilesystemResult {
                exists: false,
                dev: None,
                ino: None,
                size_bytes: None,
                sha256: None,
                bytes: None,
                data: None,
                mtime_ns: None,
            });
        }
        Err(error) => return Err(error),
    };
    let size = before.st_size as u64;
    if matches!(action, FilesystemAction::Read) {
        if offset > size || length > size.saturating_sub(offset) {
            return Err((ErrorCode::InvalidRequest, "unsatisfiable byte range".into()));
        }
        use std::io::{Seek, SeekFrom};
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
        let mut data = vec![0; length as usize];
        let mut read = 0;
        while read < data.len() {
            if Instant::now() >= deadline {
                return Err((
                    ErrorCode::Timeout,
                    "filesystem transfer deadline exceeded".into(),
                ));
            }
            let n = file
                .read(&mut data[read..])
                .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
            if n == 0 {
                return Err((ErrorCode::OperationFailed, "audio file changed".into()));
            }
            read += n;
        }
        let after = fstat(&file).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
        if stat_identity(&before) != stat_identity(&after) {
            return Err((ErrorCode::InvalidRequest, "audio file changed".into()));
        }
        return Ok(FilesystemResult {
            exists: true,
            dev: Some(before.st_dev),
            ino: Some(before.st_ino),
            size_bytes: Some(size),
            sha256: None,
            bytes: Some(read as u64),
            data: Some(data),
            mtime_ns: Some(i64::try_from(before.st_mtime_nsec).map_err(|_| {
                (
                    ErrorCode::OperationFailed,
                    "invalid file modification time".into(),
                )
            })?),
        });
    }
    let expected = expected.expect("lifecycle checksum validated above");
    let mut digest = Sha256::new();
    let mut buffer = vec![0; FILESYSTEM_TRANSFER_CHUNK_BYTES as usize];
    loop {
        if Instant::now() >= deadline {
            return Err((
                ErrorCode::Timeout,
                "filesystem transfer deadline exceeded".into(),
            ));
        }
        let n = file
            .read(&mut buffer)
            .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
        if n == 0 {
            break;
        }
        digest.update(&buffer[..n]);
    }
    let after = fstat(&file).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    if stat_identity(&before) != stat_identity(&after)
        || format!("{:x}", digest.finalize()) != expected
    {
        return Err((ErrorCode::InvalidRequest, "audio identity changed".into()));
    }
    if matches!(action, FilesystemAction::Delete) {
        let Component::Normal(name) = relative_path
            .components()
            .next_back()
            .ok_or_else(|| (ErrorCode::InvalidRequest, "invalid audio path".into()))?
        else {
            unreachable!()
        };
        quarantine_delete(&parent, name, &before, &relative_path)?;
    }
    Ok(FilesystemResult {
        exists: !matches!(action, FilesystemAction::Delete),
        dev: None,
        ino: None,
        size_bytes: Some(size),
        sha256: Some(expected.to_owned()),
        bytes: None,
        data: None,
        mtime_ns: None,
    })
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
    let output = run_bounded(config, &config.systemctl_path, &[action, unit])
        .map_err(|(_, message)| message)?;
    output
        .status
        .success()
        .then_some(())
        .ok_or_else(|| format!("systemctl exited {}", output.status))
}

type ProductArgsResult = Result<Vec<String>, (ErrorCode, String)>;

fn product_update_args(request: &RuntimeProductUpdate) -> ProductArgsResult {
    validate_artifact_url(request.artifact_url.as_deref())
        .map_err(|message| (ErrorCode::InvalidRequest, message))?;
    let product = request.product;
    let mut args = Vec::new();
    if product == RuntimeProduct::Webapps || alias_webapp(product).is_some() {
        args.extend(["--env".into(), "/etc/mnscloud/webapps/webapps.env".into()]);
        if let Some(app) = request.app.or_else(|| alias_webapp(product)) {
            args.extend(["--app".into(), app.as_str().into()]);
        }
        if let Some(reference) = request.app_ref.as_deref() {
            args.extend(["--app-ref".into(), reference.into()]);
        }
        if let Some(digest) = request.app_artifact_sha256.as_deref() {
            args.extend(["--app-sha256".into(), digest.to_ascii_lowercase()]);
        }
        return Ok(args);
    }
    match product {
        RuntimeProduct::Agent => args.extend(["--ref".into(), request.target_ref.clone()]),
        RuntimeProduct::Api => args.extend([
            "--ref".into(),
            request.target_ref.clone(),
            "--env".into(),
            "/etc/mnscloud/api.env".into(),
        ]),
        RuntimeProduct::App => {
            let url = request.artifact_url.as_deref().ok_or_else(|| {
                (
                    ErrorCode::InvalidRequest,
                    "App artifact URL is required".into(),
                )
            })?;
            let digest = request.artifact_sha256.as_deref().ok_or_else(|| {
                (
                    ErrorCode::InvalidRequest,
                    "App artifact SHA-256 is required".into(),
                )
            })?;
            args.extend([
                "--ref".into(),
                request.target_ref.clone(),
                "--artifact-url".into(),
                url.into(),
                "--artifact-sha256".into(),
                digest.to_ascii_lowercase(),
            ]);
            if let Some(name) = request.artifact_name.as_deref() {
                if name.is_empty()
                    || Path::new(name).file_name().and_then(|v| v.to_str()) != Some(name)
                {
                    return Err((
                        ErrorCode::InvalidRequest,
                        "Invalid runtime artifact name".into(),
                    ));
                }
                args.extend(["--artifact-name".into(), name.into()]);
            }
        }
        RuntimeProduct::Openvault => args.extend([
            "--ref".into(),
            request.target_ref.clone(),
            "--env".into(),
            "/etc/mnscloud/openvault.env".into(),
        ]),
        RuntimeProduct::Nginx => args.extend(["--env".into(), "/etc/mnscloud/nginx.env".into()]),
        RuntimeProduct::Rabbitmq => {
            args.extend(["--env".into(), "/etc/mnscloud/rabbitmq.env".into()])
        }
        RuntimeProduct::Workers => {
            args.extend(["--env".into(), "/etc/mnscloud/workers.env".into()])
        }
        RuntimeProduct::Authentication => {
            args.extend(["--env".into(), "/etc/mnscloud/authentication.env".into()])
        }
        RuntimeProduct::Logs => args.extend(["--env".into(), "/etc/mnscloud/logs.env".into()]),
        RuntimeProduct::Dns => args.extend(["--env".into(), "/etc/mnscloud/dns.env".into()]),
        RuntimeProduct::AccessGateway => {
            args.extend(["--env".into(), "/etc/mnscloud/access-gateway.env".into()])
        }
        RuntimeProduct::IspEdge => {
            args.extend(["--env".into(), "/etc/mnscloud/isp-edge.env".into()])
        }
        RuntimeProduct::Phoneweb
        | RuntimeProduct::Pulse
        | RuntimeProduct::Pos
        | RuntimeProduct::InfragisMobile
        | RuntimeProduct::ConversationsApp
        | RuntimeProduct::CustomerPortal
        | RuntimeProduct::Website
        | RuntimeProduct::Webapps => unreachable!("webapps and aliases handled above"),
    }
    Ok(args)
}

fn product_update(
    config: &HelperConfig,
    request: RuntimeProductUpdate,
    deadline: Instant,
) -> Result<CommandStep, (ErrorCode, String)> {
    validate_target_ref(&request.target_ref)
        .map_err(|message| (ErrorCode::InvalidRequest, message))?;
    uuid::Uuid::parse_str(&request.job_uuid)
        .map_err(|_| (ErrorCode::InvalidRequest, "job UUID is invalid".into()))?;
    if request
        .target_version
        .as_deref()
        .is_some_and(|version| request.target_ref != format!("v{version}"))
    {
        return Err((
            ErrorCode::InvalidRequest,
            "Runtime update target version/ref mismatch.".into(),
        ));
    }
    validate_webapp(
        request.app,
        request.app_ref.as_deref(),
        request.app_artifact_sha256.as_deref(),
    )
    .map_err(|message| (ErrorCode::InvalidRequest, message))?;
    let product = request.product;
    if let Some(alias) = alias_webapp(product) {
        if request.app.is_some_and(|app| app != alias) {
            return Err((
                ErrorCode::InvalidRequest,
                "Webapp alias does not match app".into(),
            ));
        }
    }
    if let Some(digest) = request.artifact_sha256.as_deref() {
        if digest.len() != 64 || !digest.chars().all(|value| value.is_ascii_hexdigit()) {
            return Err((
                ErrorCode::InvalidRequest,
                "Invalid runtime artifact SHA-256".into(),
            ));
        }
    }
    if let Some(name) = request.artifact_name.as_deref() {
        if name.is_empty()
            || Path::new(name).file_name().and_then(|value| value.to_str()) != Some(name)
        {
            return Err((
                ErrorCode::InvalidRequest,
                "Invalid runtime artifact name".into(),
            ));
        }
    }
    let spec = if let Some(spec) = product_spec(product) {
        spec
    } else if let Some(spec) = product_spec(RuntimeProduct::Webapps) {
        if alias_webapp(product).is_some() {
            spec
        } else {
            return Err((
                ErrorCode::InvalidRequest,
                format!("Unsupported runtime update product: {product}."),
            ));
        }
    } else {
        return Err((
            ErrorCode::InvalidRequest,
            "Webapps runtime specification is unavailable".into(),
        ));
    };
    let _ = canonical_origin(spec)?;
    let args = product_update_args(&request)?;
    let private_bundle = match (
        request.bundle_path.as_deref(),
        request.bundle_sha256.as_deref(),
    ) {
        (Some(path), Some(digest)) => Some(stage_private_bundle(config, Path::new(path), digest)?),
        (None, None) => None,
        _ => {
            return Err((
                ErrorCode::InvalidRequest,
                "bundle path and digest are paired".into(),
            ))
        }
    };
    let previous_commit = if product == RuntimeProduct::App {
        let git_args = git_args(&["rev-parse", "HEAD"], false);
        let output = run_bounded_until_in_dir(
            config,
            Path::new(GIT_PATH),
            &git_args,
            deadline,
            false,
            Some(spec.checkout_path),
        )?;
        if !output.status.success() {
            return Err((
                ErrorCode::OperationFailed,
                "cannot read App previous commit".into(),
            ));
        }
        Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    } else {
        None
    };
    if product != RuntimeProduct::Agent {
        let checkout_result = checkout_runtime(
            config,
            spec,
            &request.target_ref,
            private_bundle.as_deref(),
            deadline,
        );
        if let Some(path) = private_bundle.as_ref() {
            let _ = fs::remove_file(path);
        }
        checkout_result?;
    }
    let (checkout, script) = open_verified_product_script(spec)?;
    if (product == RuntimeProduct::Webapps || alias_webapp(product).is_some())
        && request.app_artifact_sha256.is_some()
        && !fs::read_to_string(spec.update_script)
            .map(|source| source.contains("--app-sha256"))
            .unwrap_or(false)
    {
        return Err((
            ErrorCode::OperationFailed,
            "webapps runtime does not support catalog SHA-256 pins; update mnscloud-webapps first"
                .into(),
        ));
    }
    let mut environment = vec![
        ("MNSCLOUD_RUNTIME_UPDATE_IN_PROGRESS", "1".to_owned()),
        ("MNSCLOUD_RUNTIME_UPDATE_JOB_UUID", request.job_uuid.clone()),
        (
            "MNSCLOUD_RUNTIME_UPDATE_PRODUCT",
            product.as_str().to_owned(),
        ),
    ];
    if let Some(commit) = previous_commit {
        environment.push(("MNSCLOUD_APP_PREVIOUS_COMMIT", commit));
    }
    if matches!(
        product,
        RuntimeProduct::Nginx
            | RuntimeProduct::Rabbitmq
            | RuntimeProduct::Workers
            | RuntimeProduct::Authentication
    ) {
        environment.push(("MNSCLOUD_SKIP_REPO_SYNC", "1".to_owned()));
    }
    let environment_refs: Vec<(&str, &str)> = environment
        .iter()
        .map(|(key, value)| (*key, value.as_str()))
        .collect();
    let bash = Path::new("/bin/bash");
    validate_root_regular_file(bash)?;
    // Update scripts find their checkout through $0/BASH_SOURCE (like Deno's `bash <script>`), so
    // bash gets the verified path; the open fd pins the verified file for the run.
    let mut bash_args = vec![std::ffi::OsString::from(spec.update_script)];
    bash_args.extend(args.iter().map(|arg| arg.as_str().into()));
    let output = run_bounded_until_in_dir_with_env(
        config,
        bash,
        &bash_args,
        deadline,
        false,
        Some(spec.checkout_path),
        &environment_refs,
    )?;
    drop(script);
    drop(checkout);
    Ok(CommandStep {
        label: format!("{product} update"),
        code: output.status.code().unwrap_or(-1),
        stdout: truncate_output(&output.stdout),
        stderr: truncate_output(&output.stderr),
    })
}

fn runtime_spec(
    product: RuntimeProduct,
) -> Result<&'static agent_rust_handlers_runtime::ProductSpec, (ErrorCode, String)> {
    product_spec(product)
        .or_else(|| alias_webapp(product).and_then(|_| product_spec(RuntimeProduct::Webapps)))
        .ok_or_else(|| {
            (
                ErrorCode::InvalidRequest,
                format!("unsupported runtime product: {product}"),
            )
        })
}

fn reconcile_origin_matches(value: &str, expected: &str) -> bool {
    let value = value.trim().trim_end_matches('/');
    let expected = expected.trim_end_matches('/');
    value == expected || value == format!("{expected}.git")
}

fn private_reconcile_file(path: &Path, bytes: &[u8]) -> Result<(), (ErrorCode, String)> {
    let mut options = fs::OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW);
    let mut file = options
        .open(path)
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    file.write_all(bytes)
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    file.sync_all()
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))
}

fn read_verified_file(path: &Path, cap: usize) -> Result<Vec<u8>, (ErrorCode, String)> {
    let file = open_verified_regular_file(path)?;
    let stat = fstat(&file).map_err(|error| (ErrorCode::VerificationFailed, error.to_string()))?;
    if stat.st_size < 0 || stat.st_size as usize > cap {
        return Err((
            ErrorCode::VerificationFailed,
            format!("verified file exceeds {cap}-byte limit"),
        ));
    }
    let mut bytes = Vec::with_capacity(stat.st_size as usize);
    file.take((cap + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| (ErrorCode::VerificationFailed, error.to_string()))?;
    if bytes.len() > cap {
        return Err((
            ErrorCode::VerificationFailed,
            format!("verified file exceeds {cap}-byte limit"),
        ));
    }
    Ok(bytes)
}

fn open_verified_regular_file(path: &Path) -> Result<File, (ErrorCode, String)> {
    let parent_path = path
        .parent()
        .ok_or_else(|| (ErrorCode::NotFound, "invalid file path".into()))?;
    let parent = open_verified_directory(parent_path)?;
    let name = path
        .file_name()
        .ok_or_else(|| (ErrorCode::NotFound, "invalid file path".into()))?;
    let file = openat(
        &parent,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| (ErrorCode::NotFound, error.to_string()))?;
    let stat = fstat(&file).map_err(|error| (ErrorCode::VerificationFailed, error.to_string()))?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile
        || stat.st_uid != 0
        || stat.st_mode & 0o022 != 0
    {
        return Err((
            ErrorCode::VerificationFailed,
            "file has unsafe ownership or mode".into(),
        ));
    }
    Ok(File::from(file))
}

fn reconcile_result(
    result_path: &Path,
    adapter_succeeded: bool,
    stderr: &[u8],
) -> Result<serde_json::Value, (ErrorCode, String)> {
    let file = open_nofollow_file(result_path).map_err(|_| {
        let message = String::from_utf8_lossy(stderr)
            .trim()
            .chars()
            .take(2_000)
            .collect::<String>();
        (
            ErrorCode::OperationFailed,
            if message.is_empty() {
                "Runtime reconcile adapter did not produce a result.".into()
            } else {
                message
            },
        )
    })?;
    let stat = fstat(&file).map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile {
        return Err((
            ErrorCode::OperationFailed,
            "Runtime reconcile result is not a regular file.".into(),
        ));
    }
    if stat.st_size < 0 || stat.st_size as u64 > RUNTIME_RECONCILE_MAX_RESULT_BYTES {
        return Err((
            ErrorCode::OperationFailed,
            "Runtime reconcile result exceeded the output limit.".into(),
        ));
    }
    let file = File::from(file);
    let mut bytes = Vec::with_capacity(stat.st_size as usize);
    file.take(RUNTIME_RECONCILE_MAX_RESULT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    if bytes.len() as u64 > RUNTIME_RECONCILE_MAX_RESULT_BYTES {
        return Err((
            ErrorCode::OperationFailed,
            "Runtime reconcile result exceeded the output limit.".into(),
        ));
    }
    match serde_json::from_slice(&bytes) {
        Ok(value) => Ok(value),
        Err(_) if !adapter_succeeded => {
            let message = String::from_utf8_lossy(stderr)
                .trim()
                .chars()
                .take(2_000)
                .collect::<String>();
            Err((
                ErrorCode::OperationFailed,
                if message.is_empty() {
                    "Runtime reconcile adapter failed.".into()
                } else {
                    message
                },
            ))
        }
        Err(_) => Err((
            ErrorCode::OperationFailed,
            "Runtime reconcile adapter produced invalid JSON.".into(),
        )),
    }
}

fn remove_reconcile_work_dir(path: &Path) {
    let _ = fs::remove_dir_all(path);
}

fn validate_reconcile_checkout(
    head_succeeded: bool,
    head: &str,
    commit: &str,
    dirty: &[u8],
) -> Result<(), (ErrorCode, String)> {
    if !head_succeeded || head.trim() != commit || !dirty.is_empty() {
        return Err((
            ErrorCode::OperationFailed,
            "Module release checkout changed; refusing runtime reconcile.".into(),
        ));
    }
    Ok(())
}

fn validate_reconcile_adapter(mode: u32, uid: u32) -> Result<(), (ErrorCode, String)> {
    if rustix::fs::FileType::from_raw_mode(mode) != rustix::fs::FileType::RegularFile
        || uid != 0
        || mode & 0o022 != 0
    {
        return Err((
            ErrorCode::OperationFailed,
            "Module release does not provide the runtime reconcile adapter.".into(),
        ));
    }
    Ok(())
}

fn open_reconcile_adapter(path: &Path) -> Result<File, (ErrorCode, String)> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| {
            (
                ErrorCode::NotFound,
                "Module release does not provide the runtime reconcile adapter.".into(),
            )
        })?;
    let stat = fstat(&file).map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    validate_reconcile_adapter(stat.st_mode, stat.st_uid)?;
    Ok(file)
}

fn prepare_reconcile_release(
    config: &HelperConfig,
    product: &agent_rust_handlers_runtime::RuntimeReconcileProduct,
    release_tag: &str,
    deadline: Instant,
    release_suffix: Option<&str>,
) -> Result<PathBuf, (ErrorCode, String)> {
    if !agent_rust_handlers_runtime::database_principal::valid_release_tag(release_tag) {
        return Err((
            ErrorCode::InvalidRequest,
            "invalid database release tag".into(),
        ));
    }
    let repo = Path::new(product.repo);
    let _checkout = open_verified_directory(repo)?;
    canonical_origin_for_checkout(repo, &format!("{}.git", product.origin))?;
    let origin = run_bounded_until_in_dir(
        config,
        Path::new(GIT_PATH),
        &git_args(&["remote", "get-url", "origin"], false),
        reconcile_command_deadline(deadline),
        false,
        Some(product.repo),
    )?;
    if !origin.status.success()
        || !reconcile_origin_matches(&String::from_utf8_lossy(&origin.stdout), product.origin)
    {
        return Err((
            ErrorCode::InvalidRequest,
            "Module checkout origin is not the canonical repository.".into(),
        ));
    }
    let refspec = format!("refs/tags/{release_tag}:refs/tags/{release_tag}");
    let fetched = run_bounded_until_in_dir(
        config,
        Path::new(GIT_PATH),
        &git_args(&["fetch", "--no-tags", "origin", &refspec], false),
        reconcile_command_deadline(deadline),
        false,
        Some(product.repo),
    )?;
    if !fetched.status.success() {
        return Err((
            ErrorCode::OperationFailed,
            "Unable to prepare the approved module release checkout.".into(),
        ));
    }
    let tag_ref = format!("refs/tags/{release_tag}^{{commit}}");
    let resolved = run_bounded_until_in_dir(
        config,
        Path::new(GIT_PATH),
        &git_args(&["rev-parse", "--verify", &tag_ref], false),
        reconcile_command_deadline(deadline),
        false,
        Some(product.repo),
    )?;
    if !resolved.status.success() {
        return Err((
            ErrorCode::OperationFailed,
            "Unable to prepare the approved module release checkout.".into(),
        ));
    }
    let commit = String::from_utf8_lossy(&resolved.stdout).trim().to_owned();
    if commit.len() < 40
        || !commit
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err((
            ErrorCode::OperationFailed,
            "Invalid module release commit.".into(),
        ));
    }
    let release_dir = format!(
        "{}-releases/{}-{}",
        product.repo,
        release_tag,
        release_suffix.unwrap_or(&commit[..12])
    );
    let release_path = Path::new(&release_dir);
    let release_root = release_path
        .parent()
        .ok_or_else(|| (ErrorCode::OperationFailed, "invalid release path".into()))?;
    let release_root_fd = open_or_create_root_directory(release_root)?;
    let release_name = release_path
        .file_name()
        .ok_or_else(|| (ErrorCode::OperationFailed, "invalid release path".into()))?;
    let existing_release = match openat(
        &release_root_fd,
        release_name,
        OFlags::DIRECTORY | OFlags::NOFOLLOW,
        Mode::empty(),
    ) {
        Ok(fd) => {
            validate_root_directory(&fd)?;
            Some(fd)
        }
        Err(error) if error == Errno::NOENT => None,
        Err(error) => return Err((ErrorCode::OperationFailed, error.to_string())),
    };
    if existing_release.is_none() {
        mkdirat(&release_root_fd, release_name, Mode::from_raw_mode(0o700))
            .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
        let added = run_bounded_until_in_dir(
            config,
            Path::new(GIT_PATH),
            &git_args(
                &["worktree", "add", "--detach", &release_dir, &commit],
                false,
            ),
            reconcile_command_deadline(deadline),
            false,
            Some(product.repo),
        )?;
        if !added.status.success() {
            return Err((
                ErrorCode::OperationFailed,
                "Unable to prepare the approved module release checkout.".into(),
            ));
        }
    }
    let head = run_bounded_until_in_dir(
        config,
        Path::new(GIT_PATH),
        &git_args(&["rev-parse", "HEAD"], false),
        reconcile_command_deadline(deadline),
        false,
        Some(&release_dir),
    )?;
    let dirty = run_bounded_until_in_dir(
        config,
        Path::new(GIT_PATH),
        &git_args(
            &["status", "--porcelain", "--untracked-files=normal"],
            false,
        ),
        reconcile_command_deadline(deadline),
        false,
        Some(&release_dir),
    )?;
    validate_reconcile_checkout(
        head.status.success(),
        &String::from_utf8_lossy(&head.stdout),
        &commit,
        &dirty.stdout,
    )?;
    let adapter = release_path.join(product.adapter);
    drop(open_reconcile_adapter(&adapter)?);
    Ok(release_path.to_owned())
}

fn verify_release_schema(release: &Path, expected_sha256: &str) -> Result<(), (ErrorCode, String)> {
    verify_schema_digest(&release.join("sql/clouddb-schema.sql"), expected_sha256)
}

fn verify_schema_digest(schema: &Path, expected_sha256: &str) -> Result<(), (ErrorCode, String)> {
    let bytes = read_verified_file(schema, 32 * 1024 * 1024).map_err(|_| {
        (
            ErrorCode::VerificationFailed,
            "DB release schema is unavailable".into(),
        )
    })?;
    if agent_rust_handlers_runtime::sha256_hex(&bytes) != expected_sha256.to_ascii_lowercase() {
        return Err((
            ErrorCode::VerificationFailed,
            "DB release schema digest mismatch.".into(),
        ));
    }
    Ok(())
}

fn reconcile_command_deadline(operation_deadline: Instant) -> Instant {
    operation_deadline.max(Instant::now() + Duration::from_secs(180))
}

fn open_or_create_root_directory(path: &Path) -> Result<OwnedFd, (ErrorCode, String)> {
    let parent = path
        .parent()
        .ok_or_else(|| (ErrorCode::OperationFailed, "invalid directory path".into()))?;
    let parent_fd = open_verified_directory(parent)?;
    let name = path
        .file_name()
        .ok_or_else(|| (ErrorCode::OperationFailed, "invalid directory path".into()))?;
    match openat(
        &parent_fd,
        name,
        OFlags::DIRECTORY | OFlags::NOFOLLOW,
        Mode::empty(),
    ) {
        Ok(fd) => {
            validate_root_directory(&fd)?;
            Ok(fd)
        }
        Err(error) if error == Errno::NOENT => {
            mkdirat(&parent_fd, name, Mode::from_raw_mode(0o700))
                .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
            let fd = openat(
                &parent_fd,
                name,
                OFlags::DIRECTORY | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
            validate_root_directory(&fd)?;
            Ok(fd)
        }
        Err(error) => Err((ErrorCode::OperationFailed, error.to_string())),
    }
}

fn runtime_reconcile(
    config: &HelperConfig,
    request: &RuntimeReconcileRequest,
    deadline: Instant,
) -> Result<serde_json::Value, (ErrorCode, String)> {
    let registry = agent_rust_handlers_runtime::runtime_reconcile_product(&request.product)
        .ok_or_else(|| {
            (
                ErrorCode::InvalidRequest,
                format!(
                    "Runtime reconcile product is not supported: {}",
                    request.product
                ),
            )
        })?;
    if !registry.resources.contains(&request.resource.as_str()) {
        return Err((
            ErrorCode::InvalidRequest,
            format!(
                "Runtime reconcile resource is not supported: {}",
                request.resource
            ),
        ));
    }
    let release =
        prepare_reconcile_release(config, registry, &request.release_tag, deadline, None)?;
    let root = Path::new("/run/mnscloud-agent-rust-reconcile");
    let root_fd = open_or_create_root_directory(root)?;
    let work = root.join(uuid::Uuid::new_v4().to_string());
    let work_name = work
        .file_name()
        .ok_or_else(|| (ErrorCode::OperationFailed, "invalid work directory".into()))?;
    mkdirat(&root_fd, work_name, Mode::from_raw_mode(0o700))
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    let work_fd = openat(
        &root_fd,
        work_name,
        OFlags::DIRECTORY | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    validate_root_directory(&work_fd)?;
    let result = (|| {
        let desired_path = if let Some(desired) = &request.desired {
            let path = work.join("desired.json");
            let contents = serde_json::to_string(desired)
                .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
            private_reconcile_file(&path, contents.as_bytes())?;
            Some(path)
        } else {
            None
        };
        let result_path = work.join("result.json");
        let adapter = release.join(registry.adapter);
        let adapter_file = open_reconcile_adapter(&adapter)?;
        validate_root_regular_file(Path::new("/usr/bin/python3"))?;
        // Run the adapter by its verified path, like Deno: adapters locate their release
        // through __file__. Every directory on the path is root-owned, not group/other-writable
        // and free of symlinks, and the open fd pins the verified file for the run.
        let adapter_path = adapter.to_str().ok_or_else(|| {
            (
                ErrorCode::InvalidRequest,
                "invalid reconcile adapter path".into(),
            )
        })?;
        let result_path_string = result_path.to_str().ok_or_else(|| {
            (
                ErrorCode::InvalidRequest,
                "invalid reconcile result path".into(),
            )
        })?;
        let args = agent_rust_handlers_runtime::runtime_reconcile_adapter_args(
            request,
            registry,
            adapter_path,
            desired_path.as_deref().and_then(Path::to_str),
            result_path_string,
        );
        let release_path = release
            .to_str()
            .ok_or_else(|| (ErrorCode::InvalidRequest, "invalid release path".into()))?;
        // Path execution is intentional: every ancestor was verified root-owned,
        // non-writable, and symlink-free; only root can swap this file in the residual race.
        let output = run_bounded_until_in_dir(
            config,
            Path::new("/usr/bin/python3"),
            &args,
            deadline.min(Instant::now() + RUNTIME_RECONCILE_TIMEOUT),
            false,
            Some(release_path),
        )?;
        drop(adapter_file);
        reconcile_result(&result_path, output.status.success(), &output.stderr)
    })();
    remove_reconcile_work_dir(&work);
    result
}

fn free_bytes(path: &str) -> Option<u64> {
    let value = statvfs(path).ok()?;
    value.blocks_available().checked_mul(value.block_size())
}

fn schema_release_name(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
        return false;
    };
    let Some((tag, digest)) = name.split_once('-') else {
        return false;
    };
    tag.starts_with('v')
        && tag[1..].split('.').count() == 3
        && tag[1..]
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        && digest.len() == 64
        && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn schema_backup_name(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
        return false;
    };
    let suffix = name.strip_prefix("schema-reconcile-").unwrap_or("");
    (8..=64).contains(&suffix.len())
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn prune_schema_artifacts(
    config: &HelperConfig,
    repo: &Path,
    backups: &Path,
    current_release: Option<&Path>,
    current_backup: &Path,
    now: SystemTime,
) -> Vec<PathBuf> {
    let keep_current = |path: &Path| {
        current_release.is_some_and(|current| current == path) || current_backup == path
    };
    let repo_text = repo.to_string_lossy().into_owned();
    let run_git = |args: &[&str]| {
        run_bounded_until_in_dir(
            config,
            Path::new(GIT_PATH),
            &git_args(args, false),
            Instant::now() + Duration::from_secs(120),
            false,
            Some(repo_text.as_str()),
        )
        .is_ok_and(|output| output.status.success())
    };
    let release_parent = repo.with_file_name(format!("{}-releases", repo.display()));
    let mut removed = prune_release_artifact_dirs(
        &release_parent,
        schema_release_name,
        5,
        now,
        &keep_current,
        |path| {
            let path_text = path.to_string_lossy().into_owned();
            run_git(&["worktree", "remove", "--force", &path_text])
        },
    );
    if !removed.is_empty() {
        let _ = run_git(&["worktree", "prune"]);
    }
    removed.extend(prune_backup_artifact_dirs(backups, 10, now, &keep_current));
    removed
}

fn prune_release_artifact_dirs(
    parent: &Path,
    matcher: fn(&Path) -> bool,
    keep: usize,
    now: SystemTime,
    keep_current: &dyn Fn(&Path) -> bool,
    mut remove_dir: impl FnMut(&Path) -> bool,
) -> Vec<PathBuf> {
    let Ok(parent_fd) = open_verified_directory(parent) else {
        return Vec::new();
    };
    let mut entries = fs::read_dir(parent)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path).ok()?;
            if !metadata.file_type().is_dir() || !matcher(&path) {
                return None;
            }
            Some((path, metadata.modified().unwrap_or(UNIX_EPOCH), metadata))
        })
        .collect::<Vec<_>>();
    entries.sort_by_key(|(_, modified, _)| std::cmp::Reverse(*modified));
    let mut removed = Vec::new();
    for (path, modified, enumerated) in entries.into_iter().skip(keep) {
        if keep_current(&path)
            || !now
                .duration_since(modified)
                .is_ok_and(|age| age > Duration::from_secs(3 * 86_400))
        {
            continue;
        }
        let Some(name) = path.file_name() else {
            continue;
        };
        // Re-open immediately before git worktree remove. This closes the
        // enumeration/replacement window for symlinks and changed candidates.
        let Ok(candidate) = openat(
            &parent_fd,
            name,
            OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            continue;
        };
        let Ok(current) = fstat(&candidate) else {
            continue;
        };
        if validate_root_directory(&candidate).is_err()
            || current.st_dev != enumerated.dev()
            || current.st_ino != enumerated.ino()
        {
            continue;
        }
        if remove_dir(&path) {
            removed.push(path);
        }
    }
    removed
}

fn prune_backup_artifact_dirs(
    parent: &Path,
    keep: usize,
    now: SystemTime,
    keep_current: &dyn Fn(&Path) -> bool,
) -> Vec<PathBuf> {
    let Ok(parent_fd) = open_verified_directory(parent) else {
        return Vec::new();
    };
    let mut entries = fs::read_dir(parent)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| {
            let modified = entry
                .metadata()
                .and_then(|meta| meta.modified())
                .unwrap_or(UNIX_EPOCH);
            (entry.path(), modified)
        })
        .filter(|(path, _)| schema_backup_name(path))
        .collect::<Vec<_>>();
    entries.sort_by_key(|(_, modified)| std::cmp::Reverse(*modified));
    let mut removed = Vec::new();
    for (path, modified) in entries.into_iter().skip(keep) {
        if keep_current(&path)
            || !now
                .duration_since(modified)
                .is_ok_and(|age| age > Duration::from_secs(3 * 86_400))
        {
            continue;
        }
        let Some(name) = path.file_name() else {
            continue;
        };
        let Ok(candidate) = openat(
            &parent_fd,
            name,
            OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            continue;
        };
        if validate_root_directory(&candidate).is_ok()
            && remove_verified_tree(&candidate, &path).is_ok()
            && unlinkat(&parent_fd, name, AtFlags::REMOVEDIR).is_ok()
        {
            removed.push(path);
        }
    }
    removed
}

fn remove_verified_tree(directory: &OwnedFd, path: &Path) -> Result<(), ()> {
    for entry in fs::read_dir(path).map_err(|_| ())?.filter_map(Result::ok) {
        let name = entry.file_name();
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        match openat(directory, &name, flags | OFlags::DIRECTORY, Mode::empty()) {
            Ok(child) => {
                let child_path = path.join(&name);
                if validate_root_directory(&child).is_err()
                    || remove_verified_tree(&child, &child_path).is_err()
                {
                    return Err(());
                }
                unlinkat(directory, &name, AtFlags::REMOVEDIR).map_err(|_| ())?;
            }
            Err(_) => {
                let file = openat(directory, &name, flags, Mode::empty()).map_err(|_| ())?;
                let stat = fstat(&file).map_err(|_| ())?;
                if rustix::fs::FileType::from_raw_mode(stat.st_mode)
                    != rustix::fs::FileType::RegularFile
                    || stat.st_uid != 0
                    || stat.st_mode & 0o022 != 0
                {
                    return Err(());
                }
                unlinkat(directory, &name, AtFlags::empty()).map_err(|_| ())?;
            }
        }
    }
    Ok(())
}

fn adapter_result(
    output: Result<std::process::Output, (ErrorCode, String)>,
    generic: &'static str,
) -> serde_json::Value {
    let Ok(output) = output else {
        return serde_json::json!({"ok": false, "errorCode": generic});
    };
    if output.stdout.len() > 70_000 || !output.status.success() {
        return serde_json::json!({"ok": false, "errorCode": generic});
    }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&output.stdout) else {
        return serde_json::json!({"ok": false, "errorCode": generic});
    };
    let Some(object) = value.as_object() else {
        return serde_json::json!({"ok": false, "errorCode": generic});
    };
    if object
        .keys()
        .any(|key| !matches!(key.as_str(), "ok" | "errorCode" | "caPem"))
        || object.get("ok").and_then(Value::as_bool).is_none()
        || object
            .get("errorCode")
            .is_some_and(|code| code.as_str().is_none_or(|value| value.len() > 128))
    {
        return serde_json::json!({"ok": false, "errorCode": generic});
    }
    let ok = object["ok"].as_bool().unwrap_or(false);
    if (ok && object.contains_key("errorCode")) || (!ok && object.contains_key("caPem")) {
        return serde_json::json!({"ok": false, "errorCode": generic});
    }
    let mut result = serde_json::Map::new();
    result.insert("ok".into(), object["ok"].clone());
    if let Some(code) = object.get("errorCode").and_then(Value::as_str) {
        result.insert(
            "errorCode".into(),
            Value::String(code.chars().take(128).collect()),
        );
    }
    if let Some(ca_pem) = object.get("caPem") {
        let Some(ca_pem) = ca_pem.as_str() else {
            return serde_json::json!({"ok": false, "errorCode": generic});
        };
        if ca_pem.len() > 70_000
            || !ca_pem.starts_with("-----BEGIN CERTIFICATE-----")
            || !ca_pem.trim_end().ends_with("-----END CERTIFICATE-----")
        {
            return serde_json::json!({"ok": false, "errorCode": generic});
        }
        result.insert("caPem".into(), Value::String(ca_pem.to_owned()));
    }
    Value::Object(result)
}

fn database_principal(
    config: &HelperConfig,
    request: &PrincipalHelperRequest,
    deadline: Instant,
) -> Result<serde_json::Value, (ErrorCode, String)> {
    use agent_rust_handlers_runtime::database_principal::{
        database_adapter_input, forwarded_error_code, module_adapter_input, validate_material,
        DatabasePrincipalStep, MODULE_ADAPTERS,
    };
    if !agent_rust_handlers_runtime::database_principal::valid_uuid(&request.job_uuid) {
        return Err((ErrorCode::InvalidRequest, "invalid job UUID".into()));
    }
    validate_material(&request.material, request.step)
        .map_err(|message| (ErrorCode::InvalidRequest, message.into()))?;
    if request.material.get("step").and_then(Value::as_str) != Some(request.step.as_str()) {
        return Err((
            ErrorCode::InvalidRequest,
            "principal material step changed".into(),
        ));
    }
    let (script, input, timeout) = if request.step == DatabasePrincipalStep::Deliver {
        let profile = request
            .material
            .get("profile")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let Some((_, repo, adapter, env)) = MODULE_ADAPTERS
            .iter()
            .find(|(name, _, _, _)| *name == profile)
        else {
            return Ok(
                serde_json::json!({"ok":false,"errorCode":"MODULE_DATABASE_MODULE_UNAVAILABLE"}),
            );
        };
        let path = Path::new(repo).join(adapter);
        if open_verified_regular_file(&path).is_err()
            || open_verified_regular_file(Path::new(env)).is_err()
        {
            return Ok(
                serde_json::json!({"ok":false,"errorCode":"MODULE_DATABASE_MODULE_UNAVAILABLE"}),
            );
        }
        (
            path,
            module_adapter_input(&request.material),
            Duration::from_secs(900),
        )
    } else {
        let tag = request
            .material
            .get("dbReleaseTag")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let digest = request
            .material
            .get("schemaSha256")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let product = agent_rust_handlers_runtime::RuntimeReconcileProduct {
            repo: "/opt/mnscloud/mnscloud-db",
            origin: "https://github.com/manaoscloud/mnscloud-db",
            adapter: "scripts/database-principal.py",
            env_path: agent_rust_handlers_runtime::DATABASE_ENV_PATH,
            resources: &[],
        };
        let release = prepare_reconcile_release(config, &product, tag, deadline, Some(digest))?;
        verify_release_schema(&release, digest)?;
        (
            release.join("scripts/database-principal.py"),
            database_adapter_input(&request.material, request.step),
            Duration::from_secs(180),
        )
    };
    let script_file = open_verified_regular_file(&script)?;
    let bytes = serde_json::to_vec(&input)
        .map_err(|error| (ErrorCode::InvalidRequest, error.to_string()))?;
    let output = run_bounded_until_in_dir_with_stdin(
        config,
        Path::new("/usr/bin/python3"),
        &[script.as_os_str()],
        deadline.min(Instant::now() + timeout),
        Some("/"),
        &bytes,
    );
    let mut bytes = bytes;
    bytes.fill(0);
    drop(script_file);
    let value = adapter_result(output, forwarded_error_code(request.step, None));
    if value.get("ok").and_then(Value::as_bool) != Some(true) {
        let code =
            forwarded_error_code(request.step, value.get("errorCode").and_then(Value::as_str));
        return Ok(serde_json::json!({"ok":false,"errorCode":code}));
    }
    Ok(serde_json::json!({"ok":true}))
}

fn authentication_database_principal(
    config: &HelperConfig,
    request: &AuthenticationHelperRequest,
    deadline: Instant,
) -> Result<serde_json::Value, (ErrorCode, String)> {
    let _job_uuid = uuid::Uuid::parse_str(&request.job_uuid)
        .map_err(|_| (ErrorCode::InvalidRequest, "invalid job UUID".into()))?;
    if !agent_rust_handlers_runtime::database_principal::valid_uuid(&request.job_uuid) {
        return Err((
            ErrorCode::InvalidRequest,
            "invalid authentication material".into(),
        ));
    }
    agent_rust_handlers_runtime::database_principal::validate_authentication_material(
        &request.material,
    )
    .map_err(|message| (ErrorCode::InvalidRequest, message.into()))?;
    let tag = request.material["dbReleaseTag"]
        .as_str()
        .unwrap_or_default();
    let digest = request.material["schemaSha256"]
        .as_str()
        .unwrap_or_default();
    let product = agent_rust_handlers_runtime::RuntimeReconcileProduct {
        repo: "/opt/mnscloud/mnscloud-db",
        origin: "https://github.com/manaoscloud/mnscloud-db",
        adapter: "scripts/authentication-principal.py",
        env_path: agent_rust_handlers_runtime::DATABASE_ENV_PATH,
        resources: &[],
    };
    let release = prepare_reconcile_release(config, &product, tag, deadline, Some(digest))?;
    verify_release_schema(&release, digest)?;
    let script = release.join("scripts/authentication-principal.py");
    let script_file = open_verified_regular_file(&script)?;
    let bytes = serde_json::to_vec(&request.material)
        .map_err(|error| (ErrorCode::InvalidRequest, error.to_string()))?;
    let output = run_bounded_until_in_dir_with_stdin(
        config,
        Path::new("/usr/bin/python3"),
        &[script.as_os_str()],
        deadline.min(Instant::now() + Duration::from_secs(180)),
        Some("/"),
        &bytes,
    );
    let mut bytes = bytes;
    bytes.fill(0);
    drop(script_file);
    let value = adapter_result(output, "AUTHENTICATION_DATABASE_PROVISION_FAILED");
    if value.get("ok").and_then(Value::as_bool) == Some(true) {
        Ok(value)
    } else {
        Ok(
            serde_json::json!({"ok":false,"errorCode":if value.get("errorCode").and_then(Value::as_str)==Some("AUTHENTICATION_DATABASE_HOST_MISMATCH") { "AUTHENTICATION_DATABASE_HOST_MISMATCH" } else { "AUTHENTICATION_DATABASE_PROVISION_FAILED" }}),
        )
    }
}

fn authentication_lifecycle(
    config: &HelperConfig,
    action: &str,
    server_uuid: &str,
    installation_uuid: &str,
    lease_uuid: &str,
    api_base: &str,
    deadline: Instant,
) -> Result<(), (ErrorCode, String)> {
    use agent_rust_handlers_runtime::database_principal::valid_uuid;
    if !matches!(action, "rotate" | "uninstall")
        || !valid_uuid(server_uuid)
        || !valid_uuid(installation_uuid)
        || !valid_uuid(lease_uuid)
    {
        return Err((
            ErrorCode::InvalidRequest,
            "invalid authentication lifecycle request".into(),
        ));
    }
    let python = open_verified_regular_file(&config.python3_path)?;
    let adapter = open_verified_regular_file(&config.authentication_lifecycle_adapter_path)?;
    #[derive(Serialize)]
    struct LifecycleInput<'a> {
        api: &'a str,
        #[serde(rename = "serverUUID")]
        server_uuid: &'a str,
        #[serde(rename = "installationUUID")]
        installation_uuid: &'a str,
        #[serde(rename = "leaseUUID")]
        lease_uuid: &'a str,
        action: &'a str,
    }
    let input = serde_json::to_vec(&LifecycleInput {
        api: api_base,
        server_uuid,
        installation_uuid,
        lease_uuid,
        action,
    })
    .map_err(|error| (ErrorCode::InvalidRequest, error.to_string()))?;
    let output = run_bounded_until_in_dir_with_stdin(
        config,
        &config.python3_path,
        &[config.authentication_lifecycle_adapter_path.as_os_str()],
        deadline.min(Instant::now() + Duration::from_secs(900)),
        Some("/"),
        &input,
    );
    drop(adapter);
    drop(python);
    match output {
        Ok(output) if output.status.success() => Ok(()),
        Ok(output) => Err((
            ErrorCode::OperationFailed,
            format!(
                "authentication lifecycle adapter exited with code {}",
                output.status.code().unwrap_or(-1)
            ),
        )),
        Err(error) => Err(error),
    }
}

fn openvault_tls(
    config: &HelperConfig,
    rotate: bool,
    deadline: Instant,
) -> Result<Value, (ErrorCode, String)> {
    let bash = open_verified_regular_file(&config.bash_path)?;
    let script = open_verified_regular_file(&config.openvault_tls_script_path)?;
    let env = config.openvault_env_path.to_string_lossy().into_owned();
    let mut args = vec![
        config.openvault_tls_script_path.as_os_str().to_owned(),
        "--env".into(),
        env.into(),
    ];
    if rotate {
        args.push("--force".into());
    }
    let output = run_bounded_until_in_dir(
        config,
        &config.bash_path,
        &args,
        deadline.min(Instant::now() + Duration::from_secs(180).max(config.operation_timeout)),
        false,
        Some("/"),
    )?;
    drop(script);
    drop(bash);
    if !output.status.success() {
        let message = if output.stderr.is_empty() {
            if output.stdout.is_empty() {
                "OpenVault TLS generation failed.".to_owned()
            } else {
                truncate_output(&output.stdout)
            }
        } else {
            truncate_output(&output.stderr)
        };
        return Err((ErrorCode::OperationFailed, message));
    }
    // Deno parity: the last line starting with `{` is the result; no such line means `{}`.
    let Some(line) = output
        .stdout
        .split(|byte| *byte == b'\n' || *byte == b'\r')
        .rev()
        .find(|line| String::from_utf8_lossy(line).trim_start().starts_with('{'))
    else {
        return Ok(Value::Object(serde_json::Map::new()));
    };
    let parsed = serde_json::from_slice::<Value>(line).map_err(|_| {
        (
            ErrorCode::OperationFailed,
            "OpenVault TLS generation returned invalid JSON.".into(),
        )
    })?;
    if !parsed.is_object() {
        return Err((
            ErrorCode::OperationFailed,
            "OpenVault TLS generation returned invalid JSON.".into(),
        ));
    }
    Ok(parsed)
}

fn schema_reconcile(
    config: &HelperConfig,
    request: &SchemaReconcileRequest,
    deadline: Instant,
) -> Result<serde_json::Value, (ErrorCode, String)> {
    let job_uuid = uuid::Uuid::parse_str(&request.job_uuid).map_err(|_| {
        (
            ErrorCode::InvalidRequest,
            "job UUID must be a canonical UUID.".into(),
        )
    })?;
    if job_uuid.to_string() != request.job_uuid {
        return Err((
            ErrorCode::InvalidRequest,
            "job UUID must be a canonical UUID.".into(),
        ));
    }
    if request.env_path != agent_rust_handlers_runtime::DATABASE_MAINTENANCE_ENV_PATH
        && request.env_path != agent_rust_handlers_runtime::DATABASE_ENV_PATH
    {
        return Err((
            ErrorCode::InvalidRequest,
            "Migration env path is not allowlisted.".into(),
        ));
    }
    let mut release_directory = None;
    if let Some(tag) = &request.db_release_tag {
        let product = agent_rust_handlers_runtime::RuntimeReconcileProduct {
            repo: "/opt/mnscloud/mnscloud-db",
            origin: "https://github.com/manaoscloud/mnscloud-db",
            adapter: "scripts/reconcile-database-schema.py",
            env_path: agent_rust_handlers_runtime::DATABASE_MAINTENANCE_ENV_PATH,
            resources: SCHEMA_RECONCILE_RESOURCES,
        };
        let release = prepare_reconcile_release(
            config,
            &product,
            tag,
            deadline,
            Some(&request.schema_sha256),
        )?;
        verify_release_schema(&release, &request.schema_sha256)?;
        release_directory = Some(release);
    } else {
        let checkout = open_verified_directory(Path::new("/opt/mnscloud/mnscloud-db"))?;
        drop(checkout);
        let schema = Path::new("/opt/mnscloud/mnscloud-db/sql/clouddb-schema.sql");
        verify_schema_digest(schema, &request.schema_sha256).map_err(|(_, message)| {
            (
                ErrorCode::VerificationFailed,
                if message == "DB release schema is unavailable" {
                    "DB checkout schema is unavailable".into()
                } else {
                    message
                },
            )
        })?;
    }
    let base_directory = release_directory
        .as_deref()
        .unwrap_or(Path::new("/opt/mnscloud/mnscloud-db"));
    let script = base_directory.join("scripts/reconcile-database-schema.py");
    let script_file = open_verified_regular_file(&script)?;
    validate_root_executable_file(&script)?;
    let backups = open_verified_directory(Path::new("/var/backups"))?;
    let plan_name = format!(
        "schema-reconcile-{}",
        request.schema_sha256.to_ascii_lowercase()
    );
    let plan_dir = PathBuf::from("/var/backups").join(&plan_name);
    let plan_fd = match openat(
        &backups,
        plan_name.as_str(),
        OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            validate_private_root_directory(&fd)?;
            fd
        }
        Err(error) if error == Errno::NOENT => {
            mkdirat(&backups, plan_name.as_str(), Mode::from_raw_mode(0o700))
                .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
            let fd = openat(
                &backups,
                plan_name.as_str(),
                OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
            validate_private_root_directory(&fd)?;
            fd
        }
        Err(error) => return Err((ErrorCode::OperationFailed, error.to_string())),
    };
    let plan_path = plan_dir.join("plan.json");
    let result_name = format!("result-{job_uuid}.json");
    let result_path = plan_dir.join(&result_name);
    if request.stage == "plan" {
        let _ = unlinkat(&plan_fd, "plan.json", AtFlags::empty());
        openat(
            &plan_fd,
            "plan.json",
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    }
    if request.stage == "apply"
        && openat(
            &plan_fd,
            "plan.json",
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .and_then(|fd| {
            let stat = fstat(&fd).map_err(|_| Errno::IO)?;
            if rustix::fs::FileType::from_raw_mode(stat.st_mode)
                != rustix::fs::FileType::RegularFile
                || stat.st_uid != 0
                || stat.st_mode & 0o022 != 0
            {
                return Err(Errno::PERM);
            }
            Ok(fd)
        })
        .is_err()
    {
        return Err((ErrorCode::OperationFailed, format!("Reviewed plan is missing at {}; queue and complete a plan stage for this schema SHA first.", plan_path.display())));
    }
    let _ = unlinkat(&plan_fd, &result_name, AtFlags::empty());
    openat(
        &plan_fd,
        &result_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    let env_bytes = read_verified_file(Path::new(&request.env_path), 64 * 1024)?;
    let env_text = String::from_utf8_lossy(&env_bytes).into_owned();
    let (password, database) = agent_rust_handlers_runtime::parse_maintenance_env(&env_text)
        .map_err(|message| (ErrorCode::InvalidRequest, message))?;
    let args = vec![
        script.as_os_str().to_owned(),
        "--stage".into(),
        request.stage.clone().into(),
        "--scope".into(),
        request.scopes[0].clone().into(),
        "--env".into(),
        request.env_path.clone().into(),
        "--expected-schema-sha256".into(),
        request.schema_sha256.clone().into(),
        "--job-uuid".into(),
        request.job_uuid.clone().into(),
        "--plan".into(),
        plan_path.as_os_str().to_owned(),
        "--result-json".into(),
        result_path.as_os_str().to_owned(),
    ];
    // Path execution is intentional: every ancestor was verified root-owned,
    // non-writable, and symlink-free; only root can swap this file in the residual race.
    let output = run_bounded_until_in_dir(
        config,
        Path::new("/usr/bin/python3"),
        &args,
        deadline,
        false,
        Some(
            base_directory
                .to_str()
                .unwrap_or("/opt/mnscloud/mnscloud-db"),
        ),
    )?;
    let stdout = redact_env_values(&String::from_utf8_lossy(&output.stdout), &env_text);
    if !output.status.success() {
        let mut message = format!(
            "Schema reconcile {} exited with code {}.",
            request.stage,
            output.status.code().unwrap_or(-1)
        );
        if !stdout.is_empty() {
            message.push_str(&format!("\nstdout:\n{stdout}"));
        }
        let stderr = redact_env_values(&String::from_utf8_lossy(&output.stderr), &env_text);
        if !stderr.is_empty() {
            message.push_str(&format!("\nstderr:\n{stderr}"));
        }
        return Err((ErrorCode::OperationFailed, message));
    }
    let mut result = serde_json::json!({"stage": request.stage, "schemaSha256": request.schema_sha256,
        "scopes": request.scopes, "status": "ok", "dbReleaseTag": request.db_release_tag,
        "clusterKey": request.cluster_key, "stdout": stdout});
    if let Ok(bytes) = read_capped_at(
        &plan_fd,
        &result_name,
        RUNTIME_RECONCILE_MAX_RESULT_BYTES as usize,
        0,
    ) {
        if let Ok(serde_json::Value::Object(extra)) =
            serde_json::from_slice::<serde_json::Value>(&bytes)
        {
            if let serde_json::Value::Object(base) = &mut result {
                for key in [
                    "stage",
                    "schemaSha256",
                    "scopes",
                    "status",
                    "dbReleaseTag",
                    "clusterKey",
                    "stdout",
                    "planDigest",
                ] {
                    if let Some(value) = extra.get(key) {
                        if key == "stdout" {
                            base.insert(
                                key.into(),
                                serde_json::Value::String(redact_env_values(
                                    value.as_str().unwrap_or_default(),
                                    &env_text,
                                )),
                            );
                        } else if key != "dbPassword" && key != "password" && key != "env" {
                            base.insert(
                                key.into(),
                                redact_json_value(value, &[&password, &database]),
                            );
                        }
                    }
                }
            }
        }
    }
    drop(script_file);
    let _ = prune_schema_artifacts(
        config,
        Path::new("/opt/mnscloud/mnscloud-db"),
        Path::new("/var/backups"),
        release_directory.as_deref(),
        &plan_dir,
        SystemTime::now(),
    );
    Ok(result)
}

fn table_maintenance(
    config: &HelperConfig,
    request: &TableMaintenanceRequest,
    deadline: Instant,
) -> Result<serde_json::Value, (ErrorCode, String)> {
    let tables = validate_table_maintenance_request(request)?;
    let env_bytes = read_verified_file(
        Path::new(agent_rust_handlers_runtime::DATABASE_MAINTENANCE_ENV_PATH),
        64 * 1024,
    )
    .map_err(|_| (ErrorCode::NotFound, "migration env is unavailable".into()))?;
    let env_text = String::from_utf8_lossy(&env_bytes).into_owned();
    let (password, database) = agent_rust_handlers_runtime::parse_maintenance_env(&env_text)
        .map_err(|message| (ErrorCode::InvalidRequest, message))?;
    let mariadb = ["/usr/bin/mariadb", "/usr/local/bin/mariadb"]
        .iter()
        .map(Path::new)
        .find(|path| validate_root_executable_file(path).is_ok())
        .ok_or_else(|| (ErrorCode::NotFound, "mariadb is unavailable".into()))?;
    let run_sql = |sql: String,
                   timeout: Duration|
     -> Result<Vec<Vec<String>>, (ErrorCode, String)> {
        let args = [
            "-uroot",
            "--protocol=socket",
            "-N",
            "--batch",
            "--raw",
            &database,
            "-e",
            &sql,
        ];
        let env = [("MYSQL_PWD", password.as_str())];
        let output = run_bounded_until_in_dir_with_env(
            config,
            mariadb,
            &args,
            deadline.min(Instant::now() + timeout),
            false,
            None,
            &env,
        )?;
        if !output.status.success() {
            let diagnostic = redact_env_values(&String::from_utf8_lossy(&output.stderr), &env_text);
            return Err((
                ErrorCode::OperationFailed,
                format!(
                    "mariadb exited with code {}: {diagnostic}",
                    output.status.code().unwrap_or(-1)
                ),
            ));
        }
        Ok(agent_rust_handlers_runtime::parse_batch_rows(
            &String::from_utf8_lossy(&output.stdout),
        ))
    };
    let rows = run_sql("SELECT @@datadir".into(), Duration::from_secs(60))?;
    let datadir = rows
        .first()
        .and_then(|row| row.first())
        .cloned()
        .unwrap_or_default();
    let datadir_fd = open_verified_datadir(&datadir)?;
    let database_fd = openat(
        &datadir_fd,
        database.as_str(),
        OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| {
        (
            ErrorCode::OperationFailed,
            "database directory is invalid".into(),
        )
    })?;
    validate_root_directory(&database_fd)?;
    let quoted = tables
        .iter()
        .map(|table| format!("'{table}'"))
        .collect::<Vec<_>>()
        .join(",");
    let stats = run_sql(format!("SELECT TABLE_NAME, IFNULL(TABLE_ROWS,0), IFNULL(DATA_LENGTH,0), IFNULL(INDEX_LENGTH,0), IFNULL(DATA_FREE,0) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN ({quoted})"), Duration::from_secs(120))?;
    let mut results = Vec::new();
    for row in stats {
        let table = row.first().cloned().unwrap_or_default();
        if !agent_rust_handlers_runtime::DATABASE_MAINTENANCE_TABLES.contains(&table.as_str()) {
            continue;
        }
        let data = row.get(2).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        let index = row.get(3).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        let size = table_file_size(&database_fd, &table);
        let status = if request.action == "inspect" {
            "inspected"
        } else {
            "pending"
        };
        results.push(serde_json::json!({"table": table, "estimatedRows": row.get(1).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0), "dataBytes": data, "indexBytes": index, "reclaimableBytes": row.get(4).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0), "fileBytes": size, "status": status}));
    }
    let free_before = run_df(config, &datadir, deadline)?;
    if request.action == "optimize" {
        for item in &mut results {
            let table = item["table"].as_str().unwrap_or_default().to_owned();
            let Some(table_literal) = agent_rust_handlers_runtime::DATABASE_MAINTENANCE_TABLES
                .iter()
                .copied()
                .find(|allowed| *allowed == table.as_str())
            else {
                continue;
            };
            let size = item["fileBytes"].as_u64().unwrap_or_else(|| {
                item["dataBytes"].as_u64().unwrap_or(0) + item["indexBytes"].as_u64().unwrap_or(0)
            });
            let free = run_df(config, &datadir, deadline)?;
            if !agent_rust_handlers_runtime::has_rebuild_disk_space(free, size as f64) {
                item["status"] = "skipped".into();
                item["message"] =
                    format!("Not enough free disk: {free} bytes free, {size} bytes table.").into();
                continue;
            }
            let started = Instant::now();
            let rows = match run_sql(
                format!("OPTIMIZE TABLE `{database}`.`{table_literal}`"),
                config.operation_timeout.max(DATABASE_MAINTENANCE_TIMEOUT),
            ) {
                Ok(rows) => rows,
                Err(error) => {
                    item["status"] = "failed".into();
                    item["message"] = error.1.chars().take(500).collect::<String>().into();
                    item["durationMs"] = serde_json::json!(started.elapsed().as_millis() as u64);
                    continue;
                }
            };
            let (ok, message) = agent_rust_handlers_runtime::optimize_succeeded(&rows);
            item["status"] = if ok { "optimized" } else { "failed" }.into();
            item["message"] = message.into();
            let after = table_file_size(&database_fd, &table);
            item["fileBytesAfter"] = after.map_or(serde_json::Value::Null, serde_json::Value::from);
            item["reclaimedBytes"] = after.map_or(serde_json::Value::Null, |after| {
                serde_json::json!(size.saturating_sub(after))
            });
            item["durationMs"] = serde_json::json!(started.elapsed().as_millis() as u64);
        }
    }
    let optimized = results
        .iter()
        .filter(|item| item["status"] == "optimized")
        .count();
    if request.action == "optimize" && !results.is_empty() && optimized == 0 {
        let reasons = results
            .iter()
            .map(|item| {
                format!(
                    "{}: {}",
                    item["table"].as_str().unwrap_or("unknown"),
                    item["message"]
                        .as_str()
                        .unwrap_or_else(|| item["status"].as_str().unwrap_or("unknown"))
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        return Err((
            ErrorCode::DatabaseMaintenanceNothingOptimized,
            reasons.chars().take(2_000).collect(),
        ));
    }
    let free_after = run_df(config, &datadir, deadline)?;
    let total = results
        .iter()
        .map(|item| item["reclaimedBytes"].as_u64().unwrap_or(0))
        .sum::<u64>();
    Ok(
        serde_json::json!({"action": request.action, "database": database, "datadir": datadir,
        "freeBytesBefore": finite_json_number(free_before), "freeBytesAfter": finite_json_number(free_after),
        "totalReclaimedBytes": total, "tables": results}),
    )
}

fn validate_table_maintenance_request(
    request: &TableMaintenanceRequest,
) -> Result<Vec<&'static str>, (ErrorCode, String)> {
    if request.action != "inspect" && request.action != "optimize" {
        return Err((
            ErrorCode::InvalidRequest,
            "Unsupported database maintenance action.".into(),
        ));
    }
    if request.tables.is_empty() {
        return Err((
            ErrorCode::InvalidRequest,
            "Maintenance table list must be a non-empty array.".into(),
        ));
    }
    request
        .tables
        .iter()
        .map(|table| {
            agent_rust_handlers_runtime::DATABASE_MAINTENANCE_TABLES
                .iter()
                .copied()
                .find(|allowed| *allowed == table.as_str())
                .ok_or_else(|| {
                    (
                        ErrorCode::InvalidRequest,
                        "Table is not allowlisted for maintenance.".into(),
                    )
                })
        })
        .collect()
}

fn run_df(
    config: &HelperConfig,
    datadir: &str,
    deadline: Instant,
) -> Result<f64, (ErrorCode, String)> {
    let output = match run_bounded_until_in_dir(
        config,
        Path::new("/usr/bin/df"),
        &["-B1", "--output=avail", "--", datadir],
        deadline.min(Instant::now() + Duration::from_secs(30)),
        false,
        None,
    ) {
        Ok(output) => output,
        Err(_) => return Ok(f64::NAN),
    };
    if !output.status.success() {
        return Ok(f64::NAN);
    }
    Ok(agent_rust_handlers_runtime::parse_maintenance_df_available(
        &String::from_utf8_lossy(&output.stdout),
    ))
}

/// `@@datadir` is reported with a trailing slash (`/var/lib/mysql/`); validate its canonical form.
fn validate_datadir(datadir: &str) -> Result<&str, (ErrorCode, String)> {
    let datadir = datadir.strip_suffix('/').unwrap_or(datadir);
    if datadir.is_empty()
        || datadir.ends_with('/')
        || !datadir.starts_with('/')
        || datadir.starts_with('-')
        || datadir.chars().any(char::is_control)
        || datadir
            .split('/')
            .skip(1)
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err((
            ErrorCode::OperationFailed,
            "database datadir is invalid".into(),
        ));
    }
    Ok(datadir)
}

/// The datadir belongs to the database user, so only symlink-free traversal is required: it is
/// only read (file sizes), never written or executed.
fn open_verified_datadir(datadir: &str) -> Result<OwnedFd, (ErrorCode, String)> {
    let datadir = validate_datadir(datadir)?;
    let mut parent = openat(
        CWD,
        "/",
        OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| (ErrorCode::NotFound, e.to_string()))?;
    for name in datadir.split('/').skip(1) {
        parent = openat(
            &parent,
            name,
            OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| {
            (
                ErrorCode::OperationFailed,
                "database datadir is invalid".into(),
            )
        })?;
    }
    Ok(parent)
}

fn table_file_size(database: &OwnedFd, table: &str) -> Option<u64> {
    let name = format!("{table}.ibd");
    let file = openat(
        database,
        name.as_str(),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let stat = fstat(&file).ok()?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile
        || stat.st_uid != 0
        || stat.st_mode & 0o022 != 0
    {
        return None;
    }
    Some(stat.st_size as u64)
}

fn finite_json_number(value: f64) -> serde_json::Value {
    if value.is_finite() {
        serde_json::json!(value as u64)
    } else {
        serde_json::Value::Null
    }
}

fn open_verified_runtime_script(
    spec: &agent_rust_handlers_runtime::ProductSpec,
    script_path: &str,
) -> Result<(OwnedFd, OwnedFd), (ErrorCode, String)> {
    let checkout = open_verified_directory(Path::new(spec.checkout_path))?;
    let relative = Path::new(script_path)
        .strip_prefix(spec.checkout_path)
        .map_err(|_| {
            (
                ErrorCode::NotFound,
                "runtime script is outside its checkout".into(),
            )
        })?;
    let mut parent = open_verified_directory(Path::new(spec.checkout_path))?;
    let components: Vec<_> = relative.components().collect();
    let file_name = components
        .last()
        .ok_or_else(|| (ErrorCode::NotFound, "runtime script is unavailable".into()))?;
    for component in &components[..components.len() - 1] {
        let Component::Normal(name) = component else {
            continue;
        };
        let child = openat(
            &parent,
            *name,
            OFlags::DIRECTORY | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|e| (ErrorCode::NotFound, e.to_string()))?;
        validate_root_directory(&child)?;
        parent = child;
    }
    let Component::Normal(name) = file_name else {
        return Err((ErrorCode::NotFound, "invalid runtime script path".into()));
    };
    let script = openat(
        &parent,
        *name,
        OFlags::RDONLY | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|e| (ErrorCode::NotFound, e.to_string()))?;
    let stat = fstat(&script).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile
        || stat.st_uid != 0
        || stat.st_mode & 0o022 != 0
    {
        return Err((
            ErrorCode::OperationFailed,
            "runtime script has unsafe ownership or mode".into(),
        ));
    }
    Ok((checkout, script))
}

fn runtime_housekeeping(
    config: &HelperConfig,
    product: RuntimeProduct,
    deadline: Instant,
) -> Result<Option<agent_rust_handlers_runtime::HousekeepingReport>, (ErrorCode, String)> {
    let spec = runtime_spec(product)?;
    let script_path = format!("{}/scripts/housekeeping.sh", spec.checkout_path);
    if !Path::new(&script_path).is_file() {
        return Ok(None);
    }
    let (checkout, script) = open_verified_runtime_script(spec, &script_path)?;
    let housekeeping_deadline =
        deadline.min(Instant::now() + Duration::from_secs(HOUSEKEEPING_TIMEOUT_SECS));
    validate_root_regular_file(Path::new("/bin/bash"))?;
    // Scripts find their checkout through BASH_SOURCE, so run them by their verified path.
    let output = run_bounded_until_in_dir(
        config,
        Path::new("/bin/bash"),
        &[script_path.as_str(), "--apply"],
        housekeeping_deadline,
        false,
        Some(spec.checkout_path),
    );
    drop(script);
    drop(checkout);
    let output = output?;
    let results = agent_rust_handlers_runtime::parse_housekeeping_output(&String::from_utf8_lossy(
        &output.stdout,
    ));
    let message = if output.status.success() {
        None
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        Some(if stderr.is_empty() {
            format!("exit code {}", output.status.code().unwrap_or(-1))
        } else {
            stderr
                .chars()
                .rev()
                .take(1000)
                .collect::<String>()
                .chars()
                .rev()
                .collect()
        })
    };
    Ok(Some(agent_rust_handlers_runtime::HousekeepingReport {
        product: product.as_str().to_owned(),
        ok: output.status.success(),
        code: output.status.code().unwrap_or(-1),
        freed_bytes: agent_rust_handlers_runtime::freed_bytes_of(&results),
        results,
        message,
    }))
}

fn validate_root_regular_file(path: &Path) -> Result<(), (ErrorCode, String)> {
    let _ = open_verified_regular_file(path)?;
    Ok(())
}

fn validate_root_executable_file(path: &Path) -> Result<(), (ErrorCode, String)> {
    let file = open_verified_regular_file(path)?;
    let stat = fstat(&file).map_err(|error| (ErrorCode::VerificationFailed, error.to_string()))?;
    if stat.st_mode & 0o111 == 0 {
        return Err((
            ErrorCode::VerificationFailed,
            "file is not executable".into(),
        ));
    }
    Ok(())
}

fn runtime_disk_check(
    config: &HelperConfig,
    product: RuntimeProduct,
    required_bytes: u64,
    deadline: Instant,
) -> Result<agent_rust_handlers_runtime::DiskCheck, (ErrorCode, String)> {
    let spec = runtime_spec(product)?;
    let path = if Path::new(spec.checkout_path).is_dir() {
        spec.checkout_path
    } else {
        "/"
    };
    let before = free_bytes(path);
    if before.is_none_or(|value| value >= required_bytes) {
        return Ok(agent_rust_handlers_runtime::DiskCheck {
            ok: true,
            path: path.into(),
            required_bytes,
            free_bytes_before: before,
            free_bytes_after: before,
            housekeeping: None,
        });
    }
    let housekeeping = runtime_housekeeping(config, product, deadline)?;
    let after = if housekeeping.is_some() {
        free_bytes(path)
    } else {
        before
    };
    Ok(agent_rust_handlers_runtime::DiskCheck {
        ok: after.is_some_and(|value| value >= required_bytes),
        path: path.into(),
        required_bytes,
        free_bytes_before: before,
        free_bytes_after: after,
        housekeeping,
    })
}

fn logs_refresh(config: &HelperConfig, deadline: Instant) -> Result<bool, (ErrorCode, String)> {
    const UNIT: &str = "mnscloud-logs-config.service";
    let paths = [
        format!("/etc/systemd/system/{UNIT}"),
        format!("/lib/systemd/system/{UNIT}"),
        format!("/usr/lib/systemd/system/{UNIT}"),
    ];
    if !paths.iter().any(|path| Path::new(path).is_file()) {
        return Ok(false);
    }
    let output = run_bounded_until(
        config,
        Path::new(SYSTEMCTL_PATH),
        &["start", "--no-block", UNIT],
        deadline,
        false,
    )?;
    Ok(output.status.success())
}

fn checkout_runtime(
    config: &HelperConfig,
    spec: &agent_rust_handlers_runtime::ProductSpec,
    target_ref: &str,
    private_bundle: Option<&Path>,
    deadline: Instant,
) -> Result<(), (ErrorCode, String)> {
    let checkout = open_verified_directory(Path::new(spec.checkout_path))?;
    let origin = canonical_origin(spec)?;
    ensure_git_home()?;
    let status_args = git_args(&["status", "--porcelain", "--untracked-files=all"], false);
    let dirty = run_bounded_until_in_dir(
        config,
        Path::new(GIT_PATH),
        &status_args,
        deadline,
        false,
        Some(spec.checkout_path),
    )?;
    if !dirty.stdout.is_empty() {
        return Err((
            ErrorCode::InvalidRequest,
            "runtime checkout is dirty".into(),
        ));
    }
    let fetch_args = if let Some(bundle) = private_bundle {
        let bundle_path = bundle.to_str().ok_or_else(|| {
            (
                ErrorCode::InvalidRequest,
                "private runtime bundle path is invalid".into(),
            )
        })?;
        git_args(&["fetch", bundle_path, "+refs/tags/*:refs/tags/*"], true)
    } else if spec.product == RuntimeProduct::App {
        let refspec = format!("+refs/tags/{target_ref}:refs/tags/{target_ref}");
        git_args(&["fetch", "--no-tags", origin.as_str(), &refspec], false)
    } else {
        git_args(&["fetch", "--tags", "--prune", origin.as_str()], false)
    };
    let fetch = run_bounded_until_in_dir(
        config,
        Path::new(GIT_PATH),
        &fetch_args,
        deadline,
        false,
        Some(spec.checkout_path),
    )?;
    if !fetch.status.success() {
        return Err((ErrorCode::OperationFailed, "git fetch failed".into()));
    }
    let checkout_args = git_args(&["checkout", target_ref], false);
    let checked = run_bounded_until_in_dir(
        config,
        Path::new(GIT_PATH),
        &checkout_args,
        deadline,
        false,
        Some(spec.checkout_path),
    )?;
    if !checked.status.success() {
        return Err((ErrorCode::OperationFailed, "git checkout failed".into()));
    }
    let resolved_args = git_args(&["rev-parse", "HEAD"], false);
    let resolved = run_bounded_until_in_dir(
        config,
        Path::new(GIT_PATH),
        &resolved_args,
        deadline,
        false,
        Some(spec.checkout_path),
    )?;
    let tag = format!("refs/tags/{target_ref}^{{commit}}");
    let expected_args = git_args(&["rev-parse", "--verify", &tag], false);
    let expected = run_bounded_until_in_dir(
        config,
        Path::new(GIT_PATH),
        &expected_args,
        deadline,
        false,
        Some(spec.checkout_path),
    )?;
    if !resolved.status.success()
        || !expected.status.success()
        || String::from_utf8_lossy(&resolved.stdout).trim()
            != String::from_utf8_lossy(&expected.stdout).trim()
    {
        return Err((
            ErrorCode::OperationFailed,
            "checked out runtime tag did not resolve to HEAD".into(),
        ));
    }
    drop(checkout);
    Ok(())
}

fn git_args(args: &[&str], allow_file: bool) -> Vec<String> {
    let mut result = vec![
        "-c".into(),
        "core.hooksPath=/dev/null".into(),
        "-c".into(),
        "protocol.allow=never".into(),
        "-c".into(),
        "protocol.https.allow=always".into(),
        "-c".into(),
        "core.sshCommand=/bin/false".into(),
        "-c".into(),
        "core.fsmonitor=false".into(),
        "-c".into(),
        "protocol.file.allow=user".into(),
        "-c".into(),
        "credential.helper=".into(),
    ];
    if allow_file {
        result.extend(["-c".into(), "protocol.file.allow=user".into()]);
    }
    result.extend(args.iter().map(|arg| (*arg).to_owned()));
    result
}

fn ensure_git_home() -> Result<(), (ErrorCode, String)> {
    fs::create_dir_all(GIT_HOME).map_err(|e| {
        (
            ErrorCode::OperationFailed,
            format!("cannot create git HOME: {e}"),
        )
    })?;
    fs::set_permissions(GIT_HOME, fs::Permissions::from_mode(0o700)).map_err(|e| {
        (
            ErrorCode::OperationFailed,
            format!("cannot protect git HOME: {e}"),
        )
    })
}

fn canonical_origin(
    spec: &agent_rust_handlers_runtime::ProductSpec,
) -> Result<String, (ErrorCode, String)> {
    canonical_origin_for_checkout(
        Path::new(spec.checkout_path),
        &format!(
            "https://github.com/manaoscloud/{}.git",
            spec.product.as_str()
        ),
    )
}

fn canonical_origin_for_checkout(
    checkout: &Path,
    expected: &str,
) -> Result<String, (ErrorCode, String)> {
    let dot_git = checkout.join(".git");
    let git = match open_verified_directory(&dot_git) {
        Ok(git) => git,
        Err(_) => open_worktree_git_directory(&dot_git)?,
    };
    let config_fd = openat(
        &git,
        "config",
        OFlags::RDONLY | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|e| {
        (
            ErrorCode::OperationFailed,
            format!("cannot open git config: {e}"),
        )
    })?;
    let config_stat = fstat(&config_fd).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    if rustix::fs::FileType::from_raw_mode(config_stat.st_mode) != rustix::fs::FileType::RegularFile
        || config_stat.st_uid != 0
        || config_stat.st_mode & 0o022 != 0
    {
        return Err((
            ErrorCode::VerificationFailed,
            "git config has unsafe ownership or mode".into(),
        ));
    }
    let mut config_file = File::from(config_fd);
    let mut text = String::new();
    config_file
        .read_to_string(&mut text)
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    validate_git_config_text(&text)?;
    if let Ok(info) = openat(
        &git,
        "info",
        OFlags::DIRECTORY | OFlags::NOFOLLOW,
        Mode::empty(),
    ) {
        if let Ok(attributes_fd) = openat(
            &info,
            "attributes",
            OFlags::RDONLY | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            let mut attributes = String::new();
            File::from(attributes_fd)
                .read_to_string(&mut attributes)
                .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
            if attributes.lines().any(|line| line.contains("filter=")) {
                return Err((
                    ErrorCode::VerificationFailed,
                    "git info/attributes defines a filter".into(),
                ));
            }
        }
    }
    let mut in_origin = false;
    let mut origin = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_origin = line == "[remote \"origin\"]";
        } else if in_origin {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            if key.trim() == "url" {
                origin = Some(value.trim().to_owned());
                break;
            }
        }
    }
    if origin.as_deref() != Some(expected) {
        return Err((
            ErrorCode::VerificationFailed,
            "runtime checkout origin is not the canonical HTTPS repository".into(),
        ));
    }
    Ok(expected.to_owned())
}

fn open_worktree_git_directory(path: &Path) -> Result<OwnedFd, (ErrorCode, String)> {
    let pointer = open_nofollow_file(path)?;
    let stat = fstat(&pointer).map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile
        || stat.st_uid != 0
        || stat.st_mode & 0o022 != 0
    {
        return Err((
            ErrorCode::VerificationFailed,
            "git worktree pointer has unsafe ownership or mode".into(),
        ));
    }
    let pointer = File::from(pointer);
    let mut text = String::new();
    pointer
        .take(4096)
        .read_to_string(&mut text)
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    let target = text
        .lines()
        .find_map(|line| line.strip_prefix("gitdir:").map(str::trim))
        .filter(|value| Path::new(value).is_absolute())
        .ok_or_else(|| {
            (
                ErrorCode::VerificationFailed,
                "invalid git worktree pointer".into(),
            )
        })?;
    let gitdir = Path::new(target);
    let worktrees = gitdir.parent().ok_or_else(|| {
        (
            ErrorCode::VerificationFailed,
            "invalid git worktree pointer".into(),
        )
    })?;
    if worktrees.file_name() != Some(std::ffi::OsStr::new("worktrees")) {
        return Err((
            ErrorCode::VerificationFailed,
            "git worktree pointer is outside the main repository metadata".into(),
        ));
    }
    let common = worktrees.parent().ok_or_else(|| {
        (
            ErrorCode::VerificationFailed,
            "invalid git worktree pointer".into(),
        )
    })?;
    if common.file_name() != Some(std::ffi::OsStr::new(".git")) {
        return Err((
            ErrorCode::VerificationFailed,
            "git worktree pointer is outside the main repository metadata".into(),
        ));
    }
    let common_fd = open_verified_directory(common)?;
    let _worktree = open_verified_directory(gitdir)?;
    Ok(common_fd)
}

fn validate_git_config_text(text: &str) -> Result<(), (ErrorCode, String)> {
    let mut section = String::new();
    for raw in text.lines() {
        let line = raw.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_owned();
            if !(matches!(section.as_str(), "core" | "remote \"origin\"")
                || section.starts_with("branch \"") && section.ends_with('"'))
            {
                return Err((
                    ErrorCode::VerificationFailed,
                    format!("git config section is not allowlisted: {section}"),
                ));
            }
            continue;
        }
        let Some((key, _value)) = line.split_once('=') else {
            return Err((
                ErrorCode::VerificationFailed,
                "malformed git config entry".into(),
            ));
        };
        let key = key.trim();
        let allowed = match section.as_str() {
            "core" => matches!(
                key,
                "repositoryformatversion"
                    | "filemode"
                    | "bare"
                    | "logallrefupdates"
                    | "ignorecase"
                    | "precomposeunicode"
            ),
            "remote \"origin\"" => matches!(key, "url" | "fetch"),
            _ if section.starts_with("branch \"") => matches!(key, "remote" | "merge"),
            _ => false,
        };
        if !allowed {
            return Err((
                ErrorCode::VerificationFailed,
                format!("git config key is not allowlisted: {section}.{key}"),
            ));
        }
    }
    Ok(())
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn stage_private_bundle(
    config: &HelperConfig,
    source: &Path,
    expected: &str,
) -> Result<PathBuf, (ErrorCode, String)> {
    let source_text = source.to_str().unwrap_or_default();
    if !source.is_absolute()
        || !AGENT_STATE_PREFIXES
            .iter()
            .any(|prefix| source_text.starts_with(prefix))
    {
        return Err((
            ErrorCode::InvalidRequest,
            "bundle must be under the Agent state directory".into(),
        ));
    }
    if !valid_sha256(expected) {
        return Err((
            ErrorCode::InvalidRequest,
            "bundle digest must be 64 lowercase hex characters".into(),
        ));
    }
    let source_fd = open_nofollow_file(source)?;
    let stat = fstat(&source_fd).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile {
        return Err((
            ErrorCode::InvalidRequest,
            "bundle is not a regular file".into(),
        ));
    }
    if stat.st_size < 0 || stat.st_size as u64 > 100 * 1024 * 1024 {
        return Err((ErrorCode::InvalidRequest, "bundle exceeds 100 MiB".into()));
    }
    fs::create_dir_all(config.root_state_dir.join("runtime-bundles"))
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    let private = config
        .root_state_dir
        .join("runtime-bundles")
        .join(format!("bundle-{}", uuid::Uuid::new_v4()));
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&private)
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    let mut input = File::from(source_fd);
    let mut digest = Sha256::new();
    let copy_result = io::copy(&mut input, &mut output);
    if copy_result.is_err() {
        let _ = fs::remove_file(&private);
        let _ = fs::remove_file(source);
        return Err((
            ErrorCode::OperationFailed,
            "cannot copy private bundle".into(),
        ));
    }
    output
        .sync_all()
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    input
        .seek(std::io::SeekFrom::Start(0))
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    let mut bytes = Vec::new();
    input
        .read_to_end(&mut bytes)
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    digest.update(&bytes);
    let actual = format!("{:x}", digest.finalize());
    let _ = fs::remove_file(source);
    if actual != expected {
        let _ = fs::remove_file(&private);
        return Err((
            ErrorCode::VerificationFailed,
            "bundle digest mismatch".into(),
        ));
    }
    own_root(&private)?;
    Ok(private)
}

fn open_nofollow_file(path: &Path) -> Result<OwnedFd, (ErrorCode, String)> {
    let mut parent = openat(
        CWD,
        "/",
        OFlags::DIRECTORY | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|e| (ErrorCode::NotFound, e.to_string()))?;
    for component in path.components() {
        let Component::Normal(name) = component else {
            continue;
        };
        let is_last = component == path.components().next_back().unwrap();
        parent = if is_last {
            openat(
                &parent,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .map_err(|e| (ErrorCode::NotFound, e.to_string()))?
        } else {
            openat(
                &parent,
                name,
                OFlags::DIRECTORY | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .map_err(|e| (ErrorCode::NotFound, e.to_string()))?
        };
    }
    Ok(parent)
}

fn open_verified_directory(path: &Path) -> Result<OwnedFd, (ErrorCode, String)> {
    let mut parent = openat(
        CWD,
        "/",
        OFlags::DIRECTORY | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|e| (ErrorCode::NotFound, e.to_string()))?;
    validate_root_directory(&parent)?;
    for component in path.components() {
        let Component::Normal(name) = component else {
            continue;
        };
        let child = openat(
            &parent,
            name,
            OFlags::DIRECTORY | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|e| (ErrorCode::NotFound, e.to_string()))?;
        validate_root_directory(&child)?;
        parent = child;
    }
    Ok(parent)
}

fn open_verified_product_script(
    spec: &agent_rust_handlers_runtime::ProductSpec,
) -> Result<(OwnedFd, OwnedFd), (ErrorCode, String)> {
    let checkout = open_verified_directory(Path::new(spec.checkout_path))?;
    let relative = Path::new(spec.update_script)
        .strip_prefix(spec.checkout_path)
        .map_err(|_| {
            (
                ErrorCode::NotFound,
                "update script is outside its checkout".into(),
            )
        })?;
    let mut parent = open_verified_directory(Path::new(spec.checkout_path))?;
    let components: Vec<_> = relative.components().collect();
    let file_name = components
        .last()
        .ok_or_else(|| (ErrorCode::NotFound, "update script is unavailable".into()))?;
    for component in &components[..components.len() - 1] {
        let Component::Normal(name) = component else {
            continue;
        };
        let child = openat(
            &parent,
            *name,
            OFlags::DIRECTORY | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|e| (ErrorCode::NotFound, e.to_string()))?;
        validate_root_directory(&child)?;
        parent = child;
    }
    let Component::Normal(name) = file_name else {
        return Err((ErrorCode::NotFound, "invalid update script path".into()));
    };
    let script = openat(
        &parent,
        *name,
        OFlags::RDONLY | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|e| (ErrorCode::NotFound, e.to_string()))?;
    let stat = fstat(&script).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile
        || stat.st_uid != 0
        || stat.st_mode & 0o022 != 0
        || stat.st_mode & 0o111 == 0
    {
        return Err((
            ErrorCode::OperationFailed,
            "update script has unsafe ownership or mode".into(),
        ));
    }
    Ok((checkout, script))
}

fn validate_root_directory(fd: &OwnedFd) -> Result<(), (ErrorCode, String)> {
    let stat = fstat(fd).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::Directory
        || stat.st_uid != 0
        || stat.st_mode & 0o022 != 0
    {
        return Err((
            ErrorCode::OperationFailed,
            "DNS update script parent has unsafe ownership or mode".into(),
        ));
    }
    Ok(())
}

fn validate_private_root_directory(fd: &OwnedFd) -> Result<(), (ErrorCode, String)> {
    validate_root_directory(fd)?;
    let stat = fstat(fd).map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    if stat.st_mode & 0o777 != 0o700 {
        return Err((
            ErrorCode::OperationFailed,
            "schema reconcile work directory must have mode 0700".into(),
        ));
    }
    Ok(())
}
fn unit_status(config: &HelperConfig, unit: &str) -> Result<UnitStatus, (ErrorCode, String)> {
    if !AGENT_STATUS_UNITS.contains(&unit) {
        return Err((
            ErrorCode::InvalidUnit,
            "unit name is not allowlisted".into(),
        ));
    }
    let out = run_bounded(
        config,
        &config.systemctl_path,
        &[
            "show",
            "--property=ActiveState,SubState,MainPID",
            "--",
            unit,
        ],
    )?;
    parse_unit_status(out)
}

fn validate_unit(unit: &str) -> Result<(), (ErrorCode, String)> {
    if !ALLOWED_SERVICE_UNITS.contains(&unit) {
        return Err((
            ErrorCode::InvalidUnit,
            "unit name is not allowlisted".into(),
        ));
    }
    Ok(())
}

fn parse_unit_status(out: std::process::Output) -> Result<UnitStatus, (ErrorCode, String)> {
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

pub fn validate_package_name(package: &str) -> bool {
    package.len() <= 128
        && !package.is_empty()
        && !package.starts_with('-')
        && package
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+._:~-".contains(c))
}

fn validate_packages(packages: &[String]) -> Result<(), (ErrorCode, String)> {
    if packages.is_empty()
        || packages.len() > 128
        || packages.iter().any(|p| !validate_package_name(p))
    {
        return Err((
            ErrorCode::InvalidRequest,
            "package names are not allowlisted".into(),
        ));
    }
    Ok(())
}

fn service_operation(
    config: &HelperConfig,
    action: ServiceAction,
    unit: &str,
    deadline: Instant,
) -> Result<ServiceResult, (ErrorCode, String)> {
    validate_unit(unit)?;
    let args = service_argv(action.clone(), unit);
    if action != ServiceAction::Status {
        let output = run_bounded_until(config, &config.systemctl_path, &args, deadline, false)?;
        if !output.status.success() {
            return Err((ErrorCode::OperationFailed, truncate_output(&output.stderr)));
        }
    }
    let output = run_bounded_until(
        config,
        &config.systemctl_path,
        &[
            "show",
            "--property=ActiveState,SubState,MainPID",
            "--",
            unit,
        ],
        deadline,
        false,
    )?;
    Ok(ServiceResult {
        unit: unit.into(),
        action,
        status: parse_unit_status(output)?,
    })
}

pub fn service_argv(action: ServiceAction, unit: &str) -> Vec<String> {
    match action {
        ServiceAction::Enable => vec!["enable".into(), "--".into(), unit.into()],
        ServiceAction::EnableNow => vec!["enable".into(), "--now".into(), "--".into(), unit.into()],
        ServiceAction::Start => vec!["start".into(), "--".into(), unit.into()],
        ServiceAction::Stop => vec!["stop".into(), "--".into(), unit.into()],
        ServiceAction::Restart => vec!["restart".into(), "--".into(), unit.into()],
        ServiceAction::Reload => vec!["reload".into(), "--".into(), unit.into()],
        ServiceAction::Status => vec![
            "show".into(),
            "--property=ActiveState,SubState,MainPID".into(),
            "--".into(),
            unit.into(),
        ],
    }
}

pub fn package_install_argv(family: &str, packages: &[String]) -> Option<Vec<String>> {
    if packages.is_empty()
        || packages
            .iter()
            .any(|package| !validate_package_name(package))
    {
        return None;
    }
    let mut args = vec!["install".into(), "-y".into()];
    if family == "debian" {
        args.push("--no-install-recommends".into());
    }
    if family != "debian" && family != "rhel" {
        return None;
    }
    args.push("--".into());
    args.extend(packages.iter().cloned());
    Some(args)
}

fn package_family(config: &HelperConfig) -> Result<(&'static str, PathBuf), (ErrorCode, String)> {
    let release = fs::read_to_string(&config.os_release_path)
        .map_err(|e| {
            (
                ErrorCode::OperationFailed,
                format!("cannot read os-release: {e}"),
            )
        })?
        .to_lowercase();
    let debian = release
        .lines()
        .filter_map(|line| line.split_once('='))
        .filter(|(k, _)| *k == "id" || *k == "id_like")
        .any(|(_, v)| v.contains("debian") || v.contains("ubuntu"));
    if debian
        && valid_configured_executable(&config.apt_get_path)
        && valid_configured_executable(&config.dpkg_query_path)
    {
        return Ok(("debian", config.apt_get_path.clone()));
    }
    let rhel = release
        .lines()
        .filter_map(|line| line.split_once('='))
        .filter(|(k, _)| *k == "id" || *k == "id_like")
        .any(|(_, v)| {
            ["rhel", "rocky", "almalinux", "centos", "fedora"]
                .iter()
                .any(|name| v.contains(name))
        });
    if rhel && valid_configured_executable(&config.rpm_path) {
        if valid_configured_executable(&config.dnf_path) {
            return Ok(("rhel", config.dnf_path.clone()));
        }
        if valid_configured_executable(&config.yum_path) {
            return Ok(("rhel", config.yum_path.clone()));
        }
    }
    Err((
        ErrorCode::OperationFailed,
        "unsupported Linux package family".into(),
    ))
}

fn package_operation(
    config: &HelperConfig,
    action: PackageAction,
    packages: &[String],
    deadline: Instant,
) -> Result<PackageResult, (ErrorCode, String)> {
    validate_packages(packages)?;
    let (family, manager) = package_family(config)?;
    let mut steps = Vec::new();
    let mut installed = BTreeMap::new();
    match action {
        PackageAction::Install => {
            let args = package_install_argv(family, packages).ok_or((
                ErrorCode::InvalidRequest,
                "invalid package arguments".into(),
            ))?;
            let out = run_bounded_until(config, &manager, &args, deadline, true)?;
            let code = out.status.code().unwrap_or(-1);
            steps.push(CommandStep {
                label: "Install packages".into(),
                code,
                stdout: truncate_output(&out.stdout),
                stderr: truncate_output(&out.stderr),
            });
            if code != 0 {
                return Err((
                    ErrorCode::OperationFailed,
                    "package installation failed".into(),
                ));
            }
            for package in packages {
                installed.insert(package.clone(), true);
            }
        }
        PackageAction::Check => {
            for package in packages {
                let (program, args): (&Path, Vec<&str>) = if family == "debian" {
                    (
                        &config.dpkg_query_path,
                        vec!["-W", "-f=${Status}", "--", package],
                    )
                } else {
                    (&config.rpm_path, vec!["-q", "--", package])
                };
                let out = run_bounded_until(config, program, &args, deadline, true)?;
                installed.insert(package.clone(), out.status.success());
            }
        }
    }
    Ok(PackageResult {
        family: family.into(),
        action,
        packages: packages.to_vec(),
        installed,
        steps,
    })
}

fn security_posture_facts() -> Result<SecurityPostureFacts, (ErrorCode, String)> {
    let path = Path::new("/etc/shadow");
    let text = fs::read_to_string(path).unwrap_or_default();
    let shadow_readable = fs::read_to_string(path).is_ok();
    let empty_password_accounts = text
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            let password = fields.next()?;
            (password.is_empty() && !name.is_empty()).then(|| name.to_string())
        })
        .take(200)
        .collect();
    let metadata = fs::symlink_metadata(path).ok();
    Ok(SecurityPostureFacts {
        empty_password_accounts,
        shadow_readable,
        shadow_mode: metadata
            .as_ref()
            .map(|value| value.permissions().mode() & 0o7777),
        shadow_uid: metadata.map(|value| {
            use std::os::unix::fs::MetadataExt;
            value.uid()
        }),
    })
}

fn cyber_security_antivirus(
    config: &HelperConfig,
    action: CyberSecurityAntivirusAction,
    backend: &str,
    deadline: Instant,
) -> Result<CommandStep, (ErrorCode, String)> {
    if !matches!(backend, "dpkg" | "rpm" | "apk") {
        return Err((
            ErrorCode::InvalidRequest,
            "unsupported package manager".into(),
        ));
    }
    let (program, args, label) = match action {
        CyberSecurityAntivirusAction::Update => (
            fixed_executable_path("freshclam").ok_or((
                ErrorCode::OperationFailed,
                "freshclam executable not found".into(),
            ))?,
            vec!["--stdout".into()],
            "freshclam",
        ),
        CyberSecurityAntivirusAction::QuickScan => (
            quick_scan_program(config)?,
            vec![
                "-r".into(),
                "--infected".into(),
                "--no-summary".into(),
                "--stdout".into(),
                "--max-filesize=100M".into(),
                "--max-scansize=200M".into(),
            ],
            "clamav-quick-scan",
        ),
        CyberSecurityAntivirusAction::FullScan => (
            quick_scan_program(config)?,
            vec![
                "-r".into(),
                "--infected".into(),
                "--no-summary".into(),
                "--stdout".into(),
                "--max-filesize=100M".into(),
                "--max-scansize=200M".into(),
                "--exclude-dir=^/proc/".into(),
                "--exclude-dir=^/sys/".into(),
                "--exclude-dir=^/dev/".into(),
                "--exclude-dir=^/run/".into(),
                "--exclude-dir=^/var/lib/clamav/".into(),
                "--exclude-dir=^/var/lib/docker/overlay2/".into(),
                "--exclude-dir=^/snap/".into(),
                "/".into(),
            ],
            "clamav-full-scan",
        ),
        CyberSecurityAntivirusAction::Install => {
            if backend == "dpkg" {
                (
                    validated_configured_path(&config.apt_get_path)?,
                    antivirus_install_arguments(backend)?,
                    "clamav-install",
                )
            } else if backend == "rpm" {
                (
                    if valid_configured_executable(&config.dnf_path) {
                        config.dnf_path.clone()
                    } else {
                        validated_configured_path(&config.yum_path)?
                    },
                    antivirus_install_arguments(backend)?,
                    "clamav-install",
                )
            } else if backend == "apk" {
                (
                    fixed_executable_path("apk").ok_or((
                        ErrorCode::OperationFailed,
                        "apk executable not found".into(),
                    ))?,
                    antivirus_install_arguments(backend)?,
                    "clamav-install",
                )
            } else {
                return Err((
                    ErrorCode::InvalidRequest,
                    "unsupported package manager".into(),
                ));
            }
        }
    };
    let daemon_scan = matches!(
        action,
        CyberSecurityAntivirusAction::QuickScan | CyberSecurityAntivirusAction::FullScan
    ) && program.file_name().and_then(|name| name.to_str()) == Some("clamdscan");
    let (program, mut args) = if matches!(
        action,
        CyberSecurityAntivirusAction::QuickScan | CyberSecurityAntivirusAction::FullScan
    ) {
        clam_low_priority(program, args)
    } else {
        (program, args)
    };
    if matches!(
        action,
        CyberSecurityAntivirusAction::QuickScan | CyberSecurityAntivirusAction::FullScan
    ) {
        if daemon_scan {
            args = vec![
                "--multiscan".into(),
                "--fdpass".into(),
                "--infected".into(),
                "--no-summary".into(),
            ];
        }
        let roots = if matches!(action, CyberSecurityAntivirusAction::FullScan) {
            vec!["/".to_string()]
        } else {
            [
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
            .filter(|root| Path::new(root).is_dir())
            .map(|root| (*root).to_string())
            .collect()
        };
        args.extend(roots);
    }
    if matches!(action, CyberSecurityAntivirusAction::Install) && backend == "dpkg" {
        let update = run_bounded_until(config, &program, &["-q", "-y", "update"], deadline, true)?;
        if !update.status.success() {
            return Err((ErrorCode::OperationFailed, "apt-get update failed".into()));
        }
    }
    let output = if action == CyberSecurityAntivirusAction::Update {
        let service_active = active_unit(config, "clamav-freshclam");
        if service_active {
            let _ = run_bounded_until(
                config,
                &config.systemctl_path,
                &["stop", "clamav-freshclam"],
                deadline,
                false,
            );
        }
        let freshclam = run_bounded_until(config, &program, &args, deadline, true);
        let restart = if service_active {
            Some(run_bounded_until(
                config,
                &config.systemctl_path,
                &["start", "clamav-freshclam"],
                deadline,
                false,
            ))
        } else {
            None
        };
        let freshclam = freshclam?;
        if let Some(error) = updater_restart_failure(
            freshclam.status.success() || freshclam.status.code() == Some(1),
            restart
                .as_ref()
                .is_some_and(|result| result.as_ref().is_ok_and(|output| output.status.success())),
        ) {
            return Err(error);
        }
        freshclam
    } else {
        run_bounded_until(config, &program, &args, deadline, true)?
    };
    if matches!(action, CyberSecurityAntivirusAction::Install)
        && backend != "dpkg"
        && output.status.success()
    {
        let freshclam = fixed_executable_path("freshclam").ok_or((
            ErrorCode::OperationFailed,
            "freshclam executable not found".into(),
        ))?;
        let freshclam_result =
            run_bounded_until(config, &freshclam, &["--stdout"], deadline, true)?;
        if !freshclam_result.status.success() && freshclam_result.status.code() != Some(1) {
            return Ok(CommandStep {
                label: "freshclam".into(),
                code: freshclam_result.status.code().unwrap_or(-1),
                stdout: tail_output(&freshclam_result.stdout),
                stderr: tail_output(&freshclam_result.stderr),
            });
        }
    }
    if matches!(action, CyberSecurityAntivirusAction::Install)
        && backend != "apk"
        && output.status.success()
        && valid_configured_executable(&config.systemctl_path)
    {
        let systemctl = config.systemctl_path.clone();
        let _ = run_bounded_until(
            config,
            &systemctl,
            &["enable", "--now", "clamav-freshclam"],
            deadline,
            false,
        )?;
    }
    Ok(CommandStep {
        label: label.into(),
        code: output.status.code().unwrap_or(-1),
        stdout: tail_output(&output.stdout),
        stderr: tail_output(&output.stderr),
    })
}

fn cyber_security_nft_list(
    config: &HelperConfig,
    deadline: Instant,
) -> Result<CommandStep, (ErrorCode, String)> {
    let program = fixed_executable_path("nft")
        .ok_or((ErrorCode::NotFound, "nft executable not found".into()))?;
    let output = run_bounded_until(config, &program, &["list", "ruleset"], deadline, true)?;
    Ok(CommandStep {
        label: "nft list ruleset".into(),
        code: output.status.code().unwrap_or(-1),
        stdout: truncate_output(&output.stdout),
        stderr: truncate_output(&output.stderr),
    })
}

fn cyber_security_crowdsec_query(
    config: &HelperConfig,
    query: CrowdSecQuery,
    deadline: Instant,
) -> Result<CommandStep, (ErrorCode, String)> {
    let (program, args, label): (PathBuf, Vec<String>, &str) = match query {
        CrowdSecQuery::ServiceState => (
            config.systemctl_path.clone(),
            vec!["is-active".into(), "crowdsec".into()],
            "crowdsec service state",
        ),
        CrowdSecQuery::BouncerState => (
            config.systemctl_path.clone(),
            vec!["is-active".into(), "crowdsec-firewall-bouncer".into()],
            "bouncer service state",
        ),
        CrowdSecQuery::Alerts => (
            fixed_executable_path("cscli")
                .ok_or((ErrorCode::NotFound, "cscli executable not found".into()))?,
            vec!["alerts".into(), "list".into(), "-o".into(), "json".into()],
            "crowdsec alerts",
        ),
        CrowdSecQuery::Decisions => (
            fixed_executable_path("cscli")
                .ok_or((ErrorCode::NotFound, "cscli executable not found".into()))?,
            vec![
                "decisions".into(),
                "list".into(),
                "-o".into(),
                "json".into(),
            ],
            "crowdsec decisions",
        ),
    };
    // Keep the owned executable alive while the command runs; only fixed paths are accepted.
    let path = program.as_path();
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = run_bounded_until(config, path, &refs, deadline, true)?;
    Ok(CommandStep {
        label: label.into(),
        code: output.status.code().unwrap_or(-1),
        stdout: truncate_output(&output.stdout),
        stderr: truncate_output(&output.stderr),
    })
}

fn cyber_security_crowdsec_journal_tail(
    config: &HelperConfig,
    unit: &str,
    lines: u16,
    deadline: Instant,
) -> Result<CommandStep, (ErrorCode, String)> {
    if !matches!(
        unit,
        "crowdsec.service" | "crowdsec-firewall-bouncer.service"
    ) || lines == 0
        || lines > 80
    {
        return Err((
            ErrorCode::InvalidRequest,
            "invalid CrowdSec journal request".into(),
        ));
    }
    let args = [
        "-u".to_owned(),
        unit.to_owned(),
        "-n".to_owned(),
        lines.to_string(),
        "--no-pager".to_owned(),
        "-o".to_owned(),
        "cat".to_owned(),
    ];
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let journalctl = fixed_executable_path("journalctl").ok_or((
        ErrorCode::NotFound,
        "journalctl executable not found".into(),
    ))?;
    let output = run_bounded_until(config, &journalctl, &refs, deadline, true)?;
    Ok(command_step("CrowdSec journal tail", output))
}

fn cyber_security_package_install_fixed(
    config: &HelperConfig,
    family: &RepoFamily,
    package_set: FixedPackageSet,
    deadline: Instant,
) -> Result<CommandStep, (ErrorCode, String)> {
    let packages = fixed_package_names(*family, package_set).ok_or((
        ErrorCode::InvalidRequest,
        "package set does not match repository family".into(),
    ))?;
    let (program, mut args) = if *family == RepoFamily::Debian {
        (
            config.apt_get_path.clone(),
            vec![
                "install".into(),
                "-y".into(),
                "--no-install-recommends".into(),
            ],
        )
    } else {
        (
            if valid_configured_executable(&config.dnf_path) {
                config.dnf_path.clone()
            } else {
                config.yum_path.clone()
            },
            vec!["install".into(), "-y".into()],
        )
    };
    args.extend(packages.iter().map(|package| (*package).into()));
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = run_bounded_until(config, &program, &refs, deadline, true)?;
    Ok(CommandStep {
        label: "Install CrowdSec packages".into(),
        code: output.status.code().unwrap_or(-1),
        stdout: truncate_output(&output.stdout),
        stderr: truncate_output(&output.stderr),
    })
}

fn fixed_package_names(
    family: RepoFamily,
    package_set: FixedPackageSet,
) -> Option<&'static [&'static str]> {
    match (family, package_set) {
        (RepoFamily::Debian, FixedPackageSet::DebianBase) => {
            Some(&["ca-certificates", "curl", "gnupg", "jq", "nftables"])
        }
        (RepoFamily::Rhel, FixedPackageSet::RhelBase) => Some(&[
            "ca-certificates",
            "curl",
            "gnupg2",
            "jq",
            "nftables",
            "dnf-plugins-core",
        ]),
        (RepoFamily::Debian, FixedPackageSet::DebianSecurity) => {
            Some(&["crowdsec", "crowdsec-firewall-bouncer-nftables", "nftables"])
        }
        (RepoFamily::Rhel, FixedPackageSet::RhelSecurity) => {
            Some(&["crowdsec", "crowdsec-firewall-bouncer-iptables", "nftables"])
        }
        _ => None,
    }
}

const CROWDSEC_REPOSITORY_BASE: &str = "https://packagecloud.io/crowdsec/crowdsec";
const CROWDSEC_KEY_FINGERPRINTS: [&str; 3] = [
    "6A89E3C2303A901A889971D3376ED5326E93CD0C",
    "79B8CC3F94472AC862A8AD8DB06F1981145CE2F2",
    "9082D8CACBBEB0DAB218BAB04C3D386C3CDF0DB4",
];
const CROWDSEC_DEBIAN_REPOSITORY: &str =
    "deb [signed-by=/etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg] https://packagecloud.io/crowdsec/crowdsec/any/ any main\n";
const CROWDSEC_RHEL_REPOSITORY: &str =
    "[crowdsec_crowdsec]\nname=crowdsec_crowdsec\nbaseurl=https://packagecloud.io/crowdsec/crowdsec/rpm_any/rpm_any/$basearch\nrepo_gpgcheck=1\ngpgcheck=1\nenabled=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-crowdsec-repository file:///etc/pki/rpm-gpg/RPM-GPG-KEY-crowdsec-C822EDD6B39954A1 file:///etc/pki/rpm-gpg/RPM-GPG-KEY-crowdsec-FED78314A2468CCF\nsslverify=1\nmetadata_expire=300\n";

fn repository_content_matches(expected: &str, actual: &str) -> bool {
    expected == actual
}

fn command_diagnostic(output: &std::process::Output, secret: Option<&str>) -> String {
    // Redact before truncating so a cut never leaves part of the secret.
    let stdout = redact_diagnostic(&String::from_utf8_lossy(&output.stdout), secret);
    let stderr = redact_diagnostic(&String::from_utf8_lossy(&output.stderr), secret);
    format!(
        "stdout: {}; stderr: {}",
        truncate_output(stdout.as_bytes()),
        truncate_output(stderr.as_bytes())
    )
}

fn redact_diagnostic(value: &str, secret: Option<&str>) -> String {
    let redacted = secret
        .filter(|candidate| !candidate.is_empty())
        .map_or_else(
            || value.to_string(),
            |candidate| value.replace(candidate, "[REDACTED]"),
        );
    redacted
        .lines()
        .map(|line| {
            let lower = line.to_ascii_lowercase();
            if lower.contains("api_key") || lower.contains("api-key") || lower.contains("x-api-key")
            {
                line.split_once(':').map_or_else(
                    || "[REDACTED]".to_owned(),
                    |(key, _)| format!("{key}: [REDACTED]"),
                )
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn redact_secret_values(value: &str, secrets: &[&str]) -> String {
    secrets.iter().fold(value.to_owned(), |text, secret| {
        redact_diagnostic(&text, Some(secret))
    })
}

fn redact_json_value(value: &serde_json::Value, secrets: &[&str]) -> serde_json::Value {
    match value {
        serde_json::Value::String(text) => {
            serde_json::Value::String(redact_secret_values(text, secrets))
        }
        serde_json::Value::Array(values) => serde_json::Value::Array(
            values
                .iter()
                .map(|item| redact_json_value(item, secrets))
                .collect(),
        ),
        serde_json::Value::Object(values) => serde_json::Value::Object(
            values
                .iter()
                .map(|(key, item)| (key.clone(), redact_json_value(item, secrets)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn redact_env_values(value: &str, env_text: &str) -> String {
    env_text.lines().fold(value.to_owned(), |text, line| {
        line.split_once('=').map_or(text.clone(), |(_, raw)| {
            let secret = raw
                .trim()
                .trim_matches(|character| character == '\'' || character == '"');
            if secret.is_empty() {
                text
            } else {
                redact_diagnostic(&text, Some(secret))
            }
        })
    })
}

fn downloaded_key_fingerprint(
    config: &HelperConfig,
    gpg: &Path,
    key: &Path,
    deadline: Instant,
) -> Result<(), (ErrorCode, String)> {
    let output = run_bounded_until(
        config,
        gpg,
        &[
            "--batch".to_string(),
            "--show-keys".to_string(),
            "--with-colons".to_string(),
            key.to_string_lossy().into_owned(),
        ],
        deadline,
        false,
    )?;
    if !output.status.success() {
        return Err((
            ErrorCode::VerificationFailed,
            format!(
                "gpg --show-keys failed: {}",
                command_diagnostic(&output, None)
            ),
        ));
    }
    let fingerprint = String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| line.split(':').nth(9).filter(|value| !value.is_empty()))
        .unwrap_or("")
        .to_ascii_uppercase();
    if !is_pinned_crowdsec_fingerprint(&fingerprint) {
        return Err((
            ErrorCode::VerificationFailed,
            "Unexpected CrowdSec repository key fingerprint".into(),
        ));
    }
    Ok(())
}

fn is_pinned_crowdsec_fingerprint(fingerprint: &str) -> bool {
    CROWDSEC_KEY_FINGERPRINTS.contains(&fingerprint)
}

fn download_pinned_key(
    config: &HelperConfig,
    curl: &Path,
    gpg: &Path,
    url: &str,
    destination: &Path,
    deadline: Instant,
) -> Result<(), (ErrorCode, String)> {
    let output = run_bounded_until(
        config,
        curl,
        &[
            "--fail".to_string(),
            "--silent".to_string(),
            "--show-error".to_string(),
            "--proto".to_string(),
            "=https".to_string(),
            "--tlsv1.2".to_string(),
            "--max-filesize".to_string(),
            "262144".to_string(),
            "--max-time".to_string(),
            "30".to_string(),
            url.to_string(),
            "--output".to_string(),
            destination.to_string_lossy().into_owned(),
        ],
        deadline,
        false,
    )?;
    if !output.status.success() {
        return Err((
            ErrorCode::OperationFailed,
            format!(
                "CrowdSec signing key download failed: {}",
                command_diagnostic(&output, None)
            ),
        ));
    }
    downloaded_key_fingerprint(config, gpg, destination, deadline)
}

fn install_pinned_repository(
    config: &HelperConfig,
    family: &RepoFamily,
    curl: &Path,
    gpg: &Path,
    temp: &Path,
    deadline: Instant,
) -> Result<(), (ErrorCode, String)> {
    let release = fs::read_to_string(&config.os_release_path).unwrap_or_default();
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
        .trim_matches('"');
    let valid = match family {
        RepoFamily::Debian => matches!(
            (id.as_str(), version),
            ("debian", "12" | "13") | ("ubuntu", "22.04" | "24.04")
        ),
        RepoFamily::Rhel => matches!(
            (id.as_str(), version),
            ("rhel" | "rocky" | "almalinux", "9" | "10")
        ),
    };
    if !valid {
        return Err((
            ErrorCode::InvalidRequest,
            "unsupported distribution for repository setup".into(),
        ));
    }
    let repo_key = temp.join("repository.asc");
    download_pinned_key(
        config,
        curl,
        gpg,
        "https://packagecloud.io/crowdsec/crowdsec/gpgkey",
        &repo_key,
        deadline,
    )?;
    match family {
        RepoFamily::Debian => {
            let dir = Path::new("/etc/apt/keyrings");
            fs::create_dir_all(dir).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755))
                .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
            fs::create_dir_all("/etc/apt/sources.list.d")
                .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
            let target = dir.join("crowdsec_crowdsec-archive-keyring.gpg");
            let output = run_bounded_until(
                config,
                gpg,
                &[
                    "--batch".to_string(),
                    "--yes".to_string(),
                    "--dearmor".to_string(),
                    "--output".to_string(),
                    target.to_string_lossy().into_owned(),
                    repo_key.to_string_lossy().into_owned(),
                ],
                deadline,
                false,
            )?;
            if !output.status.success() {
                return Err((
                    ErrorCode::OperationFailed,
                    format!(
                        "CrowdSec repository key conversion failed: {}",
                        command_diagnostic(&output, None)
                    ),
                ));
            }
            fs::set_permissions(&target, fs::Permissions::from_mode(0o644))
                .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
            let repository_path = Path::new("/etc/apt/sources.list.d/crowdsec_crowdsec.list");
            atomic_bytes(repository_path, CROWDSEC_DEBIAN_REPOSITORY.as_bytes())
                .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
            let written = fs::read_to_string(repository_path)
                .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
            if !repository_content_matches(CROWDSEC_DEBIAN_REPOSITORY, &written) {
                return Err((
                    ErrorCode::OperationFailed,
                    "CrowdSec Debian repository file validation failed".into(),
                ));
            }
            fs::set_permissions(
                "/etc/apt/sources.list.d/crowdsec_crowdsec.list",
                fs::Permissions::from_mode(0o644),
            )
            .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
        }
        RepoFamily::Rhel => {
            let dir = Path::new("/etc/pki/rpm-gpg");
            fs::create_dir_all(dir).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755))
                .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
            fs::create_dir_all("/etc/yum.repos.d")
                .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
            for (id, name) in [
                ("C822EDD6B39954A1", "RPM-GPG-KEY-crowdsec-C822EDD6B39954A1"),
                ("FED78314A2468CCF", "RPM-GPG-KEY-crowdsec-FED78314A2468CCF"),
            ] {
                let source = temp.join(format!("{id}.asc"));
                let url =
                    format!("{CROWDSEC_REPOSITORY_BASE}/gpgkey/crowdsec-crowdsec-{id}.pub.gpg");
                download_pinned_key(config, curl, gpg, &url, &source, deadline)?;
                let target = dir.join(name);
                fs::copy(&source, &target)
                    .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
                fs::set_permissions(&target, fs::Permissions::from_mode(0o644))
                    .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
            }
            let repo = CROWDSEC_RHEL_REPOSITORY.as_bytes();
            let repository_key = Path::new("/etc/pki/rpm-gpg/RPM-GPG-KEY-crowdsec-repository");
            fs::copy(&repo_key, repository_key)
                .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
            fs::set_permissions(repository_key, fs::Permissions::from_mode(0o644))
                .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
            let repository_path = Path::new("/etc/yum.repos.d/crowdsec_crowdsec.repo");
            atomic_bytes(repository_path, repo)
                .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
            let written = fs::read_to_string(repository_path)
                .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
            if !repository_content_matches(CROWDSEC_RHEL_REPOSITORY, &written) {
                return Err((
                    ErrorCode::OperationFailed,
                    "CrowdSec RHEL repository file validation failed".into(),
                ));
            }
            fs::set_permissions(
                "/etc/yum.repos.d/crowdsec_crowdsec.repo",
                fs::Permissions::from_mode(0o644),
            )
            .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
        }
    }
    Ok(())
}

fn cyber_security_package_metadata_refresh(
    config: &HelperConfig,
    family: RepoFamily,
    deadline: Instant,
) -> Result<CommandStep, (ErrorCode, String)> {
    let (program, args): (&Path, &[&str]) = match family {
        RepoFamily::Debian => (
            &config.apt_get_path,
            &["-o", "Acquire::ForceIPv4=true", "update", "-y"],
        ),
        RepoFamily::Rhel => (
            if valid_configured_executable(&config.dnf_path) {
                &config.dnf_path
            } else {
                &config.yum_path
            },
            &["-y", "makecache"],
        ),
    };
    let output = run_bounded_until(config, program, args, deadline, true)?;
    Ok(command_step("Refresh package metadata", output))
}

fn command_step(label: &str, output: std::process::Output) -> CommandStep {
    let stdout = redact_diagnostic(&String::from_utf8_lossy(&output.stdout), None);
    let stderr = redact_diagnostic(&String::from_utf8_lossy(&output.stderr), None);
    CommandStep {
        label: label.into(),
        code: output.status.code().unwrap_or(-1),
        stdout: truncate_output(stdout.as_bytes()),
        stderr: truncate_output(stderr.as_bytes()),
    }
}

fn cyber_security_configure_local_api() -> Result<CommandStep, (ErrorCode, String)> {
    let path = Path::new("/etc/crowdsec/config.yaml");
    if !path.is_file() {
        return Ok(CommandStep {
            label: "Configure CrowdSec local API".into(),
            code: 0,
            stdout: "CrowdSec configuration file not found; package defaults will be used.".into(),
            stderr: String::new(),
        });
    }
    let content =
        fs::read_to_string(path).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    let updated = replace_yaml_value(
        &content,
        "listen_uri",
        "127.0.0.1:8080",
        "api:\n  server:\n    listen_uri: 127.0.0.1:8080",
    );
    atomic_bytes(path, updated.as_bytes())
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    let credentials = Path::new("/etc/crowdsec/local_api_credentials.yaml");
    if credentials.is_file() {
        let text = fs::read_to_string(credentials)
            .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
        let changed = replace_yaml_value(
            &text,
            "url",
            "http://127.0.0.1:8080",
            "url: http://127.0.0.1:8080",
        );
        atomic_bytes(credentials, changed.as_bytes())
            .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    }
    Ok(CommandStep {
        label: "Configure CrowdSec local API".into(),
        code: 0,
        stdout: String::new(),
        stderr: String::new(),
    })
}

fn replace_yaml_value(content: &str, key: &str, value: &str, suffix: &str) -> String {
    let mut found = false;
    let mut lines = Vec::new();
    for line in content.lines() {
        if line.trim_start().starts_with(&format!("{key}:")) {
            let indent = &line[..line.len() - line.trim_start().len()];
            lines.push(format!("{indent}{key}: {value}"));
            found = true;
        } else {
            lines.push(line.to_string());
        }
    }
    if !found {
        lines.push(suffix.to_string());
    }
    format!("{}\n", lines.join("\n"))
}

fn cyber_security_configure_bouncer(
    config: &HelperConfig,
    mode: BouncerMode,
    deadline: Instant,
) -> Result<CommandStep, (ErrorCode, String)> {
    let path = Path::new("/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml");
    if !path.is_file() {
        return Ok(CommandStep {
            label: "Configure CrowdSec firewall bouncer".into(),
            code: 0,
            stdout: "Bouncer configuration file not found; package defaults will be used.".into(),
            stderr: String::new(),
        });
    }
    let cscli = fixed_executable_path("cscli")
        .ok_or((ErrorCode::NotFound, "cscli executable not found".into()))?;
    let host = fs::read_to_string("/etc/hostname").unwrap_or_else(|_| "host".into());
    let safe_host: String = host
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let host_suffix = if safe_host.is_empty() {
        "host"
    } else {
        &safe_host
    };
    let stale_name = format!("mnscloud-firewall-bouncer-{host_suffix}-$(date +%s)");
    let content =
        fs::read_to_string(path).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    let mut key = content
        .lines()
        .find_map(|line| line.strip_prefix("api_key:").map(str::trim))
        .map(|value| value.trim_matches(['\'', '"']))
        .filter(|value| !value.is_empty() && *value != "<API_KEY>" && *value != "${API_KEY}")
        .map(str::to_string);
    let accepted = key
        .as_deref()
        .is_some_and(|value| bouncer_api_key_accepted(config, value, deadline));
    let list = run_bounded_until(config, &cscli, &["bouncers", "list"], deadline, false)?;
    let stale_exists = String::from_utf8_lossy(&list.stdout).contains(&stale_name);
    if !accepted || stale_exists {
        if stale_exists {
            let deleted = run_bounded_until(
                config,
                &cscli,
                &["bouncers", "delete", &stale_name],
                deadline,
                false,
            )?;
            if !deleted.status.success() {
                return Err((
                    ErrorCode::OperationFailed,
                    format!(
                        "Unable to remove stale CrowdSec bouncer: {}",
                        command_diagnostic(&deleted, key.as_deref())
                    ),
                ));
            }
        }
        let name = format!(
            "mnscloud-firewall-bouncer-{host_suffix}-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |duration| duration.as_secs())
        );
        let key_output = run_bounded_until(
            config,
            &cscli,
            &["bouncers", "add", &name, "-o", "raw"],
            deadline,
            false,
        )?;
        let returned_key = String::from_utf8_lossy(&key_output.stdout)
            .trim()
            .to_string();
        if !key_output.status.success() || returned_key.is_empty() {
            return Err((
                ErrorCode::OperationFailed,
                format!(
                    "Unable to create CrowdSec bouncer API key: {}",
                    command_diagnostic(&key_output, Some(&returned_key))
                ),
            ));
        }
        key = Some(returned_key);
    }
    let Some(key) = key else {
        return Err((
            ErrorCode::OperationFailed,
            "Unable to create CrowdSec bouncer API key".into(),
        ));
    };
    let mode_value = match mode {
        BouncerMode::Nftables => "nftables",
        BouncerMode::Iptables => "iptables",
    };
    let mut updated = replace_yaml_value(
        &content,
        "api_url",
        "http://127.0.0.1:8080",
        "api_url: http://127.0.0.1:8080",
    );
    let key_suffix = format!("api_key: {key}");
    updated = replace_yaml_value(&updated, "api_key", &key, &key_suffix);
    updated = replace_yaml_value(&updated, "mode", mode_value, "mode: nftables");
    atomic_bytes(path, updated.as_bytes())
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    Ok(CommandStep {
        label: "Configure CrowdSec firewall bouncer".into(),
        code: 0,
        stdout: String::new(),
        stderr: String::new(),
    })
}

fn bouncer_api_key_accepted(config: &HelperConfig, key: &str, deadline: Instant) -> bool {
    let header = config
        .root_state_dir
        .join(format!("bouncer-header-{}", uuid::Uuid::new_v4()));
    let accepted = fs::write(&header, format!("X-Api-Key: {key}\n")).is_ok()
        && fixed_executable_path("curl").is_some_and(|curl| {
            let args = vec![
                "--silent".into(),
                "--show-error".into(),
                "--output".into(),
                "/dev/null".into(),
                "--write-out".into(),
                "%{http_code}".into(),
                "--max-time".into(),
                "10".into(),
                "--header".into(),
                format!("@{}", header.display()),
                "http://127.0.0.1:8080/v1/decisions?ip=127.0.0.1".into(),
            ];
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            run_bounded_until(config, &curl, &refs, deadline, false)
                .ok()
                .filter(|output| output.status.success())
                .is_some_and(|output| String::from_utf8_lossy(&output.stdout).trim() == "200")
        });
    let _ = fs::remove_file(header);
    accepted
}

fn cyber_security_crowdsec_hub_update(
    config: &HelperConfig,
    deadline: Instant,
) -> Result<CommandStep, (ErrorCode, String)> {
    let program = fixed_executable_path("cscli")
        .ok_or((ErrorCode::NotFound, "cscli executable not found".into()))?;
    let output = run_bounded_until(config, &program, &["hub", "update"], deadline, false)?;
    Ok(command_step("Update CrowdSec Hub", output))
}

fn cyber_security_repo_key_install_pinned(
    config: &HelperConfig,
    family: &RepoFamily,
    deadline: Instant,
) -> Result<CommandStep, (ErrorCode, String)> {
    let curl = fixed_executable_path("curl")
        .ok_or((ErrorCode::NotFound, "curl executable not found".into()))?;
    let gpg = fixed_executable_path("gpg")
        .ok_or((ErrorCode::NotFound, "gpg executable not found".into()))?;
    let temp = config
        .root_state_dir
        .join(format!("cyber-key-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&temp).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    let result = install_pinned_repository(config, family, &curl, &gpg, &temp, deadline);
    let _ = fs::remove_dir_all(&temp);
    result?;
    Ok(CommandStep {
        label: "Add CrowdSec package repository".into(),
        code: 0,
        stdout: String::new(),
        stderr: String::new(),
    })
}

fn cyber_security_systemd_enable_start(
    config: &HelperConfig,
    unit: &str,
    deadline: Instant,
) -> Result<CommandStep, (ErrorCode, String)> {
    validate_unit(unit)?;
    let output = run_bounded_until(
        config,
        &config.systemctl_path,
        &["enable", "--now", unit],
        deadline,
        true,
    )?;
    if unit == "crowdsec.service" && output.status.success() {
        let ready = crowdsec_local_api_ready(config, deadline);
        if !ready.0 {
            return Ok(CommandStep {
                label: format!("Enable {unit}"),
                code: 1,
                stdout: ready.1,
                stderr: "CrowdSec local API did not become ready".into(),
            });
        }
    }
    Ok(CommandStep {
        label: format!("Enable {unit}"),
        code: output.status.code().unwrap_or(-1),
        stdout: truncate_output(&output.stdout),
        stderr: truncate_output(&output.stderr),
    })
}

fn crowdsec_local_api_ready(config: &HelperConfig, deadline: Instant) -> (bool, String) {
    let Some(ss) = fixed_executable_path("ss") else {
        return (false, "ss executable not found".into());
    };
    let mut last = String::new();
    for _ in 0..30 {
        let attempt_deadline = (Instant::now() + Duration::from_secs(2)).min(deadline);
        if let Ok(output) = run_bounded_until(config, &ss, &["-lntp"], attempt_deadline, false) {
            let text = String::from_utf8_lossy(&output.stdout);
            if text.contains("127.0.0.1:8080") || text.contains("[::1]:8080") {
                return (true, truncate_output(&output.stdout));
            }
            last = command_diagnostic(&output, None);
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    (false, last)
}

fn cyber_security_systemd_restart_validate(
    config: &HelperConfig,
    unit: &str,
    deadline: Instant,
) -> Result<CommandStep, (ErrorCode, String)> {
    validate_unit(unit)?;
    let reset = run_bounded_until(
        config,
        &config.systemctl_path,
        &["reset-failed", unit],
        deadline,
        false,
    )?;
    if !reset.status.success() && unit != "crowdsec.service" {
        return Ok(command_step(format!("Restart {unit}").as_str(), reset));
    }
    let restart = run_bounded_until(
        config,
        &config.systemctl_path,
        &["restart", unit],
        deadline,
        false,
    )?;
    if !restart.status.success() {
        return Ok(command_step(format!("Restart {unit}").as_str(), restart));
    }
    let active = run_bounded_until(
        config,
        &config.systemctl_path,
        &["is-active", unit],
        deadline,
        false,
    )?;
    Ok(command_step(format!("Restart {unit}").as_str(), active))
}

fn cyber_security_crowdsec_validate(
    config: &HelperConfig,
    deadline: Instant,
) -> Result<CommandStep, (ErrorCode, String)> {
    let program = fixed_executable_path("crowdsec")
        .ok_or((ErrorCode::NotFound, "crowdsec executable not found".into()))?;
    let output = run_bounded_until(config, &program, &["-t"], deadline, true)?;
    Ok(CommandStep {
        label: "Validate CrowdSec configuration".into(),
        code: output.status.code().unwrap_or(-1),
        stdout: truncate_output(&output.stdout),
        stderr: truncate_output(&output.stderr),
    })
}

fn cyber_security_crowdsec_install_collection(
    config: &HelperConfig,
    collection: &str,
    deadline: Instant,
) -> Result<CommandStep, (ErrorCode, String)> {
    if !valid_crowdsec_item_name(collection) {
        return Err((
            ErrorCode::InvalidRequest,
            "invalid CrowdSec collection name".into(),
        ));
    }
    let program = fixed_executable_path("cscli")
        .ok_or((ErrorCode::NotFound, "cscli executable not found".into()))?;
    let mut stdout = String::new();
    let mut stderr = String::new();
    let mut code = 0;
    let mut run = |args: &[&str]| -> Result<Option<serde_json::Value>, (ErrorCode, String)> {
        let output = run_bounded_until(config, &program, args, deadline, true)?;
        code = output.status.code().map_or(-1, |value| value);
        append_bounded_output(&mut stdout, &output.stdout);
        append_bounded_output(&mut stderr, &output.stderr);
        if !output.status.success() {
            return Ok(None);
        }
        if args.len() >= 5 && args[1] == "inspect" && args[4] == "json" {
            let parsed = serde_json::from_slice(&output.stdout).ok();
            if parsed.is_none() {
                code = 1;
            }
            return Ok(parsed);
        }
        Ok(Some(serde_json::Value::Null))
    };

    if run(&["hub", "update"])?.is_none() {
        return Ok(collection_step(collection, code, stdout, stderr));
    }
    if run(&["collections", "install", collection, "--force"])?.is_none() {
        return Ok(collection_step(collection, code, stdout, stderr));
    }
    let inspect = match run(&["collections", "inspect", collection, "-o", "json"])? {
        Some(value) => value,
        None => return Ok(collection_step(collection, code, stdout, stderr)),
    };
    for (field, command) in [
        ("collections", "collections"),
        ("parsers", "parsers"),
        ("scenarios", "scenarios"),
        ("postoverflows", "postoverflows"),
    ] {
        let Some(items) = inspect.get(field).and_then(serde_json::Value::as_array) else {
            continue;
        };
        let mut names: Vec<&str> = items.iter().filter_map(serde_json::Value::as_str).collect();
        if names.len() > MAX_CROWDSEC_DEPENDENCIES {
            return Err((
                ErrorCode::InvalidRequest,
                format!("too many CrowdSec {command} dependencies"),
            ));
        }
        names.dedup();
        for item in names {
            if !valid_crowdsec_item_name(item) {
                return Err((
                    ErrorCode::InvalidRequest,
                    format!("invalid CrowdSec {command} item name"),
                ));
            }
            let item_inspect = match run(&[command, "inspect", item, "-o", "json"])? {
                Some(value) => value,
                None => return Ok(collection_step(collection, code, stdout, stderr)),
            };
            let installed = item_inspect
                .get("installed")
                .and_then(serde_json::Value::as_bool)
                .is_some_and(|value| value);
            let tainted = item_inspect
                .get("tainted")
                .and_then(serde_json::Value::as_bool)
                .is_some_and(|value| value);
            if (!installed || tainted) && run(&[command, "install", item, "--force"])?.is_none() {
                return Ok(collection_step(collection, code, stdout, stderr));
            }
        }
    }
    if run(&["collections", "install", collection, "--force"])?.is_none() {
        return Ok(collection_step(collection, code, stdout, stderr));
    }
    let final_inspect = match run(&["collections", "inspect", collection, "-o", "json"])? {
        Some(value) => value,
        None => return Ok(collection_step(collection, code, stdout, stderr)),
    };
    if final_inspect
        .get("installed")
        .and_then(serde_json::Value::as_bool)
        != Some(true)
        || final_inspect
            .get("tainted")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
    {
        code = 1;
    }
    Ok(CommandStep {
        label: format!("Install CrowdSec collection {collection}"),
        code,
        stdout,
        stderr,
    })
}

/// Upper bound of dependencies per hub item type inspected after a collection install.
const MAX_CROWDSEC_DEPENDENCIES: usize = 64;

fn valid_crowdsec_item_name(value: &str) -> bool {
    // A leading '-' would be read by cscli as an option, not an item name.
    !value.is_empty()
        && value.len() <= 128
        && !value.starts_with('-')
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "._/:-".contains(character))
}

/// The only files the helper may write or remove under /etc/crowdsec: the exact
/// set the Deno Agent manages, with no prefix or pattern match.
const CROWDSEC_OWNED_FILES: [&str; 5] = [
    "/etc/crowdsec/parsers/s02-enrich/mnscloud-whitelist.yaml",
    "/etc/crowdsec/profiles.yaml.local",
    "/etc/crowdsec/scenarios/mnscloud-profile.yaml",
    "/etc/crowdsec/parsers/s01-parse/mnscloud-sip-edge.yaml",
    "/etc/crowdsec/acquis.d/mnscloud-profile.yaml",
];
const CROWDSEC_MAX_MANAGED_FILE_BYTES: usize = 128 * 1024;

fn valid_crowdsec_owned_path(path: &str) -> bool {
    CROWDSEC_OWNED_FILES.contains(&path)
}

fn crowdsec_file_step(label: &str, code: i32, stderr: String) -> CommandStep {
    CommandStep {
        label: label.into(),
        code,
        stdout: String::new(),
        stderr: redact_diagnostic(&stderr, None),
    }
}

fn cyber_security_crowdsec_write_owned_file(
    path: &str,
    content: &str,
) -> Result<CommandStep, (ErrorCode, String)> {
    if !valid_crowdsec_owned_path(path) {
        return Err((
            ErrorCode::InvalidRequest,
            "CrowdSec path is not allowlisted".into(),
        ));
    }
    if content.len() > CROWDSEC_MAX_MANAGED_FILE_BYTES || content.contains('\0') {
        return Err((
            ErrorCode::InvalidRequest,
            "CrowdSec file is too large or contains NUL".into(),
        ));
    }
    let target = Path::new(path);
    let parent = target
        .parent()
        .ok_or((ErrorCode::InvalidRequest, "invalid CrowdSec path".into()))?;
    let parent_fd = secure_crowdsec_parent(parent)?;
    let target_name = target
        .file_name()
        .ok_or((ErrorCode::InvalidRequest, "invalid CrowdSec path".into()))?;
    validate_crowdsec_target(&parent_fd, target_name)?;
    let temp_name = format!(
        ".mnscloud-write-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |value| value.as_nanos())
    );
    let result = (|| {
        let fd = openat(
            &parent_fd,
            temp_name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
        let mut file = File::from(fd);
        file.write_all(content.as_bytes())
            .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
        file.sync_all()
            .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
        fchown(&file, Some(Uid::from_raw(0)), Some(Gid::from_raw(0)))
            .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
        fchmod(&file, Mode::from_raw_mode(0o644))
            .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
        file.sync_all()
            .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
        renameat(&parent_fd, temp_name.as_str(), &parent_fd, target_name)
            .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
        fsync(&parent_fd).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
        Ok(crowdsec_file_step(
            "Write CrowdSec managed file",
            0,
            String::new(),
        ))
    })();
    let _ = unlinkat(&parent_fd, temp_name.as_str(), AtFlags::empty());
    result
}

fn secure_crowdsec_parent(parent: &Path) -> Result<OwnedFd, (ErrorCode, String)> {
    let mut directory = openat(
        CWD,
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
    for component in parent.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => {
                let next = match openat(
                    &directory,
                    name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
                    Mode::empty(),
                ) {
                    Ok(fd) => fd,
                    Err(Errno::NOENT) => {
                        mkdirat(&directory, name, Mode::from_raw_mode(0o755))
                            .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
                        openat(
                            &directory,
                            name,
                            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
                            Mode::empty(),
                        )
                        .map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?
                    }
                    Err(error) => return Err((ErrorCode::OperationFailed, error.to_string())),
                };
                let metadata =
                    fstat(&next).map_err(|e| (ErrorCode::OperationFailed, e.to_string()))?;
                if metadata.st_uid != 0 || (metadata.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                    return Err((
                        ErrorCode::OperationFailed,
                        "CrowdSec parent directory is not a root-owned real directory".into(),
                    ));
                }
                directory = next;
            }
            _ => {
                return Err((
                    ErrorCode::InvalidRequest,
                    "invalid CrowdSec parent path".into(),
                ));
            }
        }
    }
    Ok(directory)
}

fn validate_crowdsec_target(
    parent: &OwnedFd,
    name: &std::ffi::OsStr,
) -> Result<(), (ErrorCode, String)> {
    match statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(metadata)
            if metadata.st_uid == 0 && (metadata.st_mode & libc::S_IFMT) == libc::S_IFREG =>
        {
            Ok(())
        }
        Ok(_) => Err((
            ErrorCode::OperationFailed,
            "CrowdSec managed file is not a root-owned regular file".into(),
        )),
        Err(Errno::NOENT) => Ok(()),
        Err(error) => Err((ErrorCode::OperationFailed, error.to_string())),
    }
}

fn cyber_security_crowdsec_read_owned_file(path: &str) -> Result<CommandStep, (ErrorCode, String)> {
    if !valid_crowdsec_owned_path(path) {
        return Err((
            ErrorCode::InvalidRequest,
            "CrowdSec path is not allowlisted".into(),
        ));
    }
    let target = Path::new(path);
    let parent = target
        .parent()
        .ok_or((ErrorCode::InvalidRequest, "invalid CrowdSec path".into()))?;
    let parent_fd = secure_crowdsec_parent(parent)?;
    let name = target
        .file_name()
        .ok_or((ErrorCode::InvalidRequest, "invalid CrowdSec path".into()))?;
    validate_crowdsec_target(&parent_fd, name)?;
    let fd = match openat(
        &parent_fd,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => {
            return Ok(CommandStep {
                label: "Read CrowdSec managed file".into(),
                code: 1,
                stdout: String::new(),
                stderr: String::new(),
            })
        }
        Err(error) => return Err((ErrorCode::OperationFailed, error.to_string())),
    };
    let mut file = File::from(fd);
    let mut content = String::new();
    file.read_to_string(&mut content)
        .map_err(|error| (ErrorCode::OperationFailed, error.to_string()))?;
    Ok(CommandStep {
        label: "Read CrowdSec managed file".into(),
        code: 0,
        stdout: content,
        stderr: String::new(),
    })
}

fn cyber_security_crowdsec_remove_owned_file(
    path: &str,
) -> Result<CommandStep, (ErrorCode, String)> {
    if !valid_crowdsec_owned_path(path) {
        return Err((
            ErrorCode::InvalidRequest,
            "CrowdSec path is not allowlisted".into(),
        ));
    }
    let target = Path::new(path);
    let parent = target
        .parent()
        .ok_or((ErrorCode::InvalidRequest, "invalid CrowdSec path".into()))?;
    let parent_fd = secure_crowdsec_parent(parent)?;
    let name = target
        .file_name()
        .ok_or((ErrorCode::InvalidRequest, "invalid CrowdSec path".into()))?;
    validate_crowdsec_target(&parent_fd, name)?;
    match unlinkat(&parent_fd, name, AtFlags::empty()) {
        Ok(()) => Ok(crowdsec_file_step(
            "Remove CrowdSec managed file",
            0,
            String::new(),
        )),
        Err(Errno::NOENT) => Ok(crowdsec_file_step(
            "Remove CrowdSec managed file",
            0,
            String::new(),
        )),
        Err(error) => Err((ErrorCode::OperationFailed, error.to_string())),
    }
}

#[cfg(test)]
fn valid_crowdsec_network(value: &str, cidr: bool) -> bool {
    normalize_crowdsec_network(value, cidr).is_some()
}

fn normalize_crowdsec_network(value: &str, cidr: bool) -> Option<String> {
    let value = value.trim();
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || matches!(byte, b':' | b'.' | b'/'))
    {
        return None;
    }
    let mut parts = value.split('/');
    let address = parts.next()?;
    let prefix = parts.next();
    if parts.next().is_some() {
        return None;
    }
    let ipv4 = valid_crowdsec_ipv4(address);
    let ipv6 = !ipv4
        && address.contains(':')
        && address.matches("::").count() <= 1
        && address.split(':').all(|group| {
            group.is_empty()
                || (group.len() <= 4 && group.bytes().all(|byte| byte.is_ascii_hexdigit()))
        });
    if !ipv4 && !ipv6 {
        return None;
    }
    match prefix {
        None if !cidr => Some(address.to_ascii_lowercase()),
        Some(prefix) => {
            if !cidr
                || prefix.is_empty()
                || prefix.len() > 3
                || !prefix.bytes().all(|byte| byte.is_ascii_digit())
            {
                return None;
            }
            let number = prefix.parse::<u16>().ok()?;
            (number <= if ipv4 { 32 } else { 128 })
                .then(|| format!("{}/{}", address.to_ascii_lowercase(), number))
        }
        _ => None,
    }
}

fn valid_crowdsec_ipv4(value: &str) -> bool {
    let parts: Vec<_> = value.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 3
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && part.parse::<u16>().is_ok_and(|number| number <= 255)
                && (part.len() == 1 || !part.starts_with('0'))
        })
}

fn valid_crowdsec_duration(value: &str) -> bool {
    let suffix = value.chars().last();
    let digits = value.strip_suffix(suffix.unwrap_or('\0')).unwrap_or("");
    !value.is_empty()
        && value.len() <= 16
        && digits.parse::<u64>().is_ok()
        && matches!(suffix, Some('s' | 'm' | 'h'))
        && !value.starts_with('0')
}

fn crowdsec_cscli_retry(
    config: &HelperConfig,
    args: &[String],
    deadline: Instant,
) -> Result<std::process::Output, (ErrorCode, String)> {
    let program = fixed_executable_path("cscli")
        .ok_or((ErrorCode::NotFound, "cscli executable not found".into()))?;
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let delays = [1_u64, 2, 3, 4, 5, 5, 5, 5];
    let mut output = run_bounded_until(config, &program, &refs, deadline, true)?;
    for delay in delays {
        if output.status.success() {
            break;
        }
        if Instant::now() + Duration::from_secs(delay) >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_secs(delay));
        output = run_bounded_until(config, &program, &refs, deadline, true)?;
    }
    Ok(output)
}

fn cyber_security_crowdsec_decisions_list(
    config: &HelperConfig,
    deadline: Instant,
) -> Result<CommandStep, (ErrorCode, String)> {
    let output = crowdsec_cscli_retry(
        config,
        &[
            "decisions".into(),
            "list".into(),
            "-o".into(),
            "json".into(),
        ],
        deadline,
    )?;
    Ok(command_step("List CrowdSec decisions", output))
}

fn cyber_security_crowdsec_decision_add(
    config: &HelperConfig,
    value: &str,
    cidr: bool,
    duration: &str,
    reason: &str,
    deadline: Instant,
) -> Result<CommandStep, (ErrorCode, String)> {
    let Some(value) = normalize_crowdsec_network(value, cidr) else {
        return Err((
            ErrorCode::InvalidRequest,
            "invalid CrowdSec decision".into(),
        ));
    };
    if !valid_crowdsec_duration(duration) || reason != "mnscloud-list" {
        return Err((
            ErrorCode::InvalidRequest,
            "invalid CrowdSec decision".into(),
        ));
    }
    let kind = if cidr { "--range" } else { "--ip" };
    let args = vec![
        "decisions".into(),
        "add".into(),
        kind.into(),
        value,
        "--duration".into(),
        duration.into(),
        "--type".into(),
        "ban".into(),
        "--reason".into(),
        reason.into(),
    ];
    let output = crowdsec_cscli_retry(config, &args, deadline)?;
    Ok(command_step("Add CrowdSec decision", output))
}

fn cyber_security_crowdsec_decision_delete(
    config: &HelperConfig,
    id: u64,
    deadline: Instant,
) -> Result<CommandStep, (ErrorCode, String)> {
    if id == 0 || id > i64::MAX as u64 {
        return Err((
            ErrorCode::InvalidRequest,
            "invalid CrowdSec decision id".into(),
        ));
    }
    let args = vec![
        "decisions".into(),
        "delete".into(),
        "--id".into(),
        id.to_string(),
    ];
    let output = crowdsec_cscli_retry(config, &args, deadline)?;
    Ok(command_step("Delete CrowdSec decision", output))
}

fn cyber_security_crowdsec_systemd_reload_restart(
    config: &HelperConfig,
    unit: &str,
    deadline: Instant,
) -> Result<CommandStep, (ErrorCode, String)> {
    if unit != "crowdsec.service" {
        return Err((
            ErrorCode::InvalidUnit,
            "only crowdsec.service may be reloaded".into(),
        ));
    }
    let reload = run_bounded_until(
        config,
        &config.systemctl_path,
        &["reload", "--", unit],
        deadline,
        false,
    )?;
    if reload.status.success() {
        return Ok(command_step("Reload CrowdSec", reload));
    }
    let restart = run_bounded_until(
        config,
        &config.systemctl_path,
        &["restart", "--", unit],
        deadline,
        false,
    )?;
    Ok(command_step("Reload CrowdSec", restart))
}

fn append_bounded_output(target: &mut String, bytes: &[u8]) {
    target.push_str(&truncate_output(bytes));
    if target.len() > MAX_OUTPUT_BYTES {
        let boundary = target
            .char_indices()
            .take_while(|(index, _)| *index <= MAX_OUTPUT_BYTES)
            .last()
            .map_or(0, |(index, _)| index);
        target.truncate(boundary);
    }
}

fn collection_step(collection: &str, code: i32, stdout: String, stderr: String) -> CommandStep {
    CommandStep {
        label: format!("Install CrowdSec collection {collection}"),
        code,
        stdout,
        stderr,
    }
}

fn updater_restart_failure(
    update_succeeded: bool,
    restart_succeeded: bool,
) -> Option<(ErrorCode, String)> {
    (update_succeeded && !restart_succeeded).then_some((
        ErrorCode::OperationFailed,
        "ClamAV signature update succeeded, but the updater service could not be restarted".into(),
    ))
}

fn active_unit(config: &HelperConfig, unit: &str) -> bool {
    run_bounded(config, &config.systemctl_path, &["is-active", unit])
        .map(|output| output.status.success())
        .unwrap_or(false)
}

fn quick_scan_program(config: &HelperConfig) -> Result<PathBuf, (ErrorCode, String)> {
    let daemon = ["clamav-daemon", "clamd@scan", "clamd"]
        .iter()
        .any(|unit| active_unit(config, unit));
    if daemon {
        fixed_executable_path("clamdscan").ok_or((
            ErrorCode::OperationFailed,
            "clamdscan executable not found".into(),
        ))
    } else {
        fixed_executable_path("clamscan").ok_or((
            ErrorCode::OperationFailed,
            "clamscan executable not found".into(),
        ))
    }
}

fn antivirus_install_arguments(backend: &str) -> Result<Vec<String>, (ErrorCode, String)> {
    match backend {
        "dpkg" => Ok([
            "-q",
            "-y",
            "--no-install-recommends",
            "install",
            "clamav",
            "clamav-freshclam",
        ]
        .into_iter()
        .map(str::to_string)
        .collect()),
        "rpm" => Ok(["-y", "install", "clamav", "clamav-update"]
            .into_iter()
            .map(str::to_string)
            .collect()),
        "apk" => Ok(["add", "clamav-scanner", "freshclam"]
            .into_iter()
            .map(str::to_string)
            .collect()),
        _ => Err((
            ErrorCode::InvalidRequest,
            "unsupported package manager".into(),
        )),
    }
}

fn clam_low_priority(program: PathBuf, args: Vec<String>) -> (PathBuf, Vec<String>) {
    let Some(nice) = fixed_executable_path("nice") else {
        return (program, args);
    };
    let Some(ionice) = fixed_executable_path("ionice") else {
        return (
            nice,
            [
                vec![
                    "-n".into(),
                    "19".into(),
                    program.to_string_lossy().into_owned(),
                ],
                args,
            ]
            .concat(),
        );
    };
    (
        nice,
        [
            vec![
                "-n".into(),
                "19".into(),
                ionice.to_string_lossy().into_owned(),
                "-c".into(),
                "3".into(),
                program.to_string_lossy().into_owned(),
            ],
            args,
        ]
        .concat(),
    )
}

fn cyber_security_operation(
    config: &HelperConfig,
    action: CyberSecurityAction,
    backend: &str,
    scope: CyberSecurityScope,
    packages: &[String],
    deadline: Instant,
) -> Result<CommandStep, (ErrorCode, String)> {
    if !matches!(backend, "dpkg" | "rpm" | "apk") {
        return Err((
            ErrorCode::InvalidRequest,
            "unsupported package manager".into(),
        ));
    }
    if packages
        .iter()
        .any(|package| !validate_package_name(package))
    {
        return Err((
            ErrorCode::InvalidRequest,
            "package names are not allowlisted".into(),
        ));
    }
    if action == CyberSecurityAction::Upgrade {
        return cyber_security_upgrade(config, backend, scope, packages, deadline);
    }
    let (program, args) = cyber_security_argv(config, action, backend, scope, packages)?;
    let output = run_bounded_until(config, &program, &args, deadline, true)?;
    Ok(CommandStep {
        label: format!("cyber-{action:?}").to_ascii_lowercase(),
        code: output.status.code().unwrap_or(-1),
        stdout: tail_output(&output.stdout),
        stderr: tail_output(&output.stderr),
    })
}

fn cyber_security_upgrade(
    config: &HelperConfig,
    backend: &str,
    scope: CyberSecurityScope,
    packages: &[String],
    deadline: Instant,
) -> Result<CommandStep, (ErrorCode, String)> {
    if packages.is_empty() {
        return Err((ErrorCode::InvalidRequest, "no packages to update".into()));
    }
    let (program, args): (PathBuf, Vec<String>) = if backend == "dpkg" {
        let mut args: Vec<String> = vec![
            "-o".into(),
            "DPkg::Lock::Timeout=300".into(),
            "-q".into(),
            "-y".into(),
            "-o".into(),
            "Dpkg::Options::=--force-confdef".into(),
            "-o".into(),
            "Dpkg::Options::=--force-confold".into(),
            "install".into(),
            "--only-upgrade".into(),
            "--".into(),
        ];
        args.extend(packages.iter().cloned());
        (config.apt_get_path.clone(), args)
    } else if backend == "rpm" {
        let program = if config.dnf_path.is_file() {
            config.dnf_path.clone()
        } else {
            config.yum_path.clone()
        };
        let mut args: Vec<String> = vec![
            "-y".into(),
            "-q".into(),
            "--refresh".into(),
            "upgrade".into(),
            "--".into(),
        ];
        args.extend(packages.iter().cloned());
        (program, args)
    } else if backend == "apk" {
        let mut args: Vec<String> = vec!["upgrade".into(), "-q".into(), "--".into()];
        args.extend(packages.iter().cloned());
        (
            fixed_executable_path("apk").unwrap_or_else(|| PathBuf::from("apk")),
            args,
        )
    } else {
        return Err((
            ErrorCode::InvalidRequest,
            "unsupported package manager".into(),
        ));
    };
    let mut prefix_stdout = Vec::new();
    let mut prefix_stderr = Vec::new();
    if backend == "dpkg" || backend == "apk" {
        let refresh_program = if backend == "dpkg" {
            config.apt_get_path.clone()
        } else {
            fixed_executable_path("apk").unwrap_or_else(|| PathBuf::from("apk"))
        };
        let refresh_args: Vec<String> = if backend == "dpkg" {
            vec![
                "-o".into(),
                "DPkg::Lock::Timeout=300".into(),
                "-q".into(),
                "update".into(),
            ]
        } else {
            vec!["update".into(), "-q".into()]
        };
        let (refresh_program, refresh_args) = low_priority_command(refresh_program, refresh_args);
        let prefix = run_bounded_until(config, &refresh_program, &refresh_args, deadline, true)?;
        let prefix_code = prefix.status.code().unwrap_or(-1);
        let prefix_success = prefix.status.success();
        prefix_stdout = prefix.stdout;
        prefix_stderr = prefix.stderr;
        if !prefix_success {
            return Ok(CommandStep {
                label: "cyber-refresh".into(),
                code: prefix_code,
                stdout: tail_output(&prefix_stdout),
                stderr: tail_output(&prefix_stderr),
            });
        }
    }
    let (program, args) = low_priority_command(program, args);
    let output = run_bounded_until(config, &program, &args, deadline, true)?;
    let _ = scope;
    let mut stdout = prefix_stdout;
    stdout.extend(output.stdout);
    let mut stderr = prefix_stderr;
    stderr.extend(output.stderr);
    Ok(CommandStep {
        label: "cyber-upgrade".into(),
        code: output.status.code().unwrap_or(-1),
        stdout: tail_output(&stdout),
        stderr: tail_output(&stderr),
    })
}

fn low_priority_command(program: PathBuf, args: Vec<String>) -> (PathBuf, Vec<String>) {
    let Some(nice) = fixed_executable_path("nice") else {
        return (program, args);
    };
    let mut wrapped = vec!["-n".into(), "10".into()];
    if let Some(ionice) = fixed_executable_path("ionice") {
        wrapped.extend([
            ionice.to_string_lossy().into_owned(),
            "-c2".into(),
            "-n7".into(),
        ]);
    }
    wrapped.push(program.to_string_lossy().into_owned());
    wrapped.extend(args);
    (nice, wrapped)
}

fn fixed_executable_path(name: &str) -> Option<PathBuf> {
    [
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ]
    .iter()
    .map(|directory| Path::new(directory).join(name))
    .find(|path| {
        path.metadata().ok().is_some_and(|metadata| {
            metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
        })
    })
}

fn valid_configured_executable(path: &Path) -> bool {
    path.is_absolute()
        && !path
            .components()
            .any(|component| component == Component::ParentDir)
        && path.symlink_metadata().ok().is_some_and(|metadata| {
            metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
        })
}

fn validated_configured_path(path: &Path) -> Result<PathBuf, (ErrorCode, String)> {
    if valid_configured_executable(path) {
        Ok(path.to_path_buf())
    } else {
        Err((
            ErrorCode::InvalidRequest,
            "configured executable path is invalid".into(),
        ))
    }
}

fn cyber_security_argv(
    config: &HelperConfig,
    action: CyberSecurityAction,
    backend: &str,
    scope: CyberSecurityScope,
    packages: &[String],
) -> Result<(PathBuf, Vec<String>), (ErrorCode, String)> {
    let mut args = Vec::new();
    let program = match action {
        CyberSecurityAction::FreeDisk => {
            args = vec!["-Pk".into(), "--".into(), "/var".into(), "/".into()];
            fixed_executable_path("df").unwrap_or_else(|| PathBuf::from("df"))
        }
        CyberSecurityAction::Audit => {
            fixed_executable_path("dpkg").unwrap_or_else(|| PathBuf::from("dpkg"))
        }
        CyberSecurityAction::ConfigureRecover => {
            args = vec![
                "--force-confdef".into(),
                "--force-confold".into(),
                "--configure".into(),
                "-a".into(),
            ];
            fixed_executable_path("dpkg").unwrap_or_else(|| PathBuf::from("dpkg"))
        }
        CyberSecurityAction::ScheduleReboot => {
            args = vec![
                "-r".into(),
                "+2".into(),
                "MNSCloud: reboot after security updates".into(),
            ];
            fixed_executable_path("shutdown").unwrap_or_else(|| PathBuf::from("shutdown"))
        }
        CyberSecurityAction::Versions => {
            if backend == "dpkg" {
                args = vec![
                    "-W".into(),
                    "-f=${Package}\\t${Version}\\n".into(),
                    "--".into(),
                ];
                args.extend(packages.iter().cloned());
                config.dpkg_query_path.clone()
            } else if backend == "rpm" {
                args = vec![
                    "-q".into(),
                    "--qf".into(),
                    "%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n".into(),
                    "--".into(),
                ];
                args.extend(packages.iter().cloned());
                config.rpm_path.clone()
            } else {
                args = vec!["info".into(), "-v".into(), "--".into()];
                args.extend(packages.iter().cloned());
                fixed_executable_path("apk").unwrap_or_else(|| PathBuf::from("apk"))
            }
        }
        CyberSecurityAction::Simulate => {
            if packages.is_empty() {
                return Err((ErrorCode::InvalidRequest, "no packages to simulate".into()));
            }
            if backend == "dpkg" {
                args = vec![
                    "-s".into(),
                    "-q".into(),
                    "-o".into(),
                    "Debug::NoLocking=1".into(),
                    "-o".into(),
                    "Dir::Cache::pkgcache=".into(),
                    "-o".into(),
                    "Dir::Cache::srcpkgcache=".into(),
                    "install".into(),
                    "--only-upgrade".into(),
                    "--".into(),
                ];
                args.extend(packages.iter().cloned());
                config.apt_get_path.clone()
            } else if backend == "rpm" {
                args = vec![
                    "--assumeno".into(),
                    "-C".into(),
                    "--setopt=color=never".into(),
                    "upgrade".into(),
                    "--".into(),
                ];
                args.extend(packages.iter().cloned());
                if config.dnf_path.is_file() {
                    config.dnf_path.clone()
                } else {
                    config.yum_path.clone()
                }
            } else {
                args = vec!["upgrade".into(), "-s".into(), "--".into()];
                args.extend(packages.iter().cloned());
                fixed_executable_path("apk").unwrap_or_else(|| PathBuf::from("apk"))
            }
        }
        CyberSecurityAction::Upgrade => {
            return Err((
                ErrorCode::InvalidRequest,
                "upgrade uses the package operation".into(),
            ));
        }
    };
    if matches!(
        action,
        CyberSecurityAction::Audit | CyberSecurityAction::ConfigureRecover
    ) && backend != "dpkg"
    {
        return Err((
            ErrorCode::InvalidRequest,
            "dpkg recovery is only valid for dpkg".into(),
        ));
    }
    if matches!(action, CyberSecurityAction::Upgrade) {
        return Err((
            ErrorCode::InvalidRequest,
            "invalid upgrade arguments".into(),
        ));
    }
    let _ = scope;
    Ok((program, args))
}

fn tail_output(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes).replace('\r', "");
    let text = text.trim();
    text.chars()
        .rev()
        .take(1_800)
        .collect::<String>()
        .chars()
        .rev()
        .collect()
}

fn truncate_output(bytes: &[u8]) -> String {
    let mut output =
        String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_OUTPUT_BYTES)]).into_owned();
    if output.len() > MAX_OUTPUT_BYTES {
        let boundary = (0..=MAX_OUTPUT_BYTES)
            .rev()
            .find(|index| output.is_char_boundary(*index))
            .expect("zero is a char boundary");
        output.truncate(boundary);
    }
    output
}

fn run_bounded(
    config: &HelperConfig,
    program: &Path,
    args: &[impl AsRef<std::ffi::OsStr>],
) -> Result<std::process::Output, (ErrorCode, String)> {
    run_bounded_until(
        config,
        program,
        args,
        Instant::now() + config.operation_timeout,
        false,
    )
}

#[cfg(test)]
fn run_package_bounded(
    config: &HelperConfig,
    program: &Path,
    args: &[impl AsRef<std::ffi::OsStr>],
) -> Result<std::process::Output, (ErrorCode, String)> {
    run_bounded_until(
        config,
        program,
        args,
        Instant::now() + config.operation_timeout,
        true,
    )
}

const ETXTBSY: i32 = 26;

fn run_bounded_until(
    config: &HelperConfig,
    program: &Path,
    args: &[impl AsRef<std::ffi::OsStr>],
    deadline: Instant,
    package_environment: bool,
) -> Result<std::process::Output, (ErrorCode, String)> {
    run_bounded_until_in_dir(config, program, args, deadline, package_environment, None)
}

fn run_bounded_until_in_dir(
    config: &HelperConfig,
    program: &Path,
    args: &[impl AsRef<std::ffi::OsStr>],
    deadline: Instant,
    package_environment: bool,
    current_dir: Option<&str>,
) -> Result<std::process::Output, (ErrorCode, String)> {
    run_bounded_until_in_dir_with_env_inner(
        config,
        program,
        args,
        deadline,
        package_environment,
        current_dir,
        &[],
        None,
    )
}

fn run_bounded_until_in_dir_with_stdin(
    config: &HelperConfig,
    program: &Path,
    args: &[impl AsRef<std::ffi::OsStr>],
    deadline: Instant,
    current_dir: Option<&str>,
    input: &[u8],
) -> Result<std::process::Output, (ErrorCode, String)> {
    run_bounded_until_in_dir_with_env_inner(
        config,
        program,
        args,
        deadline,
        false,
        current_dir,
        &[],
        Some(input),
    )
}

fn run_bounded_until_in_dir_with_env(
    _config: &HelperConfig,
    program: &Path,
    args: &[impl AsRef<std::ffi::OsStr>],
    deadline: Instant,
    package_environment: bool,
    current_dir: Option<&str>,
    environment: &[(&str, &str)],
) -> Result<std::process::Output, (ErrorCode, String)> {
    run_bounded_until_in_dir_with_env_inner(
        _config,
        program,
        args,
        deadline,
        package_environment,
        current_dir,
        environment,
        None,
    )
}

#[allow(clippy::too_many_arguments)] // internal runner shared by the typed wrappers above
fn run_bounded_until_in_dir_with_env_inner(
    _config: &HelperConfig,
    program: &Path,
    args: &[impl AsRef<std::ffi::OsStr>],
    deadline: Instant,
    package_environment: bool,
    current_dir: Option<&str>,
    environment: &[(&str, &str)],
    stdin: Option<&[u8]>,
) -> Result<std::process::Output, (ErrorCode, String)> {
    if stdin.is_some_and(|input| input.len() > MAX_ADAPTER_INPUT_BYTES) {
        return Err((
            ErrorCode::InvalidRequest,
            "adapter input exceeds the size limit".into(),
        ));
    }
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .envs(environment.iter().copied())
        .current_dir(current_dir.unwrap_or("/"))
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .env("NEEDRESTART_MODE", "a")
        .env(
            "DEBIAN_FRONTEND",
            if package_environment {
                "noninteractive"
            } else {
                ""
            },
        )
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("HOME", GIT_HOME)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin.is_some() {
        command.stdin(Stdio::piped());
    }
    command.process_group(0);
    // ETXTBSY ("Text file busy") is transient: another thread may have forked
    // while the executable was still open for writing (e.g. a package manager
    // replacing it). Retry a few times within the operation deadline.
    let mut attempts = 0;
    let mut child = loop {
        match command.spawn() {
            Ok(child) => break child,
            Err(error)
                if error.raw_os_error() == Some(ETXTBSY)
                    && attempts < 5
                    && Instant::now() + Duration::from_millis(20) < deadline =>
            {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => return Err((ErrorCode::OperationFailed, error.to_string())),
        }
    };
    let pid = child.id();
    if let Some(input) = stdin {
        let Some(mut writer) = child.stdin.take() else {
            terminate_process_group(&mut child, pid);
            return Err((
                ErrorCode::OperationFailed,
                "child stdin was not piped".into(),
            ));
        };
        // Do not write synchronously: a child may fill stdout/stderr before it reads stdin.
        // The main thread continues draining both output pipes and enforcing `deadline`.
        let input = input.to_vec();
        std::thread::spawn(move || {
            let _ = writer.write_all(&input);
        });
    }
    let Some(stdout) = child.stdout.take() else {
        terminate_process_group(&mut child, pid);
        return Err((
            ErrorCode::OperationFailed,
            "child stdout was not piped".into(),
        ));
    };
    let Some(stderr) = child.stderr.take() else {
        terminate_process_group(&mut child, pid);
        return Err((
            ErrorCode::OperationFailed,
            "child stderr was not piped".into(),
        ));
    };
    if let Err(error) = set_nonblocking(&stdout).and_then(|_| set_nonblocking(&stderr)) {
        terminate_process_group(&mut child, pid);
        return Err((ErrorCode::OperationFailed, error.to_string()));
    }
    let mut stdout = Some(stdout);
    let mut stderr = Some(stderr);
    let mut stdout_output = Vec::with_capacity(MAX_OUTPUT_BYTES);
    let mut stderr_output = Vec::with_capacity(MAX_OUTPUT_BYTES);
    let mut status = None;
    loop {
        if Instant::now() >= deadline {
            terminate_process_group(&mut child, pid);
            drop(stdout);
            drop(stderr);
            return Err((ErrorCode::Timeout, "command timed out".into()));
        }
        if status.is_none() {
            match reap_leader_after_group_kill(&mut child, pid) {
                Ok(Some(child_status)) => {
                    status = Some(child_status);
                }
                Ok(None) => {}
                Err(error) => {
                    terminate_process_group(&mut child, pid);
                    return Err((ErrorCode::OperationFailed, error.to_string()));
                }
            }
        }
        if let (Some(status), None, None) = (status, &stdout, &stderr) {
            return Ok(std::process::Output {
                status,
                stdout: stdout_output,
                stderr: stderr_output,
            });
        }

        // Wake up regularly so a leader that exits while descendants still hold the pipes is
        // noticed (and its group killed) long before the deadline.
        let wait = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(20));
        let timeout = PollTimeout::try_from(wait).unwrap_or(PollTimeout::MAX);
        let mut pollfds = Vec::with_capacity(2);
        if let Some(reader) = stdout.as_ref() {
            pollfds.push(PollFd::new(reader.as_fd(), PollFlags::POLLIN));
        }
        if let Some(reader) = stderr.as_ref() {
            pollfds.push(PollFd::new(reader.as_fd(), PollFlags::POLLIN));
        }
        if let Err(error) = poll(&mut pollfds, timeout) {
            if error == nix::errno::Errno::EINTR {
                continue;
            }
            terminate_process_group(&mut child, pid);
            return Err((ErrorCode::OperationFailed, error.to_string()));
        }
        let mut ready_stdout = false;
        let mut ready_stderr = false;
        match (stdout.is_some(), stderr.is_some()) {
            (true, true) => {
                ready_stdout = pollfds[0].revents().is_some_and(|events| {
                    events.intersects(
                        PollFlags::POLLIN
                            | PollFlags::POLLHUP
                            | PollFlags::POLLERR
                            | PollFlags::POLLNVAL,
                    )
                });
                ready_stderr = pollfds[1].revents().is_some_and(|events| {
                    events.intersects(
                        PollFlags::POLLIN
                            | PollFlags::POLLHUP
                            | PollFlags::POLLERR
                            | PollFlags::POLLNVAL,
                    )
                });
            }
            (true, false) => {
                ready_stdout = pollfds[0].revents().is_some_and(|events| {
                    events.intersects(
                        PollFlags::POLLIN
                            | PollFlags::POLLHUP
                            | PollFlags::POLLERR
                            | PollFlags::POLLNVAL,
                    )
                });
            }
            (false, true) => {
                ready_stderr = pollfds[0].revents().is_some_and(|events| {
                    events.intersects(
                        PollFlags::POLLIN
                            | PollFlags::POLLHUP
                            | PollFlags::POLLERR
                            | PollFlags::POLLNVAL,
                    )
                });
            }
            (false, false) => {}
        }
        drop(pollfds);
        if ready_stdout {
            if let Some(reader) = stdout.as_mut() {
                match capture_available(reader, &mut stdout_output, deadline) {
                    Ok(Some(true)) => stdout = None,
                    Ok(Some(false)) => {}
                    Ok(None) => {
                        terminate_process_group(&mut child, pid);
                        drop(stdout);
                        drop(stderr);
                        return Err((ErrorCode::Timeout, "command timed out".into()));
                    }
                    Err(error) => {
                        terminate_process_group(&mut child, pid);
                        return Err((ErrorCode::OperationFailed, error.to_string()));
                    }
                }
            }
        }
        if ready_stderr {
            if let Some(reader) = stderr.as_mut() {
                match capture_available(reader, &mut stderr_output, deadline) {
                    Ok(Some(true)) => stderr = None,
                    Ok(Some(false)) => {}
                    Ok(None) => {
                        terminate_process_group(&mut child, pid);
                        drop(stdout);
                        drop(stderr);
                        return Err((ErrorCode::Timeout, "command timed out".into()));
                    }
                    Err(error) => {
                        terminate_process_group(&mut child, pid);
                        return Err((ErrorCode::OperationFailed, error.to_string()));
                    }
                }
            }
        }
    }
}

fn set_nonblocking(reader: &impl std::os::fd::AsFd) -> nix::Result<()> {
    fcntl(reader, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).map(|_| ())
}

/// Checks whether the group leader exited without reaping it (`WNOWAIT`), so its PID, which is
/// also the process group id, stays reserved while the whole group is killed. Only then is the
/// leader reaped. Descendants must not survive the leader, even when it exits normally, and a
/// reused PID can never be signalled by mistake.
pub(crate) fn reap_leader_after_group_kill(
    child: &mut std::process::Child,
    pid: u32,
) -> io::Result<Option<std::process::ExitStatus>> {
    use nix::sys::wait::{waitid, Id, WaitPidFlag, WaitStatus};
    let flags = WaitPidFlag::WEXITED | WaitPidFlag::WNOHANG | WaitPidFlag::WNOWAIT;
    match waitid(Id::Pid(Pid::from_raw(pid as i32)), flags) {
        Ok(WaitStatus::StillAlive) => Ok(None),
        Ok(_) => {
            kill_process_group(pid);
            child.wait().map(Some)
        }
        Err(error) => Err(io::Error::from(error)),
    }
}

fn kill_process_group(pid: u32) {
    let _ = killpg(Pid::from_raw(pid as i32), Signal::SIGKILL);
}

fn terminate_process_group(child: &mut std::process::Child, pid: u32) {
    kill_process_group(pid);
    let _ = child.wait();
}

fn capture_available(
    reader: &mut impl Read,
    retained: &mut Vec<u8>,
    deadline: Instant,
) -> io::Result<Option<bool>> {
    let mut buffer = [0u8; 8192];
    loop {
        if Instant::now() >= deadline {
            return Ok(None);
        }
        let count = match reader.read(&mut buffer) {
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(Some(false)),
            Err(error) => return Err(error),
        };
        if count == 0 {
            return Ok(Some(true));
        }
        let remaining = MAX_OUTPUT_BYTES.saturating_sub(retained.len());
        retained.extend_from_slice(&buffer[..count.min(remaining)]);
    }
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

    #[test]
    fn typed_operations_round_trip_through_helper_protocol() {
        let request = Request {
            operation: Operation::Package {
                action: PackageAction::Check,
                packages: vec!["curl".into()],
            },
        };
        let decoded: Request =
            decode_frame(&encode_request(&request).unwrap(), MAX_REQUEST_BYTES).unwrap();
        assert_eq!(decoded, request);
        let response = Response::ok(ResultValue::Service(ServiceResult {
            unit: "crowdsec.service".into(),
            action: ServiceAction::Status,
            status: UnitStatus {
                active_state: "active".into(),
                sub_state: "running".into(),
                main_pid: 42,
            },
        }));
        let decoded: Response =
            decode_frame(&encode_response(&response).unwrap(), MAX_RESPONSE_BYTES).unwrap();
        assert_eq!(decoded, response);
    }

    #[test]
    fn service_and_package_inputs_are_strict_and_argv_is_fixed() {
        assert!(validate_unit("crowdsec-firewall-bouncer.service").is_ok());
        assert!(validate_unit("ssh.service").is_err());
        assert!(validate_unit("-evil.service").is_err());
        assert!(validate_unit("bad.service; reboot").is_err());
        assert!(validate_unit("bad.service/../x").is_err());
        assert!(validate_package_name("crowdsec"));
        assert!(!validate_package_name("--download-only"));
        assert!(!validate_package_name("-o"));
        assert!(!validate_package_name("curl;touch /tmp/pwned"));
        assert_eq!(
            service_argv(ServiceAction::EnableNow, "nftables.service"),
            vec![
                String::from("enable"),
                String::from("--now"),
                String::from("--"),
                String::from("nftables.service")
            ]
        );
        assert_eq!(
            package_install_argv("debian", &["curl".into(), "jq".into()]),
            Some(vec![
                String::from("install"),
                String::from("-y"),
                String::from("--no-install-recommends"),
                String::from("--"),
                String::from("curl"),
                String::from("jq")
            ])
        );
        assert_eq!(
            package_install_argv("rhel", &["curl".into()]),
            Some(vec![
                String::from("install"),
                String::from("-y"),
                String::from("--"),
                String::from("curl")
            ])
        );
        assert!(package_install_argv("rhel", &["curl && id".into()]).is_none());
    }

    #[test]
    fn cyber_package_sets_are_closed_and_family_specific() {
        assert_eq!(
            fixed_package_names(RepoFamily::Debian, FixedPackageSet::DebianBase),
            Some(&["ca-certificates", "curl", "gnupg", "jq", "nftables"][..])
        );
        assert_eq!(
            fixed_package_names(RepoFamily::Rhel, FixedPackageSet::RhelSecurity),
            Some(&["crowdsec", "crowdsec-firewall-bouncer-iptables", "nftables"][..])
        );
        assert_eq!(
            fixed_package_names(RepoFamily::Debian, FixedPackageSet::RhelBase),
            None
        );
    }

    #[test]
    fn every_downloaded_crowdsec_key_requires_a_pinned_fingerprint() {
        assert!(is_pinned_crowdsec_fingerprint(
            "6A89E3C2303A901A889971D3376ED5326E93CD0C"
        ));
        assert!(!is_pinned_crowdsec_fingerprint(
            "0000000000000000000000000000000000000000"
        ));
    }

    #[test]
    fn command_output_is_bounded() {
        let output = truncate_output(&vec![b'x'; MAX_OUTPUT_BYTES + 37]);
        assert_eq!(output.len(), MAX_OUTPUT_BYTES);
    }

    #[test]
    fn response_encoding_accounts_for_lossy_utf8_and_json_escaping() {
        let worst_case = String::from_utf8_lossy(
            &[0xff, b'"', b'\n', b'\r', b'\t', 0xff]
                .into_iter()
                .cycle()
                .take(MAX_OUTPUT_BYTES)
                .collect::<Vec<_>>(),
        )
        .into_owned();
        let response = Response::ok(ResultValue::Packages(PackageResult {
            family: worst_case.clone(),
            action: PackageAction::Install,
            packages: vec![worst_case.clone()],
            installed: [(worst_case.clone(), true)].into_iter().collect(),
            steps: vec![CommandStep {
                label: worst_case.clone(),
                code: 0,
                stdout: worst_case.clone(),
                stderr: worst_case,
            }],
        }));
        let frame = encode_response(&response).expect("bounded response must encode");
        assert!(frame.len() <= MAX_RESPONSE_BYTES + 4);
    }

    #[test]
    fn bounded_command_drains_both_streams_and_keeps_first_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let script = temp.path().join("large-output.sh");
        fs::write(
            &script,
            "#!/bin/sh\nhead -c 400000 /dev/zero | tr '\\000' x &\nhead -c 400000 /dev/zero | tr '\\000' y >&2\nwait\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let mut config = test_config(temp.path());
        config.operation_timeout = Duration::from_secs(10);
        let output = run_bounded(&config, Path::new("/bin/sh"), &[script.as_os_str()]).unwrap();
        assert_eq!(output.stdout.len(), MAX_OUTPUT_BYTES);
        assert_eq!(output.stderr.len(), MAX_OUTPUT_BYTES);
        assert!(output.stdout.iter().all(|byte| *byte == b'x'));
        assert!(output.stderr.iter().all(|byte| *byte == b'y'));
    }

    #[test]
    fn bounded_command_writes_stdin_while_draining_output() {
        let temp = tempfile::tempdir().unwrap();
        let script = temp.path().join("stdin-after-output.sh");
        fs::write(
            &script,
            "#!/bin/sh\nhead -c 200000 /dev/zero | tr '\\000' x\ncat >/dev/null\nprintf ok\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let input = vec![b'z'; 64 * 1024];
        let output = run_bounded_until_in_dir_with_stdin(
            &test_config(temp.path()),
            Path::new("/bin/sh"),
            &[script.as_os_str()],
            Instant::now() + Duration::from_secs(5),
            Some("/"),
            &input,
        )
        .unwrap();
        assert_eq!(output.stdout.last(), Some(&b'k'));
    }

    #[test]
    fn adapter_result_rejects_untyped_or_unexpected_output() {
        let status = Command::new("/bin/true").status().unwrap();
        let output = Ok(std::process::Output {
            status,
            stdout: br#"{"ok":[]}"#.to_vec(),
            stderr: Vec::new(),
        });
        assert_eq!(adapter_result(output, "GENERIC")["ok"], false);
        let status = Command::new("/bin/true").status().unwrap();
        let output = Ok(std::process::Output {
            status,
            stdout: br#"{"ok":true,"extra":1}"#.to_vec(),
            stderr: Vec::new(),
        });
        assert_eq!(adapter_result(output, "GENERIC")["errorCode"], "GENERIC");
    }

    #[test]
    fn package_children_get_a_minimal_noninteractive_environment() {
        let temp = tempfile::tempdir().unwrap();
        let script = temp.path().join("print-env.sh");
        fs::write(
            &script,
            "#!/bin/sh\nprintf '%s\\n' \"$DEBIAN_FRONTEND\" \"$PATH\" \"$LC_ALL\"\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let output =
            run_package_bounded(&test_config(temp.path()), &script, &[] as &[&str]).unwrap();
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            "noninteractive\n/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nC\n"
        );
    }

    #[test]
    fn bounded_command_kills_a_process_group_on_timeout() {
        let temp = tempfile::tempdir().unwrap();
        let script = temp.path().join("hang.sh");
        fs::write(&script, "#!/bin/sh\nsleep 30 &\nwait\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let mut config = test_config(temp.path());
        config.operation_timeout = Duration::from_millis(50);
        assert_eq!(
            run_bounded(&config, Path::new("/bin/sh"), &[script.as_os_str()])
                .unwrap_err()
                .0,
            ErrorCode::Timeout
        );
    }

    #[test]
    fn bounded_command_kills_descendants_after_leader_exits() {
        let temp = tempfile::tempdir().unwrap();
        let script = temp.path().join("leader-exits.sh");
        fs::write(&script, "#!/bin/sh\nsleep 30 &\nexit 0\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let mut config = test_config(temp.path());
        // Generous margins: a loaded host must not turn this into a timeout, while the
        // background `sleep 30` still proves descendants are not awaited.
        config.operation_timeout = Duration::from_secs(5);
        let started = Instant::now();
        run_bounded(&config, Path::new("/bin/sh"), &[script.as_os_str()]).unwrap();
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn package_checks_share_one_deadline() {
        let temp = tempfile::tempdir().unwrap();
        let os_release = temp.path().join("os-release");
        let dpkg_query = temp.path().join("dpkg-query");
        fs::write(&os_release, "ID=debian\n").unwrap();
        fs::write(&dpkg_query, "#!/bin/sh\nsleep 0.1\nexit 0\n").unwrap();
        fs::set_permissions(&dpkg_query, fs::Permissions::from_mode(0o755)).unwrap();
        let mut config = test_config(temp.path());
        config.operation_timeout = Duration::from_millis(150);
        config.os_release_path = os_release;
        config.apt_get_path = dpkg_query.clone();
        config.dpkg_query_path = dpkg_query;
        let started = Instant::now();
        let error = package_operation(
            &config,
            PackageAction::Check,
            &["one".into(), "two".into(), "three".into()],
            Instant::now() + config.operation_timeout,
        )
        .unwrap_err();
        assert_eq!(error.0, ErrorCode::Timeout);
        assert!(started.elapsed() < Duration::from_millis(500));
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
            ..Default::default()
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

    #[test]
    fn filesystem_transfer_rejects_escape_and_non_regular_files() {
        let temp = tempfile::tempdir().unwrap();
        let mut config = test_config(temp.path());
        config.filesystem_files_root = temp.path().join("files");
        fs::create_dir_all(
            config
                .filesystem_files_root
                .join("tenants/id/voip-pabx/recordings/audio/2026/01"),
        )
        .unwrap();
        let relative = "tenants/11111111-1111-4111-8111-111111111111/voip-pabx/recordings/audio/2026/01/call.wav";
        let file = config.filesystem_files_root.join(relative);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, b"audio").unwrap();
        assert!(filesystem_path(&config, "files", "/etc/passwd").is_err());
        assert!(filesystem_path(&config, "files", "../call.wav").is_err());
        let link = file.with_file_name("link.wav");
        std::os::unix::fs::symlink("/etc/passwd", &link).unwrap();
        assert!(filesystem_operation(
            &config,
            FilesystemAction::Read,
            "files",
            relative.replace("call.wav", "link.wav").as_str(),
            0,
            1,
            None,
            Instant::now() + Duration::from_secs(1)
        )
        .is_err());
        let dir = file.with_file_name("dir.wav");
        fs::create_dir(&dir).unwrap();
        assert!(filesystem_operation(
            &config,
            FilesystemAction::Read,
            "files",
            relative.replace("call.wav", "dir.wav").as_str(),
            0,
            1,
            None,
            Instant::now() + Duration::from_secs(1)
        )
        .is_err());
    }

    #[test]
    fn filesystem_transfer_hash_and_delete_are_identity_checked() {
        let temp = tempfile::tempdir().unwrap();
        let mut config = test_config(temp.path());
        config.filesystem_freeswitch_root = temp.path().join("recordings");
        let relative = "2026/call.wav";
        let file = config.filesystem_freeswitch_root.join(relative);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, b"audio").unwrap();
        assert!(filesystem_operation(
            &config,
            FilesystemAction::Inspect,
            "freeswitch",
            relative,
            0,
            0,
            Some(&"0".repeat(64)),
            Instant::now() + Duration::from_secs(1)
        )
        .is_err());
        std::fs::hard_link(&file, file.with_file_name("hard.wav")).unwrap();
        assert!(filesystem_operation(
            &config,
            FilesystemAction::Delete,
            "freeswitch",
            "2026/hard.wav",
            0,
            0,
            Some(&"c".repeat(64)),
            Instant::now() + Duration::from_secs(1)
        )
        .is_err());
        let lifecycle_error = filesystem_operation(
            &config,
            FilesystemAction::Delete,
            "freeswitch",
            relative,
            0,
            0,
            Some(&"0".repeat(64)),
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap_err();
        assert_eq!(lifecycle_error.1, "Unsupported file lifecycle source");
    }

    #[test]
    fn filesystem_transfer_validates_checksum_before_missing_file() {
        let temp = tempfile::tempdir().unwrap();
        let mut config = test_config(temp.path());
        config.filesystem_files_root = temp.path().join("files");
        let relative =
            "tenants/11111111-1111-4111-8111-111111111111/voip-pabx/recordings/audio/2026/01/missing.wav";
        let error = filesystem_operation(
            &config,
            FilesystemAction::Inspect,
            "files",
            relative,
            0,
            0,
            None,
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap_err();
        assert_eq!(error.1, "an immutable checksum is required");
    }

    #[test]
    fn filesystem_transfer_missing_root_is_scoped_to_that_source() {
        let temp = tempfile::tempdir().unwrap();
        let mut config = test_config(temp.path());
        config.filesystem_files_root = temp.path().join("files");
        config.filesystem_freeswitch_root = temp.path().join("missing-recordings");
        let relative =
            "tenants/11111111-1111-4111-8111-111111111111/voip-pabx/recordings/audio/2026/01/call.wav";
        let file = config.filesystem_files_root.join(relative);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, b"audio").unwrap();

        assert!(filesystem_operation(
            &config,
            FilesystemAction::Read,
            "files",
            relative,
            0,
            5,
            None,
            Instant::now() + Duration::from_secs(1),
        )
        .is_ok());
        assert!(filesystem_operation(
            &config,
            FilesystemAction::Read,
            "freeswitch",
            "call.wav",
            0,
            1,
            None,
            Instant::now() + Duration::from_secs(1),
        )
        .is_err());
    }

    #[test]
    fn quarantine_identity_mismatch_is_restored_and_rejected() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("target.wav"), b"target").unwrap();
        fs::write(temp.path().join("other.wav"), b"other").unwrap();
        let parent = openat(
            CWD,
            temp.path(),
            OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let before = statat(&parent, "other.wav", AtFlags::SYMLINK_NOFOLLOW).unwrap();
        let error = quarantine_delete(
            &parent,
            std::ffi::OsStr::new("target.wav"),
            &before,
            Path::new("target.wav"),
        )
        .unwrap_err();
        assert_eq!(error.1, "audio identity changed");
        assert!(temp.path().join("target.wav").exists());
    }

    #[test]
    fn quarantine_unlink_failure_restores_original_name() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("target.wav"), b"target").unwrap();
        let parent = openat(
            CWD,
            temp.path(),
            OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let before = statat(&parent, "target.wav", AtFlags::SYMLINK_NOFOLLOW).unwrap();
        let error = quarantine_delete_with_unlink(
            &parent,
            std::ffi::OsStr::new("target.wav"),
            &before,
            Path::new("tenant/target.wav"),
            |_parent, _quarantine| Err(rustix::io::Errno::ACCESS),
        )
        .unwrap_err();
        assert!(error.1.contains("Permission denied"));
        assert!(temp.path().join("target.wav").exists());
        assert!(!fs::read_dir(temp.path()).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".mnscloud-delete-")
        }));
    }

    fn nginx_test_fixture() -> (tempfile::TempDir, HelperConfig, NginxEdgeInputs) {
        let root = tempfile::Builder::new()
            .prefix("mnscloud-agent-rust-test-")
            .tempdir_in("/run")
            .unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let dirs = [
            "theme-domains",
            "website",
            "acme",
            "live",
            "archive",
            "renewal",
        ];
        for dir in dirs {
            fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        let log = root.path().join("nginx.log");
        let rc = root.path().join("rc");
        fs::write(&rc, b"0\n").unwrap();
        let executable = root.path().join("nginx");
        fs::write(
            &executable,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit $(cat '{}')\n",
                log.display(),
                rc.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        let path = |name: &str| root.path().join(name).display().to_string();
        let agent_config_text = format!(
            "[nginx.edge]\nconfig_dir={}\nwebsite_dir={}\nacme_root={}\nssl_live_dir={}\nssl_archive_dir={}\nssl_renewal_dir={}\ntest_command=nginx -t\nreload_command=nginx -s reload\n",
            path("theme-domains"), path("website"), path("acme"), path("live"),
            path("archive"), path("renewal")
        );
        let config = HelperConfig {
            nginx_path: executable.clone(),
            systemctl_path: executable.clone(),
            ..Default::default()
        };
        (
            root,
            config,
            NginxEdgeInputs {
                agent_config_text,
                nginx_env_text: String::new(),
                nginx_path: executable,
            },
        )
    }

    fn nginx_request(command: &str, domain: Option<&str>) -> NginxEdgeRequest {
        NginxEdgeRequest {
            command: command.into(),
            domain: domain.map(str::to_owned),
            domains: None,
            root_domains: None,
        }
    }

    fn nginx_log(root: &Path) -> String {
        fs::read_to_string(root.join("nginx.log")).unwrap_or_default()
    }

    #[test]
    fn nginx_activate_writes_mode_0644_and_tests_then_reloads() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let (root, config, inputs) = nginx_test_fixture();
        nginx_edge_operation_with_inputs(
            &config,
            &nginx_request("nginx.edge.domain.activate", Some("shop.example")),
            Instant::now() + Duration::from_secs(10),
            &inputs,
        )
        .unwrap();
        let path = root.path().join("theme-domains/shop.example.conf");
        assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o644);
        assert_eq!(nginx_log(root.path()), "-t\n-s reload\n");
    }

    #[test]
    fn nginx_failed_multi_file_change_rolls_back_files_and_state() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let (root, config, inputs) = nginx_test_fixture();
        let first = root.path().join("theme-domains/a.example.conf");
        let second = root.path().join("theme-domains/b.example.conf");
        fs::write(&first, b"old-a").unwrap();
        fs::write(&second, b"old-b").unwrap();
        let state = root.path().join("website/site-domains.json");
        fs::write(&state, b"previous-state\n").unwrap();
        fs::write(root.path().join("rc"), b"7\n").unwrap();
        let request = NginxEdgeRequest {
            command: "website.edge.domains".into(),
            domain: None,
            domains: Some(serde_json::json!(["a.example", "b.example"])),
            root_domains: Some(serde_json::json!([])),
        };
        assert!(nginx_edge_operation_with_inputs(
            &config,
            &request,
            Instant::now() + Duration::from_secs(10),
            &inputs,
        )
        .is_err());
        assert_eq!(fs::read(first).unwrap(), b"old-a");
        assert_eq!(fs::read(second).unwrap(), b"old-b");
        assert_eq!(fs::read(state).unwrap(), b"previous-state\n");
        let missing = root.path().join("theme-domains/missing.example.conf");
        let nginx_config = load_nginx_edge_config_with_inputs(&inputs).unwrap();
        assert!(apply_nginx_change_with_inputs(
            &config,
            &nginx_config,
            vec![(missing.clone(), Some(b"transient".to_vec()))],
            Instant::now() + Duration::from_secs(10),
            false,
            &inputs,
        )
        .is_err());
        assert!(!missing.exists());
        assert!(!nginx_log(root.path()).contains("-s reload"));
    }

    #[test]
    fn nginx_write_failure_midway_restores_the_first_file() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let (root, config, inputs) = nginx_test_fixture();
        let first = root.path().join("theme-domains/first.example.conf");
        let second = root.path().join("theme-domains/second.example.conf");
        fs::write(&first, b"before").unwrap();
        fs::create_dir(&second).unwrap();
        let nginx_config = load_nginx_edge_config_with_inputs(&inputs).unwrap();
        assert!(apply_nginx_change_with_inputs(
            &config,
            &nginx_config,
            vec![
                (first.clone(), Some(b"after".to_vec())),
                (second, Some(b"nope".to_vec()))
            ],
            Instant::now() + Duration::from_secs(10),
            true,
            &inputs,
        )
        .is_err());
        assert_eq!(fs::read(first).unwrap(), b"before");
        assert!(nginx_log(root.path()).is_empty());
    }

    #[test]
    fn nginx_render_revision_is_written_only_after_success_and_is_idempotent() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let (root, config, inputs) = nginx_test_fixture();
        fs::write(root.path().join("theme-domains/a.example.conf"), b"old").unwrap();
        fs::write(root.path().join("rc"), b"9\n").unwrap();
        assert!(nginx_edge_render_revision_with_inputs(
            &config,
            Instant::now() + Duration::from_secs(10),
            &inputs
        )
        .is_err());
        let marker = root.path().join("theme-domains/.render-revision");
        assert!(!marker.exists());
        fs::write(root.path().join("rc"), b"0\n").unwrap();
        nginx_edge_render_revision_with_inputs(
            &config,
            Instant::now() + Duration::from_secs(10),
            &inputs,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(&marker).unwrap(),
            format!(
                "{}\n",
                agent_rust_handlers_runtime::nginx_edge::NGINX_EDGE_RENDER_REVISION
            )
        );
        let lines = nginx_log(root.path()).lines().count();
        assert_eq!(
            nginx_edge_render_revision_with_inputs(
                &config,
                Instant::now() + Duration::from_secs(10),
                &inputs
            )
            .unwrap()["changed"],
            false
        );
        assert_eq!(nginx_log(root.path()).lines().count(), lines);
    }

    #[test]
    fn nginx_certificate_symlinks_are_detected() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let (root, _, _) = nginx_test_fixture();
        let archive = root.path().join("archive/shop.example");
        fs::create_dir_all(&archive).unwrap();
        fs::write(archive.join("fullchain1.pem"), b"chain").unwrap();
        fs::write(archive.join("privkey1.pem"), b"key").unwrap();
        let live = root.path().join("live/shop.example");
        std::os::unix::fs::symlink(&archive, &live).unwrap();
        std::os::unix::fs::symlink(archive.join("fullchain1.pem"), live.join("fullchain.pem"))
            .unwrap();
        std::os::unix::fs::symlink(archive.join("privkey1.pem"), live.join("privkey.pem")).unwrap();
        assert!(agent_rust_handlers_runtime::nginx_edge::has_certificate(
            root.path().join("live").to_string_lossy().as_ref(),
            "shop.example"
        ));
    }

    #[test]
    fn nginx_remove_deletes_certificate_symlink_but_not_target() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let (root, config, inputs) = nginx_test_fixture();
        let outside = root.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("fullchain.pem"), b"keep").unwrap();
        std::os::unix::fs::symlink(&outside, root.path().join("live/shop.example")).unwrap();
        fs::write(
            root.path().join("theme-domains/shop.example.conf"),
            b"vhost",
        )
        .unwrap();
        nginx_edge_operation_with_inputs(
            &config,
            &nginx_request("nginx.edge.domain.remove", Some("shop.example")),
            Instant::now() + Duration::from_secs(10),
            &inputs,
        )
        .unwrap();
        assert!(!root.path().join("live/shop.example").exists());
        assert_eq!(fs::read(outside.join("fullchain.pem")).unwrap(), b"keep");
    }

    #[test]
    fn nginx_config_dir_with_symlink_ancestor_is_refused() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let (root, config, mut inputs) = nginx_test_fixture();
        let outside = root.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let link = root.path().join("linked");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        inputs.agent_config_text = inputs.agent_config_text.replace(
            root.path().join("theme-domains").to_string_lossy().as_ref(),
            &format!("{}/theme-domains", link.display()),
        );
        assert!(nginx_edge_operation_with_inputs(
            &config,
            &nginx_request("nginx.edge.domain.activate", Some("bad.example")),
            Instant::now() + Duration::from_secs(10),
            &inputs
        )
        .is_err());
        assert!(!outside.join("theme-domains/bad.example.conf").exists());
    }

    #[test]
    fn nginx_unchanged_website_domains_run_no_command() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let (root, config, inputs) = nginx_test_fixture();
        fs::write(
            root.path().join("website/site-domains.json"),
            b"{\n  \"domains\": [\"same.example\"],\n  \"rootDomains\": []\n}\n",
        )
        .unwrap();
        let request = NginxEdgeRequest {
            command: "website.edge.domains".into(),
            domain: None,
            domains: Some(serde_json::json!(["same.example"])),
            root_domains: Some(serde_json::json!([])),
        };
        assert_eq!(
            nginx_edge_operation_with_inputs(
                &config,
                &request,
                Instant::now() + Duration::from_secs(10),
                &inputs
            )
            .unwrap()["changed"],
            false
        );
        assert!(!root.path().join("nginx.log").exists());
    }

    #[test]
    fn nginx_command_parser_acceptance_table() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let (_root, config, mut inputs) = nginx_test_fixture();
        for command in ["nginx -t", "/usr/sbin/nginx -t"] {
            inputs.agent_config_text = format!("[nginx.edge]\ntest_command={command}\n");
            assert!(configured_nginx_command_with_inputs(&config, false, &inputs).is_ok());
        }
        for command in [
            "systemctl reload nginx",
            "/usr/bin/systemctl reload nginx",
            "/bin/systemctl reload nginx",
            "nginx -s reload",
            "/usr/sbin/nginx -s reload",
        ] {
            inputs.agent_config_text = format!("[nginx.edge]\nreload_command={command}\n");
            assert!(configured_nginx_command_with_inputs(&config, true, &inputs).is_ok());
        }
        for command in [
            "/bin/sh -t",
            "/usr/bin/python3 -t",
            "nginx -t; rm -rf /",
            "sudo nginx -t",
            "",
        ] {
            inputs.agent_config_text = format!("[nginx.edge]\ntest_command={command}\n");
            assert!(configured_nginx_command_with_inputs(&config, false, &inputs).is_err());
        }
    }
}

#[cfg(test)]
mod framing_tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    #[test]
    fn database_maintenance_timeout_is_six_hours() {
        let operation = Operation::TableMaintenance {
            request: TableMaintenanceRequest {
                action: "optimize".into(),
                tables: vec!["FreeSwitchCdr".into()],
                job_uuid: "11111111-1111-4111-8111-111111111111".into(),
            },
        };
        assert_eq!(
            operation_timeout(&operation, Duration::from_secs(1)),
            DATABASE_MAINTENANCE_TIMEOUT
        );
    }

    #[test]
    fn maintenance_output_validation_and_redaction_reject_attacker_values() {
        assert!(validate_datadir("-o\n/etc").is_err());
        assert!(validate_datadir("/var/lib/mysql/../etc").is_err());
        assert_eq!(
            validate_datadir("/var/lib/mysql/").unwrap(),
            "/var/lib/mysql"
        );
        assert_eq!(validate_datadir("/srv/mariadb").unwrap(), "/srv/mariadb");
        assert!(validate_datadir("/var/lib/mysql//").is_err());
        assert!(validate_datadir("/").is_err());
        assert!(validate_datadir("relative/mysql").is_err());
        assert!(validate_datadir("/var/lib/mysql/./data").is_err());
        let redacted = redact_env_values(
            "password=secret-value database=clouddb",
            "DB_ROOT_PASSWORD=secret-value\nDB_NAME=clouddb\n",
        );
        assert!(!redacted.contains("secret-value"));
        assert!(!redacted.contains("clouddb"));
        assert!(redacted.contains("[REDACTED]"));
    }

    #[test]
    fn forged_table_maintenance_request_is_rejected_before_sql() {
        let request = TableMaintenanceRequest {
            action: "optimize".into(),
            tables: vec!["' OR 1=1 --".into()],
            job_uuid: "11111111-1111-4111-8111-111111111111".into(),
        };
        let error = validate_table_maintenance_request(&request).unwrap_err();
        assert_eq!(error.0, ErrorCode::InvalidRequest);
        assert!(!error.1.contains("OR 1=1"));
    }

    #[test]
    fn release_pruning_rejects_symlink_candidates() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let temp = tempfile::Builder::new()
            .prefix("agent-rust-release-prune-test-")
            .tempdir_in("/run")
            .unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let parent = temp.path().join("releases");
        fs::create_dir(&parent).unwrap();
        let target = temp.path().join("target");
        fs::create_dir(&target).unwrap();
        let name = "v1.2.3-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        std::os::unix::fs::symlink(&target, parent.join(name)).unwrap();
        let removed = prune_release_artifact_dirs(
            &parent,
            schema_release_name,
            0,
            UNIX_EPOCH,
            &|_| false,
            |_| true,
        );
        assert!(removed.is_empty());
        assert!(parent.join(name).is_symlink());
    }

    #[test]
    fn json_results_redact_all_secret_values() {
        let value = serde_json::json!({
            "password": "secret-value",
            "nested": ["clouddb", {"safe": "ok"}],
        });
        let redacted = redact_json_value(&value, &["secret-value", "clouddb"]);
        assert!(!redacted.to_string().contains("secret-value"));
        assert!(!redacted.to_string().contains("clouddb"));
        assert!(redacted.to_string().contains("[REDACTED]"));
    }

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

    #[test]
    fn bouncer_diagnostics_redact_the_generated_key() {
        let output = std::process::Output {
            status: std::process::ExitStatus::from_raw(1),
            stdout: b"new-secret-key\n".to_vec(),
            stderr: b"new-secret-key rejected\n".to_vec(),
        };
        let diagnostic = command_diagnostic(&output, Some("new-secret-key"));
        assert!(!diagnostic.contains("new-secret-key"));
        assert!(diagnostic.contains("[REDACTED]"));
    }

    #[test]
    fn repository_constants_are_the_written_files() {
        assert!(CROWDSEC_DEBIAN_REPOSITORY.ends_with(" any main\n"));
        assert!(CROWDSEC_RHEL_REPOSITORY.ends_with("metadata_expire=300\n"));
        assert!(CROWDSEC_RHEL_REPOSITORY.contains("repo_gpgcheck=1\n"));
    }

    #[test]
    fn cyber_simulation_argv_is_fixed_and_read_only() {
        let config = HelperConfig::default();
        let (program, args) = cyber_security_argv(
            &config,
            CyberSecurityAction::Simulate,
            "dpkg",
            CyberSecurityScope::Packages,
            &["openssl".into()],
        )
        .expect("simulation argv");
        assert_eq!(program, config.apt_get_path);
        assert_eq!(args.last().map(String::as_str), Some("openssl"));
        assert!(args.iter().any(|arg| arg == "Debug::NoLocking=1"));
        assert!(args.iter().any(|arg| arg == "--only-upgrade"));
    }

    #[test]
    fn cyber_reboot_argv_is_fixed() {
        let (program, args) = cyber_security_argv(
            &HelperConfig::default(),
            CyberSecurityAction::ScheduleReboot,
            "dpkg",
            CyberSecurityScope::All,
            &[],
        )
        .expect("reboot argv");
        assert_eq!(
            std::path::Path::new(&program)
                .file_name()
                .and_then(|name| name.to_str()),
            Some("shutdown")
        );
        assert_eq!(
            args.iter().map(String::as_str).collect::<Vec<_>>(),
            vec!["-r", "+2", "MNSCloud: reboot after security updates"]
        );
    }

    #[test]
    fn clamav_install_argv_preserves_package_manager_order() {
        assert_eq!(
            antivirus_install_arguments("dpkg")
                .expect("dpkg args")
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            vec![
                "-q",
                "-y",
                "--no-install-recommends",
                "install",
                "clamav",
                "clamav-freshclam"
            ]
        );
        assert_eq!(
            antivirus_install_arguments("rpm")
                .expect("rpm args")
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            vec!["-y", "install", "clamav", "clamav-update"]
        );
        assert_eq!(
            antivirus_install_arguments("apk")
                .expect("apk args")
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            vec!["add", "clamav-scanner", "freshclam"]
        );
    }

    #[test]
    fn antivirus_rejects_unknown_backend_for_every_action() {
        let config = HelperConfig::default();
        for action in [
            CyberSecurityAntivirusAction::Update,
            CyberSecurityAntivirusAction::QuickScan,
            CyberSecurityAntivirusAction::FullScan,
            CyberSecurityAntivirusAction::Install,
        ] {
            let error = cyber_security_antivirus(
                &config,
                action,
                "unknown",
                Instant::now() + Duration::from_secs(10),
            )
            .expect_err("unknown backend must be rejected");
            assert_eq!(error.0, ErrorCode::InvalidRequest);
        }
    }

    #[test]
    fn antivirus_update_fails_when_active_updater_cannot_restart() {
        let error = updater_restart_failure(true, false).expect("restart failure");
        assert_eq!(error.0, ErrorCode::OperationFailed);
        assert!(error.1.contains("updater service could not be restarted"));
        assert!(updater_restart_failure(false, false).is_none());
        assert!(updater_restart_failure(true, true).is_none());
    }
    #[test]
    fn crowdsec_item_names_reject_option_like_values() {
        assert!(valid_crowdsec_item_name("crowdsecurity/sshd-logs"));
        assert!(!valid_crowdsec_item_name("-o"));
        assert!(!valid_crowdsec_item_name("--force"));
        assert!(!valid_crowdsec_item_name(""));
        assert!(!valid_crowdsec_item_name(&"a".repeat(129)));
    }

    #[test]
    fn crowdsec_owned_paths_and_decisions_are_strict() {
        assert!(valid_crowdsec_owned_path(
            "/etc/crowdsec/profiles.yaml.local"
        ));
        assert!(valid_crowdsec_owned_path(
            "/etc/crowdsec/acquis.d/mnscloud-profile.yaml"
        ));
        assert!(!valid_crowdsec_owned_path("/etc/crowdsec/credentials.yaml"));
        assert!(!valid_crowdsec_owned_path(
            "/etc/crowdsec/acquis.d/evil;rm.yaml"
        ));
        assert!(!valid_crowdsec_owned_path(
            "/etc/crowdsec/acquis.d/mnscloud-other.yaml"
        ));
        assert!(valid_crowdsec_network("198.51.100.0/24", true));
        assert!(valid_crowdsec_network("  198.51.100.0/24  ", true));
        assert!(!valid_crowdsec_network("198.51.100.0/40", true));
        assert!(valid_crowdsec_duration("4h"));
        assert!(!valid_crowdsec_duration("0h"));
    }

    fn runtime_request(product: RuntimeProduct) -> RuntimeProductUpdate {
        RuntimeProductUpdate {
            product,
            target_ref: "v1.2.3".into(),
            job_uuid: "11111111-1111-4111-8111-111111111111".into(),
            target_version: Some("1.2.3".into()),
            artifact_sha256: None,
            artifact_name: None,
            artifact_url: None,
            artifact_size_bytes: None,
            app: None,
            app_ref: None,
            app_artifact_sha256: None,
            bundle_path: None,
            bundle_sha256: None,
        }
    }

    #[test]
    fn runtime_argv_matches_deno_per_product() {
        assert_eq!(
            product_update_args(&runtime_request(RuntimeProduct::Api)).unwrap(),
            vec![
                String::from("--ref"),
                String::from("v1.2.3"),
                String::from("--env"),
                String::from("/etc/mnscloud/api.env")
            ]
        );
        let mut app = runtime_request(RuntimeProduct::App);
        app.artifact_url = Some(String::from("https://updates.example.invalid/app.tgz"));
        app.artifact_sha256 = Some("A".repeat(64));
        app.artifact_name = Some(String::from("app.tgz"));
        let app_digest = "a".repeat(64);
        assert_eq!(
            product_update_args(&app).unwrap(),
            vec![
                String::from("--ref"),
                String::from("v1.2.3"),
                String::from("--artifact-url"),
                String::from("https://updates.example.invalid/app.tgz"),
                String::from("--artifact-sha256"),
                app_digest,
                String::from("--artifact-name"),
                String::from("app.tgz")
            ]
        );
        let mut webapps = runtime_request(RuntimeProduct::Webapps);
        webapps.app = Some(agent_rust_handlers_runtime::Webapp::Pulse);
        webapps.app_ref = Some(String::from("v2.0.0"));
        webapps.app_artifact_sha256 = Some("B".repeat(64));
        let webapp_digest = "b".repeat(64);
        assert_eq!(
            product_update_args(&webapps).unwrap(),
            vec![
                String::from("--env"),
                String::from("/etc/mnscloud/webapps/webapps.env"),
                String::from("--app"),
                String::from("pulse"),
                String::from("--app-ref"),
                String::from("v2.0.0"),
                String::from("--app-sha256"),
                webapp_digest
            ]
        );
    }

    #[test]
    fn runtime_argv_table_covers_each_product_lane() {
        let cases = [
            (
                RuntimeProduct::Nginx,
                vec!["--env", "/etc/mnscloud/nginx.env"],
            ),
            (
                RuntimeProduct::Rabbitmq,
                vec!["--env", "/etc/mnscloud/rabbitmq.env"],
            ),
            (
                RuntimeProduct::Workers,
                vec!["--env", "/etc/mnscloud/workers.env"],
            ),
            (
                RuntimeProduct::Authentication,
                vec!["--env", "/etc/mnscloud/authentication.env"],
            ),
            (
                RuntimeProduct::Logs,
                vec!["--env", "/etc/mnscloud/logs.env"],
            ),
            (RuntimeProduct::Dns, vec!["--env", "/etc/mnscloud/dns.env"]),
            (
                RuntimeProduct::AccessGateway,
                vec!["--env", "/etc/mnscloud/access-gateway.env"],
            ),
            (
                RuntimeProduct::IspEdge,
                vec!["--env", "/etc/mnscloud/isp-edge.env"],
            ),
            (
                RuntimeProduct::Openvault,
                vec!["--ref", "v1.2.3", "--env", "/etc/mnscloud/openvault.env"],
            ),
        ];
        for (product, expected) in cases {
            let actual = product_update_args(&runtime_request(product)).unwrap();
            assert_eq!(
                actual,
                expected.into_iter().map(String::from).collect::<Vec<_>>()
            );
        }
        assert_eq!(git_args(&["fetch", "origin"], false)[0], "-c");
        assert!(git_args(&["fetch", "/bundle"], true)
            .contains(&String::from("protocol.file.allow=user")));
    }

    #[test]
    fn verified_runtime_paths_reject_symlink_writable_and_wrong_owner() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        std::fs::create_dir_all(&root).unwrap();
        let dir = tempfile::Builder::new()
            .prefix("verified-runtime-")
            .tempdir_in(root)
            .unwrap();
        let nested = dir.path().join("checkout");
        std::fs::create_dir(&nested).unwrap();
        std::fs::set_permissions(&nested, std::os::unix::fs::PermissionsExt::from_mode(0o777))
            .unwrap();
        assert!(open_verified_directory(&nested).is_err());
        let safe = dir.path().join("safe");
        std::fs::create_dir(&safe).unwrap();
        std::os::unix::fs::symlink(&nested, dir.path().join("linked")).unwrap();
        assert!(open_verified_directory(&dir.path().join("linked")).is_err());
        std::fs::set_permissions(&safe, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        if nix::unistd::geteuid().is_root() {
            nix::unistd::chown(&safe, Some(Uid::from_raw(1)), None).unwrap();
        }
        // Unprivileged runs already own `safe` as a non-root user, which must be refused too.
        assert!(open_verified_directory(&safe).is_err());
    }

    #[test]
    fn git_config_allowlist_accepts_clone_and_rejects_executable_settings() {
        let normal = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n[remote \"origin\"]\n\turl = https://github.com/manaoscloud/mnscloud-api.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n";
        assert!(validate_git_config_text(normal).is_ok());
        for bad in [
            "[include]\n\tpath = evil",
            "[filter \"x\"]\n\tsmudge = evil",
            "[core]\n\tfsmonitor = evil",
            "[core]\n\tsshCommand = evil",
            "[extensions]\n\tworktreeConfig = true",
        ] {
            assert!(validate_git_config_text(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn private_bundle_digest_validation_is_strict() {
        assert!(valid_sha256(&"a".repeat(64)));
        assert!(!valid_sha256(&"A".repeat(64)));
        assert!(!valid_sha256("not-a-digest"));
    }

    #[test]
    fn runtime_reconcile_release_fetch_refuses_moved_tags_without_force() {
        let refspec = "refs/tags/v0.1.400:refs/tags/v0.1.400";
        let args = git_args(&["fetch", "--no-tags", "origin", refspec], false);
        assert!(args.iter().any(|argument| argument == "fetch"));
        assert!(args.iter().any(|argument| argument == "--no-tags"));
        assert!(!args.iter().any(|argument| argument == "--force"));
        assert!(args.iter().any(|argument| argument == refspec));
    }

    #[test]
    fn runtime_reconcile_dirty_release_checkout_is_refused() {
        let result = validate_reconcile_checkout(true, "c\n", &"c".repeat(40), b" M x");
        assert_eq!(
            result.unwrap_err(),
            (
                ErrorCode::OperationFailed,
                "Module release checkout changed; refusing runtime reconcile.".into()
            )
        );
    }

    #[test]
    fn runtime_reconcile_missing_adapter_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let missing = open_reconcile_adapter(&temp.path().join("missing-adapter.py")).unwrap_err();
        assert_eq!(missing.0, ErrorCode::NotFound);
        assert_eq!(
            missing.1,
            "Module release does not provide the runtime reconcile adapter."
        );
        let result = validate_reconcile_adapter(0, 0);
        assert_eq!(
            result.unwrap_err(),
            (
                ErrorCode::OperationFailed,
                "Module release does not provide the runtime reconcile adapter.".into()
            )
        );
    }

    #[test]
    fn runtime_reconcile_result_file_errors_match_deno_failure_fallbacks() {
        let temp = tempfile::tempdir().unwrap();
        let missing = reconcile_result(&temp.path().join("missing.json"), true, b"");
        assert_eq!(
            missing.unwrap_err().1,
            "Runtime reconcile adapter did not produce a result."
        );

        let invalid_path = temp.path().join("invalid.json");
        fs::write(&invalid_path, b"not-json").unwrap();
        assert_eq!(
            reconcile_result(&invalid_path, true, b"").unwrap_err().1,
            "Runtime reconcile adapter produced invalid JSON."
        );

        let failed_path = temp.path().join("failed.json");
        fs::write(&failed_path, b"not-json").unwrap();
        assert_eq!(
            reconcile_result(&failed_path, false, b"").unwrap_err().1,
            "Runtime reconcile adapter failed."
        );
        fs::write(&failed_path, b"not-json").unwrap();
        assert_eq!(
            reconcile_result(&failed_path, false, b"adapter said no\n")
                .unwrap_err()
                .1,
            "adapter said no"
        );

        let oversized_path = temp.path().join("oversized.json");
        let file = File::create(&oversized_path).unwrap();
        file.set_len(RUNTIME_RECONCILE_MAX_RESULT_BYTES + 1)
            .unwrap();
        assert_eq!(
            reconcile_result(&oversized_path, true, b"").unwrap_err().1,
            "Runtime reconcile result exceeded the output limit."
        );
    }

    #[test]
    fn runtime_reconcile_adapter_error_code_and_message_are_preserved() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("result.json");
        fs::write(
            &path,
            br#"{"ok":false,"errorCode":"ADAPTER_REFUSED","message":"desired state conflicts"}"#,
        )
        .unwrap();
        let value = reconcile_result(&path, false, b"").unwrap();
        assert_eq!(value["ok"], false);
        assert_eq!(value["errorCode"], "ADAPTER_REFUSED");
        assert_eq!(value["message"], "desired state conflicts");
    }

    #[test]
    fn runtime_reconcile_temporary_work_directory_is_removed() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path().join("reconcile-work");
        fs::create_dir(&work).unwrap();
        fs::write(work.join("result.json"), b"{}").unwrap();
        remove_reconcile_work_dir(&work);
        assert!(!work.exists());
    }

    #[test]
    fn runtime_reconcile_result_rejects_symlink_and_caps_stderr() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("target.json");
        fs::write(&target, br#"{"ok":true}"#).unwrap();
        let link = temp.path().join("result.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(reconcile_result(&link, true, b"").is_err());
        let stderr = vec![b'x'; 2_100];
        assert_eq!(
            reconcile_result(&temp.path().join("missing.json"), true, &stderr)
                .unwrap_err()
                .1
                .chars()
                .count(),
            2_000
        );
    }

    #[test]
    fn linked_git_worktree_uses_the_main_repository_config() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        // Every ancestor must be root-owned and not group/other-writable, so stay out of /tmp.
        let temp = tempfile::Builder::new()
            .prefix("agent-rust-worktree-test-")
            .tempdir_in("/run")
            .unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let checkout = temp.path().join("checkout");
        let common = temp.path().join("main").join(".git");
        let worktree = common.join("worktrees").join("checkout");
        fs::create_dir_all(&checkout).unwrap();
        fs::create_dir_all(&worktree).unwrap();
        fs::write(
            common.join("config"),
            "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://github.com/manaoscloud/mnscloud-api.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n",
        )
        .unwrap();
        fs::write(
            checkout.join(".git"),
            format!("gitdir: {}\n", worktree.display()),
        )
        .unwrap();
        assert_eq!(
            canonical_origin_for_checkout(
                &checkout,
                "https://github.com/manaoscloud/mnscloud-api.git"
            )
            .unwrap(),
            "https://github.com/manaoscloud/mnscloud-api.git"
        );
    }

    #[test]
    fn website_hook_round_trip_uses_root_owned_state() {
        let _serial = WILDCARD_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let temp = tempfile::Builder::new()
            .prefix("agent-rust-website-acme-")
            .tempdir_in("/run")
            .unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let certbot = temp.path().join("certbot");
        fs::write(
            &certbot,
            "#!/bin/sh\nset -eu\nhook=\"${6% auth}\"\nCERTBOT_DOMAIN=\"*.example.com\" CERTBOT_VALIDATION=\"ABCDEFGHIJKLMNOPQRST\" \"$hook\" auth\ncleanup=\"${8% cleanup}\"\nCERTBOT_VALIDATION=\"ABCDEFGHIJKLMNOPQRST\" \"$cleanup\" cleanup\n",
        )
        .unwrap();
        fs::set_permissions(&certbot, fs::Permissions::from_mode(0o700)).unwrap();
        let config = HelperConfig {
            certbot_path: certbot,
            website_acme_dir: temp.path().join("acme"),
            ..Default::default()
        };
        let started = website_wildcard_start(&config, "example.com", "").unwrap();
        let run_id = started["runId"].as_str().unwrap();
        let mut pending = website_wildcard_poll(&config, run_id).unwrap();
        for _ in 0..100 {
            if pending["requests"]
                .as_array()
                .is_some_and(|items| !items.is_empty())
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
            pending = website_wildcard_poll(&config, run_id).unwrap();
        }
        let request = &pending["requests"][0];
        assert_eq!(request["name"], "_acme-challenge.example.com");
        website_wildcard_answer(&config, run_id, request["id"].as_str().unwrap(), true, "")
            .unwrap();
        // The hook checks for its answer once a second; cleanup ids may arrive in any poll.
        let mut cleanup = 0;
        let mut finished = website_wildcard_poll(&config, run_id).unwrap();
        for _ in 0..100 {
            cleanup += finished["cleanup"].as_array().map_or(0, Vec::len);
            if finished["exitCode"].is_number() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
            finished = website_wildcard_poll(&config, run_id).unwrap();
        }
        assert_eq!(cleanup, 1);
        assert_eq!(finished["exitCode"], 0);
        assert_eq!(
            fs::metadata(config.website_acme_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    #[test]
    fn website_site_revalidates_version_and_hosts() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let config = HelperConfig::default();
        let hosts = vec!["example.com".to_owned()];
        let invalid_version = WebsiteSiteInput {
            command: "install",
            site: "0123456789abcdef0123456789abcdef",
            version: "../bad",
            sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            hosts: &hosts,
            archive: None,
        };
        assert!(website_site(&config, invalid_version, Instant::now()).is_err());
        let invalid_hosts = vec!["bad host".to_owned()];
        let invalid_host = WebsiteSiteInput {
            command: "install",
            site: "0123456789abcdef0123456789abcdef",
            version: "v1",
            sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            hosts: &invalid_hosts,
            archive: None,
        };
        assert!(website_site(&config, invalid_host, Instant::now()).is_err());
    }

    #[test]
    fn website_archive_copy_refuses_over_cap() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let temp = tempfile::Builder::new()
            .prefix("agent-rust-website-archive-")
            .tempdir_in("/run")
            .unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let source = temp.path().join("source.tar.gz");
        File::create(&source)
            .unwrap()
            .set_len(agent_rust_handlers_runtime::website_edge::WEBSITE_SITE_MAX_ARCHIVE_BYTES + 1)
            .unwrap();
        let target = temp.path().join("copy.tar.gz");
        assert!(copy_website_archive(&source, &target).is_err());
    }

    #[test]
    fn wildcard_start_reaps_exited_and_watchdog_kills_runs() {
        let _serial = WILDCARD_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let temp = tempfile::Builder::new()
            .prefix("agent-rust-website-watchdog-")
            .tempdir_in("/run")
            .unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let certbot = temp.path().join("certbot");
        fs::write(&certbot, "#!/bin/sh\nsleep 30\n").unwrap();
        fs::set_permissions(&certbot, fs::Permissions::from_mode(0o700)).unwrap();
        let config = HelperConfig {
            certbot_path: certbot,
            website_acme_dir: temp.path().join("acme"),
            website_wildcard_limit_secs: 1,
            ..Default::default()
        };
        let first = website_wildcard_start(&config, "example.com", "").unwrap();
        assert!(website_wildcard_start(&config, "example.com", "").is_err());
        std::thread::sleep(Duration::from_millis(1_200));
        let second = website_wildcard_start(&config, "example.com", "").unwrap();
        assert_ne!(first["runId"], second["runId"]);
        std::thread::sleep(Duration::from_millis(1_200));
        let third = website_wildcard_start(&config, "example.com", "").unwrap();
        std::thread::sleep(Duration::from_millis(1_200));
        let _ = website_wildcard_poll(&config, third["runId"].as_str().unwrap());
    }

    #[test]
    fn website_acme_dir_rejects_symlinked_ancestor() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let temp = tempfile::Builder::new()
            .prefix("agent-rust-website-ancestor-")
            .tempdir_in("/run")
            .unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let target = temp.path().join("target");
        let link = temp.path().join("link");
        fs::create_dir(&target).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let config = HelperConfig {
            website_acme_dir: link.join("acme"),
            ..Default::default()
        };
        assert!(prepare_website_acme_dir(&config).is_err());
    }

    #[test]
    fn r56_authentication_lifecycle_stdin_is_exact_and_failure_is_reported() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let temp = tempfile::Builder::new()
            .prefix("agent-rust-r56-auth-")
            .tempdir_in("/run")
            .unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let captured = temp.path().join("stdin");
        let adapter = temp.path().join("adapter");
        let python = temp.path().join("python");
        fs::write(&python, "#!/bin/sh\nexec \"$@\"\n").unwrap();
        fs::write(
            &adapter,
            format!("#!/bin/sh\ncat > {}\nexit 1\n", captured.display()),
        )
        .unwrap();
        for path in [&python, &adapter] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let config = HelperConfig {
            python3_path: python,
            authentication_lifecycle_adapter_path: adapter,
            ..Default::default()
        };
        let result = authentication_lifecycle(
            &config,
            "rotate",
            "11111111-2222-3333-4444-555555555555",
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "99999999-8888-7777-6666-555555555555",
            "https://api.example.test",
            Instant::now() + Duration::from_secs(5),
        );
        assert!(result.is_err());
        assert_eq!(
            fs::read_to_string(captured).unwrap(),
            r#"{"api":"https://api.example.test","serverUUID":"11111111-2222-3333-4444-555555555555","installationUUID":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","leaseUUID":"99999999-8888-7777-6666-555555555555","action":"rotate"}"#
        );
    }

    #[test]
    fn r56_authentication_lifecycle_timeout_kills_process_group() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let temp = tempfile::Builder::new()
            .prefix("agent-rust-r56-timeout-")
            .tempdir_in("/run")
            .unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let adapter = temp.path().join("adapter");
        let python = temp.path().join("python");
        fs::write(&python, "#!/bin/sh\nexec \"$@\"\n").unwrap();
        fs::write(&adapter, "#!/bin/sh\nsleep 30\n").unwrap();
        for path in [&python, &adapter] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let config = HelperConfig {
            python3_path: python,
            authentication_lifecycle_adapter_path: adapter,
            ..Default::default()
        };
        let started = Instant::now();
        assert!(authentication_lifecycle(
            &config,
            "rotate",
            "11111111-2222-3333-4444-555555555555",
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "99999999-8888-7777-6666-555555555555",
            "https://api.example.test",
            started + Duration::from_millis(100),
        )
        .is_err());
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn r56_openvault_rotate_passes_force_and_merges_last_json_line() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let temp = tempfile::Builder::new()
            .prefix("agent-rust-r56-tls-")
            .tempdir_in("/run")
            .unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let capture = temp.path().join("args");
        let script = temp.path().join("generate");
        let bash = temp.path().join("bash");
        fs::write(
            &bash,
            "#!/bin/sh\nscript=\"$1\"\nshift\nexec \"$script\" \"$@\"\n",
        )
        .unwrap();
        fs::write(&script, format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > {}\necho '{{\"old\":1,\"status\":\"old\"}}'\necho '{{\"new\":2}}'\n", capture.display())).unwrap();
        for path in [&bash, &script] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let config = HelperConfig {
            bash_path: bash,
            openvault_tls_script_path: script.clone(),
            openvault_env_path: "/etc/mnscloud/openvault.env".into(),
            operation_timeout: Duration::from_secs(1),
            ..Default::default()
        };
        let value = openvault_tls(&config, true, Instant::now() + Duration::from_secs(3)).unwrap();
        assert_eq!(value["new"], 2);
        assert_eq!(value["status"], Value::Null);
        assert!(fs::read_to_string(capture).unwrap().contains("--force"));
        fs::write(&script, "#!/bin/sh\necho '{not-json}'\n").unwrap();
        assert!(openvault_tls(&config, false, Instant::now() + Duration::from_secs(3)).is_err());
    }
}
