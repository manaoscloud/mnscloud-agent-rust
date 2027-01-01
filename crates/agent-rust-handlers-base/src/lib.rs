use agent_rust_helper::{Operation, PackageAction, ResultValue, ServiceAction};
use serde_json::Value;
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

pub mod filesystem_transfer;
pub use filesystem_transfer::FilesystemTransferHandler;
pub mod dns;
pub use dns::{DnsMonitorHandler, DnsProbeHandler, RealDnsNetwork};
pub mod journal_ship;
pub use journal_ship::{
    fetch_journal_config, JournalShipDeclaration, JournalShipManager, LogsConfigRefreshHandler,
    LOGS_REFRESH_JOB_TYPE,
};
pub mod crypto;

pub struct DnsUpdateDeclaration;
impl CapabilityHandler for DnsUpdateDeclaration {
    fn id(&self) -> &'static str {
        "mnscloud.dns.update"
    }
    fn execute(&self, _job: HandlerJob, _progress: Arc<dyn ProgressReporter>) -> HandlerFuture {
        Box::pin(async {
            Err(HandlerError::Message(
                "mnscloud.dns.update is dispatched through runtime.update".to_string(),
            ))
        })
    }
}

pub struct LinuxServiceManageHandler {
    helper: agent_rust_core::helper_client::HelperClient,
}

impl LinuxServiceManageHandler {
    pub fn new(socket: impl AsRef<std::path::Path>, timeout: Duration) -> Self {
        Self {
            helper: agent_rust_core::helper_client::HelperClient::new(socket, timeout),
        }
    }
}

impl CapabilityHandler for LinuxServiceManageHandler {
    fn id(&self) -> &'static str {
        "linux.service.manage"
    }
    fn execute(&self, job: HandlerJob, _progress: Arc<dyn ProgressReporter>) -> HandlerFuture {
        let helper = self.helper.clone();
        Box::pin(async move {
            let object = job.payload.as_object().ok_or_else(|| {
                HandlerError::Message("linux.service.manage payload must be an object".into())
            })?;
            let unit = object
                .get("unit")
                .and_then(Value::as_str)
                .ok_or_else(|| HandlerError::Message("unit is required".into()))?;
            let action = match object
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("status")
            {
                "enable" => ServiceAction::Enable,
                "enable_now" => ServiceAction::EnableNow,
                "start" => ServiceAction::Start,
                "stop" => ServiceAction::Stop,
                "restart" => ServiceAction::Restart,
                "reload" => ServiceAction::Reload,
                "status" => ServiceAction::Status,
                _ => return Err(HandlerError::Message("unsupported service action".into())),
            };
            let response = helper
                .call(Operation::Service {
                    action,
                    unit: unit.into(),
                })
                .await
                .map_err(|e| HandlerError::Message(e.to_string()))?;
            match response.result {
                Some(ResultValue::Service(result)) => {
                    serde_json::to_value(result).map_err(|e| HandlerError::Message(e.to_string()))
                }
                _ => Err(HandlerError::Message(
                    "helper returned an unexpected service result".into(),
                )),
            }
        })
    }
}

pub struct LinuxPackageInstallHandler {
    helper: agent_rust_core::helper_client::HelperClient,
}

impl LinuxPackageInstallHandler {
    pub fn new(socket: impl AsRef<std::path::Path>, timeout: Duration) -> Self {
        Self {
            helper: agent_rust_core::helper_client::HelperClient::new(socket, timeout),
        }
    }
}

impl CapabilityHandler for LinuxPackageInstallHandler {
    fn id(&self) -> &'static str {
        "linux.package.install"
    }
    fn execute(&self, job: HandlerJob, _progress: Arc<dyn ProgressReporter>) -> HandlerFuture {
        let helper = self.helper.clone();
        Box::pin(async move {
            let object = job.payload.as_object().ok_or_else(|| {
                HandlerError::Message("linux.package.install payload must be an object".into())
            })?;
            let packages = object
                .get("packages")
                .and_then(Value::as_array)
                .ok_or_else(|| HandlerError::Message("packages is required".into()))?
                .iter()
                .map(|value| {
                    value.as_str().map(str::to_owned).ok_or_else(|| {
                        HandlerError::Message("packages must contain strings".into())
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            let action = match object
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("install")
            {
                "install" => PackageAction::Install,
                "check" => PackageAction::Check,
                _ => return Err(HandlerError::Message("unsupported package action".into())),
            };
            let response = helper
                .call(Operation::Package { action, packages })
                .await
                .map_err(|e| HandlerError::Message(e.to_string()))?;
            match response.result {
                Some(ResultValue::Packages(result)) => {
                    serde_json::to_value(result).map_err(|e| HandlerError::Message(e.to_string()))
                }
                _ => Err(HandlerError::Message(
                    "helper returned an unexpected package result".into(),
                )),
            }
        })
    }
}

pub struct LinuxStatusHandler {
    version: &'static str,
}

impl LinuxStatusHandler {
    pub const fn new(version: &'static str) -> Self {
        Self { version }
    }
}

impl CapabilityHandler for LinuxStatusHandler {
    fn id(&self) -> &'static str {
        "linux.status"
    }

    fn execute(&self, job: HandlerJob, _progress: Arc<dyn ProgressReporter>) -> HandlerFuture {
        let version = self.version;
        Box::pin(async move {
            if !job.payload.is_object() {
                return Err(HandlerError::Message(
                    "linux.status payload must be an object".into(),
                ));
            }
            linux_status_result(version)
        })
    }
}

fn linux_status_result(version: &str) -> Result<Value, HandlerError> {
    let metrics = agent_rust_host::collect();
    let uptime_seconds = metrics
        .resources
        .iter()
        .find(|resource| resource.kind == "system" && resource.name == "host")
        .and_then(|resource| resource.values.get("uptime_seconds"))
        .copied()
        .unwrap_or(0.0) as u64;
    let filesystems = metrics
        .resources
        .iter()
        .filter(|resource| resource.kind == "filesystem")
        .map(|resource| {
            serde_json::json!({
                "name": resource.name,
                "totalBytes": resource.values.get("total_bytes").copied().unwrap_or(0.0) as u64,
                "availableBytes": resource.values.get("available_bytes").copied().unwrap_or(0.0) as u64,
                "usagePercent": resource.values.get("usage_percent").copied().unwrap_or(0.0),
            })
        })
        .collect::<Vec<_>>();
    let load = agent_rust_host::load_average();
    let os = agent_rust_host::os_release().ok();
    let (libc, libc_version) = agent_rust_host::detect_libc();
    let libc = match libc {
        agent_rust_host::LibcKind::Glibc => "glibc",
        agent_rust_host::LibcKind::Musl => "musl",
        agent_rust_host::LibcKind::Unknown => "unknown",
    };

    Ok(serde_json::json!({
        "hostname": agent_rust_host::hostname(),
        "os": "linux",
        "osId": os.as_ref().and_then(|value| value.id.clone()),
        "osVersionId": os.as_ref().and_then(|value| value.version_id.clone()),
        "kernel": agent_rust_host::kernel_release().ok(),
        "libc": libc,
        "libcVersion": libc_version,
        "uptimeSeconds": uptime_seconds,
        "load": {"one": load[0], "five": load[1], "fifteen": load[2]},
        "memoryTotalBytes": metrics.memory_total_bytes,
        "memoryAvailableBytes": metrics.memory_available_bytes,
        "filesystems": filesystems,
        "version": version,
        "implementation": "rust",
    }))
}

/// Generic handler failure code of the Deno Agent (main.ts patch lane and job runner).
pub const JOB_FAILED_ERROR: &str = "AGENT_JOB_FAILED";
/// New in the Rust Agent: the Deno Agent has no graceful-stop failure; the API stores error codes as text.
pub const SHUTDOWN_JOB_ERROR: &str = "AGENT_SHUTDOWN_INTERRUPTED";
pub type HandlerFuture = Pin<Box<dyn Future<Output = Result<Value, HandlerError>> + Send>>;
#[derive(Debug, Clone)]
pub struct HandlerJob {
    pub job_uuid: String,
    pub lease_token: Option<String>,
    pub action: Option<String>,
    pub payload: Value,
    pub product: Option<String>,
    pub target_ref: Option<String>,
    pub target_version: Option<String>,
    pub target_build_ref: Option<String>,
    pub stage: Option<String>,
    pub schema_sha256: Option<String>,
    pub scopes_json: Option<String>,
    pub db_release_tag: Option<String>,
    pub secret_delivery: Option<Value>,
}
pub trait ProgressReporter: Send + Sync {
    fn report(&self, step: &str, percent: u8, message: Option<&str>) -> HandlerFuture;
}
pub trait CapabilityHandler: Send + Sync {
    fn id(&self) -> &'static str;
    fn capability(&self) -> &'static str {
        self.id()
    }
    fn execute(&self, job: HandlerJob, progress: Arc<dyn ProgressReporter>) -> HandlerFuture;
}
#[derive(Debug, Clone, thiserror::Error)]
pub enum HandlerError {
    #[error("{0}")]
    Message(String),
    #[error("{0}")]
    InvalidRequest(String),
    #[error("{message}")]
    Coded { code: String, message: String },
    #[error("handler interrupted")]
    Interrupted,
}
#[derive(Default)]
pub struct HandlerRegistry {
    handlers: Vec<Arc<dyn CapabilityHandler>>,
}
impl HandlerRegistry {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn register(&mut self, handler: Arc<dyn CapabilityHandler>) {
        self.handlers.push(handler);
    }
    pub fn find(&self, id: &str) -> Option<Arc<dyn CapabilityHandler>> {
        self.handlers.iter().find(|h| h.id() == id).cloned()
    }
    pub fn capabilities(&self) -> Vec<String> {
        self.handlers
            .iter()
            .map(|h| h.capability().to_owned())
            .collect()
    }
    pub fn is_empty(&self) -> bool {
        self.handlers.is_empty()
    }
}
pub fn full_jitter_backoff(attempt: u32, random_unit: f64) -> Duration {
    let shift = attempt.min(6);
    let ceiling = 1u64 << shift;
    let upper = ceiling.min(60);
    let unit = random_unit.clamp(0.0, 0.999_999);
    // Full jitter over [0, ceiling), floored at 1 s so a failing API is never hammered.
    Duration::from_secs_f64((unit * upper as f64).max(1.0))
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_status_result_has_the_typed_observation_shape() {
        let result = linux_status_result("test-version").expect("status result");
        assert_eq!(result["os"], "linux");
        assert_eq!(result["implementation"], "rust");
        assert_eq!(result["version"], "test-version");
        assert!(result["filesystems"].is_array());
        assert!(result["load"].is_object());
    }

    #[test]
    fn linux_status_is_registered_by_job_type() {
        assert_eq!(LinuxStatusHandler::new("v").id(), "linux.status");
    }

    #[test]
    fn jitter_is_bounded_and_exponential() {
        assert_eq!(full_jitter_backoff(0, 0.999), Duration::from_secs(1));
        assert_eq!(full_jitter_backoff(6, 0.999), Duration::from_millis(59_940));
        assert_eq!(full_jitter_backoff(20, 0.0), Duration::from_secs(1));
        assert!(full_jitter_backoff(u32::MAX, 0.999_999) < Duration::from_secs(60));
    }
}
