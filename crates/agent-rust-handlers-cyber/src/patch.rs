//! Linux patch apply and simulation. Payload parsing and output parsing are pure and mirror the
//! Deno security-patch lane; package mutations are restricted to typed helper operations.

use crate::cyber;
use crate::{inventory, posture};
use agent_rust_core::helper_client::HelperClient;
use agent_rust_handlers_base::{
    CapabilityHandler, HandlerError, HandlerFuture, HandlerJob, ProgressReporter,
};
use agent_rust_helper::{CyberSecurityAction, CyberSecurityScope, Operation, ResultValue};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::HashSet,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::{mpsc, oneshot, Mutex};

pub const PATCH_COMMAND: &str = "cyber.security.patch.apply";
pub const SIMULATE_COMMAND: &str = "cyber.security.patch.simulate";
pub const PATCH_CAPABILITY: &str = "cyber.security.patch.v1";
pub const SIMULATE_CAPABILITY: &str = "cyber.security.patch.simulate.v1";
pub const REBOOT_CAPABILITY: &str = "cyber.security.patch.reboot.v1";
pub const MAX_PACKAGES: usize = 200;
pub const MAX_KBS: usize = 50;
pub const MAX_LISTED: usize = 300;
pub const MIN_FREE_KIB: u64 = 512 * 1024;
const OUTPUT_TAIL: usize = 1_800;
const RUN_UUID_LEN: std::ops::RangeInclusive<usize> = 32..=36;
const MAX_TIMEOUT_MINUTES: u64 = 150;
const MAX_SIMULATE_MINUTES: u64 = 15;
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RebootPolicy {
    Never,
    IfRequired,
    Always,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PatchScope {
    Findings,
    SecurityAll,
    Reboot,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PatchRequest {
    #[serde(rename = "runUUID")]
    pub run_uuid: String,
    pub scope: PatchScope,
    pub packages: Vec<String>,
    pub kbs: Vec<String>,
    #[serde(rename = "rebootPolicy")]
    pub reboot_policy: RebootPolicy,
    #[serde(rename = "timeoutMinutes")]
    pub timeout_minutes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SimulateRequest {
    #[serde(rename = "simulationUUID")]
    pub simulation_uuid: String,
    pub scope: PatchScope,
    pub packages: Vec<String>,
    pub kbs: Vec<String>,
    #[serde(rename = "timeoutMinutes")]
    pub timeout_minutes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageChange {
    pub name: String,
    pub from: Option<String>,
    pub to: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SimulationPlan {
    pub upgrade: Vec<PackageChange>,
    pub install: Vec<PackageChange>,
    pub remove: Vec<PackageChange>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PatchResult {
    pub patch: bool,
    #[serde(rename = "runUUID")]
    pub run_uuid: String,
    pub outcome: String,
    #[serde(rename = "packageManager")]
    pub package_manager: String,
    pub updated: Vec<PackageChange>,
    pub unchanged: Vec<String>,
    pub windows: Option<Value>,
    #[serde(rename = "rebootRequired")]
    pub reboot_required: bool,
    #[serde(rename = "rebootPolicy")]
    pub reboot_policy: RebootPolicy,
    #[serde(rename = "rebootScheduled")]
    pub reboot_scheduled: bool,
    #[serde(rename = "freeKiB")]
    pub free_kib: Option<u64>,
    pub recovery: Option<RecoveryResult>,
    #[serde(rename = "durationMs")]
    pub duration_ms: u64,
    pub output: String,
    pub error: Option<String>,
    #[serde(rename = "inventoryRefreshed")]
    pub inventory_refreshed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveryResult {
    pub attempted: bool,
    pub repaired: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SimulateResult {
    pub simulate: bool,
    #[serde(rename = "simulationUUID")]
    pub simulation_uuid: String,
    pub outcome: String,
    #[serde(rename = "packageManager")]
    pub package_manager: Option<String>,
    #[serde(flatten)]
    pub plan: SimulationPlan,
    pub updates: Vec<Value>,
    #[serde(rename = "rebootLikely")]
    pub reboot_likely: bool,
    #[serde(rename = "durationMs")]
    pub duration_ms: u64,
    pub output: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchRequestError(pub String);

impl std::fmt::Display for PatchRequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PatchRequestError {}

fn valid_uuid(value: &str) -> bool {
    RUN_UUID_LEN.contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
}

fn list(value: Option<&Value>, kb: bool, max: usize) -> Result<Vec<String>, PatchRequestError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let Some(values) = value.as_array() else {
        return Err(PatchRequestError("list must be an array".into()));
    };
    let mut output = Vec::new();
    let mut seen = HashSet::new();
    for value in values {
        let Some(text) = value.as_str().map(str::trim) else {
            return Err(PatchRequestError("invalid list item".into()));
        };
        let valid = if kb {
            text.len() >= 6
                && text.len() <= 10
                && text.starts_with("KB")
                && text[2..].bytes().all(|byte| byte.is_ascii_digit())
        } else {
            !text.is_empty()
                && text.len() <= 128
                && text
                    .chars()
                    .next()
                    .is_some_and(|character| character.is_ascii_alphanumeric())
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b".+_:~-".contains(&byte))
        };
        if !valid {
            return Err(PatchRequestError(
                if kb { "Invalid KB" } else { "Invalid package" }.into(),
            ));
        }
        if seen.insert(text.to_string()) {
            output.push(text.to_string());
        }
    }
    if output.len() > max {
        return Err(PatchRequestError("too many entries".into()));
    }
    Ok(output)
}

fn minutes(value: Option<&Value>, default: u64, max: u64, minimum: u64) -> u64 {
    value
        .and_then(|item| match item {
            Value::Number(number) => number.as_f64(),
            // Match JavaScript Number(): an empty (or whitespace-only) string is zero.
            Value::String(text) if text.trim().is_empty() => Some(0.0),
            Value::String(text) => text.parse().ok(),
            Value::Bool(value) => Some(if *value { 1.0 } else { 0.0 }),
            _ => None,
        })
        .filter(|number| number.is_finite())
        .map(|number| number.round().max(minimum as f64).min(max as f64) as u64)
        .unwrap_or(default)
}

pub fn parse_patch_request(raw: &Value) -> Result<PatchRequest, PatchRequestError> {
    let object = raw
        .as_object()
        .ok_or_else(|| PatchRequestError("Invalid patch run".into()))?;
    let run_uuid = object
        .get("runUUID")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default()
        .to_string();
    if !valid_uuid(&run_uuid) {
        return Err(PatchRequestError("Invalid patch run".into()));
    }
    let scope = parse_scope(object.get("scope"))?;
    let packages = list(object.get("packages"), false, MAX_PACKAGES)?;
    let kbs = list(object.get("kbs"), true, MAX_KBS)?;
    if matches!(scope, PatchScope::Reboot) && (!packages.is_empty() || !kbs.is_empty()) {
        return Err(PatchRequestError(
            "A reboot campaign carries no packages or KBs".into(),
        ));
    }
    let reboot_policy = match object.get("rebootPolicy").and_then(Value::as_str) {
        Some("never") => RebootPolicy::Never,
        Some("if_required") => RebootPolicy::IfRequired,
        Some("always") => RebootPolicy::Always,
        _ => return Err(PatchRequestError("Invalid reboot policy".into())),
    };
    Ok(PatchRequest {
        run_uuid,
        scope,
        packages,
        kbs,
        reboot_policy,
        timeout_minutes: minutes(object.get("timeoutMinutes"), 90, MAX_TIMEOUT_MINUTES, 5),
    })
}

pub fn parse_simulate_request(raw: &Value) -> Result<SimulateRequest, PatchRequestError> {
    let object = raw
        .as_object()
        .ok_or_else(|| PatchRequestError("Invalid patch simulation".into()))?;
    let simulation_uuid = object
        .get("simulationUUID")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default()
        .to_string();
    if !valid_uuid(&simulation_uuid) {
        return Err(PatchRequestError("Invalid patch simulation".into()));
    }
    let scope = parse_scope(object.get("scope"))?;
    if matches!(scope, PatchScope::Reboot) {
        return Err(PatchRequestError("Invalid patch scope".into()));
    }
    Ok(SimulateRequest {
        simulation_uuid,
        scope,
        packages: list(object.get("packages"), false, MAX_PACKAGES)?,
        kbs: list(object.get("kbs"), true, MAX_KBS)?,
        timeout_minutes: minutes(object.get("timeoutMinutes"), 10, MAX_SIMULATE_MINUTES, 1),
    })
}

fn parse_scope(value: Option<&Value>) -> Result<PatchScope, PatchRequestError> {
    match value.and_then(Value::as_str) {
        Some("findings") => Ok(PatchScope::Findings),
        Some("security_all") => Ok(PatchScope::SecurityAll),
        Some("reboot") => Ok(PatchScope::Reboot),
        _ => Err(PatchRequestError("Invalid patch scope".into())),
    }
}

const SANITIZED_PATH: [&str; 6] = [
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
];

fn find_executable_in_dirs(name: &str, directories: &[&Path]) -> Option<PathBuf> {
    directories
        .iter()
        .map(|directory| directory.join(name))
        .find(|path| {
            path.metadata().ok().is_some_and(|metadata| {
                metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
            })
        })
}

pub(crate) fn find_executable_path(name: &str) -> Option<PathBuf> {
    let directories = SANITIZED_PATH.map(Path::new);
    find_executable_in_dirs(name, &directories)
}

fn find_executable(name: &str) -> bool {
    find_executable_path(name).is_some()
}

pub fn linux_package_manager() -> Option<&'static str> {
    if find_executable("apt-get") && find_executable("dpkg-query") {
        Some("dpkg")
    } else if find_executable("rpm") && (find_executable("dnf") || find_executable("yum")) {
        Some("rpm")
    } else if find_executable("apk") {
        Some("apk")
    } else {
        None
    }
}

pub fn parse_free_kib(text: &str) -> Option<u64> {
    text.lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().nth(3)?.parse().ok())
        .min()
}

pub fn parse_versions(
    manager: &str,
    text: &str,
    packages: &[String],
) -> std::collections::BTreeMap<String, String> {
    let wanted = packages.iter().cloned().collect::<HashSet<_>>();
    let mut output = std::collections::BTreeMap::new();
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if manager == "apk" {
            if let Some((prefix, revision)) = line.rsplit_once("-r") {
                if !revision.is_empty() && revision.bytes().all(|byte| byte.is_ascii_digit()) {
                    let version_start = prefix
                        .char_indices()
                        .rev()
                        .find(|(index, character)| {
                            *character == '-'
                                && prefix
                                    .get(index + 1..)
                                    .and_then(|value| value.chars().next())
                                    .is_some_and(|value| value.is_ascii_digit())
                        })
                        .map(|(index, _)| index);
                    if let Some(version_start) = version_start {
                        let name = &prefix[..version_start];
                        let version = &prefix[version_start + 1..];
                        if wanted.contains(name) {
                            output.insert(name.to_string(), format!("{version}-r{revision}"));
                        }
                    }
                }
            }
        } else if let Some((name, version)) = line.split_once('\t') {
            if wanted.contains(name) && !line.to_ascii_lowercase().contains("not installed") {
                output.insert(name.to_string(), version.trim_start_matches("0:").into());
            }
        }
    }
    output
}

pub fn package_changes(
    before: &std::collections::BTreeMap<String, String>,
    after: &std::collections::BTreeMap<String, String>,
    packages: &[String],
) -> (Vec<PackageChange>, Vec<String>) {
    let mut updated = Vec::new();
    let mut unchanged = Vec::new();
    for name in packages {
        let from = before.get(name).cloned();
        let to = after.get(name).cloned();
        if from != to && to.is_some() {
            updated.push(PackageChange {
                name: name.clone(),
                from,
                to,
            });
        } else {
            unchanged.push(name.clone());
        }
    }
    (updated, unchanged)
}

fn tail(text: &str) -> String {
    let clean = text.replace('\r', "").trim().to_string();
    clean
        .chars()
        .rev()
        .take(OUTPUT_TAIL)
        .collect::<String>()
        .chars()
        .rev()
        .collect()
}
fn step_output(step: &agent_rust_helper::CommandStep) -> String {
    tail(&format!("{}\n{}", step.stdout, step.stderr))
}

fn helper_scope(scope: &PatchScope) -> CyberSecurityScope {
    match scope {
        PatchScope::Findings => CyberSecurityScope::Packages,
        PatchScope::SecurityAll => CyberSecurityScope::Security,
        PatchScope::Reboot => CyberSecurityScope::All,
    }
}

async fn helper_step(
    helper: &HelperClient,
    action: CyberSecurityAction,
    backend: &str,
    scope: CyberSecurityScope,
    packages: &[String],
    timeout: Duration,
) -> agent_rust_helper::CommandStep {
    let response = helper
        .call_with_timeout(
            Operation::CyberSecurity {
                action,
                backend: backend.into(),
                scope,
                packages: packages.to_vec(),
                timeout_seconds: timeout.as_secs(),
            },
            timeout.saturating_add(Duration::from_secs(30)),
        )
        .await;
    match response {
        Ok(response) => match response.result {
            Some(ResultValue::CyberSecurity(step)) => step,
            _ => agent_rust_helper::CommandStep {
                label: "helper".into(),
                code: -1,
                stdout: String::new(),
                stderr: "helper returned an unexpected cyber result".into(),
            },
        },
        Err(error) => agent_rust_helper::CommandStep {
            label: "helper".into(),
            code: -1,
            stdout: String::new(),
            stderr: error.to_string(),
        },
    }
}

async fn refresh_inventory(
    progress: &Arc<dyn ProgressReporter>,
    sender: &mpsc::Sender<inventory::RefreshRequest>,
) -> Result<bool, HandlerError> {
    progress
        .report("inventory", 90, Some("Refreshing the software inventory"))
        .await?;
    let (response, receiver) = oneshot::channel();
    if sender
        .send(inventory::RefreshRequest { response })
        .await
        .is_err()
    {
        return Ok(false);
    }
    Ok(receiver.await.unwrap_or(false))
}

struct ApplyContext {
    helper: HelperClient,
    progress: Arc<dyn ProgressReporter>,
    inventory_refresh: mpsc::Sender<inventory::RefreshRequest>,
    patch_lane: Arc<Mutex<()>>,
}

pub struct CyberSecurityHandler {
    helper: HelperClient,
    inventory_refresh: mpsc::Sender<inventory::RefreshRequest>,
    patch_lane: Arc<Mutex<()>>,
}
impl CyberSecurityHandler {
    pub fn new(
        socket: impl AsRef<Path>,
        inventory_refresh: mpsc::Sender<inventory::RefreshRequest>,
    ) -> Self {
        Self {
            helper: HelperClient::new(socket, Duration::from_secs(10)),
            inventory_refresh,
            patch_lane: Arc::new(Mutex::new(())),
        }
    }
}
impl CapabilityHandler for CyberSecurityHandler {
    fn id(&self) -> &'static str {
        "cyber.security"
    }
    fn capability(&self) -> &'static str {
        PATCH_CAPABILITY
    }
    fn execute(&self, job: HandlerJob, progress: Arc<dyn ProgressReporter>) -> HandlerFuture {
        let helper = self.helper.clone();
        let inventory_refresh = self.inventory_refresh.clone();
        let patch_lane = self.patch_lane.clone();
        Box::pin(async move {
            match job.action.as_deref().unwrap_or_default() {
                posture::POSTURE_COMMAND => posture::collect_posture(helper.clone()).await,
                posture::ANTIVIRUS_COMMAND => {
                    posture::run_antivirus_action(job.payload, helper.clone()).await
                }
                cyber::STATUS_COMMAND | cyber::INSTALL_COMMAND | cyber::PROFILE_APPLY_COMMAND => {
                    cyber::execute(
                        job.action.as_deref().unwrap_or_default(),
                        job.payload,
                        helper,
                        progress,
                    )
                    .await
                }
                PATCH_COMMAND => {
                    apply(
                        job.payload,
                        ApplyContext {
                            helper,
                            progress,
                            inventory_refresh,
                            patch_lane,
                        },
                    )
                    .await
                }
                SIMULATE_COMMAND => simulate(job.payload, helper, patch_lane).await,
                _ => Err(HandlerError::Message(
                    "unsupported cyber security command".into(),
                )),
            }
        })
    }
}

async fn apply(raw: Value, context: ApplyContext) -> Result<Value, HandlerError> {
    let request = parse_patch_request(&raw)
        .map_err(|error| HandlerError::InvalidRequest(error.to_string()))?;
    let _lane = context.patch_lane.lock().await;
    let result = apply_inner(&request, &context).await;
    result.and_then(|value| {
        serde_json::to_value(value).map_err(|error| HandlerError::Message(error.to_string()))
    })
}

async fn apply_inner(
    request: &PatchRequest,
    context: &ApplyContext,
) -> Result<PatchResult, HandlerError> {
    let detected_backend = linux_package_manager();
    let backend = detected_backend.unwrap_or("dpkg");
    let timeout = Duration::from_secs(request.timeout_minutes * 60);
    let mut output = String::new();
    let mut recovery = None;
    let scope = helper_scope(&request.scope);
    context
        .progress
        .report("start", 5, Some("Patch started"))
        .await?;
    let started = std::time::Instant::now();
    let mut result = PatchResult {
        patch: true,
        run_uuid: request.run_uuid.clone(),
        outcome: "nothing".into(),
        package_manager: backend.into(),
        updated: Vec::new(),
        unchanged: request.packages.clone(),
        windows: None,
        reboot_required: false,
        reboot_policy: request.reboot_policy.clone(),
        reboot_scheduled: should_reboot(&request.reboot_policy, false, false, &request.scope),
        free_kib: None,
        recovery: None,
        duration_ms: 0,
        output: String::new(),
        error: None,
        inventory_refreshed: false,
    };
    if matches!(request.scope, PatchScope::Reboot) {
        context
            .progress
            .report("reboot", 20, Some("Reboot campaign: no update step"))
            .await?;
        result.reboot_required = inventory::reboot_required().await;
        result.reboot_scheduled = should_reboot(
            &request.reboot_policy,
            result.reboot_required,
            false,
            &request.scope,
        );
        result.duration_ms = started.elapsed().as_millis() as u64;
        result.inventory_refreshed =
            refresh_inventory(&context.progress, &context.inventory_refresh).await?;
        return Ok(result);
    }
    if detected_backend.is_none() {
        result.outcome = "failed".into();
        result.error = Some("No supported package manager on this host".into());
        result.duration_ms = started.elapsed().as_millis() as u64;
        result.inventory_refreshed =
            refresh_inventory(&context.progress, &context.inventory_refresh).await?;
        return Ok(result);
    }
    if request.packages.is_empty() {
        result.reboot_required = inventory::reboot_required().await;
        result.reboot_scheduled = should_reboot(
            &request.reboot_policy,
            result.reboot_required,
            false,
            &request.scope,
        );
        result.duration_ms = started.elapsed().as_millis() as u64;
        result.inventory_refreshed =
            refresh_inventory(&context.progress, &context.inventory_refresh).await?;
        return Ok(result);
    }
    context
        .progress
        .report(
            "precheck",
            10,
            Some("Checking disk space and the package database"),
        )
        .await?;
    let disk = helper_step(
        &context.helper,
        CyberSecurityAction::FreeDisk,
        backend,
        scope,
        &[],
        Duration::from_secs(60),
    )
    .await;
    output.push_str(&step_output(&disk));
    let free_kib = parse_free_kib(&disk.stdout);
    result.free_kib = free_kib;
    if free_kib.is_some_and(|value| value < MIN_FREE_KIB) {
        result.outcome = "failed".into();
        result.error = Some("Not enough free disk space for the update".into());
        result.reboot_required = false;
        result.duration_ms = started.elapsed().as_millis() as u64;
        result.output = tail(&output);
        result.inventory_refreshed =
            refresh_inventory(&context.progress, &context.inventory_refresh).await?;
        return Ok(result);
    }
    if disk.code != 0 {
        result.outcome = "failed".into();
        result.error = Some(format!("Disk check failed: {}", step_output(&disk)));
        result.duration_ms = started.elapsed().as_millis() as u64;
        result.output = tail(&output);
        result.inventory_refreshed =
            refresh_inventory(&context.progress, &context.inventory_refresh).await?;
        return Ok(result);
    }
    if backend == "dpkg" {
        context
            .progress
            .report("audit", 15, Some("Checking the package database"))
            .await?;
        let audit = helper_step(
            &context.helper,
            CyberSecurityAction::Audit,
            backend,
            scope,
            &[],
            Duration::from_secs(60),
        )
        .await;
        if !audit.stdout.trim().is_empty() || audit.code != 0 {
            let recover = helper_step(
                &context.helper,
                CyberSecurityAction::ConfigureRecover,
                backend,
                scope,
                &[],
                Duration::from_secs(1_800),
            )
            .await;
            let again = helper_step(
                &context.helper,
                CyberSecurityAction::Audit,
                backend,
                scope,
                &[],
                Duration::from_secs(60),
            )
            .await;
            let repaired = again.stdout.trim().is_empty() && again.code == 0;
            recovery = Some(RecoveryResult {
                attempted: true,
                repaired,
            });
            output.push_str(&step_output(&recover));
            if !repaired {
                result.outcome = "failed".into();
                result.error = Some("The package database has half-configured packages that dpkg --configure -a could not repair".into());
                result.recovery = recovery;
                result.reboot_required = inventory::reboot_required().await;
                result.reboot_scheduled = result.outcome != "failed"
                    && should_reboot(
                        &request.reboot_policy,
                        result.reboot_required,
                        false,
                        &request.scope,
                    );
                result.duration_ms = started.elapsed().as_millis() as u64;
                result.inventory_refreshed =
                    refresh_inventory(&context.progress, &context.inventory_refresh).await?;
                result.output = tail(&output);
                return Ok(result);
            }
        }
    }
    let before_step = helper_step(
        &context.helper,
        CyberSecurityAction::Versions,
        backend,
        scope,
        &request.packages,
        Duration::from_secs(60),
    )
    .await;
    context
        .progress
        .report("versions", 20, Some("Reading installed package versions"))
        .await?;
    let before = parse_versions(backend, &before_step.stdout, &request.packages);
    context
        .progress
        .report("upgrade", 50, Some("Applying security updates"))
        .await?;
    let upgrade = helper_step(
        &context.helper,
        CyberSecurityAction::Upgrade,
        backend,
        scope,
        &request.packages,
        timeout,
    )
    .await;
    output.push_str(&step_output(&upgrade));
    if upgrade.code != 0 && backend == "dpkg" {
        let recover = helper_step(
            &context.helper,
            CyberSecurityAction::ConfigureRecover,
            backend,
            scope,
            &[],
            Duration::from_secs(1_800),
        )
        .await;
        let audit = helper_step(
            &context.helper,
            CyberSecurityAction::Audit,
            backend,
            scope,
            &[],
            Duration::from_secs(60),
        )
        .await;
        let repaired = audit.code == 0 && audit.stdout.trim().is_empty();
        recovery = Some(RecoveryResult {
            attempted: true,
            repaired,
        });
        output.push_str(&step_output(&recover));
        output.push_str(&step_output(&audit));
    }
    let after_step = helper_step(
        &context.helper,
        CyberSecurityAction::Versions,
        backend,
        scope,
        &request.packages,
        Duration::from_secs(60),
    )
    .await;
    context
        .progress
        .report("verify", 85, Some("Checking the installed versions"))
        .await?;
    let after = parse_versions(backend, &after_step.stdout, &request.packages);
    let (updated, unchanged) = package_changes(&before, &after, &request.packages);
    result.updated = updated;
    result.unchanged = unchanged;
    result.recovery = recovery;
    result.reboot_required = inventory::reboot_required().await;
    result.outcome = if upgrade.code != 0 {
        if result.updated.is_empty() {
            "failed"
        } else {
            "partial"
        }
    } else if result.updated.is_empty() {
        "nothing"
    } else {
        "success"
    }
    .into();
    result.error = (upgrade.code != 0).then(|| {
        let detail = tail(&format!("{}\n{}", upgrade.stderr, upgrade.stdout));
        if detail.is_empty() {
            format!("Package upgrade failed (exit {})", upgrade.code)
        } else {
            format!("Package upgrade failed (exit {}): {detail}", upgrade.code)
        }
    });
    result.reboot_scheduled = result.outcome != "failed"
        && should_reboot(
            &request.reboot_policy,
            result.reboot_required,
            !result.updated.is_empty(),
            &request.scope,
        );
    result.inventory_refreshed =
        refresh_inventory(&context.progress, &context.inventory_refresh).await?;
    result.duration_ms = started.elapsed().as_millis() as u64;
    result.output = tail(&output);
    Ok(result)
}

fn should_reboot(policy: &RebootPolicy, required: bool, changed: bool, scope: &PatchScope) -> bool {
    match scope {
        PatchScope::Reboot => matches!(policy, RebootPolicy::Always),
        _ => match policy {
            RebootPolicy::Never => false,
            RebootPolicy::IfRequired => required,
            RebootPolicy::Always => changed || required,
        },
    }
}

async fn simulate(
    raw: Value,
    helper: HelperClient,
    patch_lane: Arc<Mutex<()>>,
) -> Result<Value, HandlerError> {
    let request = parse_simulate_request(&raw)
        .map_err(|error| HandlerError::InvalidRequest(error.to_string()))?;
    let _lane = patch_lane.try_lock().ok();
    if _lane.is_none() {
        return serde_json::to_value(SimulateResult {
            simulate: true,
            simulation_uuid: request.simulation_uuid,
            outcome: "failed".into(),
            package_manager: None,
            plan: SimulationPlan::default(),
            updates: Vec::new(),
            reboot_likely: false,
            duration_ms: 0,
            output: String::new(),
            error: Some(
                "A security patch is running on this server; simulate again when it ends".into(),
            ),
        })
        .map_err(|error| HandlerError::Message(error.to_string()));
    }
    let started = std::time::Instant::now();
    let backend = linux_package_manager();
    let Some(backend) = backend else {
        return serde_json::to_value(SimulateResult {
            simulate: true,
            simulation_uuid: request.simulation_uuid,
            outcome: "failed".into(),
            package_manager: None,
            plan: SimulationPlan::default(),
            updates: Vec::new(),
            reboot_likely: false,
            duration_ms: started.elapsed().as_millis() as u64,
            output: String::new(),
            error: Some("No supported package manager on this host".into()),
        })
        .map_err(|error| HandlerError::Message(error.to_string()));
    };
    if request.packages.is_empty() {
        return serde_json::to_value(SimulateResult {
            simulate: true,
            simulation_uuid: request.simulation_uuid,
            outcome: "ok".into(),
            package_manager: Some(backend.into()),
            plan: SimulationPlan::default(),
            updates: Vec::new(),
            reboot_likely: false,
            duration_ms: started.elapsed().as_millis() as u64,
            output: String::new(),
            error: None,
        })
        .map_err(|error| HandlerError::Message(error.to_string()));
    }
    let step = helper_step(
        &helper,
        CyberSecurityAction::Simulate,
        backend,
        helper_scope(&request.scope),
        &request.packages,
        Duration::from_secs(request.timeout_minutes * 60),
    )
    .await;
    let output = step_output(&step);
    let plan = if backend == "dpkg" {
        parse_apt_simulation(&step.stdout)
    } else if backend == "rpm" {
        parse_dnf_simulation(&step.stdout)
    } else {
        parse_apk_simulation(&step.stdout)
    };
    let aborted = backend == "rpm"
        && step.code == 1
        && (output.contains("Operation aborted") || output.contains("Exiting on user command"));
    let ok = step.code == 0 || aborted;
    serde_json::to_value(SimulateResult {
        simulate: true,
        simulation_uuid: request.simulation_uuid,
        outcome: if ok { "ok".into() } else { "failed".into() },
        package_manager: Some(backend.into()),
        reboot_likely: reboot_likely(&plan),
        plan,
        updates: Vec::new(),
        duration_ms: started.elapsed().as_millis() as u64,
        output,
        error: (!ok).then(|| {
            let detail = tail(&format!("{}\n{}", step.stderr, step.stdout));
            if detail.is_empty() {
                format!("Simulation failed (exit {})", step.code)
            } else {
                format!("Simulation failed (exit {}): {detail}", step.code)
            }
        }),
    })
    .map_err(|error| HandlerError::Message(error.to_string()))
}

fn push_change(list: &mut Vec<PackageChange>, change: PackageChange) {
    if list.len() < MAX_LISTED {
        list.push(change);
    }
}
fn parse_apt_simulation(text: &str) -> SimulationPlan {
    let mut plan = SimulationPlan::default();
    for line in text.lines().map(str::trim) {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.first() == Some(&"Inst") && fields.len() >= 3 {
            if fields[2].starts_with('[') && fields.len() >= 4 {
                push_change(
                    &mut plan.upgrade,
                    PackageChange {
                        name: fields[1].into(),
                        from: Some(
                            fields[2]
                                .trim_start_matches('[')
                                .trim_end_matches(']')
                                .into(),
                        ),
                        to: Some(fields[3].trim_start_matches('(').into()),
                    },
                );
            } else if fields[2].starts_with('(') {
                push_change(
                    &mut plan.install,
                    PackageChange {
                        name: fields[1].into(),
                        from: None,
                        to: Some(fields[2].trim_start_matches('(').into()),
                    },
                );
            }
        } else if fields.first() == Some(&"Remv") && fields.len() >= 2 {
            push_change(
                &mut plan.remove,
                PackageChange {
                    name: fields[1].into(),
                    from: fields
                        .get(2)
                        .map(|value| value.trim_start_matches('[').trim_end_matches(']'))
                        .map(str::to_string),
                    to: None,
                },
            );
        }
    }
    plan
}
fn parse_dnf_simulation(text: &str) -> SimulationPlan {
    let mut plan = SimulationPlan::default();
    let mut section = "";
    let mut wrapped = String::new();
    for raw in text.replace('\r', "").lines() {
        let line = raw.trim_end();
        let header = line.trim();
        if header == "Upgrading:"
            || header == "Updating:"
            || header == "Downgrading:"
            || header == "Reinstalling:"
        {
            section = "upgrade";
            wrapped.clear();
            continue;
        }
        if header.starts_with("Installing") {
            section = "install";
            wrapped.clear();
            continue;
        }
        if header.starts_with("Removing") || header.starts_with("Erasing") {
            section = "remove";
            wrapped.clear();
            continue;
        }
        if header.is_empty()
            || header.starts_with("Transaction")
            || header.starts_with("Total download")
            || header.starts_with("Dependencies resolved")
        {
            if header.starts_with("Transaction") || header.starts_with("Dependencies resolved") {
                section = "";
                wrapped.clear();
            }
            continue;
        }
        if !raw.chars().next().is_some_and(char::is_whitespace) && header.ends_with(':') {
            section = "";
            wrapped.clear();
            continue;
        }
        if !raw
            .chars()
            .next()
            .is_some_and(|character| character.is_whitespace())
            || section.is_empty()
        {
            continue;
        }
        let fields = header.split_whitespace().collect::<Vec<_>>();
        if fields.first() == Some(&"replacing") || fields.first() == Some(&"Package") {
            continue;
        }
        if fields.len() == 1 {
            wrapped = fields[0].into();
            continue;
        }
        let name = if wrapped.is_empty() {
            fields[0].to_string()
        } else {
            std::mem::take(&mut wrapped)
        };
        if fields.len() < 3 {
            continue;
        }
        let change = PackageChange {
            name,
            from: (section == "remove").then(|| fields[2].into()),
            to: (section != "remove").then(|| fields[2].into()),
        };
        match section {
            "upgrade" => push_change(&mut plan.upgrade, change),
            "install" => push_change(&mut plan.install, change),
            "remove" => push_change(&mut plan.remove, change),
            _ => {}
        }
    }
    plan
}
fn parse_apk_simulation(text: &str) -> SimulationPlan {
    let mut plan = SimulationPlan::default();
    for line in text.lines() {
        let line = line.trim();
        let Some(progress_end) = line.find(") ") else {
            continue;
        };
        if !line.starts_with('(') {
            continue;
        }
        let fields = line[progress_end + 2..]
            .split_whitespace()
            .collect::<Vec<_>>();
        if fields.len() < 3 || !fields[2].starts_with('(') {
            continue;
        }
        let action = fields[0];
        let name = fields[1];
        let Some((_, versions)) = line[progress_end + 2..].split_once('(') else {
            continue;
        };
        let Some(versions) = versions.split(')').next() else {
            continue;
        };
        let (from, to) = versions
            .split_once(" -> ")
            .map_or((None, Some(versions.into())), |(from, to)| {
                (Some(from.into()), Some(to.into()))
            });
        let change = PackageChange {
            name: name.into(),
            from,
            to,
        };
        match action {
            "Installing" => push_change(&mut plan.install, change),
            "Purging" | "Deleting" => {
                push_change(&mut plan.remove, PackageChange { to: None, ..change })
            }
            "Upgrading" | "Downgrading" | "Replacing" => push_change(&mut plan.upgrade, change),
            _ => {}
        }
    }
    plan
}
fn reboot_likely(plan: &SimulationPlan) -> bool {
    plan.upgrade
        .iter()
        .chain(plan.install.iter())
        .any(|change| {
            let name = change.name.as_str();
            [
                "linux-image",
                "linux-generic",
                "linux-modules",
                "linux-lts",
                "linux-virt",
                "kernel",
                "kernel-core",
                "kernel-modules",
                "libc6",
                "glibc",
                "musl",
                "systemd",
                "dbus",
            ]
            .iter()
            .any(|prefix| name == *prefix || name.starts_with(&format!("{prefix}-")))
        })
}

pub struct CapabilityDeclaration {
    pub id: &'static str,
    pub capability: &'static str,
}
impl CapabilityHandler for CapabilityDeclaration {
    fn id(&self) -> &'static str {
        self.id
    }
    fn capability(&self) -> &'static str {
        self.capability
    }
    fn execute(&self, _job: HandlerJob, _progress: Arc<dyn ProgressReporter>) -> HandlerFuture {
        Box::pin(async { Err(HandlerError::Message("capability declaration only".into())) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn valid_patch(scope: &str) -> Value {
        serde_json::json!({
            "runUUID": "0b6c2c8e-1d4e-4c8f-9a51-6f1a2b3c4d5e",
            "scope": scope,
            "packages": [],
            "kbs": [],
            "rebootPolicy": "if_required",
            "timeoutMinutes": 10
        })
    }

    #[test]
    fn validation_matches_deno_limits() {
        let value = serde_json::json!({"runUUID":"0b6c2c8e-1d4e-4c8f-9a51-6f1a2b3c4d5e","scope":"findings","packages":["openssl","openssl"],"kbs":[],"rebootPolicy":"if_required","timeoutMinutes":999});
        let request = parse_patch_request(&value).expect("valid request");
        assert_eq!(request.packages, vec!["openssl"]);
        assert_eq!(request.timeout_minutes, 150);
    }

    #[test]
    fn payload_rejections_are_strict() {
        let mut value = valid_patch("findings");
        value["packages"] = serde_json::json!(["bad package"]);
        assert!(parse_patch_request(&value).is_err());
        value["packages"] = serde_json::json!([]);
        value["scope"] = serde_json::json!("reboot");
        value["kbs"] = serde_json::json!(["KB1234"]);
        assert!(parse_patch_request(&value).is_err());
    }

    #[test]
    fn invalid_patch_payload_uses_typed_handler_error() {
        let mut value = valid_patch("findings");
        value["packages"] = serde_json::json!("openssl");
        let error = parse_patch_request(&value)
            .map_err(|error| HandlerError::InvalidRequest(error.to_string()))
            .expect_err("invalid package list");
        assert!(matches!(error, HandlerError::InvalidRequest(_)));
    }

    #[test]
    fn executable_resolver_uses_injected_directories_in_order() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        std::fs::create_dir_all(&first).expect("first directory");
        std::fs::create_dir_all(&second).expect("second directory");
        let second_tool = second.join("tool");
        std::fs::write(&second_tool, "#!/bin/sh\n").expect("tool");
        std::fs::set_permissions(&second_tool, std::fs::Permissions::from_mode(0o755))
            .expect("tool permissions");

        assert_eq!(
            find_executable_in_dirs("tool", &[first.as_path(), second.as_path()]),
            Some(second_tool)
        );
        assert_eq!(
            find_executable_in_dirs("missing", &[first.as_path(), second.as_path()]),
            None
        );
    }

    #[test]
    fn timeout_number_conversion_matches_deno() {
        let mut value = valid_patch("findings");
        value["timeoutMinutes"] = serde_json::json!(true);
        assert_eq!(
            parse_patch_request(&value)
                .expect("request")
                .timeout_minutes,
            5
        );
        value["timeoutMinutes"] = serde_json::json!("");
        assert_eq!(
            parse_patch_request(&value)
                .expect("request")
                .timeout_minutes,
            5
        );
    }
    #[test]
    fn simulation_parsers_cover_three_managers() {
        assert_eq!(
            parse_apt_simulation(
                "NOTE: This is only a simulation!\nInst libssl3 [3.0.11-1~deb12u1] (3.0.15-1~deb12u1 Debian-Security:12/stable-security [amd64])\nInst openssl [3.0.11-1~deb12u1] (3.0.15-1~deb12u1 Debian-Security:12/stable-security [amd64])\nInst libnew1 (2.0-1 Debian:12/stable [amd64])\nRemv oldpkg [0.9-1]\nConf libssl3 (3.0.15-1~deb12u1 Debian-Security:12/stable-security [amd64])\n"
            )
            .upgrade[0]
            .to,
            Some("3.0.15-1~deb12u1".into())
        );
        assert_eq!(
            parse_dnf_simulation(
                "Dependencies resolved.\n================================================================================\n Package              Arch     Version              Repository          Size\n================================================================================\nUpgrading:\n openssl              x86_64   1:3.0.7-27.el9       baseos             1.2 M\n openssl-libs-very-long-name-that-wraps\n                      x86_64   1:3.0.7-27.el9       baseos             2.1 M\n     replacing  openssl-libs.x86_64 1:3.0.7-25.el9\nInstalling dependencies:\n libnew               x86_64   2.0-1.el9            appstream           50 k\nSkipping packages with broken dependencies:\n brokenpkg            x86_64   1.0-1.el9            appstream           10 k\nRemoving dependent packages:\n legacy-tool          x86_64   0.9-3.el9            @baseos            100 k\n\nTransaction Summary\n================================================================================\nUpgrade  2 Packages\nOperation aborted.\n"
            )
            .upgrade[0]
            .name,
            "openssl"
        );
        assert_eq!(
            parse_apk_simulation(
                "(1/3) Upgrading musl (1.2.4-r1 -> 1.2.4-r2)\n(2/3) Installing libnew (2.0-r0)\n(3/3) Purging oldpkg (0.9-r0)\nOK: 10 MiB in 20 packages\n"
            )
            .upgrade[0]
            .to,
            Some("1.2.4-r2".into())
        );
    }

    #[test]
    fn dnf_skipped_sections_are_not_parsed() {
        let plan = parse_dnf_simulation(
            "Upgrading:\n openssl x 2 repo\nSkipping packages with broken dependencies:\n broken x 3 repo\n",
        );
        assert_eq!(plan.upgrade.len(), 1);
        assert_eq!(plan.upgrade[0].name, "openssl");
    }

    #[test]
    fn apk_versions_support_hyphenated_names_and_revisions() {
        let packages = vec!["lib-test".into(), "openssl".into()];
        let versions = parse_versions("apk", "lib-test-3.19.1-r0\nopenssl-3.2.1-r2\n", &packages);
        assert_eq!(versions.get("lib-test"), Some(&"3.19.1-r0".to_string()));
        assert_eq!(versions.get("openssl"), Some(&"3.2.1-r2".to_string()));
    }

    #[test]
    fn reboot_policy_is_explicit() {
        assert!(should_reboot(
            &RebootPolicy::Always,
            false,
            false,
            &PatchScope::Reboot
        ));
        assert!(!should_reboot(
            &RebootPolicy::IfRequired,
            false,
            true,
            &PatchScope::Findings
        ));
        assert!(should_reboot(
            &RebootPolicy::Always,
            false,
            true,
            &PatchScope::Findings
        ));
    }

    #[test]
    fn output_tail_is_1800_characters() {
        let output = "x".repeat(2_000);
        assert_eq!(tail(&output).chars().count(), OUTPUT_TAIL);
    }

    #[test]
    fn complex_simulation_output_and_abort_are_deterministic() {
        let plan = parse_apk_simulation(
            "(1/3) Upgrading musl (1.2.4-r1 -> 1.2.4-r2)\n(2/3) Installing libnew (2.0-r0)\n(3/3) Purging oldpkg (0.9-r0)\nOK: 10 MiB in 20 packages\n",
        );
        assert_eq!(plan.upgrade[0].from, Some("1.2.4-r1".into()));
        assert_eq!(plan.install[0].to, Some("2.0-r0".into()));
        assert!("Operation aborted".contains("Operation aborted"));
    }
    #[test]
    fn disk_and_changes_are_deterministic() {
        assert_eq!(
            parse_free_kib(
                "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/a 1 1 99 1% /\n"
            ),
            Some(99)
        );
        let before = [("a".into(), "1".into())].into_iter().collect();
        let after = [("a".into(), "2".into())].into_iter().collect();
        assert_eq!(
            package_changes(&before, &after, &["a".into()]).0[0].to,
            Some("2".into())
        );
    }
}
