use agent_rust_core::{
    client::{MigrationStatus, ProtocolClient},
    config::AgentConfig,
    identity::{self, StoredIdentity},
};
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const DENO_UUID: &str = "/var/lib/mnscloud/agent/agent.uuid";
const DENO_TOKEN: &str = "/var/lib/mnscloud/agent/agent.token";
const DENO_UNIT: &str = "mnscloud-agent.service";
const RUST_UNIT: &str = "mnscloud-agent-rust.service";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalStep {
    Started,
    Draining,
    Drained,
    IdentityImported,
    SourceStopped,
    Activated,
    TargetStarted,
    TargetVerified,
    Finished,
    RollingBack,
    RolledBack,
}

impl JournalStep {
    fn as_str(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Draining => "draining",
            Self::Drained => "drained",
            Self::IdentityImported => "identity_imported",
            Self::SourceStopped => "source_stopped",
            Self::Activated => "activated",
            Self::TargetStarted => "target_started",
            Self::TargetVerified => "target_verified",
            Self::Finished => "finished",
            Self::RollingBack => "rolling_back",
            Self::RolledBack => "rolled_back",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Journal {
    pub version: u32,
    pub direction: String,
    #[serde(rename = "agentUUID")]
    pub agent_uuid: String,
    #[serde(rename = "migrationUUID")]
    pub migration_uuid: String,
    pub step: String,
    #[serde(rename = "updatedAt")]
    pub updated_at: String,
    #[serde(
        rename = "previousRustIdentity",
        skip_serializing_if = "Option::is_none"
    )]
    pub previous_rust_identity: Option<bool>,
    #[serde(
        rename = "baselineHeartbeatAt",
        skip_serializing_if = "Option::is_none"
    )]
    pub baseline_heartbeat_at: Option<String>,
}

pub trait Steps {
    fn now(&self) -> String;
    fn drain(&mut self, target: &str) -> Result<MigrationStatus, String>;
    fn status(&mut self) -> Result<MigrationStatus, String>;
    fn activate(&mut self, uuid: &str, expected: &str) -> Result<MigrationStatus, String>;
    fn revert(&mut self, uuid: &str) -> Result<MigrationStatus, String>;
    fn finish(&mut self, uuid: &str, implementation: &str) -> Result<MigrationStatus, String>;
    fn systemctl(&mut self, verb: SystemctlVerb, unit: &str) -> Result<(), String>;
    fn sleep(&mut self, duration: Duration);
    fn progress(&self, message: &str);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemctlVerb {
    Stop,
    Disable,
    Enable,
    Start,
    Restart,
    IsActive,
}

impl SystemctlVerb {
    fn as_str(self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::Disable => "disable",
            Self::Enable => "enable",
            Self::Start => "start",
            Self::Restart => "restart",
            Self::IsActive => "is-active",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub drain_timeout: Duration,
    pub health_timeout: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            drain_timeout: Duration::from_secs(30 * 60),
            health_timeout: Duration::from_secs(180),
        }
    }
}

pub fn run_migrate(config_path: &str, options: Options) -> Result<(), String> {
    require_root()?;
    let config = AgentConfig::from_file(config_path).map_err(|e| e.to_string())?;
    if config.shadow_mode {
        return Err(
            "migration refused: set shadow_mode=false in the Rust agent configuration first".into(),
        );
    }
    let deno = read_deno_identity()?;
    let client = ProtocolClient::new(&config).map_err(|e| e.to_string())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let mut steps = ProductionSteps {
        client,
        identity: deno.clone(),
        runtime,
    };
    migrate(&mut steps, &config, deno, options)
}

pub fn run_rollback_to_deno(config_path: &str, options: Options) -> Result<(), String> {
    require_root()?;
    let config = AgentConfig::from_file(config_path).map_err(|e| e.to_string())?;
    // An interrupted Deno -> Rust migration may have stopped before the identity import, so it is
    // rolled back with the Deno identity; otherwise the Rust identity is the migrated Agent.
    let unfinished_to_rust =
        load_journal(&config.state_dir.join("migration.json"))?.is_some_and(|journal| {
            journal.direction == "to-rust"
                && journal.step != JournalStep::Finished.as_str()
                && journal.step != JournalStep::RolledBack.as_str()
        });
    let rust_identity = if unfinished_to_rust {
        read_deno_identity()?
    } else {
        identity::load(&config.identity_path)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Rust identity is missing".to_owned())?
    };
    let client = ProtocolClient::new(&config).map_err(|e| e.to_string())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let mut steps = ProductionSteps {
        client,
        identity: rust_identity,
        runtime,
    };
    rollback_to_deno(&mut steps, &config, options)
}

pub fn migrate<S: Steps>(
    steps: &mut S,
    config: &AgentConfig,
    deno: StoredIdentity,
    options: Options,
) -> Result<(), String> {
    let journal_path = config.state_dir.join("migration.json");
    let existing = load_journal(&journal_path)?;
    if let Some(existing) = existing.as_ref() {
        if existing.direction != "to-rust"
            || existing.agent_uuid != deno.agent_uuid
            || [
                JournalStep::Finished.as_str(),
                JournalStep::RolledBack.as_str(),
            ]
            .contains(&existing.step.as_str())
        {
            archive_journal(&journal_path)?;
        }
    }
    let mut journal = load_journal(&journal_path)?.unwrap_or_else(|| Journal {
        version: 1,
        direction: "to-rust".into(),
        agent_uuid: deno.agent_uuid.clone(),
        migration_uuid: String::new(),
        step: JournalStep::Started.as_str().into(),
        updated_at: steps.now(),
        previous_rust_identity: None,
        baseline_heartbeat_at: None,
    });
    save_journal(&journal_path, &journal)?;
    if matches!(journal.step.as_str(), "started" | "draining")
        && journal.previous_rust_identity.is_none()
    {
        let previous = backup_rust_identity(config, &deno)?;
        journal.previous_rust_identity = Some(previous);
        save_journal(&journal_path, &journal)?;
    }
    let result = migrate_steps(steps, config, &deno, &mut journal, &journal_path, options);
    if let Err(error) = result {
        let can_rollback = [
            JournalStep::Draining.as_str(),
            JournalStep::Drained.as_str(),
            JournalStep::IdentityImported.as_str(),
            JournalStep::SourceStopped.as_str(),
            JournalStep::Activated.as_str(),
            JournalStep::TargetStarted.as_str(),
            JournalStep::TargetVerified.as_str(),
        ]
        .contains(&journal.step.as_str());
        if can_rollback {
            eprintln!("migration failed: {error}; attempting rollback");
            if let Err(rollback_error) =
                rollback_after_failure(steps, config, &journal, &journal_path, options)
            {
                return Err(format!("{error}; {rollback_error}"));
            }
        }
        return Err(error);
    }
    println!(
        "{}",
        serde_json::json!({"status":"success", "direction":"to-rust", "agentUUID": deno.agent_uuid, "migrationUUID": journal.migration_uuid})
    );
    Ok(())
}

fn migrate_steps<S: Steps>(
    steps: &mut S,
    config: &AgentConfig,
    deno: &StoredIdentity,
    journal: &mut Journal,
    journal_path: &Path,
    options: Options,
) -> Result<(), String> {
    if before(journal, JournalStep::Drained) {
        journal.step = JournalStep::Draining.as_str().into();
        save_journal(journal_path, journal)?;
        let started = SystemTime::now();
        let mut response = steps.drain("rust")?;
        validate_drain_response(&response, "rust")?;
        journal.migration_uuid = response.migration_uuid.clone().unwrap_or_default();
        save_journal(journal_path, journal)?;
        while response.in_flight_count != 0 {
            if SystemTime::now()
                .duration_since(started)
                .unwrap_or_default()
                >= options.drain_timeout
            {
                return Err("drain timeout expired".into());
            }
            steps.progress(&format!(
                "draining: {} in-flight jobs",
                response.in_flight_count
            ));
            steps.sleep(Duration::from_secs(5));
            response = steps.status()?;
            if response.in_flight_count == 0 {
                break;
            }
        }
        journal.step = JournalStep::Drained.as_str().into();
        save_journal(journal_path, journal)?;
    }
    if before(journal, JournalStep::IdentityImported) {
        identity::store(&config.identity_path, deno).map_err(|e| e.to_string())?;
        let loaded = identity::load(&config.identity_path).map_err(|e| e.to_string())?;
        if loaded.as_ref() != Some(deno) {
            return Err("Rust identity verification failed after import".into());
        }
        journal.step = JournalStep::IdentityImported.as_str().into();
        save_journal(journal_path, journal)?;
    }
    if before(journal, JournalStep::SourceStopped) {
        steps.systemctl(SystemctlVerb::Stop, DENO_UNIT)?;
        steps.systemctl(SystemctlVerb::Disable, DENO_UNIT)?;
        journal.step = JournalStep::SourceStopped.as_str().into();
        save_journal(journal_path, journal)?;
    }
    if before(journal, JournalStep::Activated) {
        if journal.migration_uuid.is_empty() {
            return Err("migration UUID is missing from journal".into());
        }
        steps.activate(&journal.migration_uuid, "deno")?;
        journal.step = JournalStep::Activated.as_str().into();
        journal.updated_at = steps.now();
        save_journal(journal_path, journal)?;
    }
    if before(journal, JournalStep::TargetStarted) {
        let baseline = steps.status()?.last_heartbeat_at;
        journal.baseline_heartbeat_at = baseline;
        save_journal(journal_path, journal)?;
        steps.systemctl(SystemctlVerb::Enable, RUST_UNIT)?;
        steps.systemctl(SystemctlVerb::Restart, RUST_UNIT)?;
        journal.step = JournalStep::TargetStarted.as_str().into();
        save_journal(journal_path, journal)?;
    }
    if before(journal, JournalStep::TargetVerified) {
        wait_healthy(
            steps,
            "rust",
            RUST_UNIT,
            options.health_timeout,
            journal.baseline_heartbeat_at.as_deref(),
        )?;
        journal.step = JournalStep::TargetVerified.as_str().into();
        save_journal(journal_path, journal)?;
    }
    if journal.step != JournalStep::Finished.as_str() {
        steps.finish(&journal.migration_uuid, "rust")?;
        journal.step = JournalStep::Finished.as_str().into();
        save_journal(journal_path, journal)?;
    }
    Ok(())
}

pub fn rollback_to_deno<S: Steps>(
    steps: &mut S,
    config: &AgentConfig,
    options: Options,
) -> Result<(), String> {
    let journal_path = config.state_dir.join("migration.json");
    if let Some(journal) = load_journal(&journal_path)? {
        if journal.direction == "to-rust"
            && journal.step != JournalStep::Finished.as_str()
            && journal.step != JournalStep::RolledBack.as_str()
        {
            rollback_after_failure(steps, config, &journal, &journal_path, options)?;
            return Ok(());
        }
        if journal.direction != "to-deno"
            || [
                JournalStep::Finished.as_str(),
                JournalStep::RolledBack.as_str(),
            ]
            .contains(&journal.step.as_str())
        {
            archive_journal(&journal_path)?;
        }
    }
    let mut journal = load_journal(&journal_path)?.unwrap_or(Journal {
        version: 1,
        direction: "to-deno".into(),
        agent_uuid: String::new(),
        migration_uuid: String::new(),
        step: JournalStep::Started.as_str().into(),
        updated_at: steps.now(),
        previous_rust_identity: None,
        baseline_heartbeat_at: None,
    });
    let result = rollback_to_deno_steps(steps, &mut journal, &journal_path, options);
    if let Err(error) = result {
        let can_rollback = [
            JournalStep::Draining.as_str(),
            JournalStep::Drained.as_str(),
            JournalStep::SourceStopped.as_str(),
            JournalStep::Activated.as_str(),
            JournalStep::TargetStarted.as_str(),
            JournalStep::TargetVerified.as_str(),
        ]
        .contains(&journal.step.as_str());
        if can_rollback {
            eprintln!("rollback-to-deno failed: {error}; restoring Rust");
            if let Err(rollback_error) =
                rollback_to_rust_after_failure(steps, &mut journal, &journal_path, options)
            {
                return Err(format!("{error}; {rollback_error}"));
            }
        }
        return Err(error);
    }
    println!(
        "{}",
        serde_json::json!({"status":"success", "direction":"to-deno", "agentUUID": journal.agent_uuid, "migrationUUID": journal.migration_uuid})
    );
    Ok(())
}

fn rollback_to_deno_steps<S: Steps>(
    steps: &mut S,
    journal: &mut Journal,
    journal_path: &Path,
    options: Options,
) -> Result<(), String> {
    if before(journal, JournalStep::Drained) {
        journal.step = JournalStep::Draining.as_str().into();
        save_journal(journal_path, journal)?;
        let response = steps.drain("deno")?;
        validate_drain_response(&response, "deno")?;
        journal.agent_uuid = response.agent_uuid;
        journal.migration_uuid = response.migration_uuid.unwrap_or_default();
        save_journal(journal_path, journal)?;
        wait_drained(steps, journal, journal_path, options.drain_timeout)?;
    }
    if before(journal, JournalStep::SourceStopped) {
        steps.systemctl(SystemctlVerb::Stop, RUST_UNIT)?;
        steps.systemctl(SystemctlVerb::Disable, RUST_UNIT)?;
        journal.step = JournalStep::SourceStopped.as_str().into();
        save_journal(journal_path, journal)?;
    }
    if before(journal, JournalStep::Activated) {
        steps.activate(&journal.migration_uuid, "rust")?;
        journal.step = JournalStep::Activated.as_str().into();
        save_journal(journal_path, journal)?;
    }
    if before(journal, JournalStep::TargetStarted) {
        journal.baseline_heartbeat_at = steps.status()?.last_heartbeat_at;
        save_journal(journal_path, journal)?;
        steps.systemctl(SystemctlVerb::Enable, DENO_UNIT)?;
        steps.systemctl(SystemctlVerb::Start, DENO_UNIT)?;
        journal.step = JournalStep::TargetStarted.as_str().into();
        save_journal(journal_path, journal)?;
    }
    if before(journal, JournalStep::TargetVerified) {
        wait_healthy(
            steps,
            "deno",
            DENO_UNIT,
            options.health_timeout,
            journal.baseline_heartbeat_at.as_deref(),
        )?;
        journal.step = JournalStep::TargetVerified.as_str().into();
        save_journal(journal_path, journal)?;
    }
    if journal.step != JournalStep::Finished.as_str() {
        steps.finish(&journal.migration_uuid, "deno")?;
        journal.step = JournalStep::Finished.as_str().into();
        save_journal(journal_path, journal)?;
    }
    Ok(())
}

fn rollback_after_failure<S: Steps>(
    steps: &mut S,
    config: &AgentConfig,
    journal: &Journal,
    journal_path: &Path,
    options: Options,
) -> Result<(), String> {
    let mut journal = journal.clone();
    recover_migration_uuid(steps, &mut journal, "rust");
    let was_activated = journal.step == JournalStep::Activated.as_str()
        || journal.step == JournalStep::TargetStarted.as_str()
        || journal.step == JournalStep::TargetVerified.as_str();
    journal.step = JournalStep::RollingBack.as_str().into();
    save_journal(journal_path, &journal)?;
    let mut errors = Vec::new();
    if was_activated {
        if let Err(error) = steps.revert(&journal.migration_uuid) {
            errors.push(format!("revert: {error}"));
        }
    }
    if let Err(error) = steps.systemctl(SystemctlVerb::Stop, RUST_UNIT) {
        errors.push(format!("stop Rust: {error}"));
    }
    if let Err(error) = steps.systemctl(SystemctlVerb::Disable, RUST_UNIT) {
        errors.push(format!("disable Rust: {error}"));
    }
    if journal.previous_rust_identity == Some(true) {
        let backup = config
            .identity_path
            .with_file_name("identity.json.pre-migration");
        if backup.is_file() {
            if let Err(error) = fs::rename(backup, &config.identity_path) {
                errors.push(format!("restore Rust identity: {error}"));
            }
        }
    } else if journal.previous_rust_identity == Some(false) {
        match fs::remove_file(&config.identity_path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => errors.push(format!("remove imported Rust identity: {error}")),
        }
    }
    if let Err(error) = steps.systemctl(SystemctlVerb::Enable, DENO_UNIT) {
        errors.push(format!("enable Deno: {error}"));
    }
    journal.baseline_heartbeat_at = match steps.status() {
        Ok(status) => status.last_heartbeat_at,
        Err(error) => {
            errors.push(format!("read Deno baseline: {error}"));
            None
        }
    };
    if let Err(error) = save_journal(journal_path, &journal) {
        errors.push(format!("save rollback baseline: {error}"));
    }
    if let Err(error) = steps.systemctl(SystemctlVerb::Start, DENO_UNIT) {
        errors.push(format!("start Deno: {error}"));
    }
    if let Err(error) = wait_healthy(
        steps,
        "deno",
        DENO_UNIT,
        options.health_timeout,
        journal.baseline_heartbeat_at.as_deref(),
    ) {
        errors.push(format!("Deno health gate: {error}"));
    }
    if let Err(error) = steps.finish(&journal.migration_uuid, "deno") {
        errors.push(format!("finish Deno: {error}"));
    }
    journal.step = JournalStep::RolledBack.as_str().into();
    if let Err(error) = save_journal(journal_path, &journal) {
        errors.push(format!("save rolled-back journal: {error}"));
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!("rollback did not complete: {}", errors.join("; ")))
    }
}

fn rollback_to_rust_after_failure<S: Steps>(
    steps: &mut S,
    journal: &mut Journal,
    journal_path: &Path,
    options: Options,
) -> Result<(), String> {
    recover_migration_uuid(steps, journal, "deno");
    let mut errors = Vec::new();
    if journal.step == JournalStep::Activated.as_str()
        || journal.step == JournalStep::TargetStarted.as_str()
        || journal.step == JournalStep::TargetVerified.as_str()
    {
        if let Err(error) = steps.revert(&journal.migration_uuid) {
            errors.push(format!("revert: {error}"));
        }
    }
    if let Err(error) = steps.systemctl(SystemctlVerb::Stop, DENO_UNIT) {
        errors.push(format!("stop Deno: {error}"));
    }
    if let Err(error) = steps.systemctl(SystemctlVerb::Disable, DENO_UNIT) {
        errors.push(format!("disable Deno: {error}"));
    }
    journal.baseline_heartbeat_at = match steps.status() {
        Ok(status) => status.last_heartbeat_at,
        Err(error) => {
            errors.push(format!("read Rust baseline: {error}"));
            None
        }
    };
    if let Err(error) = save_journal(journal_path, journal) {
        errors.push(format!("save rollback baseline: {error}"));
    }
    if let Err(error) = steps.systemctl(SystemctlVerb::Enable, RUST_UNIT) {
        errors.push(format!("enable Rust: {error}"));
    }
    if let Err(error) = steps.systemctl(SystemctlVerb::Start, RUST_UNIT) {
        errors.push(format!("start Rust: {error}"));
    }
    if let Err(error) = wait_healthy(
        steps,
        "rust",
        RUST_UNIT,
        options.health_timeout,
        journal.baseline_heartbeat_at.as_deref(),
    ) {
        errors.push(format!("Rust health gate: {error}"));
    }
    if let Err(error) = steps.finish(&journal.migration_uuid, "rust") {
        errors.push(format!("finish Rust: {error}"));
    }
    journal.step = JournalStep::RolledBack.as_str().into();
    if let Err(error) = save_journal(journal_path, journal) {
        errors.push(format!("save rolled-back journal: {error}"));
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!("rollback did not complete: {}", errors.join("; ")))
    }
}

/// A drain whose response was lost leaves the journal without the migration UUID; the server
/// still knows it, so rollback recovers it from the status of a migration toward `target`.
fn recover_migration_uuid<S: Steps>(steps: &mut S, journal: &mut Journal, target: &str) {
    if !journal.migration_uuid.is_empty() {
        return;
    }
    if let Ok(status) = steps.status() {
        if status.migration_target.as_deref() == Some(target) {
            if let Some(uuid) = status.migration_uuid {
                journal.migration_uuid = uuid;
            }
        }
    }
}

fn wait_drained<S: Steps>(
    steps: &mut S,
    journal: &mut Journal,
    path: &Path,
    timeout: Duration,
) -> Result<(), String> {
    let started = SystemTime::now();
    loop {
        let status = steps.status()?;
        if status.in_flight_count == 0 {
            journal.step = JournalStep::Drained.as_str().into();
            save_journal(path, journal)?;
            return Ok(());
        }
        if SystemTime::now()
            .duration_since(started)
            .unwrap_or_default()
            >= timeout
        {
            return Err("drain timeout expired".into());
        }
        steps.progress(&format!(
            "draining: {} in-flight jobs",
            status.in_flight_count
        ));
        steps.sleep(Duration::from_secs(5));
    }
}

fn wait_healthy<S: Steps>(
    steps: &mut S,
    implementation: &str,
    unit: &str,
    timeout: Duration,
    baseline: Option<&str>,
) -> Result<(), String> {
    let started = SystemTime::now();
    loop {
        let status = steps.status()?;
        let heartbeat_ok = status.implementation == implementation
            && status.last_heartbeat_at.is_some()
            && status.last_heartbeat_at.as_deref() != baseline;
        if heartbeat_ok && steps.systemctl(SystemctlVerb::IsActive, unit).is_ok() {
            return Ok(());
        }
        if SystemTime::now()
            .duration_since(started)
            .unwrap_or_default()
            >= timeout
        {
            return Err(format!("{implementation} health gate timeout"));
        }
        steps.sleep(Duration::from_secs(5));
    }
}

fn before(journal: &Journal, step: JournalStep) -> bool {
    let order = [
        "started",
        "draining",
        "drained",
        "identity_imported",
        "source_stopped",
        "activated",
        "target_started",
        "target_verified",
        "finished",
    ];
    order
        .iter()
        .position(|v| *v == journal.step.as_str())
        .unwrap_or(0)
        < order
            .iter()
            .position(|v| *v == step.as_str())
            .unwrap_or(order.len())
}

fn load_journal(path: &Path) -> Result<Option<Journal>, String> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| e.to_string()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

fn archive_journal(path: &Path) -> Result<(), String> {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let archive = path.with_file_name(format!("migration.json.{timestamp}.done"));
    fs::rename(path, archive).map_err(|e| e.to_string())
}

fn validate_drain_response(
    response: &MigrationStatus,
    expected_target: &str,
) -> Result<(), String> {
    if response.migration_uuid.is_none() {
        return Err("drain response is missing migration_uuid".into());
    }
    if response.migration_target.as_deref() != Some(expected_target) {
        return Err(format!(
            "drain response migration_target is not {expected_target}"
        ));
    }
    Ok(())
}

fn save_journal(path: &Path, journal: &Journal) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "journal has no parent".to_owned())?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let tmp = parent.join(format!(".migration.json.{}.tmp", std::process::id()));
    let bytes = serde_json::to_vec_pretty(journal).map_err(|e| e.to_string())?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| e.to_string())?;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    use std::io::Write;
    file.write_all(&bytes).map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    drop(file);
    fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    fs::File::open(parent)
        .and_then(|file| file.sync_all())
        .map_err(|e| e.to_string())
}

fn require_root() -> Result<(), String> {
    if nix::unistd::geteuid().is_root() {
        Ok(())
    } else {
        Err("migration must run as root (euid 0 required)".into())
    }
}

fn read_deno_identity() -> Result<StoredIdentity, String> {
    validate_secure_file(Path::new(DENO_UUID), 4096)?;
    validate_secure_file(Path::new(DENO_TOKEN), 4096)?;
    let uuid = secure_line(Path::new(DENO_UUID))?;
    let token = secure_line(Path::new(DENO_TOKEN))?;
    if uuid::Uuid::parse_str(&uuid).is_err() {
        return Err("Deno identity UUID is invalid".into());
    }
    if token.is_empty() {
        return Err("Deno identity token is empty".into());
    }
    Ok(StoredIdentity {
        agent_uuid: uuid,
        agent_token: token,
    })
}

fn secure_line(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    if bytes.is_empty() || bytes.len() > 4096 {
        return Err(format!("{} is empty or too large", path.display()));
    }
    let text = String::from_utf8(bytes).map_err(|_| format!("{} is not UTF-8", path.display()))?;
    let line = text.trim_end_matches('\n').trim_end_matches('\r');
    if line.is_empty() || line.contains('\n') || line.contains('\r') {
        return Err(format!(
            "{} must contain one non-empty line",
            path.display()
        ));
    }
    Ok(line.to_owned())
}

fn validate_secure_file(path: &Path, max: usize) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !metadata.file_type().is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.len() as usize > max
    {
        return Err(format!("insecure identity file: {}", path.display()));
    }
    let mut current = PathBuf::from("/");
    for component in path.components() {
        if let std::path::Component::Normal(name) = component {
            current.push(name);
            let item = fs::symlink_metadata(&current).map_err(|e| e.to_string())?;
            let invalid_type = if current.as_path() == path {
                !item.file_type().is_file()
            } else {
                !item.file_type().is_dir()
            };
            if item.uid() != 0 || item.mode() & 0o022 != 0 || invalid_type {
                return Err(format!("insecure identity parent: {}", current.display()));
            }
        }
    }
    let _ = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn backup_rust_identity(config: &AgentConfig, deno: &StoredIdentity) -> Result<bool, String> {
    let Some(existing) = identity::load(&config.identity_path).map_err(|e| e.to_string())? else {
        return Ok(false);
    };
    if existing.agent_uuid == deno.agent_uuid {
        return Ok(false);
    }
    let backup = config
        .identity_path
        .with_file_name("identity.json.pre-migration");
    let mut destination = fs::OpenOptions::new();
    destination
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600);
    let mut destination = destination.open(&backup).map_err(|e| e.to_string())?;
    let mut source = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&config.identity_path)
        .map_err(|e| e.to_string())?;
    io::copy(&mut source, &mut destination).map_err(|e| e.to_string())?;
    destination.sync_all().map_err(|e| e.to_string())?;
    fs::set_permissions(&backup, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    Ok(true)
}

struct ProductionSteps {
    client: ProtocolClient,
    identity: StoredIdentity,
    runtime: tokio::runtime::Runtime,
}

impl Steps for ProductionSteps {
    fn now(&self) -> String {
        time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default()
    }
    fn drain(&mut self, target: &str) -> Result<MigrationStatus, String> {
        self.runtime
            .block_on(self.client.migration_drain(target, &self.identity))
            .map_err(|e| e.to_string())
    }
    fn status(&mut self) -> Result<MigrationStatus, String> {
        self.runtime
            .block_on(self.client.migration_status(&self.identity))
            .map_err(|e| e.to_string())
    }
    fn activate(&mut self, uuid: &str, expected: &str) -> Result<MigrationStatus, String> {
        self.runtime
            .block_on(
                self.client
                    .migration_activate(uuid, expected, &self.identity),
            )
            .map_err(|e| e.to_string())
    }
    fn revert(&mut self, uuid: &str) -> Result<MigrationStatus, String> {
        self.runtime
            .block_on(self.client.migration_revert(uuid, &self.identity))
            .map_err(|e| e.to_string())
    }
    fn finish(&mut self, uuid: &str, implementation: &str) -> Result<MigrationStatus, String> {
        self.runtime
            .block_on(
                self.client
                    .migration_finish(uuid, implementation, &self.identity),
            )
            .map_err(|e| e.to_string())
    }
    fn systemctl(&mut self, verb: SystemctlVerb, unit: &str) -> Result<(), String> {
        let allowed = [DENO_UNIT, RUST_UNIT];
        if !allowed.contains(&unit) {
            return Err("systemctl unit is not allowlisted".into());
        }
        let executable = if Path::new("/usr/bin/systemctl").is_file() {
            "/usr/bin/systemctl"
        } else {
            "/bin/systemctl"
        };
        let mut command = Command::new(executable);
        command.arg(verb.as_str());
        if verb == SystemctlVerb::IsActive {
            command.arg("--quiet");
        }
        let status = command.arg(unit).status().map_err(|e| e.to_string())?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("systemctl {} {} failed", verb.as_str(), unit))
        }
    }
    fn sleep(&mut self, duration: Duration) {
        std::thread::sleep(duration);
    }
    fn progress(&self, message: &str) {
        eprintln!("{message}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, VecDeque};

    struct FakeSteps {
        calls: Vec<String>,
        statuses: VecDeque<MigrationStatus>,
        drain_in_flight: VecDeque<u64>,
        failures: HashMap<String, String>,
        heartbeat_change_after: Option<SystemctlVerb>,
        heartbeat_changed: bool,
        default_implementation: String,
    }

    impl FakeSteps {
        fn status_value(
            implementation: &str,
            heartbeat: &str,
            in_flight_count: u64,
        ) -> MigrationStatus {
            MigrationStatus {
                agent_uuid: "11111111-1111-4111-8111-111111111111".into(),
                implementation: implementation.into(),
                migration_state: "switching".into(),
                migration_uuid: Some("migration-1".into()),
                migration_source: Some("deno".into()),
                migration_target: Some(
                    if implementation == "rust" {
                        "rust"
                    } else {
                        "deno"
                    }
                    .into(),
                ),
                draining: false,
                implementation_fenced: false,
                last_heartbeat_at: Some(heartbeat.into()),
                in_flight_count,
            }
        }

        fn with_statuses(statuses: Vec<MigrationStatus>) -> Self {
            Self {
                calls: Vec::new(),
                statuses: statuses.into(),
                drain_in_flight: VecDeque::new(),
                failures: HashMap::new(),
                heartbeat_change_after: None,
                heartbeat_changed: false,
                default_implementation: "rust".into(),
            }
        }

        fn with_drain_in_flight(mut self, values: Vec<u64>) -> Self {
            self.drain_in_flight = values.into();
            self
        }

        fn heartbeat_changes_after(mut self, verb: SystemctlVerb) -> Self {
            self.heartbeat_change_after = Some(verb);
            self
        }

        fn default_implementation(mut self, implementation: &str) -> Self {
            self.default_implementation = implementation.into();
            self
        }

        fn failing(mut self, call: &str) -> Self {
            self.failures.insert(call.into(), "injected failure".into());
            self
        }

        fn maybe_fail(&self, name: &str) -> Result<(), String> {
            self.failures.get(name).cloned().map_or(Ok(()), Err)
        }
    }

    impl Steps for FakeSteps {
        fn now(&self) -> String {
            "2027-01-02T00:00:00Z".into()
        }
        fn drain(&mut self, target: &str) -> Result<MigrationStatus, String> {
            self.calls.push(format!("drain:{target}"));
            self.maybe_fail(&format!("drain:{target}"))?;
            Ok(MigrationStatus {
                agent_uuid: "11111111-1111-4111-8111-111111111111".into(),
                implementation: if target == "rust" { "deno" } else { "rust" }.into(),
                migration_state: "switching".into(),
                migration_uuid: Some("migration-1".into()),
                migration_source: Some(if target == "rust" { "deno" } else { "rust" }.into()),
                migration_target: Some(target.into()),
                draining: true,
                implementation_fenced: false,
                last_heartbeat_at: Some("baseline".into()),
                in_flight_count: self.drain_in_flight.pop_front().unwrap_or(0),
            })
        }
        fn status(&mut self) -> Result<MigrationStatus, String> {
            self.calls.push("status".into());
            self.maybe_fail("status")?;
            let heartbeat = if self.heartbeat_changed {
                "changed"
            } else {
                "baseline"
            };
            if let Some(status) = self.statuses.pop_front() {
                Ok(status)
            } else {
                Ok(Self::status_value(
                    &self.default_implementation,
                    heartbeat,
                    0,
                ))
            }
        }
        fn activate(&mut self, uuid: &str, expected: &str) -> Result<MigrationStatus, String> {
            self.calls.push(format!("activate:{uuid}:{expected}"));
            self.maybe_fail(&format!("activate:{uuid}:{expected}"))?;
            Ok(Self::status_value(expected, "activated", 0))
        }
        fn revert(&mut self, uuid: &str) -> Result<MigrationStatus, String> {
            self.calls.push(format!("revert:{uuid}"));
            self.maybe_fail(&format!("revert:{uuid}"))?;
            Ok(Self::status_value("deno", "reverted", 0))
        }
        fn finish(&mut self, uuid: &str, implementation: &str) -> Result<MigrationStatus, String> {
            self.calls.push(format!("finish:{uuid}:{implementation}"));
            self.maybe_fail(&format!("finish:{uuid}:{implementation}"))?;
            Ok(Self::status_value(implementation, "finished", 0))
        }
        fn systemctl(&mut self, verb: SystemctlVerb, unit: &str) -> Result<(), String> {
            self.calls.push(format!("{}:{unit}", verb.as_str()));
            let result = self.maybe_fail(&format!("{}:{unit}", verb.as_str()));
            if result.is_ok() && self.heartbeat_change_after == Some(verb) {
                self.heartbeat_changed = true;
            }
            result
        }
        fn sleep(&mut self, _: Duration) {}
        fn progress(&self, _: &str) {}
    }

    #[test]
    fn journal_round_trip_is_private_and_atomic() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("migration.json");
        let journal = Journal {
            version: 1,
            direction: "to-rust".into(),
            agent_uuid: "u".into(),
            migration_uuid: "m".into(),
            step: "started".into(),
            updated_at: "now".into(),
            previous_rust_identity: Some(false),
            baseline_heartbeat_at: None,
        };
        save_journal(&path, &journal).unwrap();
        assert_eq!(load_journal(&path).unwrap(), Some(journal));
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn migration_fake_orders_drain_identity_services_and_finish() {
        let dir = tempfile::tempdir().unwrap();
        let config = AgentConfig {
            identity_path: dir.path().join("identity.json"),
            state_dir: dir.path().join("state"),
            ..AgentConfig::default()
        };
        let mut steps = FakeSteps::with_statuses(vec![
            FakeSteps::status_value("deno", "baseline", 0),
            FakeSteps::status_value("rust", "changed", 0),
        ]);
        let deno = StoredIdentity {
            agent_uuid: "11111111-1111-4111-8111-111111111111".into(),
            agent_token: "token".into(),
        };
        migrate(
            &mut steps,
            &config,
            deno,
            Options {
                drain_timeout: Duration::from_secs(1),
                health_timeout: Duration::from_secs(1),
            },
        )
        .unwrap();
        assert!(
            steps
                .calls
                .iter()
                .position(|v| v.starts_with("drain:"))
                .unwrap()
                < steps
                    .calls
                    .iter()
                    .position(|v| v == "stop:mnscloud-agent.service")
                    .unwrap()
        );
        assert!(steps.calls.iter().any(|v| v == "finish:migration-1:rust"));
    }

    #[test]
    fn drain_requires_uuid_and_expected_target() {
        let response = MigrationStatus {
            agent_uuid: "u".into(),
            implementation: "deno".into(),
            migration_state: "switching".into(),
            migration_uuid: None,
            migration_source: Some("deno".into()),
            migration_target: Some("rust".into()),
            draining: true,
            implementation_fenced: false,
            last_heartbeat_at: None,
            in_flight_count: 0,
        };
        assert!(validate_drain_response(&response, "rust").is_err());
    }

    #[test]
    fn finished_journal_is_archived_before_new_migration() {
        let dir = tempfile::tempdir().unwrap();
        let config = AgentConfig {
            identity_path: dir.path().join("identity.json"),
            state_dir: dir.path().join("state"),
            ..AgentConfig::default()
        };
        let path = config.state_dir.join("migration.json");
        save_journal(
            &path,
            &Journal {
                version: 1,
                direction: "to-rust".into(),
                agent_uuid: "u".into(),
                migration_uuid: "old".into(),
                step: "finished".into(),
                updated_at: "now".into(),
                previous_rust_identity: Some(false),
                baseline_heartbeat_at: None,
            },
        )
        .unwrap();
        let deno = StoredIdentity {
            agent_uuid: "11111111-1111-4111-8111-111111111111".into(),
            agent_token: "token".into(),
        };
        let mut steps = FakeSteps::with_statuses(vec![
            FakeSteps::status_value("deno", "baseline", 0),
            FakeSteps::status_value("rust", "changed", 0),
        ]);
        migrate(
            &mut steps,
            &config,
            deno,
            Options {
                drain_timeout: Duration::from_secs(1),
                health_timeout: Duration::from_secs(1),
            },
        )
        .unwrap();
        assert!(fs::read_dir(config.state_dir).unwrap().any(|entry| entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".done")));
    }

    #[test]
    fn identity_validation_rejects_symlink_and_group_writable_file() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, "value\n").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(validate_secure_file(&link, 4096).is_err());
        let writable = dir.path().join("writable");
        fs::write(&writable, "value\n").unwrap();
        fs::set_permissions(&writable, fs::Permissions::from_mode(0o660)).unwrap();
        assert!(validate_secure_file(&writable, 4096).is_err());
    }

    #[test]
    fn identity_lines_reject_bad_uuid_and_empty_token() {
        assert!(uuid::Uuid::parse_str("not-a-uuid").is_err());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        fs::write(&path, "\n").unwrap();
        assert!(secure_line(&path).is_err());
    }

    fn test_config(dir: &tempfile::TempDir) -> AgentConfig {
        AgentConfig {
            identity_path: dir.path().join("identity.json"),
            state_dir: dir.path().join("state"),
            ..AgentConfig::default()
        }
    }

    fn deno_identity() -> StoredIdentity {
        StoredIdentity {
            agent_uuid: "11111111-1111-4111-8111-111111111111".into(),
            agent_token: "deno-token".into(),
        }
    }

    fn fast_options() -> Options {
        Options {
            drain_timeout: Duration::from_secs(1),
            health_timeout: Duration::from_secs(1),
        }
    }

    fn save_test_journal(config: &AgentConfig, journal: Journal) {
        save_journal(&config.state_dir.join("migration.json"), &journal).unwrap();
    }

    fn test_journal(step: JournalStep, migration_uuid: &str, previous: Option<bool>) -> Journal {
        Journal {
            version: 1,
            direction: "to-rust".into(),
            agent_uuid: deno_identity().agent_uuid,
            migration_uuid: migration_uuid.into(),
            step: step.as_str().into(),
            updated_at: "now".into(),
            previous_rust_identity: previous,
            baseline_heartbeat_at: None,
        }
    }

    #[test]
    fn migrate_happy_path_records_order_and_imports_deno_identity() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(&dir);
        let mut steps = FakeSteps::with_statuses(vec![
            FakeSteps::status_value("deno", "draining", 0),
            FakeSteps::status_value("deno", "baseline", 0),
        ])
        .with_drain_in_flight(vec![1])
        .heartbeat_changes_after(SystemctlVerb::Restart);

        migrate(&mut steps, &config, deno_identity(), fast_options()).unwrap();

        assert_eq!(
            steps.calls,
            vec![
                "drain:rust",
                "status",
                "stop:mnscloud-agent.service",
                "disable:mnscloud-agent.service",
                "activate:migration-1:deno",
                "status",
                "enable:mnscloud-agent-rust.service",
                "restart:mnscloud-agent-rust.service",
                "status",
                "is-active:mnscloud-agent-rust.service",
                "finish:migration-1:rust",
            ]
        );
        assert_eq!(
            identity::load(&config.identity_path).unwrap(),
            Some(deno_identity())
        );
        assert_eq!(
            load_journal(&config.state_dir.join("migration.json"))
                .unwrap()
                .unwrap()
                .step,
            JournalStep::Finished.as_str()
        );
    }

    #[test]
    fn migrate_health_gate_failure_rolls_back_and_removes_imported_identity() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(&dir);
        let mut steps = FakeSteps::with_statuses(vec![
            FakeSteps::status_value("deno", "baseline", 0),
            FakeSteps::status_value("rust", "baseline", 0),
            FakeSteps::status_value("deno", "baseline", 0),
            FakeSteps::status_value("deno", "baseline", 0),
        ]);
        let result = migrate(
            &mut steps,
            &config,
            deno_identity(),
            Options {
                drain_timeout: Duration::from_secs(1),
                health_timeout: Duration::ZERO,
            },
        );

        assert!(result.is_err());
        assert!(steps.calls.iter().any(|call| call == "revert:migration-1"));
        assert!(steps
            .calls
            .iter()
            .any(|call| call == "stop:mnscloud-agent-rust.service"));
        assert!(steps
            .calls
            .iter()
            .any(|call| call == "enable:mnscloud-agent.service"));
        assert!(steps
            .calls
            .iter()
            .any(|call| call == "start:mnscloud-agent.service"));
        assert!(steps
            .calls
            .iter()
            .any(|call| call == "finish:migration-1:deno"));
        assert!(!config.identity_path.exists());
        assert_eq!(
            load_journal(&config.state_dir.join("migration.json"))
                .unwrap()
                .unwrap()
                .step,
            JournalStep::RolledBack.as_str()
        );
    }

    #[test]
    fn migrate_resumes_from_source_stopped_without_redraining_or_stopping_deno() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(&dir);
        save_test_journal(
            &config,
            test_journal(JournalStep::SourceStopped, "migration-1", Some(false)),
        );
        let mut steps = FakeSteps::with_statuses(vec![
            FakeSteps::status_value("deno", "baseline", 0),
            FakeSteps::status_value("rust", "changed", 0),
        ]);

        migrate(&mut steps, &config, deno_identity(), fast_options()).unwrap();

        assert!(!steps.calls.iter().any(|call| call.starts_with("drain:")));
        assert!(!steps
            .calls
            .iter()
            .any(|call| call == "stop:mnscloud-agent.service"));
        assert_eq!(
            steps
                .calls
                .iter()
                .filter(|call| call.starts_with("activate:"))
                .count(),
            1
        );
    }

    #[test]
    fn migrate_resumes_from_activated_without_redraining_or_reactivating() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(&dir);
        save_test_journal(
            &config,
            test_journal(JournalStep::Activated, "migration-1", Some(false)),
        );
        let mut steps = FakeSteps::with_statuses(vec![
            FakeSteps::status_value("deno", "baseline", 0),
            FakeSteps::status_value("rust", "changed", 0),
        ]);

        migrate(&mut steps, &config, deno_identity(), fast_options()).unwrap();

        assert!(!steps.calls.iter().any(|call| call.starts_with("drain:")));
        assert!(!steps.calls.iter().any(|call| call.starts_with("activate:")));
        assert!(steps
            .calls
            .iter()
            .any(|call| call == "enable:mnscloud-agent-rust.service"));
        assert!(steps
            .calls
            .iter()
            .any(|call| call == "restart:mnscloud-agent-rust.service"));
        assert!(steps
            .calls
            .iter()
            .any(|call| call == "finish:migration-1:rust"));
    }

    #[test]
    fn migrate_backs_up_existing_rust_identity_and_restores_it_on_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(&dir);
        let old = StoredIdentity {
            agent_uuid: "22222222-2222-4222-8222-222222222222".into(),
            agent_token: "rust-token".into(),
        };
        identity::store(&config.identity_path, &old).unwrap();
        let mut steps = FakeSteps::with_statuses(vec![
            FakeSteps::status_value("deno", "baseline", 0),
            FakeSteps::status_value("rust", "baseline", 0),
            FakeSteps::status_value("deno", "baseline", 0),
            FakeSteps::status_value("deno", "baseline", 0),
        ]);
        let result = migrate(
            &mut steps,
            &config,
            deno_identity(),
            Options {
                drain_timeout: Duration::from_secs(1),
                health_timeout: Duration::ZERO,
            },
        );

        assert!(result.is_err());
        assert_eq!(identity::load(&config.identity_path).unwrap(), Some(old));
        assert!(!config
            .identity_path
            .with_file_name("identity.json.pre-migration")
            .exists());
    }

    #[test]
    fn rollback_to_deno_happy_path_records_full_order() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(&dir);
        let mut steps =
            FakeSteps::with_statuses(vec![FakeSteps::status_value("rust", "baseline", 0)])
                .heartbeat_changes_after(SystemctlVerb::Start)
                .default_implementation("deno");

        rollback_to_deno(&mut steps, &config, fast_options()).unwrap();

        assert_eq!(
            steps.calls,
            vec![
                "drain:deno",
                "status",
                "stop:mnscloud-agent-rust.service",
                "disable:mnscloud-agent-rust.service",
                "activate:migration-1:rust",
                "status",
                "enable:mnscloud-agent.service",
                "start:mnscloud-agent.service",
                "status",
                "is-active:mnscloud-agent.service",
                "finish:migration-1:deno",
            ]
        );
    }

    #[test]
    fn rollback_to_deno_health_failure_restores_rust() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(&dir);
        save_test_journal(
            &config,
            Journal {
                direction: "to-deno".into(),
                step: JournalStep::Activated.as_str().into(),
                migration_uuid: "migration-1".into(),
                ..test_journal(JournalStep::Started, "migration-1", None)
            },
        );
        let mut steps = FakeSteps::with_statuses(vec![
            FakeSteps::status_value("rust", "baseline", 0),
            FakeSteps::status_value("deno", "baseline", 0),
            FakeSteps::status_value("rust", "baseline", 0),
        ]);
        let result = rollback_to_deno(
            &mut steps,
            &config,
            Options {
                drain_timeout: Duration::from_secs(1),
                health_timeout: Duration::ZERO,
            },
        );

        assert!(result.is_err());
        assert!(steps.calls.iter().any(|call| call == "revert:migration-1"));
        assert!(steps
            .calls
            .iter()
            .any(|call| call == "stop:mnscloud-agent.service"));
        assert!(steps
            .calls
            .iter()
            .any(|call| call == "disable:mnscloud-agent.service"));
        assert!(steps
            .calls
            .iter()
            .any(|call| call == "enable:mnscloud-agent-rust.service"));
        assert!(steps
            .calls
            .iter()
            .any(|call| call == "start:mnscloud-agent-rust.service"));
        assert!(steps
            .calls
            .iter()
            .any(|call| call == "finish:migration-1:rust"));
    }

    #[test]
    fn migrate_drain_timeout_rolls_back_without_stopping_deno() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(&dir);
        let mut steps = FakeSteps::with_statuses(vec![
            FakeSteps::status_value("deno", "baseline", 1),
            FakeSteps::status_value("deno", "baseline", 0),
            FakeSteps::status_value("deno", "changed", 0),
        ])
        .with_drain_in_flight(vec![1])
        .failing("status");
        let result = migrate(
            &mut steps,
            &config,
            deno_identity(),
            Options {
                drain_timeout: Duration::ZERO,
                health_timeout: Duration::ZERO,
            },
        );

        assert!(result.is_err());
        assert!(!steps
            .calls
            .iter()
            .any(|call| call == "stop:mnscloud-agent.service"));
        assert!(steps
            .calls
            .iter()
            .any(|call| call == "finish:migration-1:deno"));
    }
}
