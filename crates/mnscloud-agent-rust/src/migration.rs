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
    #[serde(rename = "previousRustIdentity", skip_serializing_if = "Option::is_none")]
    pub previous_rust_identity: Option<bool>,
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
        return Err("migration refused: set shadow_mode=false in the Rust agent configuration first".into());
    }
    let deno = read_deno_identity()?;
    let client = ProtocolClient::new(&config).map_err(|e| e.to_string())?;
    let runtime = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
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
    let rust_identity = identity::load(&config.identity_path)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Rust identity is missing".to_owned())?;
    let client = ProtocolClient::new(&config).map_err(|e| e.to_string())?;
    let runtime = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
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
    let mut journal = load_journal(&journal_path)?.unwrap_or_else(|| Journal {
        version: 1,
        direction: "to-rust".into(),
        agent_uuid: deno.agent_uuid.clone(),
        migration_uuid: String::new(),
        step: JournalStep::Started.as_str().into(),
        updated_at: steps.now(),
        previous_rust_identity: None,
    });
    save_journal(&journal_path, &journal)?;
    let previous = backup_rust_identity(config, &deno)?;
    if previous {
        journal.previous_rust_identity = Some(true);
        save_journal(&journal_path, &journal)?;
    }
    let result = migrate_steps(steps, config, &deno, &mut journal, &journal_path, options);
    if let Err(error) = result {
        let can_rollback = [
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
            let _ = rollback_after_failure(steps, config, &journal, &journal_path, options);
        }
        return Err(error);
    }
    println!("{}", serde_json::json!({"status":"success", "direction":"to-rust", "agentUUID": deno.agent_uuid, "migrationUUID": journal.migration_uuid}));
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
        journal.migration_uuid = response.migration_uuid.clone().unwrap_or_default();
        while response.in_flight_count != 0 {
            if SystemTime::now().duration_since(started).unwrap_or_default() >= options.drain_timeout {
                return Err("drain timeout expired".into());
            }
            steps.progress(&format!("draining: {} in-flight jobs", response.in_flight_count));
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
        let activated_at = SystemTime::now();
        journal.step = JournalStep::Activated.as_str().into();
        journal.updated_at = steps.now();
        save_journal(journal_path, journal)?;
    }
    if before(journal, JournalStep::TargetStarted) {
        steps.systemctl(SystemctlVerb::Enable, RUST_UNIT)?;
        steps.systemctl(SystemctlVerb::Restart, RUST_UNIT)?;
        journal.step = JournalStep::TargetStarted.as_str().into();
        save_journal(journal_path, journal)?;
    }
    if before(journal, JournalStep::TargetVerified) {
        wait_healthy(steps, "rust", RUST_UNIT, options.health_timeout, activated_at)?;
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
        if journal.direction == "to-rust" && journal.step != JournalStep::Finished.as_str()
            && journal.step != JournalStep::RolledBack.as_str()
        {
            rollback_after_failure(steps, config, &journal, &journal_path, options)?;
            return Ok(());
        }
    }
    let mut journal = Journal {
        version: 1,
        direction: "to-deno".into(),
        agent_uuid: String::new(),
        migration_uuid: String::new(),
        step: JournalStep::Started.as_str().into(),
        updated_at: steps.now(),
        previous_rust_identity: None,
    };
    let response = steps.drain("deno")?;
    journal.agent_uuid = response.agent_uuid.clone();
    journal.migration_uuid = response.migration_uuid.clone().unwrap_or_default();
    journal.step = JournalStep::Draining.as_str().into();
    save_journal(&journal_path, &journal)?;
    wait_drained(steps, &mut journal, &journal_path, options.drain_timeout)?;
    steps.systemctl(SystemctlVerb::Stop, RUST_UNIT)?;
    steps.systemctl(SystemctlVerb::Disable, RUST_UNIT)?;
    journal.step = JournalStep::SourceStopped.as_str().into();
    save_journal(&journal_path, &journal)?;
    steps.activate(&journal.migration_uuid, "rust")?;
    journal.step = JournalStep::Activated.as_str().into();
    save_journal(&journal_path, &journal)?;
    if let Err(error) = finish_rollback_to_deno(steps, &journal, options) {
        eprintln!("rollback-to-deno failed after activation: {error}; restoring Rust");
        let _ = steps.revert(&journal.migration_uuid);
        let _ = steps.systemctl(SystemctlVerb::Stop, DENO_UNIT);
        let _ = steps.systemctl(SystemctlVerb::Enable, RUST_UNIT);
        let _ = steps.systemctl(SystemctlVerb::Start, RUST_UNIT);
        let _ = steps.finish(&journal.migration_uuid, "rust");
        return Err(error);
    }
    journal.step = JournalStep::Finished.as_str().into();
    save_journal(&journal_path, &journal)?;
    println!("{}", serde_json::json!({"status":"success", "direction":"to-deno", "agentUUID": journal.agent_uuid, "migrationUUID": journal.migration_uuid}));
    Ok(())
}

fn finish_rollback_to_deno<S: Steps>(
    steps: &mut S,
    journal: &Journal,
    options: Options,
) -> Result<(), String> {
    steps.systemctl(SystemctlVerb::Enable, DENO_UNIT)?;
    steps.systemctl(SystemctlVerb::Start, DENO_UNIT)?;
    wait_healthy(steps, "deno", DENO_UNIT, options.health_timeout, SystemTime::now())?;
    steps.finish(&journal.migration_uuid, "deno")?;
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
    let was_activated = journal.step == JournalStep::Activated.as_str()
        || journal.step == JournalStep::TargetStarted.as_str()
        || journal.step == JournalStep::TargetVerified.as_str();
    journal.step = JournalStep::RollingBack.as_str().into();
    save_journal(journal_path, &journal)?;
    if was_activated {
        let _ = steps.revert(&journal.migration_uuid);
    }
    let _ = steps.systemctl(SystemctlVerb::Stop, RUST_UNIT);
    if journal.previous_rust_identity == Some(true) {
        let backup = config.identity_path.with_file_name("identity.json.pre-migration");
        if backup.is_file() {
            fs::rename(backup, &config.identity_path).map_err(|e| e.to_string())?;
        }
    }
    let _ = steps.systemctl(SystemctlVerb::Enable, DENO_UNIT);
    let _ = steps.systemctl(SystemctlVerb::Start, DENO_UNIT);
    let _ = wait_healthy(steps, "deno", DENO_UNIT, options.health_timeout, SystemTime::now());
    let _ = steps.finish(&journal.migration_uuid, "deno");
    journal.step = JournalStep::RolledBack.as_str().into();
    save_journal(journal_path, &journal)
}

fn wait_drained<S: Steps>(steps: &mut S, journal: &mut Journal, path: &Path, timeout: Duration) -> Result<(), String> {
    let started = SystemTime::now();
    loop {
        let status = steps.status()?;
        if status.in_flight_count == 0 {
            journal.step = JournalStep::Drained.as_str().into();
            save_journal(path, journal)?;
            return Ok(());
        }
        if SystemTime::now().duration_since(started).unwrap_or_default() >= timeout {
            return Err("drain timeout expired".into());
        }
        steps.progress(&format!("draining: {} in-flight jobs", status.in_flight_count));
        steps.sleep(Duration::from_secs(5));
    }
}

fn wait_healthy<S: Steps>(steps: &mut S, implementation: &str, unit: &str, timeout: Duration, since: SystemTime) -> Result<(), String> {
    let started = SystemTime::now();
    loop {
        let status = steps.status()?;
        let heartbeat_ok = status.implementation == implementation
            && status
                .last_heartbeat_at
                .as_deref()
                .and_then(parse_timestamp)
                .is_some_and(|heartbeat| heartbeat > since);
        if heartbeat_ok && steps.systemctl(SystemctlVerb::IsActive, unit).is_ok() {
            return Ok(());
        }
        if SystemTime::now().duration_since(started).unwrap_or_default() >= timeout {
            return Err(format!("{implementation} health gate timeout"));
        }
        steps.sleep(Duration::from_secs(5));
    }
}

fn before(journal: &Journal, step: JournalStep) -> bool {
    let order = ["started", "draining", "drained", "identity_imported", "source_stopped", "activated", "target_started", "target_verified", "finished"];
    order.iter().position(|v| *v == journal.step.as_str()).unwrap_or(0)
        < order.iter().position(|v| *v == step.as_str()).unwrap_or(order.len())
}

fn parse_timestamp(value: &str) -> Option<SystemTime> {
    let parsed = if let Ok(value) = time::OffsetDateTime::parse(
        value,
        &time::format_description::well_known::Rfc3339,
    ) {
        value
    } else {
        let fractional = time::format_description::parse(
            "[year]-[month]-[day] [hour]:[minute]:[second].[subsecond]",
        )
        .ok()?;
        if let Ok(value) = time::PrimitiveDateTime::parse(value, &fractional) {
            value.assume_utc()
        } else {
            let format = time::format_description::parse(
            "[year]-[month]-[day] [hour]:[minute]:[second]",
            )
            .ok()?;
            time::PrimitiveDateTime::parse(value, &format).ok()?.assume_utc()
        }
    };
    let seconds = parsed.unix_timestamp();
    if seconds < 0 {
        return UNIX_EPOCH.checked_sub(Duration::from_secs(seconds.unsigned_abs()));
    }
    UNIX_EPOCH.checked_add(Duration::from_secs(seconds as u64))
}

fn load_journal(path: &Path) -> Result<Option<Journal>, String> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(|e| e.to_string()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

fn save_journal(path: &Path, journal: &Journal) -> Result<(), String> {
    let parent = path.parent().ok_or_else(|| "journal has no parent".to_owned())?;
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
    file.set_permissions(fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    use std::io::Write;
    file.write_all(&bytes).map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    drop(file);
    fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    fs::File::open(parent).and_then(|file| file.sync_all()).map_err(|e| e.to_string())
}

fn require_root() -> Result<(), String> {
    if nix::unistd::geteuid().is_root() { Ok(()) } else { Err("migration must run as root (euid 0 required)".into()) }
}

fn read_deno_identity() -> Result<StoredIdentity, String> {
    validate_secure_file(Path::new(DENO_UUID), 4096)?;
    validate_secure_file(Path::new(DENO_TOKEN), 4096)?;
    let uuid = secure_line(Path::new(DENO_UUID))?;
    let token = secure_line(Path::new(DENO_TOKEN))?;
    if uuid::Uuid::parse_str(&uuid).is_err() { return Err("Deno identity UUID is invalid".into()); }
    if token.is_empty() { return Err("Deno identity token is empty".into()); }
    Ok(StoredIdentity { agent_uuid: uuid, agent_token: token })
}

fn secure_line(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    if bytes.is_empty() || bytes.len() > 4096 { return Err(format!("{} is empty or too large", path.display())); }
    let text = String::from_utf8(bytes).map_err(|_| format!("{} is not UTF-8", path.display()))?;
    let line = text.trim_end_matches('\n').trim_end_matches('\r');
    if line.is_empty() || line.contains('\n') || line.contains('\r') { return Err(format!("{} must contain one non-empty line", path.display())); }
    Ok(line.to_owned())
}

fn validate_secure_file(path: &Path, max: usize) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !metadata.file_type().is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 || metadata.len() as usize > max {
        return Err(format!("insecure identity file: {}", path.display()));
    }
    let mut current = PathBuf::from("/");
    for component in path.components() {
        if let std::path::Component::Normal(name) = component {
            current.push(name);
            let item = fs::symlink_metadata(&current).map_err(|e| e.to_string())?;
            if item.uid() != 0 || item.mode() & 0o022 != 0 || (!current.as_path().eq(path) && !item.file_type().is_dir()) {
                return Err(format!("insecure identity parent: {}", current.display()));
            }
        }
    }
    let _ = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path).map_err(|e| e.to_string())?;
    Ok(())
}

fn backup_rust_identity(config: &AgentConfig, deno: &StoredIdentity) -> Result<bool, String> {
    let Some(existing) = identity::load(&config.identity_path).map_err(|e| e.to_string())? else { return Ok(false); };
    if existing.agent_uuid == deno.agent_uuid { return Ok(false); }
    let backup = config.identity_path.with_file_name("identity.json.pre-migration");
    fs::copy(&config.identity_path, &backup).map_err(|e| e.to_string())?;
    fs::set_permissions(&backup, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    Ok(true)
}

struct ProductionSteps {
    client: ProtocolClient,
    identity: StoredIdentity,
    runtime: tokio::runtime::Runtime,
}

impl Steps for ProductionSteps {
    fn now(&self) -> String { time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default() }
    fn drain(&mut self, target: &str) -> Result<MigrationStatus, String> { self.runtime.block_on(self.client.migration_drain(target, &self.identity)).map_err(|e| e.to_string()) }
    fn status(&mut self) -> Result<MigrationStatus, String> { self.runtime.block_on(self.client.migration_status(&self.identity)).map_err(|e| e.to_string()) }
    fn activate(&mut self, uuid: &str, expected: &str) -> Result<MigrationStatus, String> { self.runtime.block_on(self.client.migration_activate(uuid, expected, &self.identity)).map_err(|e| e.to_string()) }
    fn revert(&mut self, uuid: &str) -> Result<MigrationStatus, String> { self.runtime.block_on(self.client.migration_revert(uuid, &self.identity)).map_err(|e| e.to_string()) }
    fn finish(&mut self, uuid: &str, implementation: &str) -> Result<MigrationStatus, String> { self.runtime.block_on(self.client.migration_finish(uuid, implementation, &self.identity)).map_err(|e| e.to_string()) }
    fn systemctl(&mut self, verb: SystemctlVerb, unit: &str) -> Result<(), String> {
        let allowed = [DENO_UNIT, RUST_UNIT];
        if !allowed.contains(&unit) { return Err("systemctl unit is not allowlisted".into()); }
        let executable = if Path::new("/usr/bin/systemctl").is_file() { "/usr/bin/systemctl" } else { "/bin/systemctl" };
        let mut command = Command::new(executable);
        command.arg(verb.as_str());
        if verb == SystemctlVerb::IsActive {
            command.arg("--quiet");
        }
        let status = command.arg(unit).status().map_err(|e| e.to_string())?;
        if status.success() { Ok(()) } else { Err(format!("systemctl {} {} failed", verb.as_str(), unit)) }
    }
    fn sleep(&mut self, duration: Duration) { std::thread::sleep(duration); }
    fn progress(&self, message: &str) { eprintln!("{message}"); }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeSteps {
        calls: Vec<String>,
        drain_statuses: Vec<u64>,
    }

    impl FakeSteps {
        fn status_value(&mut self) -> u64 {
            self.drain_statuses.pop().unwrap_or(0)
        }

        fn status_for(&mut self, implementation: &str) -> MigrationStatus {
            MigrationStatus {
                agent_uuid: "11111111-1111-4111-8111-111111111111".into(),
                implementation: implementation.into(),
                migration_state: "switching".into(),
                migration_uuid: Some("migration-1".into()),
                migration_source: Some("deno".into()),
                migration_target: Some("rust".into()),
                draining: false,
                implementation_fenced: false,
                last_heartbeat_at: Some("2099-01-01T00:00:00Z".into()),
                in_flight_count: self.status_value(),
            }
        }
    }

    impl Steps for FakeSteps {
        fn now(&self) -> String { "2027-01-02T00:00:00Z".into() }
        fn drain(&mut self, target: &str) -> Result<MigrationStatus, String> {
            self.calls.push(format!("drain:{target}"));
            Ok(self.status_for("deno"))
        }
        fn status(&mut self) -> Result<MigrationStatus, String> {
            self.calls.push("status".into());
            Ok(self.status_for("rust"))
        }
        fn activate(&mut self, uuid: &str, expected: &str) -> Result<MigrationStatus, String> {
            self.calls.push(format!("activate:{uuid}:{expected}"));
            Ok(self.status_for("deno"))
        }
        fn revert(&mut self, uuid: &str) -> Result<MigrationStatus, String> {
            self.calls.push(format!("revert:{uuid}"));
            Ok(self.status_for("deno"))
        }
        fn finish(&mut self, uuid: &str, implementation: &str) -> Result<MigrationStatus, String> {
            self.calls.push(format!("finish:{uuid}:{implementation}"));
            Ok(self.status_for(implementation))
        }
        fn systemctl(&mut self, verb: SystemctlVerb, unit: &str) -> Result<(), String> {
            self.calls.push(format!("{}:{unit}", verb.as_str()));
            Ok(())
        }
        fn sleep(&mut self, _: Duration) {}
        fn progress(&self, _: &str) {}
    }

    #[test]
    fn journal_round_trip_is_private_and_atomic() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("migration.json");
        let journal = Journal { version: 1, direction: "to-rust".into(), agent_uuid: "u".into(), migration_uuid: "m".into(), step: "started".into(), updated_at: "now".into(), previous_rust_identity: Some(false) };
        save_journal(&path, &journal).unwrap();
        assert_eq!(load_journal(&path).unwrap(), Some(journal));
        assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn timestamp_parser_accepts_both_server_formats() {
        assert!(parse_timestamp("2027-01-02T12:00:00Z").is_some());
        assert!(parse_timestamp("2027-01-02 12:00:00.123456").is_some());
        assert!(parse_timestamp("2027-01-02 12:00:00").is_some());
    }

    #[test]
    fn migration_fake_orders_drain_identity_services_and_finish() {
        let dir = tempfile::tempdir().unwrap();
        let config = AgentConfig {
            identity_path: dir.path().join("identity.json"),
            state_dir: dir.path().join("state"),
            ..AgentConfig::default()
        };
        let mut steps = FakeSteps { calls: Vec::new(), drain_statuses: vec![0, 1] };
        let deno = StoredIdentity {
            agent_uuid: "11111111-1111-4111-8111-111111111111".into(),
            agent_token: "token".into(),
        };
        migrate(&mut steps, &config, deno, Options { drain_timeout: Duration::from_secs(1), health_timeout: Duration::from_secs(1) }).unwrap();
        assert!(steps.calls.iter().position(|v| v.starts_with("drain:")).unwrap() < steps.calls.iter().position(|v| v == "stop:mnscloud-agent.service").unwrap());
        assert!(steps.calls.iter().any(|v| v == "finish:migration-1:rust"));
    }

    #[test]
    fn identity_validation_rejects_symlink_and_group_writable_file() {
        if !nix::unistd::geteuid().is_root() { return; }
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
}
