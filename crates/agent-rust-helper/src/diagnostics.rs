//! Root-only convergence of the canonical restricted SSH diagnostics account.

use std::{
    fs::{self, OpenOptions},
    io::{self, Read},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime},
};

use nix::unistd::User;
use sha2::{Digest, Sha256};

const SHELL_PATH: &str = "/usr/local/sbin/mns-diagnostics";
const COLLECTOR_PATH: &str = "/usr/local/lib/mns-diagnostics/collector.py";
const BACKUPS: &str = "/var/backups/mns-diagnostics";
const KEEP_BACKUPS: usize = 5;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_COMMAND_OUTPUT: usize = 256 * 1024;
const PYTHON: &str = "python3";
const EXPECTED_COLLECTOR_SHA256: &str =
    "9a1befee6682774e37079f2fee29ead0b2e0edbf893411ddfade82a55cedcbc5";
const EXPECTED_DISPATCHER_SHA256: &str =
    "c791d3d26739f8049a060d3e5970df65d2639ff31ccc1578ba228619bd798d0e";
const EXPECTED_MANAGE_SHA256: &str =
    "8a6757e584a081f19bdfd53a148e1593662ee365a190ea9cc361da8b6506c389";
const EXPECTED_DB_ACCOUNT_SHA256: &str =
    "014ce0e9bf977a7fe61544fa1a56d4f2033664c1147e38305db9591d098714b8";
const EXPECTED_DIAGNOSTIC_CLIENT_PUB_SHA256: &str =
    "83e746bf9b02a3d8da2e9cf24e84c9f5bc3e942598c190ccea74079f0f9e25e4";

const VENDORED: [(&str, &[u8], u32); 5] = [
    (
        "collector.py",
        include_bytes!("../../../vendor/mns-diagnostics/collector.py"),
        0o600,
    ),
    (
        "dispatcher.sh",
        include_bytes!("../../../vendor/mns-diagnostics/dispatcher.sh"),
        0o755,
    ),
    (
        "manage.py",
        include_bytes!("../../../vendor/mns-diagnostics/manage.py"),
        0o600,
    ),
    (
        "db_account.py",
        include_bytes!("../../../vendor/mns-diagnostics/db_account.py"),
        0o600,
    ),
    (
        "diagnostic-client.pub",
        include_bytes!("../../../vendor/mns-diagnostics/diagnostic-client.pub"),
        0o600,
    ),
];

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Current,
    Update,
    Install,
}

pub fn decision(account_exists: bool, shell_matches: bool, collector_matches: bool) -> Decision {
    if account_exists && shell_matches && collector_matches {
        Decision::Current
    } else if account_exists {
        Decision::Update
    } else {
        Decision::Install
    }
}

fn db_account_ready(db_env_file: bool, mariadb_executable: bool, account_exists: bool) -> bool {
    db_env_file && mariadb_executable && account_exists
}

/// Best-effort diagnostics convergence. This function deliberately has no error return: a broken
/// diagnostics account must never make an Agent install or release activation fail.
pub fn converge() {
    #[cfg(not(target_os = "linux"))]
    {
        log("Skipped: Linux only.");
    }

    #[cfg(target_os = "linux")]
    {
        if !nix::unistd::geteuid().is_root() {
            log("Skipped: root required.");
        } else if !python_available() {
            log("python3 not found; diagnostics convergence skipped");
        } else if let Err(error) = converge_linux() {
            log(&format!("WARNING: diagnostics convergence failed: {error}; the Agent continues and retries on its next update."));
        }
    }
}

#[cfg(target_os = "linux")]
fn converge_linux() -> io::Result<()> {
    let temp = materialize()?;
    let result = converge_from(&temp);
    let cleanup = fs::remove_dir_all(&temp);
    result.and(cleanup)
}

#[cfg(target_os = "linux")]
fn converge_from(temp: &Path) -> io::Result<()> {
    let account_exists = User::from_name("mns-diagnostics")
        .map_err(|error| io::Error::other(error.to_string()))?
        .is_some();
    let shell_matches = files_match(&temp.join("dispatcher.sh"), Path::new(SHELL_PATH));
    let collector_matches = files_match(&temp.join("collector.py"), Path::new(COLLECTOR_PATH));

    let action = decision(account_exists, shell_matches, collector_matches);
    let convergence = match action {
        Decision::Current => {
            log("Current; no change.");
            Ok(())
        }
        Decision::Update => run_python(temp, "manage.py", &["--update"])
            .and_then(|_| prune_backups(Path::new(BACKUPS))),
        Decision::Install => run_python(temp, "manage.py", &["--install", "diagnostic-client.pub"])
            .and_then(|_| prune_backups(Path::new(BACKUPS))),
    };
    if let Err(error) = convergence {
        log(&format!("WARNING: {error}"));
    } else if !matches!(action, Decision::Current) {
        log("Converged.");
    }

    let account_exists = User::from_name("mns-diagnostics")
        .map_err(|error| io::Error::other(error.to_string()))?
        .is_some();
    if db_account_ready(
        Path::new("/etc/mnscloud/db.env").is_file(),
        is_executable(Path::new("/usr/bin/mariadb")),
        account_exists,
    ) {
        match run_python(temp, "db_account.py", &[]) {
            Ok(output) => log(&format!("Database account: {}", output.trim())),
            Err(error) => log(&format!(
                "WARNING: Database account convergence failed: {error}"
            )),
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn expected_sha256(name: &str) -> Option<&'static str> {
    match name {
        "collector.py" => Some(EXPECTED_COLLECTOR_SHA256),
        "dispatcher.sh" => Some(EXPECTED_DISPATCHER_SHA256),
        "manage.py" => Some(EXPECTED_MANAGE_SHA256),
        "db_account.py" => Some(EXPECTED_DB_ACCOUNT_SHA256),
        "diagnostic-client.pub" => Some(EXPECTED_DIAGNOSTIC_CLIENT_PUB_SHA256),
        _ => None,
    }
}

/// Refuses to converge if an embedded file does not match its pinned digest.
fn verify_embedded() -> io::Result<()> {
    for (name, bytes, _) in VENDORED {
        let digest = Sha256::digest(bytes);
        let actual: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        if expected_sha256(name) != Some(actual.as_str()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("embedded diagnostics file {name} does not match its pinned digest"),
            ));
        }
    }
    Ok(())
}

fn materialize() -> io::Result<PathBuf> {
    verify_embedded()?;
    let parent = ["/run", "/var/tmp", "/tmp"]
        .iter()
        .find_map(|candidate| trusted_temp_parent(Path::new(candidate)))
        .ok_or_else(|| io::Error::other("no trusted temporary directory parent"))?;
    for _ in 0..8 {
        let path = parent.join(format!(
            ".mns-diagnostics-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => {
                let directory = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(&path)?;
                let stat = rustix::fs::fstat(&directory)
                    .map_err(|error| io::Error::other(error.to_string()))?;
                if stat.st_uid != 0 || stat.st_mode & 0o7777 != 0o700 {
                    return Err(io::Error::other(
                        "diagnostics temporary directory failed ownership or mode check",
                    ));
                }
                for (name, bytes, mode) in VENDORED {
                    let file = path.join(name);
                    let mut output = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(mode)
                        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                        .open(file)?;
                    std::io::Write::write_all(&mut output, bytes)?;
                    output.sync_all()?;
                }
                return Ok(path);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not create a unique diagnostics temporary directory",
    ))
}

#[cfg(target_os = "linux")]
fn trusted_temp_parent(path: &Path) -> Option<PathBuf> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.file_type().is_dir()
        || metadata.uid() != 0
        || (metadata.permissions().mode() & 0o022 != 0
            && metadata.permissions().mode() & 0o1000 == 0)
    {
        return None;
    }
    Some(path.to_path_buf())
}

#[cfg(target_os = "linux")]
fn files_match(source: &Path, destination: &Path) -> bool {
    match (fs::read(source), fs::read(destination)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

#[cfg(target_os = "linux")]
fn is_executable(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|metadata| {
            metadata.file_type().is_file() && metadata.permissions().mode() & 0o111 != 0
        })
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn python_available() -> bool {
    run_command(PYTHON, &["--version"])
        .map(|result| result.status.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn run_python(temp: &Path, script: &str, args: &[&str]) -> io::Result<String> {
    let mut argv = vec![
        "-I".to_owned(),
        temp.join(script).to_string_lossy().into_owned(),
    ];
    argv.extend(args.iter().map(|arg| {
        if *arg == "diagnostic-client.pub" {
            temp.join(arg).to_string_lossy().into_owned()
        } else {
            (*arg).to_owned()
        }
    }));
    let references: Vec<&str> = argv.iter().map(String::as_str).collect();
    let result = run_command(PYTHON, &references)?;
    let output = format!("{}{}", result.stdout, result.stderr);
    if !result.status.success() {
        return Err(io::Error::other(format!("{script} failed: {output}")));
    }
    Ok(output)
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct CommandResult {
    status: std::process::ExitStatus,
    stdout: String,
    stderr: String,
}

#[cfg(target_os = "linux")]
fn run_command(program: &str, args: &[&str]) -> io::Result<CommandResult> {
    run_command_until(program, args, Instant::now() + COMMAND_TIMEOUT)
}

#[cfg(target_os = "linux")]
fn run_command_until(program: &str, args: &[&str], deadline: Instant) -> io::Result<CommandResult> {
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.process_group(0);
    let mut child = command.spawn()?;
    let pid = child.id();
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let out_thread = thread::spawn(|| read_bounded(stdout));
    let err_thread = thread::spawn(|| read_bounded(stderr));
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            super::terminate_process_group(&mut child, pid);
            let _ = out_thread.join();
            let _ = err_thread.join();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "diagnostics command timed out",
            ));
        }
        thread::sleep(Duration::from_millis(20));
    };
    super::kill_process_group(pid);
    let stdout = out_thread
        .join()
        .map_err(|_| io::Error::other("stdout reader panicked"))?;
    let stderr = err_thread
        .join()
        .map_err(|_| io::Error::other("stderr reader panicked"))?;
    Ok(CommandResult {
        status,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    })
}

#[cfg(target_os = "linux")]
fn read_bounded<R: Read>(mut reader: R) -> Vec<u8> {
    let mut output = Vec::new();
    let mut buffer = [0_u8; 8192];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(size) => {
                let remaining = MAX_COMMAND_OUTPUT.saturating_sub(output.len());
                output.extend_from_slice(&buffer[..size.min(remaining)]);
            }
        }
    }
    output
}

#[cfg(target_os = "linux")]
fn prune_backups(path: &Path) -> io::Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(io::Error::other(
            "diagnostics backups path is not a real directory",
        ));
    }
    let mut directories = Vec::new();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let entry_path = entry.path();
        let metadata = fs::symlink_metadata(&entry_path)?;
        if metadata.is_dir() && !metadata.file_type().is_symlink() {
            directories.push((
                metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                entry_path,
            ));
        }
    }
    directories.sort_by(|left, right| right.0.cmp(&left.0));
    for (_, old) in directories.into_iter().skip(KEEP_BACKUPS) {
        fs::remove_dir_all(old)?;
    }
    Ok(())
}

fn log(message: &str) {
    eprintln!("[mns-diagnostics] {message}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_covers_current_update_and_install() {
        assert_eq!(decision(true, true, true), Decision::Current);
        assert_eq!(decision(true, false, true), Decision::Update);
        assert_eq!(decision(false, false, false), Decision::Install);
    }

    #[test]
    fn database_account_requires_all_preconditions() {
        assert!(db_account_ready(true, true, true));
        assert!(!db_account_ready(false, true, true));
        assert!(!db_account_ready(true, false, true));
        assert!(!db_account_ready(true, true, false));
    }

    #[test]
    fn embedded_diagnostics_match_expected_sha256_digests() {
        let expected = [
            ("collector.py", EXPECTED_COLLECTOR_SHA256),
            ("dispatcher.sh", EXPECTED_DISPATCHER_SHA256),
            ("manage.py", EXPECTED_MANAGE_SHA256),
            ("db_account.py", EXPECTED_DB_ACCOUNT_SHA256),
            (
                "diagnostic-client.pub",
                EXPECTED_DIAGNOSTIC_CLIENT_PUB_SHA256,
            ),
        ];
        for ((name, bytes, _), (expected_name, expected_digest)) in VENDORED.iter().zip(expected) {
            assert_eq!(*name, expected_name);
            let digest = format!("{:x}", Sha256::digest(bytes));
            assert_eq!(digest, expected_digest, "digest mismatch for {name}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn trusted_temp_parent_rejects_untrusted_permissions() {
        let temp = tempfile::tempdir().unwrap();
        let candidate = temp.path().join("candidate");
        fs::create_dir(&candidate).unwrap();
        fs::set_permissions(&candidate, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(trusted_temp_parent(&candidate).is_none());
        fs::set_permissions(&candidate, fs::Permissions::from_mode(0o1777)).unwrap();
        if candidate.metadata().unwrap().uid() == 0 {
            assert!(trusted_temp_parent(&candidate).is_some());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn command_timeout_kills_process_group_before_joining_readers() {
        let result = run_command_until(
            "sh",
            &["-c", "sleep 30 & wait"],
            Instant::now() + Duration::from_millis(100),
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn file_comparison_uses_injected_paths() {
        let temp = tempfile::tempdir().unwrap();
        let left = temp.path().join("left");
        let right = temp.path().join("right");
        fs::write(&left, b"same").unwrap();
        fs::write(&right, b"same").unwrap();
        assert!(files_match(&left, &right));
        fs::write(&right, b"different").unwrap();
        assert!(!files_match(&left, &right));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn python_missing_is_skipped_by_availability_check() {
        assert!(run_command("python3-that-does-not-exist", &["--version"]).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn backup_pruning_keeps_five_newest_directories_and_ignores_files() {
        let temp = tempfile::tempdir().unwrap();
        for index in 0..7 {
            fs::create_dir(temp.path().join(format!("backup-{index}"))).unwrap();
        }
        fs::write(temp.path().join("not-a-directory"), b"keep").unwrap();
        prune_backups(temp.path()).unwrap();
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 6);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn backup_pruning_refuses_a_symlink_root() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("target");
        fs::create_dir(&target).unwrap();
        let link = temp.path().join("backups");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(prune_backups(&link).is_err());
    }
}
