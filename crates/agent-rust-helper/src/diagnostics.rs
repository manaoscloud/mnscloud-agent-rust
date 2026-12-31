//! Root-only convergence of the canonical restricted SSH diagnostics account.

use std::{
    fs::{self, OpenOptions},
    io::{self, Read},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime},
};

use nix::unistd::User;

const SHELL_PATH: &str = "/usr/local/sbin/mns-diagnostics";
const COLLECTOR_PATH: &str = "/usr/local/lib/mns-diagnostics/collector.py";
const BACKUPS: &str = "/var/backups/mns-diagnostics";
const KEEP_BACKUPS: usize = 5;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_COMMAND_OUTPUT: usize = 256 * 1024;
const PYTHON: &str = "python3";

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
fn materialize() -> io::Result<PathBuf> {
    for _ in 0..8 {
        let path = std::env::temp_dir().join(format!(
            ".mns-diagnostics-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => {
                let _directory = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(&path)?;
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
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let out_thread = thread::spawn(|| read_bounded(stdout));
    let err_thread = thread::spawn(|| read_bounded(stderr));
    let deadline = Instant::now() + COMMAND_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "diagnostics command timed out",
            ));
        }
        thread::sleep(Duration::from_millis(20));
    };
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
