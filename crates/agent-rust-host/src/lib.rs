use std::{fs, io, path::Path};

pub const OS_RELEASE_PATH: &str = "/etc/os-release";
pub const KERNEL_RELEASE_PATH: &str = "/proc/sys/kernel/osrelease";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsRelease {
    pub id: Option<String>,
    pub version_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LibcKind {
    Glibc,
    Musl,
    Unknown,
}

pub fn parse_os_release(input: &str) -> OsRelease {
    let value = |name: &str| {
        input.lines().find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key == name).then(|| value.trim_matches('"').to_string())
        })
    };
    OsRelease {
        id: value("ID"),
        version_id: value("VERSION_ID"),
    }
}

pub fn kernel_release_from(path: impl AsRef<Path>) -> io::Result<String> {
    fs::read_to_string(path).map(|value| value.trim().to_string())
}

pub fn kernel_release() -> io::Result<String> {
    kernel_release_from(KERNEL_RELEASE_PATH)
}

pub fn os_release() -> io::Result<OsRelease> {
    fs::read_to_string(OS_RELEASE_PATH).map(|value| parse_os_release(&value))
}

pub fn detect_libc() -> (LibcKind, Option<String>) {
    #[cfg(target_env = "musl")]
    {
        (LibcKind::Musl, None)
    }
    #[cfg(target_env = "gnu")]
    {
        (LibcKind::Glibc, None)
    }
    #[cfg(not(any(target_env = "musl", target_env = "gnu")))]
    {
        (LibcKind::Unknown, None)
    }
}

pub fn parse_libc_version(output: &str) -> (LibcKind, Option<String>) {
    let lower = output.to_ascii_lowercase();
    let kind = if lower.contains("musl") {
        LibcKind::Musl
    } else if lower.contains("glibc") || lower.contains("gnu libc") {
        LibcKind::Glibc
    } else {
        LibcKind::Unknown
    };
    let version = output
        .split_whitespace()
        .find(|part| part.chars().next().is_some_and(|c| c.is_ascii_digit()) && part.contains('.'))
        .map(str::to_string);
    (kind, version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fixture_os_release() {
        let os = parse_os_release("NAME=Debian\nID=debian\nVERSION_ID=\"13\"\n");
        assert_eq!(os.id.as_deref(), Some("debian"));
        assert_eq!(os.version_id.as_deref(), Some("13"));
    }

    #[test]
    fn reads_kernel_fixture() {
        let path = std::env::temp_dir().join(format!("agent-rust-kernel-{}", std::process::id()));
        fs::write(&path, "6.1.0-test\n").unwrap();
        assert_eq!(kernel_release_from(&path).unwrap(), "6.1.0-test");
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn detects_libc_from_fixture() {
        assert_eq!(
            parse_libc_version("musl libc (x86_64) 1.2.5"),
            (LibcKind::Musl, Some("1.2.5".into()))
        );
        assert_eq!(
            parse_libc_version("ldd (GNU libc) 2.17"),
            (LibcKind::Glibc, Some("2.17".into()))
        );
    }
}
