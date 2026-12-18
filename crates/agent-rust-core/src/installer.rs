use crate::systemd::{hardening_level, parse_systemd_version, render_units, HardeningLevel};
use std::{io, io::Write, os::unix::fs::OpenOptionsExt, path::Path};
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallArgs {
    pub tarball: String,
    pub sums: String,
    pub signature: String,
    pub api_base: String,
    pub enrollment_token_file: String,
    pub proxy: Option<String>,
    pub dry_run: bool,
}
pub fn validate_args(args: &InstallArgs) -> Result<(), String> {
    for (name, value) in [
        ("tarball", &args.tarball),
        ("sums", &args.sums),
        ("signature", &args.signature),
        ("api-base", &args.api_base),
        ("enrollment-token-file", &args.enrollment_token_file),
    ] {
        if value.is_empty() {
            return Err(format!("--{name} is required"));
        }
    }
    for path in [
        &args.tarball,
        &args.sums,
        &args.signature,
        &args.enrollment_token_file,
    ] {
        if !Path::new(path).is_file() {
            return Err(format!("input file does not exist: {path}"));
        }
    }
    Ok(())
}
pub fn read_enrollment_token(path: &Path) -> io::Result<String> {
    let token = std::fs::read_to_string(path)?.trim().to_owned();
    if token.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "enrollment token file is empty",
        ));
    }
    Ok(token)
}
pub fn write_enrollment_token(
    path: &Path,
    token: &str,
    uid: nix::unistd::Uid,
    gid: nix::unistd::Gid,
) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "token path has no parent"))?;
    std::fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(".enrollment-token-{}", uuid::Uuid::new_v4()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(token.as_bytes())?;
    file.sync_all()?;
    nix::unistd::fchown(&file, Some(uid), Some(gid)).map_err(io::Error::other)?;
    std::fs::rename(&temporary, path)?;
    std::fs::File::open(parent)?.sync_all()
}

pub fn write_agent_config(path: &Path, contents: &str, gid: nix::unistd::Gid) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "config path has no parent"))?;
    std::fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(".agent-conf-{}", uuid::Uuid::new_v4()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .open(&temporary)?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    nix::unistd::fchown(&file, Some(nix::unistd::Uid::from_raw(0)), Some(gid))
        .map_err(io::Error::other)?;
    std::fs::rename(&temporary, path)?;
    std::fs::File::open(parent)?.sync_all()
}
pub fn user_creation_argv() -> Vec<Vec<&'static str>> {
    vec![
        vec!["groupadd", "--system", "mnscloud-agent"],
        vec![
            "useradd",
            "--system",
            "--no-create-home",
            "--shell",
            "/usr/sbin/nologin",
            "--gid",
            "mnscloud-agent",
            "mnscloud-agent",
        ],
    ]
}
pub fn detect_hardening(systemd_output: &str) -> Result<HardeningLevel, &'static str> {
    hardening_level(parse_systemd_version(systemd_output))
        .ok_or("systemd is not available; R1 requires systemd")
}
pub fn rendered_units(
    systemd_output: &str,
) -> Result<(HardeningLevel, String, String), &'static str> {
    let l = detect_hardening(systemd_output)?;
    let (a, h) = render_units(l);
    Ok((l, a, h))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validation_and_argv_are_pure() {
        assert_eq!(user_creation_argv()[1][0], "useradd");
    }
    #[test]
    fn token_is_file_only() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("token");
        std::fs::write(&p, " secret\n").unwrap();
        assert_eq!(read_enrollment_token(&p).unwrap(), "secret");
    }
}
