use crate::systemd::{hardening_level, parse_systemd_version, render_units, HardeningLevel};
use std::{
    io,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

/// Create a directory tree with an explicit mode, independent of the process umask.
pub fn create_dir_mode(path: &Path, mode: u32) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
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
        match std::fs::symlink_metadata(current) {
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
        std::fs::DirBuilder::new()
            .mode(directory_mode)
            .create(directory)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(directory)?;
        file.set_permissions(std::fs::Permissions::from_mode(directory_mode))?;
    }
    Ok(())
}

pub fn create_dir_mode_if_missing(path: &Path, mode: u32) -> io::Result<()> {
    match create_dir_mode(path, mode) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}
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
    validate_api_base(&args.api_base)?;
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
/// The API base is the origin or the API prefix accepted by the Deno Agent.
pub fn validate_api_base(api_base: &str) -> Result<(), String> {
    let url = reqwest::Url::parse(api_base)
        .map_err(|_| format!("--api-base is not a URL: {api_base}"))?;
    if url.scheme() != "https" && url.scheme() != "http" {
        return Err("--api-base must be an http(s) URL".into());
    }
    if url.host_str().is_none() || url.query().is_some() || url.fragment().is_some() {
        return Err("--api-base must be scheme and host only".into());
    }
    if !matches!(url.path().trim_matches('/'), "" | "api/v1") {
        return Err(format!(
            "--api-base must be an origin or /api/v1, not a path such as {}",
            url.path()
        ));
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
    create_dir_mode_if_missing(parent, 0o750)?;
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
    create_dir_mode_if_missing(parent, 0o750)?;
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
    fn api_base_is_scheme_and_host_only() {
        assert!(validate_api_base("https://dev.publichost.cloud").is_ok());
        assert!(validate_api_base("https://dev.publichost.cloud/").is_ok());
        assert!(validate_api_base("https://dev.publichost.cloud/api/v1").is_ok());
        assert!(validate_api_base("https://dev.publichost.cloud/api/v1/").is_ok());
        assert!(validate_api_base("https://dev.publichost.cloud/other").is_err());
        assert!(validate_api_base("ftp://dev.publichost.cloud").is_err());
        assert!(validate_api_base("dev.publichost.cloud").is_err());
    }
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

    #[test]
    fn directory_mode_is_independent_of_umask() {
        let _umask = crate::test_support::umask_guard(0o077);
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("install/releases/1.2.3");
        create_dir_mode(&path, 0o755).unwrap();
        for directory in [
            temp.path().join("install"),
            temp.path().join("install/releases"),
            path,
        ] {
            assert_eq!(
                std::fs::metadata(directory).unwrap().permissions().mode() & 0o777,
                0o755
            );
        }
    }

    #[test]
    fn existing_directory_returns_already_exists_without_changing_mode() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("existing");
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();

        let error = create_dir_mode(&path, 0o755).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn symlink_leaf_returns_already_exists_without_changing_target_mode() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("target");
        let link = temp.path().join("link");
        std::fs::write(&target, b"target").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&target, &link).unwrap();

        let error = create_dir_mode(&link, 0o755).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            std::fs::metadata(target).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn intermediate_directories_use_755_and_leaf_uses_requested_mode_under_umask_077() {
        let _umask = crate::test_support::umask_guard(0o077);
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("one/two/leaf");
        let result = create_dir_mode(&path, 0o711);
        result.unwrap();

        assert_eq!(
            std::fs::metadata(temp.path().join("one"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(
            std::fs::metadata(temp.path().join("one/two"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o711
        );
    }
}
