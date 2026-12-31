use crate::config::{DEFAULT_IDENTITY_PATH, DEFAULT_SHADOW_IDENTITY_PATH};
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

const DENO_STATE_DIR: &str = "/var/lib/mnscloud/agent";
const DENO_UUID_PATH: &str = "/var/lib/mnscloud/agent/agent.uuid";
const DENO_TOKEN_PATH: &str = "/var/lib/mnscloud/agent/agent.token";
const SHADOW_MARKER_SUFFIX: &str = ".shadow";
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StoredIdentity {
    pub agent_uuid: String,
    pub agent_token: String,
}
pub fn load(path: impl AsRef<Path>) -> io::Result<Option<StoredIdentity>> {
    match fs::read_to_string(path) {
        Ok(value) => serde_json::from_str(&value)
            .map(Some)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
pub fn store(path: impl AsRef<Path>, identity: &StoredIdentity) -> io::Result<()> {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temp = PathBuf::from(format!("{}.tmp-{}", path.display(), std::process::id()));
    let bytes = serde_json::to_vec(identity).map_err(io::Error::other)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temp)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    use std::io::Write;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temp, path)?;
    if let Some(parent) = path.parent() {
        fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

pub fn shadow_marker_path(path: impl AsRef<Path>) -> PathBuf {
    PathBuf::from(format!(
        "{}{}",
        path.as_ref().display(),
        SHADOW_MARKER_SUFFIX
    ))
}

pub fn validate_shadow_identity_path(path: impl AsRef<Path>) -> io::Result<()> {
    let path = path.as_ref();
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "shadow identity must not be a symlink",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    let normalized = fs::canonicalize(&absolute).unwrap_or(absolute);
    for reserved in [DEFAULT_IDENTITY_PATH, DENO_UUID_PATH, DENO_TOKEN_PATH] {
        let reserved = Path::new(reserved);
        let reserved = fs::canonicalize(reserved).unwrap_or_else(|_| reserved.to_owned());
        if normalized == reserved {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "shadow identity path overlaps a production identity",
            ));
        }
    }
    if normalized == Path::new(DEFAULT_SHADOW_IDENTITY_PATH)
        && path != Path::new(DEFAULT_SHADOW_IDENTITY_PATH)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "shadow identity path must use the dedicated configured location",
        ));
    }
    Ok(())
}

pub fn require_shadow_marker(path: impl AsRef<Path>) -> io::Result<()> {
    let marker = shadow_marker_path(path);
    match fs::symlink_metadata(&marker) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "shadow identity marker must not be a symlink",
            ));
        }
        Ok(_) | Err(_) => {}
    }
    match fs::read_to_string(marker) {
        Ok(value) if value.trim() == "mnscloud-shadow-v1" => Ok(()),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "identity was not created in shadow mode",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "shadow identity marker is missing",
        )),
        Err(error) => Err(error),
    }
}

pub fn validate_shadow_state_path(path: impl AsRef<Path>) -> io::Result<()> {
    let path = path.as_ref();
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "shadow state path must be absolute",
        ));
    }
    let mut existing = PathBuf::new();
    for component in path.components() {
        existing.push(component);
        match fs::symlink_metadata(&existing) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "shadow state path must not contain symlinks",
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            Err(error) => return Err(error),
        }
    }
    let mut normalized = path.to_owned();
    let mut missing = Vec::new();
    while !normalized.exists() {
        let Some(name) = normalized.file_name() else {
            break;
        };
        missing.push(name.to_owned());
        normalized.pop();
    }
    normalized = fs::canonicalize(&normalized)?;
    for name in missing.iter().rev() {
        normalized.push(name);
    }
    for reserved in [crate::config::DEFAULT_STATE_DIR, DENO_STATE_DIR] {
        let reserved = Path::new(reserved);
        let reserved = fs::canonicalize(reserved).unwrap_or_else(|_| reserved.to_owned());
        if normalized.starts_with(&reserved) || reserved.starts_with(&normalized) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "shadow state path overlaps a production state directory",
            ));
        }
    }
    Ok(())
}

pub fn mark_shadow_identity(path: impl AsRef<Path>) -> io::Result<()> {
    let marker = shadow_marker_path(path);
    if let Some(parent) = marker.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(marker)?;
    use std::io::Write;
    file.write_all(b"mnscloud-shadow-v1\n")?;
    file.sync_all()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn atomic_identity_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.json");
        store(
            &path,
            &StoredIdentity {
                agent_uuid: "u".into(),
                agent_token: "secret".into(),
            },
        )
        .unwrap();
        assert_eq!(load(&path).unwrap().unwrap().agent_uuid, "u");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn shadow_identity_rejects_rust_and_deno_defaults() {
        assert!(validate_shadow_identity_path(DEFAULT_IDENTITY_PATH).is_err());
        assert!(validate_shadow_identity_path(DENO_UUID_PATH).is_err());
        assert!(validate_shadow_identity_path(DENO_TOKEN_PATH).is_err());
    }

    #[test]
    fn shadow_identity_requires_and_writes_marker() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.json");
        store(
            &path,
            &StoredIdentity {
                agent_uuid: "u".into(),
                agent_token: "t".into(),
            },
        )
        .unwrap();
        assert!(require_shadow_marker(&path).is_err());
        mark_shadow_identity(&path).unwrap();
        assert!(require_shadow_marker(&path).is_ok());
    }

    #[test]
    fn shadow_state_rejects_rust_and_deno_defaults() {
        assert!(validate_shadow_state_path(crate::config::DEFAULT_STATE_DIR).is_err());
        assert!(validate_shadow_state_path(DENO_STATE_DIR).is_err());
    }

    #[test]
    fn shadow_state_rejects_relative_symlink_and_overlapping_paths() {
        assert!(validate_shadow_state_path("relative-shadow-state").is_err());
        assert!(validate_shadow_state_path(crate::config::DEFAULT_SHADOW_STATE_DIR).is_ok());

        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path(), &link).unwrap();
        assert!(validate_shadow_state_path(link.join("state")).is_err());

        assert!(validate_shadow_state_path(
            Path::new(crate::config::DEFAULT_STATE_DIR).join("shadow")
        )
        .is_err());
        assert!(validate_shadow_state_path(
            Path::new(crate::config::DEFAULT_STATE_DIR)
                .parent()
                .unwrap()
        )
        .is_err());
    }
}
