use serde::{Deserialize, Serialize};
use std::{
    fs,
    future::Future,
    io,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    pin::Pin,
};
#[derive(Debug, thiserror::Error)]
pub enum ReleaseSourceError {
    #[error("release package is not available until R2")]
    NotAvailableUntilR2,
    #[error("{0}")]
    Io(#[from] io::Error),
}
pub trait ReleaseSource {
    fn fetch(&self, version: &str, staging: &Path) -> Result<PathBuf, ReleaseSourceError>;
}

pub type HelperCall<'a> = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

pub trait UpdateHelper: Send + Sync {
    fn call(&self, operation: agent_rust_helper::Operation) -> HelperCall<'_>;
}

impl UpdateHelper for crate::helper_client::HelperClient {
    fn call(&self, operation: agent_rust_helper::Operation) -> HelperCall<'_> {
        Box::pin(async move {
            self.call(operation)
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
    }
}
pub struct LocalDirSource {
    pub root: PathBuf,
}
impl ReleaseSource for LocalDirSource {
    fn fetch(&self, version: &str, staging: &Path) -> Result<PathBuf, ReleaseSourceError> {
        let source = self.root.join(version);
        fs::create_dir_all(staging)?;
        for entry in fs::read_dir(source)? {
            let e = entry?;
            if !e.path().is_file() {
                continue;
            }
            fs::copy(e.path(), staging.join(e.file_name()))?;
        }
        for required in ["SHA256SUMS", "SHA256SUMS.minisig"] {
            if !staging.join(required).is_file() {
                return Err(ReleaseSourceError::Io(io::Error::new(
                    io::ErrorKind::NotFound,
                    required,
                )));
            }
        }
        Ok(staging.to_owned())
    }
}
pub struct ApiPackageSource;
impl ReleaseSource for ApiPackageSource {
    fn fetch(&self, _: &str, _: &Path) -> Result<PathBuf, ReleaseSourceError> {
        Err(ReleaseSourceError::NotAvailableUntilR2)
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingUpdate {
    pub version: String,
    pub previous: String,
    #[serde(default)]
    pub confirmed: bool,
    #[serde(rename = "startedAt")]
    pub started_at: String,
    #[serde(rename = "jobUUID")]
    pub job_uuid: String,
    #[serde(
        rename = "leaseToken",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub lease_token: Option<String>,
    #[serde(rename = "targetRef", default, skip_serializing_if = "Option::is_none")]
    pub target_ref: Option<String>,
    #[serde(
        rename = "targetBuildRef",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub target_build_ref: Option<String>,
}

pub fn mark_confirmed(path: &Path) -> io::Result<()> {
    let mut marker: PendingUpdate = serde_json::from_slice(&fs::read(path)?)?;
    marker.confirmed = true;
    let temporary = path.with_extension(format!("confirmed-{}", uuid::Uuid::new_v4()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    use std::io::Write;
    file.write_all(&serde_json::to_vec_pretty(&marker).map_err(io::Error::other)?)?;
    file.sync_all()?;
    fs::rename(temporary, path)
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateResult {
    pub version: String,
    pub outcome: String,
    pub reason: Option<String>,
}
pub fn write_pending(path: &Path, marker: &PendingUpdate) -> io::Result<()> {
    let temporary = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    use std::io::Write;
    file.write_all(&serde_json::to_vec_pretty(marker).map_err(io::Error::other)?)?;
    file.sync_all()?;
    // The operator `self-update` runs as root, but the agent user must read, rewrite and remove the
    // marker: give it to the owner of the state directory through the open descriptor (no path race).
    if nix::unistd::geteuid().is_root() {
        if let Some(parent) = path.parent() {
            use std::os::unix::fs::MetadataExt;
            let owner = fs::metadata(parent)?;
            if let Err(error) =
                std::os::unix::fs::fchown(&file, Some(owner.uid()), Some(owner.gid()))
            {
                let _ = fs::remove_file(&temporary);
                return Err(error);
            }
        }
    }
    let result = fs::hard_link(&temporary, path).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            io::Error::new(io::ErrorKind::AlreadyExists, "an update is already pending")
        } else {
            error
        }
    });
    let _ = fs::remove_file(temporary);
    result
}
pub fn confirm(path: &Path, version: &str) -> io::Result<bool> {
    let marker: PendingUpdate = serde_json::from_slice(&fs::read(path)?)?;
    Ok(marker.version == version)
}

pub fn write_result(path: &Path, result: &UpdateResult) -> io::Result<()> {
    let temporary = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut file = fs::File::create(&temporary)?;
    use std::io::Write;
    file.write_all(&serde_json::to_vec_pretty(result).map_err(io::Error::other)?)?;
    file.sync_all()?;
    fs::rename(temporary, path)
}

// One call site per entry point (job handler, operator self-update); a parameter struct would only
// rename these fields.
#[allow(clippy::too_many_arguments)]
pub async fn orchestrate<S, H>(
    source: &S,
    helper: &H,
    version: &str,
    staging: &Path,
    pending_path: &Path,
    releases_root: &Path,
    job_uuid: String,
    lease_token: Option<String>,
    target_ref: String,
    target_build_ref: Option<String>,
) -> Result<(), String>
where
    S: ReleaseSource + ?Sized,
    H: UpdateHelper + ?Sized,
{
    if pending_path.exists() {
        return Err("an update is already pending".into());
    }
    source.fetch(version, staging).map_err(|e| e.to_string())?;
    let previous = fs::read_link(releases_root.join("current"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    write_pending(
        pending_path,
        &PendingUpdate {
            version: version.to_owned(),
            previous,
            confirmed: false,
            started_at: unix_timestamp(),
            job_uuid,
            lease_token,
            target_ref: Some(target_ref),
            target_build_ref,
        },
    )
    .map_err(|e| e.to_string())?;
    // A refused activation (anti-rollback floor, bad signature, helper down) changes nothing on the
    // host, so the marker must go too; otherwise every later update is refused as already pending.
    if let Err(error) = helper
        .call(agent_rust_helper::Operation::ActivateRelease {
            version: version.to_owned(),
        })
        .await
    {
        let _ = fs::remove_file(pending_path);
        return Err(error);
    }
    helper
        .call(agent_rust_helper::Operation::RestartAgent)
        .await
}

fn unix_timestamp() -> String {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_else(|_| "0".into())
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    #[test]
    fn root_written_marker_belongs_to_the_state_owner() {
        use std::os::unix::fs::MetadataExt;
        if !nix::unistd::geteuid().is_root() {
            return; // only root changes ownership; the CI runs the suite as root and as a user
        }
        let d = tempfile::tempdir().unwrap();
        std::os::unix::fs::chown(d.path(), Some(65534), Some(65534)).unwrap();
        let path = d.path().join("pending-update.json");
        write_pending(
            &path,
            &PendingUpdate {
                version: "1.2.3".into(),
                previous: "1.2.2".into(),
                confirmed: false,
                started_at: "0".into(),
                job_uuid: String::new(),
                lease_token: None,
                target_ref: None,
                target_build_ref: None,
            },
        )
        .unwrap();
        let meta = fs::metadata(&path).unwrap();
        assert_eq!(
            (meta.uid(), meta.gid(), meta.mode() & 0o777),
            (65534, 65534, 0o600)
        );
    }
    #[test]
    fn local_release_source() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("1.2.3");
        fs::create_dir(&src).unwrap();
        fs::write(src.join("x"), "x").unwrap();
        let out = d.path().join("stage");
        let source = LocalDirSource {
            root: d.path().into(),
        };
        assert!(matches!(
            source.fetch("1.2.3", &out),
            Err(ReleaseSourceError::Io(e)) if e.kind() == io::ErrorKind::NotFound
        ));
        fs::write(src.join("SHA256SUMS"), "sums").unwrap();
        fs::write(src.join("SHA256SUMS.minisig"), "sig").unwrap();
        source.fetch("1.2.3", &out).unwrap();
        assert_eq!(fs::read_to_string(out.join("x")).unwrap(), "x");
        assert_eq!(fs::read_to_string(out.join("SHA256SUMS")).unwrap(), "sums");
    }
    #[test]
    fn pending_marker_and_confirm() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("pending");
        write_pending(
            &p,
            &PendingUpdate {
                version: "1.2.3".into(),
                previous: "1.2.2".into(),
                confirmed: false,
                started_at: "now".into(),
                job_uuid: "j".into(),
                lease_token: None,
                target_ref: None,
                target_build_ref: None,
            },
        )
        .unwrap();
        assert!(confirm(&p, "1.2.3").unwrap());
        assert!(!confirm(&p, "9.9.9").unwrap());
    }

    #[test]
    fn concurrent_pending_writers_have_one_winner() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("pending");
        let marker = PendingUpdate {
            version: "1.2.3".into(),
            previous: "1.2.2".into(),
            confirmed: false,
            started_at: "now".into(),
            job_uuid: "j".into(),
            lease_token: None,
            target_ref: None,
            target_build_ref: None,
        };
        let path_a = path.clone();
        let marker_a = marker.clone();
        let a = std::thread::spawn(move || write_pending(&path_a, &marker_a));
        let path_b = path.clone();
        let b = std::thread::spawn(move || write_pending(&path_b, &marker));
        let results = [a.join().unwrap(), b.join().unwrap()];
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| {
                    result
                        .as_ref()
                        .is_err_and(|e| e.kind() == io::ErrorKind::AlreadyExists)
                })
                .count(),
            1
        );
    }

    #[test]
    fn confirmed_marker_survives_for_api_retry() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("pending");
        let marker = PendingUpdate {
            version: "1.2.3".into(),
            previous: "1.2.2".into(),
            confirmed: false,
            started_at: "now".into(),
            job_uuid: "j".into(),
            lease_token: None,
            target_ref: None,
            target_build_ref: None,
        };
        write_pending(&p, &marker).unwrap();
        mark_confirmed(&p).unwrap();
        let saved: PendingUpdate = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        assert!(saved.confirmed);
    }

    #[tokio::test]
    async fn orchestration_uses_fake_helper_and_empty_job_uuid() {
        struct FakeHelper(Arc<Mutex<Vec<agent_rust_helper::Operation>>>);
        impl UpdateHelper for FakeHelper {
            fn call(&self, operation: agent_rust_helper::Operation) -> HelperCall<'_> {
                self.0.lock().unwrap().push(operation);
                Box::pin(async { Ok(()) })
            }
        }
        let root = tempfile::tempdir().unwrap();
        let source_dir = root.path().join("source/1.2.3");
        fs::create_dir_all(&source_dir).unwrap();
        fs::write(source_dir.join("SHA256SUMS"), "sums").unwrap();
        fs::write(source_dir.join("SHA256SUMS.minisig"), "sig").unwrap();
        let source = LocalDirSource {
            root: root.path().join("source"),
        };
        let calls = Arc::new(Mutex::new(Vec::new()));
        orchestrate(
            &source,
            &FakeHelper(calls.clone()),
            "1.2.3",
            &root.path().join("stage/1.2.3"),
            &root.path().join("pending.json"),
            &root.path().join("releases"),
            String::new(),
            None,
            "v1.2.3".into(),
            None,
        )
        .await
        .unwrap();
        let marker: PendingUpdate =
            serde_json::from_slice(&fs::read(root.path().join("pending.json")).unwrap()).unwrap();
        assert!(marker.job_uuid.is_empty());
        assert_eq!(calls.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn refused_activation_leaves_no_pending_marker() {
        struct RefusingHelper;
        impl UpdateHelper for RefusingHelper {
            fn call(&self, _operation: agent_rust_helper::Operation) -> HelperCall<'_> {
                Box::pin(async { Err("release is below anti-rollback floor".to_string()) })
            }
        }
        let root = tempfile::tempdir().unwrap();
        let source_dir = root.path().join("source/1.2.3");
        fs::create_dir_all(&source_dir).unwrap();
        fs::write(source_dir.join("SHA256SUMS"), "sums").unwrap();
        fs::write(source_dir.join("SHA256SUMS.minisig"), "sig").unwrap();
        let source = LocalDirSource {
            root: root.path().join("source"),
        };
        let pending = root.path().join("pending.json");
        let error = orchestrate(
            &source,
            &RefusingHelper,
            "1.2.3",
            &root.path().join("stage/1.2.3"),
            &pending,
            &root.path().join("releases"),
            String::new(),
            None,
            "v1.2.3".into(),
            None,
        )
        .await
        .unwrap_err();
        assert!(error.contains("anti-rollback floor"));
        assert!(
            !pending.exists(),
            "a refused activation must not block the next update"
        );
    }
}
