use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::{Path, PathBuf},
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
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateResult {
    pub version: String,
    pub outcome: String,
    pub reason: Option<String>,
}
pub fn write_pending(path: &Path, marker: &PendingUpdate) -> io::Result<()> {
    let temporary = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut file = fs::File::create(&temporary)?;
    use std::io::Write;
    file.write_all(&serde_json::to_vec_pretty(marker).map_err(io::Error::other)?)?;
    file.sync_all()?;
    fs::rename(temporary, path)
}
pub fn confirm(path: &Path, version: &str) -> io::Result<bool> {
    let marker: PendingUpdate = serde_json::from_slice(&fs::read(path)?)?;
    Ok(marker.version == version)
}
#[cfg(test)]
mod tests {
    use super::*;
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
}
