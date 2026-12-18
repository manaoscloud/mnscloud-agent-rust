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
            fs::copy(e.path(), staging.join(e.file_name()))?;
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
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateResult {
    pub version: String,
    pub outcome: String,
    pub reason: Option<String>,
}
pub fn write_pending(path: &Path, marker: &PendingUpdate) -> io::Result<()> {
    fs::write(
        path,
        serde_json::to_vec_pretty(marker).map_err(io::Error::other)?,
    )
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
        LocalDirSource {
            root: d.path().into(),
        }
        .fetch("1.2.3", &out)
        .unwrap();
        assert_eq!(fs::read_to_string(out.join("x")).unwrap(), "x");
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
            },
        )
        .unwrap();
        assert!(confirm(&p, "1.2.3").unwrap());
        assert!(!confirm(&p, "9.9.9").unwrap());
    }
}
