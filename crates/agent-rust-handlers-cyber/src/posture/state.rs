use super::{Threat, MAX_THREATS};
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClamState {
    #[serde(rename = "quickScanAt")]
    pub quick_scan_at: Option<String>,
    #[serde(rename = "fullScanAt")]
    pub full_scan_at: Option<String>,
    pub threats: Vec<StoredThreat>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredThreat {
    pub name: String,
    pub path: String,
    #[serde(rename = "detectedAt")]
    pub detected_at: String,
}
pub fn state_path(state_dir: &Path) -> PathBuf {
    state_dir.join("security-antivirus.json")
}
pub fn read(path: &Path) -> ClamState {
    fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}
pub fn write(path: &Path, state: &ClamState) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "state path has no parent".to_string())?;
    fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    let bytes = serde_json::to_vec(state).map_err(|error| error.to_string())?;
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("security-antivirus.json");
    let temporary = parent.join(format!(".{name}.{}.tmp", std::process::id()));
    let result = write_new(&temporary, &bytes).and_then(|()| fs::rename(&temporary, path));
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result.map_err(|error| error.to_string())
}
fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    use std::io::Write;
    file.write_all(bytes)?;
    file.sync_all()
}
pub fn restore_threats(state: &ClamState) -> Vec<Threat> {
    state
        .threats
        .iter()
        .take(MAX_THREATS)
        .map(|threat| Threat {
            key: super::threat_key("clamav", &threat.name, &threat.path),
            engine: "clamav".into(),
            name: threat.name.clone(),
            severity: "unknown".into(),
            path: Some(threat.path.clone()),
            status: "active".into(),
            action: Some("none".into()),
            detected_at: Some(threat.detected_at.clone()),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_round_trip_preserves_threats_and_detected_at() {
        let directory = tempfile::tempdir().expect("temporary state directory");
        let path = state_path(directory.path());
        let expected = ClamState {
            quick_scan_at: Some("quick".into()),
            full_scan_at: Some("full".into()),
            threats: vec![StoredThreat {
                name: "EICAR".into(),
                path: "/tmp/eicar".into(),
                detected_at: "2026-11-10T12:00:00Z".into(),
            }],
        };
        write(&path, &expected).expect("write state");
        assert_eq!(read(&path), expected);
        let restored = restore_threats(&read(&path));
        assert_eq!(restored[0].name, "EICAR");
        assert_eq!(
            restored[0].detected_at.as_deref(),
            Some("2026-11-10T12:00:00Z")
        );
    }

    #[test]
    fn restore_limits_threats_without_changing_stored_state() {
        let state = ClamState {
            threats: (0..(MAX_THREATS + 1))
                .map(|index| StoredThreat {
                    name: format!("T{index}"),
                    path: format!("/tmp/{index}"),
                    detected_at: "now".into(),
                })
                .collect(),
            ..ClamState::default()
        };
        assert_eq!(restore_threats(&state).len(), MAX_THREATS);
        assert_eq!(state.threats.len(), MAX_THREATS + 1);
    }
}
