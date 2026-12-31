use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

pub const DEFAULT_CONFIG_PATH: &str = "/etc/mnscloud/agent-rust/agent.conf";
pub const DEFAULT_IDENTITY_PATH: &str = "/var/lib/mnscloud/agent-rust/identity.json";
pub const DEFAULT_STATE_DIR: &str = "/var/lib/mnscloud/agent-rust";
pub const DEFAULT_SHADOW_IDENTITY_PATH: &str = "/var/lib/mnscloud/agent-rust-shadow/identity.json";
pub const DEFAULT_SHADOW_STATE_DIR: &str = "/var/lib/mnscloud/agent-rust-shadow";
pub const DEFAULT_RELEASES_ROOT: &str = "/opt/mnscloud/agent-rust/releases";
pub const DEFAULT_ENROLLMENT_TOKEN_FILE: &str = "/var/lib/mnscloud/agent-rust/enrollment-token";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentConfig {
    pub api_base: String,
    pub enrollment_token: Option<String>,
    pub enrollment_token_file: PathBuf,
    pub proxy: Option<String>,
    pub request_timeout_ms: u64,
    pub heartbeat_interval_ms: u64,
    pub poll_interval_ms: u64,
    pub job_wait_seconds: u64,
    pub config_path: PathBuf,
    pub identity_path: PathBuf,
    pub state_dir: PathBuf,
    pub releases_root: PathBuf,
    pub update_source: String,
    pub environment: String,
    pub shadow_mode: bool,
}
impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            api_base: "https://dev1.publichost.cloud".into(),
            enrollment_token: None,
            enrollment_token_file: DEFAULT_ENROLLMENT_TOKEN_FILE.into(),
            proxy: None,
            request_timeout_ms: 30_000,
            heartbeat_interval_ms: 60_000,
            poll_interval_ms: 15_000,
            job_wait_seconds: 20,
            config_path: DEFAULT_CONFIG_PATH.into(),
            identity_path: DEFAULT_IDENTITY_PATH.into(),
            state_dir: DEFAULT_STATE_DIR.into(),
            releases_root: DEFAULT_RELEASES_ROOT.into(),
            update_source: "api".into(),
            environment: "prod".into(),
            shadow_mode: false,
        }
    }
}
pub fn parse_key_values(input: &str) -> BTreeMap<String, String> {
    input
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let (key, value) = line.split_once('=')?;
            Some((
                key.trim().to_ascii_lowercase(),
                value.trim().trim_matches('"').to_string(),
            ))
        })
        .collect()
}
impl AgentConfig {
    pub fn from_file(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        let values = parse_key_values(&fs::read_to_string(path)?);
        let mut config = Self {
            config_path: path.to_owned(),
            ..Self::default()
        };
        config.api_base = values.get("api_base").cloned().unwrap_or(config.api_base);
        config.enrollment_token = values.get("enrollment_token").cloned();
        if let Some(value) = values.get("enrollment_token_file") {
            config.enrollment_token_file = value.into();
        }
        config.update_source = values
            .get("update_source")
            .cloned()
            .unwrap_or_else(|| "api".into());
        config.environment = values
            .get("environment")
            .cloned()
            .unwrap_or_else(|| "prod".into());
        if let Some(value) = values.get("shadow_mode") {
            config.shadow_mode = match value.to_ascii_lowercase().as_str() {
                "true" | "yes" | "1" => true,
                "false" | "no" | "0" => false,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "shadow_mode must be true or false",
                    ))
                }
            };
        }
        if let Some(value) = values.get("state_dir") {
            config.state_dir = value.into();
        } else if config.shadow_mode {
            config.state_dir = DEFAULT_SHADOW_STATE_DIR.into();
        }
        if let Some(value) = values.get("identity_path") {
            config.identity_path = value.into();
        }
        if config.shadow_mode && !values.contains_key("identity_path") {
            config.identity_path = DEFAULT_SHADOW_IDENTITY_PATH.into();
        }
        if let Some(value) = values.get("releases_root") {
            config.releases_root = value.into();
        }
        if !matches!(config.update_source.as_str(), "api")
            && !config.update_source.starts_with("dir:/")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "UPDATE_SOURCE must be api or dir:/absolute/path",
            ));
        }
        config.proxy = values
            .get("proxy")
            .or_else(|| values.get("http_proxy"))
            .cloned();
        for (key, target) in [
            ("request_timeout_ms", &mut config.request_timeout_ms),
            ("heartbeat_interval_ms", &mut config.heartbeat_interval_ms),
            ("poll_interval_ms", &mut config.poll_interval_ms),
            ("job_wait_seconds", &mut config.job_wait_seconds),
        ] {
            if let Some(value) = values.get(key) {
                *target = value.parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, format!("invalid {key}"))
                })?;
            }
        }
        Ok(config)
    }

    pub fn validate_shadow_mode(&self) -> io::Result<()> {
        if !self.shadow_mode {
            return Ok(());
        }
        if !self.environment.eq_ignore_ascii_case("dev") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shadow_mode requires environment=dev",
            ));
        }
        let url = reqwest::Url::parse(&self.api_base).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "shadow_mode requires a valid API URL",
            )
        })?;
        let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
        const DEV_SHADOW_API_HOSTS: [&str; 5] = [
            "dev1.publichost.cloud",
            "dev.publichost.cloud",
            "localhost",
            "127.0.0.1",
            "::1",
        ];
        if !DEV_SHADOW_API_HOSTS.contains(&host.as_str()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "shadow_mode is refused for this API base URL",
            ));
        }
        crate::identity::validate_shadow_identity_path(&self.identity_path)?;
        crate::identity::validate_shadow_state_path(&self.state_dir)?;
        Ok(())
    }
    pub fn with_paths(
        mut self,
        config_path: impl Into<PathBuf>,
        identity_path: impl Into<PathBuf>,
    ) -> Self {
        self.config_path = config_path.into();
        self.identity_path = identity_path.into();
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_deno_compatible_keys_and_comments() {
        let values = parse_key_values("# comment\nAPI_BASE=\"https://api.example\"\nproxy=http://proxy\nheartbeat_interval_ms=1234\n");
        assert_eq!(values.get("api_base").unwrap(), "https://api.example");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.conf");
        fs::write(
            &path,
            "api_base=https://api.example\nenrollment_token=secret\nheartbeat_interval_ms=1234\n",
        )
        .unwrap();
        let config = AgentConfig::from_file(&path).unwrap();
        assert_eq!(config.heartbeat_interval_ms, 1234);
        assert_eq!(config.enrollment_token.as_deref(), Some("secret"));
    }

    #[test]
    fn shadow_mode_requires_dev_and_explicit_non_production_allowlist() {
        let mut config = AgentConfig {
            shadow_mode: true,
            identity_path: DEFAULT_SHADOW_IDENTITY_PATH.into(),
            state_dir: DEFAULT_SHADOW_STATE_DIR.into(),
            ..AgentConfig::default()
        };
        assert!(config.validate_shadow_mode().is_err());
        config.environment = "dev".into();
        assert!(config.validate_shadow_mode().is_ok());
        config.api_base = "https://api.publichost.cloud".into();
        assert!(config.validate_shadow_mode().is_err());
    }

    #[test]
    fn shadow_mode_defaults_to_dedicated_identity_and_state() {
        let mut config = AgentConfig {
            shadow_mode: true,
            ..AgentConfig::default()
        };
        config.environment = "dev".into();
        config.identity_path = DEFAULT_SHADOW_IDENTITY_PATH.into();
        config.state_dir = DEFAULT_SHADOW_STATE_DIR.into();
        assert!(config.validate_shadow_mode().is_ok());
        config.identity_path = DEFAULT_IDENTITY_PATH.into();
        assert!(config.validate_shadow_mode().is_err());
    }
}
