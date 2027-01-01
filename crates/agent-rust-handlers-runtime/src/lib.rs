//! Shared, side-effect-free R5 runtime contracts and collectors.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fmt, path::Path};
use time::format_description::well_known::Rfc3339;

pub const RUNTIME_UPDATE_JOB_TYPE: &str = "runtime.update";
pub const LOGS_REFRESH_JOB_TYPE: &str = "logs.config.refresh";
pub const RUNTIME_UPDATE_FAILED: &str = "RUNTIME_UPDATE_FAILED";
pub const INSUFFICIENT_DISK: &str = "INSUFFICIENT_DISK";
pub const MIN_FREE_BYTES: u64 = 1024 * 1024 * 1024;
pub const HOUSEKEEPING_TIMEOUT_SECS: u64 = 600;
pub const HOUSEKEEPING_INTERVAL_SECS: u64 = 24 * 3_600;
pub const HOUSEKEEPING_JITTER_SECS: u64 = 2 * 3_600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuntimeProduct {
    Agent,
    Api,
    App,
    Nginx,
    Rabbitmq,
    Workers,
    Authentication,
    Logs,
    Dns,
    AccessGateway,
    IspEdge,
    Webapps,
    Openvault,
    Phoneweb,
    Pulse,
    Pos,
    InfragisMobile,
    ConversationsApp,
    CustomerPortal,
    Website,
}

impl RuntimeProduct {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "mnscloud-agent",
            Self::Api => "mnscloud-api",
            Self::App => "mnscloud-app",
            Self::Nginx => "mnscloud-nginx",
            Self::Rabbitmq => "mnscloud-rabbitmq",
            Self::Workers => "mnscloud-workers",
            Self::Authentication => "mnscloud-authentication",
            Self::Logs => "mnscloud-logs",
            Self::Dns => "mnscloud-dns",
            Self::AccessGateway => "mnscloud-access-gateway",
            Self::IspEdge => "mnscloud-isp-edge",
            Self::Webapps => "mnscloud-webapps",
            Self::Openvault => "mnscloud-openvault",
            Self::Phoneweb => "mnscloud-phoneweb",
            Self::Pulse => "mnscloud-pulse",
            Self::Pos => "mnscloud-pos",
            Self::InfragisMobile => "mnscloud-infragis-mobile",
            Self::ConversationsApp => "mnscloud-conversations-app",
            Self::CustomerPortal => "mnscloud-customer-portal",
            Self::Website => "mnscloud-website",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        [
            Self::Agent,
            Self::Api,
            Self::App,
            Self::Nginx,
            Self::Rabbitmq,
            Self::Workers,
            Self::Authentication,
            Self::Logs,
            Self::Dns,
            Self::AccessGateway,
            Self::IspEdge,
            Self::Webapps,
            Self::Openvault,
            Self::Phoneweb,
            Self::Pulse,
            Self::Pos,
            Self::InfragisMobile,
            Self::ConversationsApp,
            Self::CustomerPortal,
            Self::Website,
        ]
        .into_iter()
        .find(|product| product.as_str() == value)
    }
}

impl Serialize for RuntimeProduct {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for RuntimeProduct {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).ok_or_else(|| serde::de::Error::custom("unsupported runtime product"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Webapp {
    Phoneweb,
    Pulse,
    Pos,
    #[serde(rename = "infragis-mobile")]
    InfragisMobile,
    #[serde(rename = "conversations-app")]
    ConversationsApp,
    #[serde(rename = "customer-portal")]
    CustomerPortal,
    Website,
}

impl Webapp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Phoneweb => "phoneweb",
            Self::Pulse => "pulse",
            Self::Pos => "pos",
            Self::InfragisMobile => "infragis-mobile",
            Self::ConversationsApp => "conversations-app",
            Self::CustomerPortal => "customer-portal",
            Self::Website => "website",
        }
    }
    pub fn parse(value: &str) -> Option<Self> {
        [
            Self::Phoneweb,
            Self::Pulse,
            Self::Pos,
            Self::InfragisMobile,
            Self::ConversationsApp,
            Self::CustomerPortal,
            Self::Website,
        ]
        .into_iter()
        .find(|app| app.as_str() == value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProductUpdate {
    pub product: RuntimeProduct,
    pub target_ref: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub job_uuid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "targetArtifactSha256")]
    pub artifact_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "targetArtifactName")]
    pub artifact_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "targetArtifactUrl")]
    pub artifact_url: Option<String>,
    #[serde(
        rename = "targetArtifactSizeBytes",
        skip_serializing_if = "Option::is_none"
    )]
    pub artifact_size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app: Option<Webapp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_artifact_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProductSpec {
    pub product: RuntimeProduct,
    pub capability: &'static str,
    pub checkout_path: &'static str,
    pub update_script: &'static str,
    pub label: &'static str,
}

pub const PRODUCT_SPECS: [ProductSpec; 13] = [
    ProductSpec {
        product: RuntimeProduct::Agent,
        capability: "mnscloud.agent.update",
        checkout_path: "/opt/mnscloud/mnscloud-agent",
        update_script: "/opt/mnscloud/mnscloud-agent/scripts/update-agent.sh",
        label: "Agent",
    },
    ProductSpec {
        product: RuntimeProduct::Api,
        capability: "mnscloud.api.update",
        checkout_path: "/opt/mnscloud/mnscloud-api",
        update_script: "/opt/mnscloud/mnscloud-api/scripts/update-api.sh",
        label: "API",
    },
    ProductSpec {
        product: RuntimeProduct::App,
        capability: "mnscloud.app.update",
        checkout_path: "/opt/mnscloud/mnscloud-app",
        update_script: "/opt/mnscloud/mnscloud-app/scripts/update-nginx-runtime.sh",
        label: "App",
    },
    ProductSpec {
        product: RuntimeProduct::Nginx,
        capability: "mnscloud.nginx.update",
        checkout_path: "/opt/mnscloud/mnscloud-nginx",
        update_script: "/opt/mnscloud/mnscloud-nginx/scripts/update-nginx.sh",
        label: "Nginx Edge",
    },
    ProductSpec {
        product: RuntimeProduct::Rabbitmq,
        capability: "mnscloud.rabbitmq.update",
        checkout_path: "/opt/mnscloud/mnscloud-rabbitmq",
        update_script: "/opt/mnscloud/mnscloud-rabbitmq/scripts/update-rabbitmq.sh",
        label: "RabbitMQ",
    },
    ProductSpec {
        product: RuntimeProduct::Workers,
        capability: "mnscloud.workers.update",
        checkout_path: "/opt/mnscloud/mnscloud-workers",
        update_script: "/opt/mnscloud/mnscloud-workers/scripts/update-workers.sh",
        label: "Workers",
    },
    ProductSpec {
        product: RuntimeProduct::Authentication,
        capability: "mnscloud.authentication.update",
        checkout_path: "/opt/mnscloud/mnscloud-authentication",
        update_script: "/opt/mnscloud/mnscloud-authentication/scripts/update-authentication.sh",
        label: "Authentication",
    },
    ProductSpec {
        product: RuntimeProduct::Logs,
        capability: "mnscloud.logs.update",
        checkout_path: "/opt/mnscloud/mnscloud-logs",
        update_script: "/opt/mnscloud/mnscloud-logs/scripts/update-logs.sh",
        label: "Logs",
    },
    ProductSpec {
        product: RuntimeProduct::Dns,
        capability: "mnscloud.dns.update",
        checkout_path: "/opt/mnscloud/mnscloud-dns",
        update_script: "/opt/mnscloud/mnscloud-dns/scripts/update-dns.sh",
        label: "DNS",
    },
    ProductSpec {
        product: RuntimeProduct::AccessGateway,
        capability: "mnscloud.access-gateway.update",
        checkout_path: "/opt/mnscloud/mnscloud-access-gateway",
        update_script: "/opt/mnscloud/mnscloud-access-gateway/scripts/update-access-gateway.sh",
        label: "Access Gateway",
    },
    ProductSpec {
        product: RuntimeProduct::IspEdge,
        capability: "mnscloud.isp-edge.update",
        checkout_path: "/opt/mnscloud/mnscloud-isp-edge",
        update_script: "/opt/mnscloud/mnscloud-isp-edge/scripts/update-isp-edge.sh",
        label: "ISP Edge",
    },
    ProductSpec {
        product: RuntimeProduct::Webapps,
        capability: "mnscloud.webapps.update",
        checkout_path: "/opt/mnscloud/mnscloud-webapps",
        update_script: "/opt/mnscloud/mnscloud-webapps/scripts/update-webapps.sh",
        label: "Webapps Runtime",
    },
    ProductSpec {
        product: RuntimeProduct::Openvault,
        capability: "mnscloud.openvault.update",
        checkout_path: "/opt/mnscloud/mnscloud-openvault",
        update_script: "/opt/mnscloud/mnscloud-openvault/scripts/update-openvault.sh",
        label: "OpenVault",
    },
];

pub fn product_spec(product: RuntimeProduct) -> Option<&'static ProductSpec> {
    PRODUCT_SPECS.iter().find(|spec| spec.product == product)
}

pub fn alias_webapp(product: RuntimeProduct) -> Option<Webapp> {
    match product {
        RuntimeProduct::Phoneweb => Some(Webapp::Phoneweb),
        RuntimeProduct::Pulse => Some(Webapp::Pulse),
        RuntimeProduct::Pos => Some(Webapp::Pos),
        RuntimeProduct::InfragisMobile => Some(Webapp::InfragisMobile),
        RuntimeProduct::ConversationsApp => Some(Webapp::ConversationsApp),
        RuntimeProduct::CustomerPortal => Some(Webapp::CustomerPortal),
        RuntimeProduct::Website => Some(Webapp::Website),
        _ => None,
    }
}

pub fn validate_target_ref(value: &str) -> Result<(), String> {
    let valid =
        value.starts_with('v') && semver::Version::parse(value.get(1..).unwrap_or("")).is_ok();
    if valid {
        Ok(())
    } else {
        Err(format!(
            "Invalid runtime update ref: {}",
            if value.is_empty() { "empty" } else { value }
        ))
    }
}

pub fn validate_webapp(
    app: Option<Webapp>,
    app_ref: Option<&str>,
    digest: Option<&str>,
) -> Result<(), String> {
    if let Some(reference) = app_ref {
        if reference.is_empty()
            || !reference
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._/@+-".contains(c))
        {
            return Err(format!("Invalid webapp ref: {reference}"));
        }
    }
    if let Some(value) = digest {
        let valid_digest = value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit());
        if !valid_digest {
            return Err("Invalid webapp artifact SHA-256".into());
        }
        let reference = app_ref.unwrap_or("");
        if app.is_none()
            || semver::Version::parse(reference.strip_prefix('v').unwrap_or("")).is_err()
        {
            return Err("A webapp artifact SHA-256 requires an app and a release tag".into());
        }
    }
    Ok(())
}

pub fn validate_artifact_url(value: Option<&str>) -> Result<(), String> {
    let Some(value) = value else {
        return Ok(());
    };
    let url = reqwest::Url::parse(value).map_err(|_| "Invalid runtime artifact URL".to_owned())?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err("Invalid runtime artifact URL".into());
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskCheck {
    pub ok: bool,
    pub path: String,
    pub required_bytes: u64,
    pub free_bytes_before: Option<u64>,
    pub free_bytes_after: Option<u64>,
    pub housekeeping: Option<HousekeepingReport>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HousekeepingReport {
    pub product: String,
    pub ok: bool,
    pub code: i32,
    pub freed_bytes: u64,
    pub results: Vec<serde_json::Value>,
    pub message: Option<String>,
}

pub fn required_free_bytes(release_bytes: Option<u64>) -> u64 {
    release_bytes.map_or(MIN_FREE_BYTES, |size| {
        MIN_FREE_BYTES.max(size.saturating_mul(3))
    })
}
pub fn parse_df_available(text: &str) -> Option<u64> {
    text.lines()
        .rfind(|line| !line.trim().is_empty())?
        .split_whitespace()
        .nth(3)?
        .parse()
        .ok()
}
pub fn parse_housekeeping_output(stdout: &str) -> Vec<serde_json::Value> {
    stdout
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if !line.starts_with('{') || line.len() > 2_000 {
                return None;
            }
            let value: serde_json::Value = serde_json::from_str(line).ok()?;
            value.is_object().then_some(value)
        })
        .take(20)
        .collect()
}
pub fn freed_bytes_of(results: &[serde_json::Value]) -> u64 {
    results
        .iter()
        .filter_map(|item| item.get("freedBytes").and_then(serde_json::Value::as_u64))
        .sum()
}
pub fn insufficient_disk_message(label: &str, check: &DiskCheck) -> String {
    let free = check
        .free_bytes_after
        .map_or_else(|| "unknown".into(), format_bytes);
    let required = format_bytes(check.required_bytes);
    let housekeeping = check.housekeeping.as_ref().map_or_else(
        || "This release ships no housekeeping script.".to_owned(),
        |report| {
            let outcome = if report.ok {
                ".".to_owned()
            } else {
                format!(
                    " (failed: {}).",
                    report.message.as_deref().unwrap_or("unknown error")
                )
            };
            format!(
                "Housekeeping ran first and freed {}{}",
                format_bytes(report.freed_bytes),
                outcome
            )
        },
    );
    format!("{label} update refused: {free} free on {}, {required} required. The running version was not changed.\n{housekeeping}\nGuidance: free space on the host (or grow the disk), then retry the same version.", check.path)
}
fn format_bytes(value: u64) -> String {
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut amount = value;
    let mut unit = 0_usize;
    while amount >= 1024 && unit < units.len() - 1 {
        amount /= 1024;
        unit += 1;
    }
    if unit == 0 {
        format!("{amount} {}", units[unit])
    } else {
        let scale = [
            1_u64,
            1024,
            1024 * 1024,
            1024 * 1024 * 1024,
            1024 * 1024 * 1024 * 1024,
        ][unit];
        format!("{}.{} {}", amount, value % scale * 10 / scale, units[unit])
    }
}
pub fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeUpdateResult {
    pub product: RuntimeProduct,
    pub target_ref: String,
    pub target_version: Option<String>,
    pub target_build_ref: Option<String>,
    pub installed_runtime: Option<serde_json::Value>,
    pub scheduled: bool,
    pub disk_check: Option<DiskCheck>,
    pub housekeeping: Option<HousekeepingReport>,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeUpdateComplete {
    pub job_type: String,
    pub result: RuntimeUpdateResult,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeUpdateFailure {
    pub job_type: String,
    pub error_code: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OpenVaultState {
    Unsealed,
    Sealed,
    Uninitialized,
    Unreachable,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenVaultStatus {
    pub state: OpenVaultState,
    pub seal_type: Option<String>,
    pub tls_not_after: Option<String>,
}

pub fn state_from_seal_status(body: &serde_json::Value) -> (OpenVaultState, Option<String>) {
    let seal_type = body
        .get("type")
        .and_then(serde_json::Value::as_str)
        .filter(|v| {
            v.len() <= 20
                && !v.is_empty()
                && v.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "_-".contains(c))
        })
        .map(str::to_owned);
    let state = match (
        body.get("initialized").and_then(serde_json::Value::as_bool),
        body.get("sealed").and_then(serde_json::Value::as_bool),
    ) {
        (Some(false), _) => OpenVaultState::Uninitialized,
        (_, Some(true)) => OpenVaultState::Sealed,
        (_, Some(false)) => OpenVaultState::Unsealed,
        _ => OpenVaultState::Unreachable,
    };
    (state, seal_type)
}

pub fn parse_env(text: &str) -> std::collections::BTreeMap<String, String> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim().strip_prefix("export ").unwrap_or(line.trim());
            let (key, value) = line.split_once('=')?;
            if key.is_empty()
                || !key.chars().enumerate().all(|(i, c)| {
                    c == '_' || c.is_ascii_alphanumeric() && (i > 0 || c.is_ascii_alphabetic())
                })
            {
                return None;
            }
            let value = value.trim();
            let value = if value.len() >= 2
                && ((value.starts_with('\'') && value.ends_with('\''))
                    || (value.starts_with('"') && value.ends_with('"')))
            {
                &value[1..value.len() - 1]
            } else {
                value
            };
            Some((key.to_owned(), value.to_owned()))
        })
        .collect()
}

pub async fn collect_openvault_status(env_file: impl AsRef<Path>) -> Option<OpenVaultStatus> {
    let env = parse_env(&tokio::fs::read_to_string(env_file).await.ok()?);
    let disabled = env
        .get("OPENVAULT_TLS_DISABLE")
        .is_some_and(|v| v == "true")
        || env
            .get("OPENVAULT_TLS_MODE")
            .is_some_and(|v| v == "disabled");
    let address = env.get("OPENVAULT_API_ADDR").cloned().or_else(|| {
        env.get("OPENVAULT_PRIVATE_HOST")
            .map(|host| format!("{}://{host}:8200", if disabled { "http" } else { "https" }))
    })?;
    let parsed_address = reqwest::Url::parse(&address).ok()?;
    if !matches!(parsed_address.scheme(), "http" | "https")
        || parsed_address.host_str().is_none()
        || !parsed_address.username().is_empty()
        || parsed_address.password().is_some()
        || parsed_address.query().is_some()
        || parsed_address.fragment().is_some()
        || !matches!(parsed_address.path(), "" | "/")
    {
        return None;
    }
    let url = format!("{}/v1/sys/seal-status", address.trim_end_matches('/'));
    let tls = !disabled && address.starts_with("https://");
    let cert_file = env
        .get("OPENVAULT_TLS_CERT_FILE")
        .cloned()
        .unwrap_or_else(|| "/etc/mnscloud/openvault/tls/server.crt".into());
    let ca_file = env
        .get("OPENVAULT_TLS_CA_FILE")
        .cloned()
        .unwrap_or_else(|| cert_file.clone());
    let cert_date = if disabled {
        None
    } else {
        std::fs::read(&cert_file)
            .ok()
            .and_then(|bytes| certificate_end_date(&bytes))
    };
    let ca_bytes = if tls {
        std::fs::read(ca_file).ok()
    } else {
        None
    };
    let mut builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(5));
    if tls {
        let Some(bytes) = ca_bytes.as_deref() else {
            return Some(OpenVaultStatus {
                state: OpenVaultState::Unreachable,
                seal_type: env.get("OPENVAULT_SEAL").cloned(),
                tls_not_after: cert_date,
            });
        };
        let Ok(certificate) = reqwest::Certificate::from_pem(bytes) else {
            return Some(OpenVaultStatus {
                state: OpenVaultState::Unreachable,
                seal_type: env.get("OPENVAULT_SEAL").cloned(),
                tls_not_after: cert_date,
            });
        };
        builder = builder.add_root_certificate(certificate);
    }
    let client = builder.build().ok()?;
    let response = client.get(url).send().await;
    let seal_type = env.get("OPENVAULT_SEAL").cloned();
    let body = match response {
        Ok(value) => openvault_response_body(
            value.status().as_u16(),
            value.json::<serde_json::Value>().await.ok(),
        ),
        Err(_) => None,
    };
    match body {
        Some(body) => {
            let (state, reported_type) = state_from_seal_status(&body);
            Some(OpenVaultStatus {
                state,
                seal_type: reported_type.or(seal_type),
                tls_not_after: cert_date,
            })
        }
        None => Some(OpenVaultStatus {
            state: OpenVaultState::Unreachable,
            seal_type,
            tls_not_after: cert_date,
        }),
    }
}

fn openvault_response_body(
    status: u16,
    body: Option<serde_json::Value>,
) -> Option<serde_json::Value> {
    (200..300).contains(&status).then_some(body).flatten()
}

fn certificate_end_date(bytes: &[u8]) -> Option<String> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(bytes).ok()?;
    let cert = pem.parse_x509().ok()?;
    cert.validity()
        .not_after
        .to_datetime()
        .format(&Rfc3339)
        .ok()
}

impl fmt::Display for RuntimeProduct {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn registry_and_refs_are_closed() {
        assert_eq!(PRODUCT_SPECS.len(), 13);
        assert!(product_spec(RuntimeProduct::Nginx).is_some());
        assert!(RuntimeProduct::parse("mnscloud-unknown").is_none());
        assert!(validate_target_ref("v1.2.3").is_ok());
        assert!(validate_target_ref("v1.2").is_err());
    }
    #[test]
    fn storage_guard_vectors_match_deno() {
        assert_eq!(
            parse_df_available("Filesystem\n/dev/sda1 1 2 123456 3% /"),
            Some(123456)
        );
        assert_eq!(
            required_free_bytes(Some(1024 * 1024 * 1024)),
            3 * 1024 * 1024 * 1024
        );
        let values = parse_housekeeping_output("log\n{\"freedBytes\":10}\n[1]\n");
        assert_eq!(values.len(), 1);
        assert_eq!(freed_bytes_of(&values), 10);
        assert_eq!(required_free_bytes(None), MIN_FREE_BYTES);
        assert_eq!(required_free_bytes(Some(0)), MIN_FREE_BYTES);
        assert_eq!(
            required_free_bytes(Some(400 * 1024 * 1024)),
            1200 * 1024 * 1024
        );
        assert_eq!(parse_df_available(""), None);
        assert_eq!(
            parse_df_available("Filesystem\n/dev/root 1 2 nope 3% /"),
            None
        );
        let bounded =
            parse_housekeeping_output(&format!("{{\"freedBytes\":1}}\n{}", "x".repeat(2_001)));
        assert_eq!(bounded.len(), 1);
    }

    #[test]
    fn insufficient_disk_refusal_preserves_running_version_message() {
        let check = DiskCheck {
            ok: false,
            path: "/opt/mnscloud/mnscloud-api".into(),
            required_bytes: MIN_FREE_BYTES,
            free_bytes_before: Some(10),
            free_bytes_after: Some(20),
            housekeeping: Some(HousekeepingReport {
                product: "mnscloud-api".into(),
                ok: true,
                code: 0,
                freed_bytes: 10,
                results: vec![serde_json::json!({"freedBytes": 10})],
                message: None,
            }),
        };
        let message = insufficient_disk_message("API", &check);
        assert!(!message.contains("INSUFFICIENT_DISK"));
        assert!(message.contains("The running version was not changed."));
        assert!(message.contains("Housekeeping ran first and freed 10 B."));
        assert!(message.contains("Guidance: free space on the host"));
    }
    #[test]
    fn webapp_vectors_match_deno() {
        assert!(validate_webapp(Some(Webapp::Pulse), Some("latest"), None).is_ok());
        assert_eq!(
            validate_webapp(Some(Webapp::Pulse), Some("v1;rm"), None).unwrap_err(),
            "Invalid webapp ref: v1;rm"
        );
        assert_eq!(
            validate_webapp(Some(Webapp::Pulse), Some("v1.0.3"), Some("abc")).unwrap_err(),
            "Invalid webapp artifact SHA-256"
        );
    }
    #[test]
    fn seal_and_env_vectors_match_deno() {
        assert_eq!(
            state_from_seal_status(
                &serde_json::json!({"type":"awskms","initialized":true,"sealed":false})
            ),
            (OpenVaultState::Unsealed, Some("awskms".into()))
        );
        assert_eq!(
            parse_env("# c\nexport OPENVAULT_SEAL=awskms\n").get("OPENVAULT_SEAL"),
            Some(&"awskms".into())
        );
    }
    #[test]
    fn openvault_non_success_is_unreachable_body() {
        assert!(openvault_response_body(503, Some(serde_json::json!({"sealed": false}))).is_none());
        assert!(openvault_response_body(200, Some(serde_json::json!({"sealed": false}))).is_some());
    }
}
