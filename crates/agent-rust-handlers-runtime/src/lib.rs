//! Shared, side-effect-free R5 runtime contracts and collectors.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fmt, path::Path};
use time::format_description::well_known::Rfc3339;

pub mod database_principal;
pub use database_principal::{
    AUTHENTICATION_DATABASE_CAPABILITY, AUTHENTICATION_DATABASE_JOB_TYPE,
    DATABASE_PRINCIPAL_CAPABILITY, DATABASE_PRINCIPAL_JOB_TYPE,
    MODULE_DATABASE_CREDENTIAL_CAPABILITY,
};

pub const RUNTIME_UPDATE_JOB_TYPE: &str = "runtime.update";
pub const RUNTIME_RECONCILE_CAPABILITY: &str = "mnscloud.runtime.reconcile.v1";
pub const RUNTIME_RECONCILE_JOB_TYPE: &str = "runtime.reconcile";
pub const LOGS_REFRESH_JOB_TYPE: &str = "logs.config.refresh";
pub const DATABASE_SCHEMA_RECONCILE_CAPABILITY: &str = "mnscloud.database.schema.reconcile.v1";
pub const DATABASE_SCHEMA_RECONCILE_JOB_TYPE: &str = "database.schema.reconcile";
pub const DATABASE_TABLE_MAINTENANCE_CAPABILITY: &str = "mnscloud.database.table.maintenance.v1";
pub const DATABASE_TABLE_MAINTENANCE_JOB_TYPE: &str = "database.table.maintenance";
pub const SCHEMA_RECONCILE_FAILED: &str = "SCHEMA_RECONCILE_FAILED";
pub const DATABASE_MAINTENANCE_FAILED: &str = "DATABASE_MAINTENANCE_FAILED";
pub const DATABASE_MAINTENANCE_NOTHING_OPTIMIZED: &str = "DATABASE_MAINTENANCE_NOTHING_OPTIMIZED";
pub const DATABASE_MAINTENANCE_ENV_PATH: &str = "/etc/mnscloud/db-migration.env";
pub const DATABASE_ENV_PATH: &str = "/etc/mnscloud/db.env";
pub const DATABASE_MAINTENANCE_TABLES: &[&str] = &[
    "FreeSwitchCdr",
    "AsteriskCdr",
    "AsteriskCel",
    "VoipPabxRecordingUploadJob",
    "VoipCdrDiagnosticAttachment",
    "VoipSbcCdr",
    "VoipSoftswitchCdr",
];
pub const RUNTIME_UPDATE_FAILED: &str = "RUNTIME_UPDATE_FAILED";
pub const INSUFFICIENT_DISK: &str = "INSUFFICIENT_DISK";
pub const MIN_FREE_BYTES: u64 = 1024 * 1024 * 1024;
pub const HOUSEKEEPING_TIMEOUT_SECS: u64 = 600;
pub const HOUSEKEEPING_INTERVAL_SECS: u64 = 24 * 3_600;
pub const HOUSEKEEPING_JITTER_SECS: u64 = 2 * 3_600;
pub const DATABASE_MAINTENANCE_TIMEOUT_SECS: u64 = 6 * 3_600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeReconcileProduct {
    pub repo: &'static str,
    pub origin: &'static str,
    pub adapter: &'static str,
    pub env_path: &'static str,
    pub resources: &'static [&'static str],
}

pub const RUNTIME_RECONCILE_PRODUCTS: &[(&str, RuntimeReconcileProduct)] = &[
    (
        "mnscloud-webapps",
        RuntimeReconcileProduct {
            repo: "/opt/mnscloud/mnscloud-webapps",
            origin: "https://github.com/manaoscloud/mnscloud-webapps",
            adapter: "scripts/reconcile-runtime-config.py",
            env_path: "/etc/mnscloud/webapps/webapps.env",
            resources: &["webapps.apps", "webapps.listener"],
        },
    ),
    (
        "mnscloud-nginx",
        RuntimeReconcileProduct {
            repo: "/opt/mnscloud/mnscloud-nginx",
            origin: "https://github.com/manaoscloud/mnscloud-nginx",
            adapter: "scripts/reconcile-runtime-config.py",
            env_path: "/etc/mnscloud/nginx.env",
            resources: &["nginx.webapps", "nginx.access_gateways"],
        },
    ),
    (
        "mnscloud-workers",
        RuntimeReconcileProduct {
            repo: "/opt/mnscloud/mnscloud-workers",
            origin: "https://github.com/manaoscloud/mnscloud-workers",
            adapter: "scripts/reconcile-runtime-config.py",
            env_path: "/etc/mnscloud/workers.env",
            resources: &["workers.handlers"],
        },
    ),
    (
        "mnscloud-api",
        RuntimeReconcileProduct {
            repo: "/opt/mnscloud/mnscloud-api",
            origin: "https://github.com/manaoscloud/mnscloud-api",
            adapter: "scripts/reconcile-runtime-config.py",
            env_path: "/etc/mnscloud/api.env",
            resources: &["api.access_gateways"],
        },
    ),
    (
        "mnscloud-db",
        RuntimeReconcileProduct {
            repo: "/opt/mnscloud/mnscloud-db",
            origin: "https://github.com/manaoscloud/mnscloud-db",
            adapter: "scripts/reconcile-runtime-config.py",
            env_path: "/etc/mnscloud/db-migration.env",
            resources: &["mariadb.server"],
        },
    ),
];

pub fn runtime_reconcile_product(product: &str) -> Option<&'static RuntimeReconcileProduct> {
    RUNTIME_RECONCILE_PRODUCTS
        .iter()
        .find_map(|(name, spec)| (*name == product).then_some(spec))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SchemaReconcileRequest {
    pub stage: String,
    pub schema_sha256: String,
    pub scopes: Vec<String>,
    pub db_release_tag: Option<String>,
    pub cluster_key: String,
    pub env_path: String,
    pub job_uuid: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TableMaintenanceRequest {
    pub action: String,
    pub tables: Vec<String>,
    pub job_uuid: String,
}

pub fn parse_schema_reconcile_job(
    payload: &serde_json::Value,
    job_uuid: &str,
) -> Result<SchemaReconcileRequest, String> {
    let parsed_uuid = uuid::Uuid::parse_str(job_uuid)
        .map_err(|_| "job UUID must be a canonical UUID.".to_owned())?;
    if parsed_uuid.to_string() != job_uuid {
        return Err("job UUID must be a canonical UUID.".into());
    }
    let object = payload
        .as_object()
        .ok_or("schema payload must be an object")?;
    let text = |key: &str| {
        object
            .get(key)
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
    };
    let stage = if text("stage").is_empty() {
        "inspect".to_owned()
    } else {
        text("stage").to_owned()
    };
    if !["inspect", "plan", "apply"].contains(&stage.as_str()) {
        return Err("Unsupported schema reconcile stage.".into());
    }
    let schema_sha256 = text("schemaSha256").to_ascii_lowercase();
    if schema_sha256.len() != 64 || !schema_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Valid schemaSha256 is required.".into());
    }
    let scopes = if let Some(values) = object.get("scopes").and_then(serde_json::Value::as_array) {
        values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .ok_or("scopes must be strings")
            })
            .collect::<Result<Vec<_>, _>>()?
    } else if let Some(scopes_json) = object.get("scopesJson").and_then(serde_json::Value::as_str) {
        serde_json::from_str(scopes_json).map_err(|_| "scopesJson must be valid JSON.")?
    } else {
        vec!["schema-reconcile".into()]
    };
    if scopes.is_empty()
        || scopes
            .iter()
            .any(|scope| scope.is_empty() || scope.len() > 128)
    {
        return Err("scopes must be a non-empty list of bounded strings.".into());
    }
    let secret_delivery = match object.get("secretDelivery") {
        None => None,
        Some(value) => Some(
            value
                .as_object()
                .ok_or("secretDelivery must be an object")?,
        ),
    };
    if let Some(delivery_object) = secret_delivery {
        if delivery_object
            .get("path")
            .and_then(serde_json::Value::as_str)
            .is_none()
            || delivery_object
                .get("delivery")
                .or_else(|| delivery_object.get("mode"))
                .and_then(serde_json::Value::as_str)
                .is_none()
        {
            return Err(
                "secretDelivery requires local-env delivery and an allowlisted path.".into(),
            );
        }
    }
    let delivery = secret_delivery
        .and_then(|value| value.get("delivery").or_else(|| value.get("mode")))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("local-env");
    let env_path = secret_delivery
        .and_then(|value| value.get("path"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_else(|| text("migrationEnvPath"));
    let env_path = if env_path.is_empty() {
        DATABASE_MAINTENANCE_ENV_PATH
    } else {
        env_path
    };
    if env_path != DATABASE_MAINTENANCE_ENV_PATH && env_path != DATABASE_ENV_PATH {
        return Err("Migration env path is not allowlisted.".into());
    }
    if delivery != "local-env" {
        if delivery == "openvault" {
            return Err("OpenVault unwrap for schema migration is not active on this Agent; use local-env delivery at /etc/mnscloud/db-migration.env.".into());
        }
        return Err("secretDelivery must use local-env delivery.".into());
    }
    let db_release_tag = text("dbReleaseTag");
    let db_release_tag = (!db_release_tag.is_empty()).then_some(db_release_tag.to_owned());
    if let Some(tag) = &db_release_tag {
        if !valid_release_tag(tag) {
            return Err("DB release must be an explicit semver tag.".into());
        }
    }
    Ok(SchemaReconcileRequest {
        stage,
        schema_sha256,
        scopes,
        db_release_tag,
        cluster_key: {
            let value = text("clusterKey");
            if value.is_empty() {
                "primary".into()
            } else {
                value.into()
            }
        },
        env_path: env_path.into(),
        job_uuid: job_uuid.into(),
    })
}

pub fn select_maintenance_tables(
    requested: Option<&serde_json::Value>,
) -> Result<Vec<String>, String> {
    let Some(value) = requested else {
        return Ok(DATABASE_MAINTENANCE_TABLES
            .iter()
            .map(|v| (*v).into())
            .collect());
    };
    let values = value
        .as_array()
        .ok_or("Maintenance table list must be a non-empty array.")?;
    if values.is_empty() {
        return Err("Maintenance table list must be a non-empty array.".into());
    }
    let mut result = Vec::new();
    for item in values {
        let table = item
            .as_str()
            .ok_or("Maintenance table names must be strings.")?;
        if !DATABASE_MAINTENANCE_TABLES.contains(&table) {
            return Err(format!("Table is not allowlisted for maintenance: {table}"));
        }
        if !result.iter().any(|value| value == table) {
            result.push(table.to_owned());
        }
    }
    Ok(result)
}

pub fn parse_maintenance_env(text: &str) -> Result<(String, String), String> {
    let mut password = String::new();
    let mut database = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, raw_value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().strip_prefix("export ").unwrap_or(key.trim());
        let mut value = raw_value.trim().to_owned();
        if value.len() >= 2
            && ((value.starts_with('\'') && value.ends_with('\''))
                || (value.starts_with('"') && value.ends_with('"')))
        {
            value = value[1..value.len() - 1].into();
        }
        match key {
            "DB_ROOT_PASSWORD" => password = value,
            "DB_NAME" => database = value,
            _ => {}
        }
    }
    if password.is_empty() {
        return Err("DB_ROOT_PASSWORD is missing from the migration env.".into());
    }
    if database.is_empty()
        || database.len() > 64
        || !database
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err("DB_NAME is missing or invalid in the migration env.".into());
    }
    Ok((password, database))
}

pub fn has_rebuild_disk_space(free_bytes: f64, table_bytes: f64) -> bool {
    free_bytes.is_finite() && table_bytes.is_finite() && free_bytes >= table_bytes * 1.2
}

pub fn parse_batch_rows(stdout: &str) -> Vec<Vec<String>> {
    stdout
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| line.split('\t').map(str::to_owned).collect())
        .collect()
}

pub fn parse_maintenance_df_available(stdout: &str) -> f64 {
    stdout
        .split_whitespace()
        .rfind(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse::<f64>().ok())
        .unwrap_or(f64::NAN)
}

pub fn optimize_succeeded(rows: &[Vec<String>]) -> (bool, String) {
    if let Some(row) = rows
        .iter()
        .find(|row| row.get(2).is_some_and(|v| v.eq_ignore_ascii_case("error")))
    {
        return (
            false,
            row.get(3)
                .cloned()
                .unwrap_or_else(|| "OPTIMIZE TABLE reported an error.".into()),
        );
    }
    if let Some(row) = rows
        .iter()
        .find(|row| row.get(2).is_some_and(|v| v.eq_ignore_ascii_case("status")))
    {
        if row.get(3).is_some_and(|v| v.eq_ignore_ascii_case("OK")) {
            return (true, "OK".into());
        }
        return (
            false,
            row.get(3)
                .cloned()
                .unwrap_or_else(|| "OPTIMIZE TABLE returned no status.".into()),
        );
    }
    (false, "OPTIMIZE TABLE returned no status.".into())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuntimeReconcileRequest {
    pub product: String,
    pub release_tag: String,
    pub resource: String,
    pub stage: RuntimeReconcileStage,
    pub desired: Option<std::collections::BTreeMap<String, String>>,
    pub resolution: Option<RuntimeReconcileResolution>,
    pub plan_digest: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeReconcileStage {
    Inspect,
    Plan,
    Apply,
}
impl RuntimeReconcileStage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inspect => "inspect",
            Self::Plan => "plan",
            Self::Apply => "apply",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "adopt-desired")]
pub enum RuntimeReconcileResolution {
    AdoptDesired,
}
impl RuntimeReconcileResolution {
    pub const fn as_str(self) -> &'static str {
        "adopt-desired"
    }
}

pub fn parse_runtime_reconcile_job(
    payload: &serde_json::Value,
) -> Result<RuntimeReconcileRequest, String> {
    let object = payload
        .as_object()
        .ok_or_else(|| "Runtime reconcile payload must be an object.".to_owned())?;
    let text = |name: &str| {
        object
            .get(name)
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned()
    };
    let product = text("product");
    let registry = runtime_reconcile_product(&product).ok_or_else(|| {
        format!(
            "Runtime reconcile product is not supported: {}",
            if product.is_empty() { "-" } else { &product }
        )
    })?;
    let resource = text("resource");
    if !registry.resources.contains(&resource.as_str()) {
        return Err(format!(
            "Runtime reconcile resource is not supported: {}",
            if resource.is_empty() { "-" } else { &resource }
        ));
    }
    let release_tag = text("releaseTag");
    if !valid_release_tag(&release_tag) {
        return Err("Runtime reconcile release must be an explicit semver tag.".into());
    }
    let stage = match text("stage").as_str() {
        "inspect" => RuntimeReconcileStage::Inspect,
        "plan" => RuntimeReconcileStage::Plan,
        "apply" => RuntimeReconcileStage::Apply,
        _ => return Err("Unsupported runtime reconcile stage.".into()),
    };
    if product == "mnscloud-nginx" && stage == RuntimeReconcileStage::Apply {
        return Err(
            "Runtime reconcile apply for mnscloud-nginx requires the nginx edge renderer, not available in this Agent yet."
                .into(),
        );
    }
    let resolution_text = text("resolution");
    let resolution = if resolution_text.is_empty() {
        None
    } else if resolution_text == "adopt-desired" {
        Some(RuntimeReconcileResolution::AdoptDesired)
    } else {
        return Err("Unsupported runtime reconcile resolution.".into());
    };
    let raw_desired = match object.get("desiredJson") {
        Some(value) if value.as_str().is_some_and(|text| !text.is_empty()) => {
            serde_json::from_str(value.as_str().unwrap_or(""))
                .map_err(|_| "Runtime reconcile desired state must be an object.".to_owned())?
        }
        _ => object
            .get("desired")
            .cloned()
            .unwrap_or(serde_json::Value::Null),
    };
    let desired = if raw_desired.is_null() {
        None
    } else {
        let map = raw_desired
            .as_object()
            .ok_or_else(|| "Runtime reconcile desired state must be an object.".to_owned())?;
        let mut desired = std::collections::BTreeMap::new();
        for (key, value) in map {
            if key.len() > 80
                || key.is_empty()
                || !key.as_bytes()[0].is_ascii_alphanumeric()
                || !key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
                || !value.is_string()
            {
                return Err(
                    "Runtime reconcile desired fields must be simple string values.".into(),
                );
            }
            desired.insert(key.clone(), value.as_str().unwrap_or_default().to_owned());
        }
        Some(desired)
    };
    if stage == RuntimeReconcileStage::Plan
        && desired
            .as_ref()
            .is_none_or(std::collections::BTreeMap::is_empty)
    {
        return Err("Runtime reconcile plan requires desired fields.".into());
    }
    let plan_digest = {
        let value = text("planDigest");
        (!value.is_empty()).then_some(value)
    };
    if stage == RuntimeReconcileStage::Apply
        && !plan_digest.as_deref().is_some_and(|value| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        })
    {
        return Err("Runtime reconcile apply requires the approved plan digest.".into());
    }
    Ok(RuntimeReconcileRequest {
        product,
        release_tag,
        resource,
        stage,
        desired,
        resolution,
        plan_digest,
    })
}

fn valid_release_tag(value: &str) -> bool {
    let Some(rest) = value.strip_prefix('v') else {
        return false;
    };
    let parts: Vec<_> = rest.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

pub fn runtime_reconcile_adapter_args(
    request: &RuntimeReconcileRequest,
    registry: &RuntimeReconcileProduct,
    adapter: &str,
    desired: Option<&str>,
    result: &str,
) -> Vec<String> {
    let mut args = vec![
        adapter.to_owned(),
        "--stage".into(),
        request.stage.as_str().into(),
        "--resource".into(),
        request.resource.clone(),
        "--env".into(),
        registry.env_path.into(),
        "--result-json".into(),
        result.into(),
    ];
    if request.stage == RuntimeReconcileStage::Plan {
        if let Some(path) = desired {
            args.extend(["--desired-json".into(), path.into()]);
        }
        if let Some(resolution) = request.resolution {
            args.extend(["--resolution".into(), resolution.as_str().into()]);
        }
    }
    if request.stage == RuntimeReconcileStage::Apply {
        if let Some(digest) = &request.plan_digest {
            args.extend(["--plan-digest".into(), digest.clone()]);
        }
    }
    args
}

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
    fn runtime_reconcile_accepts_only_registered_products_resources_and_stages() {
        let plan = parse_runtime_reconcile_job(&serde_json::json!({
            "product": "mnscloud-db",
            "releaseTag": "v0.1.400",
            "resource": "mariadb.server",
            "stage": "plan",
            "desiredJson": "{\"character-set-collations\":\"utf8mb4=utf8mb4_unicode_ci\"}",
            "resolution": "adopt-desired",
        }))
        .unwrap();
        assert_eq!(
            plan.desired,
            Some(std::collections::BTreeMap::from([(
                "character-set-collations".into(),
                "utf8mb4=utf8mb4_unicode_ci".into(),
            )]))
        );
        assert_eq!(
            plan.resolution,
            Some(RuntimeReconcileResolution::AdoptDesired)
        );
        let fallback = parse_runtime_reconcile_job(&serde_json::json!({
            "product": " mnscloud-db ",
            "releaseTag": " v0.1.400 ",
            "resource": " mariadb.server ",
            "stage": " plan ",
            "desiredJson": 7,
            "desired": { "fallback_key": "fallback-value" }
        }))
        .unwrap();
        assert_eq!(fallback.desired.unwrap()["fallback_key"], "fallback-value");
        let empty_json = parse_runtime_reconcile_job(&serde_json::json!({
            "product": "mnscloud-db",
            "releaseTag": "v0.1.400",
            "resource": "mariadb.server",
            "stage": "plan",
            "desiredJson": "",
            "desired": { "fallback_key": "fallback-value" }
        }))
        .unwrap();
        assert!(empty_json.desired.is_some());
        assert!(parse_runtime_reconcile_job(&serde_json::json!({
            "product": "mnscloud-api",
            "releaseTag": "v0.1.400",
            "resource": "mariadb.server",
            "stage": "inspect"
        }))
        .is_err());
        assert!(parse_runtime_reconcile_job(&serde_json::json!({
            "product": "mnscloud-db",
            "releaseTag": "v0.1.400",
            "resource": "nginx.edge",
            "stage": "inspect"
        }))
        .is_err());
        assert!(parse_runtime_reconcile_job(&serde_json::json!({
            "product": "mnscloud-db",
            "releaseTag": "main",
            "resource": "mariadb.server",
            "stage": "inspect"
        }))
        .is_err());
        assert!(parse_runtime_reconcile_job(&serde_json::json!({
            "product": "mnscloud-db",
            "releaseTag": "v0.1.400",
            "resource": "mariadb.server",
            "stage": "exec"
        }))
        .is_err());
        assert!(parse_runtime_reconcile_job(&serde_json::json!({
            "product": "mnscloud-db",
            "releaseTag": "v0.1.400",
            "resource": "mariadb.server",
            "stage": "plan"
        }))
        .is_err());
        assert!(parse_runtime_reconcile_job(&serde_json::json!({
            "product": "mnscloud-db",
            "releaseTag": "v0.1.400",
            "resource": "mariadb.server",
            "stage": "plan",
            "desired": { "a b": "x" }
        }))
        .is_err());
        assert!(parse_runtime_reconcile_job(&serde_json::json!({
            "product": "mnscloud-db",
            "releaseTag": "v0.1.400",
            "resource": "mariadb.server",
            "stage": "plan",
            "desired": { "key": 1 }
        }))
        .is_err());
        assert!(parse_runtime_reconcile_job(&serde_json::json!({
            "product": "mnscloud-db",
            "releaseTag": "v0.1.400",
            "resource": "mariadb.server",
            "stage": "apply",
            "planDigest": "abc"
        }))
        .is_err());
        assert!(parse_runtime_reconcile_job(&serde_json::json!({
            "product": "mnscloud-db",
            "releaseTag": "v0.1.400",
            "resource": "mariadb.server",
            "stage": "inspect",
            "resolution": "force"
        }))
        .is_err());
    }

    #[test]
    fn runtime_reconcile_adapter_arguments_are_discrete_and_stage_specific() {
        assert_eq!(RUNTIME_RECONCILE_PRODUCTS.len(), 5);
        let request = parse_runtime_reconcile_job(&serde_json::json!({
            "product": "mnscloud-db", "releaseTag": "v0.1.400", "resource": "mariadb.server",
            "stage": "apply", "planDigest": "a".repeat(64)
        }))
        .unwrap();
        let args = runtime_reconcile_adapter_args(
            &request,
            runtime_reconcile_product("mnscloud-db").unwrap(),
            "/r/adapter.py",
            None,
            "/w/result.json",
        );
        assert_eq!(
            args,
            vec![
                "/r/adapter.py",
                "--stage",
                "apply",
                "--resource",
                "mariadb.server",
                "--env",
                "/etc/mnscloud/db-migration.env",
                "--result-json",
                "/w/result.json",
                "--plan-digest",
                &"a".repeat(64)
            ]
        );
        let plan = parse_runtime_reconcile_job(&serde_json::json!({
            "product": "mnscloud-db",
            "releaseTag": "v0.1.400",
            "resource": "mariadb.server",
            "stage": "plan",
            "desired": { "collation-server": "x" }
        }))
        .unwrap();
        assert_eq!(
            runtime_reconcile_adapter_args(
                &plan,
                runtime_reconcile_product("mnscloud-db").unwrap(),
                "/r/a.py",
                Some("/w/d.json"),
                "/w/r.json"
            )
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
            vec![
                "/r/a.py",
                "--stage",
                "plan",
                "--resource",
                "mariadb.server",
                "--env",
                "/etc/mnscloud/db-migration.env",
                "--result-json",
                "/w/r.json",
                "--desired-json",
                "/w/d.json",
            ]
        );
    }

    #[test]
    fn runtime_reconcile_nginx_apply_requires_the_edge_renderer() {
        let error = parse_runtime_reconcile_job(&serde_json::json!({
            "product": "mnscloud-nginx",
            "releaseTag": "v0.1.20",
            "resource": "nginx.webapps",
            "stage": "apply",
            "planDigest": "a".repeat(64)
        }))
        .unwrap_err();
        assert_eq!(
            error,
            "Runtime reconcile apply for mnscloud-nginx requires the nginx edge renderer, not available in this Agent yet."
        );
    }

    #[test]
    fn runtime_reconcile_product_detection_accepts_git_directory_or_worktree_file() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("mnscloud-db");
        let env = temp.path().join("db-migration.env");
        std::fs::create_dir(&repo).unwrap();
        let available = |git: &std::path::Path| {
            git.metadata()
                .map(|metadata| metadata.is_dir() || metadata.is_file())
                .unwrap_or(false)
                && env.is_file()
        };
        assert!(!available(&repo.join(".git")));
        std::fs::create_dir(repo.join(".git")).unwrap();
        assert!(!available(&repo.join(".git")));
        std::fs::write(&env, "DB_NAME=clouddb\n").unwrap();
        assert!(available(&repo.join(".git")));
        std::fs::remove_dir(repo.join(".git")).unwrap();
        std::fs::write(repo.join(".git"), "gitdir: /elsewhere\n").unwrap();
        assert!(available(&repo.join(".git")));
    }

    #[test]
    fn workers_reconcile_selects_the_module_owned_adapter_and_fixed_env() {
        let request = parse_runtime_reconcile_job(&serde_json::json!({
            "product": "mnscloud-workers",
            "releaseTag": "v0.1.28",
            "resource": "workers.handlers",
            "stage": "plan",
            "desired": { "WORKER_HANDLERS": "dns" }
        }))
        .unwrap();
        let registry = runtime_reconcile_product(&request.product).unwrap();
        assert_eq!(registry.repo, "/opt/mnscloud/mnscloud-workers");
        assert_eq!(registry.env_path, "/etc/mnscloud/workers.env");
        assert_eq!(registry.adapter, "scripts/reconcile-runtime-config.py");
        assert!(parse_runtime_reconcile_job(&serde_json::json!({
            "product": "mnscloud-workers",
            "releaseTag": "v0.1.28",
            "resource": "arbitrary.command",
            "stage": "inspect"
        }))
        .is_err());
    }

    #[test]
    fn webapps_and_nginx_edge_reconcile_select_module_adapters_and_fixed_env_files() {
        for (product, resource, key, value, repo, env) in [
            (
                "mnscloud-webapps",
                "webapps.apps",
                "WEBAPPS_ENABLED_APPS",
                "phoneweb,pulse,customer-portal",
                "/opt/mnscloud/mnscloud-webapps",
                "/etc/mnscloud/webapps/webapps.env",
            ),
            (
                "mnscloud-nginx",
                "nginx.webapps",
                "MNSCLOUD_CUSTOMER_PORTAL_PATH",
                "",
                "/opt/mnscloud/mnscloud-nginx",
                "/etc/mnscloud/nginx.env",
            ),
        ] {
            let request = parse_runtime_reconcile_job(&serde_json::json!({
                "product": product,
                "releaseTag": "v0.1.20",
                "resource": resource,
                "stage": "plan",
                "desired": { key: value }
            }))
            .unwrap();
            let registry = runtime_reconcile_product(&request.product).unwrap();
            assert_eq!(registry.repo, repo);
            assert_eq!(registry.env_path, env);
            assert_eq!(registry.adapter, "scripts/reconcile-runtime-config.py");
            assert!(parse_runtime_reconcile_job(&serde_json::json!({
                "product": product,
                "releaseTag": "v0.1.20",
                "resource": "workers.handlers",
                "stage": "inspect"
            }))
            .is_err());
        }
    }

    #[test]
    fn webapps_listener_reconcile_uses_the_webapps_adapter() {
        let request = parse_runtime_reconcile_job(&serde_json::json!({
            "product": "mnscloud-webapps",
            "releaseTag": "v0.1.16",
            "resource": "webapps.listener",
            "stage": "plan",
            "desired": {
                "WEBAPPS_LISTEN_HOST": "10.0.0.5",
                "WEBAPPS_ALLOWED_CLIENTS": "10.0.0.9"
            }
        }))
        .unwrap();
        assert_eq!(
            runtime_reconcile_product(&request.product)
                .unwrap()
                .env_path,
            "/etc/mnscloud/webapps/webapps.env"
        );
    }

    #[test]
    fn nginx_access_gateways_reconcile_is_accepted_for_nginx_only() {
        let request = parse_runtime_reconcile_job(&serde_json::json!({
            "product": "mnscloud-nginx",
            "releaseTag": "v0.1.32",
            "resource": "nginx.access_gateways",
            "stage": "plan",
            "desired": {
                "MNSCLOUD_ACCESS_GATEWAY_UPSTREAMS": "gw1=10.0.0.5:8443",
                "MNSCLOUD_ACCESS_GATEWAY_FINGERPRINTS": "gw1=".to_owned() + &"a".repeat(64)
            }
        }))
        .unwrap();
        assert_eq!(request.resource, "nginx.access_gateways");
        assert_eq!(
            runtime_reconcile_product("mnscloud-nginx")
                .unwrap()
                .env_path,
            "/etc/mnscloud/nginx.env"
        );
        assert!(parse_runtime_reconcile_job(&serde_json::json!({
            "product": "mnscloud-workers",
            "releaseTag": "v0.1.32",
            "resource": "nginx.access_gateways",
            "stage": "inspect"
        }))
        .is_err());
    }

    #[test]
    fn api_access_gateways_reconcile_is_accepted_for_api_only() {
        let request = parse_runtime_reconcile_job(&serde_json::json!({
            "product": "mnscloud-api",
            "releaseTag": "v1.3.990",
            "resource": "api.access_gateways",
            "stage": "plan",
            "desired": {
                "ACCESS_GATEWAY_EDGE_SOURCES": "10.0.0.5/32",
                "ACCESS_GATEWAY_LAB_TARGETS": ""
            }
        }))
        .unwrap();
        assert_eq!(request.resource, "api.access_gateways");
        assert_eq!(
            runtime_reconcile_product("mnscloud-api").unwrap().env_path,
            "/etc/mnscloud/api.env"
        );
        assert!(parse_runtime_reconcile_job(&serde_json::json!({
            "product": "mnscloud-nginx",
            "releaseTag": "v1.3.990",
            "resource": "api.access_gateways",
            "stage": "inspect"
        }))
        .is_err());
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

    #[test]
    fn schema_release_validates_tag_origin_digest_and_delivery_vectors() {
        let digest = "a".repeat(64);
        let valid = serde_json::json!({"stage":"plan", "schemaSha256":digest,
            "dbReleaseTag":"v0.1.1", "scopes":["schema-reconcile"]});
        assert!(parse_schema_reconcile_job(&valid, "11111111-1111-4111-8111-111111111111").is_ok());
        for (key, value) in [
            ("stage", "main"),
            ("schemaSha256", "bad"),
            ("dbReleaseTag", "v0.1;touch"),
        ] {
            let mut payload = valid.clone();
            payload[key] = serde_json::Value::String(value.into());
            assert!(
                parse_schema_reconcile_job(&payload, "11111111-1111-4111-8111-111111111111")
                    .is_err()
            );
        }
        let mut openvault = valid;
        openvault["secretDelivery"] =
            serde_json::json!({"delivery":"openvault", "path":"/etc/mnscloud/db-migration.env"});
        assert!(
            parse_schema_reconcile_job(&openvault, "11111111-1111-4111-8111-111111111111")
                .unwrap_err()
                .contains("OpenVault")
        );
        let malformed_scopes =
            serde_json::json!({"stage":"plan", "schemaSha256":"a".repeat(64), "scopesJson":"["});
        assert!(parse_schema_reconcile_job(
            &malformed_scopes,
            "11111111-1111-4111-8111-111111111111"
        )
        .is_err());
        assert!(parse_schema_reconcile_job(&malformed_scopes, "job/escape").is_err());
    }

    #[test]
    fn maintenance_tables_default_dedupe_and_reject_vectors() {
        assert_eq!(select_maintenance_tables(None).unwrap().len(), 7);
        assert_eq!(
            select_maintenance_tables(Some(&serde_json::json!(["FreeSwitchCdr", "FreeSwitchCdr"])))
                .unwrap(),
            vec!["FreeSwitchCdr"]
        );
        assert!(
            select_maintenance_tables(Some(&serde_json::json!(["User"])))
                .unwrap_err()
                .contains("allowlisted")
        );
        assert!(select_maintenance_tables(Some(&serde_json::json!([]))).is_err());
    }

    #[test]
    fn maintenance_env_reads_only_safe_credentials() {
        assert_eq!(
            parse_maintenance_env(
                "# comment\nexport DB_ROOT_PASSWORD='s3cr=t'\nDB_NAME=\"clouddb\"\nOTHER=1\n"
            )
            .unwrap(),
            ("s3cr=t".into(), "clouddb".into())
        );
        assert!(parse_maintenance_env("DB_NAME=clouddb\n")
            .unwrap_err()
            .contains("DB_ROOT_PASSWORD"));
        assert!(
            parse_maintenance_env("DB_ROOT_PASSWORD=x\nDB_NAME=cloud;db\n")
                .unwrap_err()
                .contains("DB_NAME")
        );
    }

    #[test]
    fn maintenance_disk_and_mariadb_output_vectors_match_deno() {
        assert!(has_rebuild_disk_space(1200.0, 1000.0));
        assert!(!has_rebuild_disk_space(1199.0, 1000.0));
        assert!(!has_rebuild_disk_space(f64::NAN, 1000.0));
        let rows = parse_batch_rows(
            "db.FreeSwitchCdr\toptimize\tnote\tnote\ndb.FreeSwitchCdr\toptimize\tstatus\tOK\n",
        );
        assert_eq!(optimize_succeeded(&rows), (true, "OK".into()));
        assert!(
            !optimize_succeeded(&[vec![
                "t".into(),
                "optimize".into(),
                "error".into(),
                "Disk full".into()
            ]])
            .0
        );
        assert_eq!(
            parse_batch_rows("a\tb\n"),
            vec![vec![String::from("a"), String::from("b")]]
        );
    }
}
