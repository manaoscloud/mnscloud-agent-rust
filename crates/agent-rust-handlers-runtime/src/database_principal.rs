//! R5.4b database principal contracts shared by the Agent and root helper.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::net::IpAddr;

pub const DATABASE_PRINCIPAL_JOB_TYPE: &str = "database.principal";
pub const DATABASE_PRINCIPAL_CAPABILITY: &str = "mnscloud.database.principal.v1";
pub const MODULE_DATABASE_CREDENTIAL_CAPABILITY: &str = "mnscloud.module.database.credential.v1";
pub const AUTHENTICATION_DATABASE_JOB_TYPE: &str = "authentication.database.principal";
pub const AUTHENTICATION_DATABASE_CAPABILITY: &str =
    "mnscloud.database.authentication.principal.v1";
pub const DATABASE_PRINCIPAL_HOST_MISMATCH: &str = "DATABASE_PRINCIPAL_HOST_MISMATCH";
pub const DATABASE_PRINCIPAL_LEGACY_IN_USE: &str = "DATABASE_PRINCIPAL_LEGACY_IN_USE";
pub const MAX_DATABASE_MATERIAL_BYTES: usize = 16 * 1024;
const MAX_HOST_BYTES: usize = 253;
const MAX_NAME_BYTES: usize = 128;
const MAX_PASSWORD_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatabasePrincipalStep {
    Create,
    Deliver,
    Revoke,
}

impl DatabasePrincipalStep {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "create" => Some(Self::Create),
            "deliver" => Some(Self::Deliver),
            "revoke" => Some(Self::Revoke),
            _ => None,
        }
    }
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Deliver => "deliver",
            Self::Revoke => "revoke",
        }
    }
}

pub const MODULE_ADAPTERS: &[(&str, &str, &str, &str)] = &[
    (
        "api",
        "/opt/mnscloud/mnscloud-api",
        "scripts/apply-database-credential.py",
        "/etc/mnscloud/api.env",
    ),
    (
        "workers",
        "/opt/mnscloud/mnscloud-workers",
        "scripts/apply-database-credential.py",
        "/etc/mnscloud/workers.env",
    ),
    (
        "asterisk-realtime",
        "/opt/mnscloud/mnscloud-asterisk",
        "scripts/apply-database-credential.py",
        "/etc/mnscloud/pabx/db.conf",
    ),
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PrincipalHelperRequest {
    pub job_uuid: String,
    pub step: DatabasePrincipalStep,
    pub material: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuthenticationHelperRequest {
    pub job_uuid: String,
    pub material: Value,
}

pub fn valid_uuid(value: &str) -> bool {
    let canonical = value.len() == 36
        && value.as_bytes().iter().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                *byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        });
    let compact = value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit());
    (canonical || compact) && uuid::Uuid::parse_str(value).is_ok()
}

pub fn parse_principal_job(
    job_uuid: &str,
    payload: &Value,
) -> Result<(String, DatabasePrincipalStep), &'static str> {
    let lease = payload
        .get("leaseUUID")
        .and_then(Value::as_str)
        .ok_or("Invalid principal job")?;
    let step = payload
        .get("step")
        .and_then(Value::as_str)
        .and_then(DatabasePrincipalStep::parse)
        .ok_or("Invalid principal step")?;
    if !valid_uuid(job_uuid) || !valid_uuid(lease) {
        return Err("Invalid principal job");
    }
    Ok((lease.to_owned(), step))
}

#[derive(Debug, Deserialize)]
// API material is built from procedure rows; unknown fields are ignored, never forwarded.
#[serde(rename_all = "camelCase")]
struct PrincipalMaterial {
    #[serde(rename = "principalUUID")]
    principal_uuid: String,
    step: DatabasePrincipalStep,
    profile: String,
    username: String,
    password: Option<String>,
    host: String,
    database_name: String,
    database_host: String,
    database_port: Option<u16>,
    db_release_tag: Option<String>,
    schema_sha256: Option<String>,
}

#[derive(Debug, Deserialize)]
// The API spreads the procedure row (`...row`); unknown fields are tolerated like Deno.
#[serde(rename_all = "camelCase")]
struct AuthenticationMaterial {
    #[serde(rename = "installationUUID")]
    installation_uuid: String,
    #[serde(rename = "serverUUID")]
    server_uuid: String,
    #[serde(rename = "principalUUID")]
    principal_uuid: String,
    username: String,
    password: String,
    host: String,
    database_name: String,
    action: String,
    database_host: Option<String>,
    database_port: Option<u16>,
    #[serde(rename = "actorUUID")]
    actor_uuid: Option<String>,
    retired_principals: Option<Vec<RetiredPrincipal>>,
    db_release_tag: String,
    schema_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RetiredPrincipal {
    #[serde(rename = "serverUUID")]
    server_uuid: String,
    #[serde(rename = "principalUUID")]
    principal_uuid: String,
    username: String,
    host: String,
    database_name: String,
}

pub fn valid_release_tag(value: &str) -> bool {
    let mut parts = value.strip_prefix('v').unwrap_or("").split('.');
    let valid = parts.clone().count() == 3
        && parts.all(|part| {
            !part.is_empty() && part.len() <= 16 && part.bytes().all(|b| b.is_ascii_digit())
        });
    valid && value.len() <= 50
}

pub fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_NAME_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

fn valid_host(value: &str) -> bool {
    if value.is_empty()
        || value.len() > MAX_HOST_BYTES
        || value
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'/' || b == b'\\')
    {
        return false;
    }
    value.parse::<IpAddr>().is_ok()
        || value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-:%[]".contains(&byte))
}

fn valid_common_fields(username: &str, database_name: &str, database_host: &str) -> bool {
    valid_name(username) && valid_name(database_name) && valid_host(database_host)
}

fn valid_auth_username(value: &str) -> bool {
    value.len() == 29
        && value.starts_with("auth_")
        && value[5..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_database_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

pub fn validate_material(
    material: &Value,
    step: DatabasePrincipalStep,
) -> Result<(), &'static str> {
    if serde_json::to_vec(material).is_ok_and(|bytes| bytes.len() > MAX_DATABASE_MATERIAL_BYTES) {
        return Err("Invalid principal material");
    }
    let parsed: PrincipalMaterial =
        serde_json::from_value(material.clone()).map_err(|_| "Invalid principal material")?;
    if parsed.step != step
        || !valid_uuid(&parsed.principal_uuid)
        || !matches!(
            parsed.profile.as_str(),
            "api" | "workers" | "asterisk-realtime" | "legacy"
        )
        || !valid_common_fields(
            &parsed.username,
            &parsed.database_name,
            &parsed.database_host,
        )
        || !(valid_host(&parsed.host) || (parsed.profile == "legacy" && parsed.host == "*"))
        || parsed.database_port.is_some_and(|port| port == 0)
        || parsed
            .password
            .as_deref()
            .is_some_and(|password| password.len() > MAX_PASSWORD_BYTES)
        || (matches!(step, DatabasePrincipalStep::Deliver)
            && (parsed.database_port.is_none()
                || parsed
                    .password
                    .as_deref()
                    .is_none_or(|password| password.is_empty())))
        || (matches!(step, DatabasePrincipalStep::Create)
            && parsed
                .password
                .as_deref()
                .is_none_or(|password| password.is_empty()))
        || (matches!(
            step,
            DatabasePrincipalStep::Create | DatabasePrincipalStep::Revoke
        ) && !(parsed
            .db_release_tag
            .as_deref()
            .is_some_and(valid_release_tag)
            && parsed.schema_sha256.as_deref().is_some_and(valid_digest)))
        || (step == DatabasePrincipalStep::Revoke && parsed.password.is_some())
    {
        return Err("Invalid principal material");
    }
    Ok(())
}

pub fn validate_authentication_material(material: &Value) -> Result<(), &'static str> {
    if serde_json::to_vec(material).is_ok_and(|bytes| bytes.len() > MAX_DATABASE_MATERIAL_BYTES) {
        return Err("Invalid authentication material");
    }
    let parsed: AuthenticationMaterial =
        serde_json::from_value(material.clone()).map_err(|_| "Invalid authentication material")?;
    let host = parsed.host.parse::<IpAddr>().ok();
    let valid_auth_password = parsed.password.len() == 64
        && parsed
            .password
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    let auth_username_valid = valid_auth_username(&parsed.username);
    let valid_database = valid_database_name(&parsed.database_name);
    let valid_host_address = host.is_some_and(|address| {
        !address.is_unspecified() && !address.is_loopback() && !address.is_multicast()
    });
    let valid_database_host = parsed
        .database_host
        .as_deref()
        .map(valid_host)
        .unwrap_or(true);
    if !valid_uuid(&parsed.installation_uuid)
        || !valid_uuid(&parsed.server_uuid)
        || !valid_uuid(&parsed.principal_uuid)
        || !auth_username_valid
        || !valid_auth_password
        || !valid_host_address
        || !valid_database
        || !matches!(
            parsed.action.as_str(),
            "install" | "rotate" | "uninstall" | "retire"
        )
        || !valid_database_host
        || parsed.database_port == Some(0)
        || parsed
            .actor_uuid
            .as_deref()
            .is_some_and(|value| !valid_uuid(value))
        || parsed.retired_principals.as_ref().is_some_and(|items| {
            items.len() > 100
                || items.iter().any(|item| {
                    !valid_uuid(&item.server_uuid)
                        || !valid_uuid(&item.principal_uuid)
                        || !valid_auth_username(item.username.as_str())
                        || item.host.parse::<IpAddr>().is_err()
                        || !valid_database_name(item.database_name.as_str())
                })
        })
        || !valid_release_tag(&parsed.db_release_tag)
        || !valid_digest(&parsed.schema_sha256)
    {
        return Err("Invalid authentication material");
    }
    Ok(())
}

pub fn database_adapter_input(material: &Value, step: DatabasePrincipalStep) -> Value {
    let mut out = Map::new();
    for key in [
        "principalUUID",
        "profile",
        "username",
        "host",
        "databaseName",
        "databaseHost",
    ] {
        if let Some(v) = material.get(key) {
            out.insert(key.into(), v.clone());
        }
    }
    out.insert("step".into(), Value::String(step.as_str().into()));
    if step == DatabasePrincipalStep::Create {
        if let Some(v) = material.get("password") {
            out.insert("password".into(), v.clone());
        }
    }
    Value::Object(out)
}

pub fn module_adapter_input(material: &Value) -> Value {
    let mut out = Map::new();
    for key in [
        "username",
        "password",
        "databaseHost",
        "databasePort",
        "databaseName",
    ] {
        if let Some(v) = material.get(key) {
            out.insert(key.into(), v.clone());
        }
    }
    Value::Object(out)
}

pub fn forwarded_error_code(step: DatabasePrincipalStep, code: Option<&str>) -> &'static str {
    const CODES: &[&str] = &[
        DATABASE_PRINCIPAL_HOST_MISMATCH,
        DATABASE_PRINCIPAL_LEGACY_IN_USE,
        "MODULE_DATABASE_CREDENTIAL_INVALID",
        "MODULE_DATABASE_CREDENTIAL_UNHEALTHY",
        "MODULE_DATABASE_ENDPOINT_MISMATCH",
        "MODULE_DATABASE_ENV_UNSAFE",
        "MODULE_DATABASE_ENV_UNSUPPORTED",
        "MODULE_DATABASE_RESTART_FAILED",
    ];
    code.and_then(|value| CODES.iter().copied().find(|known| *known == value))
        .unwrap_or(match step {
            DatabasePrincipalStep::Deliver => "MODULE_DATABASE_CREDENTIAL_FAILED",
            _ => "DATABASE_PRINCIPAL_PROVISION_FAILED",
        })
}

pub fn authentication_error_code(code: Option<&str>) -> &'static str {
    if code == Some("AUTHENTICATION_DATABASE_HOST_MISMATCH") {
        "AUTHENTICATION_DATABASE_HOST_MISMATCH"
    } else {
        "AUTHENTICATION_DATABASE_PROVISION_FAILED"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn material() -> Value {
        serde_json::json!({"principalUUID":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","profile":"workers","username":"Qx7Lm2Pa9Rt4Kc8Z","password":"secret","host":"10.20.0.8","databaseName":"clouddb","databaseHost":"10.20.0.2","databasePort":3306,"dbReleaseTag":"v0.1.480","schemaSha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
    }
    #[test]
    fn principal_jobs_carry_a_lease_and_known_step() {
        let p = serde_json::json!({"leaseUUID":"11111111-2222-3333-4444-555555555555","step":"deliver"});
        assert_eq!(
            parse_principal_job("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", &p)
                .unwrap()
                .1,
            DatabasePrincipalStep::Deliver
        );
        assert!(parse_principal_job("x", &p).is_err());
        assert!(valid_uuid("aaaaaaaabbbbccccddddeeeeeeeeeeee"));
        assert!(!valid_uuid("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeee"));
    }
    #[test]
    fn material_validation_is_strict_and_bounded() {
        let mut value = material();
        value["step"] = "create".into();
        assert!(validate_material(&value, DatabasePrincipalStep::Create).is_ok());
        // API rows may carry extra columns: ignored, never forwarded to the adapter.
        value["unexpected"] = true.into();
        assert!(validate_material(&value, DatabasePrincipalStep::Create).is_ok());
        assert!(
            database_adapter_input(&value, DatabasePrincipalStep::Create)
                .get("unexpected")
                .is_none()
        );
        let mut deliver = material();
        deliver["step"] = "deliver".into();
        deliver.as_object_mut().unwrap().remove("dbReleaseTag");
        deliver.as_object_mut().unwrap().remove("schemaSha256");
        assert!(validate_material(&deliver, DatabasePrincipalStep::Deliver).is_ok());
        let mut revoke = material();
        revoke["step"] = "revoke".into();
        revoke.as_object_mut().unwrap().remove("password");
        assert!(validate_material(&revoke, DatabasePrincipalStep::Revoke).is_ok());
        revoke.as_object_mut().unwrap().remove("schemaSha256");
        assert!(validate_material(&revoke, DatabasePrincipalStep::Revoke).is_err());
        let mut oversized = material();
        oversized["password"] = "x".repeat(MAX_PASSWORD_BYTES + 1).into();
        assert!(validate_material(&oversized, DatabasePrincipalStep::Create).is_err());
        let mut bad_port = material();
        bad_port["databasePort"] = 0.into();
        assert!(validate_material(&bad_port, DatabasePrincipalStep::Create).is_err());
    }
    #[test]
    fn authentication_material_has_the_same_release_and_endpoint_guards() {
        let value = serde_json::json!({
            "installationUUID":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "serverUUID":"11111111-2222-3333-4444-555555555555",
            "principalUUID":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "username":"auth_0123456789abcdef01234567",
            "password":"a".repeat(64), "host":"10.20.0.8",
            "databaseName":"clouddb", "action":"install",
            "dbReleaseTag":"v0.1.480", "schemaSha256":"a".repeat(64)
        });
        assert!(validate_authentication_material(&value).is_ok());
        let value_clone = value.clone();
        let mut bad = value;
        bad["dbReleaseTag"] = "v0.1".into();
        assert!(validate_authentication_material(&bad).is_err());
        let mut extra = value_clone;
        extra["actorUUID"] = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into();
        extra["databasePort"] = 3306.into();
        extra["profileRevision"] = 7.into();
        assert!(validate_authentication_material(&extra).is_ok());
    }
    #[test]
    fn only_fixed_adapter_codes_are_forwarded() {
        assert_eq!(
            forwarded_error_code(
                DatabasePrincipalStep::Deliver,
                Some("MODULE_DATABASE_ENDPOINT_MISMATCH")
            ),
            "MODULE_DATABASE_ENDPOINT_MISMATCH"
        );
        assert_eq!(
            forwarded_error_code(DatabasePrincipalStep::Deliver, Some("Access denied")),
            "MODULE_DATABASE_CREDENTIAL_FAILED"
        );
    }
    #[test]
    fn adapters_receive_only_fields_they_read() {
        let m = material();
        assert!(database_adapter_input(&m, DatabasePrincipalStep::Revoke)
            .get("password")
            .is_none());
        assert_eq!(module_adapter_input(&m).as_object().unwrap().len(), 5);
    }
    #[test]
    fn legacy_revoke_is_minimal_and_errors_are_secret_free() {
        let mut m = material();
        m["profile"] = "legacy".into();
        m["host"] = "*".into();
        let input = database_adapter_input(&m, DatabasePrincipalStep::Revoke);
        assert_eq!(input["profile"], "legacy");
        assert!(input.get("password").is_none());
        let output = forwarded_error_code(DatabasePrincipalStep::Revoke, Some("secret"));
        assert!(!output.contains("secret"));
    }
}
