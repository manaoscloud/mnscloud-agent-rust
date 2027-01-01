//! R5.4b database principal contracts shared by the Agent and root helper.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const DATABASE_PRINCIPAL_JOB_TYPE: &str = "database.principal";
pub const DATABASE_PRINCIPAL_CAPABILITY: &str = "mnscloud.database.principal.v1";
pub const MODULE_DATABASE_CREDENTIAL_CAPABILITY: &str = "mnscloud.module.database.credential.v1";
pub const AUTHENTICATION_DATABASE_JOB_TYPE: &str = "authentication.database.principal";
pub const AUTHENTICATION_DATABASE_CAPABILITY: &str =
    "mnscloud.database.authentication.principal.v1";
pub const DATABASE_PRINCIPAL_HOST_MISMATCH: &str = "DATABASE_PRINCIPAL_HOST_MISMATCH";
pub const DATABASE_PRINCIPAL_LEGACY_IN_USE: &str = "DATABASE_PRINCIPAL_LEGACY_IN_USE";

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
    uuid::Uuid::parse_str(value).is_ok_and(|u| u.to_string().eq_ignore_ascii_case(value))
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

fn field<'a>(material: &'a Value, key: &str) -> Result<&'a Value, &'static str> {
    material.get(key).ok_or("Invalid principal material")
}
fn text<'a>(material: &'a Value, key: &str) -> Result<&'a str, &'static str> {
    field(material, key)?
        .as_str()
        .ok_or("Invalid principal material")
}

pub fn validate_material(
    material: &Value,
    step: DatabasePrincipalStep,
) -> Result<(), &'static str> {
    if !material.is_object() {
        return Err("Invalid principal material");
    }
    if !valid_uuid(text(material, "principalUUID")?) {
        return Err("Invalid principal material");
    }
    if !matches!(
        text(material, "profile")?,
        "api" | "workers" | "asterisk-realtime" | "legacy"
    ) {
        return Err("Invalid principal material");
    }
    for key in ["username", "host", "databaseName", "databaseHost"] {
        if text(material, key)?.is_empty() {
            return Err("Invalid principal material");
        }
    }
    if text(material, "databaseName")?.len() > 128 || text(material, "username")?.len() > 128 {
        return Err("Invalid principal material");
    }
    if step == DatabasePrincipalStep::Create && text(material, "password")?.is_empty() {
        return Err("Invalid principal material");
    }
    if step == DatabasePrincipalStep::Deliver {
        if text(material, "password")?.is_empty()
            || field(material, "databasePort")?.as_u64().is_none()
        {
            return Err("Invalid principal material");
        }
    } else {
        let release = text(material, "dbReleaseTag")?;
        if !release.starts_with('v')
            || release[1..].split('.').count() != 3
            || !release[1..]
                .split('.')
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err("Invalid principal material");
        }
        let digest = text(material, "schemaSha256")?;
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Invalid principal material");
        }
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
