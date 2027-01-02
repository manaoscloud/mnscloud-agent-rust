//! Pure nginx edge parsing, validation, rendering, and configuration merging.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub mod render;

pub use render::{
    nginx_edge_defines_api_zone, render_domain, render_webapps_locations, render_website_edge,
    security_headers, site_csp_map, site_csp_variable,
};

pub const NGINX_EDGE_CAPABILITY: &str = "nginx-edge.manage";
pub const NGINX_EDGE_JOB_TYPE: &str = "nginx.edge";
pub const NGINX_EDGE_COMMAND_NOT_IMPLEMENTED: &str = "NGINX_EDGE_COMMAND_NOT_IMPLEMENTED";
pub const NGINX_EDGE_COMMAND_FAILED: &str = "NGINX_EDGE_COMMAND_FAILED";
pub const THEME_DOMAIN_RENDER_FAILED: &str = "THEME_DOMAIN_RENDER_FAILED";
pub const NGINX_EDGE_RENDER_REVISION: &str = "2026-12-31-ecommerce-storefront-catalog";
pub const NGINX_EDGE_CONFIG_DIR: &str = "/etc/nginx/mnscloud/theme-domains";
pub const NGINX_EDGE_WEBSITE_DIR: &str = "/etc/nginx/mnscloud/website";
pub const NGINX_EDGE_ACME_ROOT: &str = "/var/www/certbot";
pub const NGINX_EDGE_SSL_LIVE_DIR: &str = "/etc/letsencrypt/live";
pub const NGINX_EDGE_SSL_ARCHIVE_DIR: &str = "/etc/letsencrypt/archive";
pub const NGINX_EDGE_SSL_RENEWAL_DIR: &str = "/etc/letsencrypt/renewal";
pub const NGINX_PATH: &str = "/usr/sbin/nginx";
pub const DEFAULT_WEBAPPS_PATHS: &str =
    "/phoneweb/,/pulse/,/customer-portal/,/pos/,/conversations-app/";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NginxEdgeConfig {
    pub config_dir: String,
    pub website_dir: String,
    pub acme_root: String,
    pub ssl_live_dir: String,
    pub ssl_archive_dir: String,
    pub ssl_renewal_dir: String,
    pub app_upstream: String,
    pub api_upstream: String,
    pub webapps_enabled: bool,
    pub webapps_upstream: String,
    pub webapps_paths: Vec<String>,
    pub softphone_paths: Vec<String>,
    pub scanner_paths: Vec<String>,
    pub timeclock_paths: Vec<String>,
    pub field_paths: Vec<String>,
    pub capabilities: BTreeMap<String, bool>,
}

impl Default for NginxEdgeConfig {
    fn default() -> Self {
        Self {
            config_dir: NGINX_EDGE_CONFIG_DIR.into(),
            website_dir: NGINX_EDGE_WEBSITE_DIR.into(),
            acme_root: NGINX_EDGE_ACME_ROOT.into(),
            ssl_live_dir: NGINX_EDGE_SSL_LIVE_DIR.into(),
            ssl_archive_dir: NGINX_EDGE_SSL_ARCHIVE_DIR.into(),
            ssl_renewal_dir: NGINX_EDGE_SSL_RENEWAL_DIR.into(),
            app_upstream: "$app_upstream".into(),
            api_upstream: "$api_upstream".into(),
            webapps_enabled: false,
            webapps_upstream: "$webapps_upstream".into(),
            webapps_paths: DEFAULT_WEBAPPS_PATHS
                .split(',')
                .map(str::to_owned)
                .collect(),
            softphone_paths: vec!["/phoneweb/".into(), "/conversations-app/".into()],
            scanner_paths: vec!["/pos/".into()],
            timeclock_paths: vec!["/pulse/".into()],
            field_paths: vec!["/infragis-mobile/".into()],
            capabilities: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootMode {
    App,
    Site,
    Website,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NginxEdgeRequest {
    pub command: String,
    pub domain: Option<String>,
    pub domains: Option<serde_json::Value>,
    pub root_domains: Option<serde_json::Value>,
}

pub fn payload_string(payload: &serde_json::Value, key: &str, fallback: &str) -> String {
    payload
        .get(key)
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .unwrap_or(fallback)
        .into()
}

pub fn normalize_domain(value: &str) -> String {
    value
        .trim()
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .into()
}

pub fn validate_domain(value: &str) -> Result<String, String> {
    let domain = normalize_domain(value);
    let valid = domain.len() <= 253
        && !domain.is_empty()
        && domain.split('.').count() >= 2
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && domain
            .split('.')
            .next_back()
            .is_some_and(|label| label.len() >= 2 && label.bytes().all(|b| b.is_ascii_lowercase()));
    valid.then_some(domain.clone()).ok_or_else(|| {
        format!(
            "Invalid domain: {}",
            if domain.is_empty() { "empty" } else { &domain }
        )
    })
}

pub fn normalize_location_path(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let path = format!(
        "{}{}",
        if trimmed.starts_with('/') { "" } else { "/" },
        trimmed
    );
    let normalized = if path.ends_with('/') {
        path
    } else {
        format!("{path}/")
    };
    let valid = normalized.starts_with('/')
        && normalized.ends_with('/')
        && !normalized.contains("//")
        && normalized[1..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~!$&'()*+,;=:@/-".contains(&b));
    valid
        .then_some(normalized)
        .ok_or_else(|| format!("Invalid nginx location path: {trimmed}"))
}

pub fn normalize_domains(values: &[String], limit: usize) -> Result<Vec<String>, String> {
    if values.len() > limit {
        return Err(format!("Website site domains are limited to {limit}"));
    }
    values
        .iter()
        .map(|value| validate_domain(value))
        .collect::<Result<BTreeSet<_>, _>>()
        .map(|values| values.into_iter().collect())
}

pub fn parse_website_domains(value: Option<&serde_json::Value>) -> Result<Vec<String>, String> {
    let Some(value) = value else {
        return Err("Website site domains must be a list".into());
    };
    let Some(values) = value.as_array() else {
        return Err("Website site domains must be a list".into());
    };
    if values.len() > 5_000 {
        return Err("Website site domains are limited to 5000".into());
    }
    let mut domains = BTreeSet::new();
    for value in values {
        let raw = value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned);
        let domain = raw
            .trim()
            .to_ascii_lowercase()
            .trim_end_matches('.')
            .to_owned();
        let valid = domain.len() <= 253
            && domain.split('.').count() >= 2
            && domain.split('.').all(|label| {
                !label.is_empty() && label.len() <= 63 && {
                    let bytes = label.as_bytes();
                    bytes
                        .first()
                        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                        && bytes
                            .last()
                            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                        && bytes
                            .iter()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
                }
            });
        if !valid {
            return Err(format!("Invalid website site domain: {raw}"));
        }
        domains.insert(domain);
    }
    Ok(domains.into_iter().collect())
}

pub fn parse_website_root_domains(
    value: Option<&serde_json::Value>,
) -> Result<Vec<String>, String> {
    value.map_or(Ok(Vec::new()), |value| parse_website_domains(Some(value)))
}

pub fn parse_website_domains_state(text: Option<&str>) -> (Vec<String>, Vec<String>) {
    (
        parse_website_site_domains_state(text),
        parse_website_root_domains_state(text),
    )
}

pub fn parse_website_site_domains_state(text: Option<&str>) -> Vec<String> {
    let value = match text {
        Some(text) => match serde_json::from_str::<serde_json::Value>(text) {
            Ok(value) => value,
            Err(_) => return Vec::new(),
        },
        None => return Vec::new(),
    };
    let values = if value.is_array() {
        Some(&value)
    } else {
        value.get("domains")
    };
    parse_website_domains(values).unwrap_or_default()
}

pub fn parse_website_root_domains_state(text: Option<&str>) -> Vec<String> {
    let value = match text {
        Some(text) => match serde_json::from_str::<serde_json::Value>(text) {
            Ok(value) => value,
            Err(_) => return Vec::new(),
        },
        None => return Vec::new(),
    };
    if value.is_array() {
        return Vec::new();
    }
    parse_website_root_domains(value.get("rootDomains")).unwrap_or_default()
}

pub fn parse_key_value_env(input: &str) -> BTreeMap<String, String> {
    input
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let line = line.strip_prefix("export ").unwrap_or(line).trim();
            let (key, value) = line.split_once('=')?;
            let key = key.trim();
            if key.is_empty() {
                return None;
            }
            let value = value.trim();
            let value = if (value.starts_with('"') && value.ends_with('"'))
                || (value.starts_with('\'') && value.ends_with('\''))
            {
                &value[1..value.len() - 1]
            } else {
                value
            };
            Some((key.to_owned(), value.to_owned()))
        })
        .collect()
}

pub fn has_certificate(live_dir: &str, name: &str) -> bool {
    let dir = std::path::Path::new(live_dir).join(name);
    std::fs::metadata(dir.join("fullchain.pem"))
        .map(|m| m.is_file())
        .unwrap_or(false)
        && std::fs::metadata(dir.join("privkey.pem"))
            .map(|m| m.is_file())
            .unwrap_or(false)
}

pub fn root_mode(domain: &str, site: &BTreeSet<String>, root: &BTreeSet<String>) -> RootMode {
    if site.contains(domain) {
        RootMode::Site
    } else if root.contains(domain) {
        RootMode::Website
    } else {
        RootMode::App
    }
}

pub fn config_path(config: &NginxEdgeConfig, domain: &str) -> String {
    let filename: String = domain
        .chars()
        .map(|character| {
            if character.is_ascii_lowercase()
                || character.is_ascii_digit()
                || matches!(character, '.' | '_' | '-')
            {
                character
            } else {
                '_'
            }
        })
        .collect();
    format!(
        "{}/{}.conf",
        config.config_dir.trim_end_matches('/'),
        filename
    )
}

fn truthy(value: Option<&str>, fallback: bool) -> bool {
    match value
        .map(|value| value.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("1" | "true" | "yes" | "y" | "on") => true,
        Some("0" | "false" | "no" | "n" | "off") => false,
        _ => fallback,
    }
}

fn list(value: Option<&str>) -> Vec<String> {
    value
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect()
}

fn normalized_list(value: Option<&str>) -> Vec<String> {
    list(value)
        .into_iter()
        .filter_map(|value| normalize_location_path(&value).ok())
        .collect()
}

pub fn merge_webapps(
    config: &mut NginxEdgeConfig,
    ini: &BTreeMap<String, String>,
    env: &BTreeMap<String, String>,
) {
    let upstream = ini
        .get("webapps_upstream")
        .or_else(|| env.get("MNSCLOUD_WEBAPPS_UPSTREAM"))
        .cloned();
    if env.contains_key("MNSCLOUD_ENABLE_WEBAPPS_PROXY") {
        config.webapps_enabled = truthy(
            env.get("MNSCLOUD_ENABLE_WEBAPPS_PROXY").map(String::as_str),
            false,
        );
        config.webapps_upstream = env
            .get("MNSCLOUD_WEBAPPS_UPSTREAM")
            .cloned()
            .or(upstream)
            .unwrap_or_else(|| "$webapps_upstream".into());
        config.webapps_paths = [
            "MNSCLOUD_PHONEWEB_PATH",
            "MNSCLOUD_PULSE_PATH",
            "MNSCLOUD_CUSTOMER_PORTAL_PATH",
            "MNSCLOUD_POS_PATH",
            "MNSCLOUD_CONVERSATIONS_APP_PATH",
            "MNSCLOUD_INFRAGIS_PATH",
            "MNSCLOUD_WEBAPPS_PATHS",
        ]
        .into_iter()
        .flat_map(|key| list(env.get(key).map(String::as_str)))
        .collect();
    } else {
        config.webapps_enabled = truthy(ini.get("webapps_enabled").map(String::as_str), false);
        config.webapps_upstream = upstream.unwrap_or_else(|| "$webapps_upstream".into());
        config
            .webapps_paths
            .extend(list(ini.get("webapps_paths").map(String::as_str)));
    }
    config.webapps_paths = config
        .webapps_paths
        .iter()
        .filter_map(|value| normalize_location_path(value).ok())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    config.softphone_paths = normalized_list(env.get("MNSCLOUD_PHONEWEB_PATH").map(String::as_str));
    if config.softphone_paths.is_empty() {
        config.softphone_paths = vec!["/phoneweb/".into()];
    }
    config.softphone_paths.extend(normalized_list(
        env.get("MNSCLOUD_CONVERSATIONS_APP_PATH")
            .map(String::as_str),
    ));
    if config.softphone_paths.len() == 1 {
        config.softphone_paths.push("/conversations-app/".into());
    }
    config.scanner_paths = normalized_list(env.get("MNSCLOUD_POS_PATH").map(String::as_str));
    if config.scanner_paths.is_empty() {
        config.scanner_paths.push("/pos/".into());
    }
    config.timeclock_paths = normalized_list(env.get("MNSCLOUD_PULSE_PATH").map(String::as_str));
    if config.timeclock_paths.is_empty() {
        config.timeclock_paths.push("/pulse/".into());
    }
    config.field_paths = normalized_list(env.get("MNSCLOUD_INFRAGIS_PATH").map(String::as_str));
    if config.field_paths.is_empty() {
        config.field_paths.push("/infragis-mobile/".into());
    }
}

pub fn website_base(value: &str) -> Result<String, String> {
    validate_domain(value)
}

pub fn wildcard_cert_name(base: &str) -> Result<String, String> {
    Ok(format!("wildcard.{}", website_base(base)?))
}

pub fn website_config_file(dir: &str, base: &str) -> Result<String, String> {
    Ok(format!(
        "{}/{}.conf",
        dir.trim_end_matches('/'),
        website_base(base)?
    ))
}

pub fn site_domains_file(dir: &str) -> String {
    format!("{}/site-domains.json", dir.trim_end_matches('/'))
}

/// The Rust Agent configuration file; its `[nginx.edge]` section carries the Deno keys.
pub const AGENT_CONFIG_PATH: &str = "/etc/mnscloud/agent-rust/agent.conf";

/// Keys (lower case) and values of one `[section]` of an ini file, quotes trimmed.
pub fn ini_section(input: &str, wanted: &str) -> BTreeMap<String, String> {
    let mut section = String::new();
    let mut values = BTreeMap::new();
    for line in input.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        if section != wanted {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            values.insert(
                key.trim().to_ascii_lowercase(),
                value.trim().trim_matches('"').to_owned(),
            );
        }
    }
    values
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guards_match_deno() {
        assert_eq!(
            validate_domain(" WWW.Example.COM. ").unwrap(),
            "www.example.com"
        );
        assert!(validate_domain("localhost").is_err());
        assert_eq!(normalize_location_path("pos").unwrap(), "/pos/");
        assert!(normalize_location_path("//pos").is_err());
    }

    #[test]
    fn website_domains_match_deno_validation_and_sorting() {
        let input = serde_json::json!([" B.Example.COM. ", "a.example.com", "b.example.com"]);
        assert_eq!(
            parse_website_domains(Some(&input)).unwrap(),
            vec!["a.example.com", "b.example.com"]
        );
        assert_eq!(
            parse_website_domains(None).unwrap_err(),
            "Website site domains must be a list"
        );
        assert_eq!(
            parse_website_domains(Some(&serde_json::json!(["bad_domain.com"]))).unwrap_err(),
            "Invalid website site domain: bad_domain.com"
        );
    }

    #[test]
    fn website_state_supports_legacy_and_damaged_json() {
        assert_eq!(
            parse_website_domains_state(Some("[\"a.example.com\"]")),
            (vec!["a.example.com".into()], Vec::new())
        );
        assert_eq!(
            parse_website_domains_state(Some("{")),
            (Vec::new(), Vec::new())
        );
    }

    #[test]
    fn website_state_discards_a_whole_invalid_list() {
        assert_eq!(
            parse_website_site_domains_state(Some(
                r#"{"domains":["good.example.com","not a domain"]}"#,
            )),
            Vec::<String>::new()
        );
        assert_eq!(
            parse_website_root_domains_state(Some(
                r#"{"domains":["good.example.com"],"rootDomains":"wrong"}"#,
            )),
            Vec::<String>::new()
        );
    }

    #[cfg(unix)]
    #[test]
    fn certificate_check_follows_live_pem_symlinks() {
        let temp = tempfile::tempdir().unwrap();
        let live = temp.path().join("live/example.com");
        let archive = temp.path().join("archive");
        std::fs::create_dir_all(&live).unwrap();
        std::fs::create_dir_all(&archive).unwrap();
        std::fs::write(archive.join("fullchain.pem"), b"chain").unwrap();
        std::fs::write(archive.join("privkey.pem"), b"key").unwrap();
        std::os::unix::fs::symlink(archive.join("fullchain.pem"), live.join("fullchain.pem"))
            .unwrap();
        std::os::unix::fs::symlink(archive.join("privkey.pem"), live.join("privkey.pem")).unwrap();
        assert!(has_certificate(
            &temp.path().join("live").to_string_lossy(),
            "example.com"
        ));
    }

    #[test]
    fn env_parser_keeps_equals_and_quotes() {
        let values = parse_key_value_env("# c\nexport KEY='a=b'\nOTHER=two\n");
        assert_eq!(values.get("KEY").map(String::as_str), Some("a=b"));
        assert_eq!(values.get("OTHER").map(String::as_str), Some("two"));
    }

    #[test]
    fn ini_section_reads_only_the_wanted_section() {
        let values = ini_section(
            "test_command=bad\n[nginx.edge]\n# c\nconfig_dir = \"/srv/nginx\"\ntest_command=nginx -t\n[other]\nreload_command=x\n",
            "nginx.edge",
        );
        assert_eq!(
            values.get("config_dir").map(String::as_str),
            Some("/srv/nginx")
        );
        assert_eq!(
            values.get("test_command").map(String::as_str),
            Some("nginx -t")
        );
        assert!(!values.contains_key("reload_command"));
    }
}
