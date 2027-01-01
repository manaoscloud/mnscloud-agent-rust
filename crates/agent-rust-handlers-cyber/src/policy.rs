use serde_json::{json, Value};
use std::collections::HashSet;

pub const WHITELIST_PATH: &str = "/etc/crowdsec/parsers/s02-enrich/mnscloud-whitelist.yaml";
pub const PROFILE_PATH: &str = "/etc/crowdsec/profiles.yaml.local";
pub const STRICT_PATH: &str = "/etc/crowdsec/scenarios/mnscloud-profile.yaml";
pub const SIP_PATH: &str = "/etc/crowdsec/parsers/s01-parse/mnscloud-sip-edge.yaml";
pub const ACQUISITION_PATH: &str = "/etc/crowdsec/acquis.d/mnscloud-profile.yaml";
pub const LIST_REASON: &str = "mnscloud-list";
pub const DEFAULT_DURATION: &str = "8760h";

pub type BlocklistAdds = Vec<(String, bool, String)>;
pub type BlocklistDeletes = Vec<(u64, String)>;
pub type BlocklistPlan = (BlocklistAdds, BlocklistDeletes, Vec<String>, Vec<String>);

pub fn level(value: Option<&Value>) -> &'static str {
    match value
        .and_then(Value::as_str)
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("basic") => "basic",
        Some("strict") => "strict",
        Some("custom") => "custom",
        _ => "balanced",
    }
}

pub fn mode(value: Option<&Value>, enabled: bool) -> &'static str {
    if !enabled {
        return "monitor";
    }
    if value
        .and_then(Value::as_str)
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("enforce"))
    {
        "enforce"
    } else {
        "monitor"
    }
}

pub fn duration(value: Option<&Value>) -> String {
    let Some(value) = value.and_then(Value::as_str).map(str::trim) else {
        return "4h".into();
    };
    let suffix = value.chars().last();
    let digits = value.strip_suffix(suffix.unwrap_or('\0')).unwrap_or("");
    if value.len() <= 16
        && !value.starts_with('0')
        && digits.parse::<u64>().is_ok()
        && matches!(suffix, Some('s' | 'm' | 'h'))
    {
        value.into()
    } else {
        "4h".into()
    }
}

pub fn network(value: &Value) -> Option<(String, bool)> {
    let text = value.as_str()?.trim();
    if text.is_empty()
        || text.len() > 64
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || matches!(byte, b':' | b'.' | b'/'))
    {
        return None;
    }
    let mut parts = text.split('/');
    let address = parts.next()?;
    let prefix = parts.next();
    if parts.next().is_some() {
        return None;
    }
    let v4 = valid_ipv4(address);
    let v6 = !v4
        && address.contains(':')
        && address.matches("::").count() <= 1
        && address.split(':').all(|group| {
            group.is_empty()
                || (group.len() <= 4 && group.bytes().all(|byte| byte.is_ascii_hexdigit()))
        });
    if !v4 && !v6 {
        return None;
    }
    let normalized = address.to_ascii_lowercase();
    match prefix {
        None => Some((normalized, false)),
        Some(prefix) if prefix.bytes().all(|byte| byte.is_ascii_digit()) => {
            let number = prefix.parse::<u16>().ok()?;
            (number <= if v4 { 32 } else { 128 }).then(|| (format!("{normalized}/{number}"), true))
        }
        Some(_) => None,
    }
}

fn valid_ipv4(value: &str) -> bool {
    let parts: Vec<_> = value.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 3
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && part.parse::<u16>().is_ok_and(|number| number <= 255)
                && (part.len() == 1 || !part.starts_with('0'))
        })
}

pub fn whitelist_content(allowlist: &[Value], trusted: &[Value]) -> Option<String> {
    let mut seen = Vec::new();
    for value in allowlist.iter().chain(trusted) {
        if let Some((text, cidr)) = network(value) {
            if !seen.iter().any(|(known, _)| known == &text) {
                seen.push((text, cidr));
            }
        }
    }
    if seen.is_empty() {
        return None;
    }
    let mut out = String::from("# Managed by MNSCloud Agent. Do not edit manually.\nname: mnscloud/whitelist\ndescription: \"MNSCloud Cyber Security allowlist and trusted networks\"\nwhitelist:\n  reason: \"mnscloud allowlist\"\n");
    let ips: Vec<_> = seen
        .iter()
        .filter(|(_, cidr)| !*cidr)
        .map(|(v, _)| v)
        .collect();
    let cidrs: Vec<_> = seen
        .iter()
        .filter(|(_, cidr)| *cidr)
        .map(|(v, _)| v)
        .collect();
    if !ips.is_empty() {
        out.push_str("  ip:\n");
        for ip in ips {
            let quoted = serde_json::to_string(ip).unwrap_or_else(|_| (*ip).to_owned());
            out.push_str(&format!("    - {quoted}\n"));
        }
    }
    if !cidrs.is_empty() {
        out.push_str("  cidr:\n");
        for cidr in cidrs {
            let quoted = serde_json::to_string(cidr).unwrap_or_else(|_| (*cidr).to_owned());
            out.push_str(&format!("    - {quoted}\n"));
        }
    }
    Some(out)
}

fn valid_slug(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

pub fn selected_services(level: &str, services: &[Value]) -> Vec<Value> {
    if level != "basic" {
        return services.to_vec();
    }
    services
        .iter()
        .filter(|service| {
            service
                .get("slug")
                .and_then(Value::as_str)
                .is_some_and(|slug| slug.trim().eq_ignore_ascii_case("ssh"))
        })
        .cloned()
        .collect()
}

pub fn selected_collections(level: &str, values: &[Value]) -> Vec<String> {
    if level == "basic" {
        return vec!["crowdsecurity/linux".into(), "crowdsecurity/sshd".into()];
    }
    let mut seen = HashSet::new();
    values
        .iter()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|v| {
            !v.is_empty()
                && v.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_./:-".contains(c))
        })
        .filter(|v| seen.insert((*v).to_owned()))
        .map(str::to_owned)
        .collect()
}

pub fn policy_services(services: &[Value]) -> Vec<Value> {
    services
        .iter()
        .filter_map(|service| {
            let slug = service.get("slug")?.as_str()?.trim().to_ascii_lowercase();
            if !valid_slug(&slug) {
                return None;
            }
            let name = service
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .unwrap_or(&slug);
            Some(json!({"slug": slug, "name": name}))
        })
        .collect()
}

fn acquisition_type(slug: &str) -> &str {
    match slug {
        "apache" => "apache2",
        "asterisk" => "asterisk",
        "dovecot" => "dovecot",
        "freeswitch" => "freeswitch",
        "mariadb" => "mysql",
        "nginx" => "nginx",
        "kamailio" | "opensips" | "ssh" => "syslog",
        "postfix" => "postfix",
        "postgresql" => "postgresql",
        other => other,
    }
}

pub fn acquisition(services: &[Value]) -> (String, Vec<Value>) {
    let entries: Vec<Value> = services
        .iter()
        .filter_map(|service| {
            let slug = service.get("slug")?.as_str()?.trim();
            let paths = service
                .get("logPaths")?
                .as_array()?
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect::<Vec<_>>();
            if slug.is_empty() || paths.is_empty() {
                return None;
            }
            Some(json!({"slug": slug, "logPaths": paths, "type": acquisition_type(slug)}))
        })
        .collect();
    if entries.is_empty() {
        return ("# Managed by MNSCloud Agent.\n".into(), entries);
    }
    let content = entries
        .iter()
        .map(|entry| {
            let mut text = String::from("filenames:\n");
            for path in entry["logPaths"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                let quoted = serde_json::to_string(path).unwrap_or_else(|_| format!("\"{path}\""));
                text.push_str(&format!("  - {quoted}\n"));
            }
            let kind = entry["type"].as_str().unwrap_or("");
            let quoted = serde_json::to_string(kind).unwrap_or_else(|_| format!("\"{kind}\""));
            text.push_str(&format!("labels:\n  type: {quoted}"));
            text
        })
        .collect::<Vec<_>>()
        .join("\n---\n")
        + "\n";
    (content, entries)
}

pub fn artifacts(
    services: &[Value],
    selected_level: &str,
    selected_mode: &str,
    decision_duration: &str,
    whitelist: Option<String>,
) -> Vec<(String, Option<String>)> {
    let policy = policy_services(services);
    let supported: Vec<_> = policy
        .iter()
        .filter_map(|s| s["slug"].as_str())
        .filter(|s| {
            [
                "asterisk",
                "freeswitch",
                "kamailio",
                "opensips",
                "ssh",
                "nginx",
                "apache",
            ]
            .contains(s)
        })
        .fold(Vec::new(), |mut values, slug| {
            if !values.contains(&slug) {
                values.push(slug);
            }
            values
        });
    let profile = if supported.is_empty() {
        None
    } else {
        let filter = supported
            .iter()
            .map(|s| format!("Alert.GetScenario() contains \"{s}\""))
            .collect::<Vec<_>>()
            .join(" || ");
        let decisions = if selected_mode == "enforce" {
            format!("decisions:\n - type: ban\n   duration: {decision_duration}")
        } else {
            "decisions: []".into()
        };
        let filter =
            format!("Alert.Remediation == true && Alert.GetScope() == \"Ip\" && ({filter})");
        let quoted = serde_json::to_string(&filter).unwrap_or(filter);
        Some(format!("# Managed by MNSCloud Agent. Do not edit manually.\nname: mnscloud_selected_services_remediation\nfilters:\n - {quoted}\n{decisions}\non_success: break\n"))
    };
    let sip = if policy
        .iter()
        .any(|s| matches!(s["slug"].as_str(), Some("kamailio" | "opensips")))
    {
        Some("# Managed by MNSCloud Agent. Do not edit manually.\nname: mnscloud/sip-edge-denied\ndescription: \"Extracts MNSCloud SIP edge denials for CrowdSec scenarios\"\nfilter: \"evt.Line.Raw contains 'MNSCloud SIP edge denied'\"\nonsuccess: next_stage\nnodes:\n  - grok:\n      pattern: '%{GREEDYDATA}MNSCloud SIP edge denied engine=%{WORD:service} source=%{IP:source_ip} username=%{DATA:sip_username} domain=%{DATA:sip_domain} reason=%{WORD:sip_reason}'\nstatics:\n  - meta: log_type\n    value: mnscloud_sip_edge_denied\n  - meta: service\n    expression: evt.Parsed.service\n  - meta: source_ip\n    expression: evt.Parsed.source_ip\n".into())
    } else {
        None
    };
    let strict = if selected_level == "strict"
        && policy.iter().any(|s| {
            matches!(
                s["slug"].as_str(),
                Some("asterisk" | "freeswitch" | "kamailio" | "opensips")
            )
        }) {
        strict_content(&policy)
    } else {
        None
    };
    vec![
        (WHITELIST_PATH.into(), whitelist),
        (PROFILE_PATH.into(), profile),
        (STRICT_PATH.into(), strict),
        (SIP_PATH.into(), sip),
    ]
}

fn strict_content(services: &[Value]) -> Option<String> {
    let slugs: HashSet<_> = services
        .iter()
        .filter_map(|service| service["slug"].as_str())
        .collect();
    let mut documents = Vec::<String>::new();
    if slugs.contains("freeswitch") {
        documents.push("type: leaky\nname: mnscloud/freeswitch-user-enumeration-strict\ndescription: \"MNSCloud strict FreeSWITCH user enumeration detection\"\nfilter: \"evt.Meta.service == 'freeswitch' && evt.Meta.sub_type == 'user_enumeration'\"\nleakspeed: \"1m\"\ncapacity: 8\ngroupby: evt.Meta.source_ip\nblackhole: \"10m\"\nlabels:\n  service: freeswitch\n  confidence: 3\n  spoofable: 0\n  classification:\n    - attack.T1589\n  behavior: \"generic:bruteforce\"\n  label: \"MNSCloud Strict FreeSWITCH User Enumeration\"\n  remediation: true\n\n---\ntype: leaky\nname: mnscloud/freeswitch-auth-bruteforce-strict\ndescription: \"MNSCloud strict FreeSWITCH authentication bruteforce detection\"\nfilter: \"evt.Meta.service == 'freeswitch' && evt.Meta.sub_type == 'auth_failure'\"\nleakspeed: \"1m\"\ncapacity: 8\ngroupby: evt.Meta.source_ip\nblackhole: \"10m\"\nlabels:\n  service: freeswitch\n  confidence: 3\n  spoofable: 0\n  classification:\n    - attack.T1110\n  behavior: \"generic:bruteforce\"\n  label: \"MNSCloud Strict FreeSWITCH Bruteforce\"\n  remediation: true".to_string());
    }
    if slugs.contains("asterisk") {
        documents.push("type: leaky\nname: mnscloud/asterisk-auth-bruteforce-strict\ndescription: \"MNSCloud strict Asterisk authentication bruteforce detection\"\nfilter: \"evt.Meta.service == 'asterisk' && evt.Meta.log_type == 'asterisk_failed_auth'\"\nleakspeed: \"1m\"\ncapacity: 5\ngroupby: evt.Meta.source_ip\nblackhole: \"10m\"\nlabels:\n  service: asterisk\n  confidence: 3\n  spoofable: 0\n  classification:\n    - attack.T1110\n  behavior: \"generic:bruteforce\"\n  label: \"MNSCloud Strict Asterisk Bruteforce\"\n  remediation: true\n\n---\ntype: leaky\nname: mnscloud/asterisk-user-enumeration-strict\ndescription: \"MNSCloud strict Asterisk user enumeration detection\"\nfilter: \"evt.Meta.service == 'asterisk' && evt.Meta.log_type == 'asterisk_user_enum'\"\nleakspeed: \"1m\"\ncapacity: 5\ngroupby: evt.Meta.source_ip\nblackhole: \"10m\"\nlabels:\n  service: asterisk\n  confidence: 3\n  spoofable: 0\n  classification:\n    - attack.T1589\n  behavior: \"generic:bruteforce\"\n  label: \"MNSCloud Strict Asterisk User Enumeration\"\n  remediation: true".to_string());
    }
    for engine in ["kamailio", "opensips"] {
        if slugs.contains(engine) {
            documents.push(format!("type: leaky\nname: mnscloud/{engine}-sip-auth-bruteforce-strict\ndescription: \"MNSCloud strict {engine} SIP authentication bruteforce detection\"\nfilter: \"evt.Meta.log_type == 'mnscloud_sip_edge_denied' && evt.Meta.service == '{engine}'\"\nleakspeed: \"1m\"\ncapacity: 8\ngroupby: evt.Meta.source_ip\nblackhole: \"10m\"\nlabels:\n  service: {engine}\n  confidence: 3\n  spoofable: 0\n  classification:\n    - attack.T1110\n  behavior: \"generic:bruteforce\"\n  label: \"MNSCloud Strict {engine} SIP Bruteforce\"\n  remediation: true"));
        }
    }
    (!documents.is_empty()).then(|| {
        format!(
            "# Managed by MNSCloud Agent. Do not edit manually.\n{}\n",
            documents.join("\n---\n")
        )
    })
}

pub fn blocklist_duration(expires: Option<&str>, now: i64) -> Option<String> {
    let Some(expires) = expires else {
        return Some(DEFAULT_DURATION.into());
    };
    let Some(parsed) = chrono_like_timestamp(expires) else {
        return Some(DEFAULT_DURATION.into());
    };
    let hours = (parsed - now + 3_599_999) / 3_600_000;
    if hours <= 0 {
        None
    } else {
        Some(format!("{}h", hours.min(8760)))
    }
}

fn chrono_like_timestamp(value: &str) -> Option<i64> {
    let (date, time_and_zone) = value.split_once('T')?;
    let mut date_parts = date.split('-');
    let year = parse_fixed(date_parts.next()?, 4)?;
    let month = parse_fixed(date_parts.next()?, 2)?;
    let day = parse_fixed(date_parts.next()?, 2)?;
    if date_parts.next().is_some() || !(1..=12).contains(&month) {
        return None;
    }
    let max_day = match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day < 1 || day > max_day {
        return None;
    }
    let (time, zone) = if let Some(time) = time_and_zone.strip_suffix('Z') {
        (time, 0_i64)
    } else if time_and_zone.len() > 1 {
        let index = time_and_zone[1..].find(['+', '-']).map(|index| index + 1)?;
        let (time, offset) = time_and_zone.split_at(index);
        let sign = if offset.starts_with('+') { 1 } else { -1 };
        let offset = &offset[1..];
        let (hours, minutes) = if let Some((hours, minutes)) = offset.split_once(':') {
            (parse_fixed(hours, 2)?, parse_fixed(minutes, 2)?)
        } else if offset.len() == 4 {
            (parse_fixed(&offset[..2], 2)?, parse_fixed(&offset[2..], 2)?)
        } else {
            return None;
        };
        if hours > 23 || minutes > 59 {
            return None;
        }
        (time, sign * (hours * 3_600_000 + minutes * 60_000))
    } else {
        (time_and_zone, 0_i64)
    };
    let mut time_parts = time.split(':');
    let hour = parse_fixed(time_parts.next()?, 2)?;
    let minute = parse_fixed(time_parts.next()?, 2)?;
    let seconds = time_parts.next().unwrap_or("00");
    let (second_text, fraction) = seconds.split_once('.').map_or((seconds, ""), |parts| parts);
    let second = parse_fixed(second_text, 2)?;
    if hour > 23 || minute > 59 || second > 59 || time_parts.next().is_some() {
        return None;
    }
    let millis = if fraction.is_empty() {
        0
    } else {
        if !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let truncated = &fraction[..fraction.len().min(3)];
        parse_fixed(truncated, truncated.len())?
            * 10_i64.pow(3_u32.saturating_sub(truncated.len() as u32))
    };
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let year_of_era = y - era * 400;
    let month_prime = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    Some((days * 86_400 + hour * 3_600 + minute * 60 + second) * 1_000 + millis - zone)
}

fn parse_fixed(value: &str, width: usize) -> Option<i64> {
    (value.len() == width && value.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| value.parse().ok())
        .flatten()
}

pub fn managed_decisions(items: &[Value]) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    for item in items {
        let list = item
            .get("decisions")
            .and_then(Value::as_array)
            .map_or_else(|| vec![item], |v| v.iter().collect());
        for decision in list {
            if decision["origin"] == "cscli" && decision["scenario"] == LIST_REASON {
                let id = decision["id"]
                    .as_u64()
                    .or_else(|| {
                        decision["id"].as_f64().and_then(|value| {
                            (value.is_finite() && value.fract() == 0.0 && value > 0.0)
                                .then(|| value.to_string())
                                .and_then(|text| text.parse::<u64>().ok())
                        })
                    })
                    .or_else(|| decision["id"].as_str()?.parse::<u64>().ok());
                if let (Some(id), Some((value, _))) = (id, network(&decision["value"])) {
                    if id > 0 {
                        out.push((id, value));
                    }
                }
            }
        }
    }
    out
}

pub fn blocklist_plan(desired: &[Value], current: &[(u64, String)], now: i64) -> BlocklistPlan {
    let mut wanted = Vec::new();
    for entry in desired {
        if let Some((value, cidr)) = network(&entry["value"]) {
            if let Some(duration) =
                blocklist_duration(entry.get("expiresAt").and_then(Value::as_str), now)
            {
                if let Some(existing) = wanted.iter_mut().find(|(known, _)| known == &value) {
                    *existing = (value, (cidr, duration));
                } else {
                    wanted.push((value, (cidr, duration)));
                }
            }
        }
    }
    let remove: Vec<_> = current
        .iter()
        .filter(|(_, value)| !wanted.iter().any(|(known, _)| known == value))
        .cloned()
        .collect();
    let mut deletes = remove.clone();
    deletes.extend(
        current
            .iter()
            .filter(|(_, value)| wanted.iter().any(|(known, _)| known == value))
            .cloned(),
    );
    let adds = wanted
        .iter()
        .map(|(v, (cidr, d))| (v.clone(), *cidr, d.clone()))
        .collect();
    let removed = remove.into_iter().map(|(_, v)| v).collect();
    let applied = wanted.iter().map(|(value, _)| value.clone()).collect();
    (adds, deletes, removed, applied)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn levels_filter_and_defaults() {
        assert_eq!(level(Some(&json!("strict"))), "strict");
        assert_eq!(
            selected_collections("basic", &[]),
            vec![
                "crowdsecurity/linux".to_owned(),
                "crowdsecurity/sshd".to_owned()
            ]
        );
    }
    #[test]
    fn networks_and_whitelist_are_safe() {
        assert!(network(&json!("203.0.113.7")).is_some());
        assert!(network(&json!("203.0.113.007")).is_none());
        assert!(network(&json!("10.0.0.0/40")).is_none());
        assert!(whitelist_content(&[json!("203.0.113.7")], &[]).is_some());
        assert_eq!(
            network(&json!("2001:DB8::/32")),
            Some(("2001:db8::/32".into(), true))
        );
        assert!(network(&json!("1.2.3.4/24/1")).is_none());
        assert!(network(&json!("1.2.3.4\nname: y")).is_none());
        assert!(network(&json!("1.2.3.4".repeat(17))).is_none());
    }

    #[test]
    fn blocklist_dates_match_iso8601_calendar_and_offsets() {
        assert_eq!(
            blocklist_duration(Some("1970-01-01T01:00:00+01:00"), 0),
            None
        );
        assert_eq!(
            blocklist_duration(Some("1970-01-01T00:00:00.500Z"), 0),
            Some("1h".into())
        );
        assert_eq!(
            blocklist_duration(Some("2023-02-29T00:00:00Z"), 0),
            Some(DEFAULT_DURATION.into())
        );
        assert_eq!(
            blocklist_duration(Some("2024-02-29T00:00:00Z"), 0),
            Some(DEFAULT_DURATION.into())
        );
    }

    #[test]
    fn artifacts_match_crowdsec_document_shapes() {
        let services = vec![
            json!({"slug":"asterisk", "name":"Asterisk"}),
            json!({"slug":"asterisk", "name":"Duplicate"}),
            json!({"slug":"kamailio", "name":"Kamailio"}),
        ];
        let artifacts = artifacts(&services, "strict", "enforce", "4h", None);
        let profile = artifacts[1].1.as_deref().unwrap_or("");
        assert!(profile.contains(" - \"Alert.Remediation == true"));
        let strict = artifacts[2].1.as_deref().unwrap_or("");
        assert!(strict.contains("mnscloud/asterisk-auth-bruteforce-strict"));
        assert!(strict.contains("mnscloud/kamailio-sip-auth-bruteforce-strict"));
        let sip = artifacts[3].1.as_deref().unwrap_or("");
        assert!(sip.contains("nodes:\n  - grok:"));
    }

    #[test]
    fn whitelist_keeps_first_seen_order_by_group() {
        let content = whitelist_content(
            &[json!("198.51.100.10"), json!("198.51.100.0/24")],
            &[json!("10.20.0.0/16"), json!("198.51.100.10")],
        )
        .unwrap_or_default();
        assert!(
            content.find("198.51.100.10").unwrap_or(usize::MAX)
                < content.find("198.51.100.0/24").unwrap_or(usize::MAX)
        );
        assert!(
            content.find("198.51.100.0/24").unwrap_or(usize::MAX)
                < content.find("10.20.0.0/16").unwrap_or(usize::MAX)
        );
    }
    #[test]
    fn blocklist_converges_owned_decisions() {
        let plan = blocklist_plan(
            &[json!({"value":"203.0.113.50"})],
            &[(10, "192.0.2.1".into())],
            1_798_000_000_000,
        );
        assert_eq!(plan.2, vec!["192.0.2.1".to_owned()]);
        assert_eq!(plan.3, vec!["203.0.113.50".to_owned()]);
        assert_eq!(plan.0[0].0, "203.0.113.50");
        assert_eq!(plan.1[0].0, 10);
    }
}
