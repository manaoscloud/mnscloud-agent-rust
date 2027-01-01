use super::{CheckStatus, HardeningCheck, LinuxFacts};
use std::collections::HashMap;

type SshRule = (&'static str, &'static str, &'static str, fn(&str) -> bool);
type SysctlRule = (&'static str, &'static str, fn(&str) -> bool);

fn clip(value: impl AsRef<str>) -> Option<String> {
    let clean: String = value
        .as_ref()
        .chars()
        .filter(|character| !character.is_control())
        .collect();
    let clean = clean.trim();
    (!clean.is_empty()).then(|| clean.chars().take(200).collect())
}
fn check(
    code: &str,
    benchmark: &str,
    severity: &str,
    status: CheckStatus,
    evidence: impl AsRef<str>,
) -> HardeningCheck {
    HardeningCheck {
        code: code.into(),
        benchmark: benchmark.into(),
        severity: severity.into(),
        status,
        evidence: clip(evidence),
    }
}
fn pass(value: bool) -> CheckStatus {
    if value {
        CheckStatus::Pass
    } else {
        CheckStatus::Fail
    }
}

pub fn parse_sshd_config(text: &str) -> HashMap<String, String> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim_start();
            let mut parts = line.splitn(2, char::is_whitespace);
            let key = parts.next()?.trim();
            let value = parts.next()?.trim();
            (key.chars()
                .all(|character| character.is_ascii_lowercase() || character.is_ascii_digit())
                && !value.is_empty())
            .then(|| (key.into(), value.to_ascii_lowercase()))
        })
        .collect()
}

fn ssh_checks(facts: &LinuxFacts) -> Vec<HardeningCheck> {
    let rules: [SshRule; 5] = [
        ("ssh.root_login", "high", "permitrootlogin", |value| {
            matches!(
                value,
                "no" | "prohibit-password" | "without-password" | "forced-commands-only"
            )
        }),
        (
            "ssh.password_auth",
            "medium",
            "passwordauthentication",
            |value| value == "no",
        ),
        (
            "ssh.empty_passwords",
            "high",
            "permitemptypasswords",
            |value| value == "no",
        ),
        ("ssh.max_auth_tries", "low", "maxauthtries", |value| {
            value
                .parse::<u32>()
                .is_ok_and(|number| (1..=4).contains(&number))
        }),
        ("ssh.x11_forwarding", "low", "x11forwarding", |value| {
            value == "no"
        }),
    ];
    rules
        .into_iter()
        .map(|(code, severity, key, rule)| match &facts.sshd {
            None => check(
                code,
                "CIS 5.2",
                severity,
                CheckStatus::NotApplicable,
                "OpenSSH server not found",
            ),
            Some(values) => match values.get(key) {
                None => check(
                    code,
                    "CIS 5.2",
                    severity,
                    CheckStatus::Error,
                    format!("{key} not reported"),
                ),
                Some(value) => check(
                    code,
                    "CIS 5.2",
                    severity,
                    pass(rule(value)),
                    format!("{key} {value}"),
                ),
            },
        })
        .collect()
}

pub fn evaluate_linux(facts: &LinuxFacts) -> Vec<HardeningCheck> {
    let mut output = ssh_checks(facts);
    let uid0: Vec<&str> = facts
        .passwd
        .as_deref()
        .unwrap_or("")
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            (fields.len() > 3 && fields[2] == "0").then(|| fields[0])
        })
        .collect();
    let only_root = uid0.len() == 1 && uid0.first() == Some(&"root");
    output.push(check(
        "accounts.uid0",
        "CIS 6.2",
        "high",
        if facts.passwd.is_some() {
            pass(only_root)
        } else {
            CheckStatus::Error
        },
        if uid0.is_empty() {
            "none".into()
        } else {
            uid0.join(", ")
        },
    ));
    let empty = facts
        .shadow
        .as_ref()
        .map(|value| value.empty_password_accounts.join(", "));
    // Deno parity: "none" when no account has an empty password.
    output.push(check(
        "accounts.empty_password",
        "CIS 6.2",
        "high",
        match &empty {
            Some(value) => pass(value.is_empty()),
            None => CheckStatus::Error,
        },
        match empty.as_deref() {
            Some("") => "none",
            Some(value) => value,
            None => "/etc/shadow unreadable",
        },
    ));
    let max = facts.login_defs.as_deref().and_then(|text| {
        text.lines().find_map(|line| {
            line.trim_start()
                .strip_prefix("PASS_MAX_DAYS")
                .and_then(|value| value.split_whitespace().next())
        })
    });
    output.push(match max {
        Some(value) => check(
            "accounts.pass_max_days",
            "CIS 5.5",
            "low",
            pass(value.parse::<u32>().is_ok_and(|number| number <= 365)),
            format!("PASS_MAX_DAYS {value}"),
        ),
        None => check(
            "accounts.pass_max_days",
            "CIS 5.5",
            "low",
            CheckStatus::NotApplicable,
            "PASS_MAX_DAYS not set",
        ),
    });
    for (code, severity, stat, mask) in [
        ("files.shadow_permissions", "high", facts.shadow_stat, 0o037),
        (
            "files.passwd_permissions",
            "medium",
            facts.passwd_stat,
            0o133,
        ),
    ] {
        output.push(match stat {
            Some((mode, uid)) => check(
                code,
                "CIS 6.1",
                severity,
                pass(mode & mask == 0 && uid == 0),
                format!("{mode:04o} uid {uid}"),
            ),
            None => check(
                code,
                "CIS 6.1",
                severity,
                CheckStatus::Error,
                "file not found",
            ),
        });
    }
    let routing = facts
        .sysctl
        .get("net.ipv4.ip_forward")
        .and_then(|value| value.as_deref())
        == Some("1");
    let sys = |code: &str, severity: &str, key: &str, rule: fn(&str) -> bool| match facts
        .sysctl
        .get(key)
        .and_then(|value| value.as_deref())
    {
        Some(value) => {
            let benchmark = if [
                "sysctl.aslr",
                "sysctl.suid_dumpable",
                "sysctl.dmesg_restrict",
            ]
            .contains(&code)
            {
                "CIS 1.5"
            } else {
                "CIS 3.3"
            };
            check(
                code,
                benchmark,
                severity,
                pass(rule(value)),
                format!("{key} = {value}"),
            )
        }
        None => check(
            code,
            "CIS 3.3",
            severity,
            CheckStatus::NotApplicable,
            format!("{key} not available"),
        ),
    };
    output.push(sys(
        "sysctl.aslr",
        "medium",
        "kernel.randomize_va_space",
        |value| value == "2",
    ));
    output.push(sys(
        "sysctl.suid_dumpable",
        "low",
        "fs.suid_dumpable",
        |value| value == "0",
    ));
    output.push(sys(
        "sysctl.dmesg_restrict",
        "low",
        "kernel.dmesg_restrict",
        |value| value == "1",
    ));
    let ipv6 = facts
        .sysctl
        .get("net.ipv6.conf.all.accept_redirects")
        .and_then(Clone::clone);
    output.push(
        match facts
            .sysctl
            .get("net.ipv4.conf.all.accept_redirects")
            .and_then(|value| value.as_deref())
        {
            Some(value) => check(
                "sysctl.accept_redirects",
                "CIS 3.3",
                "low",
                pass(value == "0" && ipv6.as_deref().is_none_or(|item| item == "0")),
                format!(
                    "net.ipv4.conf.all.accept_redirects = {value}{}",
                    ipv6.as_deref()
                        .map(|item| format!(", net.ipv6.conf.all.accept_redirects = {item}"))
                        .unwrap_or_default()
                ),
            ),
            None => check(
                "sysctl.accept_redirects",
                "CIS 3.3",
                "low",
                CheckStatus::NotApplicable,
                "net.ipv4.conf.all.accept_redirects not available",
            ),
        },
    );
    let rules: [SysctlRule; 4] = [
        (
            "sysctl.source_route",
            "net.ipv4.conf.all.accept_source_route",
            |value| value == "0",
        ),
        (
            "sysctl.send_redirects",
            "net.ipv4.conf.all.send_redirects",
            |value| value == "0",
        ),
        ("sysctl.rp_filter", "net.ipv4.conf.all.rp_filter", |value| {
            value == "1" || value == "2"
        }),
        ("sysctl.syncookies", "net.ipv4.tcp_syncookies", |value| {
            value == "1"
        }),
    ];
    for (code, key, rule) in rules {
        output.push(
            if routing && (code == "sysctl.send_redirects" || code == "sysctl.rp_filter") {
                check(
                    code,
                    "CIS 3.3",
                    "low",
                    CheckStatus::NotApplicable,
                    "IP forwarding is on (router or container host)",
                )
            } else {
                sys(code, "low", key, rule)
            },
        );
    }
    output.push(check(
        "firewall.active",
        "CIS 3.5",
        "medium",
        if facts.firewall.is_some() {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        facts
            .firewall
            .as_deref()
            .unwrap_or("no active host firewall"),
    ));
    let services: Vec<&str> = [
        "chrony",
        "chronyd",
        "systemd-timesyncd",
        "ntp",
        "ntpd",
        "ntpsec",
    ]
    .into_iter()
    .filter(|unit| facts.active_units.contains(*unit))
    .collect();
    output.push(check(
        "time.sync",
        "CIS 2.1",
        "low",
        pass(!services.is_empty()),
        if services.is_empty() {
            "no time sync service".into()
        } else {
            services.join(", ")
        },
    ));
    output.push(check(
        "audit.auditd",
        "CIS 4.1",
        "low",
        pass(facts.active_units.contains("auditd")),
        if facts.active_units.contains("auditd") {
            "auditd active"
        } else {
            "auditd inactive"
        },
    ));
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_rust_helper::SecurityPostureFacts;
    use std::collections::{HashMap, HashSet};

    fn facts() -> LinuxFacts {
        LinuxFacts {
            sshd: Some(parse_sshd_config(
                "permitrootlogin prohibit-password\npasswordauthentication no\npermitemptypasswords no\nmaxauthtries 3\nx11forwarding no\n",
            )),
            passwd: Some("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n".into()),
            shadow: Some(SecurityPostureFacts {
                empty_password_accounts: Vec::new(),
                shadow_readable: true,
                shadow_mode: Some(0o640),
                shadow_uid: Some(0),
            }),
            login_defs: Some("  PASS_MAX_DAYS\t365\n".into()),
            shadow_stat: Some((0o640, 0)),
            passwd_stat: Some((0o644, 0)),
            sysctl: HashMap::from([
                ("kernel.randomize_va_space".into(), Some("2".into())),
                ("fs.suid_dumpable".into(), Some("0".into())),
                ("kernel.dmesg_restrict".into(), Some("1".into())),
                ("net.ipv4.ip_forward".into(), Some("0".into())),
                ("net.ipv4.conf.all.accept_redirects".into(), Some("0".into())),
                ("net.ipv4.conf.all.send_redirects".into(), Some("0".into())),
                ("net.ipv4.conf.all.accept_source_route".into(), Some("0".into())),
                ("net.ipv4.conf.all.rp_filter".into(), Some("1".into())),
                ("net.ipv4.tcp_syncookies".into(), Some("1".into())),
                ("net.ipv6.conf.all.accept_redirects".into(), Some("0".into())),
            ]),
            active_units: HashSet::from(["chrony".into(), "auditd".into()]),
            firewall: Some("nftables input hook".into()),
        }
    }

    #[test]
    fn parses_sshd_config_and_ignores_comments_and_invalid_keys() {
        let parsed = parse_sshd_config(
            "# comment\n  passwordauthentication YES\nBadKey no\nmaxauthtries 3\n",
        );
        assert_eq!(parsed.get("passwordauthentication"), Some(&"yes".into()));
        assert_eq!(parsed.get("maxauthtries"), Some(&"3".into()));
        assert!(!parsed.contains_key("BadKey"));
    }

    #[test]
    fn missing_openssh_server_makes_ssh_checks_not_applicable() {
        let mut value = facts();
        value.sshd = None;
        let checks = evaluate_linux(&value);
        assert!(checks
            .iter()
            .filter(|item| item.code.starts_with("ssh."))
            .all(|item| item.status == CheckStatus::NotApplicable));
    }

    #[test]
    fn hardened_host_passes_all_twenty_one_checks_with_benchmarks_and_evidence() {
        let checks = evaluate_linux(&facts());
        assert_eq!(checks.len(), 21);
        assert!(checks.iter().all(|item| item.status == CheckStatus::Pass));
        assert!(checks.iter().all(|item| !item.benchmark.is_empty()));
        assert!(checks.iter().all(|item| item.evidence.is_some()));
        assert_eq!(
            checks
                .iter()
                .map(|item| &item.code)
                .collect::<std::collections::HashSet<_>>()
                .len(),
            21
        );
    }

    #[test]
    fn weak_host_reports_statuses_evidence_and_never_leaks_shadow_hashes() {
        let mut weak = facts();
        weak.sshd = Some(parse_sshd_config("permitrootlogin yes\npasswordauthentication yes\npermitemptypasswords no\nmaxauthtries 6\n"));
        weak.passwd = Some("root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/root:/bin/sh\n".into());
        weak.shadow = Some(SecurityPostureFacts {
            empty_password_accounts: vec!["guest".into()],
            shadow_readable: true,
            shadow_mode: Some(0o644),
            shadow_uid: Some(0),
        });
        weak.login_defs = Some("PASS_MAX_DAYS 99999\n".into());
        weak.shadow_stat = Some((0o644, 0));
        weak.sysctl
            .insert("kernel.randomize_va_space".into(), Some("0".into()));
        weak.sysctl
            .insert("net.ipv4.ip_forward".into(), Some("1".into()));
        weak.active_units.clear();
        weak.firewall = None;
        let checks = evaluate_linux(&weak);
        let status = |code: &str| {
            checks
                .iter()
                .find(|item| item.code == code)
                .map(|item| &item.status)
        };
        assert_eq!(status("ssh.root_login"), Some(&CheckStatus::Fail));
        assert_eq!(status("ssh.password_auth"), Some(&CheckStatus::Fail));
        assert_eq!(status("ssh.max_auth_tries"), Some(&CheckStatus::Fail));
        assert_eq!(status("ssh.x11_forwarding"), Some(&CheckStatus::Error));
        assert_eq!(status("accounts.uid0"), Some(&CheckStatus::Fail));
        assert_eq!(status("accounts.empty_password"), Some(&CheckStatus::Fail));
        assert_eq!(status("accounts.pass_max_days"), Some(&CheckStatus::Fail));
        assert_eq!(
            status("sysctl.send_redirects"),
            Some(&CheckStatus::NotApplicable)
        );
        assert_eq!(status("firewall.active"), Some(&CheckStatus::Fail));
        let evidence = checks
            .iter()
            .filter_map(|item| item.evidence.as_deref())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!evidence.contains("$6$") && !evidence.contains("secret"));
        assert_eq!(
            checks
                .iter()
                .find(|item| item.code == "accounts.empty_password")
                .and_then(|item| item.evidence.as_deref()),
            Some("guest")
        );
        assert_eq!(
            checks
                .iter()
                .find(|item| item.code == "files.shadow_permissions")
                .and_then(|item| item.evidence.as_deref()),
            Some("0644 uid 0")
        );
    }

    #[test]
    fn unreadable_password_files_are_errors_without_evidence_leakage() {
        let mut unreadable = facts();
        unreadable.passwd = None;
        unreadable.shadow = None;
        unreadable.passwd_stat = None;
        unreadable.shadow_stat = None;
        let checks = evaluate_linux(&unreadable);
        for code in [
            "accounts.uid0",
            "accounts.empty_password",
            "files.shadow_permissions",
            "files.passwd_permissions",
        ] {
            assert_eq!(
                checks
                    .iter()
                    .find(|item| item.code == code)
                    .map(|item| &item.status),
                Some(&CheckStatus::Error)
            );
        }
        assert!(checks
            .iter()
            .all(|item| !item.evidence.as_deref().unwrap_or("").contains('$')));
    }

    #[test]
    fn ipv6_redirects_are_in_evidence_and_fail() {
        let mut value = facts();
        value.sysctl.insert(
            "net.ipv6.conf.all.accept_redirects".into(),
            Some("1".into()),
        );
        let result = evaluate_linux(&value)
            .into_iter()
            .find(|item| item.code == "sysctl.accept_redirects")
            .expect("redirect check");
        assert_eq!(result.status, CheckStatus::Fail);
        assert_eq!(
            result.evidence.as_deref(),
            Some("net.ipv4.conf.all.accept_redirects = 0, net.ipv6.conf.all.accept_redirects = 1")
        );
    }
}
