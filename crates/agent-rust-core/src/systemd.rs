use std::fmt::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardeningLevel {
    Full,
    Partial,
}
impl HardeningLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Partial => "partial",
        }
    }
}
pub fn parse_systemd_version(output: &str) -> Option<u32> {
    output
        .lines()
        .find_map(|line| line.split_whitespace().find_map(|word| word.parse().ok()))
}
pub fn hardening_level(version: Option<u32>) -> Option<HardeningLevel> {
    version.map(|v| {
        if v >= 232 {
            HardeningLevel::Full
        } else {
            HardeningLevel::Partial
        }
    })
}
pub fn render_units(level: HardeningLevel) -> (String, String) {
    let mut agent = String::from("[Unit]\nDescription=MNSCloud Rust Agent\nAfter=network-online.target mnscloud-agent-rust-helper.service\nWants=network-online.target mnscloud-agent-rust-helper.service\n\n[Service]\nUser=mnscloud-agent\nGroup=mnscloud-agent\nExecStart=/opt/mnscloud/agent-rust/releases/current/mnscloud-agent-rust run --config /etc/mnscloud/agent-rust/agent.conf\nRestart=always\nRestartSec=5\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nReadWritePaths=/var/lib/mnscloud/agent-rust /var/log/mnscloud/agent-rust\nCapabilityBoundingSet=\n");
    let mut helper = String::from("[Unit]\nDescription=MNSCloud Rust Agent privileged helper\nAfter=local-fs.target\n\n[Service]\nType=simple\nUser=root\nExecStart=/opt/mnscloud/agent-rust/releases/current/mnscloud-agent-rust helper\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nReadWritePaths=/opt/mnscloud/agent-rust /var/lib/mnscloud/agent-rust-helper /run/mnscloud-agent-rust\nReadOnlyPaths=/var/lib/mnscloud/agent-rust\nNoNewPrivileges=yes\nRestart=always\nRestartSec=5\n");
    if matches!(level, HardeningLevel::Full) {
        agent.push_str("ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\nRestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK\nLockPersonality=yes\nRestrictRealtime=yes\nSystemCallArchitectures=native\n");
        helper.push_str("RuntimeDirectory=mnscloud-agent-rust\nRuntimeDirectoryMode=0750\nPrivateDevices=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\nRestrictAddressFamilies=AF_UNIX\nRestrictRealtime=yes\nLockPersonality=yes\nSystemCallArchitectures=native\n");
    }
    helper.push_str("\n[Install]\nWantedBy=multi-user.target\n");
    agent.push_str("\n[Install]\nWantedBy=multi-user.target\n");
    (agent, helper)
}
pub fn plan(level: HardeningLevel) -> String {
    let (a, h) = render_units(level);
    let mut s = String::new();
    let _ = write!(
        s,
        "hardening={}\nagent-bytes={}\nhelper-bytes={}\n",
        level.as_str(),
        a.len(),
        h.len()
    );
    s
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn versions_and_levels() {
        for (v, l) in [
            (219, "partial"),
            (232, "full"),
            (252, "full"),
            (257, "full"),
        ] {
            assert_eq!(hardening_level(Some(v)).unwrap().as_str(), l);
        }
        assert_eq!(
            parse_systemd_version("systemd 252 (252.22)\n+PAM"),
            Some(252)
        );
    }
    #[test]
    fn units_start_the_binary_the_helper_activates() {
        // The helper flips `<releases_root>/current`; both units must execute through that link.
        let current = agent_rust_helper::HelperConfig::default()
            .releases_root
            .join("current/mnscloud-agent-rust");
        let current = current.to_str().unwrap();
        for level in [HardeningLevel::Full, HardeningLevel::Partial] {
            let (agent, helper) = render_units(level);
            assert!(
                agent.contains(&format!("ExecStart={current} run ")),
                "{agent}"
            );
            assert!(
                helper.contains(&format!("ExecStart={current} helper\n")),
                "{helper}"
            );
        }
        for unit in [
            include_str!("../../../packaging/systemd/mnscloud-agent-rust.service"),
            include_str!("../../../packaging/systemd/mnscloud-agent-rust-helper.service"),
        ] {
            assert!(
                unit.contains(&format!("ExecStart={current} "))
                    || unit.contains(&format!("ExecStart={current}\n")),
                "{unit}"
            );
        }
    }
    #[test]
    fn golden_directives() {
        let (a, _) = render_units(HardeningLevel::Full);
        assert!(a.contains("ProtectSystem=strict"));
        let (a, _) = render_units(HardeningLevel::Partial);
        assert!(a.contains("ProtectSystem=strict"));
        assert!(!a.contains("ProtectKernelTunables"));
    }
}
