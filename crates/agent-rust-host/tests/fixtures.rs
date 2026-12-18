use agent_rust_host::{parse_network_counters, parse_os_release};

#[test]
fn deno_host_fixtures_are_ported() {
    let os = parse_os_release(include_str!("fixtures/os-release.txt"));
    assert_eq!(os.id.as_deref(), Some("debian"));
    assert_eq!(
        parse_network_counters(include_str!("fixtures/proc-net-dev.txt")).len(),
        1
    );
}
