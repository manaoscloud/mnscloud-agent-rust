use agent_rust_helper::{activate_release, ErrorCode, HelperConfig, BUILD_TARGET};
use flate2::{write::GzEncoder, Compression};
use minisign::{sign, KeyPair};
use sha2::{Digest, Sha256};
use std::{fs, os::unix::fs::PermissionsExt, path::Path};
use tar::{EntryType, Header};
use tempfile::TempDir;

struct Fixture {
    _temp: TempDir,
    config: HelperConfig,
    signing: KeyPair,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let signing = KeyPair::generate_unencrypted_keypair().unwrap();
        let root = temp.path();
        let config = HelperConfig {
            socket: root.join("helper.sock"),
            agent_user: String::new(),
            agent_uid: nix::unistd::getuid().as_raw(),
            releases_root: root.join("releases"),
            state_dir: root.join("state"),
            root_state_dir: root.join("root-state"),
            staging_dir: root.join("staging"),
            target: BUILD_TARGET.into(),
            trusted_keys: vec![signing.pk.to_base64()],
            operation_timeout: std::time::Duration::from_secs(1),
            request_deadline: std::time::Duration::from_millis(200),
            version: "test".into(),
            watchdog_deadline_secs: 180,
            systemctl_path: "systemctl".into(),
            ..Default::default()
        };
        Self {
            _temp: temp,
            config,
            signing,
        }
    }

    fn stage(
        &self,
        version: &str,
        archive: Vec<u8>,
        comment_version: &str,
        signature_key: &KeyPair,
    ) {
        let name = format!("mnscloud-agent-rust-{version}-{BUILD_TARGET}.tar.gz");
        let stage = self.config.staging_dir.join(version);
        fs::create_dir_all(&stage).unwrap();
        let hash = format!("{:x}", Sha256::digest(&archive));
        let sums = format!("{hash}  {name}\n");
        let signature = sign(
            Some(&signature_key.pk),
            &signature_key.sk,
            sums.as_bytes(),
            Some(&format!("mnscloud-agent-rust {comment_version}")),
            None,
        )
        .unwrap();
        fs::write(stage.join(&name), archive).unwrap();
        fs::write(stage.join("SHA256SUMS"), sums).unwrap();
        fs::write(stage.join("SHA256SUMS.minisig"), signature.to_string()).unwrap();
    }
}

fn archive(members: &[(&str, EntryType, &[u8])]) -> Vec<u8> {
    let mut compressed = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = tar::Builder::new(&mut compressed);
        for (path, kind, contents) in members {
            let mut header = Header::new_gnu();
            // tar::Header::set_path refuses absolute and `..` paths; write the raw name field so
            // the helper sees exactly what a hostile archive would carry.
            if header.set_path(path).is_err() {
                let name = &mut header.as_old_mut().name;
                name.fill(0);
                name[..path.len()].copy_from_slice(path.as_bytes());
            }
            header.set_entry_type(*kind);
            header.set_mode(0o755);
            if kind.is_file() {
                header.set_size(contents.len() as u64);
                header.set_cksum();
                builder.append(&header, *contents).unwrap();
            } else if kind.is_symlink() {
                header.set_link_name("mnscloud-agent-rust").unwrap();
                header.set_size(0);
                header.set_cksum();
                builder.append(&header, &[][..]).unwrap();
            } else {
                header.set_size(0);
                header.set_cksum();
                builder.append(&header, &[][..]).unwrap();
            }
        }
        builder.finish().unwrap();
    }
    compressed.finish().unwrap()
}

fn valid_archive() -> Vec<u8> {
    archive(&[("mnscloud-agent-rust", EntryType::Regular, b"agent")])
}

fn assert_error(result: Result<(), (ErrorCode, String)>, expected: ErrorCode) {
    let (code, _) = result.unwrap_err();
    assert_eq!(code, expected);
}

#[test]
fn valid_release_activates_and_tracks_previous() {
    let fixture = Fixture::new();
    fixture.stage("0.1.0", valid_archive(), "0.1.0", &fixture.signing);
    fixture.stage("0.2.0", valid_archive(), "0.2.0", &fixture.signing);
    activate_release("0.1.0", &fixture.config).unwrap();
    let binary = fixture
        .config
        .releases_root
        .join("0.1.0/mnscloud-agent-rust");
    assert_eq!(fs::read(&binary).unwrap(), b"agent");
    assert_eq!(
        fs::metadata(binary).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert_eq!(
        fs::read_link(fixture.config.releases_root.join("current")).unwrap(),
        Path::new("0.1.0")
    );
    activate_release("0.2.0", &fixture.config).unwrap();
    assert_eq!(
        fs::read_link(fixture.config.releases_root.join("previous")).unwrap(),
        Path::new("0.1.0")
    );
    assert_eq!(
        fs::read_link(fixture.config.releases_root.join("current")).unwrap(),
        Path::new("0.2.0")
    );
}

#[test]
fn untrusted_signature_is_refused() {
    let fixture = Fixture::new();
    let other = KeyPair::generate_unencrypted_keypair().unwrap();
    fixture.stage("0.1.0", valid_archive(), "0.1.0", &other);
    assert_error(
        activate_release("0.1.0", &fixture.config),
        ErrorCode::VerificationFailed,
    );
}

#[test]
fn trusted_comment_for_another_version_is_refused() {
    let fixture = Fixture::new();
    fixture.stage("0.2.0", valid_archive(), "0.1.0", &fixture.signing);
    assert_error(
        activate_release("0.2.0", &fixture.config),
        ErrorCode::VerificationFailed,
    );
}

#[test]
fn tampered_tarball_is_refused() {
    let fixture = Fixture::new();
    fixture.stage("0.1.0", valid_archive(), "0.1.0", &fixture.signing);
    let path = fixture
        .config
        .staging_dir
        .join("0.1.0")
        .join(format!("mnscloud-agent-rust-0.1.0-{BUILD_TARGET}.tar.gz"));
    let mut bytes = fs::read(&path).unwrap();
    bytes.push(0);
    fs::write(path, bytes).unwrap();
    assert_error(
        activate_release("0.1.0", &fixture.config),
        ErrorCode::VerificationFailed,
    );
}

#[test]
fn tarball_for_another_target_is_refused() {
    let fixture = Fixture::new();
    let name = "mnscloud-agent-rust-0.1.0-other-target.tar.gz";
    let stage = fixture.config.staging_dir.join("0.1.0");
    fs::create_dir_all(&stage).unwrap();
    fs::write(stage.join(name), valid_archive()).unwrap();
    assert_error(
        activate_release("0.1.0", &fixture.config),
        ErrorCode::NotFound,
    );
}

#[test]
fn unsafe_and_extra_archive_members_are_refused() {
    let cases = [
        vec![("mnscloud-agent-rust", EntryType::Symlink, b"".as_slice())],
        vec![("/absolute", EntryType::Regular, b"x".as_slice())],
        vec![("../x", EntryType::Regular, b"x".as_slice())],
        vec![
            ("mnscloud-agent-rust", EntryType::Regular, b"x".as_slice()),
            ("extra", EntryType::Regular, b"x".as_slice()),
        ],
        vec![("mnscloud-agent-rust", EntryType::Directory, b"".as_slice())],
    ];
    for (index, members) in cases.iter().enumerate() {
        let fixture = Fixture::new();
        let version = format!("0.1.{index}");
        fixture.stage(&version, archive(members), &version, &fixture.signing);
        assert_error(
            activate_release(&version, &fixture.config),
            ErrorCode::VerificationFailed,
        );
    }
}

#[test]
fn non_semver_versions_are_refused_before_file_access() {
    let fixture = Fixture::new();
    for version in ["../1.0.0", "1.0", "v1.0.0", ""] {
        assert_error(
            activate_release(version, &fixture.config),
            ErrorCode::InvalidVersion,
        );
    }
}

#[test]
fn anti_rollback_floor_is_semver_and_fails_closed_when_malformed() {
    let fixture = Fixture::new();
    fs::create_dir_all(&fixture.config.root_state_dir).unwrap();
    fs::write(
        fixture.config.root_state_dir.join("min-version"),
        "0.10.0\n",
    )
    .unwrap();
    for version in ["0.9.0", "0.10.0", "0.11.0"] {
        fixture.stage(version, valid_archive(), version, &fixture.signing);
    }
    assert_error(
        activate_release("0.9.0", &fixture.config),
        ErrorCode::InvalidVersion,
    );
    activate_release("0.10.0", &fixture.config).unwrap();
    activate_release("0.11.0", &fixture.config).unwrap();
    fs::write(
        fixture.config.root_state_dir.join("min-version"),
        "not-semver\n",
    )
    .unwrap();
    assert_error(
        activate_release("0.11.0", &fixture.config),
        ErrorCode::InvalidVersion,
    );
}

#[test]
fn rollback_respects_floor_and_normal_rollback_switches_current() {
    let fixture = Fixture::new();
    fixture.stage("0.9.0", valid_archive(), "0.9.0", &fixture.signing);
    fixture.stage("1.0.0", valid_archive(), "1.0.0", &fixture.signing);
    activate_release("0.9.0", &fixture.config).unwrap();
    activate_release("1.0.0", &fixture.config).unwrap();
    fs::create_dir_all(&fixture.config.root_state_dir).unwrap();
    fs::write(fixture.config.root_state_dir.join("min-version"), "1.0.0\n").unwrap();
    let below_floor = agent_rust_helper::rollback_release(&fixture.config);
    assert_error(below_floor.map(|_| ()), ErrorCode::InvalidVersion);
    fs::remove_file(fixture.config.root_state_dir.join("min-version")).unwrap();
    assert_eq!(
        agent_rust_helper::rollback_release(&fixture.config).unwrap(),
        "0.9.0"
    );
    assert_eq!(
        fs::read_link(fixture.config.releases_root.join("current")).unwrap(),
        Path::new("0.9.0")
    );
}

#[test]
fn oversized_sums_and_signature_are_refused() {
    let fixture = Fixture::new();
    let version = "0.1.0";
    let stage = fixture.config.staging_dir.join(version);
    fs::create_dir_all(&stage).unwrap();
    let name = format!("mnscloud-agent-rust-{version}-{BUILD_TARGET}.tar.gz");
    let archive = valid_archive();
    fs::write(stage.join(&name), &archive).unwrap();
    fs::write(stage.join("SHA256SUMS"), vec![b'x'; 64 * 1024 + 1]).unwrap();
    fs::write(stage.join("SHA256SUMS.minisig"), b"bad").unwrap();
    assert_error(
        activate_release(version, &fixture.config),
        ErrorCode::VerificationFailed,
    );
    fs::write(
        stage.join("SHA256SUMS"),
        format!("{}  {name}\n", hex_hash(&archive)),
    )
    .unwrap();
    fs::write(stage.join("SHA256SUMS.minisig"), vec![b'x'; 4 * 1024 + 1]).unwrap();
    assert_error(
        activate_release(version, &fixture.config),
        ErrorCode::VerificationFailed,
    );
}

fn hex_hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
