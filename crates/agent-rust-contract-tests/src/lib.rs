//! Development-only validation of the shared protocol golden fixtures.

#[cfg(test)]
mod tests {
    use agent_rust_core::{
        CompleteRequest, FailRequest, HeartbeatRequest, JobLeaseResponse, ProgressRequest,
        ProtocolEnvelope,
    };
    use jsonschema::validator_for;
    use serde_json::Value;
    use std::{
        fs,
        path::{Path, PathBuf},
    };

    fn files(dir: &Path) -> Vec<PathBuf> {
        let mut out = fs::read_dir(dir)
            .expect("fixture directory")
            .map(|entry| entry.expect("entry").path())
            .collect::<Vec<_>>();
        out.sort();
        out
    }

    fn schema_for(fixture: &Path) -> PathBuf {
        let file_name = fixture
            .file_name()
            .expect("fixture name")
            .to_str()
            .expect("fixture name is UTF-8");
        let name = file_name
            .strip_prefix("valid-")
            .or_else(|| file_name.strip_prefix("schema-invalid-"))
            .expect("fixture validity prefix")
            .strip_suffix(".json")
            .expect("fixture JSON extension");
        let area = fixture
            .parent()
            .expect("fixture parent")
            .file_name()
            .expect("area")
            .to_string_lossy();
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../contracts/agent-protocol/v1")
            .join(if area == "capabilities" {
                "capabilities"
            } else {
                "protocol"
            })
            .join(format!("{name}.schema.json"))
    }

    fn validate(fixture: &Path) -> bool {
        let instance: Value =
            serde_json::from_str(&fs::read_to_string(fixture).expect("fixture JSON"))
                .expect("valid JSON");
        let schema: Value =
            serde_json::from_str(&fs::read_to_string(schema_for(fixture)).expect("schema JSON"))
                .expect("valid schema JSON");
        let validator = validator_for(&schema).expect("draft 2020-12 schema");
        validator.is_valid(&instance)
    }

    #[test]
    fn every_golden_fixture_has_expected_result() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../contracts/agent-protocol/v1/fixtures");
        for area in ["protocol", "capabilities"] {
            for fixture in files(&root.join(area)) {
                let name = fixture.file_name().unwrap().to_string_lossy();
                if !name.starts_with("valid-") && !name.starts_with("schema-invalid-") {
                    continue;
                }
                assert_eq!(
                    validate(&fixture),
                    name.starts_with("valid-"),
                    "{}",
                    fixture.display()
                );
            }
        }
    }

    #[test]
    fn heartbeat_and_lease_fixtures_deserialize_into_core_types() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../contracts/agent-protocol/v1/fixtures/protocol");
        let heartbeat: HeartbeatRequest = serde_json::from_str(
            &fs::read_to_string(root.join("valid-heartbeat-request.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            heartbeat.hostname.as_deref(),
            Some("agent-01.example.invalid")
        );
        let lease: JobLeaseResponse = serde_json::from_str(
            &fs::read_to_string(root.join("valid-lease-response.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(lease.data.jobs.len(), 1);
        assert_eq!(lease.data.jobs[0].job_type, "linux.status");
    }

    #[test]
    fn every_valid_protocol_fixture_round_trips_byte_for_byte_as_json() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../contracts/agent-protocol/v1/fixtures/protocol");
        for fixture in files(&root) {
            let name = fixture.file_name().unwrap().to_string_lossy();
            if !name.starts_with("valid-") {
                continue;
            }
            let original: Value =
                serde_json::from_str(&fs::read_to_string(&fixture).unwrap()).unwrap();
            let typed: ProtocolEnvelope = serde_json::from_value(original.clone()).unwrap();
            let round_tripped = serde_json::to_value(typed).unwrap();
            assert_eq!(round_tripped, original, "{}", fixture.display());
        }
    }

    #[test]
    fn rust_request_builders_validate_against_protocol_schemas() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../contracts/agent-protocol/v1/protocol");
        let cases = [
            (
                "enroll-request",
                serde_json::json!({"enrollmentToken":"test","agentUUID":"11111111-1111-4111-8111-111111111111"}),
            ),
            (
                "heartbeat-request",
                serde_json::to_value(HeartbeatRequest {
                    hostname: Some("host".into()),
                    os: Some("linux".into()),
                    ..Default::default()
                })
                .unwrap(),
            ),
            (
                "lease-request",
                serde_json::json!({"limit":3,"waitSeconds":20}),
            ),
            (
                "progress-request",
                serde_json::to_value(ProgressRequest {
                    job_uuid: String::new(),
                    job_type: "linux.status".into(),
                    lease_token: None,
                    step: Some("start".into()),
                    percent: Some(1),
                    message: None,
                })
                .unwrap(),
            ),
            (
                "complete-request",
                serde_json::to_value(CompleteRequest {
                    job_uuid: String::new(),
                    job_type: "linux.status".into(),
                    lease_token: None,
                    result: Some(serde_json::json!({})),
                    message: None,
                })
                .unwrap(),
            ),
            (
                "fail-request",
                serde_json::to_value(FailRequest {
                    job_uuid: String::new(),
                    job_type: "linux.status".into(),
                    lease_token: None,
                    error_code: Some("AGENT_JOB_FAILED".into()),
                    message: Some("unsupported".into()),
                    result: None,
                })
                .unwrap(),
            ),
        ];
        for (name, value) in cases {
            let schema: Value = serde_json::from_str(
                &fs::read_to_string(root.join(format!("{name}.schema.json"))).unwrap(),
            )
            .unwrap();
            assert!(
                validator_for(&schema).unwrap().is_valid(&value),
                "{name}: {value}"
            );
        }
    }
}
