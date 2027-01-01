//! Development-only validation of the shared protocol golden fixtures.

#[cfg(test)]
mod tests {
    use agent_rust_core::{
        CompleteRequest, FailRequest, HeartbeatRequest, JobLeaseResponse, ProgressRequest,
        ProtocolEnvelope,
    };
    use agent_rust_handlers_runtime::{
        has_rebuild_disk_space, optimize_succeeded, parse_batch_rows,
        parse_maintenance_df_available, parse_maintenance_env, parse_runtime_reconcile_job,
        select_maintenance_tables, OpenVaultStatus, ProductUpdate, RuntimeProduct,
        RuntimeUpdateResult,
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
        let name = if name.starts_with("runtime.update-")
            && !matches!(
                name,
                "runtime.update-payload" | "runtime.update-result" | "runtime.update-failure"
            ) {
            "runtime.update-payload"
        } else {
            name
        };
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
    fn runtime_models_match_contract_fixtures() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../contracts/agent-protocol/v1/fixtures/capabilities");
        let runtime: RuntimeUpdateResult = serde_json::from_str(
            &fs::read_to_string(root.join("valid-runtime.update-result.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(runtime.product, RuntimeProduct::Api);
        assert_eq!(
            serde_json::to_value(runtime).unwrap(),
            serde_json::from_str::<Value>(
                &fs::read_to_string(root.join("valid-runtime.update-result.json")).unwrap(),
            )
            .unwrap()
        );
        let status: OpenVaultStatus = serde_json::from_str(
            &fs::read_to_string(root.join("valid-openvault-status.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(status).unwrap(),
            serde_json::from_str::<Value>(
                &fs::read_to_string(root.join("valid-openvault-status.json")).unwrap(),
            )
            .unwrap()
        );
        let payload: ProductUpdate = serde_json::from_str(
            &fs::read_to_string(root.join("valid-runtime.update-payload.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(payload.product, RuntimeProduct::Api);
        assert_eq!(
            serde_json::to_value(payload).unwrap(),
            serde_json::from_str::<Value>(
                &fs::read_to_string(root.join("valid-runtime.update-payload.json")).unwrap(),
            )
            .unwrap()
        );
    }

    #[test]
    fn runtime_reconcile_payload_cases_match_deno_guards() {
        let valid = serde_json::json!({
            "product": "mnscloud-db",
            "releaseTag": "v0.1.400",
            "resource": "mariadb.server",
            "stage": "plan",
            "desired": {"key": "value"},
            "resolution": "adopt-desired"
        });
        assert!(parse_runtime_reconcile_job(&valid).is_ok());
        let invalid = [
            serde_json::json!({
                "product": "mnscloud-api",
                "releaseTag": "v0.1.400",
                "resource": "mariadb.server",
                "stage": "inspect"
            }),
            serde_json::json!({
                "product": "mnscloud-db",
                "releaseTag": "main",
                "resource": "mariadb.server",
                "stage": "inspect"
            }),
            serde_json::json!({
                "product": "mnscloud-db",
                "releaseTag": "v0.1.400",
                "resource": "mariadb.server",
                "stage": "exec"
            }),
            serde_json::json!({
                "product": "mnscloud-db",
                "releaseTag": "v0.1.400",
                "resource": "mariadb.server",
                "stage": "plan"
            }),
            serde_json::json!({
                "product": "mnscloud-db",
                "releaseTag": "v0.1.400",
                "resource": "mariadb.server",
                "stage": "plan",
                "desired": {"a b": "x"}
            }),
            serde_json::json!({
                "product": "mnscloud-db",
                "releaseTag": "v0.1.400",
                "resource": "mariadb.server",
                "stage": "plan",
                "desired": {"key": 1}
            }),
            serde_json::json!({
                "product": "mnscloud-db",
                "releaseTag": "v0.1.400",
                "resource": "mariadb.server",
                "stage": "apply",
                "planDigest": "abc"
            }),
            serde_json::json!({
                "product": "mnscloud-db",
                "releaseTag": "v0.1.400",
                "resource": "mariadb.server",
                "stage": "inspect",
                "resolution": "force"
            }),
        ];
        assert!(invalid
            .iter()
            .all(|case| parse_runtime_reconcile_job(case).is_err()));
    }

    #[test]
    fn database_schema_and_maintenance_cases_match_deno_guards() {
        let digest = "a".repeat(64);
        let valid = serde_json::json!({"stage":"plan", "schemaSha256":digest, "dbReleaseTag":"v0.1.1", "scopes":["schema-reconcile"]});
        assert!(agent_rust_handlers_runtime::parse_schema_reconcile_job(
            &valid,
            "11111111-1111-4111-8111-111111111111"
        )
        .is_ok());
        for (key, value) in [
            ("stage", "main"),
            ("schemaSha256", "bad"),
            ("dbReleaseTag", "v0.1;touch"),
        ] {
            let mut payload = valid.clone();
            payload[key] = serde_json::Value::String(value.into());
            assert!(agent_rust_handlers_runtime::parse_schema_reconcile_job(
                &payload,
                "11111111-1111-4111-8111-111111111111"
            )
            .is_err());
        }
        let mut openvault = valid;
        openvault["secretDelivery"] =
            serde_json::json!({"delivery":"openvault", "path":"/etc/mnscloud/db-migration.env"});
        assert!(agent_rust_handlers_runtime::parse_schema_reconcile_job(
            &openvault,
            "11111111-1111-4111-8111-111111111111"
        )
        .unwrap_err()
        .contains("OpenVault"));
        let malformed_scopes =
            serde_json::json!({"stage":"plan", "schemaSha256":"a".repeat(64), "scopesJson":"["});
        assert!(agent_rust_handlers_runtime::parse_schema_reconcile_job(
            &malformed_scopes,
            "11111111-1111-4111-8111-111111111111"
        )
        .is_err());
        assert_eq!(select_maintenance_tables(None).unwrap().len(), 7);
        assert_eq!(
            select_maintenance_tables(Some(&serde_json::json!(["FreeSwitchCdr", "FreeSwitchCdr"])))
                .unwrap(),
            vec!["FreeSwitchCdr"]
        );
        assert!(select_maintenance_tables(Some(&serde_json::json!(["User"]))).is_err());
        assert_eq!(
            parse_maintenance_env(
                "# comment\nexport DB_ROOT_PASSWORD='s3cr=t'\nDB_NAME=\"clouddb\"\n"
            )
            .unwrap(),
            ("s3cr=t".into(), "clouddb".into())
        );
        assert!(parse_maintenance_env("DB_NAME=clouddb\n").is_err());
        assert!(has_rebuild_disk_space(1200.0, 1000.0));
        assert!(!has_rebuild_disk_space(f64::NAN, 1000.0));
        let rows = parse_batch_rows(
            "db.FreeSwitchCdr\toptimize\tnote\tnote\ndb.FreeSwitchCdr\toptimize\tstatus\tOK\n",
        );
        assert_eq!(optimize_succeeded(&rows), (true, "OK".into()));
        assert_eq!(
            parse_maintenance_df_available("   Avail\n15032385536\n"),
            15032385536.0
        );
        assert!(parse_maintenance_df_available("Avail\n").is_nan());
    }

    #[test]
    fn database_completion_results_match_contracts() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../contracts/agent-protocol/v1/capabilities");
        for (name, value) in [
            (
                "mnscloud.database.schema.reconcile.v1-result",
                serde_json::json!({"stage":"plan","schemaSha256":"a".repeat(64),"scopes":["schema-reconcile"],"status":"ok","dbReleaseTag":null,"clusterKey":"primary","stdout":""}),
            ),
            (
                "mnscloud.database.table.maintenance.v1-result",
                serde_json::json!({"action":"inspect","database":"clouddb","datadir":"/var/lib/mysql","freeBytesBefore":null,"freeBytesAfter":null,"totalReclaimedBytes":0,"tables":[]}),
            ),
        ] {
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

    #[test]
    fn runtime_reconcile_result_requires_completion_identity_fields() {
        let schema_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "../../contracts/agent-protocol/v1/capabilities/runtime.reconcile-result.schema.json",
        );
        let schema: Value =
            serde_json::from_str(&fs::read_to_string(schema_path).unwrap()).unwrap();
        let validator = validator_for(&schema).unwrap();
        assert!(validator.is_valid(&serde_json::json!({
            "ok": true,
            "product": "mnscloud-db",
            "releaseTag": "v0.1.400"
        })));
        assert!(!validator.is_valid(&serde_json::json!({"ok": true})));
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
                    extra: None,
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

    #[test]
    fn runtime_update_schema_covers_every_product_lane_and_rejects_bad_refs() {
        let schema_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "../../contracts/agent-protocol/v1/capabilities/runtime.update-result.schema.json",
        );
        let schema: Value =
            serde_json::from_str(&fs::read_to_string(schema_path).unwrap()).unwrap();
        let validator = validator_for(&schema).unwrap();
        let products = agent_rust_handlers_runtime::PRODUCT_SPECS
            .iter()
            .map(|spec| spec.product)
            .chain([
                RuntimeProduct::Phoneweb,
                RuntimeProduct::Pulse,
                RuntimeProduct::Pos,
                RuntimeProduct::InfragisMobile,
                RuntimeProduct::ConversationsApp,
                RuntimeProduct::CustomerPortal,
                RuntimeProduct::Website,
            ]);
        for product in products {
            let result = serde_json::json!({
                "product": product.as_str(), "targetRef": "v1.2.3", "targetVersion": null,
                "targetBuildRef": null, "installedRuntime": null, "scheduled": false,
                "diskCheck": null, "housekeeping": null, "stdout": "", "stderr": ""
            });
            assert!(validator.is_valid(&result), "{}", product.as_str());
        }
        for invalid in [
            serde_json::json!({"product":"mnscloud-unknown","targetRef":"v1.2.3"}),
            serde_json::json!({"product":"mnscloud-api","targetRef":"main"}),
            serde_json::json!({"product":"mnscloud-api","targetRef":"v1.2"}),
        ] {
            assert!(!validator.is_valid(&invalid));
        }
    }

    #[test]
    fn completion_bodies_match_deno_shapes() {
        fn body(
            job_type: &str,
            lease_token: Option<&str>,
            result: Option<Value>,
            extra: Option<Value>,
        ) -> Value {
            serde_json::to_value(CompleteRequest {
                job_uuid: String::new(),
                job_type: job_type.into(),
                lease_token: lease_token.map(String::from),
                result,
                extra: extra.map(|value| value.as_object().unwrap().clone()),
                message: None,
            })
            .unwrap()
        }

        let cases = [
            (
                "linux.status",
                body(
                    "linux.status",
                    None,
                    Some(serde_json::json!({"version":"1"})),
                    None,
                ),
                serde_json::json!({"jobType":"linux.status","result":{"version":"1"}}),
            ),
            (
                "linux.service.manage",
                body(
                    "linux.service.manage",
                    Some("lease"),
                    Some(serde_json::json!({"active":true})),
                    None,
                ),
                serde_json::json!({"jobType":"linux.service.manage","leaseToken":"lease","result":{"active":true}}),
            ),
            (
                "linux.package.install",
                body(
                    "linux.package.install",
                    Some("lease"),
                    Some(serde_json::json!({"installed":["curl"]})),
                    None,
                ),
                serde_json::json!({"jobType":"linux.package.install","leaseToken":"lease","result":{"installed":["curl"]}}),
            ),
            (
                "filesystem.transfer",
                body(
                    "filesystem.transfer",
                    Some("lease"),
                    Some(serde_json::json!({"exists":true,"sizeBytes":3,"sha256":"abc","bytes":3})),
                    None,
                ),
                serde_json::json!({"jobType":"filesystem.transfer","leaseToken":"lease","result":{"exists":true,"sizeBytes":3,"sha256":"abc","bytes":3}}),
            ),
            (
                "runtime.update",
                body(
                    "runtime.update",
                    Some("lease"),
                    Some(serde_json::json!({"scheduled":true})),
                    None,
                ),
                serde_json::json!({"jobType":"runtime.update","leaseToken":"lease","result":{"scheduled":true}}),
            ),
            (
                "dns.probe success",
                body(
                    "dns.probe",
                    Some("lease"),
                    Some(serde_json::json!({"version":1})),
                    None,
                ),
                serde_json::json!({"jobType":"dns.probe","leaseToken":"lease","result":{"version":1}}),
            ),
            (
                "dns.probe invalid target",
                body(
                    "dns.probe",
                    Some("lease"),
                    None,
                    Some(serde_json::json!({"errorCode":"DNS_PROBE_INVALID_TARGET"})),
                ),
                serde_json::json!({"jobType":"dns.probe","leaseToken":"lease","errorCode":"DNS_PROBE_INVALID_TARGET"}),
            ),
            (
                "dns.monitor",
                body(
                    "dns.monitor",
                    Some("lease"),
                    None,
                    Some(
                        serde_json::json!({"results":[{"targetUUID":"target"}],"egress":{"ipv4":"198.51.100.1"}}),
                    ),
                ),
                serde_json::json!({"jobType":"dns.monitor","leaseToken":"lease","results":[{"targetUUID":"target"}],"egress":{"ipv4":"198.51.100.1"}}),
            ),
            (
                "cyber.security patch",
                body(
                    "cyber.security",
                    Some("lease"),
                    Some(
                        serde_json::json!({"patch":true,"runUUID":"0b6c2c8e-1d4e-4c8f-9a51-6f1a2b3c4d5e","outcome":"success"}),
                    ),
                    None,
                ),
                serde_json::json!({"jobType":"cyber.security","leaseToken":"lease","result":{"patch":true,"runUUID":"0b6c2c8e-1d4e-4c8f-9a51-6f1a2b3c4d5e","outcome":"success"}}),
            ),
        ];
        for (name, actual, expected) in cases {
            assert_eq!(actual, expected, "{name}");
        }
    }
}
