use agent_rust_core::update::ReleaseSource;
use agent_rust_core::{
    client::ProtocolClient,
    config::AgentConfig,
    identity::{self, StoredIdentity},
    CompleteRequest, FailRequest, HeartbeatRequest, ProgressRequest,
};
use agent_rust_core::{installer, systemd, update};
use agent_rust_handlers_base::dns::DnsNetwork;
use agent_rust_handlers_base::{
    fetch_journal_config, DnsMonitorHandler, DnsProbeHandler, DnsUpdateDeclaration,
    FilesystemTransferHandler, HandlerError, HandlerJob, HandlerRegistry, JournalShipDeclaration,
    JournalShipManager, LinuxPackageInstallHandler, LinuxServiceManageHandler, LinuxStatusHandler,
    LogsConfigRefreshHandler, ProgressReporter, RealDnsNetwork, JOB_FAILED_ERROR,
    LOGS_REFRESH_JOB_TYPE, SHUTDOWN_JOB_ERROR,
};
use agent_rust_handlers_cyber::{inventory, network_device, patch, posture};
use agent_rust_handlers_runtime::database_principal::{
    self, AuthenticationHelperRequest, DatabasePrincipalStep, PrincipalHelperRequest,
    AUTHENTICATION_DATABASE_CAPABILITY, AUTHENTICATION_DATABASE_JOB_TYPE,
    DATABASE_PRINCIPAL_CAPABILITY, DATABASE_PRINCIPAL_JOB_TYPE,
    MODULE_DATABASE_CREDENTIAL_CAPABILITY,
};
use agent_rust_handlers_runtime::{
    collect_openvault_status, parse_runtime_reconcile_job, parse_schema_reconcile_job,
    product_spec, select_maintenance_tables, RuntimeProduct, DATABASE_SCHEMA_RECONCILE_CAPABILITY,
    DATABASE_SCHEMA_RECONCILE_JOB_TYPE, DATABASE_TABLE_MAINTENANCE_CAPABILITY,
    DATABASE_TABLE_MAINTENANCE_JOB_TYPE, RUNTIME_RECONCILE_CAPABILITY, RUNTIME_RECONCILE_JOB_TYPE,
};
use agent_rust_handlers_runtime::{NginxEdgeRequest, NGINX_EDGE_CAPABILITY, NGINX_EDGE_JOB_TYPE};
use clap::{Parser, Subcommand};
use futures_util::StreamExt;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    future::Future,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    pin::Pin,
    sync::Arc,
    time::Duration,
};
use tokio::io::AsyncWriteExt;

mod migration;

const AGENT_VERSION: &str = env!("MNSCLOUD_AGENT_VERSION");
const FILESYSTEM_ROOTS: [&str; 3] = [
    "/var/lib/mnscloud/files",
    "/var/lib/freeswitch/recordings",
    "/var/spool/asterisk/monitor",
];
const DNS_UPDATE_SCRIPT: &str = "/opt/mnscloud/mnscloud-dns/scripts/update-dns.sh";
const AUTHENTICATION_LIFECYCLE_JOB_TYPE: &str = "authentication.server.lifecycle";
const AUTHENTICATION_LIFECYCLE_CAPABILITY: &str = "mnscloud.authentication.lifecycle.v1";
const ISP_EDGE_CAPABILITY: &str = "network.access.provision.v1";
const ISP_EDGE_UPDATE_SCRIPT: &str = "/opt/mnscloud/mnscloud-isp-edge/scripts/update-isp-edge.sh";
const ISP_EDGE_ENV_PATH: &str = "/etc/mnscloud/isp-edge.env";
const OPENVAULT_TLS_GENERATE: &str = "openvault.tls.generate";
const OPENVAULT_TLS_ROTATE: &str = "openvault.tls.rotate";

fn dns_update_available() -> bool {
    let Ok(metadata) = fs::symlink_metadata(DNS_UPDATE_SCRIPT) else {
        return false;
    };
    metadata.file_type().is_file()
}

fn isp_edge_available() -> bool {
    isp_edge_available_at(
        std::path::Path::new(ISP_EDGE_UPDATE_SCRIPT),
        std::path::Path::new(ISP_EDGE_ENV_PATH),
    )
}

fn isp_edge_available_at(script: &std::path::Path, env: &std::path::Path) -> bool {
    verified_capability_file(script, true)
        && fs::read_to_string(env).is_ok_and(|text| {
            agent_rust_handlers_runtime::nginx_edge::parse_key_value_env(&text)
                .get("ISP_EDGE_ENABLED")
                .is_some_and(|value| value.trim() == "1")
        })
}

fn adapter_api_base(value: &str) -> String {
    value
        .trim_end_matches('/')
        .strip_suffix("/api/v1")
        .unwrap_or(value)
        .trim_end_matches('/')
        .to_owned()
}

fn authentication_lifecycle_request(
    job_uuid: &str,
    payload: &Value,
) -> Option<(String, String, String)> {
    let action = payload.get("action").and_then(Value::as_str)?;
    let server_uuid = payload.get("serverUUID").and_then(Value::as_str)?;
    let lease_uuid = payload.get("leaseUUID").and_then(Value::as_str)?;
    if !matches!(action, "rotate" | "uninstall")
        || !database_principal::valid_uuid(job_uuid)
        || !database_principal::valid_uuid(server_uuid)
        || !database_principal::valid_uuid(lease_uuid)
    {
        return None;
    }
    Some((
        action.to_owned(),
        server_uuid.to_owned(),
        lease_uuid.to_owned(),
    ))
}

fn runtime_product_available(product: RuntimeProduct) -> bool {
    let Some(spec) = product_spec(product) else {
        return false;
    };
    if product == RuntimeProduct::Openvault {
        return verified_capability_file(std::path::Path::new(spec.update_script), true);
    }
    fs::symlink_metadata(spec.update_script)
        .map(|metadata| metadata.file_type().is_file())
        .unwrap_or(false)
}

fn runtime_reconcile_product_available(
    product: &agent_rust_handlers_runtime::RuntimeReconcileProduct,
) -> bool {
    let git = fs::symlink_metadata(std::path::Path::new(product.repo).join(".git")).ok();
    git.is_some_and(|metadata| {
        (metadata.file_type().is_dir() || metadata.file_type().is_file())
            && metadata.uid() == 0
            && metadata.mode() & 0o022 == 0
    }) && verified_capability_file(std::path::Path::new(product.env_path), false)
}

fn verified_capability_file(path: &std::path::Path, executable: bool) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let mut current = std::path::PathBuf::from("/");
    let components = path.components().collect::<Vec<_>>();
    for (index, component) in components.iter().enumerate() {
        let std::path::Component::Normal(name) = component else {
            continue;
        };
        current.push(name);
        let Ok(metadata) = fs::symlink_metadata(&current) else {
            return false;
        };
        let last = index + 1 == components.len();
        if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return false;
        }
        if last {
            return metadata.file_type().is_file() && (!executable || metadata.mode() & 0o111 != 0);
        }
        if !metadata.file_type().is_dir() {
            return false;
        }
    }
    false
}

fn runtime_reconcile_available() -> bool {
    std::process::Command::new("/usr/bin/python3")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
        && agent_rust_handlers_runtime::RUNTIME_RECONCILE_PRODUCTS
            .iter()
            .any(|(_, product)| runtime_reconcile_product_available(product))
}

struct RuntimeReconcileHandler {
    helper: agent_rust_core::helper_client::HelperClient,
}

struct NginxEdgeHandler {
    helper: agent_rust_core::helper_client::HelperClient,
}

struct CertbotHandler {
    helper: agent_rust_core::helper_client::HelperClient,
    client: ProtocolClient,
    identity: StoredIdentity,
    dns: Arc<dyn DnsNetwork>,
}

async fn website_txt_visible(dns: &dyn DnsNetwork, name: &str, value: &str) -> bool {
    let Some(base) = name.strip_prefix("_acme-challenge.") else {
        return false;
    };
    let Ok(nameservers) = dns
        .resolve(base.to_owned(), "NS", None, Duration::from_secs(3))
        .await
    else {
        return false;
    };
    if nameservers.is_empty() {
        return false;
    }
    for nameserver in nameservers {
        let Ok(addresses) = dns
            .resolve(
                nameserver.trim_end_matches('.').to_owned(),
                "A",
                None,
                Duration::from_secs(3),
            )
            .await
        else {
            return false;
        };
        let mut visible = false;
        for address in addresses {
            if dns
                .resolve(
                    name.to_owned(),
                    "TXT",
                    Some(address),
                    Duration::from_secs(3),
                )
                .await
                .map(|values| values.iter().any(|candidate| candidate == value))
                .unwrap_or(false)
            {
                visible = true;
                break;
            }
        }
        if !visible {
            return false;
        }
    }
    true
}

type WebsiteChallengeFuture<'a> = Pin<Box<dyn Future<Output = Result<Value, String>> + Send + 'a>>;

trait WebsiteChallengeApi: Send + Sync {
    fn create<'a>(
        &'a self,
        name: &'a str,
        value: &'a str,
        identity: &'a StoredIdentity,
    ) -> WebsiteChallengeFuture<'a>;
    fn get<'a>(&'a self, uuid: &'a str, identity: &'a StoredIdentity)
        -> WebsiteChallengeFuture<'a>;
}

trait WebsiteChallengeClock: Send + Sync {
    fn now(&self) -> std::time::Instant;
    fn sleep<'a>(&'a self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
}

struct TokioWebsiteChallengeClock;

impl WebsiteChallengeClock for TokioWebsiteChallengeClock {
    fn now(&self) -> std::time::Instant {
        std::time::Instant::now()
    }

    fn sleep<'a>(&'a self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(tokio::time::sleep(duration))
    }
}

impl WebsiteChallengeApi for ProtocolClient {
    fn create<'a>(
        &'a self,
        name: &'a str,
        value: &'a str,
        identity: &'a StoredIdentity,
    ) -> WebsiteChallengeFuture<'a> {
        Box::pin(async move {
            self.website_acme_create(name, value, identity)
                .await
                .map_err(|error| error.to_string())
        })
    }

    fn get<'a>(
        &'a self,
        uuid: &'a str,
        identity: &'a StoredIdentity,
    ) -> WebsiteChallengeFuture<'a> {
        Box::pin(async move {
            self.website_acme_get(uuid, identity)
                .await
                .map_err(|error| error.to_string())
        })
    }
}

async fn publish_website_challenge<
    A: WebsiteChallengeApi + ?Sized,
    C: WebsiteChallengeClock + ?Sized,
>(
    api: &A,
    identity: &StoredIdentity,
    dns: &dyn DnsNetwork,
    clock: &C,
    name: &str,
    value: &str,
) -> Result<String, String> {
    let created = api.create(name, value, identity).await?;
    let uuid = created
        .get("challengeUUID")
        .and_then(Value::as_str)
        .ok_or_else(|| "website challenge response omitted challengeUUID".to_owned())?
        .to_owned();
    let deadline = clock.now() + Duration::from_secs(10 * 60);
    let mut state = created
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("pending")
        .to_owned();
    while state != "published" {
        if matches!(state.as_str(), "failed" | "released") {
            return Err(format!(
                "DNS-01 challenge {state} by the platform DNS worker"
            ));
        }
        if clock.now() > deadline {
            return Err("DNS-01 challenge was not published in time".into());
        }
        clock.sleep(Duration::from_secs(5)).await;
        let current = api.get(&uuid, identity).await?;
        state = current
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("pending")
            .to_owned();
    }
    while !website_txt_visible(dns, name, value).await {
        if clock.now() > deadline {
            return Err("DNS-01 TXT is not visible on every authoritative nameserver".into());
        }
        clock.sleep(Duration::from_secs(5)).await;
    }
    Ok(uuid)
}

async fn issue_website_wildcard(
    handler: &CertbotHandler,
    base: &str,
    email: &str,
) -> Result<(), HandlerError> {
    let response = handler
        .helper
        .call_with_timeout(
            agent_rust_helper::Operation::WebsiteWildcardStart {
                base: base.into(),
                email: email.into(),
            },
            Duration::from_secs(30),
        )
        .await
        .map_err(|error| HandlerError::Message(error.to_string()))?;
    let run_id = response
        .result
        .and_then(|result| match result {
            agent_rust_helper::ResultValue::Certbot(value) => value
                .get("runId")
                .and_then(Value::as_str)
                .map(str::to_owned),
            _ => None,
        })
        .ok_or_else(|| HandlerError::Message("helper returned no wildcard run id".into()))?;
    let mut open = BTreeMap::new();
    let clock = TokioWebsiteChallengeClock;
    let outcome = async {
        loop {
            let response = handler
                .helper
                .call_with_timeout(
                    agent_rust_helper::Operation::WebsiteWildcardPoll {
                        run_id: run_id.clone(),
                    },
                    Duration::from_secs(15),
                )
                .await
                .map_err(|error| HandlerError::Message(error.to_string()))?;
            let value = match response.result {
                Some(agent_rust_helper::ResultValue::Certbot(value)) => value,
                _ => {
                    return Err(HandlerError::Message(
                        "helper returned no wildcard poll".into(),
                    ))
                }
            };
            if let Some(requests) = value.get("requests").and_then(Value::as_array) {
                let futures = requests.iter().filter_map(|request| {
                    let id = request.get("id")?.as_str()?.to_owned();
                    let name = request
                        .get("name")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let challenge_value = request
                        .get("value")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    Some(async {
                        let result = match (name, challenge_value) {
                            (Some(name), Some(challenge_value)) => {
                                publish_website_challenge(
                                    &handler.client,
                                    &handler.identity,
                                    handler.dns.as_ref(),
                                    &clock,
                                    &name,
                                    &challenge_value,
                                )
                                .await
                            }
                            _ => Err("invalid hook request".into()),
                        };
                        (id, result)
                    })
                });
                for (id, result) in futures_util::future::join_all(futures).await {
                    let (ok, message) = match result {
                        Ok(uuid) => {
                            open.insert(id.clone(), uuid);
                            (true, String::new())
                        }
                        Err(error) => (false, error),
                    };
                    handler
                        .helper
                        .call_with_timeout(
                            agent_rust_helper::Operation::WebsiteWildcardAnswer {
                                run_id: run_id.clone(),
                                id,
                                ok,
                                message: message.clone(),
                            },
                            Duration::from_secs(15),
                        )
                        .await
                        .map_err(|error| HandlerError::Message(error.to_string()))?;
                    if !ok {
                        return Err(HandlerError::Message(message));
                    }
                }
            }
            if let Some(cleanups) = value.get("cleanup").and_then(Value::as_array) {
                for id in cleanups.iter().filter_map(Value::as_str) {
                    if let Some(uuid) = open.remove(id) {
                        let _ = handler
                            .client
                            .website_acme_release(&uuid, &handler.identity)
                            .await;
                    }
                }
            }
            if let Some(code) = value.get("exitCode").and_then(Value::as_i64) {
                if code != 0 {
                    let excerpt = value
                        .get("stderr")
                        .and_then(Value::as_str)
                        .filter(|text| !text.is_empty())
                        .or_else(|| value.get("stdout").and_then(Value::as_str))
                        .unwrap_or("certbot failed");
                    return Err(HandlerError::Message(excerpt.to_owned()));
                }
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        Ok::<(), HandlerError>(())
    }
    .await;
    for (_, uuid) in open {
        if let Err(error) = handler
            .client
            .website_acme_release(&uuid, &handler.identity)
            .await
        {
            eprintln!("warning: Website ACME release failed: {error}");
        }
    }
    outcome
}

impl agent_rust_handlers_base::CapabilityHandler for CertbotHandler {
    fn id(&self) -> &'static str {
        agent_rust_handlers_runtime::website_edge::CERTBOT_JOB_TYPE
    }
    fn capability(&self) -> &'static str {
        agent_rust_handlers_runtime::website_edge::CERTBOT_CAPABILITY
    }
    fn execute(
        &self,
        job: HandlerJob,
        progress: Arc<dyn ProgressReporter>,
    ) -> agent_rust_handlers_base::HandlerFuture {
        let helper = self.helper.clone();
        let client = self.client.clone();
        let identity = self.identity.clone();
        let dns = self.dns.clone();
        Box::pin(async move {
            let command = job
                .payload
                .get("commandType")
                .and_then(Value::as_str)
                .or_else(|| job.payload.get("command").and_then(Value::as_str))
                .unwrap_or("")
                .trim()
                .to_owned();
            progress
                .report("prepare", 10, Some("Certbot operation started."))
                .await?;
            let operation = match command.as_str() {
                "certbot.certificate.issue" => agent_rust_helper::Operation::CertbotIssue {
                    domain: agent_rust_handlers_runtime::nginx_edge::payload_string(
                        &job.payload,
                        "domain",
                        "",
                    ),
                    email: agent_rust_handlers_runtime::nginx_edge::payload_string(
                        &job.payload,
                        "email",
                        "",
                    ),
                },
                "certbot.certificates.renew" => agent_rust_helper::Operation::CertbotRenew,
                "certbot.certificate.inspect" => agent_rust_helper::Operation::CertbotInspect {
                    domain: agent_rust_handlers_runtime::nginx_edge::payload_string(
                        &job.payload,
                        "domain",
                        "",
                    ),
                },
                "website.edge.ensure" => {
                    let base = agent_rust_handlers_runtime::website_edge::website_base(
                        &agent_rust_handlers_runtime::nginx_edge::payload_string(
                            &job.payload,
                            "base",
                            "",
                        ),
                    )
                    .map_err(|message| HandlerError::Coded {
                        code: "CERTBOT_COMMAND_FAILED".into(),
                        message,
                    })?;
                    let email = agent_rust_handlers_runtime::nginx_edge::payload_string(
                        &job.payload,
                        "email",
                        "",
                    );
                    let handler = CertbotHandler {
                        helper: helper.clone(),
                        client: client.clone(),
                        identity: identity.clone(),
                        dns: dns.clone(),
                    };
                    let report = |status: &str, expires_at: Option<&str>, error: Option<&str>| {
                        let body = serde_json::json!({
                            "base": base.clone(),
                            "status": status,
                            "expiresAt": expires_at,
                            "error": error,
                        });
                        let client = &client;
                        let identity = &identity;
                        async move {
                            if let Err(report_error) =
                                client.website_edge_certificate(&body, identity).await
                            {
                                eprintln!("warning: Website edge certificate report failed: {report_error}");
                            }
                        }
                    };
                    let result = async {
                        let expiry = helper
                            .call_with_timeout(
                                agent_rust_helper::Operation::WebsiteEdgeExpiry {
                                    base: base.clone(),
                                },
                                Duration::from_secs(30),
                            )
                            .await
                            .map_err(|error| HandlerError::Message(error.to_string()))?;
                        let mut expires_at = match expiry.result {
                            Some(agent_rust_helper::ResultValue::Certbot(value)) => value
                                .get("expiresAt")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                            _ => None,
                        };
                        helper
                            .call_with_timeout(
                                agent_rust_helper::Operation::WebsiteEdgeActivate {
                                    base: base.clone(),
                                    ssl: expires_at.is_some(),
                                },
                                Duration::from_secs(180),
                            )
                            .await
                            .map_err(|error| HandlerError::Message(error.to_string()))?;
                        let mut issued = false;
                        let renew = expires_at.as_deref().is_none_or(|value| {
                            time::OffsetDateTime::parse(
                                value,
                                &time::format_description::well_known::Rfc3339,
                            )
                            .map(|date| {
                                (date - time::OffsetDateTime::now_utc()).whole_seconds()
                                    < agent_rust_handlers_runtime::website_edge::WEBSITE_RENEW_BEFORE_SECS
                            })
                            .unwrap_or(true)
                        });
                        if renew {
                            issue_website_wildcard(&handler, &base, &email).await?;
                            let refreshed = helper
                                .call_with_timeout(
                                    agent_rust_helper::Operation::WebsiteEdgeExpiry {
                                        base: base.clone(),
                                    },
                                    Duration::from_secs(30),
                                )
                                .await
                                .map_err(|error| HandlerError::Message(error.to_string()))?;
                            expires_at = match refreshed.result {
                                Some(agent_rust_helper::ResultValue::Certbot(value)) => value
                                    .get("expiresAt")
                                    .and_then(Value::as_str)
                                    .map(str::to_owned),
                                _ => None,
                            };
                            if expires_at.is_none() {
                                return Err(HandlerError::Message(format!(
                                    "certbot finished without wildcard.{base}"
                                )));
                            }
                            issued = true;
                        }
                        let edge = helper
                            .call_with_timeout(
                                agent_rust_helper::Operation::WebsiteEdgeActivate {
                                    base: base.clone(),
                                    ssl: true,
                                },
                                Duration::from_secs(180),
                            )
                            .await
                            .map_err(|error| HandlerError::Message(error.to_string()))?;
                        if issued
                            && edge
                                .result
                                .as_ref()
                                .and_then(|result| match result {
                                    agent_rust_helper::ResultValue::Certbot(value) => value
                                        .get("changed")
                                        .and_then(Value::as_bool),
                                    _ => None,
                                })
                                == Some(false)
                        {
                            helper
                                .call_with_timeout(
                                    agent_rust_helper::Operation::NginxEdge {
                                        request: NginxEdgeRequest {
                                            command: "nginx.edge.reload".into(),
                                            domain: None,
                                            domains: None,
                                            root_domains: None,
                                        },
                                    },
                                    Duration::from_secs(180),
                                )
                                .await
                                .map_err(|error| HandlerError::Message(error.to_string()))?;
                        }
                        report("issued", expires_at.as_deref(), None).await;
                        Ok(serde_json::json!({
                            "base": base,
                            "issued": issued,
                            "expiresAt": expires_at,
                            "path": edge.result.and_then(|result| match result {
                                agent_rust_helper::ResultValue::Certbot(value) => value.get("path").cloned(),
                                _ => None,
                            }),
                        }))
                    }
                    .await;
                    match result {
                        Ok(value) => return Ok(value),
                        Err(error) => {
                            let message = error.to_string().chars().take(500).collect::<String>();
                            report("failed", None, Some(&message)).await;
                            return Err(HandlerError::Coded {
                                code: "CERTBOT_COMMAND_FAILED".into(),
                                message,
                            });
                        }
                    }
                }
                _ => {
                    return Err(HandlerError::Coded {
                        code: "CERTBOT_COMMAND_NOT_IMPLEMENTED".into(),
                        message: format!(
                            "{} is not implemented by this agent version.",
                            if command.is_empty() {
                                "unknown"
                            } else {
                                &command
                            }
                        ),
                    })
                }
            };
            let response = helper
                .call_with_timeout(operation, Duration::from_secs(600))
                .await
                .map_err(|error| HandlerError::Coded {
                    code: "CERTBOT_COMMAND_FAILED".into(),
                    message: error.to_string(),
                })?;
            match response.result {
                Some(agent_rust_helper::ResultValue::Certbot(value)) => {
                    progress
                        .report("complete", 100, Some("Certbot operation completed."))
                        .await?;
                    Ok(value)
                }
                _ => Err(HandlerError::Coded {
                    code: "CERTBOT_COMMAND_FAILED".into(),
                    message: "helper returned an unexpected certbot result".into(),
                }),
            }
        })
    }
}

struct WebsiteSiteHandler {
    helper: agent_rust_core::helper_client::HelperClient,
    config: AgentConfig,
    identity: StoredIdentity,
}

fn website_site_failed(command: &str, message: impl Into<String>) -> HandlerError {
    HandlerError::Coded {
        code: if command == "remove" {
            "WEBSITE_SITE_REMOVE_FAILED"
        } else {
            "WEBSITE_SITE_INSTALL_FAILED"
        }
        .into(),
        message: message.into().chars().take(500).collect(),
    }
}

struct WebsiteSiteStagingGuard(std::path::PathBuf);

impl Drop for WebsiteSiteStagingGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl agent_rust_handlers_base::CapabilityHandler for WebsiteSiteHandler {
    fn id(&self) -> &'static str {
        agent_rust_handlers_runtime::website_edge::WEBSITE_SITE_JOB_TYPE
    }
    fn capability(&self) -> &'static str {
        agent_rust_handlers_runtime::website_edge::WEBSITE_SITE_CAPABILITY
    }
    fn execute(
        &self,
        job: HandlerJob,
        _progress: Arc<dyn ProgressReporter>,
    ) -> agent_rust_handlers_base::HandlerFuture {
        let helper = self.helper.clone();
        let config = self.config.clone();
        let identity = self.identity.clone();
        Box::pin(async move {
            let command = job
                .payload
                .get("commandType")
                .and_then(Value::as_str)
                .or_else(|| job.payload.get("command").and_then(Value::as_str))
                .unwrap_or("")
                .trim()
                .to_owned();
            let outcome: Result<Value, String> = async {
                let site = agent_rust_handlers_runtime::website_edge::website_site_command(
                    &command,
                    &job.payload,
                    &config.api_base,
                )?;
                let archive = if site.artifact_url.is_empty() {
                    None
                } else {
                    let dir = config
                        .state_dir
                        .join(format!("website-site-{}", uuid::Uuid::new_v4()));
                    fs::create_dir(&dir).map_err(|e| e.to_string())?;
                    let _guard = WebsiteSiteStagingGuard(dir.clone());
                    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                        .map_err(|e| e.to_string())?;
                    let path = dir.join("site.tar.gz");
                    let client = reqwest::Client::builder()
                        .timeout(Duration::from_secs(300))
                        .redirect(reqwest::redirect::Policy::none())
                        .build()
                        .map_err(|e| e.to_string())?;
                    let mut request = client.get(&site.artifact_url);
                    let api_origin = reqwest::Url::parse(&config.api_base)
                        .ok()
                        .map(|u| u.origin().ascii_serialization());
                    let artifact_origin = reqwest::Url::parse(&site.artifact_url)
                        .ok()
                        .map(|u| u.origin().ascii_serialization());
                    if api_origin.is_some() && api_origin == artifact_origin {
                        request = request
                            .bearer_auth(&identity.agent_token)
                            .header("x-mnscloud-agent-uuid", &identity.agent_uuid)
                            .header("x-mnscloud-agent-implementation", "rust");
                    }
                    let response = request.send().await.map_err(|e| e.to_string())?;
                    if !response.status().is_success() {
                        return Err(format!(
                            "Website snapshot download returned HTTP {}",
                            response.status()
                        ));
                    }
                    let mut file = tokio::fs::File::create(&path)
                        .await
                        .map_err(|e| e.to_string())?;
                    let mut stream = response.bytes_stream();
                    let mut total = 0_u64;
                    let mut hasher = Sha256::new();
                    while let Some(chunk) = stream.next().await {
                        let chunk = chunk.map_err(|e| e.to_string())?;
                        total += chunk.len() as u64;
                        if total
                            > agent_rust_handlers_runtime::website_edge::WEBSITE_SITE_MAX_ARCHIVE_BYTES
                        {
                            return Err("Website snapshot exceeds 100 MB".into());
                        }
                        hasher.update(&chunk);
                        file.write_all(&chunk).await.map_err(|e| e.to_string())?;
                    }
                    file.flush().await.map_err(|e| e.to_string())?;
                    let actual = format!("{:x}", hasher.finalize());
                    if actual != site.sha256 {
                        return Err(format!("Website snapshot checksum mismatch: got {actual}"));
                    }
                    Some((path, _guard))
                };
                let response = helper
                    .call_with_timeout(
                        agent_rust_helper::Operation::WebsiteSite {
                            command: command.clone(),
                            site: site.site,
                            version: site.version,
                            sha256: site.sha256,
                            hosts: site.hosts,
                            archive: archive
                                .as_ref()
                                .map(|(path, _)| path.to_string_lossy().into_owned()),
                        },
                        Duration::from_secs(600),
                    )
                    .await
                    .map_err(|error| error.to_string())?;
                match response.result {
                    Some(agent_rust_helper::ResultValue::WebsiteSite(value)) => Ok(value),
                    _ => Err("helper returned an unexpected website.site result".into()),
                }
            }
            .await;
            outcome.map_err(|message| website_site_failed(&command, message))
        })
    }
}

impl agent_rust_handlers_base::CapabilityHandler for NginxEdgeHandler {
    fn id(&self) -> &'static str {
        NGINX_EDGE_JOB_TYPE
    }
    fn capability(&self) -> &'static str {
        NGINX_EDGE_CAPABILITY
    }
    fn execute(
        &self,
        job: HandlerJob,
        progress: Arc<dyn ProgressReporter>,
    ) -> agent_rust_handlers_base::HandlerFuture {
        let helper = self.helper.clone();
        Box::pin(async move {
            let command = job
                .payload
                .get("commandType")
                .and_then(Value::as_str)
                .or_else(|| job.payload.get("command").and_then(Value::as_str))
                .unwrap_or("")
                .trim()
                .to_owned();
            let supported = [
                "website.edge.domains",
                "nginx.edge.domain.activate",
                "nginx.edge.domain.remove",
                "nginx.edge.domain.inspect",
                "nginx.edge.config.test",
                "nginx.edge.reload",
            ];
            if !supported.contains(&command.as_str()) {
                return Err(HandlerError::Coded {
                    code: "NGINX_EDGE_COMMAND_NOT_IMPLEMENTED".into(),
                    message: format!(
                        "{} is not implemented by this agent version.",
                        if command.is_empty() {
                            "unknown"
                        } else {
                            &command
                        }
                    ),
                });
            }
            progress
                .report("prepare", 10, Some("Nginx edge operation started."))
                .await?;
            let request = NginxEdgeRequest {
                command: command.clone(),
                domain: job
                    .payload
                    .get("domain")
                    .and_then(Value::as_str)
                    .map(agent_rust_handlers_runtime::nginx_edge::normalize_domain),
                domains: job.payload.get("domains").cloned(),
                root_domains: job.payload.get("rootDomains").cloned(),
            };
            let response = match helper
                .call_with_timeout(
                    agent_rust_helper::Operation::NginxEdge { request },
                    Duration::from_secs(180),
                )
                .await
            {
                Ok(response) => response,
                Err(error) => {
                    let theme_error = command == "website.edge.domains";
                    return Err(HandlerError::Coded {
                        code: if theme_error {
                            "THEME_DOMAIN_RENDER_FAILED"
                        } else {
                            "NGINX_EDGE_COMMAND_FAILED"
                        }
                        .into(),
                        message: if theme_error {
                            format!("Edge applied; ThemeDomain re-render failed and was restored: {error}")
                        } else {
                            error.to_string()
                        },
                    });
                }
            };
            match response.result {
                Some(agent_rust_helper::ResultValue::NginxEdge(value)) => {
                    progress
                        .report("complete", 100, Some("Nginx edge operation completed."))
                        .await?;
                    Ok(value)
                }
                _ => Err(HandlerError::Coded {
                    code: "NGINX_EDGE_COMMAND_FAILED".into(),
                    message: "helper returned an unexpected nginx edge result".into(),
                }),
            }
        })
    }
}

struct DatabaseSchemaHandler {
    helper: agent_rust_core::helper_client::HelperClient,
}
struct DatabaseMaintenanceHandler {
    helper: agent_rust_core::helper_client::HelperClient,
}

struct DatabasePrincipalHandler {
    helper: agent_rust_core::helper_client::HelperClient,
    client: ProtocolClient,
    identity: StoredIdentity,
    capability: &'static str,
}

struct AuthenticationDatabaseHandler {
    helper: agent_rust_core::helper_client::HelperClient,
    client: ProtocolClient,
    identity: StoredIdentity,
}

struct AuthenticationLifecycleHandler {
    helper: agent_rust_core::helper_client::HelperClient,
    client: ProtocolClient,
    identity: StoredIdentity,
    api_base: String,
}

struct OpenVaultTlsHandler {
    helper: agent_rust_core::helper_client::HelperClient,
    rotate: bool,
}

fn openvault_tls_result(
    value: Value,
    secret_server_uuid: &str,
    rotate: bool,
) -> Result<Value, HandlerError> {
    let mut result = match value {
        Value::Object(result) => result,
        _ => {
            return Err(HandlerError::Coded {
                code: "CYBER_COMMAND_FAILED".into(),
                message: "OpenVault TLS result was not an object".into(),
            })
        }
    };
    result.insert(
        "secretServerUUID".into(),
        Value::String(secret_server_uuid.into()),
    );
    result.insert(
        "command".into(),
        Value::String(
            if rotate {
                OPENVAULT_TLS_ROTATE
            } else {
                OPENVAULT_TLS_GENERATE
            }
            .into(),
        ),
    );
    result.insert("status".into(), Value::String("success".into()));
    Ok(Value::Object(result))
}

impl agent_rust_handlers_base::CapabilityHandler for AuthenticationLifecycleHandler {
    fn id(&self) -> &'static str {
        AUTHENTICATION_LIFECYCLE_JOB_TYPE
    }
    fn capability(&self) -> &'static str {
        AUTHENTICATION_LIFECYCLE_CAPABILITY
    }
    fn execute(
        &self,
        job: HandlerJob,
        _progress: Arc<dyn ProgressReporter>,
    ) -> agent_rust_handlers_base::HandlerFuture {
        let helper = self.helper.clone();
        let client = self.client.clone();
        let identity = self.identity.clone();
        let api_base = self.api_base.clone();
        Box::pin(async move {
            let Some((action, server_uuid, lease_uuid)) =
                authentication_lifecycle_request(&job.job_uuid, &job.payload)
            else {
                // Deno ignores an unknown action; a known action with invalid identifiers is
                // reported as failed so the installation does not wait for its lease to expire.
                let action = job.payload.get("action").and_then(Value::as_str);
                let lease = job.payload.get("leaseUUID").and_then(Value::as_str);
                if let (Some("rotate" | "uninstall"), Some(lease)) = (action, lease) {
                    let _ = client
                        .authentication_lifecycle_report(&job.job_uuid, lease, &identity)
                        .await;
                    eprintln!(
                        "warn: Authentication lifecycle request was invalid. jobUUID={}",
                        job.job_uuid
                    );
                }
                return Ok(serde_json::json!({"__reported": true}));
            };
            let result = helper
                .call_with_timeout(
                    agent_rust_helper::Operation::AuthenticationLifecycle {
                        action: action.to_owned(),
                        server_uuid: server_uuid.to_owned(),
                        installation_uuid: job.job_uuid.clone(),
                        lease_uuid: lease_uuid.to_owned(),
                        api_base,
                    },
                    Duration::from_secs(905),
                )
                .await;
            match result {
                Ok(response)
                    if matches!(
                        response.result,
                        Some(agent_rust_helper::ResultValue::AuthenticationLifecycle)
                    ) =>
                {
                    eprintln!(
                        "info: Authentication lifecycle operation completed. jobUUID={}",
                        job.job_uuid
                    );
                }
                _ => {
                    let _ = client
                        .authentication_lifecycle_report(&job.job_uuid, &lease_uuid, &identity)
                        .await;
                    eprintln!(
                        "warn: Authentication lifecycle operation failed. jobUUID={}",
                        job.job_uuid
                    );
                }
            }
            Ok(serde_json::json!({"__reported": true}))
        })
    }
}

impl agent_rust_handlers_base::CapabilityHandler for OpenVaultTlsHandler {
    fn id(&self) -> &'static str {
        if self.rotate {
            OPENVAULT_TLS_ROTATE
        } else {
            OPENVAULT_TLS_GENERATE
        }
    }
    fn capability(&self) -> &'static str {
        "mnscloud.openvault.update"
    }
    fn execute(
        &self,
        job: HandlerJob,
        _progress: Arc<dyn ProgressReporter>,
    ) -> agent_rust_handlers_base::HandlerFuture {
        let helper = self.helper.clone();
        let rotate = self.rotate;
        Box::pin(async move {
            let response = helper
                .call_with_timeout(
                    agent_rust_helper::Operation::OpenVaultTls { rotate },
                    Duration::from_secs(600),
                )
                .await
                .map_err(|error| HandlerError::Coded {
                    code: "CYBER_COMMAND_FAILED".into(),
                    message: error.to_string(),
                })?;
            let value = match response.result {
                Some(agent_rust_helper::ResultValue::OpenVaultTls(value)) => value,
                _ => {
                    return Err(HandlerError::Coded {
                        code: "CYBER_COMMAND_FAILED".into(),
                        message: "helper returned an unexpected OpenVault TLS result".into(),
                    })
                }
            };
            let secret_server_uuid = job
                .payload
                .get("secretServerUUID")
                .and_then(Value::as_str)
                .unwrap_or("");
            openvault_tls_result(value, secret_server_uuid, rotate)
        })
    }
}

fn database_principal_capability(db_ready: bool, module_ready: bool) -> Option<&'static str> {
    if db_ready {
        Some(DATABASE_PRINCIPAL_CAPABILITY)
    } else if module_ready {
        Some(MODULE_DATABASE_CREDENTIAL_CAPABILITY)
    } else {
        None
    }
}

async fn report_principal_result(
    client: &ProtocolClient,
    identity: &StoredIdentity,
    job: &HandlerJob,
    lease: &str,
    result: Value,
    retry_success: bool,
) {
    for _ in 0..if retry_success { 12 } else { 1 } {
        if client
            .database_principal_result(&job.job_uuid, lease, &result, identity)
            .await
            .is_ok()
        {
            return;
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

impl agent_rust_handlers_base::CapabilityHandler for DatabasePrincipalHandler {
    fn id(&self) -> &'static str {
        DATABASE_PRINCIPAL_JOB_TYPE
    }
    fn capability(&self) -> &'static str {
        self.capability
    }
    fn execute(
        &self,
        job: HandlerJob,
        _progress: Arc<dyn ProgressReporter>,
    ) -> agent_rust_handlers_base::HandlerFuture {
        let helper = self.helper.clone();
        let client = self.client.clone();
        let identity = self.identity.clone();
        Box::pin(async move {
            let (lease, step) =
                match database_principal::parse_principal_job(&job.job_uuid, &job.payload) {
                    Ok(v) => v,
                    Err(_) => return Ok(serde_json::json!({"__reported":true})),
                };
            let generic = if step == DatabasePrincipalStep::Deliver {
                "MODULE_DATABASE_CREDENTIAL_FAILED"
            } else {
                "DATABASE_PRINCIPAL_PROVISION_FAILED"
            };
            let material = client
                .database_principal_material(&job.job_uuid, &lease, &identity)
                .await
                .ok()
                .and_then(|v| v.get("data").cloned());
            let result = if let Some(material) = material {
                if material.get("step").and_then(Value::as_str) != Some(step.as_str())
                    || database_principal::validate_material(&material, step).is_err()
                {
                    serde_json::json!({"errorCode":generic})
                } else {
                    let response = helper
                        .call_with_timeout(
                            agent_rust_helper::Operation::DatabasePrincipal {
                                request: PrincipalHelperRequest {
                                    job_uuid: job.job_uuid.clone(),
                                    step,
                                    material,
                                },
                            },
                            Duration::from_secs(905),
                        )
                        .await;
                    match response {
                        Ok(response) => match response.result {
                            Some(agent_rust_helper::ResultValue::DatabasePrincipal(value)) => value,
                            _ => serde_json::json!({"errorCode":generic}),
                        },
                        Err(_) => serde_json::json!({"errorCode":generic}),
                    }
                }
            } else {
                serde_json::json!({"errorCode":generic})
            };
            let retry_success = result.get("errorCode").is_none();
            report_principal_result(&client, &identity, &job, &lease, result, retry_success).await;
            Ok(serde_json::json!({"__reported":true}))
        })
    }
}

impl agent_rust_handlers_base::CapabilityHandler for AuthenticationDatabaseHandler {
    fn id(&self) -> &'static str {
        AUTHENTICATION_DATABASE_JOB_TYPE
    }
    fn capability(&self) -> &'static str {
        AUTHENTICATION_DATABASE_CAPABILITY
    }
    fn execute(
        &self,
        job: HandlerJob,
        _progress: Arc<dyn ProgressReporter>,
    ) -> agent_rust_handlers_base::HandlerFuture {
        let helper = self.helper.clone();
        let client = self.client.clone();
        let identity = self.identity.clone();
        Box::pin(async move {
            let lease = job
                .payload
                .get("leaseUUID")
                .and_then(Value::as_str)
                .filter(|v| database_principal::valid_uuid(v))
                .unwrap_or_default()
                .to_owned();
            if !database_principal::valid_uuid(&job.job_uuid) || lease.is_empty() {
                return Ok(serde_json::json!({"__reported":true}));
            }
            let material = client
                .authentication_database_material(&job.job_uuid, &lease, &identity)
                .await
                .ok()
                .and_then(|v| v.get("data").cloned());
            let result = if let Some(material) = material {
                if database_principal::validate_authentication_material(&material).is_err() {
                    serde_json::json!({"errorCode":"AUTHENTICATION_DATABASE_PROVISION_FAILED"})
                } else {
                    match helper
                        .call_with_timeout(
                            agent_rust_helper::Operation::AuthenticationDatabasePrincipal {
                                request: AuthenticationHelperRequest {
                                    job_uuid: job.job_uuid.clone(),
                                    material,
                                },
                            },
                            Duration::from_secs(185),
                        )
                        .await
                    {
                        Ok(response) => match response.result {
                            Some(
                                agent_rust_helper::ResultValue::AuthenticationDatabasePrincipal(
                                    value,
                                ),
                            ) => value,
                            _ => serde_json::json!({
                                "errorCode":"AUTHENTICATION_DATABASE_PROVISION_FAILED"
                            }),
                        },
                        Err(_) => serde_json::json!({
                            "errorCode":"AUTHENTICATION_DATABASE_PROVISION_FAILED"
                        }),
                    }
                }
            } else {
                serde_json::json!({"errorCode":"AUTHENTICATION_DATABASE_PROVISION_FAILED"})
            };
            let _ = client
                .authentication_database_result(&job.job_uuid, &lease, &result, &identity)
                .await;
            Ok(serde_json::json!({"__reported":true}))
        })
    }
}

impl agent_rust_handlers_base::CapabilityHandler for DatabaseSchemaHandler {
    fn id(&self) -> &'static str {
        DATABASE_SCHEMA_RECONCILE_JOB_TYPE
    }
    fn capability(&self) -> &'static str {
        DATABASE_SCHEMA_RECONCILE_CAPABILITY
    }
    fn execute(
        &self,
        job: HandlerJob,
        progress: Arc<dyn ProgressReporter>,
    ) -> agent_rust_handlers_base::HandlerFuture {
        let helper = self.helper.clone();
        Box::pin(async move {
            let mut payload = job.payload.clone();
            if let Value::Object(object) = &mut payload {
                if let Some(value) = &job.stage {
                    object.insert("stage".into(), Value::String(value.clone()));
                }
                if let Some(value) = &job.schema_sha256 {
                    object.insert("schemaSha256".into(), Value::String(value.clone()));
                }
                if let Some(value) = &job.db_release_tag {
                    object.insert("dbReleaseTag".into(), Value::String(value.clone()));
                }
                if let Some(value) = &job.secret_delivery {
                    object.insert("secretDelivery".into(), value.clone());
                }
                if let Some(value) = &job.scopes_json {
                    object.insert("scopesJson".into(), Value::String(value.clone()));
                }
            }
            let request =
                parse_schema_reconcile_job(&payload, &job.job_uuid).map_err(|message| {
                    HandlerError::Coded {
                        code: "SCHEMA_RECONCILE_FAILED".into(),
                        message,
                    }
                })?;
            progress
                .report(
                    "running",
                    10,
                    Some(&format!("Schema reconcile {} started.", request.stage)),
                )
                .await?;
            let helper_future = helper.call_with_timeout(
                agent_rust_helper::Operation::SchemaReconcile { request },
                Duration::from_secs(3_660),
            );
            tokio::pin!(helper_future);
            let heartbeat = async {
                let mut interval = tokio::time::interval(Duration::from_secs(300));
                interval.tick().await;
                loop {
                    interval.tick().await;
                    progress
                        .report("running", 40, Some("Schema reconcile is still running."))
                        .await?;
                }
                #[allow(unreachable_code)]
                Ok::<(), HandlerError>(())
            };
            tokio::pin!(heartbeat);
            let response = tokio::select! {
                result = &mut helper_future => result.map_err(|error| HandlerError::Coded { code: "SCHEMA_RECONCILE_FAILED".into(), message: error.to_string() })?,
                result = &mut heartbeat => { result?; unreachable!("progress heartbeat only completes on cancellation") }
            };
            match response.result {
                Some(agent_rust_helper::ResultValue::RuntimeReconcile(value)) => Ok(value),
                _ => Err(HandlerError::Coded {
                    code: "SCHEMA_RECONCILE_FAILED".into(),
                    message: "helper returned an unexpected schema reconcile result".into(),
                }),
            }
        })
    }
}

impl agent_rust_handlers_base::CapabilityHandler for DatabaseMaintenanceHandler {
    fn id(&self) -> &'static str {
        DATABASE_TABLE_MAINTENANCE_JOB_TYPE
    }
    fn capability(&self) -> &'static str {
        DATABASE_TABLE_MAINTENANCE_CAPABILITY
    }
    fn execute(
        &self,
        job: HandlerJob,
        progress: Arc<dyn ProgressReporter>,
    ) -> agent_rust_handlers_base::HandlerFuture {
        let helper = self.helper.clone();
        Box::pin(async move {
            let action = job.action.as_deref().unwrap_or("inspect");
            if action != "inspect" && action != "optimize" {
                return Err(HandlerError::Coded {
                    code: "DATABASE_MAINTENANCE_FAILED".into(),
                    message: "Unsupported database maintenance action.".into(),
                });
            }
            let tables = select_maintenance_tables(
                job.payload
                    .as_object()
                    .and_then(|object| object.get("tables")),
            )
            .map_err(|message| HandlerError::Coded {
                code: "DATABASE_MAINTENANCE_FAILED".into(),
                message,
            })?;
            let request = agent_rust_handlers_runtime::TableMaintenanceRequest {
                action: action.into(),
                tables,
                job_uuid: job.job_uuid,
            };
            progress
                .report("inspect", 5, Some(&format!("Database {action} started.")))
                .await?;
            let helper_future = helper.call_with_timeout(
                agent_rust_helper::Operation::TableMaintenance { request },
                Duration::from_secs(21_630),
            );
            tokio::pin!(helper_future);
            let heartbeat = async {
                let mut interval = tokio::time::interval(Duration::from_secs(300));
                interval.tick().await;
                loop {
                    interval.tick().await;
                    progress
                        .report(
                            "optimize",
                            10,
                            Some("Database maintenance is still running."),
                        )
                        .await?;
                }
                #[allow(unreachable_code)]
                Ok::<(), HandlerError>(())
            };
            tokio::pin!(heartbeat);
            let response = tokio::select! {
                result = &mut helper_future => result.map_err(|error| {
                    let message = error.to_string();
                    let code = if message.contains("DatabaseMaintenanceNothingOptimized") { "DATABASE_MAINTENANCE_NOTHING_OPTIMIZED" } else { "DATABASE_MAINTENANCE_FAILED" };
                    HandlerError::Coded { code: code.into(), message }
                })?,
                result = &mut heartbeat => { result?; unreachable!("progress heartbeat only completes on cancellation") }
            };
            match response.result {
                Some(agent_rust_helper::ResultValue::RuntimeReconcile(value)) => Ok(value),
                _ => Err(HandlerError::Coded {
                    code: "DATABASE_MAINTENANCE_FAILED".into(),
                    message: "helper returned an unexpected table maintenance result".into(),
                }),
            }
        })
    }
}

fn enrich_runtime_reconcile_result(
    mut value: Value,
    product: String,
    release_tag: String,
) -> Value {
    if let Value::Object(object) = &mut value {
        object.insert("product".into(), Value::String(product));
        object.insert("releaseTag".into(), Value::String(release_tag));
    }
    value
}

impl agent_rust_handlers_base::CapabilityHandler for RuntimeReconcileHandler {
    fn id(&self) -> &'static str {
        RUNTIME_RECONCILE_JOB_TYPE
    }

    fn capability(&self) -> &'static str {
        RUNTIME_RECONCILE_CAPABILITY
    }

    fn execute(
        &self,
        job: HandlerJob,
        progress: Arc<dyn ProgressReporter>,
    ) -> agent_rust_handlers_base::HandlerFuture {
        let helper = self.helper.clone();
        Box::pin(async move {
            let request = parse_runtime_reconcile_job(&job.payload).map_err(|message| {
                HandlerError::Coded {
                    code: "RUNTIME_RECONCILE_FAILED".into(),
                    message,
                }
            })?;
            let product = request.product.clone();
            let release_tag = request.release_tag.clone();
            let rerender_theme_domains = product == "mnscloud-nginx"
                && request.stage == agent_rust_handlers_runtime::RuntimeReconcileStage::Apply;
            progress
                .report("prepare", 10, Some("Runtime reconcile started."))
                .await?;
            progress
                .report("running", 50, Some("Runtime reconcile is running."))
                .await?;
            let helper_future = helper.call_with_timeout(
                agent_rust_helper::Operation::RuntimeReconcile { request },
                Duration::from_secs(930),
            );
            tokio::pin!(helper_future);
            let heartbeat = async {
                let mut interval = tokio::time::interval(Duration::from_secs(60));
                interval.tick().await;
                loop {
                    interval.tick().await;
                    progress
                        .report("running", 50, Some("Runtime reconcile is still running."))
                        .await?;
                }
                #[allow(unreachable_code)]
                Ok::<(), HandlerError>(())
            };
            tokio::pin!(heartbeat);
            let response = tokio::select! {
                result = &mut helper_future => result.map_err(|error| HandlerError::Coded {
                    code: "RUNTIME_RECONCILE_FAILED".into(),
                    message: error.to_string(),
                })?,
                result = &mut heartbeat => {
                    result?;
                    unreachable!("progress heartbeat only completes on cancellation")
                }
            };
            match response.result {
                Some(agent_rust_helper::ResultValue::RuntimeReconcile(value)) => {
                    if value.get("ok").and_then(Value::as_bool) != Some(true) {
                        let code = value
                            .get("errorCode")
                            .and_then(Value::as_str)
                            .unwrap_or("RUNTIME_RECONCILE_FAILED");
                        let message = value
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or("Runtime reconcile adapter failed.");
                        return Err(HandlerError::Coded {
                            code: code.into(),
                            message: message.chars().take(2_000).collect(),
                        });
                    }
                    let mut value = enrich_runtime_reconcile_result(value, product, release_tag);
                    if rerender_theme_domains
                        && value.get("outcome").and_then(Value::as_str) == Some("applied")
                    {
                        let theme = helper.call_with_timeout(
                            agent_rust_helper::Operation::NginxEdgeRerender,
                            Duration::from_secs(180),
                        ).await.map_err(|error| HandlerError::Coded { code: "THEME_DOMAIN_RENDER_FAILED".into(), message: format!("Edge applied; ThemeDomain re-render failed and was restored: {error}") })?;
                        let domains = match theme.result { Some(agent_rust_helper::ResultValue::NginxEdge(theme)) => theme.get("themeDomains").cloned().unwrap_or_else(|| Value::Array(Vec::new())), _ => return Err(HandlerError::Coded { code: "THEME_DOMAIN_RENDER_FAILED".into(), message: "Edge applied; ThemeDomain re-render failed and was restored: helper returned an unexpected result".into() }) };
                        if let Value::Object(object) = &mut value {
                            object.insert("themeDomains".into(), domains);
                        }
                    }
                    Ok(value)
                }
                _ => Err(HandlerError::Coded {
                    code: "RUNTIME_RECONCILE_FAILED".into(),
                    message: "helper returned an unexpected runtime reconcile result".into(),
                }),
            }
        })
    }
}

fn installed_runtime(product: &str, checkout_path: &str) -> Option<Value> {
    let build = fs::read_to_string(std::path::Path::new(checkout_path).join("build.json"))
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .unwrap_or_else(|| serde_json::json!({}));
    let version = build
        .get("version")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .map(str::to_owned)
        .or_else(|| {
            fs::read_to_string(std::path::Path::new(checkout_path).join("VERSION"))
                .ok()
                .map(|value| value.trim().to_owned())
        })?;
    if version == "0.0.0" || version.is_empty() {
        return None;
    }
    Some(serde_json::json!({
        "product": product,
        "version": version,
        "buildRef": build.get("buildRef").cloned().unwrap_or(Value::Null),
        "buildDate": build.get("buildDate").cloned().unwrap_or(Value::Null),
        "updateChannel": build.get("updateChannel").cloned().unwrap_or(Value::Null)
    }))
}

async fn run_due_housekeeping(
    config: &AgentConfig,
    helper: &agent_rust_core::helper_client::HelperClient,
    next_at: &mut Option<u64>,
) {
    let state_path = config.state_dir.join("housekeeping.json");
    let now = unix_timestamp();
    let last = fs::read_to_string(&state_path)
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .and_then(|value| value.get("lastRunAt").and_then(Value::as_u64))
        .unwrap_or(0);
    let jitter = now % agent_rust_handlers_runtime::HOUSEKEEPING_JITTER_SECS;
    let due = next_at.get_or_insert_with(|| {
        if last == 0 {
            now.saturating_add(jitter)
        } else {
            last.min(now)
                .saturating_add(agent_rust_handlers_runtime::HOUSEKEEPING_INTERVAL_SECS)
                .saturating_add(jitter)
        }
    });
    if now < *due {
        return;
    }
    *next_at = Some(
        now.saturating_add(agent_rust_handlers_runtime::HOUSEKEEPING_INTERVAL_SECS)
            .saturating_add(jitter),
    );
    for spec in agent_rust_handlers_runtime::PRODUCT_SPECS {
        if spec.product == RuntimeProduct::Agent || !runtime_product_available(spec.product) {
            continue;
        }
        match helper
            .call_with_timeout(
                agent_rust_helper::Operation::RuntimeHousekeeping {
                    product: spec.product,
                },
                Duration::from_secs(agent_rust_handlers_runtime::HOUSEKEEPING_TIMEOUT_SECS + 30),
            )
            .await
        {
            Ok(response) => {
                if let Some(agent_rust_helper::ResultValue::Housekeeping(Some(report))) =
                    response.result
                {
                    eprintln!(
                        "runtime housekeeping {}: ok={}, freedBytes={}",
                        report.product, report.ok, report.freed_bytes
                    );
                }
            }
            Err(error) => eprintln!("runtime housekeeping {} failed: {error}", spec.product),
        }
    }
    let _ = fs::write(&state_path, format!("{{\"lastRunAt\":{now}}}\n"));
}

#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;
#[derive(Parser)]
#[command(name = "mnscloud-agent-rust")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    Run {
        #[arg(long, default_value = "/etc/mnscloud/agent-rust/agent.conf")]
        config: String,
        #[arg(long)]
        identity: Option<String>,
    },
    Helper,
    Install {
        #[arg(long)]
        tarball: String,
        #[arg(long)]
        sums: String,
        #[arg(long)]
        signature: String,
        #[arg(long = "api-base")]
        api_base: String,
        #[arg(long = "enrollment-token-file")]
        enrollment_token_file: String,
        #[arg(long)]
        proxy: Option<String>,
        #[arg(long)]
        dry_run: bool,
    },
    SelfUpdate {
        #[arg(long)]
        to: String,
        #[arg(long, default_value = "/etc/mnscloud/agent-rust/agent.conf")]
        config: String,
    },
    Migrate {
        #[arg(long, default_value = "/etc/mnscloud/agent-rust/agent.conf")]
        config: String,
        #[arg(long, default_value_t = 1800)]
        drain_timeout_secs: u64,
        #[arg(long, default_value_t = 180)]
        health_timeout_secs: u64,
    },
    RollbackToDeno {
        #[arg(long, default_value = "/etc/mnscloud/agent-rust/agent.conf")]
        config: String,
        #[arg(long, default_value_t = 1800)]
        drain_timeout_secs: u64,
        #[arg(long, default_value_t = 180)]
        health_timeout_secs: u64,
    },
    Version,
}

fn main() {
    match Cli::parse().command {
        Command::Version => println!(
            r#"{{"name":"mnscloud-agent-rust","version":"{}","target":"{}","gitRef":"{}","buildDate":"{}","implementation":"rust","protocolVersion":1}}"#,
            AGENT_VERSION,
            agent_rust_helper::BUILD_TARGET,
            env!("MNSCLOUD_AGENT_GIT_REF"),
            env!("MNSCLOUD_AGENT_BUILD_DATE")
        ),
        Command::Run { config, identity } => run(&config, identity.as_deref()),
        Command::Helper => helper(),
        Command::Install {
            tarball,
            sums,
            signature,
            api_base,
            enrollment_token_file,
            proxy,
            dry_run,
        } => {
            if let Err(error) = install(installer::InstallArgs {
                tarball,
                sums,
                signature,
                api_base,
                enrollment_token_file,
                proxy,
                dry_run,
            }) {
                eprintln!("install failed: {error}");
                std::process::exit(error.exit_code());
            }
        }
        Command::SelfUpdate { to, config } => {
            if !nix::unistd::geteuid().is_root() {
                eprintln!("self-update must run as root (euid 0 required)");
                std::process::exit(2);
            }
            match self_update(&to, &config) {
                Ok(result) => println!("{result}"),
                Err(error) => {
                    eprintln!("self-update failed: {error}");
                    std::process::exit(2);
                }
            }
        }
        Command::Migrate {
            config,
            drain_timeout_secs,
            health_timeout_secs,
        } => {
            let options = migration::Options {
                drain_timeout: Duration::from_secs(drain_timeout_secs),
                health_timeout: Duration::from_secs(health_timeout_secs),
            };
            if let Err(error) = migration::run_migrate(&config, options) {
                eprintln!("migrate failed: {error}");
                std::process::exit(2);
            }
        }
        Command::RollbackToDeno {
            config,
            drain_timeout_secs,
            health_timeout_secs,
        } => {
            let options = migration::Options {
                drain_timeout: Duration::from_secs(drain_timeout_secs),
                health_timeout: Duration::from_secs(health_timeout_secs),
            };
            if let Err(error) = migration::run_rollback_to_deno(&config, options) {
                eprintln!("rollback-to-deno failed: {error}");
                std::process::exit(2);
            }
        }
        _ => {
            eprintln!("not implemented");
            std::process::exit(2);
        }
    }
}

#[derive(Debug)]
enum InstallError {
    Validation(String),
    Verification(String),
    Other(String),
}
impl std::fmt::Display for InstallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Validation(v) | Self::Verification(v) | Self::Other(v) => f.write_str(v),
        }
    }
}
impl InstallError {
    fn exit_code(&self) -> i32 {
        match self {
            Self::Verification(_) => 3,
            Self::Validation(_) | Self::Other(_) => 2,
        }
    }
}
impl From<std::io::Error> for InstallError {
    fn from(error: std::io::Error) -> Self {
        Self::Other(error.to_string())
    }
}
impl From<String> for InstallError {
    fn from(error: String) -> Self {
        Self::Other(error)
    }
}
impl From<&str> for InstallError {
    fn from(error: &str) -> Self {
        Self::Other(error.to_owned())
    }
}
impl From<nix::Error> for InstallError {
    fn from(error: nix::Error) -> Self {
        Self::Other(error.to_string())
    }
}

fn install(args: installer::InstallArgs) -> Result<(), InstallError> {
    installer::validate_args(&args).map_err(InstallError::Validation)?;
    let version = AGENT_VERSION;
    if args.dry_run {
        installer::read_enrollment_token(std::path::Path::new(&args.enrollment_token_file))
            .map_err(|e| InstallError::Validation(e.to_string()))?;
        // Unpredictable, private (0700) directory: never a fixed /tmp name when running as root.
        let temp = tempfile::Builder::new()
            .prefix("mnscloud-agent-install-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .map_err(|e| InstallError::Other(e.to_string()))?;
        let root = temp.path().to_path_buf();
        let staging = root.join(version);
        installer::create_dir_mode_if_missing(&staging, 0o700)
            .map_err(|e| InstallError::Other(e.to_string()))?;
        let target = agent_rust_helper::BUILD_TARGET;
        let copies = [
            (
                &args.tarball,
                staging.join(format!("mnscloud-agent-rust-{version}-{target}.tar.gz")),
            ),
            (&args.sums, staging.join("SHA256SUMS")),
            (&args.signature, staging.join("SHA256SUMS.minisig")),
        ];
        for (source, destination) in copies {
            fs::copy(source, destination).map_err(|e| InstallError::Other(e.to_string()))?;
        }
        let helper_config = agent_rust_helper::HelperConfig {
            agent_uid: nix::unistd::getuid().as_raw(),
            root_state_dir: root.join("root-state"),
            staging_dir: root,
            trusted_keys: agent_rust_core::release_keys::TRUSTED_RELEASE_KEYS
                .iter()
                .map(|key| (*key).to_owned())
                .collect(),
            ..Default::default()
        };
        let verification = agent_rust_helper::verify_staged_release(version, &helper_config)
            .map_err(|(_, message)| InstallError::Verification(message));
        drop(temp);
        verification.map(|_| ())?;
        return Ok(());
    }
    if !nix::unistd::geteuid().is_root() {
        return Err(InstallError::Validation("install must run as root".into()));
    }
    let private_staging = tempfile::Builder::new()
        .prefix("mnscloud-agent-install-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .map_err(|e| InstallError::Other(e.to_string()))?;
    let private_staging_root = private_staging.path().to_path_buf();
    let token =
        installer::read_enrollment_token(std::path::Path::new(&args.enrollment_token_file))?;
    let systemd_version = std::process::Command::new("systemctl")
        .arg("--version")
        .output()
        .map_err(|_| {
            InstallError::Other("systemd is not available; R1 installation requires systemd".into())
        })?;
    if !systemd_version.status.success() {
        return Err(InstallError::Other(
            "systemd is not available; R1 installation requires systemd".into(),
        ));
    }
    for argv in installer::user_creation_argv() {
        let status = std::process::Command::new(argv[0])
            .args(&argv[1..])
            .status()?;
        let exists = if argv[0] == "groupadd" {
            nix::unistd::Group::from_name("mnscloud-agent")?.is_some()
        } else {
            nix::unistd::User::from_name("mnscloud-agent")?.is_some()
        };
        if !status.success() && !exists {
            return Err(format!("{} failed with {status}", argv[0]).into());
        }
    }
    installer::create_dir_mode_if_missing(std::path::Path::new("/opt/mnscloud/agent-rust"), 0o755)?;
    for path in [
        "/opt/mnscloud/agent-rust/releases",
        "/etc/mnscloud/agent-rust",
        "/var/lib/mnscloud/agent-rust",
        agent_rust_helper::DEFAULT_ROOT_STATE_DIR,
        "/var/log/mnscloud/agent-rust",
    ] {
        let mode = if path == "/opt/mnscloud/agent-rust/releases" {
            0o755
        } else if path == agent_rust_helper::DEFAULT_ROOT_STATE_DIR {
            0o700
        } else {
            0o750
        };
        installer::create_dir_mode_if_missing(std::path::Path::new(path), mode)?;
    }
    let agent_user = nix::unistd::User::from_name("mnscloud-agent")?
        .ok_or("mnscloud-agent user was not created")?;
    let agent_group = nix::unistd::Group::from_name("mnscloud-agent")?
        .ok_or("mnscloud-agent group was not created")?;
    if nix::unistd::Group::from_name("systemd-journal")?.is_some() {
        let status = std::process::Command::new("usermod")
            .args(["-a", "-G", "systemd-journal", "mnscloud-agent"])
            .status()?;
        if !status.success() {
            return Err("could not add mnscloud-agent to systemd-journal".into());
        }
    }
    let helper_config = agent_rust_helper::HelperConfig {
        agent_uid: agent_user.uid.as_raw(),
        root_state_dir: agent_rust_helper::DEFAULT_ROOT_STATE_DIR.into(),
        staging_dir: private_staging_root.clone(),
        trusted_keys: agent_rust_core::release_keys::TRUSTED_RELEASE_KEYS
            .iter()
            .map(|key| (*key).to_owned())
            .collect(),
        ..Default::default()
    };
    for path in [
        "/var/lib/mnscloud/agent-rust",
        "/var/log/mnscloud/agent-rust",
    ] {
        nix::unistd::chown(path, Some(agent_user.uid), Some(agent_group.gid))?;
    }
    std::fs::set_permissions(
        agent_rust_helper::DEFAULT_ROOT_STATE_DIR,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )?;
    nix::unistd::chown(
        agent_rust_helper::DEFAULT_ROOT_STATE_DIR,
        Some(nix::unistd::Uid::from_raw(0)),
        Some(nix::unistd::Gid::from_raw(0)),
    )?;
    nix::unistd::chown(
        "/etc/mnscloud/agent-rust",
        Some(nix::unistd::Uid::from_raw(0)),
        Some(agent_group.gid),
    )?;
    installer::write_enrollment_token(
        std::path::Path::new("/var/lib/mnscloud/agent-rust/enrollment-token"),
        &token,
        agent_user.uid,
        agent_group.gid,
    )?;
    installer::create_dir_mode_if_missing(&helper_config.staging_dir, 0o700)?;
    let stage = helper_config.staging_dir.join(version);
    installer::create_dir_mode_if_missing(&stage, 0o700)?;
    for (source, name) in [
        (
            &args.tarball,
            format!(
                "mnscloud-agent-rust-{version}-{}.tar.gz",
                helper_config.target
            ),
        ),
        (&args.sums, "SHA256SUMS".into()),
        (&args.signature, "SHA256SUMS.minisig".into()),
    ] {
        let destination = stage.join(name);
        let mut input = std::fs::File::open(source)?;
        let mut output = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(destination)?;
        std::io::copy(&mut input, &mut output)?;
        output.sync_all()?;
    }
    agent_rust_helper::activate_release(version, &helper_config)
        .map_err(|(_, message)| std::io::Error::other(message))?;
    agent_rust_helper::diagnostics::converge();
    agent_rust_helper::write_initial_floor(&helper_config, version)
        .map_err(|(_, message)| std::io::Error::other(message))?;
    let level = installer::rendered_units(&String::from_utf8_lossy(&systemd_version.stdout))
        .map_err(std::io::Error::other)?
        .0;
    let (agent_unit, helper_unit) = systemd::render_units(level);
    installer::create_dir_mode_if_missing(std::path::Path::new("/etc/mnscloud/agent-rust"), 0o750)?;
    std::fs::write("/etc/mnscloud/agent-rust/hardening", level.as_str())?;
    std::fs::set_permissions(
        "/etc/mnscloud/agent-rust/hardening",
        std::fs::Permissions::from_mode(0o644),
    )?;
    std::fs::write(
        "/etc/systemd/system/mnscloud-agent-rust.service",
        agent_unit,
    )?;
    std::fs::write(
        "/etc/systemd/system/mnscloud-agent-rust-helper.service",
        helper_unit,
    )?;
    for unit in [
        "/etc/systemd/system/mnscloud-agent-rust.service",
        "/etc/systemd/system/mnscloud-agent-rust-helper.service",
    ] {
        std::fs::set_permissions(unit, std::fs::Permissions::from_mode(0o644))?;
    }
    let config = format!(
        "api_base={}\nENROLLMENT_TOKEN_FILE=/var/lib/mnscloud/agent-rust/enrollment-token\n{}",
        args.api_base,
        args.proxy
            .map(|p| format!("proxy={p}\n"))
            .unwrap_or_default()
    );
    installer::write_agent_config(
        std::path::Path::new("/etc/mnscloud/agent-rust/agent.conf"),
        &config,
        agent_group.gid,
    )?;
    std::fs::set_permissions(
        "/etc/mnscloud/agent-rust",
        std::os::unix::fs::PermissionsExt::from_mode(0o750),
    )?;
    for path in [
        "/var/lib/mnscloud/agent-rust",
        "/var/log/mnscloud/agent-rust",
    ] {
        set_directory_permissions_fd(std::path::Path::new(path), 0o750)?;
    }
    let _ = std::fs::remove_file(helper_config.state_dir.join("last-heartbeat"));
    let _ = std::process::Command::new("systemctl")
        .args(["daemon-reload"])
        .status()?;
    let _ = std::process::Command::new("systemctl")
        .args(["enable", "--now", "mnscloud-agent-rust-helper.service"])
        .status()?;
    let _ = std::process::Command::new("systemctl")
        .args(["enable", "--now", "mnscloud-agent-rust.service"])
        .status()?;
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while std::time::Instant::now() < deadline {
        if helper_config.state_dir.join("last-heartbeat").is_file() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    eprintln!("agent did not heartbeat within 60 seconds; inspect: journalctl -u mnscloud-agent-rust.service -n 100 --no-pager");
    Err("agent did not produce a successful heartbeat".into())
}

fn set_directory_permissions_fd(path: &std::path::Path, mode: u32) -> std::io::Result<()> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    file.set_permissions(std::fs::Permissions::from_mode(mode))
}

fn helper() -> ! {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let config = agent_rust_helper::HelperConfig {
        agent_uid: 0,
        root_state_dir: agent_rust_helper::DEFAULT_ROOT_STATE_DIR.into(),
        trusted_keys: agent_rust_core::release_keys::TRUSTED_RELEASE_KEYS
            .iter()
            .map(|key| (*key).to_owned())
            .collect(),
        ..Default::default()
    };
    runtime.block_on(async move {
        if let Err(error) = agent_rust_helper::serve(config).await {
            eprintln!("helper stopped: {error}");
            std::process::exit(1);
        }
    });
    unreachable!()
}

fn run(config_path: &str, identity_path: Option<&str>) -> ! {
    let config = AgentConfig::from_file(config_path).unwrap_or_else(|e| {
        eprintln!("cannot read configuration: {e}");
        std::process::exit(1)
    });
    let config = match identity_path {
        Some(p) => {
            let config_path = config.config_path.clone();
            config.with_paths(config_path, p)
        }
        None => config,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    runtime.block_on(async move {
        install_shutdown_listener();
        if let Err(e) = run_loop(config).await {
            eprintln!("agent stopped: {e}");
            std::process::exit(1);
        }
    });
    unreachable!()
}

async fn run_loop(config: AgentConfig) -> Result<(), Box<dyn std::error::Error>> {
    config.validate_shadow_mode()?;
    eprintln!(
        "agent started: version={} implementation=rust target={} update_source={} shadow_mode={}",
        AGENT_VERSION,
        agent_rust_helper::BUILD_TARGET,
        &config.update_source,
        config.shadow_mode
    );
    let client = ProtocolClient::new(&config)?;
    let mut stored = identity::load(&config.identity_path)?;
    if config.shadow_mode && stored.is_some() {
        identity::require_shadow_marker(&config.identity_path)?;
    }
    if stored.is_none() {
        let enrollment_token = config.enrollment_token.clone().or_else(|| {
            fs::read_to_string(&config.enrollment_token_file)
                .ok()
                .map(|s| s.trim().to_owned())
        });
        if let Some(token) = enrollment_token.as_deref() {
            let agent_uuid = load_or_create_enrollment_uuid(&config.state_dir)?;
            let request = serde_json::json!({"enrollmentToken": token, "agentUUID": agent_uuid, "hostname": hostname(), "implementation":"rust", "protocolVersion":1});
            let mut attempt = 0;
            let response = loop {
                match client.enroll(&request).await {
                    Ok(response) => break response,
                    Err(e) => {
                        if backoff_or_shutdown(&mut attempt, "enrollment", &e).await {
                            return Ok(());
                        }
                    }
                }
            };
            if let (Some(agent_uuid), Some(agent_token)) = (
                response
                    .get("data")
                    .and_then(|v| v.get("agentUUID"))
                    .and_then(|v| v.as_str()),
                response
                    .get("data")
                    .and_then(|v| v.get("agentToken"))
                    .and_then(|v| v.as_str()),
            ) {
                let value = StoredIdentity {
                    agent_uuid: agent_uuid.into(),
                    agent_token: agent_token.into(),
                };
                identity::store(&config.identity_path, &value)?;
                if config.shadow_mode {
                    identity::mark_shadow_identity(&config.identity_path)?;
                }
                clear_enrollment_uuid(&config.state_dir)?;
                let _ = fs::remove_file(&config.enrollment_token_file);
                stored = Some(value);
            }
        }
    }
    let Some(identity) = stored else {
        return Err("no identity and no enrollment token configured".into());
    };
    let (inventory_refresh_tx, inventory_refresh_rx) = tokio::sync::mpsc::channel(2);
    let mut registry = HandlerRegistry::new();
    registry.register(Arc::new(LinuxStatusHandler::new(AGENT_VERSION)));
    registry.register(Arc::new(LinuxServiceManageHandler::new(
        agent_rust_helper::DEFAULT_SOCKET,
        Duration::from_secs(120),
    )));
    registry.register(Arc::new(LinuxPackageInstallHandler::new(
        agent_rust_helper::DEFAULT_SOCKET,
        Duration::from_secs(1800),
    )));
    if cfg!(target_os = "linux") && !config.shadow_mode {
        // Shadow mode intentionally registers no job handlers; this Agent is Linux-only and shadows Deno.
        registry.register(Arc::new(network_device::NetworkDeviceHandler::new(
            client.clone(),
            identity.clone(),
        )));
        registry.register(Arc::new(patch::CyberSecurityHandler::new(
            agent_rust_helper::DEFAULT_SOCKET,
            inventory_refresh_tx,
        )));
        registry.register(Arc::new(patch::CapabilityDeclaration {
            id: "cyber.security.patch.simulate",
            capability: patch::SIMULATE_CAPABILITY,
        }));
        registry.register(Arc::new(patch::CapabilityDeclaration {
            id: "cyber.security.patch.reboot",
            capability: patch::REBOOT_CAPABILITY,
        }));
        registry.register(Arc::new(patch::CapabilityDeclaration {
            id: "security.nftables.manage",
            capability: agent_rust_handlers_cyber::cyber::NFTABLES_CAPABILITY,
        }));
        registry.register(Arc::new(patch::CapabilityDeclaration {
            id: "security.crowdsec.manage",
            capability: agent_rust_handlers_cyber::cyber::CROWDSEC_CAPABILITY,
        }));
    }
    if cfg!(target_os = "linux") && !config.shadow_mode {
        registry.register(Arc::new(posture::PostureHandler::new_with_state_dir(
            agent_rust_helper::DEFAULT_SOCKET,
            &config.state_dir,
        )));
    }
    if filesystem_transfer_runtime_available() {
        registry.register(Arc::new(FilesystemTransferHandler::new(
            &config,
            identity.clone(),
            agent_rust_helper::DEFAULT_SOCKET,
        )?));
    }
    let dns_network = Arc::new(RealDnsNetwork::new()?);
    registry.register(Arc::new(DnsProbeHandler::new(dns_network.clone())));
    registry.register(Arc::new(DnsMonitorHandler::new(dns_network.clone())));
    if dns_update_available() {
        registry.register(Arc::new(DnsUpdateDeclaration));
    }
    registry.register(Arc::new(SelfUpdateHandler {
        state_dir: config.state_dir.clone(),
        releases_root: config.releases_root.clone(),
        update_source: config.update_source.clone(),
        api_config: config.clone(),
        identity: identity.clone(),
        helper: agent_rust_core::helper_client::HelperClient::new(
            agent_rust_helper::DEFAULT_SOCKET,
            Duration::from_secs(10),
        ),
    }));
    for spec in agent_rust_handlers_runtime::PRODUCT_SPECS {
        if spec.product != RuntimeProduct::Agent
            && spec.product != RuntimeProduct::Dns
            && runtime_product_available(spec.product)
        {
            registry.register(Arc::new(patch::CapabilityDeclaration {
                id: spec.capability,
                capability: spec.capability,
            }));
        }
    }
    if cfg!(target_os = "linux") && !config.shadow_mode && isp_edge_available() {
        // ISP Edge consumes API callbacks itself; this declaration intentionally has no executor.
        registry.register(Arc::new(patch::CapabilityDeclaration {
            id: ISP_EDGE_CAPABILITY,
            capability: ISP_EDGE_CAPABILITY,
        }));
    }
    if cfg!(target_os = "linux") && !config.shadow_mode {
        let helper = agent_rust_core::helper_client::HelperClient::new(
            agent_rust_helper::DEFAULT_SOCKET,
            Duration::from_secs(905),
        );
        if verified_capability_file(
            std::path::Path::new(
                "/opt/mnscloud/mnscloud-authentication/scripts/lifecycle-authentication.py",
            ),
            true,
        ) && verified_capability_file(std::path::Path::new("/usr/bin/python3"), true)
        {
            registry.register(Arc::new(AuthenticationLifecycleHandler {
                helper: helper.clone(),
                client: client.clone(),
                identity: identity.clone(),
                api_base: adapter_api_base(&config.api_base),
            }));
        }
        if verified_capability_file(
            std::path::Path::new("/opt/mnscloud/mnscloud-openvault/scripts/update-openvault.sh"),
            true,
        ) {
            registry.register(Arc::new(OpenVaultTlsHandler {
                helper: helper.clone(),
                rotate: false,
            }));
            registry.register(Arc::new(OpenVaultTlsHandler {
                helper,
                rotate: true,
            }));
        }
    }
    if cfg!(target_os = "linux") && !config.shadow_mode && runtime_reconcile_available() {
        registry.register(Arc::new(RuntimeReconcileHandler {
            helper: agent_rust_core::helper_client::HelperClient::new(
                agent_rust_helper::DEFAULT_SOCKET,
                Duration::from_secs(930),
            ),
        }));
    }
    if cfg!(target_os = "linux") && !config.shadow_mode && nginx_edge_available() {
        let helper = agent_rust_core::helper_client::HelperClient::new(
            agent_rust_helper::DEFAULT_SOCKET,
            Duration::from_secs(180),
        );
        registry.register(Arc::new(NginxEdgeHandler {
            helper: helper.clone(),
        }));
        if let Err(error) = helper
            .call_with_timeout(
                agent_rust_helper::Operation::NginxEdgeRenderRevision,
                Duration::from_secs(180),
            )
            .await
        {
            eprintln!("ThemeDomain render revision update failed; vhosts kept. {error}");
        }
        if certbot_available() {
            registry.register(Arc::new(CertbotHandler {
                helper: helper.clone(),
                client: client.clone(),
                identity: identity.clone(),
                dns: dns_network.clone(),
            }));
        }
    }
    if cfg!(target_os = "linux") && !config.shadow_mode && website_site_available() {
        registry.register(Arc::new(WebsiteSiteHandler {
            helper: agent_rust_core::helper_client::HelperClient::new(
                agent_rust_helper::DEFAULT_SOCKET,
                Duration::from_secs(610),
            ),
            config: config.clone(),
            identity: identity.clone(),
        }));
    }
    if cfg!(target_os = "linux") && !config.shadow_mode {
        if verified_capability_file(
            std::path::Path::new("/opt/mnscloud/mnscloud-db/scripts/reconcile-database-schema.py"),
            true,
        ) && verified_capability_file(std::path::Path::new("/usr/bin/python3"), true)
        {
            registry.register(Arc::new(DatabaseSchemaHandler {
                helper: agent_rust_core::helper_client::HelperClient::new(
                    agent_rust_helper::DEFAULT_SOCKET,
                    Duration::from_secs(3_660),
                ),
            }));
        }
        if verified_capability_file(
            std::path::Path::new("/etc/mnscloud/db-migration.env"),
            false,
        ) && (verified_capability_file(std::path::Path::new("/usr/bin/mariadb"), true)
            || verified_capability_file(std::path::Path::new("/usr/local/bin/mariadb"), true))
        {
            registry.register(Arc::new(DatabaseMaintenanceHandler {
                helper: agent_rust_core::helper_client::HelperClient::new(
                    agent_rust_helper::DEFAULT_SOCKET,
                    Duration::from_secs(6 * 3_600 + 300),
                ),
            }));
        }
        let db_ready = verified_capability_file(
            std::path::Path::new("/opt/mnscloud/mnscloud-db/scripts/reconcile-database-schema.py"),
            true,
        ) && verified_capability_file(
            std::path::Path::new("/etc/mnscloud/db.env"),
            false,
        );
        let module_ready = std::process::Command::new("/usr/bin/python3")
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
            && agent_rust_handlers_runtime::database_principal::MODULE_ADAPTERS
                .iter()
                .any(|(_, repo, adapter, env)| {
                    verified_capability_file(&std::path::Path::new(repo).join(adapter), false)
                        && verified_capability_file(std::path::Path::new(env), false)
                });
        if db_ready || module_ready {
            registry.register(Arc::new(DatabasePrincipalHandler {
                helper: agent_rust_core::helper_client::HelperClient::new(
                    agent_rust_helper::DEFAULT_SOCKET,
                    Duration::from_secs(905),
                ),
                client: client.clone(),
                identity: identity.clone(),
                capability: database_principal_capability(db_ready, module_ready)
                    .expect("handler registration requires a ready database capability"),
            }));
        }
        if module_ready {
            registry.register(Arc::new(patch::CapabilityDeclaration {
                id: MODULE_DATABASE_CREDENTIAL_CAPABILITY,
                capability: MODULE_DATABASE_CREDENTIAL_CAPABILITY,
            }));
        }
        if db_ready {
            registry.register(Arc::new(AuthenticationDatabaseHandler {
                helper: agent_rust_core::helper_client::HelperClient::new(
                    agent_rust_helper::DEFAULT_SOCKET,
                    Duration::from_secs(185),
                ),
                client: client.clone(),
                identity: identity.clone(),
            }));
        }
    }
    registry.register(Arc::new(LogsConfigRefreshHandler));
    let journal_available = cfg!(target_os = "linux")
        && !config.shadow_mode
        && tokio::process::Command::new("journalctl")
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .await
            .map(|status| status.success())
            .unwrap_or(false);
    let mut journal_manager = if journal_available {
        registry.register(Arc::new(JournalShipDeclaration));
        Some(JournalShipManager::new(
            config.state_dir.clone(),
            identity.agent_token.clone(),
        ))
    } else {
        None
    };
    let inventory_cache = config.state_dir.join("security-inventory.json");
    let (inventory_tx, inventory_rx) = tokio::sync::mpsc::channel(4);
    if !config.shadow_mode {
        tokio::spawn(inventory::run_worker(
            client.clone(),
            identity.clone(),
            inventory_cache.clone(),
            inventory_rx,
            inventory_refresh_rx,
        ));
    }
    let mut last_journal_fetch = std::time::Instant::now() - Duration::from_secs(60);
    // API failures never stop the process: they are retried with full-jitter backoff (1 s to 60 s).
    let mut failures = 0;
    let heartbeat_path = config.state_dir.join("last-heartbeat");
    let helper = agent_rust_core::helper_client::HelperClient::new(
        agent_rust_helper::DEFAULT_SOCKET,
        Duration::from_secs(10),
    );
    let mut housekeeping_next_at = None;
    loop {
        let security_inventory = (!config.shadow_mode)
            .then(|| serde_json::to_value(inventory::heartbeat_field(&inventory_cache)).ok())
            .flatten();
        let openvault_status = if registry
            .capabilities()
            .iter()
            .any(|capability| capability == "mnscloud.openvault.update")
        {
            collect_openvault_status("/etc/mnscloud/openvault.env")
                .await
                .and_then(|value| serde_json::to_value(value).ok())
        } else {
            None
        };
        let request = heartbeat_request(&registry, security_inventory, openvault_status);
        let heartbeat_response = match client.heartbeat(&request, &identity).await {
            Ok(response) => response,
            Err(e) => {
                if e.is_implementation_fenced() {
                    eprintln!("agent implementation fenced by server during heartbeat; backing off until the fence clears");
                }
                if backoff_or_shutdown(&mut failures, "heartbeat", &e).await {
                    return Ok(());
                }
                continue;
            }
        };
        if !config.shadow_mode {
            let _ = inventory_tx.send(heartbeat_response).await;
        }
        if fs::write(&heartbeat_path, format!("{}\n", unix_timestamp())).is_ok() {
            let _ = fs::set_permissions(&heartbeat_path, fs::Permissions::from_mode(0o600));
        }
        run_due_housekeeping(&config, &helper, &mut housekeeping_next_at).await;
        if let Some(manager) = journal_manager.as_mut() {
            if last_journal_fetch.elapsed() >= Duration::from_secs(60) {
                last_journal_fetch = std::time::Instant::now();
                match fetch_journal_config(
                    &config.api_base,
                    &identity.agent_token,
                    &identity.agent_uuid,
                    config.request_timeout_ms,
                )
                .await
                {
                    Ok(journal_config) => {
                        if let Err(error) = manager.apply(journal_config).await {
                            eprintln!("journal shipping configuration failed: {error}");
                        }
                    }
                    Err(error) => eprintln!("journal shipping configuration fetch failed: {error}"),
                }
            }
        }
        if let Ok(bytes) = fs::read(config.state_dir.join("pending-update.json")) {
            if let Ok(marker) = serde_json::from_slice::<update::PendingUpdate>(&bytes) {
                if marker.version == AGENT_VERSION {
                    let helper = agent_rust_core::helper_client::HelperClient::new(
                        agent_rust_helper::DEFAULT_SOCKET,
                        Duration::from_secs(10),
                    );
                    let confirmed = marker.confirmed
                        || match helper
                            .call(agent_rust_helper::Operation::ConfirmUpdate {
                                version: marker.version.clone(),
                            })
                            .await
                        {
                            Ok(_) => true,
                            Err(e) => {
                                eprintln!("update confirmation failed: {e}");
                                false
                            }
                        };
                    if confirmed {
                        if !marker.confirmed {
                            let _ = update::mark_confirmed(
                                &config.state_dir.join("pending-update.json"),
                            );
                        }
                        let api_acknowledged = if !marker.job_uuid.is_empty() {
                            let result = serde_json::json!({
                                "product": "mnscloud-agent-rust",
                                "targetRef": marker
                                    .target_ref
                                    .unwrap_or_else(|| format!("v{}", marker.version)),
                                "targetVersion": marker.version,
                                "targetBuildRef": marker.target_build_ref,
                                "installedRuntime": null,
                                "scheduled": true,
                                "diskCheck": null,
                                "housekeeping": null,
                                "stdout": "",
                                "stderr": "",
                            });
                            client
                                .complete(
                                    &CompleteRequest {
                                        job_uuid: marker.job_uuid,
                                        job_type: "runtime.update".into(),
                                        lease_token: marker.lease_token,
                                        result: Some(result),
                                        extra: None,
                                        message: None,
                                    },
                                    &identity,
                                )
                                .await
                                .is_ok()
                        } else {
                            true
                        };
                        if api_acknowledged {
                            let _ = fs::remove_file(config.state_dir.join("pending-update.json"));
                        }
                    }
                }
            }
        }
        let peeked = helper
            .call(agent_rust_helper::Operation::PeekUpdateOutcome)
            .await;
        if let Err(e) = &peeked {
            eprintln!("update outcome check failed: {e}");
        }
        if let Ok(response) = peeked {
            if let Some(agent_rust_helper::ResultValue::UpdateOutcome(Some(result))) =
                response.result
            {
                let marker = match fs::read(config.state_dir.join("pending-update.json")) {
                    Ok(bytes) => match serde_json::from_slice::<update::PendingUpdate>(&bytes) {
                        Ok(marker) => Some(marker),
                        Err(e) => {
                            eprintln!("pending update marker is unreadable: {e}");
                            None
                        }
                    },
                    // No marker (operator update interrupted before it was written, or already
                    // reported): there is no job to fail, so the outcome is only acknowledged.
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        Some(update::PendingUpdate {
                            version: result.version.clone(),
                            previous: String::new(),
                            confirmed: false,
                            started_at: String::new(),
                            job_uuid: String::new(),
                            lease_token: None,
                            target_ref: None,
                            target_build_ref: None,
                        })
                    }
                    Err(e) => {
                        eprintln!("pending update marker is unreadable: {e}");
                        None
                    }
                };
                {
                    if let Some(marker) = marker {
                        let api_acknowledged = if !marker.job_uuid.is_empty() {
                            client
                                .fail(
                                    &FailRequest {
                                        job_uuid: marker.job_uuid,
                                        job_type: "runtime.update".into(),
                                        lease_token: marker.lease_token,
                                        error_code: Some("RUNTIME_UPDATE_FAILED".into()),
                                        message: Some(result.reason.clone()),
                                        result: Some(serde_json::to_value(update::UpdateResult {
                                            version: result.version.clone(),
                                            outcome: result.outcome.clone(),
                                            reason: Some(result.reason.clone()),
                                        })?),
                                    },
                                    &identity,
                                )
                                .await
                                .is_ok()
                        } else {
                            true
                        };
                        if api_acknowledged {
                            let acknowledged = match helper
                                .call(agent_rust_helper::Operation::AckUpdateOutcome {
                                    version: result.version.clone(),
                                })
                                .await
                            {
                                Ok(_) => true,
                                Err(e) => {
                                    eprintln!("update outcome acknowledgement failed: {e}");
                                    false
                                }
                            };
                            if acknowledged {
                                let _ =
                                    fs::remove_file(config.state_dir.join("pending-update.json"));
                            }
                        }
                    }
                }
            }
        }
        if config.shadow_mode {
            tokio::select! { _ = tokio::time::sleep(Duration::from_millis(config.heartbeat_interval_ms)) => {}, _ = shutdown_signal() => return Ok(()) }
            continue;
        }
        let lease = tokio::select! { result = client.lease(&identity) => result, _ = shutdown_signal() => return Ok(()) };
        let lease = match lease {
            Ok(lease) => lease,
            Err(e) => {
                if e.is_implementation_fenced() {
                    eprintln!("agent implementation fenced by server during job lease; backing off until the fence clears");
                }
                if backoff_or_shutdown(&mut failures, "job lease", &e).await {
                    return Ok(());
                }
                continue;
            }
        };
        failures = 0;
        for job in lease.data.jobs {
            match run_job(&client, &identity, &registry, job, &inventory_tx).await {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(e) => eprintln!("job handling failed: {e}"),
            }
        }
        tokio::select! { _ = tokio::time::sleep(Duration::from_millis(config.heartbeat_interval_ms)) => {}, _ = shutdown_signal() => return Ok(()) }
    }
}

fn nginx_edge_available() -> bool {
    verified_capability_file(std::path::Path::new("/usr/sbin/nginx"), true)
        && verified_real_nginx_dir(std::path::Path::new("/etc/nginx/mnscloud"))
}

fn certbot_available() -> bool {
    if !nginx_edge_available() {
        return false;
    }
    let text = fs::read_to_string(agent_rust_handlers_runtime::nginx_edge::AGENT_CONFIG_PATH)
        .unwrap_or_default();
    let section = agent_rust_handlers_runtime::nginx_edge::ini_section(&text, "certbot");
    let configured = section
        .get("command")
        .map(String::as_str)
        .unwrap_or("certbot");
    ["/usr/bin/certbot", "/snap/bin/certbot"]
        .iter()
        .any(|path| {
            (configured == "certbot" || configured == *path)
                && verified_capability_file(std::path::Path::new(path), true)
        })
}

fn website_site_available() -> bool {
    verified_capability_file(
        std::path::Path::new("/opt/mnscloud/mnscloud-webapps/scripts/site-install.sh"),
        true,
    ) && verified_capability_file(
        std::path::Path::new("/opt/mnscloud/mnscloud-webapps/scripts/site-remove.sh"),
        true,
    ) && verified_capability_file(
        std::path::Path::new("/etc/mnscloud/webapps/webapps.env"),
        false,
    )
}

fn verified_real_nginx_dir(path: &std::path::Path) -> bool {
    fs::symlink_metadata(path)
        .map(|metadata| {
            metadata.file_type().is_dir() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0
        })
        .unwrap_or(false)
}

fn filesystem_transfer_runtime_available() -> bool {
    cfg!(target_os = "linux")
}

struct SelfUpdateHandler {
    state_dir: std::path::PathBuf,
    releases_root: std::path::PathBuf,
    update_source: String,
    api_config: AgentConfig,
    identity: StoredIdentity,
    helper: agent_rust_core::helper_client::HelperClient,
}
fn validate_runtime_update(
    product: &str,
    target_ref: &str,
    target_version: Option<&str>,
) -> Result<String, HandlerError> {
    if product != "mnscloud-agent-rust" {
        return Err(HandlerError::Message(format!(
            "Unsupported runtime update product: {product}."
        )));
    }
    if !target_ref.starts_with('v') || semver::Version::parse(&target_ref[1..]).is_err() {
        return Err(HandlerError::Message(format!(
            "Invalid runtime update ref: {}",
            if target_ref.is_empty() {
                "empty"
            } else {
                target_ref
            }
        )));
    }
    let version = target_version.unwrap_or(&target_ref[1..]);
    let parsed = semver::Version::parse(version)
        .map_err(|_| HandlerError::Message("Invalid runtime update target version.".into()))?;
    if target_ref != format!("v{parsed}") {
        return Err(HandlerError::Message(
            "Runtime update target version/ref mismatch.".into(),
        ));
    }
    Ok(parsed.to_string())
}

fn self_update(version: &str, config_path: &str) -> Result<Value, Box<dyn std::error::Error>> {
    let version = semver::Version::parse(version)
        .map_err(|_| "--to must be a valid semantic version")?
        .to_string();
    let config = AgentConfig::from_file(config_path)?;
    let source: Box<dyn ReleaseSource + Send + Sync> = if config.update_source == "api" {
        let stored_identity = identity::load(&config.identity_path)?.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "stored identity is required for API self-update",
            )
        })?;
        Box::new(update::ApiPackageSource::new(&config, stored_identity)?)
    } else {
        Box::new(update::LocalDirSource {
            root: config.update_source.trim_start_matches("dir:").into(),
        })
    };
    let helper = agent_rust_core::helper_client::HelperClient::new(
        agent_rust_helper::DEFAULT_SOCKET,
        Duration::from_secs(10),
    );
    let target_ref = format!("v{version}");
    let pending_path = config.state_dir.join("pending-update.json");
    // Running as root: create the shared staging directory for the agent user, so later updates
    // the agent stages itself still work. lchown never follows a planted symlink.
    let staging_root = config.state_dir.join("staging");
    match installer::create_dir_mode(&staging_root, 0o750) {
        Ok(()) => {
            use std::os::unix::fs::MetadataExt;
            let owner = fs::metadata(&config.state_dir)?;
            std::os::unix::fs::lchown(&staging_root, Some(owner.uid()), Some(owner.gid()))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let staging = config.state_dir.join("staging").join(&version);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime
        .block_on(update::orchestrate(
            source.as_ref(),
            &helper,
            &version,
            &staging,
            &pending_path,
            &config.releases_root,
            String::new(),
            None,
            target_ref.clone(),
            None,
        ))
        .map_err(std::io::Error::other)?;
    Ok(serde_json::json!({
        "product": "mnscloud-agent-rust",
        "targetRef": target_ref,
        "targetVersion": version,
        "scheduled": true
    }))
}

impl agent_rust_handlers_base::CapabilityHandler for SelfUpdateHandler {
    fn id(&self) -> &'static str {
        "runtime.update"
    }
    fn capability(&self) -> &'static str {
        "mnscloud.agent.update"
    }
    fn execute(
        &self,
        job: HandlerJob,
        progress: Arc<dyn ProgressReporter>,
    ) -> agent_rust_handlers_base::HandlerFuture {
        let state = self.state_dir.clone();
        let releases_root = self.releases_root.clone();
        let update_source = self.update_source.clone();
        let api_config = self.api_config.clone();
        let identity = self.identity.clone();
        let helper = self.helper.clone();
        Box::pin(async move {
            let product = job
                .product
                .clone()
                .or_else(|| {
                    job.payload
                        .get("product")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| "mnscloud-agent-rust".into());
            let mut disk_check_value = None;
            if product != "mnscloud-agent-rust" {
                let requested = RuntimeProduct::parse(&product)
                    .filter(|value| *value != RuntimeProduct::Agent)
                    .ok_or_else(|| {
                        HandlerError::Message(format!(
                            "Unsupported runtime update product: {product}."
                        ))
                    })?;
                let storage_product = if product_spec(requested).is_some() {
                    requested
                } else if agent_rust_handlers_runtime::alias_webapp(requested).is_some() {
                    RuntimeProduct::Webapps
                } else {
                    return Err(HandlerError::Message(format!(
                        "Unsupported runtime update product: {product}."
                    )));
                };
                if !runtime_product_available(storage_product) {
                    return Err(HandlerError::Message(format!(
                        "Agent capability is disabled: {}.",
                        product_spec(storage_product).map_or("unknown", |spec| spec.capability)
                    )));
                }
                let release_bytes = job
                    .payload
                    .get("targetArtifactSizeBytes")
                    .and_then(|value| {
                        value
                            .as_u64()
                            .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
                    });
                let required_bytes =
                    agent_rust_handlers_runtime::required_free_bytes(release_bytes);
                let response = helper
                    .call_with_timeout(
                        agent_rust_helper::Operation::RuntimeDiskCheck {
                            product: storage_product,
                            required_bytes,
                        },
                        agent_rust_helper::DNS_UPDATE_TIMEOUT + Duration::from_secs(30),
                    )
                    .await
                    .map_err(|error| HandlerError::Message(error.to_string()))?;
                let check = match response.result {
                    Some(agent_rust_helper::ResultValue::DiskCheck(check)) => check,
                    _ => {
                        return Err(HandlerError::Message(
                            "helper returned an unexpected disk check result".into(),
                        ))
                    }
                };
                if !check.ok {
                    return Err(HandlerError::Coded {
                        code: agent_rust_handlers_runtime::INSUFFICIENT_DISK.into(),
                        message: agent_rust_handlers_runtime::insufficient_disk_message(
                            product_spec(storage_product)
                                .map_or(product.as_str(), |spec| spec.label),
                            &check,
                        ),
                    });
                }
                disk_check_value = Some(
                    serde_json::to_value(check)
                        .map_err(|error| HandlerError::Message(error.to_string()))?,
                );
            }
            if product == "mnscloud-dns" {
                if !runtime_product_available(RuntimeProduct::Dns) {
                    return Err(HandlerError::Message(
                        "Agent capability is disabled: mnscloud.dns.update.".into(),
                    ));
                }
                let target_ref = job
                    .target_ref
                    .clone()
                    .or_else(|| {
                        job.payload
                            .get("targetRef")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    })
                    .unwrap_or_default();
                let (bundle_path, bundle_sha256) = if update_source == "api" {
                    let source = update::ApiPackageSource::new(&api_config, identity.clone())
                        .map_err(|error| HandlerError::Message(error.to_string()))?;
                    source
                        .download_runtime_package(
                            "mnscloud-dns",
                            job.target_version
                                .as_deref()
                                .unwrap_or_else(|| target_ref.trim_start_matches('v')),
                            &state,
                        )
                        .await
                        .unwrap_or_default()
                        .map(|(path, digest)| {
                            (Some(path.to_string_lossy().into_owned()), Some(digest))
                        })
                        .unwrap_or((None, None))
                } else {
                    (None, None)
                };
                let response = helper
                    .call_with_timeout(
                        agent_rust_helper::Operation::DnsProductUpdate {
                            job_uuid: job.job_uuid.clone(),
                            target_ref,
                            bundle_path: bundle_path.clone(),
                            bundle_sha256,
                        },
                        agent_rust_helper::DNS_UPDATE_TIMEOUT + Duration::from_secs(30),
                    )
                    .await
                    .map_err(|error| HandlerError::Message(error.to_string()));
                if let Some(path) = bundle_path {
                    let _ = fs::remove_file(path);
                }
                let response = response?;
                return match response.result {
                    Some(agent_rust_helper::ResultValue::ProductUpdate(step)) if step.code == 0 => {
                        let housekeeping = helper.call_with_timeout(
                            agent_rust_helper::Operation::RuntimeHousekeeping { product: RuntimeProduct::Dns },
                            agent_rust_helper::DNS_UPDATE_TIMEOUT + Duration::from_secs(30),
                        ).await.map_err(|error| HandlerError::Message(error.to_string()))?;
                        let housekeeping = match housekeeping.result {
                            Some(agent_rust_helper::ResultValue::Housekeeping(report)) => report,
                            _ => return Err(HandlerError::Message("helper returned an unexpected housekeeping result".into())),
                        };
                        Ok(serde_json::json!({
                            "product": "mnscloud-dns",
                            "targetRef": job.target_ref.clone().or_else(|| job.payload.get("targetRef").and_then(Value::as_str).map(str::to_owned)).unwrap_or_default(),
                            "targetVersion": job.target_version.clone().or_else(|| job.payload.get("targetVersion").and_then(Value::as_str).map(str::to_owned)).unwrap_or_default(),
                            "targetBuildRef": job.target_build_ref,
                            "installedRuntime": installed_runtime("mnscloud-dns", "/opt/mnscloud/mnscloud-dns"),
                            "scheduled": false,
                            "diskCheck": disk_check_value,
                            "housekeeping": housekeeping,
                            "stdout": step.stdout,
                            "stderr": step.stderr
                        }))
                    }
                    Some(agent_rust_helper::ResultValue::ProductUpdate(step)) => Err(
                        HandlerError::Coded {
                            code: agent_rust_handlers_runtime::RUNTIME_UPDATE_FAILED.into(),
                            message: format!(
                                "mnscloud-dns updater exited with code {}.\nstdout:\n{}\nstderr:\n{}",
                                step.code, step.stdout, step.stderr
                            ),
                        },
                    ),
                    _ => Err(HandlerError::Message(
                        "helper returned an unexpected DNS update result".to_string(),
                    )),
                };
            }
            if product != "mnscloud-agent-rust" {
                let requested_product = RuntimeProduct::parse(&product)
                    .filter(|value| *value != RuntimeProduct::Agent)
                    .ok_or_else(|| {
                        HandlerError::Message(format!(
                            "Unsupported runtime update product: {product}."
                        ))
                    })?;
                let runtime_product = if product_spec(requested_product).is_some() {
                    requested_product
                } else if agent_rust_handlers_runtime::alias_webapp(requested_product).is_some() {
                    RuntimeProduct::Webapps
                } else {
                    return Err(HandlerError::Message(format!(
                        "Unsupported runtime update product: {product}."
                    )));
                };
                let spec = product_spec(runtime_product).ok_or_else(|| {
                    HandlerError::Message(format!("Unsupported runtime update product: {product}."))
                })?;
                if !runtime_product_available(runtime_product) {
                    return Err(HandlerError::Message(format!(
                        "Agent capability is disabled: {}.",
                        spec.capability
                    )));
                }
                let target_ref = job
                    .target_ref
                    .clone()
                    .or_else(|| {
                        job.payload
                            .get("targetRef")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    })
                    .unwrap_or_default();
                let target_version = job.target_version.clone().or_else(|| {
                    job.payload
                        .get("targetVersion")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                });
                let request = agent_rust_helper::Operation::ProductUpdate {
                    job_uuid: job.job_uuid.clone(),
                    product: runtime_product,
                    target_ref: target_ref.clone(),
                    target_version: target_version.clone(),
                    artifact_sha256: job
                        .payload
                        .get("targetArtifactSha256")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    artifact_name: job
                        .payload
                        .get("targetArtifactName")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    artifact_url: job
                        .payload
                        .get("targetArtifactUrl")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    artifact_size_bytes: job.payload.get("targetArtifactSizeBytes").and_then(
                        |value| {
                            value
                                .as_u64()
                                .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
                        },
                    ),
                    app: job
                        .payload
                        .get("app")
                        .and_then(Value::as_str)
                        .and_then(agent_rust_handlers_runtime::Webapp::parse)
                        .or_else(|| agent_rust_handlers_runtime::alias_webapp(requested_product)),
                    app_ref: job
                        .payload
                        .get("appRef")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    app_artifact_sha256: job
                        .payload
                        .get("appArtifactSha256")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    bundle_path: None,
                    bundle_sha256: None,
                };
                let (bundle_path, bundle_sha256) = if update_source == "api"
                    && matches!(
                        runtime_product,
                        RuntimeProduct::Dns | RuntimeProduct::IspEdge
                    ) {
                    let source = update::ApiPackageSource::new(&api_config, identity.clone())
                        .map_err(|error| HandlerError::Message(error.to_string()))?;
                    source
                        .download_runtime_package(
                            product.as_str(),
                            target_version
                                .as_deref()
                                .unwrap_or_else(|| target_ref.trim_start_matches('v')),
                            &state,
                        )
                        .await
                        .unwrap_or_default()
                        .map(|(path, digest)| {
                            (Some(path.to_string_lossy().into_owned()), Some(digest))
                        })
                        .unwrap_or((None, None))
                } else {
                    (None, None)
                };
                let request = match request {
                    agent_rust_helper::Operation::ProductUpdate {
                        job_uuid,
                        product,
                        target_ref,
                        target_version,
                        artifact_sha256,
                        artifact_name,
                        artifact_url,
                        artifact_size_bytes,
                        app,
                        app_ref,
                        app_artifact_sha256,
                        ..
                    } => agent_rust_helper::Operation::ProductUpdate {
                        job_uuid,
                        product,
                        target_ref,
                        target_version,
                        artifact_sha256,
                        artifact_name,
                        artifact_url,
                        artifact_size_bytes,
                        app,
                        app_ref,
                        app_artifact_sha256,
                        bundle_path: bundle_path.clone(),
                        bundle_sha256: bundle_sha256.clone(),
                    },
                    _ => unreachable!(),
                };
                let response = helper
                    .call_with_timeout(
                        request,
                        agent_rust_helper::DNS_UPDATE_TIMEOUT + Duration::from_secs(30),
                    )
                    .await
                    .map_err(|error| HandlerError::Message(error.to_string()));
                if let Some(path) = bundle_path {
                    let _ = fs::remove_file(path);
                }
                let response = response?;
                return match response.result {
                    Some(agent_rust_helper::ResultValue::ProductUpdate(step)) if step.code == 0 => {
                        let housekeeping = helper
                            .call_with_timeout(
                                agent_rust_helper::Operation::RuntimeHousekeeping {
                                    product: runtime_product,
                                },
                                agent_rust_helper::DNS_UPDATE_TIMEOUT + Duration::from_secs(30),
                            )
                            .await
                            .map_err(|error| HandlerError::Message(error.to_string()))?;
                        let housekeeping = match housekeeping.result {
                            Some(agent_rust_helper::ResultValue::Housekeeping(report)) => report,
                            _ => {
                                return Err(HandlerError::Message(
                                    "helper returned an unexpected housekeeping result".into(),
                                ))
                            }
                        };
                        Ok(serde_json::json!({
                            "product": product,
                            "targetRef": target_ref,
                            "targetVersion": target_version,
                            "targetBuildRef": job.target_build_ref,
                            "installedRuntime": installed_runtime(product.as_str(), spec.checkout_path),
                            "scheduled": false,
                            "diskCheck": disk_check_value,
                            "housekeeping": housekeeping,
                            "stdout": step.stdout,
                            "stderr": step.stderr
                        }))
                    }
                    Some(agent_rust_helper::ResultValue::ProductUpdate(step)) => {
                        Err(HandlerError::Coded {
                            code: agent_rust_handlers_runtime::RUNTIME_UPDATE_FAILED.into(),
                            message: format!(
                                "{} updater exited with code {}.\nstdout:\n{}\nstderr:\n{}",
                                spec.label, step.code, step.stdout, step.stderr
                            ),
                        })
                    }
                    _ => Err(HandlerError::Message(
                        "helper returned an unexpected runtime update result".into(),
                    )),
                };
            }
            if state.join("pending-update.json").is_file() {
                return Err(HandlerError::Message(
                    "runtime update already in progress; pending-update.json is retained".into(),
                ));
            }
            if let Ok(response) = helper.call(agent_rust_helper::Operation::Ping).await {
                if let Some(agent_rust_helper::ResultValue::Version {
                    update_in_progress: true,
                    ..
                }) = response.result
                {
                    return Err(HandlerError::Message(
                        "runtime update already in progress; helper watchdog is armed".into(),
                    ));
                }
            }
            let target_ref = job
                .target_ref
                .clone()
                .or_else(|| {
                    job.payload
                        .get("targetRef")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_default();
            let supplied_version = job.target_version.clone().or_else(|| {
                job.payload
                    .get("targetVersion")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            });
            let version =
                validate_runtime_update(&product, &target_ref, supplied_version.as_deref())?;
            progress
                .report("scheduling", 40, Some("Rust Agent update started."))
                .await?;
            let staging = state.join("staging").join(&version);
            let source: Box<dyn ReleaseSource + Send + Sync> = if update_source == "api" {
                Box::new(
                    update::ApiPackageSource::new(&api_config, identity.clone())
                        .map_err(|e| HandlerError::Message(e.to_string()))?,
                )
            } else {
                Box::new(update::LocalDirSource {
                    root: update_source.trim_start_matches("dir:").into(),
                })
            };
            update::orchestrate(
                source.as_ref(),
                &helper,
                &version,
                &staging,
                &state.join("pending-update.json"),
                &releases_root,
                job.job_uuid,
                job.lease_token,
                target_ref.clone(),
                job.target_build_ref.clone(),
            )
            .await
            .map_err(HandlerError::Message)?;
            Ok(serde_json::json!({
                "product": product,
                "targetRef": target_ref,
                "targetVersion": version,
                "targetBuildRef": job.target_build_ref,
                "installedRuntime": null,
                "scheduled": true,
                "diskCheck": null,
                "housekeeping": null,
                "stdout": "",
                "stderr": "",
            }))
        })
    }
}

const LEASE_SECONDS: u64 = 30;

async fn wait_for_shutdown_grace<F>(future: F, grace: Duration) -> Result<Value, HandlerError>
where
    F: std::future::Future<Output = Result<Value, HandlerError>>,
{
    tokio::time::timeout(grace, future)
        .await
        .map_err(|_| HandlerError::Interrupted)?
}

struct ApiProgress {
    client: ProtocolClient,
    identity: StoredIdentity,
    job_uuid: String,
    job_type: String,
    lease_token: Option<String>,
}
impl ProgressReporter for ApiProgress {
    fn report(
        &self,
        step: &str,
        percent: u8,
        message: Option<&str>,
    ) -> agent_rust_handlers_base::HandlerFuture {
        let client = self.client.clone();
        let identity = self.identity.clone();
        let request = ProgressRequest {
            job_uuid: self.job_uuid.clone(),
            job_type: self.job_type.clone(),
            lease_token: self.lease_token.clone(),
            step: Some(step.into()),
            percent: Some(percent),
            message: message.map(str::to_owned),
        };
        Box::pin(async move {
            client
                .progress(&request, &identity)
                .await
                .map(|_| serde_json::Value::Null)
                .map_err(|e| HandlerError::Message(e.to_string()))
        })
    }
}

async fn run_job(
    client: &ProtocolClient,
    identity: &StoredIdentity,
    registry: &HandlerRegistry,
    job: agent_rust_core::LeasedJob,
    inventory_tx: &tokio::sync::mpsc::Sender<serde_json::Value>,
) -> Result<bool, Box<dyn std::error::Error>> {
    let handler_id = job
        .action
        .as_deref()
        .or(job.command.as_deref())
        .unwrap_or(&job.job_type);
    let Some(handler) = registry
        .find(handler_id)
        .or_else(|| registry.find(&job.job_type))
    else {
        client
            .fail(
                &FailRequest {
                    job_uuid: job.job_uuid,
                    job_type: job.job_type,
                    lease_token: job.lease_token,
                    error_code: Some(JOB_FAILED_ERROR.into()),
                    message: Some("No handler is registered for this job type.".into()),
                    result: None,
                },
                identity,
            )
            .await?;
        return Ok(false);
    };
    let reporter = Arc::new(ApiProgress {
        client: client.clone(),
        identity: identity.clone(),
        job_uuid: job.job_uuid.clone(),
        job_type: job.job_type.clone(),
        lease_token: job.lease_token.clone(),
    });
    let ticker_reporter = reporter.clone();
    let ticker = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs((LEASE_SECONDS / 3).max(1)));
        interval.tick().await;
        loop {
            interval.tick().await;
            let _ = ticker_reporter
                .report("running", 0, Some("Job is still running."))
                .await;
        }
    });
    let payload = job
        .payload
        .clone()
        .unwrap_or(Value::Object(Default::default()));
    let handler_future = handler.execute(
        HandlerJob {
            job_uuid: job.job_uuid.clone(),
            lease_token: job.lease_token.clone(),
            action: job.action.clone().or(job.command.clone()),
            payload,
            product: job.product.clone(),
            target_ref: job.target_ref.clone(),
            target_version: job.target_version.clone(),
            target_build_ref: job.target_build_ref.clone(),
            stage: job.stage.clone(),
            schema_sha256: job.schema_sha256.clone(),
            scopes_json: job.scopes_json.clone(),
            db_release_tag: job.db_release_tag.clone(),
            secret_delivery: job.secret_delivery.clone(),
        },
        reporter,
    );
    tokio::pin!(handler_future);
    let result = tokio::select! {
        result = &mut handler_future => (false, result),
        _ = shutdown_signal() => {
            let result = wait_for_shutdown_grace(handler_future.as_mut(), Duration::from_secs(10)).await;
            (true, result)
        }
    };
    ticker.abort();
    let (stopping, outcome) = result;
    if job.job_type == LOGS_REFRESH_JOB_TYPE {
        // Parity with the Deno Agent: the API settles this job at lease time and has no
        // completion branch for it, so the outcome is only logged locally.
        match &outcome {
            Ok(_) => eprintln!("logs configuration refresh started (job {})", job.job_uuid),
            Err(error) => {
                eprintln!(
                    "logs configuration refresh unavailable (job {}): {error}",
                    job.job_uuid
                )
            }
        }
        return Ok(stopping);
    }
    match outcome {
        Ok(value) => {
            if (job.job_type == DATABASE_PRINCIPAL_JOB_TYPE
                || job.job_type == AUTHENTICATION_DATABASE_JOB_TYPE
                || job.job_type == AUTHENTICATION_LIFECYCLE_JOB_TYPE)
                && value.get("__reported").and_then(Value::as_bool) == Some(true)
            {
                return Ok(stopping);
            }
            let reboot_scheduled = job.job_type == "cyber.security"
                && value.get("rebootScheduled").and_then(Value::as_bool) == Some(true);
            if job.job_type == "linux.package.install" {
                let _ = inventory_tx
                    .send(serde_json::json!({"__refreshNow": true}))
                    .await;
            }
            let (result, extra) = if job.job_type == "dns.monitor" {
                match value {
                    Value::Object(object) => (None, Some(object)),
                    value => (Some(value), None),
                }
            } else {
                (Some(value), None)
            };
            client
                .complete(
                    &CompleteRequest {
                        job_uuid: job.job_uuid,
                        job_type: job.job_type,
                        lease_token: job.lease_token,
                        result,
                        extra,
                        message: None,
                    },
                    identity,
                )
                .await?;
            if reboot_scheduled {
                let helper = agent_rust_core::helper_client::HelperClient::new(
                    agent_rust_helper::DEFAULT_SOCKET,
                    Duration::from_secs(60),
                );
                let _ = helper
                    .call(agent_rust_helper::Operation::CyberSecurity {
                        action: agent_rust_helper::CyberSecurityAction::ScheduleReboot,
                        backend: "dpkg".into(),
                        scope: agent_rust_helper::CyberSecurityScope::All,
                        packages: Vec::new(),
                        timeout_seconds: 60,
                    })
                    .await;
            }
        }
        Err(error) => {
            if job.job_type == "dns.probe" && error.to_string() == "invalid probe target" {
                client
                    .complete(
                        &CompleteRequest {
                            job_uuid: job.job_uuid,
                            job_type: job.job_type,
                            lease_token: job.lease_token,
                            result: None,
                            extra: Some(
                                [(
                                    "errorCode".to_string(),
                                    serde_json::json!("DNS_PROBE_INVALID_TARGET"),
                                )]
                                .into_iter()
                                .collect(),
                            ),
                            message: None,
                        },
                        identity,
                    )
                    .await?;
                return Ok(stopping);
            }
            let filesystem_failure = job.job_type == "filesystem.transfer" && !stopping;
            let cyber_failure = job.job_type == "cyber.security";
            client
                .fail(
                    &FailRequest {
                        job_uuid: job.job_uuid,
                        job_type: job.job_type,
                        lease_token: job.lease_token,
                        error_code: Some(
                            if stopping {
                                SHUTDOWN_JOB_ERROR
                            } else if let HandlerError::Coded { code, .. } = &error {
                                code.as_str()
                            } else if filesystem_failure {
                                "FILESYSTEM_TRANSFER_FAILED"
                            } else if cyber_failure
                                && matches!(&error, HandlerError::InvalidRequest(_))
                            {
                                "CYBER_PATCH_INVALID_REQUEST"
                            } else if cyber_failure
                                && job.action.as_deref().or(job.command.as_deref())
                                    == Some(network_device::NETWORK_DEVICE_COMMAND)
                            {
                                network_device::NETWORK_DEVICE_FAILURE
                            } else if cyber_failure {
                                "CYBER_COMMAND_FAILED"
                            } else {
                                JOB_FAILED_ERROR
                            }
                            .into(),
                        ),
                        message: Some(if filesystem_failure {
                            "The bounded filesystem transfer did not complete.".into()
                        } else {
                            error.to_string().chars().take(500).collect()
                        }),
                        result: None,
                    },
                    identity,
                )
                .await?;
        }
    }
    Ok(stopping)
}
fn heartbeat_request(
    registry: &HandlerRegistry,
    security_inventory: Option<Value>,
    openvault_status: Option<Value>,
) -> HeartbeatRequest {
    let host = agent_rust_host::collect();
    let snapshot = serde_json::to_value(&host.host_snapshot).ok();
    HeartbeatRequest {
        implementation: Some("rust".into()),
        protocol_version: Some(1),
        hardening: Some(
            fs::read_to_string("/etc/mnscloud/agent-rust/hardening")
                .unwrap_or_else(|_| "none".into())
                .trim()
                .to_owned(),
        ),
        libc: Some("musl-static".into()),
        kernel: agent_rust_host::kernel_release().ok(),
        name: Some("mnscloud-agent-rust".into()),
        hostname: Some(hostname()),
        version: Some(AGENT_VERSION.into()),
        build_ref: Some(env!("MNSCLOUD_AGENT_GIT_REF").into()),
        build_date: (env!("MNSCLOUD_AGENT_BUILD_DATE") != "unknown")
            .then(|| env!("MNSCLOUD_AGENT_BUILD_DATE").into()),
        uptime_seconds: Some(
            host.resources
                .iter()
                .find(|r| r.kind == "system" && r.name == "host")
                .and_then(|r| r.values.get("uptime_seconds"))
                .copied()
                .unwrap_or(0.0) as u64,
        ),
        capabilities: Some(
            registry
                .capabilities()
                .into_iter()
                .map(|v| (v, true))
                .collect::<BTreeMap<_, _>>(),
        ),
        os: Some("linux".into()),
        recordings_roots: FILESYSTEM_ROOTS
            .iter()
            .all(|path| std::path::Path::new(path).is_dir())
            .then(|| {
                FILESYSTEM_ROOTS
                    .iter()
                    .map(|path| (*path).to_owned())
                    .collect()
            }),
        host_metrics: serde_json::to_value(host).ok(),
        host_snapshot: snapshot,
        security_inventory,
        openvault_status,
        ..Default::default()
    }
}

#[cfg(test)]
mod filesystem_transfer_tests {
    use super::filesystem_transfer_runtime_available;

    #[test]
    fn filesystem_transfer_capability_depends_on_runtime_not_roots() {
        assert_eq!(
            filesystem_transfer_runtime_available(),
            cfg!(target_os = "linux")
        );
    }
}
/// Waits a full-jitter backoff after a failed API call; returns true when shutdown was requested.
async fn backoff_or_shutdown(attempt: &mut u32, what: &str, error: &dyn std::fmt::Display) -> bool {
    let delay = agent_rust_handlers_base::full_jitter_backoff(*attempt, jitter_unit());
    *attempt = attempt.saturating_add(1);
    eprintln!(
        "{what} failed, retrying in {} ms: {error}",
        delay.as_millis()
    );
    tokio::select! { _ = tokio::time::sleep(delay) => false, _ = shutdown_signal() => true }
}

/// A value in [0, 1) for backoff jitter; it needs spread across hosts, not cryptographic quality.
fn jitter_unit() -> f64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    f64::from(nanos % 1_000_000) / 1_000_000.0
}

/// Set once by the signal listener; every `shutdown_signal()` waits on it.
static SHUTDOWN: std::sync::OnceLock<tokio::sync::watch::Receiver<bool>> =
    std::sync::OnceLock::new();

/// Registers SIGTERM and SIGINT once, at start-up. A signal stream created per wait would miss a
/// signal delivered while the agent is inside an API call (tokio's handler swallows it), and
/// systemd would then kill the agent after its stop timeout.
fn install_shutdown_listener() {
    let (sender, receiver) = tokio::sync::watch::channel(false);
    if SHUTDOWN.set(receiver).is_err() {
        return;
    }
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        let mut interrupt = signal(SignalKind::interrupt()).expect("SIGINT handler");
        tokio::spawn(async move {
            tokio::select! { _ = term.recv() => {}, _ = interrupt.recv() => {} }
            let _ = sender.send(true);
        });
    }
    #[cfg(not(unix))]
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = sender.send(true);
    });
}

async fn shutdown_signal() {
    match SHUTDOWN.get() {
        Some(receiver) => {
            let mut receiver = receiver.clone();
            let _ = receiver.wait_for(|stop| *stop).await;
        }
        None => std::future::pending().await,
    }
}
fn hostname() -> String {
    agent_rust_host::hostname()
}

fn enrollment_uuid_path(state_dir: &std::path::Path) -> std::path::PathBuf {
    state_dir.join("enrollment-agent-uuid")
}

fn load_or_create_enrollment_uuid(state_dir: &std::path::Path) -> std::io::Result<uuid::Uuid> {
    installer::create_dir_mode_if_missing(state_dir, 0o750)?;
    let path = enrollment_uuid_path(state_dir);
    if let Ok(value) = fs::read_to_string(&path) {
        if let Ok(uuid) = uuid::Uuid::parse_str(value.trim()) {
            return Ok(uuid);
        }
        let _ = fs::remove_file(&path);
    }
    loop {
        let uuid = uuid::Uuid::new_v4();
        let temporary = state_dir.join(format!(".enrollment-agent-uuid-{}", uuid::Uuid::new_v4()));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        use std::io::Write;
        file.write_all(uuid.to_string().as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        if nix::unistd::geteuid().is_root() {
            use std::os::unix::fs::MetadataExt;
            let owner = fs::metadata(state_dir)?;
            std::os::unix::fs::fchown(&file, Some(owner.uid()), Some(owner.gid()))?;
        }
        match fs::rename(&temporary, &path) {
            Ok(()) => {
                fs::File::open(state_dir)?.sync_all()?;
                return Ok(uuid);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&temporary);
                if let Ok(value) = fs::read_to_string(&path) {
                    if let Ok(existing) = uuid::Uuid::parse_str(value.trim()) {
                        return Ok(existing);
                    }
                }
            }
            Err(error) => {
                let _ = fs::remove_file(&temporary);
                return Err(error);
            }
        }
    }
}

fn clear_enrollment_uuid(state_dir: &std::path::Path) -> std::io::Result<()> {
    match fs::remove_file(enrollment_uuid_path(state_dir)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn unix_timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sigterm_outside_a_wait_still_stops_the_agent() {
        install_shutdown_listener();
        tokio::task::yield_now().await;
        // Delivered while nothing awaits shutdown_signal(), as during an API call.
        nix::sys::signal::raise(nix::sys::signal::Signal::SIGTERM).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        tokio::time::timeout(Duration::from_secs(2), shutdown_signal())
            .await
            .expect("a SIGTERM received earlier must be remembered");
    }

    #[tokio::test]
    async fn api_failures_back_off_instead_of_stopping() {
        for _ in 0..100 {
            let unit = jitter_unit();
            assert!((0.0..1.0).contains(&unit));
        }
        let mut attempt = 0;
        let started = std::time::Instant::now();
        // The result depends on the process-wide shutdown state another test may set; only the
        // retry bookkeeping and the first delay bound are checked here.
        let _ = backoff_or_shutdown(&mut attempt, "heartbeat", &"offline").await;
        assert_eq!(attempt, 1);
        assert!(started.elapsed() <= Duration::from_millis(1_100));
    }

    #[tokio::test]
    async fn slow_handler_is_interrupted_after_grace() {
        let slow = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            Ok(Value::Null)
        };
        let result = wait_for_shutdown_grace(slow, Duration::from_millis(1)).await;
        assert!(matches!(result, Err(HandlerError::Interrupted)));
        assert_eq!(SHUTDOWN_JOB_ERROR, "AGENT_SHUTDOWN_INTERRUPTED");
    }

    #[test]
    fn runtime_update_validation_matches_deno_guards() {
        assert_eq!(
            validate_runtime_update("mnscloud-agent-rust", "v1.2.3", Some("1.2.3")).unwrap(),
            "1.2.3"
        );
        assert_eq!(
            validate_runtime_update("mnscloud-agent", "v1.2.3", Some("1.2.3"))
                .unwrap_err()
                .to_string(),
            "Unsupported runtime update product: mnscloud-agent."
        );
        assert!(validate_runtime_update("mnscloud-agent-rust", "../v1.2.3", None).is_err());
        assert!(validate_runtime_update("mnscloud-agent-rust", "v1.2.3", Some("1.2.4")).is_err());
    }

    #[test]
    fn r5_1_runtime_capabilities_are_not_advertised() {
        let registry = HandlerRegistry::new();
        assert!(!registry.capabilities().iter().any(|capability| capability
            .starts_with("mnscloud.")
            && capability.ends_with(".update")));
    }

    #[test]
    fn database_capabilities_are_independent() {
        assert_eq!(
            database_principal_capability(true, false),
            Some(DATABASE_PRINCIPAL_CAPABILITY)
        );
        assert_eq!(
            database_principal_capability(false, true),
            Some(MODULE_DATABASE_CREDENTIAL_CAPABILITY)
        );
        assert_eq!(database_principal_capability(false, false), None);
    }

    #[test]
    fn runtime_reconcile_success_is_enriched_with_product_and_release_tag() {
        let value = enrich_runtime_reconcile_result(
            serde_json::json!({"ok": true, "outcome": "planned"}),
            "mnscloud-db".into(),
            "v0.1.400".into(),
        );
        assert_eq!(value["product"], "mnscloud-db");
        assert_eq!(value["releaseTag"], "v0.1.400");
        assert_eq!(value["outcome"], "planned");
    }

    #[test]
    fn enrollment_uuid_is_created_and_reused() {
        let dir = tempfile::tempdir().unwrap();
        let first = load_or_create_enrollment_uuid(dir.path()).unwrap();
        let second = load_or_create_enrollment_uuid(dir.path()).unwrap();
        assert_eq!(first, second);
        assert_eq!(
            fs::metadata(enrollment_uuid_path(dir.path()))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn enrollment_uuid_is_deleted_after_success() {
        let dir = tempfile::tempdir().unwrap();
        load_or_create_enrollment_uuid(dir.path()).unwrap();
        clear_enrollment_uuid(dir.path()).unwrap();
        assert!(!enrollment_uuid_path(dir.path()).exists());
    }

    #[test]
    fn website_site_staging_guard_removes_directory_on_error() {
        let temp = tempfile::tempdir().unwrap();
        let staging = temp.path().join("website-site-test");
        fs::create_dir(&staging).unwrap();
        {
            let _guard = WebsiteSiteStagingGuard(staging.clone());
            fs::write(staging.join("partial.tar.gz"), b"partial").unwrap();
        }
        assert!(!staging.exists());
    }

    #[test]
    fn r56_isp_edge_capability_truth_table_uses_deno_env_parser() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let temp = tempfile::Builder::new()
            .prefix("agent-rust-r56-isp-")
            .tempdir_in("/run")
            .unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let script = temp.path().join("update-isp-edge.sh");
        let env = temp.path().join("isp-edge.env");
        fs::write(&script, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
        for (contents, expected) in [
            ("ISP_EDGE_ENABLED=0\n", false),
            ("ISP_EDGE_ENABLED=1\n", true),
            ("# ISP_EDGE_ENABLED=1\n", false),
            ("export ISP_EDGE_ENABLED='0'\n", false),
            ("export ISP_EDGE_ENABLED='1'\n", true),
        ] {
            fs::write(&env, contents).unwrap();
            assert_eq!(isp_edge_available_at(&script, &env), expected);
        }
        fs::remove_file(&script).unwrap();
        fs::write(&env, "ISP_EDGE_ENABLED=1\n").unwrap();
        assert!(!isp_edge_available_at(&script, &env));
    }

    #[test]
    fn r56_authentication_lifecycle_payload_validation_accepts_both_uuid_forms() {
        let canonical = serde_json::json!({
            "action": "rotate",
            "serverUUID": "11111111-2222-3333-4444-555555555555",
            "leaseUUID": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        });
        assert!(
            authentication_lifecycle_request("99999999888877776666555555555555", &canonical)
                .is_some()
        );
        let compact = serde_json::json!({
            "action": "uninstall",
            "serverUUID": "11111111222233334444555555555555",
            "leaseUUID": "aaaaaaaaBBBBccccDDDDeeeeeeeeeeee",
        });
        assert!(
            authentication_lifecycle_request("99999999888877776666555555555555", &compact)
                .is_some()
        );
        assert!(authentication_lifecycle_request(
            "99999999888877776666555555555555",
            &serde_json::json!({
                "action": "delete",
                "serverUUID": "not-a-uuid",
                "leaseUUID": "not-a-uuid"
            })
        )
        .is_none());
    }

    #[test]
    fn r56_adapter_api_base_accepts_both_configured_forms() {
        // The authentication adapters normalize either form; Rust passes the Deno-style origin.
        assert_eq!(
            adapter_api_base("https://api.example/api/v1"),
            "https://api.example"
        );
        assert_eq!(
            adapter_api_base("https://api.example/api/v1/"),
            "https://api.example"
        );
        assert_eq!(
            adapter_api_base("https://api.example/"),
            "https://api.example"
        );
        assert_eq!(
            adapter_api_base("https://api.example"),
            "https://api.example"
        );
    }

    #[test]
    fn r56_openvault_result_merge_overrides_adapter_fields() {
        let result = openvault_tls_result(
            serde_json::json!({
                "secretServerUUID": "adapter",
                "command": "adapter",
                "status": "adapter",
                "certificatePEM": "PEM"
            }),
            "requested",
            true,
        )
        .unwrap();
        assert_eq!(result["secretServerUUID"], "requested");
        assert_eq!(result["command"], OPENVAULT_TLS_ROTATE);
        assert_eq!(result["status"], "success");
        assert_eq!(result["certificatePEM"], "PEM");
        assert!(openvault_tls_result(Value::String("bad".into()), "", false).is_err());
    }
}
