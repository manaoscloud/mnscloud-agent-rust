use agent_rust_core::{
    client::ProtocolClient,
    config::AgentConfig,
    identity::{self, StoredIdentity},
    CompleteRequest, FailRequest, HeartbeatRequest, ProgressRequest,
};
use agent_rust_handlers_base::{
    HandlerError, HandlerRegistry, ProgressReporter, JOB_FAILED_ERROR, SHUTDOWN_JOB_ERROR,
};
use clap::{Parser, Subcommand};
use serde_json::Value;
use std::{collections::BTreeMap, fs, sync::Arc, time::Duration};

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
    Install,
    Migrate,
    RollbackToDeno,
    Version,
}

fn main() {
    match Cli::parse().command {
        Command::Version => println!(
            r#"{{"name":"mnscloud-agent-rust","version":"{}","target":"{}","gitRef":"{}","buildDate":"{}","implementation":"rust","protocolVersion":1}}"#,
            env!("MNSCLOUD_AGENT_VERSION"),
            env!("BUILD_TARGET"),
            env!("MNSCLOUD_AGENT_GIT_REF"),
            env!("MNSCLOUD_AGENT_BUILD_DATE")
        ),
        Command::Run { config, identity } => run(&config, identity.as_deref()),
        Command::Helper => helper(),
        _ => {
            eprintln!("not implemented in R1a");
            std::process::exit(2);
        }
    }
}

fn helper() -> ! {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let config = agent_rust_helper::HelperConfig {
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
        if let Err(e) = run_loop(config).await {
            eprintln!("agent stopped: {e}");
            std::process::exit(1);
        }
    });
    unreachable!()
}

async fn run_loop(config: AgentConfig) -> Result<(), Box<dyn std::error::Error>> {
    let client = ProtocolClient::new(&config)?;
    let mut stored = identity::load(&config.identity_path)?;
    if stored.is_none() {
        if let Some(token) = config.enrollment_token.as_deref() {
            let request = serde_json::json!({"enrollmentToken": token, "agentUUID": uuid::Uuid::new_v4(), "hostname": hostname()});
            let response = client.enroll(&request).await?;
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
                stored = Some(value);
            }
        }
    }
    let Some(identity) = stored else {
        return Err("no identity and no enrollment token configured".into());
    };
    let registry = HandlerRegistry::new();
    loop {
        let request = heartbeat_request(&registry);
        client.heartbeat(&request, &identity).await?;
        let lease = tokio::select! { result = client.lease(&identity) => result?, _ = shutdown_signal() => return Ok(()) };
        for job in lease.data.jobs.into_iter().take(1) {
            if run_job(&client, &identity, &registry, job).await? {
                return Ok(());
            }
        }
        tokio::select! { _ = tokio::time::sleep(Duration::from_millis(config.heartbeat_interval_ms)) => {}, _ = shutdown_signal() => return Ok(()) }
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
) -> Result<bool, Box<dyn std::error::Error>> {
    let Some(handler) = registry.find(&job.job_type) else {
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
    let payload = job.payload.unwrap_or(Value::Object(Default::default()));
    let handler_future = handler.execute(payload, reporter);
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
    match outcome {
        Ok(value) => {
            client
                .complete(
                    &CompleteRequest {
                        job_uuid: job.job_uuid,
                        job_type: job.job_type,
                        lease_token: job.lease_token,
                        result: Some(value),
                        message: None,
                    },
                    identity,
                )
                .await?;
        }
        Err(error) => {
            client
                .fail(
                    &FailRequest {
                        job_uuid: job.job_uuid,
                        job_type: job.job_type,
                        lease_token: job.lease_token,
                        error_code: Some(
                            if stopping {
                                SHUTDOWN_JOB_ERROR
                            } else {
                                JOB_FAILED_ERROR
                            }
                            .into(),
                        ),
                        message: Some(error.to_string()),
                        result: None,
                    },
                    identity,
                )
                .await?;
        }
    }
    Ok(stopping)
}
fn heartbeat_request(registry: &HandlerRegistry) -> HeartbeatRequest {
    let host = agent_rust_host::collect();
    let snapshot = serde_json::to_value(&host.host_snapshot).ok();
    HeartbeatRequest {
        implementation: Some("rust".into()),
        protocol_version: Some(1),
        hardening: Some("unknown".into()),
        libc: Some("musl-static".into()),
        kernel: agent_rust_host::kernel_release().ok(),
        name: Some("mnscloud-agent-rust".into()),
        hostname: Some(hostname()),
        version: Some(env!("MNSCLOUD_AGENT_VERSION").into()),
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
        host_metrics: serde_json::to_value(host).ok(),
        host_snapshot: snapshot,
        ..Default::default()
    }
}
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
fn hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .map(|v| v.trim().to_owned())
        .unwrap_or_else(|_| "mnscloud-agent-rust".into())
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
