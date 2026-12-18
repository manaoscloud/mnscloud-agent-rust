use agent_rust_core::{
    client::ProtocolClient,
    config::AgentConfig,
    identity::{self, StoredIdentity},
    FailRequest, HeartbeatRequest,
};
use agent_rust_handlers_base::{HandlerRegistry, UNSUPPORTED_JOB_ERROR};
use clap::{Parser, Subcommand};
use std::{collections::BTreeMap, fs, time::Duration};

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
        _ => {
            eprintln!("not implemented in R1a");
            std::process::exit(2);
        }
    }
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
            if registry.find(&job.job_type).is_none() {
                client
                    .fail(
                        &FailRequest {
                            job_type: job.job_type,
                            lease_token: job.lease_token,
                            error_code: Some(UNSUPPORTED_JOB_ERROR.into()),
                            message: Some("No handler is registered for this job type.".into()),
                            result: None,
                        },
                        &identity,
                    )
                    .await?;
            }
        }
        tokio::select! { _ = tokio::time::sleep(Duration::from_millis(config.heartbeat_interval_ms)) => {}, _ = shutdown_signal() => return Ok(()) }
    }
}
fn heartbeat_request(registry: &HandlerRegistry) -> HeartbeatRequest {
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
        uptime_seconds: Some(agent_rust_host::collect().uptime_seconds),
        capabilities: Some(
            registry
                .capabilities()
                .into_iter()
                .map(|v| (v, true))
                .collect::<BTreeMap<_, _>>(),
        ),
        os: Some("linux".into()),
        host_metrics: serde_json::to_value(agent_rust_host::collect()).ok(),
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
