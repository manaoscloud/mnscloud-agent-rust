use clap::{Parser, Subcommand};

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
    Run,
    Helper,
    Install,
    Migrate,
    RollbackToDeno,
    Version,
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Command::Version => {
            println!(
                r#"{{"name":"mnscloud-agent-rust","version":"{}","target":"{}","gitRef":"{}","buildDate":"{}","implementation":"rust","protocolVersion":1}}"#,
                env!("CARGO_PKG_VERSION"),
                env!("BUILD_TARGET"),
                option_env!("GIT_REF").unwrap_or("unknown"),
                option_env!("BUILD_DATE").unwrap_or("unknown")
            );
        }
        _ => {
            eprintln!("not implemented in R0");
            std::process::exit(2);
        }
    }
}
