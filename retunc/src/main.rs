mod connector;
mod control;
mod proxy;
mod service;
mod visitor;

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "retunc", version, about = "retun reverse proxy client")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    #[arg(short = 'c', long, default_value = "retunc.toml")]
    config: PathBuf,

    #[arg(long)]
    log_level: Option<String>,

    #[arg(long, default_value = "text")]
    log_format: String,
}

#[derive(Subcommand)]
enum Commands {
    Verify,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    let config_str = std::fs::read_to_string(&cli.config)
        .map_err(|e| anyhow::anyhow!("failed to read config {}: {}", cli.config.display(), e))?;
    let config: retun_core::config::ClientConfig = toml::from_str(&config_str)?;

    match cli.command {
        Some(Commands::Verify) => {
            config.validate().map_err(|e| anyhow::anyhow!("invalid config: {}", e))?;
            println!("config valid");
        }
        None => {
            config.validate().map_err(|e| anyhow::anyhow!("invalid config: {}", e))?;
            init_tracing(
                cli.log_level.as_deref().or_else(|| config.log.as_ref().map(|l| l.level.as_str())).unwrap_or("info"),
                &cli.log_format,
            );
            tracing::info!("starting retunc client, connecting to {}:{}", config.server_addr, config.server_port);
            service::run(config).await?;
        }
    }
    Ok(())
}

fn init_tracing(level: &str, format: &str) {
    use tracing_subscriber::{fmt, EnvFilter};
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(level));

    match format {
        "json" => {
            fmt().json().with_env_filter(filter).init();
        }
        _ => {
            fmt().with_env_filter(filter).init();
        }
    }
}
