mod api;
mod control;
mod proxy;
mod service;

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "retuns", version, about = "retun reverse proxy server")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    #[arg(short = 'c', long, default_value = "retuns.toml")]
    config: PathBuf,

    #[arg(long)]
    log_level: Option<String>,

    #[arg(long, default_value = "text")]
    log_format: String,
}

#[derive(Subcommand)]
enum Commands {
    Status,
    Proxies,
    Clients,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    let config_str = std::fs::read_to_string(&cli.config)
        .map_err(|e| anyhow::anyhow!("failed to read config {}: {}", cli.config.display(), e))?;
    let config: retun_core::config::ServerConfig = toml::from_str(&config_str)?;
    config.validate().map_err(|e| anyhow::anyhow!("invalid config: {}", e))?;

    init_tracing(
        cli.log_level
            .as_deref()
            .or_else(|| config.log.as_ref().map(|l| l.level.as_str()))
            .unwrap_or("info"),
        &cli.log_format,
    );

    match cli.command {
        Some(Commands::Status) => api_get(&config, "/api/status").await?,
        Some(Commands::Proxies) => api_get(&config, "/api/proxies").await?,
        Some(Commands::Clients) => api_get(&config, "/api/clients").await?,
        None => {
            tracing::info!(
                "starting retuns server on {}:{}",
                config.bind_addr,
                config.bind_port
            );
            service::run(config).await?;
        }
    }
    Ok(())
}

fn init_tracing(level: &str, format: &str) {
    use tracing_subscriber::{fmt, EnvFilter};
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));

    match format {
        "json" => {
            fmt().json().with_env_filter(filter).init();
        }
        _ => {
            fmt().with_env_filter(filter).init();
        }
    }
}

async fn api_get(
    config: &retun_core::config::ServerConfig,
    path: &str,
) -> anyhow::Result<()> {
    let web = config.web.as_ref();
    let addr = web.map(|w| w.addr.as_str()).unwrap_or("127.0.0.1");
    let port = web.map(|w| w.port).unwrap_or(7500);

    let mut stream = tokio::net::TcpStream::connect(format!("{}:{}", addr, port)).await?;
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n",
        path, addr, port
    );
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream.write_all(request.as_bytes()).await?;

    let mut response = Vec::new();
    stream.read_to_end(&mut response).await?;
    let body = String::from_utf8_lossy(&response);
    if let Some(idx) = body.find("\r\n\r\n") {
        println!("{}", &body[idx + 4..]);
    } else {
        println!("{}", body);
    }
    Ok(())
}
