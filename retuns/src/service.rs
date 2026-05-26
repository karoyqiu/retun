use retun_core::transport::{Listener, Transport};

pub async fn run(config: retun_core::config::ServerConfig) -> anyhow::Result<()> {
    let transport = retun_core::transport::tcp::TcpTransport;
    let addr = format!("{}:{}", config.bind_addr, config.bind_port).parse()?;
    let listener = transport.bind(addr).await?;
    tracing::info!("listening on {}", listener.local_addr()?);

    tokio::signal::ctrl_c().await?;
    tracing::info!("shutting down");
    Ok(())
}
