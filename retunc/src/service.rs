pub async fn run(config: retun_core::config::ClientConfig) -> anyhow::Result<()> {
    let addr = format!("{}:{}", config.server_addr, config.server_port);
    tracing::info!("connecting to {}", addr);

    tokio::signal::ctrl_c().await?;
    tracing::info!("shutting down");
    Ok(())
}
