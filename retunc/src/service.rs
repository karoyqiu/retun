use tokio::sync::mpsc;

use retun_core::config::ClientConfig;

use crate::control::ClientControl;

pub async fn run(config: ClientConfig) -> anyhow::Result<()> {
    tracing::info!(
        "connecting to {}:{}",
        config.server_addr,
        config.server_port
    );

    let (work_conn_tx, _work_conn_rx) = mpsc::channel::<retun_core::proto::frame::Frame>(32);

    let mut control = ClientControl::new(config);
    control.run(work_conn_tx).await?;

    Ok(())
}
