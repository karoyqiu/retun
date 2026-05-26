use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, Mutex, Notify};

use retun_core::config::ClientConfig;
use retun_core::proto::frame::Frame;

use crate::connector;
use crate::control::ClientControl;

pub async fn run(config: ClientConfig) -> anyhow::Result<()> {
    tracing::info!(
        "connecting to {}:{}",
        config.server_addr,
        config.server_port
    );

    // Channel for ReqWorkConn notifications from the control session.
    let (work_conn_tx, work_conn_rx) = mpsc::channel::<Frame>(32);

    // Shared session_id — populated by the control session after login.
    let session_id: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let session_ready: Arc<Notify> = Arc::new(Notify::new());

    // Spawn control session in the background.
    let control_config = config.clone();
    let session_id_for_control = session_id.clone();
    let ready_for_control = session_ready.clone();
    let control_handle = tokio::spawn(async move {
        let mut control = ClientControl::new(control_config);
        let _ = control.run(work_conn_tx, session_id_for_control, Some(&ready_for_control)).await;
    });

    // Spawn visitor listeners.
    for visitor_config in &config.visitors {
        let vc = visitor_config.clone();
        let server_addr = config.server_addr.clone();
        let server_port = config.server_port;
        let session_id = session_id.clone();
        let ready = session_ready.clone();
        tokio::spawn(async move {
            // Wait for the control session to establish.
            let notified = tokio::time::timeout(Duration::from_secs(30), ready.notified()).await;
            if notified.is_err() {
                tracing::error!(visitor = %vc.name, "timed out waiting for session_id");
                return;
            }
            let sid = session_id.lock().await.clone();
            if sid.is_empty() {
                tracing::error!(visitor = %vc.name, "session_id not yet available, cannot start visitor");
                return;
            }
            let result = if vc.proxy_type == "xtcp" {
                crate::visitor::run_xtcp_visitor(&vc, &server_addr, server_port, &sid).await
            } else {
                crate::visitor::run_visitor(&vc, &server_addr, server_port, &sid).await
            };
            if let Err(e) = result {
                tracing::error!(visitor = %vc.name, "visitor error: {e}");
            }
        });
    }

    // Handle work connection requests from the control session.
    let proxy_configs = config.proxies.clone();
    let server_addr = config.server_addr.clone();
    let server_port = config.server_port;
    let session_id = session_id.clone();
    let work_handler = tokio::spawn(async move {
        handle_work_conn_requests(
            work_conn_rx,
            &proxy_configs,
            &server_addr,
            server_port,
            &session_id,
        )
        .await
    });

    // Wait for ctrl-c.
    tokio::signal::ctrl_c().await?;
    tracing::info!("shutdown signal received, stopping client");

    // Abort control session (which closes the server connection).
    control_handle.abort();

    // Give in-flight work connections a deadline to finish.
    let deadline = tokio::time::timeout(Duration::from_secs(10), async {
        work_handler.abort();
        // Wait briefly for any spawned proxy tasks to drain.
        tokio::time::sleep(Duration::from_secs(2)).await;
    })
    .await;

    if deadline.is_err() {
        tracing::warn!("shutdown deadline exceeded, forcing exit");
    }

    tracing::info!("client stopped");
    Ok(())
}

async fn handle_work_conn_requests(
    mut rx: mpsc::Receiver<Frame>,
    proxy_configs: &[retun_core::config::ProxyConfig],
    server_addr: &str,
    server_port: u16,
    session_id: &Arc<Mutex<String>>,
) {
    while let Some(_frame) = rx.recv().await {
        let sid = session_id.lock().await.clone();
        if sid.is_empty() {
            tracing::warn!("received ReqWorkConn but session_id not yet available");
            continue;
        }

        let addr = format!("{server_addr}:{server_port}");
        match connector::connect("tcp", addr.parse().unwrap()).await {
            Ok(stream) => {
                let proxies = proxy_configs.to_vec();
                let sid = sid.clone();
                tokio::spawn(async move {
                    if let Err(e) =
                        crate::proxy::handle_work_conn_for_proxy(stream, &proxies, &sid).await
                    {
                        tracing::warn!("work conn error: {e}");
                    }
                });
            }
            Err(e) => {
                tracing::warn!("failed to open work connection to server: {e}");
            }
        }
    }
}
