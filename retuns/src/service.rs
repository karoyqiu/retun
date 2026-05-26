use std::net::SocketAddr;
use std::sync::Arc;

use retun_core::auth::TokenAuth;
use retun_core::metrics::Metrics;
use retun_core::proto::crypto::AES_256_GCM;
use retun_core::proto::frame::FrameCodec;
use retun_core::proto::handshake::server_handshake;
use retun_core::transport::tcp::TcpTransport;
use retun_core::transport::{Listener, Transport};
use tokio_util::codec::Framed;

use crate::control::{ControlSession, SharedState};
use crate::proxy::ProxyManager;

pub async fn run(config: retun_core::config::ServerConfig) -> anyhow::Result<()> {
    let metrics = Arc::new(Metrics::new());
    let proxy_manager = Arc::new(ProxyManager::new(metrics.clone()));
    let auth = TokenAuth::new(&config.auth.token);

    let state = Arc::new(SharedState {
        proxy_manager,
        clients: Default::default(),
        metrics,
        auth,
    });

    // Start API server
    let api_state = state.clone();
    let web_addr = config
        .web
        .as_ref()
        .map(|w| format!("{}:{}", w.addr, w.port))
        .unwrap_or_else(|| "127.0.0.1:7500".to_string());
    let api_addr: SocketAddr = web_addr.parse()?;
    let _api_handle = tokio::spawn(async move {
        let app = crate::api::create_router(api_state);
        let listener = tokio::net::TcpListener::bind(api_addr).await.unwrap();
        tracing::info!("API listening on {}", api_addr);
        axum::serve(listener, app).await.unwrap();
    });

    // Accept loop with graceful shutdown
    let transport = TcpTransport;
    let bind_addr: SocketAddr = format!("{}:{}", config.bind_addr, config.bind_port).parse()?;
    let mut listener = transport.bind(bind_addr).await?;
    tracing::info!("listening on {}", listener.local_addr()?);

    let accept_result: anyhow::Result<()> = tokio::select! {
        result = async {
            loop {
                let (stream, addr) = listener.accept().await.map_err(anyhow::Error::from)?;
                let state = state.clone();

                tokio::spawn(async move {
                    tracing::info!(peer = %addr, "new connection");
                    let mut framed = Framed::new(stream, FrameCodec);

                    let (handshake_result, _client_hello) =
                        match server_handshake(&mut framed, &state.auth.token, AES_256_GCM).await {
                            Ok(r) => r,
                            Err(e) => {
                                tracing::warn!(peer = %addr, "handshake failed: {}", e);
                                return;
                            }
                        };

                    let mut session = ControlSession::new(framed, handshake_result.crypto, state);

                    if let Err(e) = session.run().await {
                        tracing::warn!("control session error: {}", e);
                    }
                });
            }
        } => result,
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("shutdown signal received, stopping server");
            Ok(())
        }
    };

    // Clean up: all state (clients map, proxy registrations) is dropped,
    // which closes connections. In-flight tasks finish naturally.
    accept_result
}
