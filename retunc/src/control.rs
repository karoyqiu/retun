use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::{SinkExt, StreamExt};
use retun_core::config::ClientConfig;
use retun_core::proto::crypto::{SessionCrypto, AES_256_GCM};
use retun_core::proto::frame::{Frame, FrameCodec};
use retun_core::proto::handshake::client_handshake;
use retun_core::proto::msg::*;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, Mutex, Notify};
use tokio_util::codec::Framed;

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(90);

pub struct ClientControl {
    config: ClientConfig,
    session_id: String,
}

impl ClientControl {
    pub fn new(config: ClientConfig) -> Self {
        Self {
            config,
            session_id: String::new(),
        }
    }

    pub async fn run(
        &mut self,
        work_conn_tx: mpsc::Sender<Frame>,
        shared_session_id: Arc<Mutex<String>>,
        session_ready: Option<&Notify>,
    ) -> anyhow::Result<()> {
        let mut backoff = Duration::from_secs(1);
        let max_backoff = Duration::from_secs(60);

        loop {
            let prev_session = self.session_id.clone();
            let result = self.connect_and_run(&work_conn_tx, &shared_session_id, session_ready).await;

            // Reset backoff if we had a working session (session_id changed = we logged in)
            if !self.session_id.is_empty() && self.session_id != prev_session {
                backoff = Duration::from_secs(1);
            }

            match result {
                Ok(()) => {
                    tracing::info!("control connection closed, reconnecting");
                }
                Err(e) => {
                    tracing::warn!("control connection error: {e}, reconnecting in {backoff:?}");
                }
            }

            // Clear shared session_id on disconnect so visitors/workers stop using stale ID
            {
                let mut sid = shared_session_id.lock().await;
                sid.clear();
            }
            self.session_id.clear();

            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(max_backoff);
        }
    }

    async fn connect_and_run(
        &mut self,
        work_conn_tx: &mpsc::Sender<Frame>,
        shared_session_id: &Arc<Mutex<String>>,
        session_ready: Option<&Notify>,
    ) -> anyhow::Result<()> {
        let addr = format!("{}:{}", self.config.server_addr, self.config.server_port)
            .parse()?;
        let stream = crate::connector::connect(&self.config.transport, addr).await?;
        let mut framed = Framed::new(stream, FrameCodec);

        // Handshake
        let handshake_result =
            client_handshake(&mut framed, &self.config.auth.token, &[AES_256_GCM]).await?;
        let mut crypto = handshake_result.crypto;

        // Login
        let login = Login {
            name: self.config.name.clone(),
            version: env!("CARGO_PKG_VERSION").into(),
            proxies: self
                .config
                .proxies
                .iter()
                .map(|p| ProxyEntry {
                    name: p.name.clone(),
                    proxy_type: p.proxy_type.clone(),
                    secret_key: p.secret_key.clone(),
                    local_ip: p.local_ip.clone(),
                    local_port: p.local_port,
                    use_encryption: p.use_encryption,
                    use_compression: p.use_compression,
                })
                .collect(),
        };
        send_message(&mut framed, &mut crypto, Message::Login(login)).await?;

        // Message loop with heartbeat
        let mut last_pong = Instant::now();
        let mut heartbeat_interval = tokio::time::interval_at(
            tokio::time::Instant::now() + HEARTBEAT_INTERVAL,
            HEARTBEAT_INTERVAL,
        );

        loop {
            tokio::select! {
                frame = framed.next() => {
                    match frame {
                        Some(Ok(frame)) => {
                            let decrypted = crypto.decrypt(&frame.payload)?;
                            let msg = Message::decode(frame.msg_type, &decrypted)?;
                            match msg {
                                Message::LoginResp(resp) => {
                                    if resp.error.is_empty() {
                                        self.session_id = resp.session_id;
                                        tracing::info!("logged in, session_id={}", self.session_id);
                                        // Propagate to shared Arc so visitors/workers can use it
                                        *shared_session_id.lock().await = self.session_id.clone();
                                        if let Some(notify) = session_ready {
                                            notify.notify_waiters();
                                        }
                                    } else {
                                        anyhow::bail!("login rejected: {}", resp.error);
                                    }
                                }
                                Message::Pong(_) => {
                                    last_pong = Instant::now();
                                }
                                Message::ReqWorkConn(_) => {
                                    tracing::debug!("server requested work connection");
                                    let _ = work_conn_tx
                                        .send(Frame::new(MSG_REQ_WORK_CONN, Vec::new()))
                                        .await;
                                }
                                Message::NewVisitorResp(resp) => {
                                    if resp.error.is_empty() {
                                        tracing::info!(visitor = %resp.name, "visitor accepted");
                                    } else {
                                        tracing::warn!(visitor = %resp.name, "visitor rejected: {}", resp.error);
                                    }
                                }
                                _ => {
                                    tracing::debug!("unhandled message type: {}", frame.msg_type);
                                }
                            }
                        }
                        Some(Err(e)) => return Err(e.into()),
                        None => return Ok(()),
                    }
                }
                _ = heartbeat_interval.tick() => {
                    if last_pong.elapsed() > HEARTBEAT_TIMEOUT {
                        anyhow::bail!("heartbeat timeout");
                    }
                    let ping = Ping {
                        timestamp: std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)?
                            .as_secs(),
                    };
                    send_message(&mut framed, &mut crypto, Message::Ping(ping)).await?;
                }
            }
        }
    }
}

async fn send_message<S: AsyncRead + AsyncWrite + Unpin>(
    framed: &mut Framed<S, FrameCodec>,
    crypto: &mut SessionCrypto,
    msg: Message,
) -> anyhow::Result<()> {
    let payload = msg.encode();
    let encrypted = crypto.encrypt(&payload)?;
    framed.send(Frame::new(msg.msg_type(), encrypted)).await?;
    Ok(())
}
