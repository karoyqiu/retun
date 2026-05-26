use std::collections::HashMap;
use std::sync::Arc;

use futures::{SinkExt, StreamExt};
use rand::RngCore;
use retun_core::auth::TokenAuth;
use retun_core::metrics::Metrics;
use retun_core::proto::crypto::SessionCrypto;
use retun_core::proto::frame::{Frame, FrameCodec};
use retun_core::proto::msg::*;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio_util::codec::Framed;

use crate::proxy::ProxyManager;

pub struct SharedState {
    pub proxy_manager: Arc<ProxyManager>,
    pub clients: RwLock<HashMap<String, mpsc::Sender<Frame>>>,
    pub metrics: Arc<Metrics>,
    pub auth: TokenAuth,
}

pub struct ControlSession<S: AsyncRead + AsyncWrite + Unpin> {
    framed: Framed<S, FrameCodec>,
    crypto: SessionCrypto,
    client_name: Option<String>,
    state: Arc<SharedState>,
    work_conn_tx: mpsc::Sender<Frame>,
    work_conn_rx: Mutex<mpsc::Receiver<Frame>>,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> ControlSession<S> {
    pub fn new(
        framed: Framed<S, FrameCodec>,
        crypto: SessionCrypto,
        state: Arc<SharedState>,
    ) -> Self {
        let (work_conn_tx, work_conn_rx) = mpsc::channel(32);
        Self {
            framed,
            crypto,
            client_name: None,
            state,
            work_conn_tx,
            work_conn_rx: Mutex::new(work_conn_rx),
        }
    }

    pub fn work_conn_sender(&self) -> mpsc::Sender<Frame> {
        self.work_conn_tx.clone()
    }

    fn client_name_str(&self) -> &str {
        self.client_name
            .as_deref()
            .unwrap_or("<unknown>")
    }

    pub async fn run(&mut self) -> anyhow::Result<()> {
        let result = self.message_loop().await;

        if let Some(ref name) = self.client_name {
            self.state.clients.write().await.remove(name);
            self.state.metrics.clients_connected.dec();
            self.state
                .proxy_manager
                .unregister_all_for_client(name)
                .await;
        }

        result
    }

    async fn message_loop(&mut self) -> anyhow::Result<()> {
        loop {
            tokio::select! {
                frame = self.framed.next() => {
                    match frame {
                        Some(Ok(frame)) => self.handle_frame(frame).await?,
                        Some(Err(e)) => return Err(e.into()),
                        None => return Ok(()),
                    }
                }
                work_frame = async {
                    let mut rx = self.work_conn_rx.lock().await;
                    rx.recv().await
                } => {
                    match work_frame {
                        Some(frame) => {
                            let payload = self.crypto.encrypt(&frame.payload)?;
                            self.framed.send(Frame::new(frame.msg_type, payload)).await?;
                        }
                        None => return Ok(()),
                    }
                }
            }
        }
    }

    async fn handle_frame(&mut self, frame: Frame) -> anyhow::Result<()> {
        let decrypted = self.crypto.decrypt(&frame.payload)?;
        let msg = Message::decode(frame.msg_type, &decrypted)?;

        match msg {
            Message::Login(login) => self.handle_login(login).await,
            Message::NewProxy(np) => self.handle_new_proxy(np).await,
            Message::CloseProxy(cp) => self.handle_close_proxy(cp).await,
            Message::NewVisitor(nv) => self.handle_new_visitor(nv).await,
            Message::Ping(ping) => self.handle_ping(ping).await,
            _ => {
                tracing::warn!(
                    client = %self.client_name_str(),
                    "unexpected message type: {}",
                    frame.msg_type
                );
                Ok(())
            }
        }
    }

    async fn handle_login(&mut self, login: Login) -> anyhow::Result<()> {
        tracing::info!(client = %login.name, "client logged in");

        // Atomic check + insert: acquire write lock once to avoid TOCTOU race.
        let mut clients = self.state.clients.write().await;
        if clients.contains_key(&login.name) {
            tracing::warn!(client = %login.name, "duplicate client name, rejecting");
            let resp = LoginResp {
                session_id: String::new(),
                error: "client name already connected".into(),
            };
            let payload = Message::LoginResp(resp).encode();
            let encrypted = self.crypto.encrypt(&payload)?;
            self.framed
                .send(Frame::new(MSG_LOGIN_RESP, encrypted))
                .await?;
            return Ok(());
        }

        let session_id = format!("{:016x}", rand::rng().next_u64());
        clients.insert(login.name.clone(), self.work_conn_sender());
        drop(clients); // Release lock before updating metrics

        self.client_name = Some(login.name);
        self.state.metrics.clients_connected.inc();

        let resp = LoginResp {
            session_id,
            error: String::new(),
        };
        self.send_message(Message::LoginResp(resp)).await
    }

    async fn handle_new_proxy(&mut self, np: NewProxy) -> anyhow::Result<()> {
        let resp = self
            .state
            .proxy_manager
            .register_proxy(
                np.name.clone(),
                np.proxy_type.clone(),
                np.secret_key,
                self.client_name_str().to_string(),
                self.work_conn_sender(),
            )
            .await;
        self.send_message(Message::NewProxyResp(resp)).await
    }

    async fn handle_close_proxy(&mut self, cp: CloseProxy) -> anyhow::Result<()> {
        self.state
            .proxy_manager
            .unregister_proxy(&cp.name, self.client_name_str())
            .await;
        Ok(())
    }

    async fn handle_new_visitor(&mut self, nv: NewVisitor) -> anyhow::Result<()> {
        let resp = self.state.proxy_manager.handle_visitor(nv).await;
        self.send_message(Message::NewVisitorResp(resp)).await
    }

    async fn handle_ping(&mut self, ping: Ping) -> anyhow::Result<()> {
        let pong = Pong {
            timestamp: ping.timestamp,
        };
        self.send_message(Message::Pong(pong)).await
    }

    async fn send_message(&mut self, msg: Message) -> anyhow::Result<()> {
        let payload = msg.encode();
        let encrypted = self.crypto.encrypt(&payload)?;
        let frame = Frame::new(msg.msg_type(), encrypted);
        self.framed.send(frame).await?;
        Ok(())
    }
}
