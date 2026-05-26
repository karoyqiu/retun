use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};

use retun_core::metrics::Metrics;
use retun_core::proto::frame::Frame;
use retun_core::proto::msg::*;

pub struct ProxyEntry {
    pub name: String,
    pub proxy_type: String,
    pub secret_key: String,
    pub client_name: String,
    pub client_tx: mpsc::Sender<Frame>,
}

pub struct ProxyManager {
    proxies: RwLock<HashMap<String, ProxyEntry>>,
    metrics: Arc<Metrics>,
}

impl ProxyManager {
    pub fn new(metrics: Arc<Metrics>) -> Self {
        Self {
            proxies: RwLock::new(HashMap::new()),
            metrics,
        }
    }

    pub async fn register_proxy(
        &self,
        name: String,
        proxy_type: String,
        secret_key: String,
        client_name: String,
        client_tx: mpsc::Sender<Frame>,
    ) -> NewProxyResp {
        tracing::info!(client = %client_name, proxy = %name, "new proxy registered");

        let entry = ProxyEntry {
            name: name.clone(),
            proxy_type,
            secret_key,
            client_name,
            client_tx,
        };
        self.proxies.write().await.insert(name.clone(), entry);
        self.metrics.proxies_active.inc();

        NewProxyResp {
            name,
            error: String::new(),
        }
    }

    pub async fn unregister_proxy(&self, name: &str, client_name: &str) {
        let mut proxies = self.proxies.write().await;
        if let Some(entry) = proxies.get(name) {
            if entry.client_name == client_name {
                proxies.remove(name);
                self.metrics.proxies_active.dec();
                tracing::info!(client = %client_name, proxy = %name, "proxy closed");
            }
        }
    }

    pub async fn unregister_all_for_client(&self, client_name: &str) {
        let names: Vec<String> = self
            .proxies
            .read()
            .await
            .iter()
            .filter(|(_, v)| v.client_name == client_name)
            .map(|(k, _)| k.clone())
            .collect();
        let mut proxies = self.proxies.write().await;
        for name in &names {
            proxies.remove(name);
            self.metrics.proxies_active.dec();
        }
    }

    pub async fn proxy_count(&self) -> usize {
        self.proxies.read().await.len()
    }

    pub async fn handle_visitor(&self, nv: NewVisitor) -> NewVisitorResp {
        tracing::info!(visitor = %nv.name, proxy = %nv.proxy_name, "new visitor");

        let (secret_key_match, client_tx) = {
            let proxies = self.proxies.read().await;
            match proxies.get(&nv.proxy_name) {
                Some(entry) => (entry.secret_key == nv.secret_key, entry.client_tx.clone()),
                None => {
                    return NewVisitorResp {
                        name: nv.name,
                        error: "proxy not found".into(),
                    };
                }
            }
        };

        if !secret_key_match {
            return NewVisitorResp {
                name: nv.name,
                error: "invalid secret_key".into(),
            };
        }

        let req_frame = Frame::new(MSG_REQ_WORK_CONN, Vec::new());
        if let Err(e) = client_tx.send(req_frame).await {
            return NewVisitorResp {
                name: nv.name,
                error: format!("failed to request work conn: {}", e),
            };
        }

        NewVisitorResp {
            name: nv.name,
            error: String::new(),
        }
    }
}
