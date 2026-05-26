use axum::extract::State;
use axum::response::Json;
use axum::routing::get;
use axum::Router;
use serde_json::{json, Value};
use std::sync::Arc;

use crate::control::SharedState;

pub fn create_router(state: Arc<SharedState>) -> Router {
    Router::new()
        .route("/api/status", get(status))
        .route("/api/proxies", get(proxies))
        .route("/api/clients", get(clients))
        .route("/metrics", get(metrics))
        .with_state(state)
}

async fn status(State(state): State<Arc<SharedState>>) -> Json<Value> {
    Json(json!({
        "clients_connected": state.metrics.clients_connected.get(),
        "proxies_active": state.metrics.proxies_active.get(),
    }))
}

async fn proxies(State(state): State<Arc<SharedState>>) -> Json<Value> {
    let count = state.proxy_manager.proxy_count().await;
    Json(json!({ "count": count }))
}

async fn clients(State(state): State<Arc<SharedState>>) -> Json<Value> {
    let count = state.clients.read().await.len();
    Json(json!({ "count": count }))
}

async fn metrics(State(state): State<Arc<SharedState>>) -> String {
    use prometheus::Encoder;
    let encoder = prometheus::TextEncoder::new();
    let metric_families = state.metrics.registry.gather();
    let mut buffer = Vec::new();
    encoder.encode(&metric_families, &mut buffer).unwrap();
    String::from_utf8(buffer).unwrap()
}
