use prometheus::{histogram_opts, Histogram, IntCounter, IntGauge, Registry};

pub struct Metrics {
    pub registry: Registry,

    pub clients_connected: IntGauge,
    pub proxies_active: IntGauge,
    pub visitors_active: IntGauge,

    pub bytes_relayed_total: IntCounter,
    pub connections_total: IntCounter,
    pub connection_errors_total: IntCounter,

    pub relay_duration: Histogram,
}

impl Metrics {
    pub fn new() -> Self {
        let registry = Registry::new();

        let clients_connected =
            IntGauge::new("retun_clients_connected", "Number of connected clients").unwrap();
        let proxies_active =
            IntGauge::new("retun_proxies_active", "Number of active proxies").unwrap();
        let visitors_active =
            IntGauge::new("retun_visitors_active", "Number of active visitors").unwrap();

        let bytes_relayed_total =
            IntCounter::new("retun_bytes_relayed_total", "Total bytes relayed").unwrap();
        let connections_total =
            IntCounter::new("retun_connections_total", "Total connections handled").unwrap();
        let connection_errors_total =
            IntCounter::new("retun_connection_errors_total", "Total connection errors").unwrap();

        let relay_duration = Histogram::with_opts(histogram_opts!(
            "retun_relay_duration_seconds",
            "Duration of relay connections"
        ))
        .unwrap();

        registry
            .register(Box::new(clients_connected.clone()))
            .unwrap();
        registry.register(Box::new(proxies_active.clone())).unwrap();
        registry.register(Box::new(visitors_active.clone())).unwrap();
        registry
            .register(Box::new(bytes_relayed_total.clone()))
            .unwrap();
        registry
            .register(Box::new(connections_total.clone()))
            .unwrap();
        registry
            .register(Box::new(connection_errors_total.clone()))
            .unwrap();
        registry
            .register(Box::new(relay_duration.clone()))
            .unwrap();

        Self {
            registry,
            clients_connected,
            proxies_active,
            visitors_active,
            bytes_relayed_total,
            connections_total,
            connection_errors_total,
            relay_duration,
        }
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}
