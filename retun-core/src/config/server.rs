use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub bind_addr: String,
    pub bind_port: u16,

    #[serde(default)]
    pub kcp: Option<KcpConfig>,

    #[serde(default)]
    pub web: Option<WebConfig>,

    pub auth: AuthConfig,

    #[serde(default)]
    pub log: Option<LogConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KcpConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub bind_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebConfig {
    #[serde(default = "default_web_addr")]
    pub addr: String,
    #[serde(default = "default_web_port")]
    pub port: u16,
    #[serde(default = "default_admin")]
    pub user: String,
    #[serde(default = "default_admin")]
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthConfig {
    pub token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
    #[serde(default)]
    pub file: String,
    #[serde(default = "default_max_days")]
    pub max_days: u32,
}

fn default_true() -> bool { true }
fn default_web_addr() -> String { "127.0.0.1".into() }
fn default_web_port() -> u16 { 7500 }
fn default_admin() -> String { "admin".into() }
fn default_log_level() -> String { "info".into() }
fn default_max_days() -> u32 { 3 }

impl ServerConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.auth.token.is_empty() {
            return Err("auth.token must not be empty".into());
        }
        if self.bind_port == 0 {
            return Err("bind_port must not be 0".into());
        }
        Ok(())
    }
}
