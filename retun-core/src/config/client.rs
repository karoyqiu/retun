use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use super::proxy::{ProxyConfig, VisitorConfig};
use super::server::AuthConfig;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    #[serde(default = "default_name")]
    pub name: String,

    pub server_addr: String,
    pub server_port: u16,

    #[serde(default = "default_transport")]
    pub transport: String,

    pub auth: AuthConfig,

    #[serde(default)]
    pub nat: Option<NatConfig>,

    #[serde(default)]
    pub log: Option<super::server::LogConfig>,

    #[serde(default, rename = "proxy")]
    pub proxies: Vec<ProxyConfig>,

    #[serde(default, rename = "visitor")]
    pub visitors: Vec<VisitorConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatConfig {
    #[serde(default = "default_stun_server")]
    pub stun_server: String,
}

fn default_transport() -> String { "tcp".into() }
fn default_stun_server() -> String { "stun.easyvoip.com:3478".into() }
fn default_name() -> String {
    use std::fmt::Write;
    let mut buf = String::with_capacity(8);
    for byte in &rand::random::<[u8; 4]>() {
        write!(buf, "{byte:02x}").unwrap();
    }
    buf
}

impl ClientConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.auth.token.is_empty() {
            return Err("auth.token must not be empty".into());
        }
        if self.server_addr.is_empty() {
            return Err("server_addr must not be empty".into());
        }
        let mut names = HashSet::new();
        for p in &self.proxies {
            if !names.insert(&p.name) {
                return Err(format!("duplicate proxy name: {}", p.name));
            }
            p.validate()?;
        }
        for v in &self.visitors {
            if !names.insert(&v.name) {
                return Err(format!("duplicate visitor name: {}", v.name));
            }
            v.validate()?;
        }
        Ok(())
    }
}
