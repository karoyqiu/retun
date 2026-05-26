use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: String,
    pub secret_key: String,
    pub local_ip: String,
    pub local_port: u16,

    #[serde(default)]
    pub use_encryption: bool,

    #[serde(default)]
    pub use_compression: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisitorConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: String,
    pub secret_key: String,
    pub bind_addr: String,
    pub bind_port: u16,
    pub server_name: String,

    #[serde(default)]
    pub fallback_to: Option<String>,
}

impl ProxyConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.name.is_empty() {
            return Err("proxy name must not be empty".into());
        }
        if !matches!(self.proxy_type.as_str(), "stcp" | "xtcp") {
            return Err(format!("proxy '{}' has unsupported type '{}' (supported: stcp, xtcp)", self.name, self.proxy_type));
        }
        if self.secret_key.is_empty() {
            return Err(format!("proxy '{}' secret_key must not be empty", self.name));
        }
        if self.local_port == 0 {
            return Err(format!("proxy '{}' local_port must not be 0", self.name));
        }
        Ok(())
    }
}

impl VisitorConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.name.is_empty() {
            return Err("visitor name must not be empty".into());
        }
        if !matches!(self.proxy_type.as_str(), "stcp" | "xtcp") {
            return Err(format!("visitor '{}' has unsupported type '{}' (supported: stcp, xtcp)", self.name, self.proxy_type));
        }
        if self.secret_key.is_empty() {
            return Err(format!("visitor '{}' secret_key must not be empty", self.name));
        }
        if self.bind_port == 0 {
            return Err(format!("visitor '{}' bind_port must not be 0", self.name));
        }
        Ok(())
    }
}
