mod client;
mod proxy;
mod server;

pub use client::ClientConfig;
pub use proxy::{ProxyConfig, VisitorConfig};
pub use server::ServerConfig;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_server_config_minimal() {
        let toml_str = r#"
bind_addr = "0.0.0.0"
bind_port = 7000

[auth]
token = "test-token"
"#;
        let config: ServerConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(config.bind_addr, "0.0.0.0");
        assert_eq!(config.bind_port, 7000);
        assert_eq!(config.auth.token, "test-token");
    }

    #[test]
    fn parse_server_config_rejects_empty_token() {
        let toml_str = r#"
bind_addr = "0.0.0.0"
bind_port = 7000

[auth]
token = ""
"#;
        let config: ServerConfig = toml::from_str(toml_str).unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn parse_client_config_with_proxies() {
        let toml_str = r#"
server_addr = "1.2.3.4"
server_port = 7000
transport = "tcp"

[auth]
token = "test-token"

[[proxy]]
name = "ssh"
type = "stcp"
secret_key = "abc123"
local_ip = "127.0.0.1"
local_port = 22

[[visitor]]
name = "ssh-visit"
type = "stcp"
secret_key = "abc123"
bind_addr = "127.0.0.1"
bind_port = 6000
server_name = "my-server"
"#;
        let config: ClientConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(config.server_addr, "1.2.3.4");
        assert_eq!(config.proxies.len(), 1);
        assert_eq!(config.visitors.len(), 1);
        assert_eq!(config.proxies[0].name, "ssh");
        assert_eq!(config.visitors[0].server_name, "my-server");
    }
}
