//! Webhook configuration

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use url::Host;

/// Webhook configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookConfig {
    /// Endpoint URL
    pub url: String,
    /// Secret key for HMAC signing
    #[serde(skip_serializing)]
    pub secret: String,
    /// Request timeout
    #[serde(with = "humantime_serde", default = "default_timeout")]
    pub timeout: Duration,
    /// Maximum retries
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    /// Initial retry delay
    #[serde(with = "humantime_serde", default = "default_retry_delay")]
    pub retry_delay: Duration,
    /// Whether webhook is enabled
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Custom headers
    #[serde(default)]
    pub headers: std::collections::HashMap<String, String>,
}

fn default_timeout() -> Duration {
    Duration::from_secs(30)
}

fn default_max_retries() -> u32 {
    3
}

fn default_retry_delay() -> Duration {
    Duration::from_secs(1)
}

fn default_enabled() -> bool {
    true
}

impl WebhookConfig {
    /// Create a new webhook config
    pub fn new(url: &str, secret: &str) -> Self {
        Self {
            url: url.to_string(),
            secret: secret.to_string(),
            timeout: default_timeout(),
            max_retries: default_max_retries(),
            retry_delay: default_retry_delay(),
            enabled: true,
            headers: std::collections::HashMap::new(),
        }
    }

    /// Set timeout
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Set max retries
    pub fn with_max_retries(mut self, retries: u32) -> Self {
        self.max_retries = retries;
        self
    }

    /// Set retry delay
    pub fn with_retry_delay(mut self, delay: Duration) -> Self {
        self.retry_delay = delay;
        self
    }

    /// Add a custom header
    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.insert(name.to_string(), value.to_string());
        self
    }

    /// Enable/disable
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    /// Validate the config
    pub fn validate(&self) -> Result<(), String> {
        if self.url.is_empty() {
            return Err("URL cannot be empty".to_string());
        }

        // Validate URL for SSRF prevention
        validate_url(&self.url)?;

        if self.secret.len() < 16 {
            return Err("Secret must be at least 16 characters".to_string());
        }

        Ok(())
    }
}

/// Validate a webhook URL to prevent SSRF attacks.
///
/// Checks that:
/// - The scheme is "https" (rejects "http")
/// - The host is not in a private/internal IP range and not a private hostname
///
/// Other names pass. [`WebhookDeliverer`](crate::delivery::WebhookDeliverer)
/// checks the addresses that it finds for them.
pub fn validate_url(url_str: &str) -> Result<(), String> {
    let parsed = url::Url::parse(url_str).map_err(|e| format!("Invalid URL: {}", e))?;

    // Require HTTPS
    if parsed.scheme() != "https" {
        return Err("URL scheme must be https".to_string());
    }

    let ip = match parsed.host() {
        Some(Host::Ipv4(ip)) => IpAddr::V4(ip),
        Some(Host::Ipv6(ip)) => IpAddr::V6(ip),
        Some(Host::Domain(name)) => {
            // Reject known private hostnames, also with the dot that ends a full name
            let name = name.trim_end_matches('.');
            let private = [".localhost", ".local", ".internal"];
            if name == "localhost" || private.iter().any(|end| name.ends_with(end)) {
                return Err(format!("URL hostname is not allowed: {}", name));
            }
            return Ok(());
        }
        None => return Err("URL must have a hostname".to_string()),
    };

    // Check the address against private IP ranges
    if is_private_ip(&ip) {
        return Err(format!("URL address is in a private IP range: {}", ip));
    }

    Ok(())
}

/// Check if an IP address is in a private/reserved range, so that it does not
/// belong to the public internet.
pub(crate) fn is_private_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ipv4) => is_private_ipv4(ipv4),
        IpAddr::V6(ipv6) => match ipv6.segments() {
            // ::ffff:0:0/96 and 64:ff9b::/96 (NAT64) stand for the IPv4 address at the end
            [0, 0, 0, 0, 0, 0xffff, _, _] | [0x64, 0xff9b, 0, 0, 0, 0, _, _] => {
                let [.., a, b, c, d] = ipv6.octets();
                is_private_ipv4(&Ipv4Addr::new(a, b, c, d))
            }
            // 2001::/23 (protocols), 2001:db8::/32 and 3fff::/20 (documentation)
            [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x3fff, 0..=0xfff, ..] => true,
            // 2002::/16 (tunnels to IPv4 addresses)
            [0x2002, ..] => true,
            // Everything public is in 2000::/3
            [first, ..] => first >> 13 != 1,
        },
    }
}

fn is_private_ipv4(ipv4: &Ipv4Addr) -> bool {
    let octets = ipv4.octets();
    // 0.0.0.0/8
    octets[0] == 0
    // 10.0.0.0/8
    || octets[0] == 10
    // 100.64.0.0/10 (shared, used by networks of clouds)
    || (octets[0] == 100 && (64..=127).contains(&octets[1]))
    // 127.0.0.0/8 (loopback)
    || octets[0] == 127
    // 169.254.0.0/16 (link-local)
    || (octets[0] == 169 && octets[1] == 254)
    // 172.16.0.0/12
    || (octets[0] == 172 && (16..=31).contains(&octets[1]))
    // 192.0.0.0/24 (protocols), 192.0.2.0/24 (documentation)
    || (octets[0] == 192 && octets[1] == 0 && [0, 2].contains(&octets[2]))
    // 192.88.99.0/24 (tunnels)
    || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
    // 192.168.0.0/16
    || (octets[0] == 192 && octets[1] == 168)
    // 198.18.0.0/15 (benchmarks)
    || (octets[0] == 198 && [18, 19].contains(&octets[1]))
    // 198.51.100.0/24 and 203.0.113.0/24 (documentation)
    || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
    || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
    // 224.0.0.0/4 (multicast), 240.0.0.0/4 (reserved, broadcast)
    || octets[0] >= 224
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            secret: String::new(),
            timeout: default_timeout(),
            max_retries: default_max_retries(),
            retry_delay: default_retry_delay(),
            enabled: true,
            headers: std::collections::HashMap::new(),
        }
    }
}

/// Serde module for humantime duration
mod humantime_serde {
    use serde::{Deserialize, Deserializer, Serializer};
    use std::time::Duration;

    pub fn serialize<S>(duration: &Duration, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&format!("{}s", duration.as_secs()))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Duration, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s: String = Deserialize::deserialize(deserializer)?;
        // Simple parsing: assume format like "30s", "5m", "1h"
        if let Some(secs) = s.strip_suffix('s') {
            secs.parse()
                .map(Duration::from_secs)
                .map_err(serde::de::Error::custom)
        } else if let Some(mins) = s.strip_suffix('m') {
            mins.parse::<u64>()
                .map(|m| Duration::from_secs(m * 60))
                .map_err(serde::de::Error::custom)
        } else if let Some(hours) = s.strip_suffix('h') {
            hours
                .parse::<u64>()
                .map(|h| Duration::from_secs(h * 3600))
                .map_err(serde::de::Error::custom)
        } else {
            Err(serde::de::Error::custom("Invalid duration format"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_webhook_config() {
        let config = WebhookConfig::new("https://example.com/webhook", "super_secret_key_123")
            .with_timeout(Duration::from_secs(60))
            .with_max_retries(5);

        assert!(config.validate().is_ok());
        assert_eq!(config.timeout, Duration::from_secs(60));
        assert_eq!(config.max_retries, 5);
    }

    #[test]
    fn test_invalid_url() {
        let config = WebhookConfig::new("not-a-url", "super_secret_key_123");
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_only_public_addresses_are_allowed() {
        let allowed = |host: &str| validate_url(&format!("https://{host}/hook")).is_ok();
        for host in [
            "example.com",
            "example.com.",
            "example.com:8443",
            "localhost.example.com",
            "93.184.215.14",
            "100.128.0.1",
            "172.32.0.1",
            "198.17.255.255",
            "223.255.255.255",
            "[2606:2800:21f:cb07:6820:80da:af6b:8b2c]",
            "[2001:4860:4860::8888]",
            "[::ffff:93.184.215.14]",
            "[64:ff9b::93.184.215.14]",
        ] {
            assert!(allowed(host), "{host}");
        }
        for host in [
            "localhost",
            "LOCALHOST.",
            "db.localhost",
            "hsm.hsm-system.svc.cluster.local",
            "metadata.google.internal.",
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.100.100.200",
            "127.0.0.1",
            "127.1",
            "2130706433",
            "0x7f.0.0.1",
            "169.254.169.254",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.19.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "[::]",
            "[::1]",
            "[::127.0.0.1]",
            "[::ffff:10.0.0.1]",
            "[64:ff9b::169.254.169.254]",
            "[64:ff9b:1::1]",
            "[2001::1]",
            "[2001:db8::1]",
            "[2002:7f00:1::]",
            "[3fff::1]",
            "[fd00:ec2::254]",
            "[fe80::1]",
            "[ff02::1]",
        ] {
            assert!(!allowed(host), "{host}");
        }
    }

    #[test]
    fn test_short_secret() {
        let config = WebhookConfig::new("https://example.com", "short");
        assert!(config.validate().is_err());
    }
}
