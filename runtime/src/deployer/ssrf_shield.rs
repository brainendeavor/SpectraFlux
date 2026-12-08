use anyhow::{anyhow, Result};
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub struct SSRFShield {
    allowed_artifact_hosts: Vec<String>,
    require_https: bool,
    block_private_networks: bool,
}

impl SSRFShield {
    pub fn new(
        allowed_artifact_hosts: Vec<String>,
        require_https: bool,
        block_private_networks: bool,
    ) -> Self {
        Self {
            allowed_artifact_hosts,
            require_https,
            block_private_networks,
        }
    }

    /// Validates an artifact URL against scheme, whitelist, and anti-SSRF rules.
    pub async fn validate_url(&self, raw_url: &str) -> Result<reqwest::Url> {
        let (url, _) = self.validate_and_resolve(raw_url).await?;
        Ok(url)
    }

    /// Validates an artifact URL and returns both the parsed URL and pre-validated SocketAddrs
    /// so the HTTP client can pin the resolved IP(s) and eliminate DNS rebinding (TOCTOU).
    pub async fn validate_and_resolve(&self, raw_url: &str) -> Result<(reqwest::Url, Vec<std::net::SocketAddr>)> {
        let url = reqwest::Url::parse(raw_url)
            .map_err(|e| anyhow!("Invalid artifact URL format: {}", e))?;

        // 1. Scheme Check
        let scheme = url.scheme();
        if self.require_https {
            if scheme != "https" {
                return Err(anyhow!(
                    "Insecure scheme '{}': artifact URLs must strictly use https://",
                    scheme
                ));
            }
        } else if scheme != "https" && scheme != "http" {
            return Err(anyhow!(
                "Unsupported scheme '{}': artifact URLs must use http:// or https://",
                scheme
            ));
        }

        let host = url
            .host_str()
            .ok_or_else(|| anyhow!("Artifact URL must contain a valid host"))?;

        // 2. Host / Prefix Whitelist Check
        if self.allowed_artifact_hosts.is_empty() {
            return Err(anyhow!(
                "Zero-trust rejection: no allowed_artifact_hosts are configured in deployer"
            ));
        }

        let full_spec = format!("{}{}", host, url.path());
        let host_allowed = self.allowed_artifact_hosts.iter().any(|allowed| {
            if allowed.ends_with('/') {
                full_spec.starts_with(allowed) || full_spec.starts_with(&format!("{}/", allowed.trim_end_matches('/')))
            } else {
                host == allowed || host.ends_with(&format!(".{}", allowed))
            }
        });

        if !host_allowed {
            return Err(anyhow!(
                "Host '{}' is not in allowed_artifact_hosts whitelist",
                host
            ));
        }

        // 3. Anti-SSRF Pre-Connect IP Address Verification & DNS Pinning
        let port = url.port_or_known_default().unwrap_or(443);
        let pinned = if self.block_private_networks {
            self.verify_no_ssrf_destination(host, port).await?
        } else {
            Vec::new()
        };

        Ok((url, pinned))
    }

    async fn verify_no_ssrf_destination(&self, host: &str, port: u16) -> Result<Vec<std::net::SocketAddr>> {
        // Strip IPv6 brackets (e.g. "[::1]") before IpAddr parsing
        let bare_host = host.trim_start_matches('[').trim_end_matches(']');

        // Direct IP string check
        if let Ok(ip) = bare_host.parse::<IpAddr>() {
            if is_forbidden_ip(&ip) {
                return Err(anyhow!(
                    "SSRF Shield: Direct IP destination '{}' is forbidden",
                    ip
                ));
            }
            return Ok(vec![std::net::SocketAddr::new(ip, port)]);
        }

        if bare_host.eq_ignore_ascii_case("localhost") {
            return Err(anyhow!("SSRF Shield: 'localhost' destination is forbidden"));
        }

        // DNS Pre-Resolution
        let addr_spec = format!("{}:{}", bare_host, port);
        let mut validated = Vec::new();
        match tokio::net::lookup_host(&addr_spec).await {
            Ok(addrs) => {
                for socket_addr in addrs {
                    let ip = socket_addr.ip();
                    if is_forbidden_ip(&ip) {
                        return Err(anyhow!(
                            "SSRF Shield: Host '{}' resolves to forbidden address {}",
                            host,
                            ip
                        ));
                    }
                    validated.push(socket_addr);
                }
            }
            Err(e) => {
                return Err(anyhow!(
                    "SSRF Shield: Failed to resolve host '{}': {}",
                    host,
                    e
                ));
            }
        }

        if validated.is_empty() {
            return Err(anyhow!(
                "SSRF Shield: Host '{}' resolved to no addresses",
                host
            ));
        }

        Ok(validated)
    }
}

/// Checks if an IP address belongs to loopback, link-local (cloud metadata), or private subnets.
pub fn is_forbidden_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            // Loopback 127.0.0.0/8
            if octets[0] == 127 {
                return true;
            }
            // 0.0.0.0/8
            if octets[0] == 0 {
                return true;
            }
            // Carrier-Grade NAT (CGNAT) / Shared Address Space 100.64.0.0/10 (RFC 6598)
            if octets[0] == 100 && (octets[1] & 0xc0) == 64 {
                return true;
            }
            // Cloud Metadata / Link-Local 169.254.0.0/16 (e.g. AWS IMDS 169.254.169.254)
            if octets[0] == 169 && octets[1] == 254 {
                return true;
            }
            // Private Class A: 10.0.0.0/8
            if octets[0] == 10 {
                return true;
            }
            // Private Class B: 172.16.0.0/12
            if octets[0] == 172 && (16..=31).contains(&octets[1]) {
                return true;
            }
            // Private Class C: 192.168.0.0/16
            if octets[0] == 192 && octets[1] == 168 {
                return true;
            }
            // Multicast 224.0.0.0/4 & Reserved 240.0.0.0/4 (includes broadcast)
            if octets[0] >= 224 {
                return true;
            }
            false
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return true;
            }
            let segments = v6.segments();
            // IPv6 link-local fe80::/10
            if (segments[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            // IPv6 site-local fec0::/10 (deprecated RFC 3879)
            if (segments[0] & 0xffc0) == 0xfec0 {
                return true;
            }
            // IPv6 Unique Local Addresses fc00::/7 (RFC 4193, fc00:: - fdff::)
            if (segments[0] & 0xfe00) == 0xfc00 {
                return true;
            }
            // NAT64 well-known prefix 64:ff9b::/96 (RFC 6052)
            if segments[0] == 0x0064
                && segments[1] == 0xff9b
                && segments[2] == 0
                && segments[3] == 0
                && segments[4] == 0
                && segments[5] == 0
            {
                let embedded = std::net::Ipv4Addr::new(
                    (segments[6] >> 8) as u8,
                    (segments[6] & 0xff) as u8,
                    (segments[7] >> 8) as u8,
                    (segments[7] & 0xff) as u8,
                );
                return is_forbidden_ip(&IpAddr::V4(embedded));
            }
            // IPv4-mapped (::ffff:a.b.c.d) & IPv4-compatible (::a.b.c.d) IPv6
            if let Some(v4) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
                return is_forbidden_ip(&IpAddr::V4(v4));
            }
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_ssrf_shield_rejects_insecure_scheme() {
        let shield = SSRFShield::new(vec!["example.com".to_string()], true, true);
        let err = shield.validate_url("http://example.com/cell.wasm").await.unwrap_err();
        assert!(err.to_string().contains("Insecure scheme"));
    }

    #[tokio::test]
    async fn test_ssrf_shield_rejects_unwhitelisted_host() {
        let shield = SSRFShield::new(vec!["github.com/my-org/".to_string()], true, true);
        let err = shield.validate_url("https://evil.com/cell.wasm").await.unwrap_err();
        assert!(err.to_string().contains("not in allowed_artifact_hosts"));
    }

    #[tokio::test]
    async fn test_ssrf_shield_rejects_cloud_metadata_ip() {
        let shield = SSRFShield::new(vec!["169.254.169.254".to_string()], false, true);
        let err = shield.validate_url("http://169.254.169.254/latest/meta-data").await.unwrap_err();
        assert!(err.to_string().contains("forbidden address") || err.to_string().contains("Direct IP destination"));
    }

    #[tokio::test]
    async fn test_ssrf_shield_rejects_loopback() {
        let shield = SSRFShield::new(vec!["127.0.0.1".to_string()], false, true);
        let err = shield.validate_url("http://127.0.0.1:8081/healthz").await.unwrap_err();
        assert!(err.to_string().contains("forbidden"));
    }

    #[tokio::test]
    async fn test_ssrf_shield_accepts_valid_whitelisted_prefix() {
        // Disable network lookup check for mock hostname in unit test
        let shield = SSRFShield::new(vec!["github.com/my-org/".to_string()], true, false);
        let url = shield.validate_url("https://github.com/my-org/invoice-mailer/releases/v1.0.0.wasm").await.unwrap();
        assert_eq!(url.host_str(), Some("github.com"));
    }

    #[test]
    fn test_is_forbidden_ip_cgnat_and_ipv6_unique_local() {
        let cgnat: IpAddr = "100.64.0.1".parse().unwrap();
        assert!(is_forbidden_ip(&cgnat), "100.64.0.1 must be forbidden (RFC 6598)");

        let cgnat_edge: IpAddr = "100.127.255.254".parse().unwrap();
        assert!(is_forbidden_ip(&cgnat_edge), "100.127.255.254 must be forbidden (RFC 6598)");

        let non_cgnat: IpAddr = "100.128.0.1".parse().unwrap();
        assert!(!is_forbidden_ip(&non_cgnat), "100.128.0.1 is public IP");

        let ipv6_ula: IpAddr = "fc00::1".parse().unwrap();
        assert!(is_forbidden_ip(&ipv6_ula), "fc00::1 must be forbidden (RFC 4193)");

        let ipv6_ula_fd: IpAddr = "fd12:3456:789a::1".parse().unwrap();
        assert!(is_forbidden_ip(&ipv6_ula_fd), "fd00::/8 must be forbidden (RFC 4193)");

        let public_v6: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        assert!(!is_forbidden_ip(&public_v6), "Public Cloudflare IPv6 must not be forbidden");
    }
}
