use crate::config::SsrfConfig;
use std::net::{IpAddr, Ipv4Addr};
use url::Url;

pub struct SsrfValidator {
    config: SsrfConfig,
}

impl SsrfValidator {
    pub fn new(config: &SsrfConfig) -> Self {
        Self {
            config: config.clone(),
        }
    }

    pub async fn validate(&self, raw: &str) -> Result<(), String> {
        if !self.config.enabled {
            return Ok(());
        }

        let url = Url::parse(raw).map_err(|_| "invalid URL".to_string())?;
        let scheme = url.scheme();

        if scheme != "http" && scheme != "https" {
            return Err(format!("scheme '{scheme}' is not allowed"));
        }
        if self.config.require_https && scheme != "https" {
            return Err("HTTPS is required".to_string());
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err("credentials in URL are not allowed".to_string());
        }

        let host = url
            .host_str()
            .ok_or_else(|| "URL has no host".to_string())?
            .to_ascii_lowercase();

        let port = url
            .port_or_known_default()
            .ok_or_else(|| "URL has no port".to_string())?;

        if self.config.blocked_ports.contains(&port) {
            return Err(format!("port {port} is blocked"));
        }

        if let Some(ip) = canonicalize_host(&host) {
            self.check_ip(ip)?;
            return Ok(());
        }

        if !self.domain_allowed(&host) {
            return Err(format!("domain '{host}' is not in the allowlist"));
        }

        let resolved = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|error| format!("DNS resolution failed for '{host}': {error}"))?;

        let mut found = false;
        for address in resolved {
            found = true;
            self.check_ip(address.ip())?;
        }

        if !found {
            return Err(format!("DNS resolution returned no addresses for '{host}'"));
        }

        Ok(())
    }

    fn domain_allowed(&self, host: &str) -> bool {
        if self.config.allowed_domains.is_empty() {
            return true;
        }

        self.config.allowed_domains.iter().any(|domain| {
            let domain = domain.to_ascii_lowercase();
            let domain = domain.strip_prefix('.').unwrap_or(&domain);
            if let Some(wildcard) = domain.strip_prefix("*.") {
                host.ends_with(&format!(".{wildcard}"))
            } else {
                host == domain || host.ends_with(&format!(".{domain}"))
            }
        })
    }

    fn check_ip(&self, ip: IpAddr) -> Result<(), String> {
        if self.config.allow_private {
            return Ok(());
        }

        let private = match ip {
            IpAddr::V4(ip) => is_private_v4(ip),
            IpAddr::V6(ip) => is_private_v6(ip),
        };

        if private {
            Err(format!("address '{ip}' is private, loopback or link-local"))
        } else {
            Ok(())
        }
    }
}

fn is_private_v4(ip: std::net::Ipv4Addr) -> bool {
    let octets = ip.octets();
    let first = octets[0];
    let second = octets[1];

    first == 0
        || first == 10
        || first == 127
        || first >= 240
        || (first == 100 && (64..=127).contains(&second))
        || (first == 169 && second == 254)
        || (first == 172 && (16..=31).contains(&second))
        || (first == 192 && second == 168)
        || (first == 192 && second == 0 && (octets[2] == 0 || octets[2] == 2))
        || (first == 198 && (second == 18 || second == 19))
        || (first == 198 && second == 51 && octets[2] == 100)
        || (first == 203 && second == 0 && octets[2] == 113)
}

fn is_private_v6(ip: std::net::Ipv6Addr) -> bool {
    if let Some(ipv4) = ip.to_ipv4_mapped() {
        return is_private_v4(ipv4);
    }

    let segments = ip.segments();
    let first = segments[0];
    let second = segments[1];

    first == 0
        || (first & 0xff00) == 0xff00
        || (first & 0xfe00) == 0xfc00
        || (first & 0xffc0) == 0xfe80
        || (first == 0x2001 && second == 0x0db8)
        || (first == 0x2001 && (second == 0x0010 || second == 0x0020))
}

/// Convert numeric/hex/octal/IPv4-mapped forms to a canonical IP.
fn canonicalize_host(host: &str) -> Option<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }

    let bare = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);

    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Some(ip);
    }

    if let Some(hex) = bare.strip_prefix("0x").or_else(|| bare.strip_prefix("0X")) {
        if !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            let value = u32::from_str_radix(hex, 16).ok()?;
            return Some(IpAddr::V4(Ipv4Addr::from(value)));
        }
    }

    if !bare.is_empty() && bare.bytes().all(|byte| byte.is_ascii_digit()) {
        let value = bare.parse::<u32>().ok()?;
        return Some(IpAddr::V4(Ipv4Addr::from(value)));
    }

    let parts: Vec<&str> = bare.split('.').collect();
    if (2..=4).contains(&parts.len())
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        let mut values = Vec::with_capacity(parts.len());
        for part in parts {
            let value = if part.len() > 1 && part.starts_with('0') {
                u32::from_str_radix(part, 8).ok()?
            } else {
                part.parse::<u32>().ok()?
            };
            if value > 255 {
                return None;
            }
            values.push(value);
        }

        let value = match values.len() {
            2 => (values[0] << 24) | (values[1] << 16),
            3 => (values[0] << 24) | (values[1] << 16) | (values[2] << 8),
            4 => (values[0] << 24) | (values[1] << 16) | (values[2] << 8) | values[3],
            _ => return None,
        };
        return Some(IpAddr::V4(Ipv4Addr::from(value)));
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SsrfConfig;
    use std::net::Ipv4Addr;

    fn validator() -> SsrfValidator {
        SsrfValidator::new(&SsrfConfig {
            enabled: true,
            require_https: false,
            allowed_domains: Vec::new(),
            blocked_ports: Vec::new(),
            allow_private: false,
            tools: Vec::new(),
        })
    }

    #[test]
    fn canonicalizes_numeric_ip_forms() {
        assert_eq!(
            canonicalize_host("2852039166"),
            Some(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)))
        );
        assert_eq!(
            canonicalize_host("0xA9FEA9FE"),
            Some(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)))
        );
        assert_eq!(
            canonicalize_host("0251.0376.0251.0376"),
            Some(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)))
        );
        assert_eq!(
            canonicalize_host("[::ffff:169.254.169.254]"),
            Some(IpAddr::V6("::ffff:169.254.169.254".parse().unwrap()))
        );
    }

    #[tokio::test]
    async fn blocks_alternative_ip_encodings() {
        let validator = validator();
        for url in [
            "http://2852039166/",
            "http://0xA9FEA9FE/",
            "http://0251.0376.0251.0376/",
            "http://[::ffff:169.254.169.254]/",
        ] {
            assert!(validator.validate(url).await.is_err(), "should block {url}");
        }
    }
}