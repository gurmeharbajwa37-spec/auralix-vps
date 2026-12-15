//! Strict input validation used everywhere user data enters the system.

use crate::errors::{AuralixError, Result};

lazy_static::lazy_static! {
    static ref VPS_NAME_RE: regex::Regex =
        regex::Regex::new(r"^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$").expect("static regex");
    static ref USERNAME_RE: regex::Regex =
        regex::Regex::new(r"^[a-z_][a-z0-9_-]{0,31}$").expect("static regex");
    static ref FINGERPRINT_RE: regex::Regex =
        regex::Regex::new(r"^[0-9a-f:]{16,120}$").expect("static regex");
}

/// Reserved ports that must never be exposed for users.
pub const RESERVED_PORTS: &[u16] = &[
    1, 7, 9, 11, 13, 17, 19, 20, 21, 22, 23, 25, 37, 53, 69, 79, 87, 88, 106, 110, 111, 113, 119,
    135, 137, 138, 139, 143, 161, 162, 179, 384, 389, 427, 443, 444, 465, 500, 512, 513, 514, 515,
    543, 544, 546, 547, 554, 587, 631, 636, 691, 873, 993, 995, 1080, 1521, 1723, 2049, 2082, 2083,
    2086, 2087, 2095, 2096, 3128, 3306, 3389, 5432, 5900, 5901, 5984, 6379, 8080, 8443, 9200, 9300,
    11211, 27017, 27018, 27019, 28017,
];

/// Validate a per-guild or global command prefix.
///
/// Rules: 1-5 chars, no whitespace or backticks, no mention-like content,
/// must not start with "/" (reserved for slash commands).
pub fn validate_prefix(prefix: &str) -> Result<String> {
    let p = prefix.trim();
    if p.is_empty() {
        return Err(AuralixError::validation("prefix must not be empty"));
    }
    if p.chars().count() > 5 {
        return Err(AuralixError::validation(
            "prefix must be 1 to 5 characters long",
        ));
    }
    if p.chars().any(|c| c.is_whitespace() || c == '`') {
        return Err(AuralixError::validation(
            "prefix must not contain whitespace or backticks",
        ));
    }
    if p.starts_with('/') {
        return Err(AuralixError::validation(
            "prefix must not start with '/' (slash commands are not supported)",
        ));
    }
    if p.contains("<@") && p.contains('>') {
        return Err(AuralixError::validation(
            "prefix must not look like a Discord mention",
        ));
    }
    Ok(p.to_string())
}

/// Validate a VPS name: 3-32 chars, lowercase alnum and dashes.
pub fn validate_vps_name(name: &str) -> Result<String> {
    let n = name.trim().to_ascii_lowercase();
    if n.len() < 3 || n.len() > 32 {
        return Err(AuralixError::validation(
            "name must be 3-32 characters long",
        ));
    }
    if !VPS_NAME_RE.is_match(&n) {
        return Err(AuralixError::validation(
            "name must be lowercase letters, digits and dashes, starting and ending with a letter or digit",
        ));
    }
    Ok(n)
}

/// Validate a Linux username for SSH accounts.
pub fn validate_username(name: &str) -> Result<String> {
    let n = name.trim().to_ascii_lowercase();
    if !USERNAME_RE.is_match(&n) {
        return Err(AuralixError::validation(
            "username must be lowercase letters, digits, dash or underscore, starting with a letter or underscore",
        ));
    }
    Ok(n)
}

/// Validate a TCP/UDP port number and ensure it is not reserved.
pub fn validate_port(port: u16) -> Result<u16> {
    if port < 1024 {
        return Err(AuralixError::validation(
            "ports below 1024 are privileged and not allowed",
        ));
    }
    if RESERVED_PORTS.contains(&port) {
        return Err(AuralixError::validation(format!(
            "port {port} is reserved by the system"
        )));
    }
    Ok(port)
}

/// Validate a resource request against configured limits.
pub fn validate_resources(
    cpu: u32,
    memory_mb: u32,
    disk_gb: u32,
    max_cpu: u32,
    max_memory_mb: u32,
    max_disk_gb: u32,
) -> Result<(u32, u32, u32)> {
    if cpu == 0 || cpu > max_cpu {
        return Err(AuralixError::validation(format!(
            "CPU must be between 1 and {max_cpu}"
        )));
    }
    if memory_mb == 0 || memory_mb > max_memory_mb {
        return Err(AuralixError::validation(format!(
            "memory must be between 128 and {max_memory_mb} MiB"
        )));
    }
    if disk_gb == 0 || disk_gb > max_disk_gb {
        return Err(AuralixError::validation(format!(
            "disk must be between 5 and {max_disk_gb} GiB"
        )));
    }
    Ok((cpu, memory_mb, disk_gb))
}

/// Validate a Discord snowflake id string.
pub fn validate_snowflake(id: &str) -> Result<u64> {
    let cleaned = id.trim().trim_start_matches('<').trim_end_matches('>');
    let cleaned = cleaned.strip_prefix("@").unwrap_or(cleaned);
    let cleaned = cleaned
        .strip_prefix('!')
        .or_else(|| cleaned.strip_prefix('#'))
        .or_else(|| cleaned.strip_prefix('&'))
        .unwrap_or(cleaned);
    cleaned
        .parse::<u64>()
        .ok()
        .filter(|v| *v > 0)
        .ok_or_else(|| AuralixError::validation("expected a Discord user or channel id"))
}

/// Validate a public SSH key line (type + base64 blob).
pub fn validate_ssh_public_key(key: &str) -> Result<String> {
    let k = key.trim();
    let mut parts = k.split_whitespace();
    let _type = parts
        .next()
        .filter(|t| t.starts_with("ssh-") || t.starts_with("ecdsa-") || t.starts_with("sk-"))
        .ok_or_else(|| AuralixError::validation("key must start with a type like ssh-ed25519"))?;
    let blob = parts
        .next()
        .filter(|b| {
            b.len() >= 40
                && b.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c))
        })
        .ok_or_else(|| AuralixError::validation("key body must be base64"))?;
    let _ = blob;
    Ok(k.to_string())
}

/// Validate an SSH key fingerprint.
pub fn validate_fingerprint(fp: &str) -> Result<String> {
    let f = fp.trim().to_ascii_lowercase();
    if !FINGERPRINT_RE.is_match(&f) {
        return Err(AuralixError::validation(
            "fingerprint must be hex with colons (e.g. aa:bb:...)",
        ));
    }
    Ok(f)
}

/// Validate an external URL (https required).
pub fn validate_https_url(raw: &str) -> Result<url::Url> {
    let u: url::Url =
        url::Url::parse(raw).map_err(|_| AuralixError::validation("invalid url".to_string()))?;
    if u.scheme() != "https" {
        return Err(AuralixError::validation("url must use https"));
    }
    if u.host_str().is_none() {
        return Err(AuralixError::validation("url must have a host"));
    }
    Ok(u)
}

/// Validate a size like "20G" or "512M".
pub fn validate_size(raw: &str) -> Result<(u64, String)> {
    let s = raw.trim().to_ascii_uppercase();
    let (num, unit) = s.split_at(s.len().saturating_sub(1));
    let value = num
        .parse::<u64>()
        .map_err(|_| AuralixError::validation("size must look like 20G or 512M"))?;
    match unit {
        "M" if value >= 128 => Ok((value, format!("{value}MiB"))),
        "G" if value >= 1 => Ok((value, format!("{value}GiB"))),
        _ => Err(AuralixError::validation("size must be at least 128M or 1G")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_rules() {
        assert!(validate_prefix("&").is_ok());
        assert!(validate_prefix("!!").is_ok());
        assert!(validate_prefix("").is_err());
        assert!(validate_prefix("      ").is_err());
        assert!(validate_prefix("toolong").is_err());
        assert!(validate_prefix("a b").is_err());
        assert!(validate_prefix("`").is_err());
        assert!(validate_prefix("/cmd").is_err());
        assert!(validate_prefix("<@123>").is_err());
    }

    #[test]
    fn vps_name_rules() {
        assert!(validate_vps_name("web-1").is_ok());
        assert!(validate_vps_name("a").is_err());
        assert!(validate_vps_name("-bad").is_err());
        assert!(validate_vps_name("Bad Name").is_err());
        assert!(validate_vps_name("ok-name-42").is_ok());
    }

    #[test]
    fn port_rules() {
        assert!(validate_port(8081).is_ok());
        assert!(validate_port(80).is_err());
        assert!(validate_port(22).is_err());
        assert!(validate_port(27017).is_err());
    }

    #[test]
    fn resource_rules() {
        assert!(validate_resources(1, 512, 10, 8, 16384, 200).is_ok());
        assert!(validate_resources(0, 512, 10, 8, 16384, 200).is_err());
        assert!(validate_resources(9, 512, 10, 8, 16384, 200).is_err());
        assert!(validate_resources(1, 99999, 10, 8, 16384, 200).is_err());
    }

    #[test]
    fn snowflake_rules() {
        assert_eq!(
            validate_snowflake("123456789012345678").unwrap(),
            123456789012345678
        );
        assert_eq!(validate_snowflake("<@123>").unwrap(), 123);
        assert_eq!(validate_snowflake("<@!123>").unwrap(), 123);
        assert_eq!(validate_snowflake("<@&456>").unwrap(), 456);
        assert!(validate_snowflake("abc").is_err());
    }

    #[test]
    fn ssh_key_rules() {
        assert!(validate_ssh_public_key(
            "ssh-ed25519 AAAAB3NzaC1yc2EAAAADAQABAAABgQDabcdef0123456789 me@host"
        )
        .is_ok());
        assert!(validate_ssh_public_key("hello world").is_err());
    }

    #[test]
    fn size_rules() {
        assert!(validate_size("20G").is_ok());
        assert!(validate_size("512M").is_ok());
        assert!(validate_size("10M").is_err());
        assert!(validate_size("banana").is_err());
    }
}
