use serde::{Deserialize, Serialize};

/// Network-level IP range blocking policy.
///
/// Every check classifies the address a connection would really reach, so
/// IPv6 forms that embed an IPv4 address (`::ffff:a.b.c.d`, NAT64
/// `64:ff9b::/96`, IPv4-compatible `::a.b.c.d`) are judged as that IPv4
/// address, and a 6to4 address (`2002::/16`) is also judged as its embedded
/// gateway. Zone identifiers (`fe80::1%eth0`) are ignored.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicy {
    /// Block private ranges: RFC 1918 (10/8, 172.16/12, 192.168/16), carrier-grade
    /// NAT (100.64/10) and IPv6 unique-local (fc00::/7). Default: true.
    #[serde(default = "default_true")]
    pub block_private: bool,
    /// Block link-local addresses (169.254/16, fe80::/10). Default: true.
    #[serde(default = "default_true")]
    pub block_link_local: bool,
    /// Block localhost: 127/8, `::1`, all of 0.0.0.0/8, `::`, and the names
    /// `localhost` and `*.localhost`. Default: true.
    #[serde(default = "default_true")]
    pub block_localhost: bool,
    /// Block cloud metadata endpoints (169.254.169.254, 168.63.129.16,
    /// 100.100.100.200, ...). Default: true.
    #[serde(default = "default_true")]
    pub block_metadata: bool,
}

fn default_true() -> bool {
    true
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            block_private: true,
            block_link_local: true,
            block_localhost: true,
            block_metadata: true,
        }
    }
}

impl NetworkPolicy {
    /// Check if a host (IP literal or hostname) is blocked by network policy.
    ///
    /// IP literals are parsed and classified by address range, so alternate
    /// spellings such as `[::ffff:127.0.0.1]` cannot slip past the policy and
    /// hostnames that merely look like a prefix (`fd-cdn.example`) are not
    /// mistaken for addresses.
    pub(super) fn is_ip_blocked(&self, host: &str) -> bool {
        (self.block_localhost && is_localhost(host))
            || (self.block_private && is_private_ip(host))
            || (self.block_link_local && is_link_local(host))
            || (self.block_metadata && is_metadata_ip(host))
    }
}

pub(super) fn is_localhost(host: &str) -> bool {
    crate::net_policy::is_localhost(host)
}

pub(super) fn is_private_ip(host: &str) -> bool {
    crate::net_policy::is_private_ip(host)
}

pub(super) fn is_link_local(host: &str) -> bool {
    crate::net_policy::is_link_local(host)
}

pub(super) fn is_metadata_ip(host: &str) -> bool {
    crate::net_policy::is_metadata_ip(host)
}
