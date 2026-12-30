//! The site-entry grammar: exact host, leading `*.suffix`, IP, CIDR.
//!
//! The same grammar is checked by the API (`packages/api/src/validations/
//! network-pattern.ts`); both read `pattern_vectors.json`.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// One site pattern, normalized: lowercase, no trailing dot, no brackets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Pattern {
    /// Exactly this name.
    Host { host: String },
    /// Any name ending `.<suffix>` at a label boundary. Never the apex.
    Suffix { suffix: String },
    /// This address.
    Ip { ip: IpAddr },
    /// Addresses in `net/prefix` (`net` has no host bits set).
    Cidr { net: IpAddr, prefix: u8 },
}

/// Why a pattern was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatternError {
    Empty,
    /// A bare `*`: that is what the modes are for.
    BareWildcard,
    /// A `*` anywhere but a leading `*.` label.
    BadWildcard,
    /// Not a host name, an IP or a CIDR.
    Invalid,
    /// A prefix longer than the address.
    BadPrefix,
    /// Wider than /8 (IPv4) or /16 (IPv6) and not wholly inside a
    /// restricted range: it would quietly mean "everything".
    TooWide,
}

impl fmt::Display for PatternError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "Give a host name, *.suffix, IP address or CIDR range.",
            Self::BareWildcard => "A bare * is not a site: set the mode to all access instead.",
            Self::BadWildcard => "A wildcard is allowed only as a leading *. label, like *.example.com.",
            Self::Invalid => "Not a host name, *.suffix, IP address or CIDR range.",
            Self::BadPrefix => "The CIDR prefix is longer than the address.",
            Self::TooWide => "Too wide: at most /8 for IPv4 and /16 for IPv6 unless it is a private range, and a *.suffix needs at least two labels (like *.example.com).",
        })
    }
}

impl std::error::Error for PatternError {}

/// Lowercase, trim, drop a trailing dot and IPv6 brackets.
pub fn normalize_host(raw: &str) -> String {
    let s = raw.trim();
    let s = s
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(s);
    s.trim_end_matches('.').to_ascii_lowercase()
}

/// Single-label suffixes that never resolve publicly, so `*.lan` is safe.
const PRIVATE_TLDS: &[&str] = &[
    "lan",
    "local",
    "localdomain",
    "internal",
    "intranet",
    "corp",
    "home",
    "private",
    "test",
];

/// Ranges an internal grant may name at any width: private, CGNAT
/// (tailnet), loopback, unique local, link-local.
const RESTRICTED_V4: &[([u8; 4], u8)] = &[
    ([10, 0, 0, 0], 8),
    ([172, 16, 0, 0], 12),
    ([192, 168, 0, 0], 16),
    ([100, 64, 0, 0], 10),
    ([127, 0, 0, 0], 8),
    ([169, 254, 0, 0], 16),
];
const RESTRICTED_V6: &[(u128, u8)] = &[
    (0xfc00 << 112, 7),  // unique local, tailnet fd7a:115c:a1e0::/48 inside
    (0xfe80 << 112, 10), // link-local
];

/// If `v6` carries an IPv4 address (mapped, compatible, NAT64, 6to4), that
/// IPv4: the address the traffic effectively reaches. Used by the
/// destination guard (`proxy::egress`) too, so both judge the same address.
pub fn embedded_v4(v6: &Ipv6Addr) -> Option<Ipv4Addr> {
    let s = v6.segments();
    let tail = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
    // ::ffff:a.b.c.d (mapped)
    if s[..5] == [0, 0, 0, 0, 0] && s[5] == 0xffff {
        return Some(tail);
    }
    // ::a.b.c.d (deprecated compatible), but `::` and `::1` are their own thing.
    if s[..6] == [0, 0, 0, 0, 0, 0] && (s[6] != 0 || s[7] > 1) {
        return Some(tail);
    }
    // 64:ff9b::/96 (well-known NAT64 prefix)
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return Some(tail);
    }
    // 2002::/16 (6to4): the IPv4 sits in bits 16..48.
    if s[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            (s[1] >> 8) as u8,
            s[1] as u8,
            (s[2] >> 8) as u8,
            s[2] as u8,
        ));
    }
    None
}

/// An IPv6 that embeds an IPv4 becomes that IPv4; any other address is
/// itself. Every address comparison in this crate goes through it.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => embedded_v4(&v6).map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

/// Whether `v6` lies in a prefix whose addresses carry an IPv4: the
/// mapped and compatible `::/96` forms, NAT64 `64:ff9b::/96` and 6to4
/// `2002::/16`.
fn in_embedding_range(v6: &Ipv6Addr) -> bool {
    let s = v6.segments();
    s[0] == 0x2002 || s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] || s[..5] == [0, 0, 0, 0, 0]
}

/// `addr` with its last `128 - prefix` (or `32 - prefix`) bits cleared.
fn mask(addr: IpAddr, prefix: u8) -> IpAddr {
    match addr {
        IpAddr::V4(a) => {
            let m = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            IpAddr::V4((u32::from(a) & m).into())
        }
        IpAddr::V6(a) => {
            let m = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            IpAddr::V6((u128::from(a) & m).into())
        }
    }
}

/// Whether `addr` lies in `net/prefix`. A v4-mapped IPv6 address is judged
/// as its IPv4.
pub fn cidr_contains(net: IpAddr, prefix: u8, addr: IpAddr) -> bool {
    match (net, canonical_ip(addr)) {
        (IpAddr::V4(_), a @ IpAddr::V4(_)) | (IpAddr::V6(_), a @ IpAddr::V6(_)) => {
            mask(a, prefix) == net
        }
        _ => false,
    }
}

fn wholly_restricted(net: IpAddr, prefix: u8) -> bool {
    match net {
        IpAddr::V4(_) => RESTRICTED_V4
            .iter()
            .any(|&(r, p)| prefix >= p && cidr_contains(IpAddr::V4(r.into()), p, net)),
        IpAddr::V6(_) => RESTRICTED_V6
            .iter()
            .any(|&(r, p)| prefix >= p && cidr_contains(IpAddr::V6(r.into()), p, net)),
    }
}

fn valid_host_name(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// Whether the last label reads as a number (`1`, `0x7f`): resolvers and
/// URL parsers take such a name as an IPv4 in a short or numeric spelling
/// (`127.1`, `134744072`, `0x7f.1`), so it can never be a host name.
fn numeric_last_label(h: &str) -> bool {
    let last = h.rsplit('.').next().unwrap_or(h);
    let hex = last
        .strip_prefix("0x")
        .map(|d| d.bytes().all(|b| b.is_ascii_hexdigit()));
    !last.is_empty() && (last.bytes().all(|b| b.is_ascii_digit()) || hex == Some(true))
}

fn parse_ip(s: &str) -> Option<IpAddr> {
    let s = s
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(s);
    s.parse::<IpAddr>().ok().map(canonical_ip)
}

/// Parse one site pattern into its normalized form.
pub fn parse_pattern(raw: &str) -> Result<Pattern, PatternError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(PatternError::Empty);
    }
    if s == "*" {
        return Err(PatternError::BareWildcard);
    }
    if let Some((net, prefix)) = s.split_once('/') {
        // The range is read as written: an IPv6 range over an IPv4-embedding
        // prefix (mapped, NAT64, 6to4) cannot be rewritten as one IPv4 range,
        // so it is refused. Write the IPv4 range instead.
        let net = net
            .strip_prefix('[')
            .and_then(|n| n.strip_suffix(']'))
            .unwrap_or(net);
        let net: IpAddr = net.parse().map_err(|_| PatternError::Invalid)?;
        if let IpAddr::V6(v6) = net {
            if embedded_v4(&v6).is_some() || in_embedding_range(&v6) {
                return Err(PatternError::Invalid);
            }
        }
        let prefix: u8 = prefix.parse().map_err(|_| PatternError::Invalid)?;
        let max = if net.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(PatternError::BadPrefix);
        }
        if prefix == max {
            return Ok(Pattern::Ip { ip: net });
        }
        let net = mask(net, prefix);
        // Masking can land in an embedding prefix (`64:ff9b:1::/32` is
        // `64:ff9b::/32`): refused too, so a stored range always parses again.
        if let IpAddr::V6(v6) = net {
            if embedded_v4(&v6).is_some() || in_embedding_range(&v6) {
                return Err(PatternError::Invalid);
            }
        }
        let floor = if net.is_ipv4() { 8 } else { 16 };
        if prefix < floor && !wholly_restricted(net, prefix) {
            return Err(PatternError::TooWide);
        }
        return Ok(Pattern::Cidr { net, prefix });
    }
    // After trailing-dot normalization, so `10.0.0.1.` is the IP it names.
    let h = normalize_host(s);
    if let Some(ip) = parse_ip(&h) {
        return Ok(Pattern::Ip { ip });
    }
    if let Some(rest) = h.strip_prefix("*.") {
        if rest.contains('*') || !valid_host_name(rest) || numeric_last_label(rest) {
            return Err(if rest.contains('*') {
                PatternError::BadWildcard
            } else {
                PatternError::Invalid
            });
        }
        // A single-label suffix (`*.com`) would let any name under a public
        // TLD through, and a name an outsider controls can resolve to an
        // internal address. Only names that never resolve publicly may.
        if !rest.contains('.') && !PRIVATE_TLDS.contains(&rest) {
            return Err(PatternError::TooWide);
        }
        return Ok(Pattern::Suffix {
            suffix: rest.to_string(),
        });
    }
    if h.contains('*') {
        return Err(PatternError::BadWildcard);
    }
    if !valid_host_name(&h) || numeric_last_label(&h) {
        return Err(PatternError::Invalid);
    }
    Ok(Pattern::Host { host: h })
}

impl Pattern {
    /// The stored and displayed form.
    pub fn canonical(&self) -> String {
        match self {
            Self::Host { host } => host.clone(),
            Self::Suffix { suffix } => format!("*.{suffix}"),
            Self::Ip { ip } => ip.to_string(),
            Self::Cidr { net, prefix } => format!("{net}/{prefix}"),
        }
    }

    /// `host`, `suffix`, `ip` or `cidr`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Host { .. } => "host",
            Self::Suffix { .. } => "suffix",
            Self::Ip { .. } => "ip",
            Self::Cidr { .. } => "cidr",
        }
    }

    /// Whether this is an address pattern (IP or CIDR).
    pub fn is_address(&self) -> bool {
        matches!(self, Self::Ip { .. } | Self::Cidr { .. })
    }

    /// How specifically this pattern matches a normalized host name, if it
    /// does. Higher is more specific: exact beats any suffix, a longer
    /// suffix beats a shorter one. Address patterns match names never.
    pub(crate) fn name_specificity(&self, host: &str) -> Option<(u8, usize)> {
        match self {
            Self::Host { host: h } => (h == host).then_some((2, h.len())),
            Self::Suffix { suffix } => (host.len() > suffix.len() + 1
                && host.ends_with(suffix.as_str())
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
                .then_some((1, suffix.len())),
            _ => None,
        }
    }

    /// How specifically this pattern matches an address, if it does: an IP
    /// beats any CIDR, a longer prefix beats a shorter one.
    pub(crate) fn addr_specificity(&self, addr: IpAddr) -> Option<(u8, usize)> {
        let addr = canonical_ip(addr);
        match self {
            Self::Ip { ip } => (*ip == addr).then_some((2, 128)),
            Self::Cidr { net, prefix } => {
                cidr_contains(*net, *prefix, addr).then_some((1, usize::from(*prefix)))
            }
            _ => None,
        }
    }
}
