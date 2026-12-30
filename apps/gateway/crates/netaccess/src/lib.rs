//! Network access control: which sites an agent session may reach.
//!
//! An organization has a mode (`all` or `none`) and a site list. A machine
//! identity has a mode (`all`, `none` or `inherit`) and its own site list.
//! Each entry allows or removes one site. Most specific wins: a machine
//! entry, then an org entry, then the machine mode (unless `inherit`), then
//! the org mode. A host the session holds a credential for always passes
//! the site check.
//!
//! Internal (restricted) addresses are a separate floor: no mode opens one.
//! Only an `allow` entry naming it does: an IP or CIDR containing the
//! address, or the host name entry that allowed the site. A cloud-metadata
//! address needs an exact-IP entry.
//!
//! Spec: docs/superpowers/specs/2026-12-29-network-access-control-design.md

mod pattern;

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

pub use pattern::{
    canonical_ip, cidr_contains, embedded_v4, normalize_host, parse_pattern, Pattern, PatternError,
};

/// The organization's default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    All,
    None,
}

/// A machine's default: its own, or the organization's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum MachineMode {
    All,
    None,
    #[default]
    Inherit,
}

/// What an entry does to the sites it matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Remove,
}

/// One site entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub pattern: Pattern,
    pub action: Action,
}

/// The machine's part of a session's policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MachinePolicy {
    #[serde(default)]
    pub mode: MachineMode,
    #[serde(default)]
    pub entries: Vec<Entry>,
}

/// The policy one agent session runs under. `machine` is `None` for a
/// session no machine started: the organization's policy alone applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NetworkPolicy {
    #[serde(default)]
    pub org_mode: Mode,
    #[serde(default)]
    pub org_entries: Vec<Entry>,
    #[serde(default)]
    pub machine: Option<MachinePolicy>,
}

/// Which level decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Machine,
    Org,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Machine => "machine",
            Self::Org => "org",
        }
    }
}

/// Why a decision came out as it did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "lowercase")]
pub enum Basis {
    /// The session holds a credential for the host.
    Service,
    /// A site entry.
    Entry {
        level: Level,
        pattern: String,
        action: Action,
    },
    /// A mode.
    Mode { level: Level },
}

/// A site decision and its reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub allowed: bool,
    pub basis: Basis,
}

impl Decision {
    /// One line naming what decided, for logs and refusals.
    pub fn reason(&self) -> String {
        match &self.basis {
            Basis::Service => "the session holds a credential for this host".to_string(),
            Basis::Entry {
                level,
                pattern,
                action,
            } => format!(
                "{} network entry {} {pattern}",
                level.as_str(),
                match action {
                    Action::Allow => "allows",
                    Action::Remove => "removes",
                }
            ),
            Basis::Mode { level } => format!(
                "the {} network default is {}",
                level.as_str(),
                if self.allowed {
                    "all access"
                } else {
                    "no access"
                }
            ),
        }
    }
}

/// The most specific entry of `entries` per `spec`, `remove` winning a tie.
fn best(entries: &[Entry], spec: impl Fn(&Pattern) -> Option<(u8, usize)>) -> Option<&Entry> {
    let mut found: Option<((u8, usize), &Entry)> = None;
    for entry in entries {
        let Some(rank) = spec(&entry.pattern) else {
            continue;
        };
        let better = match found {
            None => true,
            Some((r, e)) => {
                rank > r
                    || (rank == r && e.action == Action::Allow && entry.action == Action::Remove)
            }
        };
        if better {
            found = Some((rank, entry));
        }
    }
    found.map(|(_, e)| e)
}

impl NetworkPolicy {
    /// Org `all`, no entries, and a machine (if any) on `inherit` or `all`
    /// with none: exactly upstream's behaviour.
    pub fn is_default(&self) -> bool {
        self.org_mode == Mode::All
            && self.org_entries.is_empty()
            && self.machine.as_ref().is_none_or(|m| {
                matches!(m.mode, MachineMode::Inherit | MachineMode::All) && m.entries.is_empty()
            })
    }

    fn levels(&self) -> impl Iterator<Item = (Level, &[Entry])> {
        self.machine
            .as_ref()
            .map(|m| (Level::Machine, m.entries.as_slice()))
            .into_iter()
            .chain(std::iter::once((Level::Org, self.org_entries.as_slice())))
    }

    /// The most specific entry of one level matching `host` as a name, or
    /// as an address when it is an IP literal.
    fn host_entry_in<'a>(entries: &'a [Entry], host: &str) -> Option<&'a Entry> {
        let name = normalize_host(host);
        let literal = name.parse::<IpAddr>().ok();
        best(entries, |p| match literal {
            Some(addr) => p.addr_specificity(addr),
            None => p.name_specificity(&name),
        })
    }

    /// The most specific entry matching `host`: machine level first, then org.
    fn host_entry(&self, host: &str) -> Option<(Level, &Entry)> {
        self.levels()
            .find_map(|(level, entries)| Self::host_entry_in(entries, host).map(|e| (level, e)))
    }

    /// Whether the session may reach `host` at all. `serves_host`: the
    /// session holds a credential for it.
    pub fn site(&self, host: &str, serves_host: bool) -> Decision {
        if serves_host {
            return Decision {
                allowed: true,
                basis: Basis::Service,
            };
        }
        if let Some((level, entry)) = self.host_entry(host) {
            return Decision {
                allowed: entry.action == Action::Allow,
                basis: Basis::Entry {
                    level,
                    pattern: entry.pattern.canonical(),
                    action: entry.action,
                },
            };
        }
        let (allowed, level) = match self.machine.as_ref().map(|m| m.mode) {
            Some(MachineMode::All) => (true, Level::Machine),
            Some(MachineMode::None) => (false, Level::Machine),
            _ => (self.org_mode == Mode::All, Level::Org),
        };
        Decision {
            allowed,
            basis: Basis::Mode { level },
        }
    }

    /// Whether this policy can judge an address differently from the
    /// operator guard alone: some entry allows (a host or address grant may
    /// open an internal address) or names an address (a remove may close a
    /// public one). When false, the guard's verdict is the policy's.
    pub fn judges_addresses(&self) -> bool {
        self.levels().any(|(_, entries)| {
            entries
                .iter()
                .any(|e| e.action == Action::Allow || e.pattern.is_address())
        })
    }

    /// Whether the policy names any address (IP or CIDR) entry, at either
    /// level. Such a policy can refuse a public address, so a dial must be
    /// pinned to the addresses it checked.
    pub fn has_address_entries(&self) -> bool {
        self.levels()
            .any(|(_, entries)| entries.iter().any(|e| e.pattern.is_address()))
    }

    /// Whether the gateway may dial `addr` for `host`. `restricted`: the
    /// destination guard classifies the address as non-public. `metadata`:
    /// it is a cloud instance-metadata address.
    ///
    /// Levels decide in turn, machine then org. At a level, the most
    /// specific entry matching the host name and the most specific matching
    /// the address are both consulted: either removing refuses; otherwise
    /// an allow lets that level decide. Only a level with neither falls
    /// through. A name remove judges only an internal address: for a public
    /// one the site check has already spoken (a served host passes it).
    /// An internal address needs an allow (a metadata address an exact-IP
    /// one); with no entry at any level only a public address passes.
    pub fn admits_addr(&self, host: &str, addr: IpAddr, restricted: bool, metadata: bool) -> bool {
        let addr = canonical_ip(addr);
        for (_, entries) in self.levels() {
            let by_addr = best(entries, |p| p.addr_specificity(addr));
            let by_name = Self::host_entry_in(entries, host)
                .filter(|e| restricted || e.action == Action::Allow);
            if by_addr.is_none() && by_name.is_none() {
                continue;
            }
            if [by_addr, by_name]
                .iter()
                .flatten()
                .any(|e| e.action == Action::Remove)
            {
                return false;
            }
            if metadata {
                return by_addr.is_some_and(|e| e.pattern == Pattern::Ip { ip: addr });
            }
            return true;
        }
        !restricted
    }
}

#[cfg(test)]
mod tests;
