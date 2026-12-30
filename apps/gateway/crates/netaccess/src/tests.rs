//! The spec's worked examples and the precedence rules, as a table.
//! Spec: docs/superpowers/specs/2026-12-29-network-access-control-design.md

use super::*;
use std::net::IpAddr;

fn e(raw: &str, action: Action) -> Entry {
    Entry {
        pattern: parse_pattern(raw).unwrap(),
        action,
    }
}
fn allow(raw: &str) -> Entry {
    e(raw, Action::Allow)
}
fn remove(raw: &str) -> Entry {
    e(raw, Action::Remove)
}
fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// Org `none` + allow `*.ubuntu.com`, `*.windowsupdate.com`; the machine
/// as given.
fn org_none(machine: Option<MachinePolicy>) -> NetworkPolicy {
    NetworkPolicy {
        org_mode: Mode::None,
        org_entries: vec![allow("*.ubuntu.com"), allow("*.windowsupdate.com")],
        machine,
    }
}
fn machine(mode: MachineMode, entries: Vec<Entry>) -> Option<MachinePolicy> {
    Some(MachinePolicy { mode, entries })
}

// ── Worked examples ────────────────────────────────────────────────────

#[test]
fn example_a_inherit_org_entry_allows() {
    let p = org_none(machine(MachineMode::Inherit, vec![]));
    let d = p.site("archive.ubuntu.com", false);
    assert!(d.allowed);
    assert_eq!(
        d.basis,
        Basis::Entry {
            level: Level::Org,
            pattern: "*.ubuntu.com".into(),
            action: Action::Allow
        }
    );
}

#[test]
fn example_a_inherit_org_none_refuses() {
    let p = org_none(machine(MachineMode::Inherit, vec![]));
    let d = p.site("pypi.org", false);
    assert!(!d.allowed);
    assert_eq!(d.basis, Basis::Mode { level: Level::Org });
}

#[test]
fn served_host_allowed_under_none() {
    let p = org_none(machine(MachineMode::None, vec![remove("api.github.com")]));
    let d = p.site("api.github.com", true);
    assert!(d.allowed);
    assert_eq!(d.basis, Basis::Service);
}

#[test]
fn example_b_machine_all_with_remove() {
    let p = org_none(machine(MachineMode::All, vec![remove("*.facebook.com")]));
    assert!(p.site("pypi.org", false).allowed);
    let d = p.site("www.facebook.com", false);
    assert!(!d.allowed);
    assert_eq!(
        d.basis,
        Basis::Entry {
            level: Level::Machine,
            pattern: "*.facebook.com".into(),
            action: Action::Remove
        }
    );
}

#[test]
fn example_c_ip_grant_admits_tailnet_ip_literal() {
    let p = org_none(machine(MachineMode::None, vec![allow("100.101.102.103")]));
    assert!(p.site("100.101.102.103", false).allowed);
    assert!(p.admits_addr("100.101.102.103", ip("100.101.102.103"), true, false));
}

#[test]
fn example_c_ip_grant_does_not_allow_name() {
    let p = org_none(machine(MachineMode::None, vec![allow("100.101.102.103")]));
    assert!(!p.site("nas.tail1234.ts.net", false).allowed);
}

#[test]
fn example_d_suffix_grant_admits_resolved_private() {
    let p = org_none(machine(MachineMode::None, vec![allow("*.tail1234.ts.net")]));
    assert!(p.site("nas.tail1234.ts.net", false).allowed);
    assert!(p.admits_addr("nas.tail1234.ts.net", ip("100.101.102.103"), true, false));
}

#[test]
fn metadata_needs_exact_ip() {
    let p = org_none(machine(MachineMode::None, vec![allow("*.tail1234.ts.net")]));
    assert!(!p.admits_addr("evil.tail1234.ts.net", ip("169.254.169.254"), true, true));

    let by_cidr = org_none(machine(MachineMode::None, vec![allow("169.254.0.0/16")]));
    assert!(!by_cidr.admits_addr("169.254.169.254", ip("169.254.169.254"), true, true));

    let by_ip = org_none(machine(MachineMode::None, vec![allow("169.254.169.254")]));
    assert!(by_ip.admits_addr("169.254.169.254", ip("169.254.169.254"), true, true));
}

#[test]
fn mode_all_never_admits_restricted() {
    let p = org_none(machine(MachineMode::All, vec![]));
    assert!(p.site("10.0.0.5", false).allowed);
    assert!(!p.admits_addr("10.0.0.5", ip("10.0.0.5"), true, false));
    let org_all = NetworkPolicy::default();
    assert!(!org_all.admits_addr("intranet", ip("192.168.1.1"), true, false));
}

// ── Precedence ─────────────────────────────────────────────────────────

#[test]
fn machine_entry_beats_org_entry() {
    let p = org_none(machine(MachineMode::Inherit, vec![remove("*.ubuntu.com")]));
    assert!(!p.site("archive.ubuntu.com", false).allowed);
}

#[test]
fn org_entry_beats_machine_mode() {
    let p = org_none(machine(MachineMode::None, vec![]));
    assert!(p.site("archive.ubuntu.com", false).allowed);
}

#[test]
fn inherit_uses_org_mode() {
    let mut p = org_none(machine(MachineMode::Inherit, vec![]));
    assert!(!p.site("pypi.org", false).allowed);
    p.org_mode = Mode::All;
    assert!(p.site("pypi.org", false).allowed);
}

#[test]
fn no_machine_uses_org() {
    let p = org_none(None);
    assert!(!p.site("pypi.org", false).allowed);
    assert!(p.site("archive.ubuntu.com", false).allowed);
}

#[test]
fn suffix_does_not_match_apex() {
    let p = org_none(None);
    assert!(!p.site("ubuntu.com", false).allowed);
    assert!(!p.site("evilubuntu.com", false).allowed);
}

#[test]
fn longer_suffix_beats_shorter() {
    let p = NetworkPolicy {
        org_mode: Mode::None,
        org_entries: vec![allow("*.example.com"), remove("*.bad.example.com")],
        machine: None,
    };
    assert!(p.site("ok.example.com", false).allowed);
    assert!(!p.site("x.bad.example.com", false).allowed);
}

#[test]
fn exact_beats_suffix() {
    let p = NetworkPolicy {
        org_mode: Mode::All,
        org_entries: vec![remove("*.example.com"), allow("good.example.com")],
        machine: None,
    };
    assert!(p.site("good.example.com", false).allowed);
    assert!(!p.site("other.example.com", false).allowed);
}

#[test]
fn remove_wins_tie() {
    let p = NetworkPolicy {
        org_mode: Mode::All,
        org_entries: vec![allow("*.example.com"), remove("*.example.com")],
        machine: None,
    };
    assert!(!p.site("a.example.com", false).allowed);
}

#[test]
fn cidr_longer_prefix_beats_shorter() {
    let p = NetworkPolicy {
        org_mode: Mode::None,
        org_entries: vec![allow("10.0.0.0/8"), remove("10.1.0.0/16")],
        machine: None,
    };
    assert!(p.admits_addr("10.2.0.1", ip("10.2.0.1"), true, false));
    assert!(!p.admits_addr("10.1.0.1", ip("10.1.0.1"), true, false));
}

#[test]
fn address_remove_drops_public_addr() {
    let p = NetworkPolicy {
        org_mode: Mode::All,
        org_entries: vec![remove("203.0.113.0/24")],
        machine: None,
    };
    assert!(!p.admits_addr("example.net", ip("203.0.113.7"), false, false));
    assert!(p.admits_addr("example.net", ip("198.51.100.7"), false, false));
}

#[test]
fn ip_literal_host_matches_ip_entry() {
    let p = NetworkPolicy {
        org_mode: Mode::None,
        org_entries: vec![allow("fd7a:115c:a1e0::/48")],
        machine: None,
    };
    assert!(p.site("fd7a:115c:a1e0::1", false).allowed);
    assert!(p.site("[fd7a:115c:a1e0::1]", false).allowed);
    assert!(p.admits_addr("[fd7a:115c:a1e0::1]", ip("fd7a:115c:a1e0::1"), true, false));
}

#[test]
fn mapped_v6_judged_as_v4() {
    let p = org_none(machine(MachineMode::None, vec![allow("100.101.102.103")]));
    assert!(p.admits_addr("x", ip("::ffff:100.101.102.103"), true, false));
}

#[test]
fn normalizes_host_case_dot_brackets() {
    let p = org_none(machine(
        MachineMode::None,
        vec![allow("NAS.Tail1234.ts.net.")],
    ));
    assert!(p.site("nas.tail1234.TS.NET.", false).allowed);
    assert!(p.site("NAS.tail1234.ts.net", false).allowed);
}

#[test]
fn default_policy_allows_and_is_default() {
    let p = NetworkPolicy::default();
    assert!(p.is_default());
    assert!(p.site("anything.example", false).allowed);
    assert!(p.admits_addr("anything.example", ip("93.184.216.34"), false, false));
    assert!(!org_none(None).is_default());
}

#[test]
fn policy_round_trips_through_json() {
    let p = org_none(machine(MachineMode::Inherit, vec![allow("10.0.0.0/8")]));
    let back: NetworkPolicy = serde_json::from_str(&serde_json::to_string(&p).unwrap()).unwrap();
    assert_eq!(back, p);
    let empty: NetworkPolicy = serde_json::from_str("{}").unwrap();
    assert!(empty.is_default());
}

// ── Grammar ────────────────────────────────────────────────────────────

#[test]
fn pattern_vectors() {
    #[derive(serde::Deserialize)]
    struct V {
        valid: Vec<(String, String, String)>,
        invalid: Vec<String>,
    }
    let v: V = serde_json::from_str(include_str!("pattern_vectors.json")).unwrap();
    for (raw, canonical, kind) in v.valid {
        let p = parse_pattern(&raw).unwrap_or_else(|e| panic!("{raw:?} rejected: {e}"));
        assert_eq!(p.canonical(), canonical, "canonical of {raw:?}");
        assert_eq!(p.kind(), kind, "kind of {raw:?}");
        // What is stored parses again to itself: the gateway loads it.
        let again = parse_pattern(&canonical).unwrap_or_else(|e| panic!("{canonical:?}: {e}"));
        assert_eq!(again.canonical(), canonical, "re-parse of {canonical:?}");
    }
    for raw in v.invalid {
        assert!(parse_pattern(&raw).is_err(), "{raw:?} accepted");
    }
}

// ── Review fixes ───────────────────────────────────────────────────────

#[test]
fn embedded_v4_forms_judged_as_v4() {
    let p = NetworkPolicy {
        org_mode: Mode::All,
        org_entries: vec![remove("203.0.113.0/24"), allow("100.101.102.103")],
        machine: None,
    };
    // NAT64, 6to4 and IPv4-compatible spellings of a removed public address.
    for v6 in ["64:ff9b::203.0.113.7", "2002:cb00:7107::1", "::203.0.113.7"] {
        assert!(!p.admits_addr("x", ip(v6), false, false), "{v6} admitted");
    }
    // And of a granted internal one.
    assert!(p.admits_addr("x", ip("64:ff9b::100.101.102.103"), true, false));
}

#[test]
fn single_label_public_suffix_rejected() {
    assert!(parse_pattern("*.com").is_err());
    assert!(parse_pattern("*.io").is_err());
    assert!(parse_pattern("*.lan").is_ok());
    assert!(parse_pattern("*.internal").is_ok());
}

#[test]
fn hostname_remove_keeps_internal_shut_despite_address_allow() {
    let p = NetworkPolicy {
        org_mode: Mode::None,
        org_entries: vec![allow("100.64.0.0/10")],
        machine: machine(MachineMode::None, vec![remove("nas.tail1234.ts.net")]),
    };
    // A served host passes the site check, but the dial stays refused.
    assert!(p.site("nas.tail1234.ts.net", true).allowed);
    assert!(!p.admits_addr("nas.tail1234.ts.net", ip("100.101.102.103"), true, false));
    assert!(p.admits_addr("other.tail1234.ts.net", ip("100.101.102.103"), true, false));
}

// ── Per-level precedence ───────────────────────────────────────────────

#[test]
fn machine_name_allow_beats_org_address_remove() {
    let p = NetworkPolicy {
        org_mode: Mode::All,
        org_entries: vec![remove("10.0.0.0/8")],
        machine: machine(MachineMode::Inherit, vec![allow("nas.corp.example")]),
    };
    assert!(p.admits_addr("nas.corp.example", ip("10.1.2.3"), true, false));
    // Another name on the same range: no machine entry, the org remove decides.
    assert!(!p.admits_addr("other.corp.example", ip("10.1.2.3"), true, false));
}

#[test]
fn machine_name_allow_beats_org_address_remove_on_public_addr() {
    let p = NetworkPolicy {
        org_mode: Mode::All,
        org_entries: vec![remove("203.0.113.0/24")],
        machine: machine(MachineMode::Inherit, vec![allow("example.com")]),
    };
    assert!(p.admits_addr("example.com", ip("203.0.113.7"), false, false));
    assert!(!p.admits_addr("example.net", ip("203.0.113.7"), false, false));
}

#[test]
fn machine_remove_beats_org_allow() {
    // Machine removes the range, org allows the name.
    let p = NetworkPolicy {
        org_mode: Mode::None,
        org_entries: vec![allow("nas.corp.example")],
        machine: machine(MachineMode::Inherit, vec![remove("10.0.0.0/8")]),
    };
    assert!(!p.admits_addr("nas.corp.example", ip("10.1.2.3"), true, false));
    // Machine removes a public range, org allows the name.
    let p = NetworkPolicy {
        org_mode: Mode::None,
        org_entries: vec![allow("example.com")],
        machine: machine(MachineMode::Inherit, vec![remove("203.0.113.0/24")]),
    };
    assert!(!p.admits_addr("example.com", ip("203.0.113.7"), false, false));
}

#[test]
fn machine_name_allow_does_not_open_metadata() {
    let p = NetworkPolicy {
        org_mode: Mode::All,
        org_entries: vec![allow("169.254.169.254")],
        machine: machine(MachineMode::Inherit, vec![allow("meta.example")]),
    };
    // The machine level decides, and a name is not an exact-IP grant.
    assert!(!p.admits_addr("meta.example", ip("169.254.169.254"), true, true));
    assert!(p.admits_addr("169.254.169.254", ip("169.254.169.254"), true, true));
}

#[test]
fn is_default_covers_machine_all_without_entries() {
    let base = NetworkPolicy::default();
    for (m, default) in [
        (None, true),
        (machine(MachineMode::Inherit, vec![]), true),
        (machine(MachineMode::All, vec![]), true),
        (machine(MachineMode::None, vec![]), false),
        (machine(MachineMode::All, vec![allow("example.com")]), false),
        (
            machine(MachineMode::Inherit, vec![remove("example.com")]),
            false,
        ),
    ] {
        let p = NetworkPolicy {
            machine: m.clone(),
            ..base.clone()
        };
        assert_eq!(p.is_default(), default, "{m:?}");
    }
    let with_org_entry = NetworkPolicy {
        org_entries: vec![allow("example.com")],
        ..base.clone()
    };
    assert!(!with_org_entry.is_default());
    let org_none = NetworkPolicy {
        org_mode: Mode::None,
        ..base
    };
    assert!(!org_none.is_default());
}
