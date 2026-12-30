//! Network access policy rows: the organization's mode and site entries,
//! and a machine's. Read at CONNECT with the rest of the connect resolution
//! and cached with it.

use anyhow::{Context, Result};
use netaccess::{Action, Entry, MachineMode, MachinePolicy, Mode, NetworkPolicy};
use sqlx::PgPool;

fn action_of(raw: &str) -> Result<Action> {
    match raw {
        "allow" => Ok(Action::Allow),
        "remove" => Ok(Action::Remove),
        other => anyhow::bail!("unknown network entry action {other:?}"),
    }
}

fn entry_of(pattern: &str, action: &str) -> Result<Entry> {
    Ok(Entry {
        pattern: netaccess::parse_pattern(pattern)
            .with_context(|| format!("stored network pattern {pattern:?}"))?,
        action: action_of(action)?,
    })
}

/// One row of the policy query: a level's mode, or one of its entries.
#[derive(sqlx::FromRow)]
struct Row {
    /// `org_mode`, `machine_mode`, `org_entry` or `machine_entry`.
    kind: String,
    /// The mode, or the entry's pattern.
    value: String,
    /// The entry's action; `None` for a mode.
    action: Option<String>,
}

/// The policy's rows in one round trip: the org's mode, the machine's (only
/// when it belongs to the org), and both levels' entries in the order they
/// were written. A machine of another organization contributes nothing.
const POLICY_QUERY: &str = "
    SELECT kind, value, action FROM (
        SELECT 'org_mode' AS kind, mode::text AS value, NULL::text AS action,
               NULL::timestamp AS created_at, NULL::text AS id
          FROM org_network_policies
         WHERE organization_id = $1
        UNION ALL
        SELECT 'machine_mode', mode::text, NULL, NULL, NULL
          FROM machine_network_policies
         WHERE $2::text IS NOT NULL AND identity_id = $2 AND organization_id = $1
        UNION ALL
        SELECT CASE WHEN identity_id IS NULL THEN 'org_entry' ELSE 'machine_entry' END,
               pattern, action::text, created_at, id
          FROM network_site_entries
         WHERE organization_id = $1
           AND (identity_id IS NULL OR ($2::text IS NOT NULL AND identity_id = $2))
    ) rows
    ORDER BY kind, created_at, id";

/// The network policy of a session in `org_id`, started by the machine
/// `machine_id` if any. Missing rows are the defaults (org `all`, machine
/// `inherit`). One query. A row the grammar refuses, or an unknown mode or
/// action, fails the whole load: a policy read in part is never enforced.
pub async fn load_network_policy(
    pool: &PgPool,
    org_id: &str,
    machine_id: Option<&str>,
) -> Result<NetworkPolicy> {
    let rows: Vec<Row> = sqlx::query_as(POLICY_QUERY)
        .bind(org_id)
        .bind(machine_id)
        .fetch_all(pool)
        .await
        .context("load network policy")?;
    let mut org_mode = Mode::All;
    let mut org_entries = Vec::new();
    let mut machine = machine_id.map(|_| MachinePolicy::default());
    for row in rows {
        match (row.kind.as_str(), row.action.as_deref()) {
            ("org_mode", _) => {
                org_mode = match row.value.as_str() {
                    "all" => Mode::All,
                    "none" => Mode::None,
                    other => anyhow::bail!("unknown org network mode {other:?}"),
                }
            }
            ("machine_mode", _) => {
                let mode = match row.value.as_str() {
                    "inherit" => MachineMode::Inherit,
                    "all" => MachineMode::All,
                    "none" => MachineMode::None,
                    other => anyhow::bail!("unknown machine network mode {other:?}"),
                };
                if let Some(m) = machine.as_mut() {
                    m.mode = mode;
                }
            }
            ("org_entry", Some(action)) => org_entries.push(entry_of(&row.value, action)?),
            ("machine_entry", Some(action)) => {
                let entry = entry_of(&row.value, action)?;
                if let Some(m) = machine.as_mut() {
                    m.entries.push(entry);
                }
            }
            (kind, _) => anyhow::bail!("unexpected network policy row {kind:?}"),
        }
    }
    Ok(NetworkPolicy {
        org_mode,
        org_entries,
        machine,
    })
}

#[cfg(test)]
mod pg_tests {
    //! Gated on `GATEWAY_TEST_DATABASE_URL` like the other gateway DB tests.
    use super::*;

    async fn test_pool() -> Option<PgPool> {
        let Ok(url) = std::env::var("GATEWAY_TEST_DATABASE_URL") else {
            assert!(
                std::env::var("CI").is_err(),
                "GATEWAY_TEST_DATABASE_URL must be set in CI"
            );
            eprintln!("skipping: GATEWAY_TEST_DATABASE_URL unset");
            return None;
        };
        Some(crate::create_pool(&url).await.expect("connect"))
    }

    async fn exec(pool: &PgPool, sql: &str, binds: &[&str]) {
        let mut q = sqlx::query(sql);
        for b in binds {
            q = q.bind(*b);
        }
        q.execute(pool).await.unwrap();
    }

    /// An organization with a vault and a machine in it. Returns
    /// `(org, machine)`.
    async fn world(pool: &PgPool, p: &str) -> (String, String) {
        let (org, vault, machine) = (format!("{p}org"), format!("{p}v"), format!("{p}m"));
        // A rerun starts clean: children first, the organization last.
        for sql in [
            "DELETE FROM network_site_entries WHERE organization_id = $1",
            "DELETE FROM machine_network_policies WHERE organization_id = $1",
            "DELETE FROM org_network_policies WHERE organization_id = $1",
            "DELETE FROM identities WHERE organization_id = $1",
            "DELETE FROM vaults WHERE organization_id = $1",
            "DELETE FROM organizations WHERE id = $1",
        ] {
            exec(pool, sql, &[&org]).await;
        }
        exec(
            pool,
            "INSERT INTO organizations (id, name, slug, updated_at) VALUES ($1, $1, $1, now())",
            &[&org],
        )
        .await;
        exec(
            pool,
            "INSERT INTO vaults (id, name, organization_id, updated_at) VALUES ($1, $1, $2, now())",
            &[&vault, &org],
        )
        .await;
        exec(
            pool,
            "INSERT INTO identities (id, organization_id, vault_id, name) VALUES ($1, $2, $3, $1)",
            &[&machine, &org, &vault],
        )
        .await;
        (org, machine)
    }

    async fn entry(
        pool: &PgPool,
        org: &str,
        machine: Option<&str>,
        pattern: &str,
        kind: &str,
        action: &str,
    ) {
        sqlx::query(
            "INSERT INTO network_site_entries (id, organization_id, identity_id, pattern, kind, action)
             VALUES (gen_random_uuid()::text, $1, $2, $3, $4, $5)",
        )
        .bind(org)
        .bind(machine)
        .bind(pattern)
        .bind(kind)
        .bind(action)
        .execute(pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn load_network_policy_defaults_without_rows() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let (org, machine) = world(&pool, "netpol-default-").await;
        let p = load_network_policy(&pool, &org, Some(&machine))
            .await
            .unwrap();
        assert!(p.is_default());
        assert_eq!(p.machine.unwrap().mode, MachineMode::Inherit);
        let p = load_network_policy(&pool, &org, None).await.unwrap();
        assert!(p.is_default());
        assert!(p.machine.is_none());
    }

    #[tokio::test]
    async fn load_network_policy_reads_org_and_machine() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let (org, machine) = world(&pool, "netpol-read-").await;
        exec(
            &pool,
            "INSERT INTO org_network_policies (organization_id, mode, updated_at) VALUES ($1, 'none', now())",
            &[&org],
        )
        .await;
        exec(
            &pool,
            "INSERT INTO machine_network_policies (identity_id, organization_id, mode, updated_at)
             VALUES ($1, $2, 'all', now())",
            &[&machine, &org],
        )
        .await;
        entry(&pool, &org, None, "*.ubuntu.com", "suffix", "allow").await;
        entry(
            &pool,
            &org,
            Some(&machine),
            "*.facebook.com",
            "suffix",
            "remove",
        )
        .await;
        entry(
            &pool,
            &org,
            Some(&machine),
            "100.64.0.0/10",
            "cidr",
            "allow",
        )
        .await;

        let p = load_network_policy(&pool, &org, Some(&machine))
            .await
            .unwrap();
        assert_eq!(p.org_mode, Mode::None);
        assert_eq!(p.org_entries.len(), 1);
        assert_eq!(p.org_entries[0].pattern.canonical(), "*.ubuntu.com");
        let m = p.machine.as_ref().unwrap();
        assert_eq!(m.mode, MachineMode::All);
        assert_eq!(m.entries.len(), 2);
        assert!(!p.site("www.facebook.com", false).allowed);
        assert!(p.site("pypi.org", false).allowed);

        // A session no machine started: the org's policy alone.
        let p = load_network_policy(&pool, &org, None).await.unwrap();
        assert!(!p.site("pypi.org", false).allowed);
        assert!(p.site("archive.ubuntu.com", false).allowed);
    }

    #[tokio::test]
    async fn load_network_policy_fails_closed_on_bad_row() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let (org, _) = world(&pool, "netpol-bad-").await;
        entry(&pool, &org, None, "*", "host", "allow").await;
        assert!(load_network_policy(&pool, &org, None).await.is_err());
    }

    #[tokio::test]
    async fn load_network_policy_ignores_other_orgs_and_machines() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let (org_b, _) = world(&pool, "netpol-iso-b-").await;
        entry(&pool, &org_b, None, "b.example", "host", "allow").await;
        let (org_a, m1) = world(&pool, "netpol-iso-a-").await;
        exec(
            &pool,
            "INSERT INTO org_network_policies (organization_id, mode, updated_at) VALUES ($1, 'none', now())",
            &[&org_a],
        )
        .await;
        let m2 = format!("{org_a}-m2");
        exec(
            &pool,
            "INSERT INTO identities (id, organization_id, vault_id, name) VALUES ($1, $2, $3, $1)",
            &[&m2, &org_a, "netpol-iso-a-v"],
        )
        .await;
        exec(
            &pool,
            "INSERT INTO machine_network_policies (identity_id, organization_id, mode, updated_at)
             VALUES ($1, $2, 'all', now())",
            &[&m2, &org_a],
        )
        .await;
        entry(&pool, &org_a, Some(&m2), "m2.example", "host", "allow").await;

        let p = load_network_policy(&pool, &org_a, Some(&m1)).await.unwrap();
        assert_eq!(p.org_mode, Mode::None);
        assert!(p.org_entries.is_empty());
        let m = p.machine.unwrap();
        assert_eq!(m.mode, MachineMode::Inherit);
        assert!(m.entries.is_empty());

        // m2 named under another organization: none of its rows apply.
        let p = load_network_policy(&pool, &org_b, Some(&m2)).await.unwrap();
        assert_eq!(p.org_mode, Mode::All);
        let names: Vec<_> = p
            .org_entries
            .iter()
            .map(|e| e.pattern.canonical())
            .collect();
        assert_eq!(names, vec!["b.example".to_string()]);
        let m = p.machine.unwrap();
        assert_eq!(m.mode, MachineMode::Inherit);
        assert!(m.entries.is_empty());

        // And under its own, its own.
        let p = load_network_policy(&pool, &org_a, Some(&m2)).await.unwrap();
        let m = p.machine.unwrap();
        assert_eq!(m.mode, MachineMode::All);
        assert_eq!(m.entries.len(), 1);
    }
}
