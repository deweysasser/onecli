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

/// Entries of one level. A row the grammar refuses fails the whole load:
/// a policy read in part is never enforced.
async fn entries(pool: &PgPool, org_id: &str, machine_id: Option<&str>) -> Result<Vec<Entry>> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT pattern, action FROM network_site_entries
          WHERE organization_id = $1
            AND identity_id IS NOT DISTINCT FROM $2
          ORDER BY created_at, id",
    )
    .bind(org_id)
    .bind(machine_id)
    .fetch_all(pool)
    .await
    .context("load network site entries")?;
    rows.into_iter()
        .map(|(pattern, action)| {
            Ok(Entry {
                pattern: netaccess::parse_pattern(&pattern)
                    .with_context(|| format!("stored network pattern {pattern:?}"))?,
                action: action_of(&action)?,
            })
        })
        .collect()
}

/// The network policy of a session in `org_id`, started by the machine
/// `machine_id` if any. Missing rows are the defaults (org `all`, machine
/// `inherit`).
pub async fn load_network_policy(
    pool: &PgPool,
    org_id: &str,
    machine_id: Option<&str>,
) -> Result<NetworkPolicy> {
    let org_mode: Option<String> =
        sqlx::query_scalar("SELECT mode FROM org_network_policies WHERE organization_id = $1")
            .bind(org_id)
            .fetch_optional(pool)
            .await
            .context("load org network policy")?;
    let org_mode = match org_mode.as_deref() {
        None | Some("all") => Mode::All,
        Some("none") => Mode::None,
        Some(other) => anyhow::bail!("unknown org network mode {other:?}"),
    };
    let org_entries = entries(pool, org_id, None).await?;
    let machine = match machine_id {
        None => None,
        Some(id) => {
            let mode: Option<String> = sqlx::query_scalar(
                "SELECT mode FROM machine_network_policies
                  WHERE identity_id = $1 AND organization_id = $2",
            )
            .bind(id)
            .bind(org_id)
            .fetch_optional(pool)
            .await
            .context("load machine network policy")?;
            let mode = match mode.as_deref() {
                None | Some("inherit") => MachineMode::Inherit,
                Some("all") => MachineMode::All,
                Some("none") => MachineMode::None,
                Some(other) => anyhow::bail!("unknown machine network mode {other:?}"),
            };
            Some(MachinePolicy {
                mode,
                entries: entries(pool, org_id, Some(id)).await?,
            })
        }
    };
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

        // Another machine's entries never leak into this one.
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
}
