//! The network access policy as connect resolution reads it, against REAL
//! PostgreSQL: the organization's mode and entries, a machine's, and the
//! served-host pass.
//!
//!   GATEWAY_TEST_DATABASE_URL=postgres://… cargo test -p proxy network_pg

use sqlx::PgPool;

use crate::connect::PolicyEngineExt;

use crate::test_support::{
    engine_with_pepper, identity, lists, org, reset_sessions, rule, secret, session_row,
    session_started_by_identity, session_token, tag_of, test_pool, vault_profile, vault_profile_id,
    workspace, IdentityOwner, Listed, TEST_PEPPER,
};

async fn reset(pool: &PgPool, prefix: &str) {
    let like = format!("{prefix}%");
    for sql in [
        "DELETE FROM network_site_entries WHERE organization_id LIKE $1",
        "DELETE FROM machine_network_policies WHERE organization_id LIKE $1",
        "DELETE FROM org_network_policies WHERE organization_id LIKE $1",
    ] {
        sqlx::query(sql).bind(&like).execute(pool).await.unwrap();
    }
    reset_sessions(pool, prefix).await;
    for sql in [
        "DELETE FROM policy_rules WHERE id LIKE $1",
        "DELETE FROM secrets WHERE id LIKE $1",
        "DELETE FROM access_profile_vaults WHERE vault_id LIKE $1",
        "DELETE FROM access_profiles WHERE id LIKE $1",
        "DELETE FROM vaults WHERE id LIKE $1",
        "DELETE FROM organizations WHERE id LIKE $1",
    ] {
        sqlx::query(sql).bind(&like).execute(pool).await.unwrap();
    }
}

async fn org_mode(pool: &PgPool, org: &str, mode: &str) {
    sqlx::query(
        "INSERT INTO org_network_policies (organization_id, mode, updated_at) VALUES ($1, $2, now())",
    )
    .bind(org)
    .bind(mode)
    .execute(pool)
    .await
    .unwrap();
}

async fn entry(pool: &PgPool, org: &str, machine: Option<&str>, pattern: &str, action: &str) {
    let p = netaccess::parse_pattern(pattern).unwrap();
    sqlx::query(
        "INSERT INTO network_site_entries (id, organization_id, identity_id, pattern, kind, action)
         VALUES (gen_random_uuid()::text, $1, $2, $3, $4, $5)",
    )
    .bind(org)
    .bind(machine)
    .bind(p.canonical())
    .bind(p.kind())
    .bind(action)
    .execute(pool)
    .await
    .unwrap();
}

/// An org with one vault: `(pool, org, vault)`, reset first.
async fn world(prefix: &str) -> Option<(PgPool, String, String)> {
    let pool = test_pool().await?;
    reset(&pool, prefix).await;
    let (o, v) = (format!("{prefix}org"), format!("{prefix}v"));
    org(&pool, &o).await;
    workspace(&pool, &v, &o).await;
    vault_profile(&pool, &v, &o).await;
    Some((pool, o, v))
}

async fn decide(pool: &PgPool, token: &str, host: &str) -> netaccess::Decision {
    let engine = engine_with_pepper(pool, std::time::Duration::from_secs(1));
    let session = engine.find_session(token).await.expect("the session");
    engine
        .resolve_naming(&session, host, &[])
        .await
        .expect("resolve")
        .network_site(host)
}

#[tokio::test]
async fn network_pg_no_policy_rows_allows_everything() {
    let prefix = "gwnet-none-";
    let Some((pool, o, v)) = world(prefix).await else {
        return;
    };
    let token = session_row(&pool, &format!("{prefix}s"), &v, &o).await;
    assert!(decide(&pool, &token, "pypi.org").await.allowed);
    reset(&pool, prefix).await;
}

#[tokio::test]
async fn network_pg_org_none_refuses_and_entry_allows() {
    let prefix = "gwnet-orgnone-";
    let Some((pool, o, v)) = world(prefix).await else {
        return;
    };
    org_mode(&pool, &o, "none").await;
    entry(&pool, &o, None, "*.ubuntu.com", "allow").await;
    let token = session_row(&pool, &format!("{prefix}s"), &v, &o).await;
    assert!(!decide(&pool, &token, "pypi.org").await.allowed);
    assert!(decide(&pool, &token, "archive.ubuntu.com").await.allowed);
    reset(&pool, prefix).await;
}

#[tokio::test]
async fn network_pg_served_host_passes_under_none() {
    let prefix = "gwnet-served-";
    let Some((pool, o, v)) = world(prefix).await else {
        return;
    };
    org_mode(&pool, &o, "none").await;
    let s = format!("{prefix}s");
    let token = session_row(&pool, &s, &v, &o).await;
    let engine = engine_with_pepper(&pool, std::time::Duration::from_secs(1));
    let key = format!("{prefix}key");
    secret(&engine, &key, Some(&v), &o, "api.example.test").await;
    lists(&pool, &s, &o, Listed::Secret(&key)).await;
    rule(
        &pool,
        &format!("{prefix}allow"),
        &o,
        Some(&v),
        &vault_profile_id(&v),
        "allow",
        ("secret", &[("secret_id", &key)]),
    )
    .await;
    let d = decide(&pool, &token, "api.example.test").await;
    assert!(d.allowed, "served host refused: {}", d.reason());
    assert!(!decide(&pool, &token, "other.example.test").await.allowed);
    reset(&pool, prefix).await;
}

#[tokio::test]
async fn network_pg_machine_policy_applies_to_its_sessions() {
    let prefix = "gwnet-machine-";
    let Some((pool, o, v)) = world(prefix).await else {
        return;
    };
    org_mode(&pool, &o, "none").await;
    let m = format!("{prefix}m");
    identity(&pool, &m, &o, IdentityOwner::Vault(&v)).await;
    entry(&pool, &o, Some(&m), "pypi.org", "allow").await;
    let s = format!("{prefix}s");
    let token = session_token(&tag_of(&s));
    session_started_by_identity(&pool, &s, &v, &o, &m, &token, TEST_PEPPER).await;
    assert!(decide(&pool, &token, "pypi.org").await.allowed);
    assert!(
        !decide(&pool, &token, "files.pythonhosted.org")
            .await
            .allowed
    );

    // A person's session in the same org does not get the machine's grant.
    let person_token = session_row(&pool, &format!("{prefix}p"), &v, &o).await;
    assert!(!decide(&pool, &person_token, "pypi.org").await.allowed);
    reset(&pool, prefix).await;
}

#[tokio::test]
async fn network_pg_unreadable_policy_fails_resolution() {
    let prefix = "gwnet-unreadable-";
    let Some((pool, o, v)) = world(prefix).await else {
        return;
    };
    org_mode(&pool, &o, "none").await;
    // A stored pattern the grammar refuses (written around the API).
    sqlx::query(
        "INSERT INTO network_site_entries (id, organization_id, identity_id, pattern, kind, action)
         VALUES (gen_random_uuid()::text, $1, NULL, '*', 'host', 'allow')",
    )
    .bind(&o)
    .execute(&pool)
    .await
    .unwrap();
    let token = session_row(&pool, &format!("{prefix}s"), &v, &o).await;
    let engine = engine_with_pepper(&pool, std::time::Duration::from_secs(1));
    let session = engine.find_session(&token).await.expect("the session");
    let resolved = engine.resolve_naming(&session, "pypi.org", &[]).await;
    assert!(
        resolved.is_err(),
        "a policy read in part resolved: {:?}",
        resolved.map(|r| r.network_site("pypi.org"))
    );
    reset(&pool, prefix).await;
}
