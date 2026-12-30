//! The network access gate: whether an agent session may reach a host at
//! all, decided from the policy cached with the connect resolution
//! ([`crate::connect::ConnectResponse::network`]). Runs on CONNECT (both
//! lanes) and on plain-HTTP proxy requests, before anything is dialed.
//!
//! Internal addresses are judged again at dial time by the destination
//! guard ([`crate::egress`]), with the same policy's grants.

use hyper::{Response, StatusCode};
use telemetry::core::RequestDecision;
use tracing::warn;

use super::hooks::{self, ForwardResponseBody};
use super::response;
use context::ProxyContext;

/// `None` when `decision` lets the request through; otherwise the refusal,
/// already logged and recorded. `method` and `path` are what the request
/// row carries (`CONNECT` and `/` for a tunnel).
pub fn refusal(
    proxy_ctx: &ProxyContext,
    host: &str,
    method: &str,
    path: &str,
    decision: &netaccess::Decision,
) -> Option<Response<axum::body::Body>> {
    refusal_forward(proxy_ctx, host, method, path, decision)
        .map(|resp| resp.map(axum::body::Body::new))
}

/// [`refusal`], with the body type the forward path answers with.
pub fn refusal_forward(
    proxy_ctx: &ProxyContext,
    host: &str,
    method: &str,
    path: &str,
    decision: &netaccess::Decision,
) -> Option<Response<ForwardResponseBody>> {
    (!decision.allowed).then(|| refused_forward(proxy_ctx, host, method, path, decision))
}

/// The refusal for `decision`, logged and recorded, for a caller that
/// already knows the host is refused.
pub fn refused_forward(
    proxy_ctx: &ProxyContext,
    host: &str,
    method: &str,
    path: &str,
    decision: &netaccess::Decision,
) -> Response<ForwardResponseBody> {
    let reason = decision.reason();
    warn!(host = %host, reason = %reason, "BLOCKED by network access policy");
    if let Some(mut meta) = hooks::request_meta(
        proxy_ctx,
        host,
        method,
        path,
        StatusCode::FORBIDDEN.as_u16(),
        0,
    ) {
        meta.decision = Some(RequestDecision::Blocked {
            rule_name: format!("Network: {reason}"),
        });
        telemetry::on_request(meta.into_event());
    }
    response::network_blocked(host, decision)
}

/// Why the open lane is refused, for logs and the request row.
const OPEN_LANE_REASON: &str = "the open lane is not available under a network policy";

/// `None` when the open (raw tunnel) lane may serve a session under
/// `network`; otherwise the refusal, logged and recorded. The lane relays
/// bytes the gateway never reads, so only the CONNECT host could be judged:
/// a client could name an allowed host and speak to another on the same
/// addresses. Any policy but the default refuses it.
pub fn open_lane_refusal(
    proxy_ctx: &ProxyContext,
    host: &str,
    network: &netaccess::NetworkPolicy,
) -> Option<Response<axum::body::Body>> {
    if network.is_default() {
        return None;
    }
    warn!(host = %host, reason = OPEN_LANE_REASON, "BLOCKED by network access policy");
    if let Some(mut meta) = hooks::request_meta(
        proxy_ctx,
        host,
        "CONNECT",
        "/",
        StatusCode::FORBIDDEN.as_u16(),
        0,
    ) {
        meta.decision = Some(RequestDecision::Blocked {
            rule_name: format!("Network: {OPEN_LANE_REASON}"),
        });
        telemetry::on_request(meta.into_event());
    }
    let resp: Response<ForwardResponseBody> = response::network_open_lane_blocked(host);
    Some(resp.map(axum::body::Body::new))
}

/// Whether `conn` is a credential for `hostname` itself, for the network
/// gate's served-host pass. A connection whose provider binds a host
/// (`credential_host_field`) serves only the host in its non-secret
/// `metadata.bound_host`; any other serves every host it matched.
pub(crate) fn connection_serves_host(conn: &db::AppConnectionRow, hostname: &str) -> bool {
    if apps::credential_host_field(&conn.provider, hostname).is_none() {
        return true;
    }
    conn.metadata
        .as_ref()
        .and_then(|m| m.get(apps::BOUND_HOST_METADATA_KEY))
        .and_then(|v| v.as_str())
        .map(apps::normalize_host)
        .is_some_and(|bound| bound == apps::normalize_host(hostname))
}

#[cfg(test)]
mod tests {
    use super::*;
    use netaccess::{Mode, NetworkPolicy};

    fn ctx() -> ProxyContext {
        ProxyContext {
            workspace_id: None,
            organization_id: None,
            session_id: None,
            session_name: None,
            session_token: String::new(),
            unclaimed_until_ms: None,
        }
    }

    #[tokio::test]
    async fn refusal_is_403_network_blocked() {
        let policy = NetworkPolicy {
            org_mode: Mode::None,
            ..Default::default()
        };
        let d = policy.site("pypi.org", false);
        let resp = refusal(&ctx(), "pypi.org:443", "CONNECT", "/", &d).expect("refused");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(resp.headers()[response::DECISION_HEADER], "blocked");
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "network_blocked");
        assert_eq!(json["host"], "pypi.org");
    }

    #[tokio::test]
    async fn open_lane_refused_under_any_policy_but_the_default() {
        assert!(open_lane_refusal(&ctx(), "pypi.org:443", &NetworkPolicy::default()).is_none());
        let policy = NetworkPolicy {
            org_mode: Mode::None,
            ..Default::default()
        };
        let resp = open_lane_refusal(&ctx(), "pypi.org:443", &policy).expect("refused");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "network_blocked");
        assert!(json["message"].as_str().unwrap().contains("open lane"));
    }

    #[test]
    fn allowed_is_none() {
        let d = NetworkPolicy::default().site("pypi.org", false);
        assert!(refusal(&ctx(), "pypi.org", "GET", "/", &d).is_none());
    }

    /// The network gate's served-host pass: a host-bound connection serves
    /// only its own bound host, never another tenant's in the same zone.
    #[test]
    fn host_bound_connection_serves_only_its_bound_host() {
        let row = |bound: Option<&str>| db::AppConnectionRow {
            id: "c".into(),
            provider: "salesforce".into(),
            scope: "workspace".into(),
            owner_org_id: "org_1".into(),
            metadata: bound.map(|b| serde_json::json!({ "bound_host": b })),
            ..Default::default()
        };
        let bound = row(Some("Acme.my.salesforce.com"));
        assert!(connection_serves_host(&bound, "acme.my.salesforce.com"));
        assert!(!connection_serves_host(&bound, "evil.my.salesforce.com"));
        assert!(!connection_serves_host(
            &row(None),
            "acme.my.salesforce.com"
        ));
        // A provider that binds no host serves every host it matched.
        let unbound = db::AppConnectionRow {
            provider: "github".into(),
            ..row(None)
        };
        assert!(apps::credential_host_field("github", "api.github.com").is_none());
        assert!(connection_serves_host(&unbound, "api.github.com"));
    }
}
