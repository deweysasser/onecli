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
    if decision.allowed {
        return None;
    }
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
    Some(response::network_blocked(host, decision))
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
            network: Default::default(),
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

    #[test]
    fn allowed_is_none() {
        let d = NetworkPolicy::default().site("pypi.org", false);
        assert!(refusal(&ctx(), "pypi.org", "GET", "/", &d).is_none());
    }
}
