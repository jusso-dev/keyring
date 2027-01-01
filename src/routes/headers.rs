//! Security headers on every response.

use axum::extract::{Request, State};
use axum::http::HeaderValue;
use axum::http::header;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::AppState;

/// Build the Content-Security-Policy. Scripts, styles and fonts only from
/// this site, no inline code, no framing. Forms may post here, and sign-out may
/// redirect on to Entra ID (browsers apply `form-action` to redirects).
pub(crate) fn csp(authority_host: &str) -> String {
    format!(
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
         font-src 'self'; connect-src 'self'; form-action 'self' {authority_host}; frame-ancestors 'none'; \
         base-uri 'none'"
    )
}

/// Longest any request may take, including Azure calls. The expiry
/// dashboard is the slowest page; it gives each vault its own limit and
/// stops the whole read well before this one (see `azure::fanout`), so it
/// can still show what it found.
pub(crate) const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(90);

pub(super) async fn layer(State(state): State<AppState>, req: Request, next: Next) -> Response {
    crate::marking::REQUEST
        .scope(state.config.marking, respond(state, req, next))
        .await
}

async fn respond(state: AppState, req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let path = crate::telemetry::shown_path(req.uri().path());
    let mut res = match tokio::time::timeout(state.request_limit, next.run(req)).await {
        Ok(res) => res,
        Err(_) => {
            tracing::warn!(%method, %path, "request timed out");
            // The request was dropped just now, and a change it had sent says
            // so on the audit event as it goes.
            let page = if crate::audit::is_outcome_unknown() {
                crate::routes::assets::plain_page(
                    "Keyring can't tell if that worked",
                    "Key Vault took too long to answer, so the change may or may not have been made. Check before you try again.",
                )
            } else if crate::audit::is_made() {
                crate::routes::assets::plain_page(
                    "The change was made",
                    "Azure made the change, and what Keyring does after it took too long. There's no need to do it again: go back and refresh the page to see it.",
                )
            } else {
                crate::routes::assets::plain_page(
                    "That took too long",
                    "Keyring stopped waiting for Azure. Try again, or narrow what you asked for.",
                )
            };
            (axum::http::StatusCode::GATEWAY_TIMEOUT, page).into_response()
        }
    };
    let h = res.headers_mut();
    if let Some(v) = &state.csp {
        h.insert(header::CONTENT_SECURITY_POLICY, v.clone());
    }
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        // `same-origin`, not `no-referrer`: with `no-referrer` browsers send
        // `Origin: null` on same-site form posts, which the origin check
        // would refuse. Nothing is sent to other sites either way.
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=()"),
    );
    if state.config.is_https() {
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    // Pages can show item names and secret values. Don't cache any HTML;
    // static files and downloads set their own cache header.
    if !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csp_blocks_inline_and_framing() {
        let c = csp("https://login.microsoftonline.com");
        assert!(c.contains("script-src 'self';"));
        assert!(c.contains("style-src 'self';"));
        assert!(c.contains("font-src 'self';"));
        assert!(!c.contains("unsafe-inline"));
        assert!(!c.contains("unsafe-eval"));
        assert!(c.contains("frame-ancestors 'none'"));
        assert!(c.contains("form-action 'self' https://login.microsoftonline.com;"));
    }
}
