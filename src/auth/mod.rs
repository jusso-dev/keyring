//! Sign-in with Entra ID and session handling.

pub mod assertion;
pub mod cookies;
pub mod crypto;
pub mod entra;
pub mod eventgrid;
pub mod jwt;
pub mod oidc;
pub mod return_to;
pub mod session;
pub mod step_up;

use std::sync::Arc;

use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};

use crate::AppState;
use crate::auth::session::Session;

/// Base name of the session cookie. Gets the `__Host-` prefix over HTTPS.
pub const SESSION_COOKIE: &str = "keyring_session";
/// Base name of the short-lived cookie that carries sign-in state.
pub const LOGIN_COOKIE: &str = "keyring_login";

/// The signed-in session for this request. Only available on routes behind
/// [`require_session`].
#[derive(Clone)]
pub struct CurrentSession(pub Arc<Session>);

impl<S: Send + Sync> FromRequestParts<S> for CurrentSession {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<CurrentSession>()
            .cloned()
            // Reaching here means a route was registered outside the guard.
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)
    }
}

/// Middleware for every route except sign-in, health and static files.
/// Sends anyone without a live session to sign in, remembering where they
/// were going.
pub async fn require_session(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let cookie_name = state.cookies.name(SESSION_COOKIE);
    let id = cookies::get(req.headers(), &cookie_name).map(str::to_owned);
    if let Some(id) = id.as_deref() {
        match state.sessions.get_in_flight(id) {
            session::SessionLookup::Ready(session, _in_flight) => {
                crate::audit::note_session(&session);
                crate::audit::keep_session(session.clone());
                // Automatic refresh, HEAD, polling and subresources are passive.
                // Modern browsers mark navigations activated by a user gesture.
                if matches!(*req.method(), Method::GET | Method::POST)
                    && req
                        .headers()
                        .get("sec-fetch-user")
                        .is_some_and(|v| v == "?1")
                    && req
                        .headers()
                        .get("sec-fetch-mode")
                        .is_some_and(|v| v == "navigate")
                    && req.uri().path() != "/auth/keepalive"
                {
                    session.record_activity();
                }
                req.extensions_mut().insert(CurrentSession(session));
                return next.run(req).await;
            }
            session::SessionLookup::RateLimited(session) => {
                crate::audit::note_session(&session);
                crate::audit::keep_session(session);
                crate::audit::set_action(crate::audit::Action::RequestRefused);
                crate::audit::refuse(crate::audit::Refusal::RateLimited);
                let message = if matches!(*req.method(), Method::GET | Method::HEAD) {
                    "You already have several requests running. Wait a few seconds for them to finish, then try again."
                } else {
                    "You already have several requests running. Wait a few seconds for them to finish, then try again. Nothing was changed."
                };
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    [
                        (axum::http::header::RETRY_AFTER, "5"),
                        (axum::http::header::CACHE_CONTROL, "no-store"),
                    ],
                    crate::routes::assets::plain_page("Too many requests at once", message),
                )
                    .into_response();
            }
            session::SessionLookup::Missing => {}
        }
    }

    // A GET goes back where it was going. A form post is never replayed:
    // it goes back to the form's own page (from a same-origin `Referer`),
    // and the sign-in page says nothing was saved.
    // HEAD too: link previewers and uptime probes send it, and it is no
    // more a form post than GET is.
    let is_get = matches!(*req.method(), Method::GET | Method::HEAD);
    if !is_get || id.is_some() || req.uri().path() != "/" {
        // A first visit to the home page is the normal way to sign in.
        // Otherwise a protected route refused this request before dispatch.
        crate::audit::set_action(if is_get {
            crate::audit::Action::SessionSignInRequired
        } else {
            crate::audit::Action::RequestRefused
        });
        crate::audit::refuse(crate::audit::Refusal::NoSession);
    }
    let return_to = if is_get {
        req.uri().path_and_query().map(|pq| pq.as_str().to_owned())
    } else {
        referer_path(req.headers(), &state.config.base_url)
    };
    let return_to = return_to::sanitise(return_to.as_deref());
    let mut target = format!("/auth/sign-in?return_to={}", return_to::encode(&return_to));
    match (is_get, id.as_deref()) {
        // Whether or not the cookie is still there: another tab may have been
        // sent here first, or signed out, and taken it away.
        (false, _) => target.push_str("&reason=unsaved"),
        (true, Some("locked")) => target.push_str("&reason=locked"),
        (true, Some(_)) => target.push_str("&reason=expired"),
        // No session cookie at all: nobody was signed out.
        (true, None) => {}
    }
    // The cookie is left alone. It names nothing, so it does no harm, and by
    // now the browser may have a new one: another tab signed in again while
    // this request was on its way.
    Redirect::to(&target).into_response()
}

/// The local path and query of a same-origin `Referer`, if there is one.
fn referer_path(headers: &axum::http::HeaderMap, base_url: &str) -> Option<String> {
    let referer = headers.get(axum::http::header::REFERER)?.to_str().ok()?;
    let rest = referer.strip_prefix(base_url)?;
    // `https://keyring.example.com.evil` must not count as this site.
    rest.starts_with('/')
        .then(|| rest.split('#').next().unwrap_or(rest).to_owned())
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderMap, HeaderValue, header::REFERER};

    use super::*;

    fn with(referer: &'static str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(REFERER, HeaderValue::from_static(referer));
        h
    }

    #[test]
    fn referer_must_be_this_site() {
        let base = "https://keyring.example.com";
        assert_eq!(
            referer_path(&with("https://keyring.example.com/secrets/new?x=1#f"), base).as_deref(),
            Some("/secrets/new?x=1")
        );
        assert_eq!(
            referer_path(&with("https://keyring.example.com.evil/secrets"), base),
            None
        );
        assert_eq!(referer_path(&with("https://evil.example/"), base), None);
        assert_eq!(referer_path(&HeaderMap::new(), base), None);
    }
}
