//! One-off messages shown on the next page, such as "Secret saved".
//!
//! The message rides in a short-lived encrypted cookie set on a redirect, is
//! read by the next request and cleared in its response.

use axum::extract::{Request, State};
use axum::http::header::SET_COOKIE;
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};

use crate::AppState;
use crate::auth::cookies;

pub const FLASH_COOKIE: &str = "keyring_flash";
/// Room for the longest there is, with two names of 127 characters in it. In a
/// cookie even 600 of four bytes each fit.
const MAX_LEN: usize = 600;
/// How long a flash message lives, in the cookie and on the server.
const FLASH_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashKind {
    Success,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flash {
    pub kind: FlashKind,
    pub message: String,
}

impl Flash {
    pub fn success(message: impl Into<String>) -> Self {
        Self {
            kind: FlashKind::Success,
            message: message.into(),
        }
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self {
            kind: FlashKind::Error,
            message: message.into(),
        }
    }

    pub fn is_error(&self) -> bool {
        self.kind == FlashKind::Error
    }

    fn encode(&self) -> Vec<u8> {
        let tag = match self.kind {
            FlashKind::Success => 's',
            FlashKind::Error => 'e',
        };
        let mut msg: String = self.message.chars().take(MAX_LEN).collect();
        msg.insert(0, tag);
        msg.into_bytes()
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        let s = std::str::from_utf8(raw).ok()?;
        let mut chars = s.chars();
        let kind = match chars.next()? {
            's' => FlashKind::Success,
            'e' => FlashKind::Error,
            _ => return None,
        };
        Some(Self {
            kind,
            message: chars.as_str().to_owned(),
        })
    }
}

/// Attach a flash message to a response (normally a redirect).
pub fn set(state: &AppState, res: &mut Response, flash: &Flash) {
    let name = state.cookies.name(FLASH_COOKIE);
    let sealed = state.flash_sealer.seal(&name, &flash.encode());
    state.cookies.append_set(
        res.headers_mut(),
        &name,
        &sealed,
        Some(FLASH_MAX_AGE.as_secs()),
    );
}

/// Redirect to `to` carrying a success flash message.
pub(crate) fn redirect_success(state: &AppState, to: &str, message: impl Into<String>) -> Response {
    let mut res = Redirect::to(to).into_response();
    set(state, &mut res, &Flash::success(message));
    res
}

/// Middleware: read any flash cookie into the request and clear it.
pub async fn layer(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let name = state.cookies.name(FLASH_COOKIE);
    let present = cookies::get(req.headers(), &name).map(str::to_owned);
    if let Some(flash) = present
        .as_deref()
        .and_then(|v| state.flash_sealer.open_within(&name, v, FLASH_MAX_AGE))
        .and_then(|raw| Flash::decode(&raw))
    {
        req.extensions_mut().insert(flash);
    }
    let mut res = next.run(req).await;
    // Clear it unless the handler set a new one.
    let set_new = res.headers().get_all(SET_COOKIE).iter().any(|v| {
        v.to_str()
            .is_ok_and(|s| s.strip_prefix(&name).is_some_and(|r| r.starts_with('=')))
    });
    // On to another page: that one shows it.
    if present.is_some() && !set_new && !res.status().is_redirection() {
        state.cookies.append_clear(res.headers_mut(), &name);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_truncate() {
        let f = Flash::success("Secret saved");
        assert_eq!(Flash::decode(&f.encode()), Some(f));
        // Two of the longest names and all that is said of a plain share.
        let names = Flash::success("n".repeat(2 * 127 + 220));
        assert_eq!(Flash::decode(&names.encode()), Some(names));
        let long = Flash::error("x".repeat(1000));
        assert_eq!(
            Flash::decode(&long.encode()).unwrap().message.len(),
            MAX_LEN
        );
        assert_eq!(Flash::decode(b"zbad"), None);
        assert_eq!(Flash::decode(b""), None);
    }
}
