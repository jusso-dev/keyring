//! The one outbound HTTP client, `reqwest` on rustls with the `ring` provider.

use std::fmt;
use std::sync::Once;
use std::time::Duration;

static INSTALL_PROVIDER: Once = Once::new();

/// Build the shared client. `https_only` is off only for local test servers.
///
/// Fails if the TLS settings can't be loaded, for example when
/// `SSL_CERT_FILE` points at a file with no certificates in it. Called
/// before Keyring starts listening, so the error stops start-up.
pub fn client(https_only: bool) -> Result<reqwest::Client, HttpError> {
    build(https_only, false)
}

/// A second client for the managed identity's token service, which listens
/// on plain HTTP at a local address. Same timeouts and no redirects. Only
/// ever pointed at an address that [`crate::auth::assertion::checked_endpoint`]
/// has accepted.
pub fn local_client() -> Result<reqwest::Client, HttpError> {
    // Never through a proxy: HTTP_PROXY would otherwise send the identity
    // header to the proxy instead of the local token service.
    build(false, true)
}

fn build(https_only: bool, no_proxy: bool) -> Result<reqwest::Client, HttpError> {
    INSTALL_PROVIDER.call_once(|| {
        // Fails only if another provider was installed first, which is fine.
        // Keyring deliberately uses `ring` rather than `aws-lc-rs` (banned in
        // deny.toml to avoid its C build); rustls 0.23.48 deprecated
        // `ring::default_provider` for lacking post-quantum key exchange.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    let builder = reqwest::Client::builder();
    let builder = if no_proxy {
        builder.no_proxy()
    } else {
        builder
    };
    builder
        .https_only(https_only)
        // Token endpoints must not redirect; following one could leak codes.
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("keyring/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(HttpError::from)
}

/// A page of HTML, which none of the services Keyring calls ever answers
/// with: it's from something in between, such as a proxy that blocks the
/// address. With a 200 it would otherwise pass for "done".
pub(crate) fn is_a_web_page(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| {
            t.trim_start()
                .get(..9)
                .is_some_and(|t| t.eq_ignore_ascii_case("text/html"))
        })
}

/// Error from an outbound call. Holds no request or response bodies.
#[derive(Debug)]
pub struct HttpError(String);

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HttpError {}

impl From<reqwest::Error> for HttpError {
    fn from(err: reqwest::Error) -> Self {
        // Strip the URL in case a query string carries anything sensitive.
        // reqwest's own message is only the kind ("error sending request");
        // the DNS, TLS or timeout detail is in the source chain.
        Self(error_chain(&err.without_url()))
    }
}

/// Flatten an error and its sources into one line for logs, such as
/// `error sending request: client error (Connect): dns error: ...`.
///
/// This is only as safe as the error types in the chain. Pass it transport
/// and parse errors, which describe the connection and not what was sent;
/// never an error that carries a request or response body.
pub fn error_chain(err: &dyn std::error::Error) -> String {
    let mut out = err.to_string();
    let mut src = err.source();
    // Bounded, in case a source chain loops.
    for _ in 0..16 {
        let Some(e) = src else { break };
        let next = e.to_string();
        // Some layers repeat their source's text; don't print it twice.
        if !out.ends_with(&next) {
            out.push_str(": ");
            out.push_str(&next);
        }
        src = e.source();
    }
    out
}

/// Parse a numeric `Retry-After` header value (seconds), capped at `max`.
pub(crate) fn parse_retry_after_value(
    value: &reqwest::header::HeaderValue,
    max: Duration,
) -> Option<Duration> {
    let secs: u64 = value.to_str().ok()?.trim().parse().ok()?;
    Some(Duration::from_secs(secs).min(max))
}

/// Parse a numeric `Retry-After` header (seconds), capped at `max`.
pub(crate) fn parse_retry_after(
    headers: &reqwest::header::HeaderMap,
    max: Duration,
) -> Option<Duration> {
    parse_retry_after_value(headers.get(reqwest::header::RETRY_AFTER)?, max)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_web_page_is_known_by_its_content_type() {
        use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderValue};
        let of = |t: Option<&'static str>| {
            let mut h = HeaderMap::new();
            if let Some(t) = t {
                h.insert(CONTENT_TYPE, HeaderValue::from_static(t));
            }
            is_a_web_page(&h)
        };
        assert!(of(Some("text/html")) && of(Some(" Text/HTML; charset=utf-8")));
        for other in [
            None,
            Some("application/json"),
            Some("text/plain"),
            Some("t"),
        ] {
            assert!(!of(other), "{other:?}");
        }
    }

    #[tokio::test]
    async fn network_errors_keep_their_cause_but_not_the_url() {
        let client = client(false).unwrap();
        // Nothing listens on port 9 of localhost, so the connection fails.
        let err = client
            .get("http://127.0.0.1:9/secrets/x?api-version=7.4&token=hunter2")
            .send()
            .await
            .unwrap_err();
        let msg = HttpError::from(err).to_string();
        assert!(msg.starts_with("error sending request"), "{msg}");
        assert!(msg.len() > "error sending request".len(), "{msg}");
        assert!(!msg.contains("hunter2"), "{msg}");
        assert!(!msg.contains("127.0.0.1:9/secrets"), "{msg}");
    }
}
