//! The one outbound HTTP client, `reqwest` on rustls with the `ring` provider.

use std::fmt;
use std::sync::Once;
use std::time::Duration;

use zeroize::Zeroizing;

/// Longest OIDC discovery document, JWKS, token response, or ACS status reply
/// Keyring reads, in bytes.
pub const MAX_METADATA_BYTES: usize = 1024 * 1024;

/// Longest Key Vault data-plane response body Keyring reads, in bytes.
/// Key Vault secret values cap at 25 KiB and list pages at 25 items.
pub const MAX_KEY_VAULT_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Longest Azure ARM, Resource Graph, Log Analytics or Microsoft Graph
/// response body Keyring reads, in bytes.
pub const MAX_AZURE_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Longest non-2xx Azure error response body parsed for an error code, in bytes.
pub const MAX_AZURE_ERROR_BYTES: usize = 64 * 1024;

/// Read a response body chunk-by-chunk up to `max` bytes, giving up as soon
/// as `Content-Length` or streamed chunks exceed `max`. Returns `Ok(None)`
/// when the body is too large. Overwritten when dropped.
pub(crate) async fn read_capped(
    mut res: reqwest::Response,
    max: usize,
) -> Result<Option<Zeroizing<Vec<u8>>>, reqwest::Error> {
    if res.content_length().is_some_and(|n| n > max as u64) {
        return Ok(None);
    }
    let initial = res
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(0)
        .min(64 * 1024)
        .min(max);
    let mut body = Zeroizing::new(Vec::with_capacity(initial));
    while let Some(chunk) = res.chunk().await? {
        if body.len().saturating_add(chunk.len()) > max {
            return Ok(None);
        }
        if body.capacity() < body.len() + chunk.len() {
            // Grow by hand so any previous heap buffer holding secret bytes is
            // zeroised before being freed.
            let next_cap = (body.len() + chunk.len())
                .max(body.capacity().saturating_mul(2))
                .min(max);
            let mut bigger = Zeroizing::new(Vec::with_capacity(next_cap));
            bigger.extend_from_slice(&body);
            body = bigger;
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}

/// Like [`read_capped`], pre-allocating `max` bytes upfront so secret-bearing
/// responses (such as OIDC/OBO/managed-identity tokens) never reallocate and
/// leave copies on the heap before being zeroised.
pub(crate) async fn read_capped_secret(
    mut res: reqwest::Response,
    max: usize,
) -> Result<Option<Zeroizing<Vec<u8>>>, reqwest::Error> {
    if res.content_length().is_some_and(|n| n > max as u64) {
        return Ok(None);
    }
    let mut body = Zeroizing::new(Vec::with_capacity(max));
    while let Some(chunk) = res.chunk().await? {
        if body.len().saturating_add(chunk.len()) > max {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}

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

    #[tokio::test]
    async fn read_capped_rejects_oversized_content_length_and_chunked_bodies() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn serve_once(raw: &'static [u8]) -> (String, tokio::task::JoinHandle<()>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut req = [0u8; 1024];
                let _ = sock.read(&mut req).await;
                let _ = sock.write_all(raw).await;
                let _ = sock.shutdown().await;
            });
            (format!("http://{addr}/"), handle)
        }

        let http = client(false).unwrap();
        let exact = b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n12345678";
        let (url, h) = serve_once(exact).await;
        let ok = read_capped(http.get(&url).send().await.unwrap(), 8)
            .await
            .unwrap();
        assert_eq!(ok.as_deref().map(Vec::as_slice), Some(&b"12345678"[..]));
        h.abort();

        let (url, h) = serve_once(exact).await;
        let ok_secret = read_capped_secret(http.get(&url).send().await.unwrap(), 8)
            .await
            .unwrap();
        assert_eq!(
            ok_secret.as_deref().map(Vec::as_slice),
            Some(&b"12345678"[..])
        );
        h.abort();

        let chunked_ok =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n1234\r\n4\r\n5678\r\n0\r\n\r\n";
        let (url, h) = serve_once(chunked_ok).await;
        let ok = read_capped(http.get(&url).send().await.unwrap(), 8)
            .await
            .unwrap();
        assert_eq!(ok.as_deref().map(Vec::as_slice), Some(&b"12345678"[..]));
        h.abort();

        let cases: &[(&str, &[u8])] = &[
            (
                "too-big-cl",
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n123456789",
            ),
            (
                "too-big-chunked",
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n1234\r\n4\r\n5678\r\n1\r\n9\r\n0\r\n\r\n",
            ),
            (
                "claimed-huge",
                b"HTTP/1.1 200 OK\r\nContent-Length: 1000000000\r\n\r\n",
            ),
        ];
        for (name, raw) in cases {
            let (url, h) = serve_once(raw).await;
            let got = read_capped(http.get(&url).send().await.unwrap(), 8)
                .await
                .unwrap();
            assert!(got.is_none(), "read_capped should reject {name}");
            h.abort();

            let (url, h) = serve_once(raw).await;
            let got = read_capped_secret(http.get(&url).send().await.unwrap(), 8)
                .await
                .unwrap();
            assert!(got.is_none(), "read_capped_secret should reject {name}");
            h.abort();
        }
    }
}
