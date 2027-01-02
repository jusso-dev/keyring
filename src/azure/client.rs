//! A small REST client that calls Azure as the signed-in user.
//!
//! Plain REST over `reqwest`, not the `azure_*` SDK crates. See
//! docs/architecture.md for why.

use std::sync::Arc;

use reqwest::Method;
use reqwest::header::{
    ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HeaderMap, WWW_AUTHENTICATE,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::auth::session::Session;
use crate::azure::token::{Resource, TokenBroker, TokenError};
use crate::http::HttpError;

/// A call that got no answer, or only part of one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkFailure {
    /// The cause, with no address and nothing that was sent.
    detail: String,
    /// The connection was made, so Azure may have had the request.
    sent: bool,
}

#[cfg(test)]
impl NetworkFailure {
    /// Nothing took the connection.
    pub(crate) fn unreachable() -> Self {
        Self {
            detail: "refused".into(),
            sent: false,
        }
    }
}

/// A failure after the request was sent, the cautious reading.
impl From<&str> for NetworkFailure {
    fn from(detail: &str) -> Self {
        Self {
            detail: detail.to_owned(),
            sent: true,
        }
    }
}

/// What went wrong calling Azure. Mapped to plain English by the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AzureError {
    /// Couldn't get a token for the user.
    Token(TokenError),
    /// Azure answered with an error status.
    Status {
        status: u16,
        /// Azure's error code, for example `Forbidden` or `SecretNotFound`.
        code: Option<String>,
        /// Azure's outer message. Shown under a form after a 400 on a write,
        /// and matched to spot purge protection. Never logged.
        message: Option<String>,
        /// Nested `innererror` messages, used only for internal matching (for
        /// example Log Analytics `SEM0100` table resolution errors). Never
        /// shown to users or logged.
        inner_message: Option<String>,
    },
    /// Couldn't reach Azure.
    Network(NetworkFailure),
    /// Azure's answer wasn't what we expected.
    Unreadable,
}

impl AzureError {
    /// Azure took the connection, and its answer didn't come or broke off.
    pub fn cut_short(&self) -> bool {
        matches!(self, Self::Network(f) if f.sent)
    }

    /// The vault doesn't take connections from where Keyring is. No role
    /// changes that.
    pub fn blocked_by_network(&self) -> bool {
        matches!(
            self,
            Self::Status { status: 403, code: Some(c), .. }
                if matches!(c.as_str(), "ForbiddenByFirewall" | "ForbiddenByConnection")
        )
    }

    /// For the error from a write: might Azure have made the change anyway?
    /// True after a server error, a connection lost once the request could
    /// have been sent, or an answer Keyring couldn't read. A refusal (4xx),
    /// no connection at all, no token to send, or no claim on the item
    /// (Keyring's own 503, before anything is sent), means it didn't.
    pub(crate) fn may_have_applied(&self) -> bool {
        match self {
            Self::Network(n) => n.sent,
            Self::Unreadable => true,
            Self::Status { status, .. } => {
                matches!(status, 500..=599) && super::write_lock::NoClaim::of(self).is_none()
            }
            Self::Token(_) => false,
        }
    }
}

impl std::fmt::Display for AzureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Token(e) => write!(f, "{e}"),
            Self::Status { status, code, .. } => {
                write!(
                    f,
                    "Azure returned {status} {}",
                    code.as_deref().unwrap_or("")
                )
            }
            Self::Network(n) => write!(f, "network error: {}", n.detail),
            Self::Unreadable => f.write_str("unreadable response from Azure"),
        }
    }
}

impl std::error::Error for AzureError {}

impl From<TokenError> for AzureError {
    fn from(e: TokenError) -> Self {
        Self::Token(e)
    }
}

#[derive(Deserialize)]
struct ErrorEnvelope {
    error: ErrorBody,
}

#[derive(Deserialize)]
struct ErrorBody {
    code: Option<String>,
    message: Option<String>,
    #[serde(default, rename = "innererror")]
    inner: Option<Box<InnerError>>,
}

/// Key Vault puts the useful reason inside: the outer code is just
/// `Forbidden`, the inner one `ForbiddenByFirewall`, `ForbiddenByRbac`,
/// `SecretDisabled` and so on. Inner errors can nest.
#[derive(Deserialize)]
struct InnerError {
    code: Option<String>,
    message: Option<String>,
    #[serde(default, rename = "innererror")]
    inner: Option<Box<InnerError>>,
}

impl ErrorBody {
    /// The most specific code: the deepest inner one, else the outer.
    fn best_code(&self) -> Option<String> {
        let mut best = self.code.clone();
        let mut cur = self.inner.as_deref();
        let mut depth = 0;
        while let Some(i) = cur {
            if i.code.is_some() {
                best = i.code.clone();
            }
            cur = i.inner.as_deref();
            depth += 1;
            if depth > 8 {
                break;
            }
        }
        best
    }

    /// Nested `innererror` messages combined for internal matching (for
    /// example Log Analytics `SEM0100` table resolution errors). Kept apart
    /// from the outer `message` so `rejection_message` never shows inner text.
    fn inner_message(&self) -> Option<String> {
        let mut parts: Vec<&str> = Vec::new();
        let mut cur = self.inner.as_deref();
        let mut depth = 0;
        while let Some(i) = cur {
            if let Some(m) = i.message.as_deref().filter(|m| !m.is_empty()) {
                parts.push(m);
            }
            cur = i.inner.as_deref();
            depth += 1;
            if depth > 8 {
                break;
            }
        }
        (!parts.is_empty()).then(|| parts.join("\n"))
    }
}

/// The error code and outer message from an Azure error body, if it has one.
pub fn error_code(body: &[u8]) -> (Option<String>, Option<String>) {
    let (code, message, _) = error_details(body);
    (code, message)
}

/// The error code, outer message, and nested `innererror` message(s).
pub(crate) fn error_details(body: &[u8]) -> (Option<String>, Option<String>, Option<String>) {
    serde_json::from_slice::<ErrorEnvelope>(body)
        .map(|e| {
            let code = e.error.best_code();
            let inner = e.error.inner_message();
            (code, e.error.message, inner)
        })
        .unwrap_or((None, None, None))
}

/// Azure's answer, read as JSON. It may hold a value, so this copy of it is
/// overwritten once it has been read.
fn parsed<T: DeserializeOwned>(reply: Zeroizing<Vec<u8>>) -> Option<T> {
    serde_json::from_slice(&reply).ok()
}

/// Largest 2xx response body accepted from each Azure service.
fn max_response_bytes(resource: Resource) -> usize {
    match resource {
        Resource::KeyVault => crate::http::MAX_KEY_VAULT_RESPONSE_BYTES,
        _ => crate::http::MAX_AZURE_RESPONSE_BYTES,
    }
}

#[derive(Clone)]
pub struct AzureClient {
    http: reqwest::Client,
    broker: Arc<TokenBroker>,
    pub(crate) writes: Arc<super::write_lock::WriteLocks>,
}

impl AzureClient {
    pub fn new(http: reqwest::Client, broker: Arc<TokenBroker>) -> Self {
        Self {
            http,
            broker,
            writes: Arc::default(),
        }
    }

    pub fn broker(&self) -> &TokenBroker {
        &self.broker
    }

    /// GET and parse JSON.
    pub async fn get_json<T: DeserializeOwned>(
        &self,
        session: &Session,
        resource: Resource,
        url: &str,
    ) -> Result<T, AzureError> {
        self.get_json_with(session, resource, url, &[]).await
    }

    /// GET with extra request headers (fixed names and values from
    /// Keyring, such as Graph's `ConsistencyLevel: eventual`) and parse
    /// JSON.
    pub async fn get_json_with<T: DeserializeOwned>(
        &self,
        session: &Session,
        resource: Resource,
        url: &str,
        headers: &[(&'static str, &'static str)],
    ) -> Result<T, AzureError> {
        let res = self
            .send_inner(session, resource, Method::GET, url, None, headers)
            .await;
        if let Err(e) = &res {
            crate::audit::note_azure_error(e);
        }
        parsed(res?.1).ok_or_else(|| unreadable(resource, &method_path(&Method::GET, url)))
    }

    /// Send a JSON body (POST, PUT, PATCH) and parse the JSON reply.
    pub async fn send_json<T: DeserializeOwned>(
        &self,
        session: &Session,
        resource: Resource,
        method: Method,
        url: &str,
        body: &impl serde::Serialize,
    ) -> Result<T, AzureError> {
        self.send_json_or_no_content(session, resource, method.clone(), url, body)
            .await?
            .ok_or_else(|| unreadable(resource, &method_path(&method, url)))
    }

    /// Log Analytics distinguishes an empty workspace (HTTP 204) from a
    /// successful query whose JSON does not contain the requested table.
    pub(super) async fn send_json_or_no_content<T: DeserializeOwned>(
        &self,
        session: &Session,
        resource: Resource,
        method: Method,
        url: &str,
        body: &impl serde::Serialize,
    ) -> Result<Option<T>, AzureError> {
        let body = serde_json::to_vec(body).map_err(|_| AzureError::Unreadable)?;
        let what = method_path(&method, url);
        let (status, reply) = self
            .send_zeroizing(session, resource, method, url, Some(body))
            .await?;
        if status == reqwest::StatusCode::NO_CONTENT {
            return Ok(None);
        }
        parsed(reply)
            .map(Some)
            .ok_or_else(|| unreadable(resource, &what))
    }

    /// Make a call as the user and return the raw body of a 2xx reply.
    /// A failure is noted on the request's audit draft (status and code
    /// only), so the event can say Azure refused.
    pub async fn send(
        &self,
        session: &Session,
        resource: Resource,
        method: Method,
        url: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, AzureError> {
        self.send_zeroizing(session, resource, method, url, body)
            .await
            .map(|(_, mut b)| std::mem::take(&mut *b))
    }

    async fn send_zeroizing(
        &self,
        session: &Session,
        resource: Resource,
        method: Method,
        url: &str,
        body: Option<Vec<u8>>,
    ) -> Result<(reqwest::StatusCode, Zeroizing<Vec<u8>>), AzureError> {
        let res = self
            .send_inner(session, resource, method, url, body, &[])
            .await;
        if let Err(e) = &res {
            crate::audit::note_azure_error(e);
        }
        res
    }

    /// See [`AzureClient::send`]. If
    /// Azure says the token is no good (401), get a fresh one and try once
    /// more. If Azure is throttling (429), or a GET finds it briefly
    /// unavailable (502, 503, 504), wait as asked and try again, at most
    /// [`MAX_THROTTLE_RETRIES`] times in all, unless it asks for more than
    /// [`MAX_RETRY_WAIT`]. Writes are never repeated after a 5xx: the first may
    /// have been done.
    async fn send_inner(
        &self,
        session: &Session,
        resource: Resource,
        method: Method,
        url: &str,
        body: Option<Vec<u8>>,
        headers: &[(&'static str, &'static str)],
    ) -> Result<(reqwest::StatusCode, Zeroizing<Vec<u8>>), AzureError> {
        let mut retried = false;
        let mut throttled = 0;
        loop {
            let token = self.broker.token_for(session, resource).await?;
            let mut req = self
                .http
                .request(method.clone(), url)
                .header(AUTHORIZATION, format!("Bearer {}", token.expose()))
                .header(ACCEPT, "application/json");
            for (name, value) in headers {
                req = req.header(*name, *value);
            }
            if resource == Resource::KeyVault {
                // A new ID for every call, retries included. Key Vault
                // writes it to its diagnostic log, and the audit event
                // carries the last one, so the two can be joined.
                let id = crate::audit::new_uuid();
                crate::audit::note_kv_request(&id);
                req = req
                    .header(CLIENT_REQUEST_ID, &id)
                    .header("x-ms-return-client-request-id", "true");
            }
            if let Some(b) = &body {
                req = req.header(CONTENT_TYPE, "application/json").body(b.clone());
            } else if method == Method::POST {
                // Key Vault answers 411 Length Required to a POST with no
                // Content-Length, such as recover. hyper leaves the header
                // off an empty body, so set it.
                req = req.header(CONTENT_LENGTH, "0");
            }
            let res = req
                .send()
                .await
                .map_err(|e| network(resource, &method, url, e))?;
            let status = res.status();
            if status == reqwest::StatusCode::UNAUTHORIZED && !retried {
                session.azure_tokens.forget(resource, &token);
                retried = true;
                continue;
            }
            let busy = status == reqwest::StatusCode::TOO_MANY_REQUESTS
                || (method == Method::GET && is_transient(status));
            let patience = PATIENT.try_with(Clone::clone).ok();
            let patient = patience.is_some();
            let most = if patient {
                PATIENT_RETRIES
            } else {
                MAX_THROTTLE_RETRIES
            };
            let wait = retry_after(
                res.headers().get(reqwest::header::RETRY_AFTER),
                throttled + 1,
                patient,
            )
            .max(quota_resets_after(
                res.headers().get("x-ms-user-quota-resets-after"),
            ));
            // Asked to stay away for longer than somebody waits for a page,
            // Keyring does, and says so. Sooner, it would be refused again.
            if busy && throttled < most && (patient || wait <= MAX_RETRY_WAIT) {
                throttled += 1;
                tracing::info!(resource = ?resource, status = status.as_u16(), wait_ms = wait.as_millis() as u64, "Azure throttled or briefly unavailable, waiting");
                let go_on = match &patience {
                    Some(p) => p.wait(wait).await,
                    None => {
                        tokio::time::sleep(wait).await;
                        true
                    }
                };
                if go_on {
                    continue;
                }
            }
            let challenge = matches!(status.as_u16(), 401 | 403)
                .then(|| claims_challenge(res.headers()))
                .flatten();
            if status.is_success() {
                let limit = max_response_bytes(resource);
                return crate::http::read_capped(res, limit)
                    .await
                    .map_err(|e| network(resource, &method, url, e))?
                    .map(|body| (status, body))
                    .ok_or_else(|| {
                        tracing::warn!(
                            resource = ?resource,
                            request = %method_path(&method, url),
                            limit,
                            "Azure response exceeded size limit"
                        );
                        AzureError::Unreadable
                    });
            }
            let bytes = crate::http::read_capped(res, crate::http::MAX_AZURE_ERROR_BYTES)
                .await
                .map_err(|e| network(resource, &method, url, e))?;
            let (code, message, inner_message) = match &bytes {
                Some(b) => error_details(b),
                None => {
                    tracing::warn!(
                        status = status.as_u16(),
                        resource = ?resource,
                        request = %method_path(&method, url),
                        limit = crate::http::MAX_AZURE_ERROR_BYTES,
                        "Azure error response exceeded size limit"
                    );
                    (None, None, None)
                }
            };
            // Log the status and code only. Messages can name items.
            tracing::info!(status = status.as_u16(), code = ?code, resource = ?resource, claims_challenge = challenge.is_some(), "Azure call failed");
            if let Some(claims) = challenge {
                return Err(AzureError::Token(stronger_sign_in(session, &claims, code)));
            }
            return Err(AzureError::Status {
                status: status.as_u16(),
                code,
                message,
                inner_message,
            });
        }
    }
}

/// What Azure wants of the sign-in that this one doesn't have, as JSON. A
/// service asks with `WWW-Authenticate: Bearer error="insufficient_claims",
/// claims="<base64>"`. Azure Resource Manager does for any change by someone
/// who signed in without MFA.
/// <https://learn.microsoft.com/entra/identity-platform/claims-challenge>
fn claims_challenge(headers: &HeaderMap) -> Option<String> {
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
    headers
        .get_all(WWW_AUTHENTICATE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter(|v| v.contains("insufficient_claims"))
        .find_map(|v| {
            let raw = v.split("claims=\"").nth(1)?.split('"').next()?;
            let raw = raw.trim_end_matches('=');
            let json = URL_SAFE_NO_PAD
                .decode(raw)
                .or_else(|_| STANDARD_NO_PAD.decode(raw))
                .ok()?;
            String::from_utf8(json).ok()
        })
}

/// Have the next sign-in ask for `claims`. When a sign-in with MFA has asked
/// Entra to meet that very challenge already, another one would only lead back
/// here. One that Entra was never given is passed on, whatever else this
/// session's sign-in asked for.
fn stronger_sign_in(session: &Session, claims: &str, code: Option<String>) -> TokenError {
    let mfa = claims.contains("\"acrs\"");
    let code = crate::audit::safe_code(code.as_deref().unwrap_or("insufficient_claims"));
    if mfa && session.signed_in_for_mfa() && session.was_challenged_with(claims) {
        return TokenError::MfaStillNeeded { code };
    }
    session.set_recovery(Some(claims), mfa);
    session.want_sign_in();
    TokenError::WantsMore { code }
}

/// The header Key Vault records as the caller's request ID.
pub const CLIENT_REQUEST_ID: &str = "x-ms-client-request-id";

/// `GET /secrets/x`: the method and the URL's path, never its query string.
fn method_path(method: &Method, url: &str) -> String {
    let path = reqwest::Url::parse(url)
        .map(|u| format!("{}{}", u.host_str().unwrap_or_default(), u.path()))
        .unwrap_or_default();
    format!("{method} {path}")
}

/// Log a failed connection with its cause, and turn it into an error.
fn network(resource: Resource, method: &Method, url: &str, err: reqwest::Error) -> AzureError {
    let sent = !err.is_connect();
    let detail = HttpError::from(err).to_string();
    tracing::warn!(resource = ?resource, request = %method_path(method, url), error = %detail, "could not reach Azure");
    AzureError::Network(NetworkFailure { detail, sent })
}

/// Azure's answer to a change that Keyring needs nothing from: a JSON
/// object, or nothing at all when `may_be_empty`. Anything else didn't come
/// from Azure (a proxy's page, say) or was cut off, so it doesn't show the
/// change was made.
pub(super) fn acknowledged(
    resource: Resource,
    method: &Method,
    url: &str,
    body: &[u8],
    may_be_empty: bool,
) -> Result<(), AzureError> {
    use std::collections::BTreeMap;
    let is_object =
        || serde_json::from_slice::<BTreeMap<String, serde::de::IgnoredAny>>(body).is_ok();
    if (body.is_empty() && may_be_empty) || is_object() {
        return Ok(());
    }
    Err(unreadable(resource, &method_path(method, url)))
}

/// Log an answer Keyring couldn't read, and turn it into an error.
fn unreadable(resource: Resource, what: &str) -> AzureError {
    tracing::warn!(resource = ?resource, request = %what, "unreadable answer from Azure");
    AzureError::Unreadable
}

/// 502, 503 and 504: a gateway or service that is usually back in a
/// moment. Not 500, which is as often a request Azure can't handle.
fn is_transient(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 502..=504)
}

/// Throttled calls are tried again at most this many times.
pub const MAX_THROTTLE_RETRIES: u32 = 2;
/// The same for a call made [`patiently`]. Key Vault counts over ten seconds,
/// and asks for waits of 1, 2, 4 seconds and so on when it is over its limit:
/// <https://learn.microsoft.com/azure/key-vault/general/overview-throttling>
const PATIENT_RETRIES: u32 = 5;

/// How long a call of one of many items may go on waiting.
#[derive(Clone)]
pub(crate) struct Patience {
    /// No wait goes past this, so that the answer comes before the page of
    /// results does.
    pub until: tokio::time::Instant,
    pub stopping: crate::serve::Stopping,
}

impl Patience {
    /// Wait, unless there is no time for it: then the last answer stands.
    async fn wait(&self, wait: std::time::Duration) -> bool {
        if self
            .until
            .saturating_duration_since(tokio::time::Instant::now())
            <= wait
            || self.stopping.has_begun()
        {
            return false;
        }
        tokio::select! {
            () = tokio::time::sleep(wait) => true,
            () = self.stopping.wait() => false,
        }
    }
}

tokio::task_local! {
    static PATIENT: Patience;
}

/// Do `work` with longer waits for Azure to stop throttling: for one of many
/// items at once, which are what goes over the limit.
pub(crate) async fn patiently<T>(how: Patience, work: impl Future<Output = T>) -> T {
    PATIENT.scope(how, work).await
}

/// Longest somebody is kept waiting for a throttled call to be tried again.
pub const MAX_RETRY_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// How long to wait after a 429: Azure's `Retry-After` seconds if given,
/// otherwise a short backoff, or for a [`patient`](patiently) call one that
/// doubles from a second, to [`MAX_RETRY_WAIT`].
pub fn retry_after(
    header: Option<&reqwest::header::HeaderValue>,
    attempt: u32,
    patient: bool,
) -> std::time::Duration {
    header
        .and_then(|v| crate::http::parse_retry_after_value(v, std::time::Duration::MAX))
        .unwrap_or_else(|| {
            let millis = if patient {
                1000 << attempt.saturating_sub(1).min(8)
            } else {
                500 * u64::from(attempt)
            };
            std::time::Duration::from_millis(millis).min(MAX_RETRY_WAIT)
        })
}

/// Resource Graph says when its quota resets as `hh:mm:ss`, instead of
/// `Retry-After`. Zero if missing or unreadable.
pub fn quota_resets_after(header: Option<&reqwest::header::HeaderValue>) -> std::time::Duration {
    let secs = header
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let mut parts = v.trim().split(':').map(|p| p.parse::<u64>().ok());
            let (h, m, s) = (parts.next()??, parts.next()??, parts.next()??);
            let secs = h
                .checked_mul(3600)?
                .checked_add(m.checked_mul(60)?)?
                .checked_add(s)?;
            parts.next().is_none().then_some(secs)
        })
        .unwrap_or(0);
    std::time::Duration::from_secs(secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A wait that would outlast the page of results, or Keyring itself, isn't
    /// begun, or ends at once.
    #[tokio::test]
    async fn patience_ends_with_the_time_there_is() {
        let ms = std::time::Duration::from_millis;
        let now = tokio::time::Instant::now;
        let p = Patience {
            until: now() + ms(400),
            stopping: crate::serve::Stopping::default(),
        };
        assert!(p.wait(ms(20)).await);
        let before = now();
        assert!(!p.wait(ms(30_000)).await, "past the end");
        assert!(
            !p.wait(std::time::Duration::MAX).await,
            "oversized Retry-After must not overflow Instant"
        );
        let p = Patience {
            until: now() + ms(60_000),
            ..p
        };
        let (went_on, ()) = tokio::join!(p.wait(ms(30_000)), async {
            tokio::time::sleep(ms(20)).await;
            p.stopping.begin();
        });
        assert!(!went_on, "stopping");
        assert!(!p.wait(ms(30_000)).await, "stopping already");
        assert!(before.elapsed() < ms(10_000));
    }

    #[test]
    fn a_claims_challenge_is_read_from_its_header() {
        let read = |values: &[&str]| {
            let mut h = HeaderMap::new();
            for v in values {
                h.append(WWW_AUTHENTICATE, v.parse().unwrap());
            }
            claims_challenge(&h)
        };
        // Microsoft's own example, padding and all.
        let example = r#"Bearer realm="", authorization_uri="https://login.microsoftonline.com/common/oauth2/authorize", error="insufficient_claims", claims="eyJhY2Nlc3NfdG9rZW4iOnsiYWNycyI6eyJlc3NlbnRpYWwiOnRydWUsInZhbHVlIjoiY3AxIn19fQ==""#;
        let json = r#"{"access_token":{"acrs":{"essential":true,"value":"cp1"}}}"#;
        assert_eq!(read(&[example]).as_deref(), Some(json));
        let plain = "Bearer authorization=\"https://login.microsoftonline.com/t\"";
        assert_eq!(read(&[plain, example]).as_deref(), Some(json));
        for none in [
            &[][..],
            &[plain],
            &[r#"Bearer error="invalid_token", claims="e30""#],
            &[r#"Bearer error="insufficient_claims""#],
            &[r#"Bearer error="insufficient_claims", claims="%%%""#],
            &[r#"Bearer error="insufficient_claims", claims="/w""#],
        ] {
            assert_eq!(read(none), None, "{none:?}");
        }
    }

    #[test]
    fn only_unclear_answers_leave_a_write_in_doubt() {
        let status = |status| AzureError::Status {
            status,
            code: None,
            message: None,
            inner_message: None,
        };
        for unclear in [
            AzureError::Network("timed out".into()),
            AzureError::Unreadable,
            status(500),
            status(503),
            status(599),
        ] {
            assert!(unclear.may_have_applied(), "{unclear}");
        }
        for clear in [
            AzureError::Token(TokenError::SignInAgain),
            AzureError::Network(NetworkFailure {
                detail: "connection refused".into(),
                sent: false,
            }),
            status(400),
            status(403),
            status(409),
            status(429),
            status(499),
        ] {
            assert!(!clear.may_have_applied(), "{clear}");
        }
    }

    #[tokio::test]
    async fn a_connection_never_made_is_told_from_one_that_was_lost() {
        let http = crate::http::client(false).unwrap();
        let fail = async |url: &str| {
            let err = http.put(url).send().await.unwrap_err();
            network(Resource::KeyVault, &Method::PUT, url, err)
        };
        // A port nothing listens on: bound, then let go.
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/secrets/x", closed.local_addr().unwrap());
        drop(closed);
        assert!(!fail(&url).await.may_have_applied());

        // Takes the request, then hangs up without an answer.
        let taken = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/secrets/x", taken.local_addr().unwrap());
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let (mut stream, _) = taken.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
        });
        assert!(fail(&url).await.may_have_applied());
    }

    #[test]
    fn resource_graph_quota_header() {
        let h = reqwest::header::HeaderValue::from_static("00:00:03");
        assert_eq!(
            quota_resets_after(Some(&h)),
            std::time::Duration::from_secs(3)
        );
        let h = reqwest::header::HeaderValue::from_static("01:02:03");
        assert_eq!(
            quota_resets_after(Some(&h)),
            std::time::Duration::from_secs(3723)
        );
        // Too big to add up: treated as unreadable, not a panic.
        let huge = reqwest::header::HeaderValue::from_static("18446744073709551615:00:00");
        assert_eq!(quota_resets_after(Some(&huge)), std::time::Duration::ZERO);
        let bad = reqwest::header::HeaderValue::from_static("soon");
        assert_eq!(quota_resets_after(Some(&bad)), std::time::Duration::ZERO);
        assert_eq!(quota_resets_after(None), std::time::Duration::ZERO);
    }

    #[test]
    fn logged_requests_have_no_query_string() {
        assert_eq!(
            method_path(
                &Method::GET,
                "https://kv-prod.vault.azure.net/secrets/db?api-version=7.4&x=y"
            ),
            "GET kv-prod.vault.azure.net/secrets/db"
        );
    }

    #[test]
    fn inner_error_codes_win() {
        let firewall = br#"{"error":{"code":"Forbidden","message":"m","innererror":{"code":"ForbiddenByFirewall"}}}"#;
        assert_eq!(
            error_code(firewall).0.as_deref(),
            Some("ForbiddenByFirewall")
        );
        let nested = br#"{"error":{"code":"Forbidden","innererror":{"code":"ForbiddenByPolicy","innererror":{"code":"SecretDisabled"}}}}"#;
        assert_eq!(error_code(nested).0.as_deref(), Some("SecretDisabled"));
        let plain = br#"{"error":{"code":"SecretNotFound","message":"m"}}"#;
        assert_eq!(error_code(plain).0.as_deref(), Some("SecretNotFound"));
        assert_eq!(error_code(b"not json"), (None, None));
        let log_analytics = br#"{"error":{"code":"BadArgumentError","message":"outer","innererror":{"code":"SemanticError","message":"Failed to resolve table 'KeyringAudit_CL'","innererror":{"code":"SEM0100","message":"inner"}}}}"#;
        let (code, outer, inner) = error_details(log_analytics);
        assert_eq!(code.as_deref(), Some("SEM0100"));
        assert_eq!(outer.as_deref(), Some("outer"));
        assert!(
            inner
                .as_deref()
                .is_some_and(|m| m.contains("KeyringAudit_CL")),
            "{inner:?}"
        );
        assert_eq!(error_code(log_analytics).1.as_deref(), Some("outer"));
    }

    #[test]
    fn retry_after_rules() {
        let h = reqwest::header::HeaderValue::from_static("2");
        assert_eq!(
            retry_after(Some(&h), 1, false),
            std::time::Duration::from_secs(2)
        );
        let big = reqwest::header::HeaderValue::from_static("120");
        let two_minutes = std::time::Duration::from_secs(120);
        assert_eq!(retry_after(Some(&big), 1, true), two_minutes);
        for (patient, waits) in [
            (false, [500, 1000, 1500, 2000, 2500]),
            (true, [1000, 2000, 4000, 5000, 5000]),
        ] {
            let got = [1, 2, 3, 4, 5].map(|n| retry_after(None, n, patient).as_millis());
            assert_eq!(got, waits);
        }
        let date = reqwest::header::HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT");
        assert_eq!(
            retry_after(Some(&date), 1, false),
            std::time::Duration::from_millis(500)
        );
    }
}
