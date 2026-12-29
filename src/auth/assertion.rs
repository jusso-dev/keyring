//! The managed identity token source, and how Keyring proves to Entra
//! that it is the app registration.
//!
//! Keyring has at most one managed identity of its own
//! (`KEYRING_MANAGED_IDENTITY_CLIENT_ID`). [`ManagedIdentityTokens`] gets its
//! tokens from the platform's local token service, cached by resource for
//! federation, audit ingestion, notifications and shared write coordination.
//! Calls to a person's vault, ARM and Log Analytics data still use their
//! on-behalf-of token.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use tokio::sync::Mutex;
use url::{Host, Url};

use crate::azure::token::{EXPIRY_SKEW, FAILURE_MEMORY, MAX_LIFETIME, TokenError};
use crate::config::{ClientCredential, Config, IdentityMode, ManagedIdentity};
use crate::http::{HttpError, local_client};
use crate::secret::Secret;

/// `client_assertion_type` for a JWT assertion.
pub const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// Audience of the managed identity's token. Entra's global cloud value.
pub const ASSERTION_AUDIENCE: &str = "api://AzureADTokenExchange";

/// Version of the local token service's API, as App Service and Container
/// Apps document it.
const IDENTITY_API_VERSION: &str = "2019-08-01";

/// Version of the Azure VM / VMSS Instance Metadata Service (IMDS) token API.
const IMDS_API_VERSION: &str = "2018-02-01";

/// How long to wait before each new try when the identity's token service is
/// busy or, on a VM, being updated.
/// <https://learn.microsoft.com/entra/identity/managed-identities-azure-resources/how-to-use-vm-token>
const RETRY_AFTER: [Duration; 2] = [Duration::from_millis(300), Duration::from_millis(1200)];

/// How long a new token is waited for while the last one still works.
const RENEW_FOR: Duration = Duration::from_millis(if cfg!(test) { 200 } else { 5_000 });

/// Check `IDENTITY_ENDPOINT` is a plain HTTP address on this machine or a
/// link-local address, and return it in normal form. The client that calls
/// it allows plain HTTP, so it must never be pointed at the network.
pub fn checked_endpoint(raw: &str) -> Result<String, String> {
    let rule = "must be an http:// address on localhost, 127.0.0.1 or 169.254.0.0/16";
    let url = Url::parse(raw.trim()).map_err(|_| rule.to_owned())?;
    let local = match url.host() {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST || ip.octets()[..2] == [169, 254],
        _ => false,
    };
    if url.scheme() != "http" || !local {
        return Err(rule.to_owned());
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("must not include a user name, query or fragment".to_owned());
    }
    Ok(url.to_string())
}

/// `expires_on` is Unix seconds, sent as a string. A number is accepted too.
#[derive(Deserialize)]
#[serde(untagged)]
enum ExpiresOn {
    Text(String),
    Number(u64),
}

impl ExpiresOn {
    fn at(&self) -> Option<SystemTime> {
        let secs = match self {
            Self::Text(s) => s.trim().parse().ok()?,
            Self::Number(n) => *n,
        };
        UNIX_EPOCH.checked_add(Duration::from_secs(secs))
    }
}

#[derive(Deserialize)]
struct IdentityToken {
    access_token: String,
    expires_on: ExpiresOn,
}

/// Gets tokens from the managed identity's local token service, for any
/// resource Keyring names. Each resource's token is held until shortly
/// before it expires.
pub struct ManagedIdentityTokens {
    endpoint: String,
    mode: IdentityMode,
    identity_client_id: String,
    http: reqwest::Client,
    /// One slot per resource. The slot's lock is held while fetching, so
    /// concurrent callers for one resource make one request.
    cached: std::sync::Mutex<HashMap<&'static str, Arc<Cached>>>,
}

#[derive(Default)]
struct Cached {
    /// The last token and when it runs out. Never locked while one is
    /// fetched.
    token: std::sync::Mutex<Option<(Secret, SystemTime)>>,
    /// Held while one is. Inside is the last failure, so that callers queued
    /// behind a failed fetch get its answer instead of each waiting out their
    /// own timeout.
    fetching: Mutex<Option<(Instant, TokenError)>>,
}

impl Cached {
    /// The token, if it lasts for more than `left` from now.
    fn token(&self, left: Duration) -> Option<Secret> {
        let cached = crate::lock(&self.token);
        let (token, expires_at) = cached.as_ref()?;
        (*expires_at > SystemTime::now() + left).then(|| token.clone())
    }
}

impl ManagedIdentityTokens {
    pub fn new(
        endpoint: String,
        header: Secret,
        identity_client_id: String,
        http: reqwest::Client,
    ) -> Self {
        Self::with_mode(
            endpoint,
            IdentityMode::Platform(header),
            identity_client_id,
            http,
        )
    }

    /// Build a token source that speaks Azure VM / VMSS IMDS (`Metadata: true`).
    pub fn new_imds(endpoint: String, identity_client_id: String, http: reqwest::Client) -> Self {
        Self::with_mode(endpoint, IdentityMode::Imds, identity_client_id, http)
    }

    fn with_mode(
        endpoint: String,
        mode: IdentityMode,
        identity_client_id: String,
        http: reqwest::Client,
    ) -> Self {
        Self {
            endpoint,
            mode,
            identity_client_id,
            http,
            cached: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// From the configured identity, with the local-only client.
    pub fn for_identity(identity: &ManagedIdentity) -> Result<Self, HttpError> {
        Ok(Self::with_mode(
            identity.endpoint.clone(),
            identity.mode.clone(),
            identity.client_id.clone(),
            local_client()?,
        ))
    }

    /// The identity's client ID, for the audit sink's writer column.
    pub fn client_id(&self) -> &str {
        &self.identity_client_id
    }

    /// A token for `api://AzureADTokenExchange`, sent to Entra as
    /// `client_assertion`.
    pub async fn assertion(&self) -> Result<Secret, TokenError> {
        self.token(ASSERTION_AUDIENCE).await
    }

    /// A token for `resource` from the managed identity. Cached until 5
    /// minutes before it expires. One fetch at a time per resource, and while
    /// the token there is still works, nobody else waits for it and it isn't
    /// waited for long: every sign-in and every page needs one. With none, a
    /// caller that was waiting while a fetch failed gets that failure, the
    /// same way [`crate::azure::TokenBroker`] shares a failed exchange, so
    /// an outage costs one timeout and not one per queued request.
    pub async fn token(&self, resource: &'static str) -> Result<Secret, TokenError> {
        let started = Instant::now();
        let slot = crate::lock(&self.cached)
            .entry(resource)
            .or_default()
            .clone();
        if let Some(token) = slot.token(EXPIRY_SKEW) {
            return Ok(token);
        }
        // The one there is lasts a few minutes more, and will do while no new
        // one can be had.
        let mut failed = match (slot.fetching.try_lock(), slot.token(Duration::ZERO)) {
            (Ok(failed), _) => failed,
            (Err(_), Some(old)) => return Ok(old),
            (Err(_), None) => slot.fetching.lock().await,
        };
        // Whoever was before may have fetched it.
        if let Some(token) = slot.token(EXPIRY_SKEW) {
            return Ok(token);
        }
        let old = slot.token(Duration::ZERO);
        if let Some((at, err)) = failed.as_ref()
            && at.elapsed() < FAILURE_MEMORY
        {
            match old {
                Some(token) => return Ok(token),
                None if *at >= started => return Err(err.clone()),
                None => {}
            }
        }
        let fetch = self.fetch(resource);
        let got = if old.is_some() {
            tokio::time::timeout(RENEW_FOR, fetch)
                .await
                .unwrap_or_else(|_| {
                    tracing::warn!("managed identity token service is slow; using the last token");
                    Err(TokenError::OwnIdentity("identity endpoint is slow".into()))
                })
        } else {
            fetch.await
        };
        match got {
            Ok((token, expires_at)) => {
                *crate::lock(&slot.token) = Some((token.clone(), expires_at));
                *failed = None;
                Ok(token)
            }
            Err(e) => {
                *failed = Some((Instant::now(), e.clone()));
                old.ok_or(e)
            }
        }
    }

    /// Forget the cached token for `resource`, so the next call fetches a
    /// new one. For a token the resource has just refused.
    pub fn forget(&self, resource: &'static str) {
        let slot = crate::lock(&self.cached).get(resource).cloned();
        if let Some(slot) = slot {
            *crate::lock(&slot.token) = None;
        }
    }

    /// Ask for a token, and once or twice more when the answer is one that
    /// passes.
    async fn fetch(&self, resource: &str) -> Result<(Secret, SystemTime), TokenError> {
        let mut waits = RETRY_AFTER.iter();
        loop {
            let (err, passes) = match self.fetch_once(resource).await {
                Ok(token) => return Ok(token),
                Err(e) => e,
            };
            match waits.next() {
                Some(wait) if passes => tokio::time::sleep(*wait).await,
                _ => return Err(err),
            }
        }
    }

    /// One request. A failure comes with whether another try may work.
    async fn fetch_once(&self, resource: &str) -> Result<(Secret, SystemTime), (TokenError, bool)> {
        let mut url = Url::parse(&self.endpoint).map_err(|_| {
            (
                TokenError::OwnIdentity("identity endpoint is not a URL".into()),
                false,
            )
        })?;
        let api_version = match &self.mode {
            IdentityMode::Platform(_) => IDENTITY_API_VERSION,
            IdentityMode::Imds => IMDS_API_VERSION,
        };
        url.query_pairs_mut()
            .append_pair("resource", resource)
            .append_pair("api-version", api_version)
            .append_pair("client_id", &self.identity_client_id);
        let unreachable = |e: reqwest::Error| {
            let e = HttpError::from(e);
            tracing::warn!(error = %e, "managed identity token service unreachable");
            // Each has waited as long as it may already.
            (TokenError::OwnIdentity(e.to_string()), false)
        };
        let req = match &self.mode {
            IdentityMode::Platform(header) => self
                .http
                .get(url)
                .header("X-IDENTITY-HEADER", header.expose()),
            IdentityMode::Imds => self.http.get(url).header("Metadata", "true"),
        };
        let res = req.send().await.map_err(unreachable)?;
        let status = res.status();
        if !status.is_success() {
            // The body is not read or logged: it may describe the request.
            tracing::warn!(
                status = status.as_u16(),
                "managed identity token service refused"
            );
            // On a VM, 404 and 410 are how it says it is being updated.
            let passes = matches!(
                (status.as_u16(), &self.mode),
                (429 | 500..=599, _) | (404 | 410, IdentityMode::Imds)
            );
            return Err((
                TokenError::OwnIdentity(format!("identity endpoint returned {status}")),
                passes,
            ));
        }
        let body = crate::http::read_capped_secret(res, crate::http::MAX_METADATA_BYTES)
            .await
            .map_err(unreachable)?
            .ok_or_else(|| {
                tracing::warn!(
                    status = status.as_u16(),
                    "managed identity token response exceeded size limit"
                );
                (
                    TokenError::OwnIdentity("identity token response is too large".into()),
                    false,
                )
            })?;
        let parsed: IdentityToken = serde_json::from_slice(&body).map_err(|_| {
            tracing::warn!(
                status = status.as_u16(),
                "unreadable managed identity token response"
            );
            (
                TokenError::OwnIdentity("unreadable identity token response".into()),
                false,
            )
        })?;
        let now = SystemTime::now();
        let Some(expires_at) = parsed.expires_on.at() else {
            tracing::warn!("managed identity token response has no usable expires_on");
            return Err((
                TokenError::OwnIdentity("unreadable identity token response".into()),
                false,
            ));
        };
        // Believe no lifetime past what Entra issues.
        let expires_at = expires_at.min(now + MAX_LIFETIME);
        Ok((Secret::new(parsed.access_token), expires_at))
    }
}

/// What Keyring sends Entra to prove it is the app registration.
#[derive(Clone)]
pub enum Credential {
    Secret(Secret),
    Assertion(Arc<ManagedIdentityTokens>),
}

impl Credential {
    /// Build from the configuration, with a token source of its own. For
    /// tests; [`crate::AppState`] uses [`Credential::with_identity`] so the
    /// audit sink shares the one source.
    pub fn new(config: &Config) -> Result<Self, HttpError> {
        let identity = config
            .managed_identity
            .as_ref()
            .map(ManagedIdentityTokens::for_identity)
            .transpose()?
            .map(Arc::new);
        Ok(Self::with_identity(config, identity))
    }

    /// Build from the configuration and the shared token source. With a
    /// client secret configured, the secret is the credential and the
    /// identity (if any) is only for the audit sink.
    pub fn with_identity(config: &Config, identity: Option<Arc<ManagedIdentityTokens>>) -> Self {
        match (&config.credential, identity) {
            (ClientCredential::Secret(secret), _) => Self::Secret(secret.clone()),
            (ClientCredential::ManagedIdentity, Some(tokens)) => Self::Assertion(tokens),
            (ClientCredential::ManagedIdentity, None) => {
                unreachable!("Config only picks the managed identity credential when one is set")
            }
        }
    }

    /// Form fields that authenticate a token request: the client secret, or
    /// the assertion and its type. Never both.
    pub async fn form_fields(&self) -> Result<Vec<(&'static str, Secret)>, TokenError> {
        match self {
            Self::Secret(secret) => Ok(vec![("client_secret", secret.clone())]),
            Self::Assertion(source) => Ok(vec![
                ("client_assertion_type", Secret::new(ASSERTION_TYPE)),
                ("client_assertion", source.assertion().await?),
            ]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expires_on_is_read_from_a_string_or_a_number() {
        let t: IdentityToken =
            serde_json::from_str(r#"{"access_token":"a","expires_on":"1586984735"}"#).unwrap();
        assert_eq!(
            t.expires_on.at(),
            Some(UNIX_EPOCH + Duration::from_secs(1_586_984_735))
        );
        let t: IdentityToken =
            serde_json::from_str(r#"{"access_token":"a","expires_on":1586984735}"#).unwrap();
        assert_eq!(
            t.expires_on.at(),
            Some(UNIX_EPOCH + Duration::from_secs(1_586_984_735))
        );
        let t: IdentityToken = serde_json::from_str(
            r#"{"access_token":"a","expires_on":"07/01/2026 10:00:00 +00:00"}"#,
        )
        .unwrap();
        assert_eq!(t.expires_on.at(), None);
    }

    #[test]
    fn only_local_and_link_local_endpoints_are_accepted() {
        for ok in [
            "http://localhost:42356/msi/token",
            "http://LOCALHOST:42356/msi/token",
            "http://127.0.0.1:8081/msi/token",
            "http://169.254.129.1:8081/msi/token",
            "http://169.254.255.254/msi/token",
        ] {
            assert!(checked_endpoint(ok).is_ok(), "{ok} should be accepted");
        }
        for bad in [
            "https://localhost:42356/msi/token",
            "http://example.com/msi/token",
            "http://localhost.evil.com/msi/token",
            "http://169.253.1.1/msi/token",
            "http://169.255.1.1/msi/token",
            "http://10.0.0.4/msi/token",
            "http://127.0.0.2/msi/token",
            "http://[::1]:8081/msi/token",
            "http://user@localhost/msi/token",
            "http://localhost/msi/token?x=1",
            "localhost:8081/msi/token",
            "",
        ] {
            assert!(checked_endpoint(bad).is_err(), "{bad} should be refused");
        }
    }

    /// While the last token still works, a service that hangs holds up nobody
    /// but the one who asks it, and them not for long. Without one, everybody
    /// has to wait.
    #[tokio::test]
    async fn a_service_that_hangs_holds_up_nobody_with_a_token_in_hand() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/token", listener.local_addr().unwrap());
        // Takes connections, and says nothing on them.
        let hangs = tokio::spawn(async move {
            let mut open = Vec::new();
            loop {
                open.push(listener.accept().await.unwrap());
            }
        });
        let http = crate::http::local_client().unwrap();
        let tokens = Arc::new(ManagedIdentityTokens::new_imds(url, "id".into(), http));
        let hold = |left: Duration| {
            let slot = crate::lock(&tokens.cached).entry("r").or_default().clone();
            *crate::lock(&slot.token) = Some((Secret::new("old"), SystemTime::now() + left));
        };
        hold(EXPIRY_SKEW / 2);
        let first = tokio::spawn({
            let tokens = tokens.clone();
            async move { tokens.token("r").await }
        });
        tokio::time::sleep(RENEW_FOR / 4).await;
        for _ in 0..20 {
            let quick = tokio::time::timeout(RENEW_FOR / 4, tokens.token("r")).await;
            assert_eq!(quick.expect("at once").unwrap().expose(), "old");
        }
        let first = tokio::time::timeout(10 * RENEW_FOR, first).await;
        assert_eq!(first.expect("soon").unwrap().unwrap().expose(), "old");
        // It has run out: there is nothing to do but wait.
        hold(Duration::ZERO);
        let none = tokio::time::timeout(3 * RENEW_FOR, tokens.token("r")).await;
        assert!(none.is_err());
        hangs.abort();
    }

    #[tokio::test]
    async fn the_secret_credential_sends_only_the_secret() {
        let c = Credential::Secret(Secret::new("s"));
        let fields = c.form_fields().await.unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].0, "client_secret");
        assert_eq!(fields[0].1.expose(), "s");
    }
}
