//! Access tokens for Azure, and the on-behalf-of exchange that gets them.
//!
//! Every token here belongs to the signed-in user. There is no
//! client-credentials grant, managed identity or app-only token anywhere in
//! the Azure data path.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use serde::Deserialize;

use crate::auth::assertion::Credential;
use crate::auth::entra::{EntraAdvice, classify, mfa_code, needs_mfa};
use crate::auth::session::{Session, UserTokens};
use crate::config::Config;
use crate::http::HttpError;
use crate::secret::Secret;

/// Treat tokens as expired this long before they really expire, so a request
/// never starts with a token that runs out halfway.
pub const EXPIRY_SKEW: Duration = Duration::from_secs(5 * 60);

/// Lifetime assumed when a token response has no `expires_in`. Entra always
/// sends one; this only has to be longer than [`EXPIRY_SKEW`], or the token
/// would be stale on arrival and every call would fetch another.
pub const DEFAULT_LIFETIME: Duration = Duration::from_secs(10 * 60);

/// Longest lifetime believed from a token response. Entra's are about an
/// hour; anything far beyond that is a bad value, not a real lifetime.
pub const MAX_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// When a token from a response with this `expires_in` stops working.
/// Never panics, whatever the value.
pub fn expiry_from(expires_in: Option<Duration>, now: SystemTime) -> SystemTime {
    let lifetime = expires_in.unwrap_or(DEFAULT_LIFETIME).min(MAX_LIFETIME);
    now.checked_add(lifetime).unwrap_or(now)
}

/// Which Azure API a token is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Resource {
    /// Key Vault data plane: secrets, keys and certificates.
    KeyVault,
    /// Azure Resource Manager and Resource Graph.
    Management,
    /// Log Analytics, for the audit view.
    LogAnalytics,
    /// Microsoft Graph, for the share picker's names only
    /// (`User.ReadBasic.All`, `GroupMember.Read.All`, delegated).
    Graph,
}

impl Resource {
    const ALL: [Resource; 4] = [
        Self::KeyVault,
        Self::Management,
        Self::LogAnalytics,
        Self::Graph,
    ];

    fn index(self) -> usize {
        match self {
            Self::KeyVault => 0,
            Self::Management => 1,
            Self::LogAnalytics => 2,
            Self::Graph => 3,
        }
    }

    pub fn scope(self) -> &'static str {
        match self {
            Self::KeyVault => "https://vault.azure.net/.default",
            Self::Management => "https://management.azure.com/.default",
            Self::LogAnalytics => "https://api.loganalytics.io/.default",
            Self::Graph => "https://graph.microsoft.com/.default",
        }
    }
}

/// A bearer token and when it stops working. Prints as `[redacted]`.
#[derive(Clone)]
pub struct AccessToken {
    secret: Secret,
    pub expires_at: SystemTime,
}

impl AccessToken {
    pub fn new(value: impl Into<String>, expires_at: SystemTime) -> Self {
        Self {
            secret: Secret::new(value),
            expires_at,
        }
    }

    /// True while the token has more than [`EXPIRY_SKEW`] left.
    pub fn is_fresh(&self, now: SystemTime) -> bool {
        self.expires_at
            .duration_since(now)
            .is_ok_and(|left| left > EXPIRY_SKEW)
    }

    /// The raw token, for the `Authorization` header only.
    pub fn expose(&self) -> &str {
        self.secret.expose()
    }
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessToken")
            .field("value", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl fmt::Display for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// Upper bound on how long a failed exchange is shared with callers that
/// were queued behind it.
pub(crate) const FAILURE_MEMORY: Duration = Duration::from_secs(5);

/// Per-session cache of exchanged tokens. Memory only.
///
/// Concurrent requests that miss the cache wait for one exchange per
/// resource, and one refresh of the user's own token, instead of each
/// making its own. The expiry dashboard reads several vaults at once.
#[derive(Debug, Default)]
pub struct TokenCache {
    tokens: Mutex<HashMap<Resource, AccessToken>>,
    /// Held while exchanging for a resource, one per [`Resource`].
    exchanging: [tokio::sync::Mutex<()>; Resource::ALL.len()],
    /// Held while refreshing the user's own token.
    refreshing: tokio::sync::Mutex<()>,
    /// The last failed exchange per resource, so callers that were waiting
    /// on it get the same answer instead of each trying again in turn.
    failed: Mutex<HashMap<Resource, (Instant, TokenError)>>,
    /// The last failed refresh of the user's own token, for callers for any
    /// resource that were waiting on it.
    refresh_failed: Mutex<Option<(Instant, TokenError)>>,
}

/// `failure` for somebody who began to wait at `since`, if it came after that.
fn failed_since(failure: Option<&(Instant, TokenError)>, since: Instant) -> Option<TokenError> {
    failure
        .filter(|(at, _)| *at >= since && at.elapsed() < FAILURE_MEMORY)
        .map(|(_, e)| e.clone())
}

impl TokenCache {
    fn get(&self, resource: Resource, now: SystemTime) -> Option<AccessToken> {
        crate::lock(&self.tokens)
            .get(&resource)
            .filter(|t| t.is_fresh(now))
            .cloned()
    }

    fn put(&self, resource: Resource, token: AccessToken) {
        crate::lock(&self.tokens).insert(resource, token);
    }

    /// Put a token straight into the cache. **Test-only**: it exists for
    /// `tests/real_vault.rs`, which seeds a Key Vault token it was handed
    /// from outside. It doesn't fetch, exchange or refresh anything, and
    /// nothing in the app calls it.
    #[doc(hidden)]
    pub fn seed_token_for_tests(&self, resource: Resource, token: AccessToken) {
        self.put(resource, token);
    }

    /// The failure of a call that finished after `since`, if there was one.
    fn failure_since(&self, resource: Resource, since: Instant) -> Option<TokenError> {
        failed_since(crate::lock(&self.failed).get(&resource), since)
    }

    fn set_failure(&self, resource: Resource, err: Option<&TokenError>) {
        let mut map = crate::lock(&self.failed);
        match err {
            Some(e) => {
                map.insert(resource, (Instant::now(), e.clone()));
            }
            None => {
                map.remove(&resource);
            }
        }
    }

    /// Forget a token Azure turned down. Only that one: when many calls are
    /// refused at once, the first gets a new token, and the rest find it
    /// here instead of throwing it away.
    pub fn forget(&self, resource: Resource, refused: &AccessToken) {
        let mut tokens = crate::lock(&self.tokens);
        if tokens
            .get(&resource)
            .is_some_and(|t| t.expose() == refused.expose())
        {
            tokens.remove(&resource);
        }
    }
}

/// Why we couldn't get a token for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenError {
    /// The user must sign in again: their session ran out, or Entra wants
    /// fresh sign-in (MFA or a conditional access policy).
    SignInAgain,
    /// The service refused, and said what it wants of the sign-in: the next
    /// one asks for it. `code` is the service's.
    WantsMore { code: String },
    /// Entra still wants a stronger sign-in (MFA) after a sign-in that
    /// already asked for it. Signing in again would loop, so the person is
    /// told what else to try. `code` is the OAuth error with the Entra
    /// error number, for example `invalid_grant (AADSTS50076)`.
    MfaStillNeeded { code: String },
    /// An admin has to consent to Keyring calling this API for the user.
    ConsentNeeded,
    /// A Conditional Access policy that signing in again won't meet, such as a
    /// device that isn't compliant. A policy on one service, such as Key
    /// Vault, is only asked about here, after a sign-in that went well.
    PolicyNotMet { code: String },
    /// Entra refused for another reason. `code` is the OAuth error code.
    Refused { code: String },
    /// Couldn't reach Entra ID.
    Unreachable(String),
    /// Keyring couldn't get the credential it proves itself with, from its
    /// managed identity. Nothing to do with the person, or with Entra.
    OwnIdentity(String),
}

impl TokenError {
    /// The same for a row or a note: why this one thing couldn't be read or
    /// written. No full stop, as it may be followed by more.
    pub(crate) fn in_short(&self) -> &'static str {
        match self {
            Self::SignInAgain | Self::WantsMore { .. } => "Sign-in needs refreshing. Sign in again",
            Self::MfaStillNeeded { .. } => "Entra ID keeps asking for a stronger sign-in",
            Self::ConsentNeeded => "Your organisation hasn't approved Keyring for this yet",
            Self::PolicyNotMet { .. } => "Your organisation's sign-in rules weren't met",
            Self::Refused { .. } => "Entra ID wouldn't let Keyring act for you",
            Self::Unreachable(_) => "Keyring couldn't reach Entra ID. Try again in a moment",
            Self::OwnIdentity(_) => "Keyring couldn't sign in as itself. Tell whoever runs it",
        }
    }
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SignInAgain => f.write_str("user needs to sign in again"),
            Self::WantsMore { code } => write!(f, "stronger sign-in wanted: {code}"),
            Self::MfaStillNeeded { code } => {
                write!(f, "MFA still required after asking for it: {code}")
            }
            Self::ConsentNeeded => f.write_str("consent required"),
            Self::PolicyNotMet { code } => write!(f, "sign-in policy not met: {code}"),
            Self::Refused { code } => write!(f, "token request refused: {code}"),
            Self::Unreachable(m) => write!(f, "token endpoint unreachable: {m}"),
            Self::OwnIdentity(m) => write!(f, "no credential of Keyring's own: {m}"),
        }
    }
}

impl std::error::Error for TokenError {}

impl From<HttpError> for TokenError {
    fn from(e: HttpError) -> Self {
        Self::Unreachable(e.to_string())
    }
}

#[derive(Deserialize)]
struct TokenSuccess {
    access_token: String,
    expires_in: Option<u64>,
    refresh_token: Option<String>,
}

#[derive(Deserialize)]
struct TokenFailure {
    error: String,
    #[serde(default)]
    error_codes: Vec<u64>,
    #[serde(default)]
    suberror: Option<String>,
    /// A conditional access challenge (JSON) to pass to the next sign-in.
    #[serde(default)]
    claims: Option<String>,
}

/// Map a refused token request with the shared classifier. `mfa_asked` is
/// true when this session's sign-in already asked Entra for MFA.
fn token_error(failure: &TokenFailure, mfa_asked: bool) -> TokenError {
    let error = crate::auth::oidc::safe_code(&failure.error);
    match classify(&error, &failure.error_codes) {
        EntraAdvice::SignInAgain if mfa_asked && needs_mfa(&failure.error_codes) => {
            // The number that matched, not just the first one Entra sent.
            let n = mfa_code(&failure.error_codes).unwrap_or_default();
            TokenError::MfaStillNeeded {
                code: format!("{error} (AADSTS{n})"),
            }
        }
        EntraAdvice::SignInAgain => TokenError::SignInAgain,
        EntraAdvice::ConsentNeeded => TokenError::ConsentNeeded,
        EntraAdvice::PolicyNotMet { code } => TokenError::PolicyNotMet { code },
        EntraAdvice::Configuration { code } => TokenError::Refused { code },
        EntraAdvice::TryLater => TokenError::Unreachable(error),
        // Not expected on a back-channel request.
        EntraAdvice::Cancelled => TokenError::Refused { code: error },
    }
}

/// Talks to the Entra token endpoint for the on-behalf-of exchange and for
/// refreshing the user's own token.
pub struct TokenBroker {
    token_url: String,
    client_id: String,
    credential: Credential,
    api_scope: String,
    http: reqwest::Client,
}

impl TokenBroker {
    pub fn new(config: &Config, http: reqwest::Client, credential: Credential) -> Self {
        Self {
            token_url: format!(
                "{}/{}/oauth2/v2.0/token",
                config.authority_host, config.tenant_id
            ),
            client_id: config.client_id.clone(),
            credential,
            api_scope: config.api_scope.clone(),
            http,
        }
    }

    /// A token for `resource`, acting as the session's user. Uses the cache
    /// when it can, refreshes the user's own token if it's about to expire,
    /// then exchanges it on behalf of the user.
    pub async fn token_for(
        &self,
        session: &Session,
        resource: Resource,
    ) -> Result<AccessToken, TokenError> {
        let cache = &session.azure_tokens;
        if let Some(t) = cache.get(resource, SystemTime::now()) {
            return Ok(t);
        }
        // One exchange per resource at a time. Whoever waited checks the
        // cache again, since the one before may have filled it.
        let started = Instant::now();
        let _guard = cache.exchanging[resource.index()].lock().await;
        if let Some(t) = cache.get(resource, SystemTime::now()) {
            return Ok(t);
        }
        // If the call ahead of us failed while we waited, share its answer.
        // Otherwise each queued request would wait out its own timeout in
        // turn. A request that arrives later still tries again.
        if let Some(err) = cache.failure_since(resource, started) {
            return Err(err);
        }
        let result = match self.fresh_user_token(session).await {
            Ok(user) => self.exchange(session, &user.access_token, resource).await,
            Err(e) => Err(e),
        };
        cache.set_failure(resource, result.as_ref().err());
        if matches!(result, Err(TokenError::SignInAgain)) {
            session.want_sign_in();
        }
        let token = result?;
        cache.put(resource, token.clone());
        // The loop guard covers only the sign-in that asked for MFA. Once
        // an exchange for this service works, a later MFA refusal by it is a
        // new one. Another service's says nothing of it.
        session.clear_mfa_asked(resource.index());
        Ok(token)
    }

    async fn fresh_user_token(&self, session: &Session) -> Result<UserTokens, TokenError> {
        let is_fresh = |t: &UserTokens| {
            AccessToken {
                secret: t.access_token.clone(),
                expires_at: t.expires_at,
            }
            .is_fresh(SystemTime::now())
        };
        let tokens = session.tokens();
        if is_fresh(&tokens) {
            return Ok(tokens);
        }
        // One refresh at a time, so concurrent refreshes don't race on
        // which rotated refresh token is kept.
        let cache = &session.azure_tokens;
        let started = Instant::now();
        let _guard = cache.refreshing.lock().await;
        let tokens = session.tokens();
        if is_fresh(&tokens) {
            return Ok(tokens);
        }
        // As for an exchange: whoever waited on one that failed shares it.
        if let Some(err) = failed_since(crate::lock(&cache.refresh_failed).as_ref(), started) {
            return Err(err);
        }
        let Some(refresh) = tokens.refresh_token.as_ref() else {
            return Err(TokenError::SignInAgain);
        };
        let scope = format!("{} offline_access", self.api_scope);
        let ok = self
            .post(
                session,
                None,
                &[
                    ("grant_type", "refresh_token"),
                    ("refresh_token", refresh.expose()),
                    ("scope", scope.as_str()),
                ],
            )
            .await
            .inspect_err(|e| {
                *crate::lock(&cache.refresh_failed) = Some((Instant::now(), e.clone()));
            })?;
        let refreshed = UserTokens {
            access_token: Secret::new(ok.access_token),
            expires_at: expiry_from(ok.expires_in.map(Duration::from_secs), SystemTime::now()),
            // Entra rotates refresh tokens; keep the old one if it didn't.
            refresh_token: ok.refresh_token.map(Secret::new).or(tokens.refresh_token),
        };
        session.set_tokens(refreshed.clone());
        tracing::debug!("refreshed user token");
        Ok(refreshed)
    }

    async fn exchange(
        &self,
        session: &Session,
        user_token: &Secret,
        resource: Resource,
    ) -> Result<AccessToken, TokenError> {
        let ok = self
            .post(
                session,
                Some(resource),
                &[
                    ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                    ("assertion", user_token.expose()),
                    ("scope", resource.scope()),
                    ("requested_token_use", "on_behalf_of"),
                ],
            )
            .await?;
        tracing::debug!(resource = ?resource, "exchanged token on behalf of user");
        Ok(AccessToken::new(
            ok.access_token,
            expiry_from(ok.expires_in.map(Duration::from_secs), SystemTime::now()),
        ))
    }

    /// Send a token request, for `resource` or to refresh the person's own. The
    /// client ID and the credential (the client secret, or the managed
    /// identity's assertion) are added here, so every request authenticates the
    /// same way.
    async fn post(
        &self,
        session: &Session,
        resource: Option<Resource>,
        fields: &[(&str, &str)],
    ) -> Result<TokenSuccess, TokenError> {
        let unreachable = |e: reqwest::Error| {
            let e = HttpError::from(e);
            tracing::warn!(error = %e, "token endpoint unreachable");
            TokenError::from(e)
        };
        let credential = self.credential.form_fields().await?;
        let mut form: Vec<(&str, &str)> = vec![("client_id", self.client_id.as_str())];
        form.extend(credential.iter().map(|(k, v)| (*k, v.expose())));
        form.extend_from_slice(fields);
        let res = self
            .http
            .post(&self.token_url)
            .form(&form)
            .send()
            .await
            .map_err(unreachable)?;
        let status = res.status();
        let body = crate::http::read_capped_secret(res, crate::http::MAX_METADATA_BYTES)
            .await
            .map_err(unreachable)?
            .ok_or_else(|| {
                tracing::warn!(
                    status = status.as_u16(),
                    "token response exceeded size limit"
                );
                TokenError::Unreachable("token response is too large".into())
            })?;
        if status.is_success() {
            return serde_json::from_slice(&body).map_err(|_| {
                tracing::warn!(status = status.as_u16(), "unreadable token response");
                TokenError::Unreachable("unreadable token response".into())
            });
        }
        match serde_json::from_slice::<TokenFailure>(&body) {
            Ok(mut f) => {
                f.error = crate::auth::entra::error_of(status, &f.error).to_owned();
                let err = token_error(&f, session.mfa_asked(resource.map(Resource::index)));
                // What the next sign-in asks for, from this refusal alone:
                // Entra's challenge if it sent one, and MFA if it wants it
                // (see `routes::auth::start`). Replaces any older record,
                // so a challenge from another refusal is never reused.
                // One that no sign-in mends, such as consent, says nothing of
                // it, and leaves what another service asked for.
                let mfa = err == TokenError::SignInAgain && needs_mfa(&f.error_codes);
                if err == TokenError::SignInAgain || f.claims.is_some() {
                    session.set_recovery(f.claims.as_deref(), mfa);
                }
                // Only codes, and whether a claims challenge came back, are
                // logged. Never the challenge itself or the description.
                tracing::warn!(
                    error = ?crate::auth::oidc::safe_code(&f.error),
                    codes = ?f.error_codes,
                    suberror = ?f.suberror.as_deref().map(crate::auth::oidc::safe_code),
                    claims_challenge = f.claims.is_some(),
                    "token request refused"
                );
                Err(err)
            }
            Err(_) => {
                tracing::warn!(
                    status = status.as_u16(),
                    "token endpoint returned an error with no OAuth body"
                );
                Err(TokenError::Unreachable(format!(
                    "token endpoint returned {status}"
                )))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_token_never_prints() {
        let t = AccessToken::new("eyJ.secret.value", SystemTime::now());
        assert!(!format!("{t:?}").contains("eyJ"));
        assert!(!format!("{t}").contains("eyJ"));
        assert_eq!(t.expose(), "eyJ.secret.value");
    }

    #[test]
    fn freshness_includes_skew() {
        let now = SystemTime::now();
        assert!(AccessToken::new("a", now + EXPIRY_SKEW * 2).is_fresh(now));
        assert!(!AccessToken::new("a", now + EXPIRY_SKEW).is_fresh(now));
        assert!(!AccessToken::new("a", now - Duration::from_secs(1)).is_fresh(now));
    }

    fn failure(error: &str, codes: &[u64]) -> TokenFailure {
        TokenFailure {
            error: error.into(),
            error_codes: codes.to_vec(),
            suberror: None,
            claims: None,
        }
    }

    #[test]
    fn classifies_entra_errors() {
        assert_eq!(
            token_error(&failure("invalid_grant", &[65001]), false),
            TokenError::ConsentNeeded
        );
        assert_eq!(
            token_error(&failure("consent_required", &[]), false),
            TokenError::ConsentNeeded
        );
        assert_eq!(
            token_error(&failure("interaction_required", &[50076]), false),
            TokenError::SignInAgain
        );
        assert_eq!(
            token_error(&failure("invalid_grant", &[70008]), false),
            TokenError::SignInAgain
        );
        // A wrong ENTRA_API_SCOPE: signing in again wouldn't help.
        assert_eq!(
            token_error(&failure("invalid_grant", &[50013]), false),
            TokenError::Refused {
                code: "invalid_grant (AADSTS50013)".into()
            }
        );
        assert_eq!(
            token_error(&failure("invalid_client", &[7000215]), false),
            TokenError::Refused {
                code: "invalid_client (AADSTS7000215)".into()
            }
        );
        // A crafted error name can't reach the page or the log as-is.
        assert_eq!(
            token_error(&failure("x\nFORGED", &[]), false),
            TokenError::Refused {
                code: "unrecognised".into()
            }
        );
    }

    #[test]
    fn mfa_refusal_after_asking_for_mfa_does_not_loop() {
        // The first refusal: sign in again (and ask for MFA).
        assert_eq!(
            token_error(&failure("invalid_grant", &[50076]), false),
            TokenError::SignInAgain
        );
        // The same refusal after a sign-in that asked for MFA.
        assert_eq!(
            token_error(&failure("invalid_grant", &[50076]), true),
            TokenError::MfaStillNeeded {
                code: "invalid_grant (AADSTS50076)".into()
            }
        );
        // The page names the number that matched, not the first one.
        assert_eq!(
            token_error(&failure("invalid_grant", &[70008, 50076]), true),
            TokenError::MfaStillNeeded {
                code: "invalid_grant (AADSTS50076)".into()
            }
        );
        // Other sign-in-again codes are unaffected.
        assert_eq!(
            token_error(&failure("invalid_grant", &[70008]), true),
            TokenError::SignInAgain
        );
    }

    #[test]
    fn lifetimes_never_panic_and_outlast_the_skew() {
        let now = SystemTime::now();
        let missing = expiry_from(None, now);
        assert!(AccessToken::new("a", missing).is_fresh(now));
        assert_eq!(
            expiry_from(Some(Duration::from_secs(u64::MAX)), now),
            now + MAX_LIFETIME
        );
        assert_eq!(
            expiry_from(Some(Duration::from_secs(3600)), now),
            now + Duration::from_secs(3600)
        );
    }

    #[test]
    fn scopes_are_dot_default() {
        for r in [
            Resource::KeyVault,
            Resource::Management,
            Resource::LogAnalytics,
            Resource::Graph,
        ] {
            assert!(r.scope().ends_with("/.default"));
        }
    }
}
