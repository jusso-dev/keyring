//! Serializes Keyring writers across the final metadata check and mutation.
//! A shared deployment claims an empty block blob atomically with a bounded
//! TTL (`x-ms-meta-expires_at`) so an interrupted write or crashed replica
//! self-heals automatically without manual cleanup while still excluding
//! overlapping live writers.
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::auth::assertion::ManagedIdentityTokens;
use crate::azure::AzureError;
use crate::azure::certs::{Cancelled, Operation};
use crate::secret::Secret;
use reqwest::header::{ETAG, IF_MATCH, IF_NONE_MATCH};

const UNAVAILABLE_CODE: &str = "WriteCoordinationUnavailable";
const HELD_CODE: &str = "WriteInProgress";
const TIRED_CODE: &str = "TooManyFruitlessClaims";
const REQUESTED_CODE: &str = "CertificateRequestInProgress";

/// How many claims on one item a person may have come to nothing within
/// [`FRUITLESS_SECS`]: refused by Azure, or out of date. The item is held
/// against everyone else while Azure is asked, so somebody who may not change
/// it, asking over and over, could keep it from those who may.
const MOST_FRUITLESS: u32 = 10;
const FRUITLESS_SECS: u64 = 30;
/// Most items remembered for one person. More than an import has rows.
const MOST_ITEMS: usize = 2_000;

/// Why Keyring sent nothing: it makes one change to an item at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoClaim {
    /// Another change holds the item: one still being made, or one that got
    /// no clear answer in the last [`CLAIM_TTL_SECS`].
    Held,
    /// The storage that claims are kept in didn't answer, or refused.
    Unreachable,
    /// This person's last [`MOST_FRUITLESS`] claims on it came to nothing.
    Tired,
    /// It is a certificate, and the request that Keyring made for it hasn't
    /// ended.
    Requested,
}

impl NoClaim {
    pub(crate) fn of(err: &AzureError) -> Option<Self> {
        let AzureError::Status { code: Some(c), .. } = err else {
            return None;
        };
        match c.as_str() {
            HELD_CODE => Some(Self::Held),
            UNAVAILABLE_CODE => Some(Self::Unreachable),
            TIRED_CODE => Some(Self::Tired),
            REQUESTED_CODE => Some(Self::Requested),
            _ => None,
        }
    }

    /// For one row of a results page.
    pub(crate) fn says(self) -> &'static str {
        match self {
            Self::Held => {
                "Not sent: another change to it is still going through, or got no clear answer in the last 5 minutes. Look at it before you try again."
            }
            Self::Tired => {
                "Not sent: your last few tries at it came to nothing. Wait half a minute, then try again."
            }
            Self::Requested => {
                "Not sent: a request for this certificate hasn't finished, which holds it for up to an hour. Try again then, or cancel the request on the certificate's page if you don't need it."
            }
            Self::Unreachable => {
                "Not sent: Keyring couldn't reach the storage where it keeps track of changes in progress. Try again. If it keeps happening, tell whoever runs Keyring."
            }
        }
    }
}

const PENDING_HEADER: &str = "x-ms-meta-certificate_pending";
const EXPIRES_HEADER: &str = "x-ms-meta-expires_at";
/// A random ID for the attempt that made the claim, so that attempt can
/// tell its own claim when storage's answer to it was lost.
const OWNER_HEADER: &str = "x-ms-meta-owner";
const RESOURCE: &str = "https://storage.azure.com/";

/// Lifetime of an ordinary write claim (5 minutes). Exceeds Keyring's 90 s
/// request limit with margin for clock skew, while allowing a crashed or
/// interrupted write to self-heal automatically.
const CLAIM_TTL_SECS: u64 = 300;
/// Lifetime of a pending certificate issuance claim (1 hour), released early
/// as soon as any viewer observes a terminal status or cancels the operation.
const PENDING_CERT_TTL_SECS: u64 = 3_600;
/// How long a certificate's page waits to hear whether there is a claim that
/// it could release.
const OBSERVE_FOR: Duration = Duration::from_millis(if cfg!(test) { 100 } else { 1_500 });
/// How long to wait before each further try at releasing a claim, after the
/// first fails. Past the last, the claim's lifetime frees the item.
const RELEASE_AGAIN_AFTER: [Duration; 4] = {
    let unit = if cfg!(test) { 1 } else { 250 };
    [
        Duration::from_millis(unit),
        Duration::from_millis(4 * unit),
        Duration::from_millis(16 * unit),
        Duration::from_millis(64 * unit),
    ]
};

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

struct LocalClaim {
    pending: AtomicBool,
    expires_at: AtomicU64,
}

impl LocalClaim {
    fn new(expires_at: u64) -> Arc<Self> {
        Arc::new(Self {
            pending: AtomicBool::new(false),
            expires_at: AtomicU64::new(expires_at),
        })
    }
}

type Fruitless = (u64, HashMap<String, u32>);

pub(crate) struct WriteLocks {
    active: Mutex<HashMap<String, Arc<LocalClaim>>>,
    shared: Option<Shared>,
    now: Arc<dyn Fn() -> u64 + Send + Sync>,
    /// By person: since when, and how many claims on each item came to
    /// nothing. See [`MOST_FRUITLESS`].
    fruitless: Mutex<HashMap<String, Fruitless>>,
}

impl Default for WriteLocks {
    fn default() -> Self {
        Self {
            active: Mutex::new(HashMap::new()),
            shared: None,
            now: Arc::new(unix_now),
            fruitless: Mutex::default(),
        }
    }
}

struct Shared {
    base: String,
    identity: Arc<ManagedIdentityTokens>,
    http: reqwest::Client,
}

pub(crate) struct WriteGuard {
    locks: Arc<WriteLocks>,
    key: String,
    local: Arc<LocalClaim>,
    remote: Option<Claim>,
    phase: Phase,
    who: String,
    /// Every claim it needs was had. Until then nothing it comes to is the
    /// person's doing.
    claimed: bool,
    /// The change was made.
    made: bool,
}

enum Phase {
    Ready,
    InFlight,
    PendingCertificate,
}

enum PendingClaim {
    Local(Arc<LocalClaim>),
    Shared(Claim),
}

struct Claim {
    http: reqwest::Client,
    url: String,
    token: Secret,
    etag: reqwest::header::HeaderValue,
}

fn held() -> AzureError {
    AzureError::Status {
        status: 409,
        code: Some(HELD_CODE.into()),
        message: None,
    }
}

fn requested() -> AzureError {
    AzureError::Status {
        status: 409,
        code: Some(REQUESTED_CODE.into()),
        message: None,
    }
}

fn tired() -> AzureError {
    AzureError::Status {
        status: 429,
        code: Some(TIRED_CODE.into()),
        message: None,
    }
}

fn unavailable() -> AzureError {
    AzureError::Status {
        status: 503,
        code: Some(UNAVAILABLE_CODE.into()),
        message: None,
    }
}

fn request(
    http: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    token: &Secret,
) -> reqwest::RequestBuilder {
    http.request(method, url)
        .bearer_auth(token.expose())
        .header("x-ms-version", "2023-11-03")
        .header(
            "x-ms-date",
            crate::notify::sender::imf_fixdate(SystemTime::now()),
        )
}

fn item_key(vault: &str, name: &str) -> String {
    let canonical = format!("{}/{}", vault.trim_end_matches('/'), name).to_ascii_lowercase();
    use std::fmt::Write;
    let mut key = String::with_capacity(64);
    for byte in ring::digest::digest(&ring::digest::SHA256, canonical.as_bytes()).as_ref() {
        write!(key, "{byte:02x}").expect("writing to String");
    }
    key
}

impl WriteLocks {
    pub(crate) fn shared(
        account: &str,
        identity: Arc<ManagedIdentityTokens>,
        http: reqwest::Client,
    ) -> Self {
        Self {
            shared: Some(Shared {
                base: format!("https://{account}.blob.core.windows.net/keyring-write-locks"),
                identity,
                http,
            }),
            ..Self::default()
        }
    }

    /// Claim an item for one change by `who` (see
    /// [`Session::who`](crate::auth::session::Session::who)). On an error
    /// nothing was sent, and the event for the change says why.
    pub(crate) async fn acquire(
        self: &Arc<Self>,
        who: &str,
        vault: &str,
        name: &str,
    ) -> Result<WriteGuard, AzureError> {
        if self.is_tired(who, &item_key(vault, name)) {
            crate::audit::refuse(crate::audit::Refusal::RateLimited);
            return Err(tired());
        }
        self.claim(who, vault, name)
            .await
            .inspect_err(|_| crate::audit::note_item_busy())
    }

    fn is_tired(&self, who: &str, key: &str) -> bool {
        let now = (self.now)();
        crate::lock(&self.fruitless)
            .get(who)
            .filter(|(since, _)| now < since.saturating_add(FRUITLESS_SECS))
            .and_then(|(_, items)| items.get(key))
            .is_some_and(|n| *n >= MOST_FRUITLESS)
    }

    fn came_to_nothing(&self, who: &str, key: &str) {
        let now = (self.now)();
        let live = |since: u64| now < since.saturating_add(FRUITLESS_SECS);
        let mut all = crate::lock(&self.fruitless);
        if all.len() >= 1_000 {
            all.retain(|_, (since, _)| live(*since));
        }
        let (since, items) = all.entry(who.to_owned()).or_default();
        if !live(*since) || items.len() >= MOST_ITEMS {
            (*since, *items) = (now, HashMap::new());
        }
        *items.entry(key.to_owned()).or_default() += 1;
    }

    async fn claim(
        self: &Arc<Self>,
        who: &str,
        vault: &str,
        name: &str,
    ) -> Result<WriteGuard, AzureError> {
        let key = item_key(vault, name);
        let now = (self.now)();
        let expires_at = now.saturating_add(CLAIM_TTL_SECS);
        let local = LocalClaim::new(expires_at);
        {
            let mut active = crate::lock(&self.active);
            if let Some(existing) = active.get(&key)
                && existing.expires_at.load(Ordering::Acquire) > now
            {
                return Err(held());
            }
            // One left in doubt goes when its item is next claimed, which may
            // be never.
            if active.len() >= 1_000 {
                active.retain(|_, c| c.expires_at.load(Ordering::Acquire) > now);
            }
            active.insert(key.clone(), local.clone());
        }
        let mut guard = WriteGuard {
            locks: self.clone(),
            key,
            local,
            remote: None,
            phase: Phase::Ready,
            who: who.to_owned(),
            claimed: false,
            made: false,
        };
        if let Some(shared) = &self.shared {
            let token = shared
                .identity
                .token(RESOURCE)
                .await
                .map_err(|_| unavailable())?;
            let url = format!("{}/{}", shared.base, guard.key);
            let claim = NewClaim {
                now,
                expires_at: expires_at.to_string(),
                owner: crate::audit::new_uuid(),
            };
            let made = claim
                .put(shared, &url, &token)
                .header(IF_NONE_MATCH, "*")
                .send()
                .await;
            let etag = match made {
                Ok(r) if r.status() == reqwest::StatusCode::CREATED => {
                    r.headers().get(ETAG).cloned().ok_or_else(unavailable)?
                }
                // Azure answers `If-None-Match: *` on a blob that exists with
                // 409 BlobAlreadyExists. 412 is what its docs say. A server
                // error or no answer leaves open whether the claim was made.
                Ok(r)
                    if matches!(r.status().as_u16(), 409 | 412) || r.status().is_server_error() =>
                {
                    claim.look_again(shared, &url, &token).await?
                }
                Ok(_) => return Err(unavailable()),
                Err(_) => claim.look_again(shared, &url, &token).await?,
            };
            guard.remote = Some(Claim {
                http: shared.http.clone(),
                url,
                token,
                etag,
            });
        }
        guard.claimed = true;
        Ok(guard)
    }

    fn remove_local_if_same(&self, key: &str, expected: &Arc<LocalClaim>) {
        let mut active = crate::lock(&self.active);
        if active
            .get(key)
            .is_some_and(|current| Arc::ptr_eq(current, expected))
        {
            active.remove(key);
        }
    }

    /// Snapshot the owner's generation *before* reading the Azure operation.
    /// Two observers may see completion; neither can release a later claim.
    async fn pending_claim(&self, key: &str) -> Option<PendingClaim> {
        if let Some(shared) = &self.shared {
            let token = shared.identity.token(RESOURCE).await.ok()?;
            let url = format!("{}/{}", shared.base, key);
            let res = request(&shared.http, reqwest::Method::HEAD, &url, &token)
                .send()
                .await
                .ok()?;
            if !res.status().is_success()
                || res.headers().get(PENDING_HEADER)?.to_str().ok()? != "true"
            {
                return None;
            }
            return Some(PendingClaim::Shared(Claim {
                http: shared.http.clone(),
                url,
                token,
                etag: res.headers().get(ETAG)?.clone(),
            }));
        }
        crate::lock(&self.active)
            .get(key)
            .filter(|claim| claim.pending.load(Ordering::Acquire))
            .cloned()
            .map(PendingClaim::Local)
    }

    pub(crate) async fn observe_certificate(
        &self,
        vault_url: &str,
        name: &str,
        operation: impl Future<Output = Result<Option<Operation>, AzureError>>,
    ) -> Result<Option<Operation>, AzureError> {
        let key = item_key(vault_url, name);
        // The page waits for this, and only the claim's release needs it.
        let claim = tokio::time::timeout(OBSERVE_FOR, self.pending_claim(&key))
            .await
            .ok()
            .flatten();
        let result = operation.await?;
        if result.as_ref().is_some_and(Operation::terminal)
            && let Some(claim) = claim
        {
            self.release_pending(&key, claim).await;
        }
        Ok(result)
    }

    /// [`Self::acquire`] for a certificate. One that Keyring asked for keeps its
    /// claim until its request has ended, so Key Vault is asked about that
    /// first, and a claim that is still held says that it is the request's.
    pub(crate) async fn acquire_certificate<F>(
        self: &Arc<Self>,
        who: &str,
        vault_url: &str,
        name: &str,
        operation: impl FnOnce() -> F,
    ) -> Result<WriteGuard, AzureError>
    where
        F: Future<Output = Result<Option<Operation>, AzureError>>,
    {
        let under_way = self
            .reconcile_certificate_if_pending(vault_url, name, operation)
            .await;
        self.acquire(who, vault_url, name).await.map_err(|e| {
            if under_way && NoClaim::of(&e) == Some(NoClaim::Held) {
                requested()
            } else {
                e
            }
        })
    }

    /// If a pending certificate claim exists for `(vault_url, name)`, check Key
    /// Vault once and release that exact generation if the operation is now
    /// terminal (`completed` or `cancelled`). Makes no Azure call when no
    /// pending claim exists, and keeps the claim if `None` (404) or
    /// unreadable. True when it is still `inProgress`: the claim stays for as
    /// long as it lives.
    async fn reconcile_certificate_if_pending<F>(
        &self,
        vault_url: &str,
        name: &str,
        operation: impl FnOnce() -> F,
    ) -> bool
    where
        F: Future<Output = Result<Option<Operation>, AzureError>>,
    {
        let key = item_key(vault_url, name);
        let Some(claim) = self.pending_claim(&key).await else {
            return false;
        };
        let Ok(Some(op)) = operation().await else {
            return false;
        };
        if op.terminal() {
            self.release_pending(&key, claim).await;
        }
        !op.terminal()
    }

    pub(crate) async fn cancel_certificate(
        self: &Arc<Self>,
        who: &str,
        vault_url: &str,
        name: &str,
        cancel: impl Future<Output = Result<Cancelled, AzureError>>,
    ) -> Result<Cancelled, AzureError> {
        let key = item_key(vault_url, name);
        if let Some(claim) = self.pending_claim(&key).await {
            let answer = crate::audit::in_doubt_if_cut_off(cancel).await;
            let cancelled = answer.inspect_err(|e| {
                if e.may_have_applied() {
                    crate::audit::note_outcome_unknown();
                }
            })?;
            if cancelled.settled() {
                self.release_pending(&key, claim).await;
            }
            Ok(cancelled)
        } else {
            // External operations have no pending marker. An ordinary guard also
            // prevents cancellation racing a create that is still recording its marker.
            self.acquire(who, vault_url, name)
                .await?
                .write(cancel)
                .await
        }
    }

    async fn release_pending(&self, key: &str, claim: PendingClaim) {
        match claim {
            PendingClaim::Shared(claim) => claim.release().await,
            PendingClaim::Local(local) => self.remove_local_if_same(key, &local),
        }
    }
}

/// One attempt at a shared claim.
struct NewClaim {
    now: u64,
    expires_at: String,
    owner: String,
}

impl NewClaim {
    /// The request that makes the claim. The caller adds the condition.
    fn put(&self, shared: &Shared, url: &str, token: &Secret) -> reqwest::RequestBuilder {
        request(&shared.http, reqwest::Method::PUT, url, token)
            .header("x-ms-blob-type", "BlockBlob")
            .header(EXPIRES_HEADER, &self.expires_at)
            .header(OWNER_HEADER, &self.owner)
            .header(reqwest::header::CONTENT_LENGTH, 0)
    }

    /// The claim's `ETag` when the blob that is there turns out to be this
    /// attempt's, whose answer was lost, or has outlived its `expires_at`. An
    /// expired one is replaced using `If-Match` on the observed `ETag`, so at
    /// most one racing replica wins it.
    async fn look_again(
        &self,
        shared: &Shared,
        url: &str,
        token: &Secret,
    ) -> Result<reqwest::header::HeaderValue, AzureError> {
        // Twice, because the answer to taking it over can be lost as well.
        for _ in 0..2 {
            let head = request(&shared.http, reqwest::Method::HEAD, url, token)
                .send()
                .await
                .map_err(|_| unavailable())?;
            if !head.status().is_success() {
                return Err(unavailable());
            }
            let meta = |k: &str| head.headers().get(k).and_then(|v| v.to_str().ok());
            let etag = head.headers().get(ETAG).cloned().ok_or_else(unavailable)?;
            if meta(OWNER_HEADER) == Some(&self.owner) {
                return Ok(etag);
            }
            let expires_at: u64 = meta(EXPIRES_HEADER)
                .and_then(|s| s.parse().ok())
                .ok_or_else(unavailable)?;
            if expires_at > self.now {
                return Err(held());
            }
            let takeover = self
                .put(shared, url, token)
                .header(IF_MATCH, etag)
                .send()
                .await;
            match takeover {
                Ok(r) if r.status() == reqwest::StatusCode::CREATED => {
                    tracing::warn!("Reclaimed expired shared write claim");
                    return r.headers().get(ETAG).cloned().ok_or_else(unavailable);
                }
                // Another replica took it over first.
                Ok(r) if matches!(r.status().as_u16(), 409 | 412) => return Err(held()),
                Ok(r) if !r.status().is_server_error() => return Err(unavailable()),
                _ => {}
            }
        }
        Err(unavailable())
    }
}

impl Claim {
    /// Let the item go. When storage doesn't answer, tries again in the
    /// background, so that one bad moment doesn't hold the item for the
    /// claim's whole lifetime. `If-Match` keeps a late try from touching a
    /// newer claim.
    async fn release(self) {
        if self.try_release().await {
            return;
        }
        tokio::spawn(async move {
            for wait in RELEASE_AGAIN_AFTER {
                tokio::time::sleep(wait).await;
                if self.try_release().await {
                    return;
                }
            }
            tracing::error!("Could not release a shared write claim; its lifetime will free it");
        });
    }

    async fn try_release(&self) -> bool {
        request(&self.http, reqwest::Method::DELETE, &self.url, &self.token)
            .header(IF_MATCH, &self.etag)
            .send()
            .await
            .is_ok_and(|r| r.status().is_success() || matches!(r.status().as_u16(), 404 | 412))
    }
}

impl WriteGuard {
    pub(crate) async fn write<T>(
        self,
        op: impl Future<Output = Result<T, AzureError>>,
    ) -> Result<T, AzureError> {
        self.write_until(op, |_| true).await
    }

    pub(crate) async fn write_until<T>(
        mut self,
        op: impl Future<Output = Result<T, AzureError>>,
        terminal: impl FnOnce(&T) -> bool,
    ) -> Result<T, AzureError> {
        self.phase = Phase::InFlight;
        let result = op.await;
        self.made = result.is_ok();
        match &result {
            // In doubt: the claim stays held, and the event says so.
            Err(e) if e.may_have_applied() => crate::audit::note_outcome_unknown(),
            Ok(value) if !terminal(value) => {
                let pending_expires = (self.locks.now)().saturating_add(PENDING_CERT_TTL_SECS);
                if let Some(claim) = &self.remote {
                    let marked = request(
                        &claim.http,
                        reqwest::Method::PUT,
                        &format!("{}?comp=metadata", claim.url),
                        &claim.token,
                    )
                    .header(IF_MATCH, &claim.etag)
                    .header(PENDING_HEADER, "true")
                    .header(EXPIRES_HEADER, pending_expires.to_string())
                    .header(reqwest::header::CONTENT_LENGTH, 0)
                    .send()
                    .await;
                    if marked.is_ok_and(|r| r.status().is_success()) {
                        self.phase = Phase::PendingCertificate;
                    }
                } else {
                    self.local
                        .expires_at
                        .store(pending_expires, Ordering::Release);
                    self.local.pending.store(true, Ordering::Release);
                    self.phase = Phase::PendingCertificate;
                }
            }
            _ => {
                self.phase = Phase::Ready;
                if let Some(claim) = self.remote.take() {
                    // Spawn the release so cancelling this future while awaiting
                    // the DELETE still finishes releasing the durable claim.
                    let _ = tokio::spawn(claim.release()).await;
                }
            }
        }
        result
    }
}

impl Drop for WriteGuard {
    fn drop(&mut self) {
        if !matches!(self.phase, Phase::Ready) {
            if matches!(self.phase, Phase::InFlight) {
                // Cut off by the time limit, say. An answer that left the
                // write in doubt was noted when it came.
                crate::audit::note_outcome_unknown();
                tracing::warn!(
                    ttl_secs = CLAIM_TTL_SECS,
                    "Vault write outcome unknown; claim stays held until its TTL expires or is reconciled"
                );
            }
            // With shared storage, the durable claim alone blocks every
            // replica until completion, TTL expiry, or operator reconciliation.
            if self.remote.is_some() {
                self.locks.remove_local_if_same(&self.key, &self.local);
            }
            return;
        }
        if self.claimed && !self.made {
            self.locks.came_to_nothing(&self.who, &self.key);
        }
        if let Some(claim) = self.remote.take() {
            tokio::spawn(claim.release());
        }
        self.locks.remove_local_if_same(&self.key, &self.local);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        extract::{Path, State},
        http::{HeaderMap, StatusCode},
        response::IntoResponse,
        routing::{get, put},
    };
    #[derive(Default)]
    struct Blob {
        etag: String,
        owner: Option<String>,
        pending: bool,
        expires_at: Option<String>,
    }
    type Claims = Arc<Mutex<HashMap<String, Blob>>>;

    async fn put_blob(
        State(claimed): State<Claims>,
        Path(key): Path<String>,
        uri: axum::http::Uri,
        headers: HeaderMap,
    ) -> axum::response::Response {
        let mut blobs = claimed.lock().unwrap();
        let etag = format!(r#""{}""#, crate::audit::new_uuid());
        let expires_at = headers
            .get(EXPIRES_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        if uri.query() == Some("comp=metadata") {
            let Some(blob) = blobs.get_mut(&key) else {
                return StatusCode::NOT_FOUND.into_response();
            };
            if headers[IF_MATCH] != blob.etag.as_str() {
                return StatusCode::PRECONDITION_FAILED.into_response();
            }
            assert_eq!(headers[PENDING_HEADER], "true");
            // Set Blob Metadata replaces all of it.
            blob.pending = true;
            blob.owner = None;
            blob.expires_at = expires_at;
            blob.etag.clone_from(&etag);
            return (StatusCode::OK, [(ETAG, etag)]).into_response();
        }
        assert_eq!(headers["x-ms-blob-type"], "BlockBlob");
        if headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok()) == Some("*") {
            // Azure answers 409 BlobAlreadyExists here, not 412.
            if blobs.contains_key(&key) {
                return StatusCode::CONFLICT.into_response();
            }
        } else if let Some(expected) = headers.get(IF_MATCH) {
            let Some(blob) = blobs.get(&key) else {
                return StatusCode::PRECONDITION_FAILED.into_response();
            };
            if expected != blob.etag.as_str() {
                return StatusCode::PRECONDITION_FAILED.into_response();
            }
        } else {
            return StatusCode::BAD_REQUEST.into_response();
        }
        blobs.insert(
            key,
            Blob {
                etag: etag.clone(),
                owner: headers
                    .get(OWNER_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned),
                pending: false,
                expires_at,
            },
        );
        (StatusCode::CREATED, [(ETAG, etag)]).into_response()
    }

    /// What goes wrong with one call to storage.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Fault {
        No,
        /// 503, and nothing done.
        Refused,
        /// Done, then 500.
        DoneThen500,
        /// Done, then the connection is dropped.
        DoneThenCut,
        /// Never answered.
        Silent,
    }

    async fn start_blob_server(claimed: Claims) -> (String, tokio::task::JoinHandle<()>) {
        start_faulty_blob_server(claimed, |_| Fault::No).await
    }

    async fn start_faulty_blob_server(
        claimed: Claims,
        mut fault: impl FnMut(&axum::http::Method) -> Fault + Send + 'static,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let fault = Arc::new(Mutex::new(move |m: &_| fault(m)));
        let break_it = move |req: axum::extract::Request, next: axum::middleware::Next| {
            let fault = if req.uri().path() == "/token" {
                Fault::No
            } else {
                (fault.lock().unwrap())(req.method())
            };
            async move {
                if fault == Fault::Refused {
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
                if fault == Fault::Silent {
                    std::future::pending::<()>().await;
                }
                let res = next.run(req).await;
                match fault {
                    Fault::DoneThen500 => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                    // Ends the connection's task without a word.
                    Fault::DoneThenCut => std::panic::resume_unwind(Box::new(())),
                    _ => res,
                }
            }
        };
        let app = Router::new()
            .route(
                "/token",
                get(|| async {
                    serde_json::json!({"access_token":"fixture","expires_on":"4102444800"})
                        .to_string()
                }),
            )
            .route(
                "/locks/{key}",
                put(put_blob)
                    .head(
                        |State(claimed): State<Claims>, Path(key): Path<String>| async move {
                            let blobs = claimed.lock().unwrap();
                            let Some(blob) = blobs.get(&key) else {
                                return StatusCode::NOT_FOUND.into_response();
                            };
                            let mut response =
                                (StatusCode::OK, [(ETAG, blob.etag.clone())]).into_response();
                            if blob.pending {
                                response
                                    .headers_mut()
                                    .insert(PENDING_HEADER, "true".parse().unwrap());
                            }
                            if let Some(owner) = &blob.owner {
                                response
                                    .headers_mut()
                                    .insert(OWNER_HEADER, owner.parse().unwrap());
                            }
                            if let Some(exp) = &blob.expires_at {
                                response
                                    .headers_mut()
                                    .insert(EXPIRES_HEADER, exp.parse().unwrap());
                            }
                            response
                        },
                    )
                    .delete(
                        |State(claimed): State<Claims>,
                         Path(key): Path<String>,
                         headers: HeaderMap| async move {
                            let mut blobs = claimed.lock().unwrap();
                            let Some(blob) = blobs.get(&key) else {
                                return StatusCode::NOT_FOUND;
                            };
                            if headers[IF_MATCH] != blob.etag.as_str() {
                                return StatusCode::PRECONDITION_FAILED;
                            }
                            blobs.remove(&key);
                            StatusCode::ACCEPTED
                        },
                    ),
            )
            .layer(axum::middleware::from_fn(break_it))
            .with_state(claimed);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (base, server)
    }

    fn test_replica(base: &str, clock: Arc<AtomicU64>) -> Arc<WriteLocks> {
        let http = crate::http::local_client().unwrap();
        Arc::new(WriteLocks {
            active: Mutex::new(HashMap::new()),
            shared: Some(Shared {
                base: format!("{base}/locks"),
                identity: Arc::new(ManagedIdentityTokens::new_imds(
                    format!("{base}/token"),
                    "fixture".into(),
                    http.clone(),
                )),
                http,
            }),
            now: Arc::new(move || clock.load(Ordering::Acquire)),
            fruitless: Mutex::default(),
        })
    }

    #[tokio::test]
    async fn replicas_exclude_each_other_and_self_heal_after_ttl() {
        let claimed = Claims::default();
        let (base, server) = start_blob_server(claimed).await;
        let clock = Arc::new(AtomicU64::new(1_700_000_000));
        let (one, two) = (
            test_replica(&base, clock.clone()),
            test_replica(&base, clock.clone()),
        );
        let first = one
            .acquire("ann", "https://EXAMPLE.vault.azure.net", "One")
            .await
            .unwrap();
        assert!(
            two.acquire("ann", "https://example.vault.azure.net", "one")
                .await
                .is_err()
        );
        let independent = two
            .acquire("ann", "https://example.vault.azure.net", "two")
            .await
            .unwrap();
        independent.write(async { Ok(()) }).await.unwrap();
        first.write(async { Ok(()) }).await.unwrap();
        let second = two
            .acquire("ann", "https://example.vault.azure.net", "one")
            .await
            .unwrap();
        let ambiguous: Result<(), _> = second
            .write(async { Err(AzureError::Network("timed out".into())) })
            .await;
        assert!(ambiguous.is_err());
        // Within the TTL, the ambiguous claim still blocks other replicas.
        clock.fetch_add(CLAIM_TTL_SECS - 1, Ordering::AcqRel);
        assert!(
            one.acquire("ann", "https://example.vault.azure.net", "one")
                .await
                .is_err()
        );
        // Once the TTL elapses, a replica reclaims the expired blob atomically.
        clock.fetch_add(1, Ordering::AcqRel);
        let reclaimed = one
            .acquire("ann", "https://example.vault.azure.net", "one")
            .await
            .unwrap();
        // While held by the new owner, another replica is still excluded.
        assert!(
            two.acquire("ann", "https://example.vault.azure.net", "one")
                .await
                .is_err()
        );
        reclaimed.write(async { Ok(()) }).await.unwrap();

        // Pending certificate claims stay held across the shorter write TTL,
        // release on terminal status, and self-heal after PENDING_CERT_TTL_SECS.
        let vault = "https://example.vault.azure.net";
        let name = "issuing";
        let operation = |status: &str| {
            Some(Operation {
                status: Some(status.into()),
                ..Default::default()
            })
        };
        one.acquire("ann", vault, name)
            .await
            .unwrap()
            .write_until(async { Ok(()) }, |_| false)
            .await
            .unwrap();
        clock.fetch_add(CLAIM_TTL_SECS + 60, Ordering::AcqRel);
        two.observe_certificate(vault, name, async { Ok(operation("inProgress")) })
            .await
            .unwrap();
        assert!(two.acquire("ann", vault, name).await.is_err());

        // Delay one observer after its snapshot. Another replica observes completion,
        // releases generation one, and claims the same name again.
        let stale = one.observe_certificate(vault, name, async {
            two.observe_certificate(vault, name, async { Ok(operation("completed")) })
                .await?;
            let next = two.acquire("ann", vault, name).await?;
            next.write_until(async { Ok(()) }, |_| false).await?;
            Ok(operation("completed"))
        });
        stale.await.unwrap();
        assert!(one.acquire("ann", vault, name).await.is_err());

        // After the pending certificate TTL elapses, an orphaned pending claim
        // self-heals even without observing a terminal operation.
        clock.fetch_add(PENDING_CERT_TTL_SECS, Ordering::AcqRel);
        one.acquire("ann", vault, name)
            .await
            .unwrap()
            .write(async { Ok(()) })
            .await
            .unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn local_ambiguous_claims_self_heal_and_stale_drop_is_safe() {
        let clock = Arc::new(AtomicU64::new(1_700_000_000));
        let now_clock = clock.clone();
        let locks = Arc::new(WriteLocks {
            active: Mutex::new(HashMap::new()),
            shared: None,
            now: Arc::new(move || now_clock.load(Ordering::Acquire)),
            fruitless: Mutex::default(),
        });
        let vault = "https://example.vault.azure.net";
        let guard = locks.acquire("ann", vault, "secret").await.unwrap();
        let err: Result<(), _> = guard
            .write(async { Err(AzureError::Network("timeout".into())) })
            .await;
        assert!(err.is_err());
        assert!(locks.acquire("ann", vault, "secret").await.is_err());

        // Past CLAIM_TTL_SECS, a fresh writer can reclaim the item.
        clock.fetch_add(CLAIM_TTL_SECS, Ordering::AcqRel);
        let fresh = locks.acquire("ann", vault, "secret").await.unwrap();
        // A live stale guard acquired before a takeover and dropped afterwards
        // cannot remove the newer guard's claim.
        clock.fetch_add(CLAIM_TTL_SECS, Ordering::AcqRel);
        let newer = locks.acquire("ann", vault, "secret").await.unwrap();
        drop(fresh);
        assert!(locks.acquire("ann", vault, "secret").await.is_err());
        newer.write(async { Ok(()) }).await.unwrap();
        locks
            .acquire("ann", vault, "secret")
            .await
            .unwrap()
            .write(async { Ok(()) })
            .await
            .unwrap();
    }

    const VAULT: &str = "https://example.vault.azure.net";

    /// A certificate being issued is held until Key Vault says that it is
    /// over, or for an hour, whether or not the claims are shared. Not being
    /// able to say, or having no operation to show, isn't over.
    #[tokio::test]
    async fn a_pending_certificate_is_held_until_it_is_over() {
        let (base, server) = start_blob_server(Claims::default()).await;
        let clock = Arc::new(AtomicU64::new(1_700_000_000));
        let shared = test_replica(&base, clock.clone());
        let now_clock = clock.clone();
        let alone = Arc::new(WriteLocks {
            active: Mutex::new(HashMap::new()),
            shared: None,
            now: Arc::new(move || now_clock.load(Ordering::Acquire)),
            fruitless: Mutex::default(),
        });
        for (locks, which) in [(alone, "alone"), (shared, "shared")] {
            let status = |s: &str| {
                Ok(Some(Operation {
                    status: Some(s.into()),
                    ..Operation::default()
                }))
            };
            let held = async || locks.acquire("ann", VAULT, "issuing").await.is_err();
            let start = async || {
                for _ in 0..100 {
                    if let Ok(guard) = locks.acquire("ann", VAULT, "issuing").await {
                        let made = guard.write_until(async { Ok(()) }, |()| false);
                        return made.await.unwrap();
                    }
                    // What was let go of last is still on its way out.
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                panic!("{which}: still held");
            };
            for over in ["completed", "cancelled"] {
                start().await;
                // Longer than an ordinary write is held for.
                clock.fetch_add(CLAIM_TTL_SECS + 60, Ordering::AcqRel);
                assert!(held().await, "{which}: still being issued");
                for (answer, says) in [
                    (status("inProgress"), "in progress"),
                    (Ok(None), "no operation"),
                    (Err(AzureError::Network("down".into())), "no answer"),
                ] {
                    let asked = answer.is_ok();
                    let seen = locks.observe_certificate(VAULT, "issuing", async { answer });
                    assert_eq!(seen.await.is_ok(), asked);
                    assert!(held().await, "{which}: {says}");
                }
                locks
                    .observe_certificate(VAULT, "issuing", async { status(over) })
                    .await
                    .unwrap();
                claimed_soon(&locks, "issuing", over).await;
            }
            start().await;
            clock.fetch_add(PENDING_CERT_TTL_SECS - 1, Ordering::AcqRel);
            assert!(held().await, "{which}: not an hour yet");
            clock.fetch_add(1, Ordering::AcqRel);
            claimed_soon(&locks, "issuing", "an hour").await;
        }
        server.abort();
    }

    /// A request under way says why its certificate is held, and holds it no
    /// longer than the claim lives: an issuer can take days.
    #[tokio::test]
    async fn a_request_under_way_holds_its_certificate_for_an_hour() {
        let (base, server) = start_blob_server(Claims::default()).await;
        let in_progress = || async {
            Ok(Some(Operation {
                status: Some("inProgress".into()),
                ..Operation::default()
            }))
        };
        for shared in [false, true] {
            let clock = Arc::new(AtomicU64::new(1_000));
            let locks = if shared {
                test_replica(&base, clock.clone())
            } else {
                let now = clock.clone();
                Arc::new(WriteLocks {
                    now: Arc::new(move || now.load(Ordering::Acquire)),
                    ..WriteLocks::default()
                })
            };
            let asked = locks.acquire("ann", VAULT, "slow").await.unwrap();
            asked
                .write_until(async { Ok::<_, AzureError>(()) }, |()| false)
                .await
                .unwrap();
            let change = || locks.acquire_certificate("bob", VAULT, "slow", in_progress);
            let why = change().await.err().expect("held");
            assert_eq!(NoClaim::of(&why), Some(NoClaim::Requested), "{shared}");
            clock.fetch_add(PENDING_CERT_TTL_SECS + 1, Ordering::AcqRel);
            assert!(change().await.is_ok(), "{shared}: the claim's hour is over");
        }
        server.abort();
    }

    /// A page only looks for a claim to release it. Storage that never
    /// answers doesn't keep the page from its own answer.
    #[tokio::test]
    async fn a_page_does_not_wait_for_silent_storage() {
        let (base, server) = start_faulty_blob_server(Claims::default(), |_| Fault::Silent).await;
        let locks = test_replica(&base, Arc::new(AtomicU64::new(1_000)));
        let seen = locks.observe_certificate(VAULT, "issuing", async {
            Ok(Some(Operation {
                status: Some("completed".into()),
                ..Operation::default()
            }))
        });
        let seen = tokio::time::timeout(Duration::from_secs(20), seen)
            .await
            .expect("the page has its answer");
        assert!(seen.unwrap().unwrap().completed());
        server.abort();
    }

    /// With shared claims, only the one in storage holds an item after a write
    /// in doubt. Taking it away there frees the item on the copy of Keyring
    /// that made the write too.
    #[tokio::test]
    async fn a_shared_claim_taken_away_in_storage_frees_the_item() {
        let claimed = Claims::default();
        let (base, server) = start_blob_server(claimed.clone()).await;
        let locks = test_replica(&base, Arc::new(AtomicU64::new(1_700_000_000)));
        let guard = locks.acquire("ann", VAULT, "one").await.unwrap();
        let in_doubt: Result<(), _> = guard
            .write(async { Err(AzureError::Network("timed out".into())) })
            .await;
        assert!(in_doubt.is_err());
        assert!(locks.acquire("ann", VAULT, "one").await.is_err());
        claimed.lock().unwrap().clear();
        assert!(locks.acquire("ann", VAULT, "one").await.is_ok());
        server.abort();
    }

    /// Claim `item` once whatever is still letting go of it has: a release
    /// being tried again may land in the middle of a claim, which then says
    /// "busy".
    async fn claimed_soon(locks: &Arc<WriteLocks>, item: &str, what: &str) {
        for _ in 0..100 {
            if locks.acquire("ann", VAULT, item).await.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{item} is still held: {what}");
    }

    /// One bad moment in storage doesn't leave an item held for the claim's
    /// whole lifetime: a write that worked is over, whatever became of the
    /// answer to its claim or its release.
    #[tokio::test]
    async fn one_failed_storage_call_doesnt_leave_an_item_held() {
        use axum::http::Method;
        for method in [Method::PUT, Method::DELETE] {
            for fault in [Fault::Refused, Fault::DoneThen500, Fault::DoneThenCut] {
                let mut left = Some(method.clone());
                let (base, server) = start_faulty_blob_server(Claims::default(), move |m| {
                    left.take_if(|l| l == m).map_or(Fault::No, |_| fault)
                })
                .await;
                let clock = Arc::new(AtomicU64::new(1_700_000_000));
                let (one, two) = (
                    test_replica(&base, clock.clone()),
                    test_replica(&base, clock),
                );
                let first = one.acquire("ann", VAULT, "one").await;
                // Storage said no before anything was made, so there's no claim.
                let refused = method == Method::PUT && fault == Fault::Refused;
                assert_eq!(first.is_err(), refused, "{method} {fault:?}");
                if let Ok(first) = first {
                    assert!(two.acquire("ann", VAULT, "one").await.is_err());
                    first.write(async { Ok(()) }).await.unwrap();
                }
                claimed_soon(&two, "one", &format!("{method} {fault:?}")).await;
                server.abort();
            }
        }
    }

    /// The same for a claim made over an expired one: whatever becomes of the
    /// answer, the item is claimed by this attempt or is free to try again.
    #[tokio::test]
    async fn a_lost_answer_to_a_takeover_doesnt_leave_an_item_held() {
        for fault in [Fault::Refused, Fault::DoneThen500, Fault::DoneThenCut] {
            let claims = Claims::default();
            claims.lock().unwrap().insert(
                item_key(VAULT, "one"),
                Blob {
                    etag: r#""old""#.into(),
                    owner: Some("somebody else".into()),
                    expires_at: Some("1600000000".into()),
                    ..Blob::default()
                },
            );
            // The first PUT finds the old claim. The second takes it over.
            let mut puts = 0;
            let (base, server) = start_faulty_blob_server(claims, move |m| {
                puts += u32::from(m == axum::http::Method::PUT);
                let takeover = m == axum::http::Method::PUT && puts == 2;
                if takeover { fault } else { Fault::No }
            })
            .await;
            let clock = Arc::new(AtomicU64::new(1_700_000_000));
            let (one, two) = (
                test_replica(&base, clock.clone()),
                test_replica(&base, clock),
            );
            let guard = one.acquire("ann", VAULT, "one").await.expect("taken over");
            assert!(two.acquire("ann", VAULT, "one").await.is_err(), "{fault:?}");
            guard.write(async { Ok(()) }).await.unwrap();
            claimed_soon(&two, "one", &format!("{fault:?}")).await;
            server.abort();
        }
    }

    /// Three replicas after the same two items, with storage failing at
    /// random. Never two writers on one item at once; a write in doubt keeps
    /// its item for the claim's lifetime; and once storage works again and
    /// that time is past, everything can be claimed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn replicas_never_write_at_once_however_storage_fails() {
        for seed in 0..6 {
            let working = Arc::new(AtomicBool::new(false));
            let (mut rng, fine) = (crate::test_rng::Rng(seed), working.clone());
            let (base, server) =
                start_faulty_blob_server(Claims::default(), move |_| match rng.next(12) {
                    _ if fine.load(Ordering::Acquire) => Fault::No,
                    0 => Fault::Refused,
                    1 => Fault::DoneThen500,
                    2 => Fault::DoneThenCut,
                    _ => Fault::No,
                })
                .await;
            let clock = Arc::new(AtomicU64::new(1_700_000_000));
            // Per item: who is writing, and until when it is in doubt.
            let state: Arc<[(AtomicBool, AtomicU64); 2]> = Arc::default();
            let written = Arc::new(AtomicU64::new(0));
            let passing = Arc::new(tokio::sync::RwLock::new(()));
            let mut tasks = Vec::new();
            for person in 0..9u64 {
                let locks = test_replica(&base, clock.clone());
                let (clock, state, written) = (clock.clone(), state.clone(), written.clone());
                let passing = passing.clone();
                tasks.push(tokio::spawn(async move {
                    let mut rng = crate::test_rng::Rng(seed * 100 + person);
                    for _ in 0..25 {
                        let item = rng.next(2);
                        // Time passes only between writes: none takes minutes.
                        let writing = passing.read().await;
                        let Ok(guard) = locks.acquire("ann", VAULT, &format!("item{item}")).await
                        else {
                            drop(writing);
                            tokio::time::sleep(Duration::from_micros(500)).await;
                            if rng.next(40) == 0 {
                                let _nobody = passing.write().await;
                                clock.fetch_add(CLAIM_TTL_SECS, Ordering::AcqRel);
                            }
                            continue;
                        };
                        let (busy, doubt) = &state[item];
                        assert!(
                            !busy.swap(true, Ordering::AcqRel),
                            "two writers, seed {seed}"
                        );
                        let now = clock.load(Ordering::Acquire);
                        assert!(
                            doubt.load(Ordering::Acquire) <= now,
                            "written over in doubt, seed {seed}"
                        );
                        let ends = rng.next(10);
                        let result = guard
                            .write(async {
                                tokio::time::sleep(Duration::from_micros(300)).await;
                                if ends == 0 {
                                    doubt.store(now + CLAIM_TTL_SECS, Ordering::Release);
                                }
                                busy.store(false, Ordering::Release);
                                match ends {
                                    0 => Err(AzureError::Network("cut".into())),
                                    1 => Err(AzureError::Status {
                                        status: 403,
                                        code: None,
                                        message: None,
                                    }),
                                    _ => Ok(()),
                                }
                            })
                            .await;
                        written.fetch_add(u64::from(result.is_ok()), Ordering::AcqRel);
                        drop(writing);
                        if ends == 0 && rng.next(3) == 0 {
                            let _nobody = passing.write().await;
                            clock.fetch_add(CLAIM_TTL_SECS, Ordering::AcqRel);
                        }
                    }
                }));
            }
            for t in tasks {
                t.await.unwrap();
            }
            assert!(written.load(Ordering::Acquire) > 0, "seed {seed}");
            working.store(true, Ordering::Release);
            clock.fetch_add(CLAIM_TTL_SECS, Ordering::AcqRel);
            for item in ["item0", "item1"] {
                let locks = test_replica(&base, clock.clone());
                claimed_soon(&locks, item, &format!("seed {seed}")).await;
            }
            server.abort();
        }
    }

    #[tokio::test]
    async fn legacy_blob_without_expires_metadata_fails_closed() {
        let claimed = Claims::default();
        let vault = "https://example.vault.azure.net";
        let key = item_key(vault, "legacy");
        claimed.lock().unwrap().insert(
            key,
            Blob {
                etag: r#""legacy-etag""#.into(),
                ..Blob::default()
            },
        );
        let (base, server) = start_blob_server(claimed).await;
        let clock = Arc::new(AtomicU64::new(2_000_000_000));
        let replica = test_replica(&base, clock);
        assert!(replica.acquire("ann", vault, "legacy").await.is_err());
        server.abort();
    }

    /// Somebody who may not change an item can't keep it from those who may by
    /// trying over and over: the item is theirs only while Azure is asked, and
    /// only so often.
    #[tokio::test]
    async fn claims_that_come_to_nothing_run_out_for_that_person_and_item() {
        let clock = Arc::new(AtomicU64::new(1_000));
        let now = clock.clone();
        let locks = Arc::new(WriteLocks {
            now: Arc::new(move || now.load(Ordering::Acquire)),
            ..WriteLocks::default()
        });
        let refused = || async {
            Err::<(), _>(AzureError::Status {
                status: 403,
                code: Some("ForbiddenByRbac".into()),
                message: None,
            })
        };
        for n in 0..MOST_FRUITLESS {
            let guard = locks.acquire("mallory", VAULT, "db").await.unwrap();
            // Refused by Azure, or let go of without a word to it.
            if n % 2 == 0 {
                guard.write(refused()).await.unwrap_err();
            }
        }
        let err = locks.acquire("mallory", VAULT, "db").await.err().unwrap();
        assert_eq!(NoClaim::of(&err), Some(NoClaim::Tired));
        // Nobody else, no other item, and not for good.
        for (who, item) in [("ann", "db"), ("mallory", "other")] {
            let guard = locks.acquire(who, VAULT, item).await.unwrap();
            guard.write(async { Ok(()) }).await.unwrap();
        }
        clock.fetch_add(FRUITLESS_SECS, Ordering::AcqRel);
        assert!(locks.acquire("mallory", VAULT, "db").await.is_ok());

        // Changes that are made don't count, however many.
        for _ in 0..3 * MOST_FRUITLESS {
            let guard = locks.acquire("ann", VAULT, "db").await.unwrap();
            guard.write(async { Ok(()) }).await.unwrap();
        }
        // Nor does what storage, or another copy of Keyring, did.
        let (base, server) = start_faulty_blob_server(Claims::default(), |_| Fault::Refused).await;
        let down = test_replica(&base, clock.clone());
        for _ in 0..2 * MOST_FRUITLESS {
            let err = down.acquire("ann", VAULT, "db").await.err().unwrap();
            assert_eq!(NoClaim::of(&err), Some(NoClaim::Unreachable));
        }
        server.abort();
        // What is remembered for one person has an end.
        for n in 0..2 * MOST_ITEMS {
            drop(locks.acquire("mallory", VAULT, &format!("item{n}")).await);
        }
        assert!(locks.fruitless.lock().unwrap()["mallory"].1.len() <= MOST_ITEMS);
    }
}
