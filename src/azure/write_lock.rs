//! Serializes Keyring writers across the final metadata check and mutation.
//! A shared deployment claims an empty block blob atomically with a bounded
//! TTL (checked against Storage's own `Date` and `Last-Modified` headers, with
//! `x-ms-meta-expires_at` as a fallback and legacy fail-closed guard) so an
//! interrupted write or crashed replica self-heals automatically without manual
//! cleanup while excluding overlapping live writers even when replica clocks
//! diverge.
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::auth::assertion::ManagedIdentityTokens;
use crate::azure::AzureError;
use crate::azure::certs::{Cancelled, Operation};
use crate::secret::Secret;
use reqwest::header::{DATE, ETAG, IF_MATCH, IF_NONE_MATCH, LAST_MODIFIED};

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
    /// A certificate of this name was asked for, and as far as Keyring knows
    /// the request hasn't ended.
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
                "Not sent: a request for the certificate of this name hasn't finished, which holds the name for up to an hour. Try again then, or cancel the request on the certificate's page if you don't need it."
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
/// How long after a certificate was asked for Key Vault's "no such request" is
/// believed. It may not show one in the first moments, and another copy of
/// Keyring, whose clock differs a little, may have written down when that was.
const GONE_AFTER_SECS: u64 = 180;
/// How long a page waits for storage when its own answer doesn't depend on it:
/// to look for a claim that it could release, or to release one.
const PATIENCE: Duration = Duration::from_millis(if cfg!(test) { 100 } else { 1_500 });
/// How long to go on trying to mark a claim as a certificate request's.
const MARK_FOR: Duration = Duration::from_secs(10);
/// How long to wait before each further try at a claim that storage didn't
/// answer about, after the first fails. Past the last, the claim's lifetime
/// frees the item.
const AGAIN_AFTER: [Duration; 4] = {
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
    /// While storage is being asked for the claim, or when it never said.
    stray: Option<Stray>,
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

/// A claim held by a certificate request.
struct PendingClaim {
    expires_at: u64,
    /// Elapsed seconds since Storage last updated the blob (`Date - Last-Modified`),
    /// when available from shared Storage.
    server_age: Option<u64>,
    kept: Kept,
}

enum Kept {
    Local(Arc<LocalClaim>),
    Shared(Claim),
}

impl PendingClaim {
    /// Whether the request is over, by what Key Vault says of it. One that it
    /// has no record of was cancelled, or taken away with another tool.
    fn is_over(&self, now: u64, operation: Option<&Operation>) -> bool {
        operation.map_or_else(
            || match self.server_age {
                Some(age) => age >= GONE_AFTER_SECS,
                None => {
                    let made_at = self.expires_at.saturating_sub(PENDING_CERT_TTL_SECS);
                    now >= made_at + GONE_AFTER_SECS
                }
            },
            Operation::terminal,
        )
    }

    fn is_live(&self, now: u64) -> bool {
        self.server_age
            .map_or(self.expires_at > now, |age| age < PENDING_CERT_TTL_SECS)
    }
}

struct Claim {
    http: reqwest::Client,
    url: String,
    token: Secret,
    etag: reqwest::header::HeaderValue,
}

/// A claim that may have been made: storage didn't say.
struct Stray {
    http: reqwest::Client,
    url: String,
    token: Secret,
    owner: String,
}

fn held() -> AzureError {
    AzureError::Status {
        status: 409,
        code: Some(HELD_CODE.into()),
        message: None,
        inner_message: None,
    }
}

fn requested() -> AzureError {
    AzureError::Status {
        status: 409,
        code: Some(REQUESTED_CODE.into()),
        message: None,
        inner_message: None,
    }
}

fn tired() -> AzureError {
    AzureError::Status {
        status: 429,
        code: Some(TIRED_CODE.into()),
        message: None,
        inner_message: None,
    }
}

fn unavailable() -> AzureError {
    AzureError::Status {
        status: 503,
        code: Some(UNAVAILABLE_CODE.into()),
        message: None,
        inner_message: None,
    }
}

/// Storage refused to `what`. The log has its status and code: a role or a
/// container that is missing says so there and nowhere else.
fn refused(what: &'static str, res: &reqwest::Response) -> AzureError {
    let code = res.headers().get("x-ms-error-code");
    let code = code.and_then(|v| v.to_str().ok()).unwrap_or_default();
    let code: String = code
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(64)
        .collect();
    tracing::warn!(
        what,
        status = res.status().as_u16(),
        code,
        "Storage refused Keyring's write claim"
    );
    unavailable()
}

fn unreachable(what: &'static str, e: reqwest::Error) -> AzureError {
    let error = crate::http::HttpError::from(e);
    tracing::warn!(what, %error, "Couldn't reach storage for Keyring's write claim");
    unavailable()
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
                return Err(if existing.pending.load(Ordering::Acquire) {
                    requested()
                } else {
                    held()
                });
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
            stray: None,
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
            let mut claim = NewClaim {
                now,
                expires_at: expires_at.to_string(),
                owner: crate::audit::new_uuid(),
                unsure: false,
            };
            // Dropped with this in place, by an answer that never came or a
            // request cut off, the guard looks for it.
            guard.stray = Some(Stray {
                http: shared.http.clone(),
                url: url.clone(),
                token: token.clone(),
                owner: claim.owner.clone(),
            });
            let had = claim.make(shared, &url, &token).await;
            if had.is_ok() || !claim.unsure {
                guard.stray = None;
            }
            let etag = had?;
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
            if !res.status().is_success() || !is_pending(&res) {
                return None;
            }
            return Some(PendingClaim {
                expires_at: expires_at(&res)?,
                server_age: server_age(&res),
                kept: Kept::Shared(Claim {
                    http: shared.http.clone(),
                    url,
                    token,
                    etag: res.headers().get(ETAG)?.clone(),
                }),
            });
        }
        let claim = crate::lock(&self.active)
            .get(key)
            .filter(|claim| claim.pending.load(Ordering::Acquire))
            .cloned()?;
        Some(PendingClaim {
            expires_at: claim.expires_at.load(Ordering::Acquire),
            server_age: None,
            kept: Kept::Local(claim),
        })
    }

    pub(crate) async fn observe_certificate(
        &self,
        vault_url: &str,
        name: &str,
        operation: impl Future<Output = Result<Option<Operation>, AzureError>>,
    ) -> Result<Option<Operation>, AzureError> {
        let key = item_key(vault_url, name);
        // The page waits for this, and only the claim's release needs it.
        let claim = tokio::time::timeout(PATIENCE, self.pending_claim(&key))
            .await
            .ok()
            .flatten();
        let result = operation.await?;
        if let Some(claim) = claim
            && claim.is_over((self.now)(), result.as_ref())
        {
            self.release_pending(&key, claim).await;
        }
        Ok(result)
    }

    /// [`Self::acquire`] for a certificate. One that Keyring asked for keeps its
    /// claim until its request has ended, so Key Vault is asked about that
    /// first.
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
        let over = self
            .reconcile_certificate_if_pending(vault_url, name, operation)
            .await;
        self.acquire(who, vault_url, name).await.map_err(|e| {
            // Its release is still on the way.
            if over && NoClaim::of(&e) == Some(NoClaim::Requested) {
                held()
            } else {
                e
            }
        })
    }

    /// If a pending certificate claim exists for `(vault_url, name)`, check Key
    /// Vault once and release that exact generation if the operation is over
    /// ([`PendingClaim::is_over`]), and say whether it is. Makes no Azure call
    /// when no pending claim exists, and keeps the claim when Key Vault can't
    /// say.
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
        if let Some(claim) = self.pending_claim(&key).await
            && let Ok(op) = operation().await
            && claim.is_over((self.now)(), op.as_ref())
        {
            self.release_pending(&key, claim).await;
            return true;
        }
        false
    }

    pub(crate) async fn cancel_certificate(
        self: &Arc<Self>,
        who: &str,
        vault_url: &str,
        name: &str,
        cancel: impl Future<Output = Result<Cancelled, AzureError>>,
    ) -> Result<Cancelled, AzureError> {
        let changed = |c: &Cancelled| matches!(c, Cancelled::Stopped { .. } | Cancelled::Cleared);
        let key = item_key(vault_url, name);
        // Past its hour, a claim is there for anybody to take over.
        let claim = self.pending_claim(&key).await;
        let now = (self.now)();
        if let Some(claim) = claim.filter(|c| c.is_live(now)) {
            let answer = crate::audit::in_doubt_if_cut_off(cancel).await;
            let cancelled = answer.inspect_err(|e| {
                if e.may_have_applied() {
                    crate::audit::note_outcome_unknown();
                }
            })?;
            if changed(&cancelled) {
                crate::audit::note_made();
            }
            if cancelled.settled() {
                self.release_pending(&key, claim).await;
            }
            Ok(cancelled)
        } else {
            // External operations have no pending marker. An ordinary guard also
            // prevents cancellation racing a create that is still recording its marker.
            self.acquire(who, vault_url, name)
                .await?
                .write_if(cancel, changed)
                .await
        }
    }

    async fn release_pending(&self, key: &str, claim: PendingClaim) {
        match claim.kept {
            Kept::Shared(claim) => claim.release_soon().await,
            Kept::Local(local) => self.remove_local_if_same(key, &local),
        }
    }
}

fn is_pending(res: &reqwest::Response) -> bool {
    res.headers()
        .get(PENDING_HEADER)
        .is_some_and(|v| v == "true")
}

fn expires_at(res: &reqwest::Response) -> Option<u64> {
    res.headers()
        .get(EXPIRES_HEADER)?
        .to_str()
        .ok()?
        .parse()
        .ok()
}

/// Elapsed lifetime of a shared claim blob according to Storage's own clock
/// (`Date - Last-Modified`), avoiding clock skew between Keyring replicas.
fn server_age(res: &reqwest::Response) -> Option<u64> {
    let date = crate::dates::parse_imf_fixdate(res.headers().get(DATE)?.to_str().ok()?)?;
    let modified =
        crate::dates::parse_imf_fixdate(res.headers().get(LAST_MODIFIED)?.to_str().ok()?)?;
    Some(date.saturating_sub(modified))
}

/// One attempt at a shared claim.
struct NewClaim {
    now: u64,
    expires_at: String,
    owner: String,
    /// Storage gave no clear answer to a request for it, so it may be made yet.
    unsure: bool,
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

    /// Make the claim, and return its `ETag`.
    ///
    /// It is asked for on condition that nothing is there or, once what is
    /// there has outlived its TTL (by Storage's `Date` and `Last-Modified`
    /// headers, falling back to `x-ms-meta-expires_at`), that it is still that:
    /// at most one racing replica wins it. After anything but a plain yes, what
    /// is there is looked at. It can be this attempt's own, made by a request
    /// whose answer was lost, or which landed after another was sent.
    async fn make(
        &mut self,
        shared: &Shared,
        url: &str,
        token: &Secret,
    ) -> Result<reqwest::header::HeaderValue, AzureError> {
        let mut outlived: Option<reqwest::header::HeaderValue> = None;
        let mut why = unavailable();
        for _ in 0..3 {
            let put = self.put(shared, url, token);
            let put = match &outlived {
                Some(etag) => put.header(IF_MATCH, etag),
                None => put.header(IF_NONE_MATCH, "*"),
            };
            why = match put.send().await {
                Ok(r) if r.status() == reqwest::StatusCode::CREATED => {
                    if outlived.is_some() {
                        tracing::warn!("Reclaimed expired shared write claim");
                    }
                    return r.headers().get(ETAG).cloned().ok_or_else(unavailable);
                }
                // Azure answers `If-None-Match: *` on a blob that exists with
                // 409 BlobAlreadyExists. 412 is what its docs say.
                Ok(r) if matches!(r.status().as_u16(), 409 | 412) => held(),
                Ok(r) if r.status().is_server_error() => {
                    self.unsure = true;
                    refused("make", &r)
                }
                Ok(r) => return Err(refused("make", &r)),
                Err(e) => {
                    self.unsure = true;
                    unreachable("make", e)
                }
            };
            let head = request(&shared.http, reqwest::Method::HEAD, url, token)
                .send()
                .await
                .map_err(|e| unreachable("look at", e))?;
            if head.status() == reqwest::StatusCode::NOT_FOUND {
                outlived = None;
                continue;
            }
            if !head.status().is_success() {
                return Err(refused("look at", &head));
            }
            let etag = head.headers().get(ETAG).cloned().ok_or_else(unavailable)?;
            let owner = head.headers().get(OWNER_HEADER);
            if owner.is_some_and(|v| *v == *self.owner) {
                return Ok(etag);
            }
            let Some(expires_at) = expires_at(&head) else {
                tracing::warn!(
                    blob = url.rsplit('/').next(),
                    "A write claim without an expiry holds its item until somebody deletes the blob"
                );
                return Err(unavailable());
            };
            let pending = is_pending(&head);
            let ttl = if pending {
                PENDING_CERT_TTL_SECS
            } else {
                CLAIM_TTL_SECS
            };
            let live = server_age(&head).map_or(expires_at > self.now, |age| age < ttl);
            if live {
                return Err(if pending { requested() } else { held() });
            }
            outlived = Some(etag);
        }
        Err(why)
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
            for wait in AGAIN_AFTER {
                tokio::time::sleep(wait).await;
                if self.try_release().await {
                    return;
                }
            }
            tracing::error!("Could not release a shared write claim; its lifetime will free it");
        });
    }

    /// [`Self::release`], waited for no longer than [`PATIENCE`]. It goes on by
    /// itself, even when whoever waits is cut off.
    async fn release_soon(self) {
        let _ = tokio::time::timeout(PATIENCE, tokio::spawn(self.release())).await;
    }

    /// Say that a certificate request holds the item, until `expires_at`.
    async fn mark_pending(&self, expires_at: u64) -> bool {
        let url = format!("{}?comp=metadata", self.url);
        let again = AGAIN_AFTER.into_iter().map(Some).chain([None]);
        let tries = async {
            for wait in again {
                let marked = request(&self.http, reqwest::Method::PUT, &url, &self.token)
                    .header(IF_MATCH, &self.etag)
                    .header(PENDING_HEADER, "true")
                    .header(EXPIRES_HEADER, expires_at.to_string())
                    .header(reqwest::header::CONTENT_LENGTH, 0)
                    .send()
                    .await;
                match marked {
                    Ok(r) if r.status().is_success() => return true,
                    // Changed since: by an earlier try, whose answer was lost.
                    Ok(r) if r.status() == reqwest::StatusCode::PRECONDITION_FAILED => {
                        let head =
                            request(&self.http, reqwest::Method::HEAD, &self.url, &self.token);
                        return head.send().await.is_ok_and(|r| is_pending(&r));
                    }
                    _ => {}
                }
                if let Some(wait) = wait {
                    tokio::time::sleep(wait).await;
                }
            }
            false
        };
        tokio::time::timeout(MARK_FOR, tries).await.unwrap_or(false)
    }

    async fn try_release(&self) -> bool {
        request(&self.http, reqwest::Method::DELETE, &self.url, &self.token)
            .header(IF_MATCH, &self.etag)
            .send()
            .await
            .is_ok_and(|r| r.status().is_success() || matches!(r.status().as_u16(), 404 | 412))
    }
}

impl Stray {
    /// Take the claim away if it was made after all. Nothing was sent to Key
    /// Vault, so it would hold the item for no reason. The request for it may
    /// land late, and after another's claim has gone, so it is looked for to
    /// the last.
    async fn clear(self) {
        let mut seen = false;
        for wait in AGAIN_AFTER {
            tokio::time::sleep(wait).await;
            let head = request(&self.http, reqwest::Method::HEAD, &self.url, &self.token);
            let head = head.send().await;
            seen = head.as_ref().is_ok_and(|r| {
                r.status().is_success() || r.status() == reqwest::StatusCode::NOT_FOUND
            });
            let Ok(head) = head else {
                continue;
            };
            let owner = head.headers().get(OWNER_HEADER);
            if owner.is_some_and(|v| *v == *self.owner)
                && let Some(etag) = head.headers().get(ETAG)
            {
                let claim = Claim {
                    http: self.http.clone(),
                    url: self.url.clone(),
                    token: self.token.clone(),
                    etag: etag.clone(),
                };
                if claim.try_release().await {
                    return;
                }
                seen = false;
            }
        }
        if !seen {
            tracing::warn!(
                "Storage never said whether it made a write claim; if it did, its lifetime will free the item"
            );
        }
    }
}

impl WriteGuard {
    pub(crate) async fn write<T>(
        self,
        op: impl Future<Output = Result<T, AzureError>>,
    ) -> Result<T, AzureError> {
        self.write_checked(op, |_| true, |_| true).await
    }

    /// Like [`Self::write`], but records the change as made only when
    /// `applied(&value)` is true (for operations where an `Ok` answer can mean
    /// Key Vault left the item unchanged).
    pub(crate) async fn write_if<T>(
        self,
        op: impl Future<Output = Result<T, AzureError>>,
        applied: impl FnOnce(&T) -> bool,
    ) -> Result<T, AzureError> {
        self.write_checked(op, |_| true, applied).await
    }

    pub(crate) async fn write_until<T>(
        self,
        op: impl Future<Output = Result<T, AzureError>>,
        terminal: impl FnOnce(&T) -> bool,
    ) -> Result<T, AzureError> {
        self.write_checked(op, terminal, |_| true).await
    }

    async fn write_checked<T>(
        mut self,
        op: impl Future<Output = Result<T, AzureError>>,
        terminal: impl FnOnce(&T) -> bool,
        applied: impl FnOnce(&T) -> bool,
    ) -> Result<T, AzureError> {
        self.phase = Phase::InFlight;
        let result = op.await;
        self.made = result.as_ref().is_ok_and(applied);
        if self.made {
            crate::audit::note_made();
        }
        match &result {
            // In doubt: the claim stays held, and the event says so.
            Err(e) if e.may_have_applied() => crate::audit::note_outcome_unknown(),
            Ok(value) if !terminal(value) => {
                // Key Vault has answered: whatever storage does now, nothing
                // about the write is in doubt.
                self.phase = Phase::PendingCertificate;
                let pending_expires = (self.locks.now)().saturating_add(PENDING_CERT_TTL_SECS);
                if let Some(claim) = &self.remote {
                    if !claim.mark_pending(pending_expires).await {
                        tracing::warn!(
                            ttl_secs = CLAIM_TTL_SECS,
                            "Couldn't mark a write claim as a certificate request's; it holds the certificate for the lifetime of an ordinary one"
                        );
                    }
                } else {
                    self.local
                        .expires_at
                        .store(pending_expires, Ordering::Release);
                    self.local.pending.store(true, Ordering::Release);
                }
            }
            _ => {
                self.phase = Phase::Ready;
                if let Some(claim) = self.remote.take() {
                    claim.release_soon().await;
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
        if let Some(stray) = self.stray.take() {
            tokio::spawn(stray.clear());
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
        /// 500 at once, and carried out a little later.
        DoneLate,
        /// Carried out a good while later, and answered then.
        Slow,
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
                if fault == Fault::DoneLate {
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        next.run(req).await
                    });
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
                if fault == Fault::Slow {
                    tokio::time::sleep(Duration::from_millis(150)).await;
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
    /// able to say isn't over. Having no request to show is, but for the
    /// first moments.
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
            // Whatever kind of item the name is wanted for, it is said to be
            // the request's.
            let held = async || {
                let why = locks.acquire("ann", VAULT, "issuing").await.err();
                assert!(
                    why.as_ref()
                        .is_none_or(|e| NoClaim::of(e) == Some(NoClaim::Requested))
                );
                why.is_some()
            };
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
            let nothing = || async { Ok(None) };
            for over in ["completed", "cancelled", ""] {
                start().await;
                clock.fetch_add(GONE_AFTER_SECS - 1, Ordering::AcqRel);
                let seen = locks.observe_certificate(VAULT, "issuing", nothing());
                assert!(seen.await.unwrap().is_none());
                let change = locks.acquire_certificate("bob", VAULT, "issuing", nothing);
                assert!(change.await.is_err(), "{which}: it may not show yet");
                // Longer than an ordinary write is held for.
                clock.fetch_add(CLAIM_TTL_SECS + 60, Ordering::AcqRel);
                assert!(held().await, "{which}: still being issued");
                for (answer, says) in [
                    (status("inProgress"), "in progress"),
                    (Err(AzureError::Network("down".into())), "no answer"),
                ] {
                    let asked = answer.is_ok();
                    let seen = locks.observe_certificate(VAULT, "issuing", async { answer });
                    assert_eq!(seen.await.is_ok(), asked);
                    assert!(held().await, "{which}: {says}");
                }
                let ended = async {
                    if over.is_empty() {
                        Ok(None)
                    } else {
                        status(over)
                    }
                };
                locks
                    .observe_certificate(VAULT, "issuing", ended)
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

    /// An ordinary change holds its certificate as well. That Key Vault has no
    /// request to show doesn't say that this is over.
    #[tokio::test]
    async fn a_change_under_way_isnt_taken_for_a_request_that_is_over() {
        let (base, server) = start_blob_server(Claims::default()).await;
        for shared in [false, true] {
            let clock = Arc::new(AtomicU64::new(1_000_000));
            let locks = if shared {
                test_replica(&base, clock.clone())
            } else {
                let now = clock.clone();
                Arc::new(WriteLocks {
                    now: Arc::new(move || now.load(Ordering::Acquire)),
                    ..WriteLocks::default()
                })
            };
            let first = locks.acquire("ann", VAULT, "busy").await.unwrap();
            clock.fetch_add(GONE_AFTER_SECS + 1, Ordering::AcqRel);
            let nothing = || async { Ok(None) };
            let seen = locks.observe_certificate(VAULT, "busy", nothing());
            assert!(seen.await.unwrap().is_none());
            // Long enough for a release to have got through.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let change = locks.acquire_certificate("bob", VAULT, "busy", nothing);
            let why = change.await.err().expect("held");
            assert_eq!(NoClaim::of(&why), Some(NoClaim::Held), "{shared}");
            first.write(async { Ok(()) }).await.unwrap();
        }
        server.abort();
    }

    /// Once Key Vault has made a change, storage that never answers can't make
    /// it one that failed, or one nobody can tell of: not when the claim is
    /// given back, nor when it is kept for a certificate request.
    #[tokio::test]
    async fn a_change_that_was_made_stays_made_while_storage_is_silent() {
        for ended in [true, false] {
            let mut calls = 0;
            // The claim itself is one request. What comes after it hangs.
            let silent = move |_: &axum::http::Method| {
                calls += 1;
                if calls == 1 { Fault::No } else { Fault::Silent }
            };
            let (base, server) = start_faulty_blob_server(Claims::default(), silent).await;
            let locks = test_replica(&base, Arc::new(AtomicU64::new(1_000)));
            let guard = locks.acquire("ann", VAULT, "web").await.unwrap();
            let limit = Duration::from_millis(200);
            let change = async {
                let write = guard.write_until(async { Ok::<_, AzureError>(()) }, |()| ended);
                write.await.unwrap();
            };
            assert!(crate::audit::made_within(limit, change).await, "{ended}");
            server.abort();
        }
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
                // Nor does it stop the write.
                let first = one.acquire("ann", VAULT, "one").await;
                let first = first.unwrap_or_else(|e| panic!("{method} {fault:?}: {e}"));
                assert!(two.acquire("ann", VAULT, "one").await.is_err());
                first.write(async { Ok(()) }).await.unwrap();
                claimed_soon(&two, "one", &format!("{method} {fault:?}")).await;
                server.abort();
            }
        }
    }

    /// Storage makes a claim, and then can't say so for a while. Nothing was
    /// sent, so the item is free as soon as it can: not after the claim's
    /// lifetime.
    #[tokio::test]
    async fn a_claim_that_nobody_heard_of_is_taken_away() {
        use axum::http::Method;
        for fault in [Fault::DoneThen500, Fault::DoneThenCut] {
            let claims = Claims::default();
            let (mut puts, mut heads) = (0, 0);
            let (base, server) = start_faulty_blob_server(claims.clone(), move |m| {
                puts += u32::from(m == Method::PUT);
                heads += u32::from(m == Method::HEAD);
                match *m {
                    Method::PUT if puts == 1 => fault,
                    // As it is looked for, and once more while it is taken away.
                    Method::HEAD if heads <= 2 => Fault::Refused,
                    _ => Fault::No,
                }
            })
            .await;
            let clock = Arc::new(AtomicU64::new(1_700_000_000));
            let locks = test_replica(&base, clock);
            let why = locks.acquire("ann", VAULT, "one").await.err().unwrap();
            assert_eq!(NoClaim::of(&why), Some(NoClaim::Unreachable), "{fault:?}");
            assert_eq!(claims.lock().unwrap().len(), 1, "it was made");
            for _ in 0..200 {
                if claims.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(claims.lock().unwrap().is_empty(), "{fault:?}");
            server.abort();
        }
    }

    /// A claim lands after storage has said that it failed, while Keyring asks
    /// for it again. It is this attempt's own, not somebody else's.
    #[tokio::test]
    async fn a_claim_that_lands_late_is_known_for_its_own() {
        let mut puts = 0;
        let (base, server) = start_faulty_blob_server(Claims::default(), move |m| {
            puts += u32::from(m == axum::http::Method::PUT);
            match (m == axum::http::Method::PUT, puts) {
                (true, 1) => Fault::DoneLate,
                (true, 2) => Fault::Slow,
                _ => Fault::No,
            }
        })
        .await;
        let locks = test_replica(&base, Arc::new(AtomicU64::new(1_700_000_000)));
        let guard = locks.acquire("ann", VAULT, "one").await.expect("its own");
        guard.write(async { Ok(()) }).await.unwrap();
        claimed_soon(&locks, "one", "after a late claim").await;
        server.abort();
    }

    /// The other change ends between the two looks at its claim. The item is
    /// free then, and storage is fine.
    #[tokio::test]
    async fn a_claim_let_go_of_meanwhile_leaves_the_item_free() {
        let claims = Claims::default();
        let theirs = Blob {
            etag: r#""theirs""#.into(),
            owner: Some("somebody else".into()),
            expires_at: Some("1700000300".into()),
            ..Blob::default()
        };
        claims
            .lock()
            .unwrap()
            .insert(item_key(VAULT, "one"), theirs);
        let gone = claims.clone();
        let (base, server) = start_faulty_blob_server(claims, move |m| {
            if m == axum::http::Method::HEAD {
                gone.lock().unwrap().retain(|_, b| b.etag != r#""theirs""#);
            }
            Fault::No
        })
        .await;
        let locks = test_replica(&base, Arc::new(AtomicU64::new(1_700_000_000)));
        let guard = locks.acquire("ann", VAULT, "one").await.expect("free");
        guard.write(async { Ok(()) }).await.unwrap();
        server.abort();
    }

    /// One bad moment while a claim is marked as a certificate request's
    /// loses neither the mark nor its hour, and never puts the write, which
    /// Key Vault has answered, in doubt.
    #[tokio::test]
    async fn a_certificate_request_is_marked_whatever_storage_does_once() {
        for fault in [Fault::Refused, Fault::DoneThen500, Fault::DoneThenCut] {
            let mut puts = 0;
            let (base, server) = start_faulty_blob_server(Claims::default(), move |m| {
                puts += u32::from(m == axum::http::Method::PUT);
                let marks = m == axum::http::Method::PUT && puts == 2;
                if marks { fault } else { Fault::No }
            })
            .await;
            let clock = Arc::new(AtomicU64::new(1_700_000_000));
            let locks = test_replica(&base, clock.clone());
            let guard = locks.acquire("ann", VAULT, "tls").await.unwrap();
            guard
                .write_until(async { Ok(()) }, |()| false)
                .await
                .unwrap();
            clock.fetch_add(PENDING_CERT_TTL_SECS - 1, Ordering::AcqRel);
            let why = locks.acquire("bob", VAULT, "tls").await.err();
            let why = why.unwrap_or_else(|| panic!("{fault:?}: not held"));
            assert_eq!(NoClaim::of(&why), Some(NoClaim::Requested), "{fault:?}");
            server.abort();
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
                                        inner_message: None,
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
                inner_message: None,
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

    async fn start_clocked_blob_server(
        storage_clock: Arc<AtomicU64>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use axum::http::header::{DATE, LAST_MODIFIED};
        struct ClockedBlob {
            etag: String,
            owner: Option<String>,
            pending: bool,
            expires_at: Option<String>,
            last_modified: u64,
        }
        #[derive(Clone)]
        struct ServerState {
            blobs: Arc<Mutex<HashMap<String, ClockedBlob>>>,
            clock: Arc<AtomicU64>,
        }
        let fmt_time =
            |secs: u64| crate::notify::sender::imf_fixdate(UNIX_EPOCH + Duration::from_secs(secs));
        let state = ServerState {
            blobs: Arc::new(Mutex::new(HashMap::new())),
            clock: storage_clock,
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
                put(
                    move |State(st): State<ServerState>,
                          Path(key): Path<String>,
                          uri: axum::http::Uri,
                          headers: HeaderMap| async move {
                        let now = st.clock.load(Ordering::Acquire);
                        let mut blobs = st.blobs.lock().unwrap();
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
                            blob.pending = true;
                            blob.owner = None;
                            blob.expires_at = expires_at;
                            blob.last_modified = now;
                            blob.etag.clone_from(&etag);
                            return (
                                StatusCode::OK,
                                [
                                    (ETAG, etag),
                                    (DATE, fmt_time(now)),
                                    (LAST_MODIFIED, fmt_time(now)),
                                ],
                            )
                                .into_response();
                        }
                        if headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok()) == Some("*") {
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
                            ClockedBlob {
                                etag: etag.clone(),
                                owner: headers
                                    .get(OWNER_HEADER)
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_owned),
                                pending: false,
                                expires_at,
                                last_modified: now,
                            },
                        );
                        (
                            StatusCode::CREATED,
                            [
                                (ETAG, etag),
                                (DATE, fmt_time(now)),
                                (LAST_MODIFIED, fmt_time(now)),
                            ],
                        )
                            .into_response()
                    },
                )
                .head(
                    move |State(st): State<ServerState>, Path(key): Path<String>| async move {
                        let now = st.clock.load(Ordering::Acquire);
                        let blobs = st.blobs.lock().unwrap();
                        let Some(blob) = blobs.get(&key) else {
                            return StatusCode::NOT_FOUND.into_response();
                        };
                        let mut response = (
                            StatusCode::OK,
                            [
                                (ETAG, blob.etag.clone()),
                                (DATE, fmt_time(now)),
                                (LAST_MODIFIED, fmt_time(blob.last_modified)),
                            ],
                        )
                            .into_response();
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
                    move |State(st): State<ServerState>,
                          Path(key): Path<String>,
                          headers: HeaderMap| async move {
                        let mut blobs = st.blobs.lock().unwrap();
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
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (base, server)
    }

    /// Two replicas whose clocks differ by more than the write TTL (here > 13
    /// minutes apart) still agree on Storage's `Date` and `Last-Modified`
    /// headers: a fast replica cannot steal a live claim or prematurely clear a
    /// pending certificate, and a slow replica still reclaims a crashed claim
    /// once Storage says its TTL has elapsed.
    #[tokio::test]
    async fn skewed_replica_clocks_follow_storage_server_time() {
        let storage_clock = Arc::new(AtomicU64::new(1_700_000_000));
        let (base, server) = start_clocked_blob_server(storage_clock.clone()).await;
        // Replica A is 400 s behind Storage; Replica B is 400 s ahead (800 s apart).
        let slow_clock = Arc::new(AtomicU64::new(1_700_000_000 - 400));
        let fast_clock = Arc::new(AtomicU64::new(1_700_000_000 + 400));
        let slow = test_replica(&base, slow_clock.clone());
        let fast = test_replica(&base, fast_clock.clone());

        // 1. Slow replica holds an active write; fast replica (whose local
        //    clock is already past slow's `x-ms-meta-expires_at`) must not steal it.
        let guard = slow.acquire("ann", VAULT, "skew-secret").await.unwrap();
        let err = fast.acquire("bob", VAULT, "skew-secret").await.err();
        assert_eq!(
            err.as_ref().and_then(NoClaim::of),
            Some(NoClaim::Held),
            "fast replica must not steal slow replica's live write lock"
        );
        // Simulate Replica A crashing (in-doubt write stays in Storage).
        let _: Result<(), _> = guard
            .write(async { Err(AzureError::Network("replica died".into())) })
            .await;

        // 2. Just before Storage's CLAIM_TTL_SECS elapses, fast replica is still blocked.
        storage_clock.fetch_add(CLAIM_TTL_SECS - 1, Ordering::AcqRel);
        assert_eq!(
            fast.acquire("bob", VAULT, "skew-secret")
                .await
                .err()
                .as_ref()
                .and_then(NoClaim::of),
            Some(NoClaim::Held)
        );

        // 3. Once Storage's CLAIM_TTL_SECS elapses, even the slow replica (whose
        //    local clock is still behind `x-ms-meta-expires_at`) reclaims it.
        storage_clock.fetch_add(1, Ordering::AcqRel);
        let reclaimed = slow
            .acquire("ann", VAULT, "skew-secret")
            .await
            .expect("slow replica should reclaim once Storage TTL elapses");
        reclaimed.write(async { Ok(()) }).await.unwrap();

        // 4. Slow replica starts a pending certificate issuance. 10 s later by
        //    Storage's clock, fast replica observes `Ok(None)` from Key Vault
        //    and must NOT clear the claim before Storage's GONE_AFTER_SECS.
        slow.acquire("ann", VAULT, "skew-cert")
            .await
            .unwrap()
            .write_until(async { Ok(()) }, |()| false)
            .await
            .unwrap();
        storage_clock.fetch_add(10, Ordering::AcqRel);
        fast.observe_certificate(VAULT, "skew-cert", async { Ok(None) })
            .await
            .unwrap();
        assert_eq!(
            fast.acquire("bob", VAULT, "skew-cert")
                .await
                .err()
                .as_ref()
                .and_then(NoClaim::of),
            Some(NoClaim::Requested),
            "fast replica must not prematurely clear a pending certificate claim"
        );

        // 5. After Storage's GONE_AFTER_SECS elapses, even the slow replica
        //    accepts `Ok(None)` and releases the orphaned pending claim.
        storage_clock.fetch_add(GONE_AFTER_SECS - 10, Ordering::AcqRel);
        slow.observe_certificate(VAULT, "skew-cert", async { Ok(None) })
            .await
            .unwrap();
        claimed_soon(&fast, "skew-cert", "after storage GONE_AFTER_SECS").await;

        // 6. Fast replica cancelling a live pending certificate created by the
        //    slow replica (even when fast's clock is > PENDING_CERT_TTL_SECS
        //    ahead) still uses Storage's clock instead of stealing the lock.
        slow.acquire("ann", VAULT, "skew-cancel")
            .await
            .unwrap()
            .write_until(async { Ok(()) }, |()| false)
            .await
            .unwrap();
        let very_fast = test_replica(
            &base,
            Arc::new(AtomicU64::new(
                storage_clock.load(Ordering::Acquire) + PENDING_CERT_TTL_SECS + 600,
            )),
        );
        let cancelled = very_fast
            .cancel_certificate("bob", VAULT, "skew-cancel", async {
                Ok(Cancelled::Cleared)
            })
            .await
            .expect("cancel uses live pending claim via Storage clock");
        assert!(matches!(cancelled, Cancelled::Cleared));
        claimed_soon(&slow, "skew-cancel", "after skew cancel").await;

        // 7. Minor Storage front-end clock jitter (`Date < Last-Modified`)
        //    saturates elapsed age to 0 (fails closed as still live).
        let guard = slow.acquire("ann", VAULT, "skew-jitter").await.unwrap();
        storage_clock.fetch_sub(2, Ordering::AcqRel);
        assert_eq!(
            fast.acquire("bob", VAULT, "skew-jitter")
                .await
                .err()
                .as_ref()
                .and_then(NoClaim::of),
            Some(NoClaim::Held)
        );
        storage_clock.fetch_add(2, Ordering::AcqRel);
        guard.write(async { Ok(()) }).await.unwrap();

        server.abort();
    }
}
