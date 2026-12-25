//! Serializes Keyring writers across the final metadata check and mutation.
//! A shared deployment claims an empty block blob atomically with a bounded
//! TTL (`x-ms-meta-expires_at`) so an interrupted write or crashed replica
//! self-heals automatically without manual cleanup while still excluding
//! overlapping live writers.
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::auth::assertion::ManagedIdentityTokens;
use crate::azure::{AzureError, certs::Operation};
use crate::secret::Secret;
use reqwest::header::{ETAG, IF_MATCH, IF_NONE_MATCH};

pub(crate) const UNAVAILABLE_CODE: &str = "WriteCoordinationUnavailable";
pub(crate) const UNAVAILABLE_MESSAGE: &str = "Keyring could not claim this item for writing. Try again. If it persists, ask an administrator to check the write coordinator.";

const PENDING_HEADER: &str = "x-ms-meta-certificate_pending";
const EXPIRES_HEADER: &str = "x-ms-meta-expires_at";
const RESOURCE: &str = "https://storage.azure.com/";

/// Lifetime of an ordinary write claim (5 minutes). Exceeds Keyring's 90 s
/// request limit with margin for clock skew, while allowing a crashed or
/// interrupted write to self-heal automatically.
const CLAIM_TTL_SECS: u64 = 300;
/// Lifetime of a pending certificate issuance claim (1 hour), released early
/// as soon as any viewer observes a terminal status or cancels the operation.
const PENDING_CERT_TTL_SECS: u64 = 3_600;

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

pub(crate) struct WriteLocks {
    active: Mutex<HashMap<String, Arc<LocalClaim>>>,
    shared: Option<Shared>,
    now: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl Default for WriteLocks {
    fn default() -> Self {
        Self {
            active: Mutex::new(HashMap::new()),
            shared: None,
            now: Arc::new(unix_now),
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

    /// Claim an item for one change. On an error nothing was sent, and the
    /// event for the change says the item was busy.
    pub(crate) async fn acquire(
        self: &Arc<Self>,
        vault: &str,
        name: &str,
    ) -> Result<WriteGuard, AzureError> {
        self.claim(vault, name)
            .await
            .inspect_err(|_| crate::audit::note_item_busy())
    }

    async fn claim(self: &Arc<Self>, vault: &str, name: &str) -> Result<WriteGuard, AzureError> {
        let key = item_key(vault, name);
        let now = (self.now)();
        let expires_at = now.saturating_add(CLAIM_TTL_SECS);
        let local = LocalClaim::new(expires_at);
        {
            let mut active = crate::lock(&self.active);
            if let Some(existing) = active.get(&key)
                && existing.expires_at.load(Ordering::Acquire) > now
            {
                return Err(unavailable());
            }
            active.insert(key.clone(), local.clone());
        }
        let mut guard = WriteGuard {
            locks: self.clone(),
            key,
            local,
            remote: None,
            phase: Phase::Ready,
        };
        if let Some(shared) = &self.shared {
            let token = shared
                .identity
                .token(RESOURCE)
                .await
                .map_err(|_| unavailable())?;
            let url = format!("{}/{}", shared.base, guard.key);
            let expires_str = expires_at.to_string();
            let response = request(&shared.http, reqwest::Method::PUT, &url, &token)
                .header("x-ms-blob-type", "BlockBlob")
                .header(IF_NONE_MATCH, "*")
                .header(EXPIRES_HEADER, &expires_str)
                .header(reqwest::header::CONTENT_LENGTH, 0)
                .send()
                .await
                .map_err(|_| unavailable())?;
            let etag = if response.status() == reqwest::StatusCode::CREATED {
                response
                    .headers()
                    .get(ETAG)
                    .cloned()
                    .ok_or_else(unavailable)?
            } else if matches!(
                response.status(),
                // Azure answers `If-None-Match: *` on a blob that exists with
                // 409 BlobAlreadyExists. 412 is what its docs say.
                reqwest::StatusCode::CONFLICT | reqwest::StatusCode::PRECONDITION_FAILED
            ) {
                reclaim_expired(shared, &url, &token, now, &expires_str).await?
            } else {
                return Err(unavailable());
            };
            guard.remote = Some(Claim {
                http: shared.http.clone(),
                url,
                token,
                etag,
            });
        }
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
        let claim = self.pending_claim(&key).await;
        let result = operation.await?;
        if result.as_ref().is_some_and(Operation::terminal)
            && let Some(claim) = claim
        {
            self.release_pending(&key, claim).await;
        }
        Ok(result)
    }

    /// If a pending certificate claim exists for `(vault_url, name)`, check Key
    /// Vault once and release that exact generation if the operation is now
    /// terminal (`completed` or `cancelled`). Makes no Azure call when no
    /// pending claim exists, and keeps the claim if still `inProgress`, `None`
    /// (404), or unreadable.
    pub(crate) async fn reconcile_certificate_if_pending<F>(
        &self,
        vault_url: &str,
        name: &str,
        operation: impl FnOnce() -> F,
    ) where
        F: Future<Output = Result<Option<Operation>, AzureError>>,
    {
        let key = item_key(vault_url, name);
        let Some(claim) = self.pending_claim(&key).await else {
            return;
        };
        if let Ok(Some(op)) = operation().await
            && op.terminal()
        {
            self.release_pending(&key, claim).await;
        }
    }

    pub(crate) async fn cancel_certificate(
        self: &Arc<Self>,
        vault_url: &str,
        name: &str,
        cancel: impl Future<Output = Result<bool, AzureError>>,
    ) -> Result<(), AzureError> {
        let key = item_key(vault_url, name);
        if let Some(claim) = self.pending_claim(&key).await {
            let cancelled = cancel.await.inspect_err(|e| {
                if e.may_have_applied() {
                    crate::audit::note_outcome_unknown();
                }
            })?;
            if cancelled {
                self.release_pending(&key, claim).await;
            }
        } else {
            // External operations have no pending marker. An ordinary guard also
            // prevents cancellation racing a create that is still recording its marker.
            self.acquire(vault_url, name).await?.write(cancel).await?;
        }
        Ok(())
    }

    async fn release_pending(&self, key: &str, claim: PendingClaim) {
        match claim {
            PendingClaim::Shared(claim) => claim.release().await,
            PendingClaim::Local(local) => self.remove_local_if_same(key, &local),
        }
    }
}

/// Inspect an existing shared claim blob and, if its `expires_at` timestamp
/// has passed, atomically replace it using `If-Match` on the observed ETag.
/// At most one racing replica can win the conditional `PUT`.
async fn reclaim_expired(
    shared: &Shared,
    url: &str,
    token: &Secret,
    now: u64,
    new_expires: &str,
) -> Result<reqwest::header::HeaderValue, AzureError> {
    let head = request(&shared.http, reqwest::Method::HEAD, url, token)
        .send()
        .await
        .map_err(|_| unavailable())?;
    if !head.status().is_success() {
        return Err(unavailable());
    }
    let expires_at: u64 = head
        .headers()
        .get(EXPIRES_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .ok_or_else(unavailable)?;
    if expires_at > now {
        return Err(unavailable());
    }
    let old_etag = head.headers().get(ETAG).cloned().ok_or_else(unavailable)?;
    let takeover = request(&shared.http, reqwest::Method::PUT, url, token)
        .header("x-ms-blob-type", "BlockBlob")
        .header(IF_MATCH, old_etag)
        .header(EXPIRES_HEADER, new_expires)
        .header(reqwest::header::CONTENT_LENGTH, 0)
        .send()
        .await
        .map_err(|_| unavailable())?;
    if takeover.status() != reqwest::StatusCode::CREATED {
        return Err(unavailable());
    }
    tracing::warn!("Reclaimed expired shared write claim");
    takeover
        .headers()
        .get(ETAG)
        .cloned()
        .ok_or_else(unavailable)
}

impl Claim {
    async fn release(self) {
        let result = request(&self.http, reqwest::Method::DELETE, &self.url, &self.token)
            .header(IF_MATCH, self.etag)
            .send()
            .await;
        if !result
            .is_ok_and(|r| r.status().is_success() || matches!(r.status().as_u16(), 404 | 412))
        {
            tracing::error!("Could not release a shared write claim; reconciliation required");
        }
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
    struct Blob {
        etag: String,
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
            blob.pending = true;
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
                pending: false,
                expires_at,
            },
        );
        (StatusCode::CREATED, [(ETAG, etag)]).into_response()
    }

    async fn start_blob_server(claimed: Claims) -> (String, tokio::task::JoinHandle<()>) {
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
            .acquire("https://EXAMPLE.vault.azure.net", "One")
            .await
            .unwrap();
        assert!(
            two.acquire("https://example.vault.azure.net", "one")
                .await
                .is_err()
        );
        let independent = two
            .acquire("https://example.vault.azure.net", "two")
            .await
            .unwrap();
        independent.write(async { Ok(()) }).await.unwrap();
        first.write(async { Ok(()) }).await.unwrap();
        let second = two
            .acquire("https://example.vault.azure.net", "one")
            .await
            .unwrap();
        let ambiguous: Result<(), _> = second
            .write(async { Err(AzureError::Network("timed out".into())) })
            .await;
        assert!(ambiguous.is_err());
        // Within the TTL, the ambiguous claim still blocks other replicas.
        clock.fetch_add(CLAIM_TTL_SECS - 1, Ordering::AcqRel);
        assert!(
            one.acquire("https://example.vault.azure.net", "one")
                .await
                .is_err()
        );
        // Once the TTL elapses, a replica reclaims the expired blob atomically.
        clock.fetch_add(1, Ordering::AcqRel);
        let reclaimed = one
            .acquire("https://example.vault.azure.net", "one")
            .await
            .unwrap();
        // While held by the new owner, another replica is still excluded.
        assert!(
            two.acquire("https://example.vault.azure.net", "one")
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
        one.acquire(vault, name)
            .await
            .unwrap()
            .write_until(async { Ok(()) }, |_| false)
            .await
            .unwrap();
        clock.fetch_add(CLAIM_TTL_SECS + 60, Ordering::AcqRel);
        two.observe_certificate(vault, name, async { Ok(operation("inProgress")) })
            .await
            .unwrap();
        assert!(two.acquire(vault, name).await.is_err());

        // Delay one observer after its snapshot. Another replica observes completion,
        // releases generation one, and claims the same name again.
        let stale = one.observe_certificate(vault, name, async {
            two.observe_certificate(vault, name, async { Ok(operation("completed")) })
                .await?;
            let next = two.acquire(vault, name).await?;
            next.write_until(async { Ok(()) }, |_| false).await?;
            Ok(operation("completed"))
        });
        stale.await.unwrap();
        assert!(one.acquire(vault, name).await.is_err());

        // After the pending certificate TTL elapses, an orphaned pending claim
        // self-heals even without observing a terminal operation.
        clock.fetch_add(PENDING_CERT_TTL_SECS, Ordering::AcqRel);
        one.acquire(vault, name)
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
        });
        let vault = "https://example.vault.azure.net";
        let guard = locks.acquire(vault, "secret").await.unwrap();
        let err: Result<(), _> = guard
            .write(async { Err(AzureError::Network("timeout".into())) })
            .await;
        assert!(err.is_err());
        assert!(locks.acquire(vault, "secret").await.is_err());

        // Past CLAIM_TTL_SECS, a fresh writer can reclaim the item.
        clock.fetch_add(CLAIM_TTL_SECS, Ordering::AcqRel);
        let fresh = locks.acquire(vault, "secret").await.unwrap();
        // A live stale guard acquired before a takeover and dropped afterwards
        // cannot remove the newer guard's claim.
        clock.fetch_add(CLAIM_TTL_SECS, Ordering::AcqRel);
        let newer = locks.acquire(vault, "secret").await.unwrap();
        drop(fresh);
        assert!(locks.acquire(vault, "secret").await.is_err());
        newer.write(async { Ok(()) }).await.unwrap();
        locks
            .acquire(vault, "secret")
            .await
            .unwrap()
            .write(async { Ok(()) })
            .await
            .unwrap();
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
                pending: false,
                expires_at: None,
            },
        );
        let (base, server) = start_blob_server(claimed).await;
        let clock = Arc::new(AtomicU64::new(2_000_000_000));
        let replica = test_replica(&base, clock);
        assert!(replica.acquire(vault, "legacy").await.is_err());
        server.abort();
    }
}
