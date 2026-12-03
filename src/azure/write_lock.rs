//! Serializes Keyring writers across the final metadata check and mutation.
//! A shared deployment claims an empty block blob atomically. A write that
//! ends with an Azure server or network error leaves its claim for
//! reconciliation; expiring it could admit a stale writer. A write Keyring
//! itself cut off (its time limit, a bulk deadline) sent no more after the
//! cut, so its claim is released once Key Vault has had [`SETTLE_AFTER_CANCEL`]
//! to finish anything it already received.
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use crate::auth::assertion::ManagedIdentityTokens;
use crate::azure::{AzureError, certs::Operation};
use crate::secret::Secret;
use reqwest::header::{ETAG, IF_MATCH, IF_NONE_MATCH};

pub(crate) const UNAVAILABLE_CODE: &str = "WriteCoordinationUnavailable";
pub(crate) const UNAVAILABLE_MESSAGE: &str = "Keyring could not claim this item for writing. Try again. If it persists, ask an administrator to check the write coordinator.";

const PENDING_HEADER: &str = "x-ms-meta-certificate_pending";
const RESOURCE: &str = "https://storage.azure.com/";

/// How long a write cancelled in flight keeps its item claimed. Keyring
/// stopped sending when it was cancelled; this gives Key Vault time to
/// finish a request it already received, so the next writer's metadata
/// check sees the result. Longer than the HTTP client's 30 second limit.
pub(crate) const SETTLE_AFTER_CANCEL: Duration = Duration::from_secs(2 * 60);

pub(crate) struct WriteLocks {
    active: Mutex<HashMap<String, Arc<AtomicBool>>>,
    shared: Option<Shared>,
    settle: Duration,
}

impl Default for WriteLocks {
    fn default() -> Self {
        Self {
            active: Mutex::default(),
            shared: None,
            settle: SETTLE_AFTER_CANCEL,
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
    remote: Option<Claim>,
    phase: Phase,
}

enum Phase {
    Ready,
    InFlight,
    /// Azure answered with a server or network error: the write may or
    /// may not have happened, so the claim waits for reconciliation.
    Unknown,
    PendingCertificate,
}

enum PendingClaim {
    Local(Arc<AtomicBool>),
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

    pub(crate) async fn acquire(
        self: &Arc<Self>,
        vault: &str,
        name: &str,
    ) -> Result<WriteGuard, AzureError> {
        let key = item_key(vault, name);
        {
            use std::collections::hash_map::Entry;
            let mut active = self.active.lock().unwrap();
            let Entry::Vacant(slot) = active.entry(key.clone()) else {
                return Err(unavailable());
            };
            slot.insert(Arc::new(AtomicBool::new(false)));
        }
        let mut guard = WriteGuard {
            locks: self.clone(),
            key,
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
            let response = request(&shared.http, reqwest::Method::PUT, &url, &token)
                .header("x-ms-blob-type", "BlockBlob")
                .header(IF_NONE_MATCH, "*")
                .header(reqwest::header::CONTENT_LENGTH, 0)
                .send()
                .await
                .map_err(|_| unavailable())?;
            if response.status() != reqwest::StatusCode::CREATED {
                return Err(unavailable());
            }
            let etag = response
                .headers()
                .get(ETAG)
                .cloned()
                .ok_or_else(unavailable)?;
            guard.remote = Some(Claim {
                http: shared.http.clone(),
                url,
                token,
                etag,
            });
        }
        Ok(guard)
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
        self.active
            .lock()
            .unwrap()
            .get(key)
            .filter(|flag| flag.load(Ordering::Acquire))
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

    pub(crate) async fn cancel_certificate(
        self: &Arc<Self>,
        vault_url: &str,
        name: &str,
        cancel: impl Future<Output = Result<bool, AzureError>>,
    ) -> Result<(), AzureError> {
        let key = item_key(vault_url, name);
        if let Some(claim) = self.pending_claim(&key).await {
            if cancel.await? {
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
            PendingClaim::Local(flag) => {
                let mut active = self.active.lock().unwrap();
                if active
                    .get(key)
                    .is_some_and(|current| Arc::ptr_eq(current, &flag))
                {
                    active.remove(key);
                }
            }
        }
    }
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
            Err(
                AzureError::Network(_)
                | AzureError::Unreadable
                | AzureError::Status {
                    status: 500..=599, ..
                },
            ) => self.phase = Phase::Unknown,
            Ok(value) if !terminal(value) => {
                if let Some(claim) = &self.remote {
                    let marked = request(
                        &claim.http,
                        reqwest::Method::PUT,
                        &format!("{}?comp=metadata", claim.url),
                        &claim.token,
                    )
                    .header(IF_MATCH, &claim.etag)
                    .header(PENDING_HEADER, "true")
                    .header(reqwest::header::CONTENT_LENGTH, 0)
                    .send()
                    .await;
                    self.phase = if marked.is_ok_and(|r| r.status().is_success()) {
                        Phase::PendingCertificate
                    } else {
                        // Without the marker no observer can release it.
                        Phase::Unknown
                    };
                } else {
                    self.locks.active.lock().unwrap()[&self.key].store(true, Ordering::Release);
                    self.phase = Phase::PendingCertificate;
                }
            }
            _ => {
                self.phase = Phase::Ready;
                if let Some(claim) = self.remote.take() {
                    claim.release().await;
                }
            }
        }
        result
    }
}

impl Drop for WriteGuard {
    fn drop(&mut self) {
        if matches!(self.phase, Phase::InFlight) {
            // Dropped while awaiting Key Vault: the request was cancelled
            // (time limit, bulk deadline), not answered. Release the claim
            // once Key Vault has settled, rather than never.
            tracing::warn!(
                settle_secs = self.locks.settle.as_secs(),
                "Vault write cancelled in flight; releasing its write claim after the settle time"
            );
            let locks = self.locks.clone();
            let key = std::mem::take(&mut self.key);
            let remote = self.remote.take();
            let local = if remote.is_some() {
                // The durable claim alone blocks every replica meanwhile.
                locks.active.lock().unwrap().remove(&key);
                None
            } else {
                locks.active.lock().unwrap().get(&key).cloned()
            };
            tokio::spawn(async move {
                tokio::time::sleep(locks.settle).await;
                match (remote, local) {
                    (Some(claim), _) => claim.release().await,
                    (None, Some(flag)) => {
                        locks.release_pending(&key, PendingClaim::Local(flag)).await;
                    }
                    (None, None) => {}
                }
            });
            return;
        }
        if !matches!(self.phase, Phase::Ready) {
            if matches!(self.phase, Phase::Unknown) {
                tracing::error!(
                    "Vault write outcome unknown; reconcile the item before releasing its write claim"
                );
            }
            // An unknown outcome waits for reconciliation; a certificate
            // still issuing for an observer to see Azure finish. With
            // shared storage, the durable claim alone blocks every replica.
            if self.remote.is_some() {
                self.locks.active.lock().unwrap().remove(&self.key);
            }
            return;
        }
        if let Some(claim) = self.remote.take() {
            tokio::spawn(claim.release());
        }
        self.locks.active.lock().unwrap().remove(&self.key);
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
    type Claims = Arc<Mutex<HashMap<String, (String, bool)>>>;
    async fn put_blob(
        State(claimed): State<Claims>,
        Path(key): Path<String>,
        uri: axum::http::Uri,
        headers: HeaderMap,
    ) -> axum::response::Response {
        let mut blobs = claimed.lock().unwrap();
        let etag = format!(r#""{}""#, crate::audit::new_uuid());
        if uri.query() == Some("comp=metadata") {
            let Some((old, pending)) = blobs.get_mut(&key) else {
                return StatusCode::NOT_FOUND.into_response();
            };
            if headers[IF_MATCH] != old.as_str() {
                return StatusCode::PRECONDITION_FAILED.into_response();
            }
            assert_eq!(headers[PENDING_HEADER], "true");
            *pending = true;
            old.clone_from(&etag);
            return (StatusCode::OK, [(ETAG, etag)]).into_response();
        }
        assert_eq!(headers[IF_NONE_MATCH], "*");
        assert_eq!(headers["x-ms-blob-type"], "BlockBlob");
        if blobs.contains_key(&key) {
            return StatusCode::PRECONDITION_FAILED.into_response();
        }
        blobs.insert(key, (etag.clone(), false));
        (StatusCode::CREATED, [(ETAG, etag)]).into_response()
    }

    /// A mock blob service and a factory for replicas sharing it.
    async fn blob_service(
        settle: Duration,
    ) -> (
        Claims,
        impl Fn() -> Arc<WriteLocks>,
        tokio::task::JoinHandle<()>,
    ) {
        let claimed = Claims::default();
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
                            let Some((etag, pending)) = blobs.get(&key) else {
                                return StatusCode::NOT_FOUND.into_response();
                            };
                            let mut response =
                                (StatusCode::OK, [(ETAG, etag.clone())]).into_response();
                            if *pending {
                                response
                                    .headers_mut()
                                    .insert(PENDING_HEADER, "true".parse().unwrap());
                            }
                            response
                        },
                    )
                    .delete(
                        |State(claimed): State<Claims>,
                         Path(key): Path<String>,
                         headers: HeaderMap| async move {
                            let mut blobs = claimed.lock().unwrap();
                            let Some((etag, _)) = blobs.get(&key) else {
                                return StatusCode::NOT_FOUND;
                            };
                            if headers[IF_MATCH] != etag.as_str() {
                                return StatusCode::PRECONDITION_FAILED;
                            }
                            blobs.remove(&key);
                            StatusCode::ACCEPTED
                        },
                    ),
            )
            .with_state(claimed.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let replica = move || {
            let http = crate::http::local_client().unwrap();
            Arc::new(WriteLocks {
                shared: Some(Shared {
                    base: format!("{base}/locks"),
                    identity: Arc::new(ManagedIdentityTokens::new_imds(
                        format!("{base}/token"),
                        "fixture".into(),
                        http.clone(),
                    )),
                    http,
                }),
                active: Mutex::default(),
                settle,
            })
        };
        (claimed, replica, server)
    }

    #[tokio::test]
    async fn replicas_exclude_each_other_and_keep_ambiguous_claims() {
        let (_, replica, server) = blob_service(SETTLE_AFTER_CANCEL).await;
        let (one, two) = (replica(), replica());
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
        assert!(
            one.acquire("https://example.vault.azure.net", "one")
                .await
                .is_err()
        );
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
        two.observe_certificate(vault, name, async { Ok(operation("completed")) })
            .await
            .unwrap();
        one.acquire(vault, name)
            .await
            .unwrap()
            .write(async { Ok(()) })
            .await
            .unwrap();
        server.abort();
    }

    /// Start a write and drop it while Key Vault is still answering, as a
    /// request time limit or a bulk deadline does.
    async fn cancel_in_flight(locks: &Arc<WriteLocks>, name: &str) {
        let guard = locks
            .acquire("https://example.vault.azure.net", name)
            .await
            .unwrap();
        let write = guard.write(std::future::pending::<Result<(), AzureError>>());
        assert!(
            tokio::time::timeout(Duration::from_millis(20), write)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_cancelled_write_releases_its_claim_after_the_settle_time() {
        let vault = "https://example.vault.azure.net";
        let locks = Arc::new(WriteLocks {
            settle: Duration::from_millis(200),
            ..WriteLocks::default()
        });
        cancel_in_flight(&locks, "db").await;
        // Held while Key Vault may still be applying the cancelled write.
        assert!(locks.acquire(vault, "db").await.is_err());
        tokio::time::sleep(Duration::from_millis(400)).await;
        locks
            .acquire(vault, "db")
            .await
            .unwrap()
            .write(async { Ok(()) })
            .await
            .unwrap();

        // An answer that leaves the outcome unknown still keeps the claim.
        let unknown: Result<(), _> = locks
            .acquire(vault, "db")
            .await
            .unwrap()
            .write(async { Err(AzureError::Network("reset".into())) })
            .await;
        assert!(unknown.is_err());
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(locks.acquire(vault, "db").await.is_err());
    }

    #[tokio::test]
    async fn a_cancelled_shared_write_releases_its_blob_after_the_settle_time() {
        let vault = "https://example.vault.azure.net";
        let (claimed, replica, server) = blob_service(Duration::from_millis(200)).await;
        let (one, two) = (replica(), replica());
        cancel_in_flight(&one, "db").await;
        assert!(two.acquire(vault, "db").await.is_err());
        assert_eq!(claimed.lock().unwrap().len(), 1);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(claimed.lock().unwrap().is_empty());
        two.acquire(vault, "db")
            .await
            .unwrap()
            .write(async { Ok(()) })
            .await
            .unwrap();
        server.abort();
    }
}
