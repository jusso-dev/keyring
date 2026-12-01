//! Serializes Keyring writers across the final metadata check and mutation.
//! A shared deployment claims an empty block blob atomically. An interrupted
//! write leaves its claim for reconciliation; expiring it could admit a stale writer.
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use crate::auth::assertion::ManagedIdentityTokens;
use crate::azure::AzureError;
use crate::secret::Secret;
use reqwest::header::{ETAG, IF_MATCH, IF_NONE_MATCH};

pub(crate) const UNAVAILABLE_CODE: &str = "WriteCoordinationUnavailable";
pub(crate) const UNAVAILABLE_MESSAGE: &str = "Keyring could not claim this item for writing. Try again. If it persists, ask an administrator to check the write coordinator.";

const RESOURCE: &str = "https://storage.azure.com/";

#[derive(Default)]
pub(crate) struct WriteLocks {
    active: Mutex<HashSet<String>>,
    shared: Option<Shared>,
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
    uncertain: bool,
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
        let canonical = format!("{}/{}", vault.trim_end_matches('/'), name).to_ascii_lowercase();
        use std::fmt::Write;
        let mut key = String::with_capacity(64);
        for byte in ring::digest::digest(&ring::digest::SHA256, canonical.as_bytes()).as_ref() {
            write!(key, "{byte:02x}").expect("writing to String");
        }
        if !self.active.lock().unwrap().insert(key.clone()) {
            return Err(unavailable());
        }
        let mut guard = WriteGuard {
            locks: self.clone(),
            key,
            remote: None,
            uncertain: false,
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
}

impl Claim {
    async fn release(self) {
        let result = request(&self.http, reqwest::Method::DELETE, &self.url, &self.token)
            .header(IF_MATCH, self.etag)
            .send()
            .await;
        if !result.is_ok_and(|r| r.status().is_success()) {
            tracing::error!("Could not release a shared write claim; reconciliation required");
        }
    }
}

impl WriteGuard {
    pub(crate) async fn write<T>(
        mut self,
        op: impl Future<Output = Result<T, AzureError>>,
    ) -> Result<T, AzureError> {
        self.uncertain = true;
        let result = op.await;
        self.uncertain = matches!(
            &result,
            Err(AzureError::Network(_)
                | AzureError::Unreadable
                | AzureError::Status {
                    status: 500..=599,
                    ..
                })
        );
        if !self.uncertain
            && let Some(claim) = self.remote.take()
        {
            claim.release().await;
        }
        result
    }
}

impl Drop for WriteGuard {
    fn drop(&mut self) {
        if self.uncertain {
            tracing::error!(
                "Vault write outcome unknown; reconcile the item before releasing its write claim"
            );
            // With shared storage, the durable claim alone blocks every
            // replica until an operator reconciles it.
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
    type Claims = Arc<Mutex<HashSet<String>>>;

    #[tokio::test]
    async fn replicas_exclude_each_other_and_keep_ambiguous_claims() {
        let claimed = Claims::default();
        let app =
            Router::new()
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
                        |State(claimed): State<Claims>,
                         Path(key): Path<String>,
                         headers: HeaderMap| async move {
                            assert_eq!(headers[IF_NONE_MATCH], "*");
                            assert_eq!(headers["x-ms-blob-type"], "BlockBlob");
                            if !claimed.lock().unwrap().insert(key) {
                                StatusCode::PRECONDITION_FAILED.into_response()
                            } else {
                                (StatusCode::CREATED, [(ETAG, "\"opaque\"")]).into_response()
                            }
                        },
                    )
                    .delete(
                        |State(claimed): State<Claims>,
                         Path(key): Path<String>,
                         headers: HeaderMap| async move {
                            assert_eq!(headers[IF_MATCH], "\"opaque\"");
                            assert!(claimed.lock().unwrap().remove(&key));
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
        let replica = || {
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
                ..Default::default()
            })
        };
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
        server.abort();
    }
}
