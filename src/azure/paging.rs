//! Following Key Vault's `nextLink` paging, shared by secrets,
//! certificates and keys.

use std::collections::BTreeMap;

use reqwest::Method;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};

use crate::auth::session::Session;
use crate::azure::client::acknowledged;
use crate::azure::{AzureClient, AzureError, Resource};

/// Key Vault data-plane REST API version shared by secrets, certificates and keys.
pub const API_VERSION: &str = "7.5";

/// Shared empty tag map returned by `tags()` accessors when Azure omits `tags`.
pub(crate) static EMPTY_TAGS: BTreeMap<String, String> = BTreeMap::new();

/// Follow at most this many pages (25,000 items).
pub const MAX_PAGES: usize = 1000;

/// Page size for list calls. 25 is Key Vault's maximum.
pub const MAX_RESULTS: u32 = 25;

/// Shared Key Vault data-plane request helper used by `SecretsApi`, `CertsApi`
/// and `KeysApi`.
pub(crate) struct VaultClient<'a> {
    pub(crate) azure: &'a AzureClient,
    pub(crate) session: &'a Session,
    pub(crate) vault_url: &'a str,
}

impl VaultClient<'_> {
    pub(crate) fn url(&self, path: &str) -> String {
        format!("{}{path}?api-version={API_VERSION}", self.vault_url)
    }

    pub(crate) async fn collect<T: DeserializeOwned>(
        &self,
        first: String,
    ) -> Result<Vec<T>, AzureError> {
        collect(self.azure, self.session, self.vault_url, first).await
    }

    pub(crate) async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, AzureError> {
        self.azure
            .get_json(self.session, Resource::KeyVault, &self.url(path))
            .await
    }

    pub(crate) async fn send<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T, AzureError> {
        self.azure
            .send_json(
                self.session,
                Resource::KeyVault,
                method,
                &self.url(path),
                body,
            )
            .await
    }

    /// Make a change whose answer isn't needed, but is checked to be Key
    /// Vault's: the item, or for a purge nothing (`may_be_empty`).
    async fn call(&self, method: Method, path: &str, may_be_empty: bool) -> Result<(), AzureError> {
        let url = self.url(path);
        let body = self
            .azure
            .send(self.session, Resource::KeyVault, method.clone(), &url, None)
            .await?;
        acknowledged(Resource::KeyVault, &method, &url, &body, may_be_empty)
    }

    pub(crate) async fn list_sorted<T: DeserializeOwned>(
        &self,
        path: &str,
        name: impl Fn(&T) -> &str,
    ) -> Result<Vec<T>, AzureError> {
        let mut items: Vec<T> = self.list_all(path).await?;
        items.sort_by(|a, b| cmp_ascii_ci(name(a), name(b)));
        Ok(items)
    }

    /// Every page of a list, in Key Vault's order.
    pub(crate) async fn list_all<T: DeserializeOwned>(
        &self,
        path: &str,
    ) -> Result<Vec<T>, AzureError> {
        self.collect(format!("{}&maxresults={MAX_RESULTS}", self.url(path)))
            .await
    }

    /// Verify that a Key Vault item URL returned by a single-item, write, or
    /// versions call belongs to this vault, collection, name
    /// (case-insensitively) and, when requested, exact version
    /// (case-insensitively), with an anchored path and no query/fragment.
    /// Prevents a lying or misrouted upstream from substituting another
    /// vault's or item's value.
    pub(crate) fn check_item_id(
        &self,
        id: &str,
        collection: &str,
        expected_name: &str,
        expected_version: Option<&str>,
    ) -> Result<(), AzureError> {
        let ok = vault_item_parts(self.vault_url, id).is_some_and(|(coll, name, ver)| {
            coll == collection
                && name.eq_ignore_ascii_case(expected_name)
                && expected_version
                    .is_none_or(|want| ver.is_some_and(|got| got.eq_ignore_ascii_case(want)))
        });
        if ok {
            Ok(())
        } else {
            tracing::warn!(
                collection,
                "Key Vault response ID did not match the requested vault, item, or version"
            );
            Err(AzureError::Unreadable)
        }
    }

    /// Verify that a Key Vault item URL returned by a list call belongs to
    /// this vault and collection with an anchored path and no query/fragment.
    pub(crate) fn check_list_id(&self, id: &str, collection: &str) -> Result<(), AzureError> {
        if vault_item_parts(self.vault_url, id).is_some_and(|(coll, _, _)| coll == collection) {
            Ok(())
        } else {
            tracing::warn!(
                collection,
                "Key Vault list item ID did not match the requested vault or collection"
            );
            Err(AzureError::Unreadable)
        }
    }

    pub(crate) async fn versions<T: DeserializeOwned>(
        &self,
        collection: &str,
        name: &str,
        id: impl Fn(&T) -> &str,
        created: impl Fn(&T) -> Option<i64>,
    ) -> Result<Vec<T>, AzureError> {
        let first = format!(
            "{}&maxresults={MAX_RESULTS}",
            self.url(&format!("/{collection}/{name}/versions"))
        );
        let mut items: Vec<T> = self.collect(first).await?;
        for item in &items {
            self.check_item_id(id(item), collection, name, None)?;
        }
        items.sort_by_key(|item| std::cmp::Reverse(created(item)));
        Ok(items)
    }

    pub(crate) async fn delete(&self, collection: &str, name: &str) -> Result<(), AzureError> {
        self.call(Method::DELETE, &format!("/{collection}/{name}"), false)
            .await
    }

    pub(crate) async fn recover(&self, collection: &str, name: &str) -> Result<(), AzureError> {
        let path = format!("/deleted{collection}/{name}/recover");
        self.call(Method::POST, &path, false).await
    }

    pub(crate) async fn purge(&self, collection: &str, name: &str) -> Result<(), AzureError> {
        let path = format!("/deleted{collection}/{name}");
        self.call(Method::DELETE, &path, true).await
    }
}

/// Part `idx` of an object ID after `/<collection>/`: 0 is the name, 1 the
/// version. Empty when the ID doesn't have that part.
///
/// `https://kv.vault.azure.net/secrets/db/abc` gives `db` for 0 and `abc`
/// for 1, with `collection` set to `secrets`.
pub fn id_part<'a>(id: &'a str, collection: &str, idx: usize) -> &'a str {
    let bytes = id.as_bytes();
    let needle = collection.as_bytes();
    let nlen = needle.len();
    let mut pos = 0;
    while let Some(slash) = bytes[pos..].iter().position(|&b| b == b'/') {
        let start = pos + slash + 1;
        let end = start + nlen;
        if end < bytes.len() && &bytes[start..end] == needle && bytes[end] == b'/' {
            return id[end + 1..].split('/').nth(idx).unwrap_or_default();
        }
        pos = start;
    }
    ""
}

/// The ID of a secret, certificate or key, as Key Vault writes it. One that
/// names nothing makes the whole answer unreadable: a list with a row for it
/// would have a link to nowhere.
pub(crate) fn object_id<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let id = String::deserialize(d)?;
    let names = |collection| !id_part(&id, collection, 0).is_empty();
    if ["secrets", "certificates", "keys"].into_iter().any(names) {
        Ok(id)
    } else {
        Err(serde::de::Error::custom("not the ID of an item"))
    }
}

/// Zero-allocation ASCII case-insensitive ordering for sorting names/vaults.
pub(crate) fn cmp_ascii_ci(a: &str, b: &str) -> std::cmp::Ordering {
    a.bytes()
        .map(|x| x.to_ascii_lowercase())
        .cmp(b.bytes().map(|x| x.to_ascii_lowercase()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page<T> {
    value: Vec<T>,
    #[serde(default)]
    next_link: Option<String>,
}

/// True when `link` points at the same vault as `vault_url`: same scheme,
/// host (any case) and port (`:443` written or not), and a path under the
/// vault's. Uses WHATWG `url::Url` (the same parser `reqwest` uses) and
/// rejects backslashes, ASCII control chars, userinfo, and dot segments so
/// `link` cannot traverse out of `vault_url`'s path.
pub fn same_vault(vault_url: &str, link: &str) -> bool {
    if link.contains('\\') || link.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    let (Ok(base_u), Ok(link_u)) = (url::Url::parse(vault_url), url::Url::parse(link)) else {
        return false;
    };
    if !base_u.username().is_empty()
        || base_u.password().is_some()
        || !link_u.username().is_empty()
        || link_u.password().is_some()
        || !matches!(base_u.scheme(), "http" | "https")
        || base_u.origin() != link_u.origin()
    {
        return false;
    }
    // Check raw path before URL normalization too, so `..` / `%2e` segments
    // in the raw link are refused rather than silently normalized.
    if let Some((_, after_scheme)) = link.split_once("://") {
        let raw_path = after_scheme
            .find(['/', '?', '#'])
            .map(|i| &after_scheme[i..])
            .unwrap_or_default()
            .split(['?', '#'])
            .next()
            .unwrap_or_default();
        if raw_path.split('/').any(|seg| seg == "." || seg == "..")
            || raw_path
                .as_bytes()
                .windows(3)
                .any(|w| w[0] == b'%' && w[1] == b'2' && (w[2] == b'e' || w[2] == b'E'))
        {
            return false;
        }
    }
    let base = base_u.path().trim_end_matches('/');
    let path = link_u.path();
    path.starts_with(base) && path.as_bytes().get(base.len()) == Some(&b'/')
}

/// Split an anchored Key Vault item URL on `vault_url` into
/// `(collection, name, version)`.
///
/// Refuses query strings, fragments, empty segments, extra path segments,
/// traversal, or any URL outside `vault_url`.
pub(crate) fn vault_item_parts<'a>(
    vault_url: &str,
    id: &'a str,
) -> Option<(&'a str, &'a str, Option<&'a str>)> {
    if id.contains(['?', '#']) || !same_vault(vault_url, id) {
        return None;
    }
    let (_, after) = id.split_once("://")?;
    let path = &after[after.find('/')?..];
    let base = vault_url
        .split_once("://")
        .and_then(|(_, a)| a.find('/').map(|i| a[i..].trim_end_matches('/')))
        .unwrap_or_default();
    let rest = path.strip_prefix(base)?.strip_prefix('/')?;
    let mut parts = rest.split('/');
    let collection = parts.next().filter(|s| !s.is_empty())?;
    let name = parts.next().filter(|s| !s.is_empty())?;
    let version = match parts.next() {
        Some(v) if !v.is_empty() => Some(v),
        Some(_) => return None,
        None => None,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((collection, name, version))
}

/// GET `first`, then follow `nextLink`s on the same vault. Rejects any cycle
/// across pages immediately so a hostile or broken `nextLink` loop never burns
/// up to [`MAX_PAGES`] requests.
pub async fn collect<T: DeserializeOwned>(
    azure: &AzureClient,
    session: &Session,
    vault_url: &str,
    first: String,
) -> Result<Vec<T>, AzureError> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut url = first;
    for _ in 0..MAX_PAGES {
        if !seen.insert(url.clone()) {
            return Err(AzureError::Unreadable);
        }
        let (items, next) = read_page(azure, session, vault_url, &url).await?;
        out.extend(items);
        match next {
            Some(link) => url = link,
            None => return Ok(out),
        }
    }
    tracing::warn!(pages = MAX_PAGES, "Key Vault inventory is incomplete");
    Err(AzureError::Unreadable)
}

pub(super) async fn read_page<T: DeserializeOwned>(
    azure: &AzureClient,
    session: &Session,
    vault_url: &str,
    url: &str,
) -> Result<(Vec<T>, Option<String>), AzureError> {
    if !same_vault(vault_url, url) {
        return Err(AzureError::Unreadable);
    }
    let page: Page<T> = azure.get_json(session, Resource::KeyVault, url).await?;
    let next = page.next_link.filter(|l| !l.is_empty());
    if next
        .as_ref()
        .is_some_and(|l| !same_vault(vault_url, l) || l == url || l.len() > 8192)
    {
        return Err(AzureError::Unreadable);
    }
    Ok((page.value, next))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_list_is_not_an_empty_list() {
        let decode = serde_json::from_str::<Page<String>>;
        assert!(decode("{}").is_err());
        assert!(decode(r#"{"value":[]}"#).unwrap().value.is_empty());
    }

    #[test]
    fn real_key_vault_next_links_are_followed() {
        let v = "https://kv-prod.vault.azure.net";
        assert!(same_vault(
            v,
            "https://kv-prod.vault.azure.net:443/secrets?api-version=7.5&$skiptoken=abc"
        ));
        assert!(same_vault(v, "https://kv-prod.vault.azure.net/secrets?x=1"));
        assert!(same_vault(
            "https://KV-Prod.vault.azure.net",
            "https://kv-prod.vault.azure.net:443/keys/a/versions?x"
        ));
        assert!(same_vault(
            "http://127.0.0.1:5000/kv-test",
            "http://127.0.0.1:5000/kv-test/secrets?x"
        ));
        // Percent-encoding that isn't a dot is ordinary.
        assert!(same_vault(
            v,
            "https://kv-prod.vault.azure.net/secrets/a%20b"
        ));
        assert!(same_vault(
            v,
            "https://kv-prod.vault.azure.net/secrets/a%2Fb"
        ));
    }

    #[test]
    fn other_places_are_refused() {
        let v = "https://kv-prod.vault.azure.net";
        for bad in [
            "https://evil.example/secrets",
            "https://kv-prod.vault.azure.net.evil.example/secrets",
            "https://kv-prod.vault.azure.net:8443/secrets",
            "http://kv-prod.vault.azure.net/secrets",
            "https://kv-prod.vault.azure.net@evil.example/secrets",
            "https://kv-other.vault.azure.net/secrets",
            "/secrets",
            "",
            // What a URL parser would quietly tidy away.
            "https://kv-prod.vault.azure.net/sec\nrets",
            "https://kv-prod.vault.azure.net/secrets\u{7f}",
            "https://kv-prod.vault.azure.net\\secrets",
            "https://kv-prod.vault.azure.net/keys/../secrets",
            "https://kv-prod.vault.azure.net/./secrets",
            "https://kv-prod.vault.azure.net/keys/%2e%2e/secrets",
            "https://kv-prod.vault.azure.net/keys/.%2E/secrets",
        ] {
            assert!(!same_vault(v, bad), "{bad}");
        }
        assert!(!same_vault(
            "http://127.0.0.1:5000/kv-test",
            "http://127.0.0.1:5000/kv-other/secrets"
        ));
    }

    fn test_client_and_session() -> (AzureClient, std::sync::Arc<Session>) {
        let cfg = crate::config::Config::from_lookup(|k| match k {
            "ENTRA_TENANT_ID" => Some("11111111-1111-4111-8111-111111111111".into()),
            "ENTRA_CLIENT_ID" => Some("22222222-2222-4222-8222-222222222222".into()),
            "ENTRA_CLIENT_SECRET" => Some("test-client-secret".into()),
            "APP_BASE_URL" => Some("http://127.0.0.1:3000".into()),
            "SESSION_SECRET" => Some("Test_Session_Secret_AbCdEfGhIjKlMnOpQrStUvWxYz01".into()),
            _ => None,
        })
        .unwrap();
        let http = crate::http::client(false).unwrap();
        let cred = crate::auth::assertion::Credential::new(&cfg).unwrap();
        let broker = std::sync::Arc::new(crate::azure::token::TokenBroker::new(
            &cfg,
            http.clone(),
            cred,
        ));
        let azure = AzureClient::new(http, broker);
        let store = crate::auth::session::SessionStore::new(&cfg.session_secret);
        let (_, session) = store.create_session(
            crate::auth::session::User {
                name: "Test".into(),
                username: Some("test@example.com".into()),
                subject: crate::auth::session::UserId::from_sub("sub-1"),
            },
            crate::auth::session::UserTokens {
                access_token: crate::secret::Secret::new("user-token"),
                expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(600),
                refresh_token: None,
            },
        );
        (azure, session)
    }

    #[test]
    fn check_item_id_requires_same_vault_name_and_version() {
        let (azure, session) = test_client_and_session();
        let client = VaultClient {
            azure: &azure,
            session: &session,
            vault_url: "https://kv-prod.vault.azure.net",
        };
        let v1 = "11111111111111111111111111111111";
        let v2 = "22222222222222222222222222222222";
        assert!(
            client
                .check_item_id(
                    &format!("https://kv-prod.vault.azure.net/secrets/DB-Pass/{v1}"),
                    "secrets",
                    "db-pass",
                    Some(v1),
                )
                .is_ok()
        );
        assert!(
            client
                .check_list_id("https://kv-prod.vault.azure.net/secrets/db-pass", "secrets")
                .is_ok()
        );
        for bad in [
            format!("https://kv-other.vault.azure.net/secrets/db-pass/{v1}"),
            format!("https://kv-prod.vault.azure.net/secrets/other/{v1}"),
            format!("https://kv-prod.vault.azure.net/keys/db-pass/{v1}"),
            format!("https://kv-prod.vault.azure.net/secrets/db-pass/{v2}"),
            "https://kv-prod.vault.azure.net/secrets/db-pass".to_owned(),
            // Unanchored query, prefix, or extra segment bypass attempts.
            format!("https://kv-prod.vault.azure.net/keys/other?x=/secrets/db-pass/{v1}"),
            format!("https://kv-prod.vault.azure.net/other/secrets/db-pass/{v1}"),
            format!("https://kv-prod.vault.azure.net/secrets/db-pass/{v1}/extra"),
            format!("https://kv-prod.vault.azure.net/secrets/db-pass/{v1}?api-version=7.5"),
            format!("https://kv-prod.vault.azure.net/secrets/db-pass/{v1}#frag"),
            "https://kv-prod.vault.azure.net/secrets/db-pass/".to_owned(),
        ] {
            assert_eq!(
                client.check_item_id(&bad, "secrets", "db-pass", Some(v1)),
                Err(AzureError::Unreadable),
                "{bad}"
            );
        }
        for bad_list in [
            "https://kv-other.vault.azure.net/secrets/db-pass",
            "https://kv-prod.vault.azure.net/keys/db-pass",
            "https://kv-prod.vault.azure.net/other/secrets/db-pass",
            "https://kv-prod.vault.azure.net/secrets/db-pass?x=1",
        ] {
            assert_eq!(
                client.check_list_id(bad_list, "secrets"),
                Err(AzureError::Unreadable),
                "{bad_list}"
            );
        }
    }

    #[tokio::test]
    async fn lying_key_vault_wrong_id_is_rejected_across_apis() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn serve_json(
            make_body: impl FnOnce(std::net::SocketAddr) -> String,
        ) -> (String, tokio::task::JoinHandle<()>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let body = make_body(addr);
            let handle = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut req = [0u8; 2048];
                let _ = sock.read(&mut req).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
            (format!("http://{addr}/kv-prod"), handle)
        }

        let (azure, session) = test_client_and_session();
        session.azure_tokens.seed_token_for_tests(
            Resource::KeyVault,
            crate::azure::token::AccessToken::new(
                "tok",
                std::time::SystemTime::now() + std::time::Duration::from_secs(600),
            ),
        );
        let v1 = "11111111111111111111111111111111";
        let v2 = "22222222222222222222222222222222";

        // Positive control: matching vault, collection, name, and version succeeds.
        let (vault_url, h) = serve_json(|addr| {
            serde_json::json!({
                "id": format!("http://{addr}/kv-prod/secrets/prod-db/{v1}"),
                "value": "RIGHT-VALUE",
                "attributes": {"enabled": true}
            })
            .to_string()
        })
        .await;
        let ok_api = crate::azure::secrets::SecretsApi {
            azure: &azure,
            session: &session,
            vault_url,
        };
        let bundle = ok_api.get_value("prod-db", Some(v1)).await.unwrap();
        assert_eq!(bundle.value.expose(), "RIGHT-VALUE");
        h.abort();

        // Secret value from wrong vault, wrong name, wrong version, or unanchored path.
        for bad_path in [
            format!("/kv-other/secrets/prod-db/{v1}"),
            format!("/kv-prod/secrets/other-db/{v1}"),
            format!("/kv-prod/secrets/prod-db/{v2}"),
            format!("/kv-prod/keys/other?x=/secrets/prod-db/{v1}"),
            format!("/kv-prod/other/secrets/prod-db/{v1}"),
            format!("/kv-prod/secrets/prod-db/{v1}/extra"),
        ] {
            let (vault_url, h) = serve_json(|addr| {
                serde_json::json!({
                    "id": format!("http://{addr}{bad_path}"),
                    "value": "WRONG-VALUE",
                    "attributes": {"enabled": true}
                })
                .to_string()
            })
            .await;
            let api = crate::azure::secrets::SecretsApi {
                azure: &azure,
                session: &session,
                vault_url,
            };
            assert_eq!(
                api.get_value("prod-db", Some(v1)).await.unwrap_err(),
                AzureError::Unreadable
            );
            h.abort();
        }

        // Secret list containing an item from another vault is rejected.
        let (vault_url, h) = serve_json(|addr| {
            serde_json::json!({
                "value": [{
                    "id": format!("http://{addr}/kv-other/secrets/prod-db"),
                    "attributes": {"enabled": true}
                }]
            })
            .to_string()
        })
        .await;
        let list_api = crate::azure::secrets::SecretsApi {
            azure: &azure,
            session: &session,
            vault_url,
        };
        assert_eq!(list_api.list().await.unwrap_err(), AzureError::Unreadable);
        h.abort();

        // Certificate bundle from another certificate name.
        let (vault_url, h) = serve_json(|addr| {
            serde_json::json!({
                "id": format!("http://{addr}/kv-prod/certificates/other-cert/{v1}"),
                "attributes": {"enabled": true}
            })
            .to_string()
        })
        .await;
        let certs = crate::azure::certs::CertsApi {
            azure: &azure,
            session: &session,
            vault_url,
        };
        assert_eq!(
            certs.get_cert("prod-cert", None).await.unwrap_err(),
            AzureError::Unreadable
        );
        h.abort();

        // Key bundle from another key name.
        let (vault_url, h) = serve_json(|addr| {
            serde_json::json!({
                "key": {"kid": format!("http://{addr}/kv-prod/keys/other-key/{v1}"), "kty": "RSA"},
                "attributes": {"enabled": true}
            })
            .to_string()
        })
        .await;
        let keys = crate::azure::keys::KeysApi {
            azure: &azure,
            session: &session,
            vault_url,
        };
        assert_eq!(
            keys.get("prod-key", None).await.unwrap_err(),
            AzureError::Unreadable
        );
        h.abort();

        // Soft-deleted secret: wrong name, and cross-field split attack.
        for make_bad in [
            Box::new(|addr: std::net::SocketAddr| {
                serde_json::json!({
                    "id": format!("http://{addr}/kv-prod/secrets/other-deleted"),
                    "attributes": {"enabled": true}
                })
                .to_string()
            }) as Box<dyn FnOnce(std::net::SocketAddr) -> String>,
            Box::new(|addr: std::net::SocketAddr| {
                serde_json::json!({
                    "id": format!("http://{addr}/kv-other/secrets/prod-deleted"),
                    "recoveryId": format!("http://{addr}/kv-prod/deletedsecrets/other"),
                    "attributes": {"enabled": true}
                })
                .to_string()
            }),
        ] {
            let (vault_url, h) = serve_json(make_bad).await;
            let sd =
                crate::azure::soft_delete::SoftDelete::new(&azure, &session, &vault_url, "secrets");
            assert_eq!(
                sd.get("prod-deleted").await.unwrap_err(),
                AzureError::Unreadable
            );
            h.abort();
        }
    }
}
