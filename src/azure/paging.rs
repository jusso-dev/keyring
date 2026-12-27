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

    pub(crate) async fn versions<T: DeserializeOwned>(
        &self,
        collection: &str,
        name: &str,
        created: impl Fn(&T) -> Option<i64>,
    ) -> Result<Vec<T>, AzureError> {
        let first = format!(
            "{}&maxresults={MAX_RESULTS}",
            self.url(&format!("/{collection}/{name}/versions"))
        );
        let mut items: Vec<T> = self.collect(first).await?;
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
    #[serde(default = "Vec::new")]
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
}
