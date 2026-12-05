//! Key Vault secrets REST API, called as the signed-in user.
//!
//! Secret values are only fetched by [`get_value`], and only when the
//! person asks. Nothing here logs or caches a value.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::Method;
use serde::{Deserialize, Serialize};

use crate::auth::session::Session;
use crate::azure::paging::{MAX_RESULTS, id_part};
use crate::azure::{AzureClient, AzureError, Resource};
use crate::secret::Secret;

pub const API_VERSION: &str = "7.5";

/// Unix seconds, as Key Vault sends them.
pub type Timestamp = i64;

pub fn now_ts() -> Timestamp {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as Timestamp)
        .unwrap_or_default()
}

/// How soon counts as "expiring soon".
pub const EXPIRING_SOON: Duration = Duration::from_secs(30 * 24 * 60 * 60);

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Attributes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, rename = "nbf", skip_serializing_if = "Option::is_none")]
    pub not_before: Option<Timestamp>,
    #[serde(default, rename = "exp", skip_serializing_if = "Option::is_none")]
    pub expires: Option<Timestamp>,
    #[serde(default, skip_serializing)]
    pub created: Option<Timestamp>,
    #[serde(default, skip_serializing)]
    pub updated: Option<Timestamp>,
    #[serde(default, skip_serializing)]
    pub recovery_level: Option<String>,
    #[serde(default, skip_serializing)]
    pub recoverable_days: Option<u32>,
}

/// Optimistic edit token covers everything the form can replace, including
/// changes made during the same second as the original metadata read.
pub(crate) fn edit_stamp(
    attrs: &Attributes,
    tags: &BTreeMap<String, String>,
    content_type: Option<&str>,
) -> String {
    use base64::Engine;
    let bytes = serde_json::to_vec(&(attrs.updated, attrs, tags, content_type))
        .expect("serializable metadata");
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(ring::digest::digest(&ring::digest::SHA256, &bytes))
}

/// Where a secret stands on its dates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiryState {
    None,
    Ok,
    Soon,
    Expired,
}

impl Attributes {
    pub fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(true)
    }

    pub fn expiry_state(&self, now: Timestamp) -> ExpiryState {
        match self.expires {
            None => ExpiryState::None,
            Some(exp) if exp <= now => ExpiryState::Expired,
            Some(exp) if exp - now <= EXPIRING_SOON.as_secs() as Timestamp => ExpiryState::Soon,
            Some(_) => ExpiryState::Ok,
        }
    }

    pub fn not_yet_valid(&self, now: Timestamp) -> bool {
        self.not_before.is_some_and(|nbf| nbf > now)
    }
}

/// Secret properties without the value, from list and version calls.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretItem {
    pub id: String,
    #[serde(default)]
    pub attributes: Attributes,
    #[serde(default)]
    pub tags: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub managed: Option<bool>,
}

impl SecretItem {
    /// Secret name from its ID, `https://<vault>/secrets/<name>[/<version>]`.
    pub fn name(&self) -> &str {
        id_part(&self.id, "secrets", 0)
    }

    pub fn version(&self) -> &str {
        id_part(&self.id, "secrets", 1)
    }

    pub fn tags(&self) -> &BTreeMap<String, String> {
        static EMPTY: BTreeMap<String, String> = BTreeMap::new();
        self.tags.as_ref().unwrap_or(&EMPTY)
    }
}

/// A secret with its value. Only built when the value was asked for.
pub struct SecretBundle {
    pub item: SecretItem,
    pub value: Secret,
}

impl std::fmt::Debug for SecretBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretBundle")
            .field("item", &self.item)
            .field("value", &"[redacted]")
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BundleWire {
    id: String,
    value: String,
    #[serde(default)]
    attributes: Attributes,
    #[serde(default)]
    tags: Option<BTreeMap<String, String>>,
    #[serde(default)]
    content_type: Option<String>,
    #[serde(default)]
    managed: Option<bool>,
}

impl From<BundleWire> for SecretBundle {
    fn from(w: BundleWire) -> Self {
        Self {
            value: Secret::new(w.value),
            item: SecretItem {
                id: w.id,
                attributes: w.attributes,
                tags: w.tags,
                content_type: w.content_type,
                managed: w.managed,
            },
        }
    }
}

/// A soft-deleted secret.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeletedSecretItem {
    pub id: String,
    #[serde(default)]
    pub recovery_id: Option<String>,
    #[serde(default)]
    pub deleted_date: Option<Timestamp>,
    #[serde(default)]
    pub scheduled_purge_date: Option<Timestamp>,
    #[serde(default)]
    pub attributes: Attributes,
    #[serde(default)]
    pub content_type: Option<String>,
}

impl DeletedSecretItem {
    pub fn name(&self) -> &str {
        id_part(&self.id, "secrets", 0)
    }
}

/// Versions are 32 hex characters.
pub fn is_valid_version(v: &str) -> bool {
    v.len() == 32 && v.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Talks to one vault's secrets endpoints.
pub struct SecretsApi<'a> {
    pub azure: &'a AzureClient,
    pub session: &'a Session,
    /// `https://<vault>.vault.azure.net`, no trailing slash.
    pub vault_url: String,
}

#[derive(Default)]
pub(crate) struct Browse {
    // Numeric bookmarks stay usable. Only upstream-issued links enter this map.
    starts: std::sync::Mutex<BTreeMap<usize, String>>,
    filtered: tokio::sync::Mutex<Option<(std::time::Instant, std::sync::Arc<Vec<SecretItem>>)>>,
}

impl Browse {
    pub(crate) fn expire_inventory(&self, now: std::time::Instant) {
        if let Ok(mut filtered) = self.filtered.try_lock() {
            filtered.take_if(|(at, _)| {
                now.saturating_duration_since(*at) >= crate::auth::session::LIST_TTL
            });
        }
    }
}

pub(crate) struct SecretPage {
    pub items: Vec<SecretItem>,
    pub page: usize,
    pub more: bool,
}

impl SecretsApi<'_> {
    pub(crate) async fn inventory(
        &self,
        vault: &str,
        continued: bool,
    ) -> Result<std::sync::Arc<Vec<SecretItem>>, AzureError> {
        let cache = self.session.secret_browse(vault);
        let mut filtered = cache.filtered.lock().await;
        // Opening or refreshing a filter observes external vault writes.
        // Only later pages can reuse the short-lived metadata snapshot.
        if continued
            && let Some((at, items)) = &*filtered
            && at.elapsed() < crate::auth::session::LIST_TTL
        {
            return Ok(items.clone());
        }
        *filtered = None;
        let items = std::sync::Arc::new(self.list().await?);
        // Large inventories are usable for this request without pinning
        // every tag in session memory until expiry.
        if items.len() <= 1000 {
            *filtered = Some((std::time::Instant::now(), items.clone()));
        }
        Ok(items)
    }

    pub(crate) async fn browse(
        &self,
        vault: &str,
        requested: usize,
        per_page: usize,
    ) -> Result<SecretPage, AzureError> {
        let cache = self.session.secret_browse(vault);
        let (mut page, mut url) = cache
            .starts
            .lock()
            .unwrap()
            .range(..=requested)
            .next_back()
            .map(|(p, u)| (*p, u.clone()))
            .unwrap_or_else(|| {
                (
                    1,
                    format!("{}&maxresults={MAX_RESULTS}", self.url("/secrets")),
                )
            });
        // A stale or manually entered page number must not turn one request into
        // an exhaustive scan. Resume from the nearest known checkpoint.
        let target = requested.min(page.saturating_add(1));
        let mut seen = std::collections::HashSet::new();
        loop {
            let mut items = Vec::new();
            let mut next = Some(url);
            for _ in 0..per_page.div_ceil(MAX_RESULTS as usize) {
                let Some(link) = next.take() else { break };
                if !seen.insert(link.clone()) {
                    return Err(AzureError::Unreadable);
                }
                let (rows, more) =
                    super::paging::read_page(self.azure, self.session, &self.vault_url, &link)
                        .await?;
                items.extend(rows);
                next = more;
            }
            if next.as_ref().is_some_and(|link| seen.contains(link)) {
                return Err(AzureError::Unreadable);
            }
            {
                let mut starts = cache.starts.lock().unwrap();
                match &next {
                    Some(link) => {
                        let changed = starts.get(&(page + 1)).is_some_and(|old| old != link);
                        if changed {
                            let _ = starts.split_off(&(page + 2));
                        }
                        if starts.len() >= 256 && !starts.contains_key(&(page + 1)) {
                            starts.pop_first();
                        }
                        starts.insert(page + 1, link.clone());
                    }
                    None => {
                        let _ = starts.split_off(&(page + 1));
                    }
                }
            }
            if page >= target || next.is_none() {
                items.sort_by(|a: &SecretItem, b: &SecretItem| {
                    super::paging::cmp_ascii_ci(a.name(), b.name())
                });
                return Ok(SecretPage {
                    items,
                    page,
                    more: next.is_some(),
                });
            }
            url = next.expect("checked continuation");
            page += 1;
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}?api-version={API_VERSION}", self.vault_url)
    }

    async fn collect<T: serde::de::DeserializeOwned>(
        &self,
        first: String,
    ) -> Result<Vec<T>, AzureError> {
        crate::azure::paging::collect(self.azure, self.session, &self.vault_url, first).await
    }

    /// Properties of every secret, never values.
    pub async fn list(&self) -> Result<Vec<SecretItem>, AzureError> {
        let first = format!("{}&maxresults={MAX_RESULTS}", self.url("/secrets"));
        let mut items: Vec<SecretItem> = self.collect(first).await?;
        items.sort_by(|a, b| super::paging::cmp_ascii_ci(a.name(), b.name()));
        Ok(items)
    }

    /// Properties of every version of one secret, newest first.
    pub async fn versions(&self, name: &str) -> Result<Vec<SecretItem>, AzureError> {
        let first = format!(
            "{}&maxresults={MAX_RESULTS}",
            self.url(&format!("/secrets/{name}/versions"))
        );
        let mut items: Vec<SecretItem> = self.collect(first).await?;
        items.sort_by_key(|s| std::cmp::Reverse(s.attributes.created));
        Ok(items)
    }

    /// Properties of the current version, without the value. Uses the
    /// versions list, which never carries values, so opening a secret's
    /// page doesn't read its value.
    pub async fn properties(&self, name: &str) -> Result<SecretItem, AzureError> {
        let versions = self.versions(name).await?;
        // Key Vault's current version is the most recently created one.
        versions.into_iter().next().ok_or(AzureError::Status {
            status: 404,
            code: Some("SecretNotFound".into()),
            message: None,
        })
    }

    /// Read a secret's value. `version` of `None` means the current one.
    pub async fn get_value(
        &self,
        name: &str,
        version: Option<&str>,
    ) -> Result<SecretBundle, AzureError> {
        let path = match version {
            Some(v) => format!("/secrets/{name}/{v}"),
            None => format!("/secrets/{name}"),
        };
        let wire: BundleWire = self
            .azure
            .get_json(self.session, Resource::KeyVault, &self.url(&path))
            .await?;
        Ok(wire.into())
    }

    /// Set a value, which creates a new version.
    pub async fn set(&self, name: &str, body: &SetSecret) -> Result<SecretItem, AzureError> {
        let wire: BundleWire = self
            .azure
            .send_json(
                self.session,
                Resource::KeyVault,
                Method::PUT,
                &self.url(&format!("/secrets/{name}")),
                body,
            )
            .await?;
        Ok(SecretBundle::from(wire).item)
    }

    /// Change properties of one version without touching its value.
    pub async fn update(
        &self,
        name: &str,
        version: &str,
        body: &UpdateSecret,
    ) -> Result<SecretItem, AzureError> {
        let wire: SecretItem = self
            .azure
            .send_json(
                self.session,
                Resource::KeyVault,
                Method::PATCH,
                &self.url(&format!("/secrets/{name}/{version}")),
                body,
            )
            .await?;
        Ok(wire)
    }

    pub async fn delete(&self, name: &str) -> Result<(), AzureError> {
        self.azure
            .send(
                self.session,
                Resource::KeyVault,
                Method::DELETE,
                &self.url(&format!("/secrets/{name}")),
                None,
            )
            .await
            .map(|_| ())
    }

    pub async fn list_deleted(&self) -> Result<Vec<DeletedSecretItem>, AzureError> {
        let first = format!("{}&maxresults={MAX_RESULTS}", self.url("/deletedsecrets"));
        let mut items: Vec<DeletedSecretItem> = self.collect(first).await?;
        items.sort_by(|a, b| super::paging::cmp_ascii_ci(a.name(), b.name()));
        Ok(items)
    }

    pub async fn get_deleted(&self, name: &str) -> Result<DeletedSecretItem, AzureError> {
        self.azure
            .get_json(
                self.session,
                Resource::KeyVault,
                &self.url(&format!("/deletedsecrets/{name}")),
            )
            .await
    }

    pub async fn recover(&self, name: &str) -> Result<(), AzureError> {
        self.azure
            .send(
                self.session,
                Resource::KeyVault,
                Method::POST,
                &self.url(&format!("/deletedsecrets/{name}/recover")),
                None,
            )
            .await
            .map(|_| ())
    }

    pub async fn purge(&self, name: &str) -> Result<(), AzureError> {
        self.azure
            .send(
                self.session,
                Resource::KeyVault,
                Method::DELETE,
                &self.url(&format!("/deletedsecrets/{name}")),
                None,
            )
            .await
            .map(|_| ())
    }
}

/// Body for setting a value.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetSecret {
    /// Serialised from `Secret` without printing it anywhere else.
    #[serde(serialize_with = "expose_secret")]
    pub value: Secret,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub attributes: Attributes,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<BTreeMap<String, String>>,
}

impl std::fmt::Debug for SetSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SetSecret")
            .field("value", &"[redacted]")
            .field("content_type", &self.content_type)
            .field("attributes", &self.attributes)
            .field("tags", &self.tags)
            .finish()
    }
}

fn expose_secret<S: serde::Serializer>(v: &Secret, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(v.expose())
}

/// One date in a PATCH. Key Vault merges attributes, so leaving a field
/// out keeps it. It also keeps the date when sent `null` (checked on a real
/// vault, API versions 7.0 to 7.6), so a date can't be removed from a
/// version, only from a new one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DateChange {
    #[default]
    Keep,
    Set(Timestamp),
}

impl DateChange {
    fn is_keep(&self) -> bool {
        *self == Self::Keep
    }

    /// Compare what the form says with what's there now. An unchanged
    /// calendar day is kept as it is, so editing tags doesn't move an
    /// expiry from 10:00 to the end of the day. `None` when the form
    /// removes a date, which Key Vault can't do on an existing version.
    pub fn between(current: Option<Timestamp>, wanted: Option<Timestamp>) -> Option<Self> {
        match (current, wanted) {
            (None, None) => Some(Self::Keep),
            (Some(_), None) => None,
            (Some(c), Some(w)) if c.div_euclid(86_400) == w.div_euclid(86_400) => Some(Self::Keep),
            (_, Some(w)) => Some(Self::Set(w)),
        }
    }
}

impl Serialize for DateChange {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Set(t) => s.serialize_i64(*t),
            Self::Keep => s.serialize_none(),
        }
    }
}

/// Attributes for a PATCH. Only what changes is sent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct UpdateAttributes {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(rename = "nbf", skip_serializing_if = "DateChange::is_keep")]
    pub not_before: DateChange,
    #[serde(rename = "exp", skip_serializing_if = "DateChange::is_keep")]
    pub expires: DateChange,
}

/// Body for changing properties only. No value field, so it can't create
/// a new version.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateSecret {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub attributes: UpdateAttributes,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<BTreeMap<String, String>>,
}

/// Body for changing attributes and tags of a secret, key or certificate
/// version, as the bulk change sends it. Only what changes is sent; tags,
/// when sent, replace the version's tags as a whole.
#[derive(Debug, Default, Serialize)]
pub struct UpdateProperties {
    pub attributes: UpdateAttributes,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<BTreeMap<String, String>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_versions_from_ids() {
        let item: SecretItem = serde_json::from_value(serde_json::json!({
            "id": "https://kv.vault.azure.net/secrets/db-password/0123456789abcdef0123456789abcdef",
            "attributes": {"enabled": true, "created": 1, "updated": 2}
        }))
        .unwrap();
        assert_eq!(item.name(), "db-password");
        assert_eq!(item.version(), "0123456789abcdef0123456789abcdef");
        let bare: SecretItem = serde_json::from_value(
            serde_json::json!({"id": "https://kv.vault.azure.net/secrets/x"}),
        )
        .unwrap();
        assert_eq!(bare.name(), "x");
        assert_eq!(bare.version(), "");
        assert!(bare.attributes.is_enabled());
        assert!(bare.tags().is_empty());
    }

    #[test]
    fn expiry_states() {
        let now = 1_000_000_000;
        let a = |exp: Option<i64>| Attributes {
            expires: exp,
            ..Attributes::default()
        };
        assert_eq!(a(None).expiry_state(now), ExpiryState::None);
        assert_eq!(a(Some(now - 1)).expiry_state(now), ExpiryState::Expired);
        assert_eq!(a(Some(now + 86_400)).expiry_state(now), ExpiryState::Soon);
        assert_eq!(
            a(Some(now + 90 * 86_400)).expiry_state(now),
            ExpiryState::Ok
        );
    }

    #[test]
    fn version_rules() {
        assert!(is_valid_version("0123456789abcdef0123456789ABCDEF"));
        assert!(!is_valid_version("../../secrets"));
        assert!(!is_valid_version("0123"));
    }

    #[test]
    fn set_body_has_value_and_debug_hides_it() {
        let body = SetSecret {
            value: Secret::new("hunter2"),
            content_type: Some("text/plain".into()),
            attributes: Attributes {
                enabled: Some(true),
                expires: Some(5),
                created: Some(9),
                ..Attributes::default()
            },
            tags: None,
        };
        let json = serde_json::to_value(&body).unwrap();
        assert_eq!(json["value"], "hunter2");
        assert_eq!(json["attributes"]["exp"], 5);
        assert!(
            json["attributes"].get("created").is_none(),
            "read-only fields aren't sent"
        );
        assert!(!format!("{body:?}").contains("hunter2"));
    }

    #[test]
    fn date_changes() {
        let day = 86_400;
        let midnight = 20_833 * day;
        let t = midnight + 10 * 3600; // 10:00
        assert_eq!(
            DateChange::between(Some(t), Some(midnight + day - 1)),
            Some(DateChange::Keep),
            "same day kept"
        );
        assert_eq!(DateChange::between(Some(t), None), None, "can't remove");
        assert_eq!(DateChange::between(None, None), Some(DateChange::Keep));
        assert_eq!(
            DateChange::between(Some(t), Some(t + 2 * day)),
            Some(DateChange::Set(t + 2 * day))
        );
        let a = UpdateAttributes {
            enabled: Some(true),
            not_before: DateChange::Keep,
            expires: DateChange::Set(t),
        };
        let j = serde_json::to_value(&a).unwrap();
        assert!(j.get("nbf").is_none(), "kept fields are left out");
        assert_eq!(j["exp"], t);
    }

    #[test]
    fn update_body_never_carries_a_value() {
        let body = UpdateSecret {
            content_type: None,
            attributes: UpdateAttributes {
                enabled: Some(false),
                ..UpdateAttributes::default()
            },
            tags: Some(BTreeMap::from([("env".into(), "prod".into())])),
        };
        let json = serde_json::to_value(&body).unwrap();
        assert!(json.get("value").is_none());
        assert_eq!(json["attributes"]["enabled"], false);
    }

    #[test]
    fn bundle_debug_hides_value() {
        let b = SecretBundle::from(BundleWire {
            id: "https://kv/secrets/a/1".into(),
            value: "hunter2".into(),
            attributes: Attributes::default(),
            tags: None,
            content_type: None,
            managed: None,
        });
        assert!(!format!("{b:?}").contains("hunter2"));
    }
}
