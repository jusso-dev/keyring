//! Key Vault secrets REST API, called as the signed-in user.
//!
//! Secret values are only fetched by [`SecretsApi::get_value`], and only when the
//! person asks. Nothing here logs or caches a value.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use reqwest::Method;
use serde::{Deserialize, Serialize};

use crate::auth::session::Session;
use crate::azure::paging::{EMPTY_TAGS, MAX_RESULTS, VaultClient, id_part, object_id};
use crate::azure::soft_delete::SoftDelete;
use crate::azure::{AzureClient, AzureError, Resource};
use crate::secret::Secret;

pub use crate::azure::paging::API_VERSION;

/// Unix seconds, as Key Vault sends them.
pub type Timestamp = i64;

pub fn now_ts() -> Timestamp {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as Timestamp)
        .unwrap_or_default()
}

/// How soon counts as "expiring soon".
pub const EXPIRING_SOON_DAYS: i64 = 30;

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

impl ExpiryState {
    pub fn of(expires: Option<Timestamp>, now: Timestamp) -> Self {
        match expires {
            None => Self::None,
            Some(exp) if exp <= now => Self::Expired,
            Some(exp) if crate::dates::within_days(exp, now, EXPIRING_SOON_DAYS) => Self::Soon,
            Some(_) => Self::Ok,
        }
    }
}

impl Attributes {
    pub fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(true)
    }

    pub fn expiry_state(&self, now: Timestamp) -> ExpiryState {
        ExpiryState::of(self.expires, now)
    }

    pub fn not_yet_valid(&self, now: Timestamp) -> bool {
        self.not_before.is_some_and(|nbf| nbf > now)
    }
}

/// Secret properties without the value, from list and version calls.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretItem {
    #[serde(deserialize_with = "object_id")]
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
        self.tags.as_ref().unwrap_or(&EMPTY_TAGS)
    }
}

/// Does the secret with these versions belong to a certificate? Key Vault
/// marks it, and one mark is enough: such a secret holds a private key, so
/// it is never shown, copied, shared or written here.
pub fn is_managed(versions: &[SecretItem]) -> bool {
    versions.iter().any(|v| v.managed == Some(true))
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
struct BundleWire {
    #[serde(flatten)]
    item: SecretItem,
    value: String,
}

impl From<BundleWire> for SecretBundle {
    fn from(w: BundleWire) -> Self {
        Self {
            value: Secret::new(w.value),
            item: w.item,
        }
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
    /// The whole list as a filter last read it, and when that read began.
    filtered: std::sync::Mutex<Option<(std::time::Instant, std::sync::Arc<Vec<SecretItem>>)>>,
}

impl Browse {
    pub(crate) fn expire_inventory(&self, now: std::time::Instant) {
        crate::lock(&self.filtered).take_if(|(at, _)| {
            now.saturating_duration_since(*at) >= crate::auth::session::LIST_TTL
        });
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
        // Opening or refreshing a filter observes external vault writes.
        // Only later pages can reuse the short-lived metadata snapshot.
        if continued
            && let Some((at, items)) = &*crate::lock(&cache.filtered)
            && at.elapsed() < crate::auth::session::LIST_TTL
        {
            return Ok(items.clone());
        }
        // Not under the lock: a large vault takes a while, and a filter that
        // was changed again meanwhile shouldn't wait for this one.
        let began = std::time::Instant::now();
        let items = std::sync::Arc::new(self.list().await?);
        let mut kept = crate::lock(&cache.filtered);
        // Large inventories are usable for this request without pinning
        // every tag in session memory until expiry.
        if kept.as_ref().is_none_or(|(at, _)| *at <= began) {
            *kept = (items.len() <= 1000).then(|| (began, items.clone()));
        }
        drop(kept);
        Ok(items)
    }

    pub(crate) async fn browse(
        &self,
        vault: &str,
        requested: usize,
        per_page: usize,
    ) -> Result<SecretPage, AzureError> {
        let cache = self.session.secret_browse(vault);
        let (mut page, mut url) = crate::lock(&cache.starts)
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
                let (rows, more): (Vec<SecretItem>, Option<String>) =
                    super::paging::read_page(self.azure, self.session, &self.vault_url, &link)
                        .await?;
                for row in &rows {
                    self.client().check_list_id(&row.id, "secrets")?;
                }
                items.extend(rows);
                next = more;
            }
            if next.as_ref().is_some_and(|link| seen.contains(link)) {
                return Err(AzureError::Unreadable);
            }
            {
                let mut starts = crate::lock(&cache.starts);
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

    fn client(&self) -> VaultClient<'_> {
        VaultClient {
            azure: self.azure,
            session: self.session,
            vault_url: &self.vault_url,
        }
    }

    fn url(&self, path: &str) -> String {
        self.client().url(path)
    }

    /// Properties of every secret, never values.
    pub async fn list(&self) -> Result<Vec<SecretItem>, AzureError> {
        let items: Vec<SecretItem> = self
            .client()
            .list_sorted("/secrets", SecretItem::name)
            .await?;
        for item in &items {
            self.client().check_list_id(&item.id, "secrets")?;
        }
        Ok(items)
    }

    /// Whether this is a vault of the person's own organisation, going by
    /// Key Vault: it took their token and answered, or refused them for want
    /// of a role. A vault that doesn't exist can't be reached, and one of
    /// another organisation turns the token down. Asks for one name, and
    /// reads none.
    pub async fn is_theirs(&self) -> bool {
        let url = format!("{}&maxresults=1", self.client().url("/secrets"));
        let asked = self
            .azure
            .send(self.session, Resource::KeyVault, Method::GET, &url, None)
            .await;
        match asked {
            Ok(_) => true,
            Err(AzureError::Status {
                status: 403,
                code: Some(code),
                ..
            }) => ["ForbiddenByRbac", "ForbiddenByPolicy", "AccessDenied"]
                .iter()
                .any(|c| code.eq_ignore_ascii_case(c)),
            Err(_) => false,
        }
    }

    /// Properties of every version of one secret, newest first.
    pub async fn versions(&self, name: &str) -> Result<Vec<SecretItem>, AzureError> {
        self.client()
            .versions(
                "secrets",
                name,
                |s: &SecretItem| s.id.as_str(),
                |s: &SecretItem| s.attributes.created,
            )
            .await
    }

    /// Properties of the current version, without the value. Uses the
    /// versions list, which never carries values, so opening a secret's
    /// page doesn't read its value.
    pub async fn properties(&self, name: &str) -> Result<SecretItem, AzureError> {
        let versions = self.versions(name).await?;
        let managed = is_managed(&versions);
        // Key Vault's current version is the most recently created one.
        let mut item = versions.into_iter().next().ok_or_else(not_there)?;
        if managed {
            item.managed = Some(true);
        }
        Ok(item)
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
        let wire: BundleWire = self.client().get(&path).await?;
        let bundle: SecretBundle = wire.into();
        self.client()
            .check_item_id(&bundle.item.id, "secrets", name, version)?;
        Ok(bundle)
    }

    /// Set a value, which creates a new version.
    pub async fn set(&self, name: &str, body: &SetSecret) -> Result<SecretItem, AzureError> {
        let item: SecretItem = self
            .client()
            .send(Method::PUT, &format!("/secrets/{name}"), body)
            .await?;
        self.client()
            .check_item_id(&item.id, "secrets", name, None)?;
        Ok(item)
    }

    /// Change properties of one version without touching its value.
    pub async fn update(
        &self,
        name: &str,
        version: &str,
        body: &impl Serialize,
    ) -> Result<SecretItem, AzureError> {
        let item: SecretItem = self
            .client()
            .send(Method::PATCH, &format!("/secrets/{name}/{version}"), body)
            .await?;
        self.client()
            .check_item_id(&item.id, "secrets", name, Some(version))?;
        Ok(item)
    }

    /// Delete, and what can happen after it.
    pub fn soft_delete(&self) -> SoftDelete<'_> {
        SoftDelete::new(self.azure, self.session, &self.vault_url, "secrets")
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

impl UpdateProperties {
    /// Toggle only `attributes.enabled`, leaving dates and tags untouched.
    pub fn enabled(enabled: bool) -> Self {
        Self {
            attributes: UpdateAttributes {
                enabled: Some(enabled),
                ..UpdateAttributes::default()
            },
            tags: None,
        }
    }
}

/// A name with no versions: Key Vault answers its list with an empty one.
pub(crate) fn not_there() -> AzureError {
    AzureError::Status {
        status: 404,
        code: Some("SecretNotFound".into()),
        message: None,
        inner_message: None,
    }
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
    fn one_managed_version_makes_the_secret_managed() {
        let v = |managed: Option<bool>| SecretItem {
            id: "https://kv.vault.azure.net/secrets/x/1".into(),
            attributes: Attributes::default(),
            tags: None,
            content_type: None,
            managed,
        };
        assert!(!is_managed(&[]));
        assert!(!is_managed(&[v(None), v(Some(false))]));
        assert!(is_managed(&[v(Some(true)), v(None)]));
        assert!(is_managed(&[v(None), v(Some(true))]), "an older version");
    }

    /// A filter's list is held in memory for a minute, and no longer.
    #[test]
    fn a_filtered_list_is_let_go_of_after_a_minute() {
        let (browse, t0) = (Browse::default(), std::time::Instant::now());
        *crate::lock(&browse.filtered) = Some((t0, std::sync::Arc::default()));
        let minute = crate::auth::session::LIST_TTL;
        for (after, held) in [
            (minute - std::time::Duration::from_millis(1), true),
            (minute, false),
        ] {
            browse.expire_inventory(t0 + after);
            assert_eq!(crate::lock(&browse.filtered).is_some(), held, "{after:?}");
        }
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
        assert_eq!(a(Some(now)).expiry_state(now), ExpiryState::Expired);
        assert_eq!(a(Some(now + 1)).expiry_state(now), ExpiryState::Soon);
        assert_eq!(a(Some(now + 86_400)).expiry_state(now), ExpiryState::Soon);
        // Any time of the day that a page says is "in 30 days".
        let soon = (now / 86_400 + EXPIRING_SOON_DAYS) * 86_400;
        assert_eq!(a(Some(soon)).expiry_state(now), ExpiryState::Soon);
        assert_eq!(a(Some(soon + 86_399)).expiry_state(now), ExpiryState::Soon);
        assert_eq!(a(Some(soon + 86_400)).expiry_state(now), ExpiryState::Ok);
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
            item: SecretItem {
                id: "https://kv/secrets/a/1".into(),
                attributes: Attributes::default(),
                tags: None,
                content_type: None,
                managed: None,
            },
            value: "hunter2".into(),
        });
        assert!(!format!("{b:?}").contains("hunter2"));
    }
}
