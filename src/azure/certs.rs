//! Key Vault certificates REST API, called as the signed-in user.
//!
//! Listing and viewing only ever returns the public certificate. The
//! private key is only read through the backing secret, for the `.pfx`
//! download, and only after the person confirms.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use reqwest::Method;
use serde::{Deserialize, Serialize};

use crate::auth::session::Session;
use crate::azure::paging::{EMPTY_TAGS, MAX_RESULTS, VaultClient, id_part, object_id};
use crate::azure::secrets::Attributes;
use crate::azure::soft_delete::SoftDelete;
use crate::azure::{AzureClient, AzureError, Resource};

pub use crate::azure::paging::API_VERSION;

/// Certificate properties from the list call.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CertItem {
    #[serde(deserialize_with = "object_id")]
    pub id: String,
    #[serde(default)]
    pub attributes: Attributes,
    #[serde(default)]
    pub tags: Option<BTreeMap<String, String>>,
    /// SHA-1 thumbprint, base64url.
    #[serde(default)]
    pub x5t: Option<String>,
}

impl CertItem {
    pub fn name(&self) -> &str {
        id_part(&self.id, "certificates", 0)
    }

    pub fn version(&self) -> &str {
        id_part(&self.id, "certificates", 1)
    }

    pub fn tags(&self) -> &BTreeMap<String, String> {
        self.tags.as_ref().unwrap_or(&EMPTY_TAGS)
    }

    /// It has a request, and no certificate yet: no thumbprint and no dates.
    /// Key Vault has one like that disabled, but it may have been turned on.
    pub fn unissued(&self) -> bool {
        self.attributes.expires.is_none() && self.x5t.as_deref().unwrap_or_default().is_empty()
    }

    /// Thumbprint as upper-case hex, the way Windows and the portal show it.
    pub fn thumbprint(&self) -> String {
        thumbprint_hex(self.x5t.as_deref())
    }
}

pub fn thumbprint_hex(x5t: Option<&str>) -> String {
    x5t.and_then(|t| URL_SAFE_NO_PAD.decode(t.trim_end_matches('=')).ok())
        .map(|b| b.iter().map(|x| format!("{x:02X}")).collect())
        .unwrap_or_default()
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct KeyProps {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exportable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kty: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_size: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reuse_key: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretProps {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct SubjectAltNames {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub emails: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upns: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct X509Props {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sans: Option<SubjectAltNames>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validity_months: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ekus: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuerProps {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct LifetimeTrigger {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifetime_percentage: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days_before_expiry: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct LifetimeActionType {
    /// `AutoRenew` or `EmailContacts`.
    pub action_type: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct LifetimeAction {
    pub trigger: LifetimeTrigger,
    pub action: LifetimeActionType,
}

impl LifetimeAction {
    fn renews(&self) -> bool {
        self.action.action_type.eq_ignore_ascii_case("AutoRenew")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
/// Key Vault's certificate policy. Its JSON uses snake_case field names
/// (`key_props`, `key_size`, `x509_props`), except `secret_props.contentType`.
pub struct Policy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_props: Option<KeyProps>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_props: Option<SecretProps>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x509_props: Option<X509Props>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lifetime_actions: Vec<LifetimeAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<IssuerProps>,
    /// When it was made and last changed. Key Vault's to set, never sent.
    #[serde(default, skip_serializing)]
    pub attributes: Option<Attributes>,
}

impl Policy {
    pub fn exportable(&self) -> bool {
        self.key_props
            .as_ref()
            .and_then(|k| k.exportable)
            .unwrap_or(false)
    }

    pub fn content_type(&self) -> &str {
        self.secret_props
            .as_ref()
            .and_then(|s| s.content_type.as_deref())
            .unwrap_or("application/x-pkcs12")
    }

    pub fn issuer_name(&self) -> &str {
        self.issuer
            .as_ref()
            .and_then(|i| i.name.as_deref())
            .unwrap_or("Unknown")
    }

    /// Plain description of what happens near expiry.
    pub fn renewal(&self) -> String {
        let Some(a) = self.lifetime_actions.first() else {
            return "Nothing happens automatically".into();
        };
        let when = match (a.trigger.days_before_expiry, a.trigger.lifetime_percentage) {
            (Some(d), _) => format!("{} before it expires", crate::text::days(d)),
            (_, Some(p)) => format!("at {p}% of its lifetime"),
            _ => "near expiry".into(),
        };
        match a.action.action_type.as_str() {
            "AutoRenew" if self.issuer_name() == "Unknown" => {
                "Set to renew automatically, which Key Vault can't do for a certificate that it didn't request".into()
            }
            "AutoRenew" => format!("Renews automatically {when}"),
            "EmailContacts" => format!("Emails the vault's contacts {when}"),
            other => format!("{other} {when}"),
        }
    }

    /// Key Vault renews it before it expires, with nobody asking.
    pub fn renews_itself(&self) -> bool {
        self.issuer_name() != "Unknown" && self.lifetime_actions.iter().any(LifetimeAction::renews)
    }

    /// The day a version with these attributes was to renew by itself, when it
    /// has gone by. Given a day's grace, as Key Vault doesn't say at what hour
    /// it looks, from that day or from the policy's last change if that came
    /// after: a renewal turned on late isn't one that was missed. `None` for
    /// one that doesn't renew by itself, or is disabled.
    pub fn renewal_missed(&self, of: &Attributes, now: i64) -> Option<i64> {
        const DAY: i64 = 86_400;
        if !self.renews_itself() || !of.is_enabled() {
            return None;
        }
        let a = self.lifetime_actions.iter().find(|a| a.renews())?;
        let ends = of.expires?;
        let due = match (a.trigger.days_before_expiry, a.trigger.lifetime_percentage) {
            (Some(d), _) => ends - i64::from(d) * DAY,
            (_, Some(p)) => {
                let starts = of.not_before?;
                starts + (ends - starts) / 100 * i64::from(p)
            }
            _ => return None,
        };
        let changed = self.attributes.as_ref().and_then(|a| a.updated);
        let from = changed.map_or(due, |at| due.max(at));
        (from + DAY <= now).then_some(due)
    }
}

/// A full certificate version: properties, the public certificate and the
/// IDs of its backing key and secret. Never holds the private key.
#[derive(Debug, Clone, Deserialize)]
pub struct CertBundle {
    #[serde(deserialize_with = "object_id")]
    pub id: String,
    #[serde(default)]
    pub attributes: Attributes,
    #[serde(default)]
    pub tags: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub x5t: Option<String>,
    /// DER certificate, base64 (standard alphabet).
    #[serde(default)]
    pub cer: Option<String>,
    /// URL of the backing secret (holds the private key when exportable).
    #[serde(default)]
    pub sid: Option<String>,
    #[serde(default)]
    pub policy: Option<Policy>,
}

impl CertBundle {
    /// As [`CertItem::unissued`].
    pub fn unissued(&self) -> bool {
        self.attributes.expires.is_none() && self.cer.is_none()
    }

    pub fn der(&self) -> Option<Vec<u8>> {
        self.cer.as_deref().and_then(|c| STANDARD.decode(c).ok())
    }

    pub fn version(&self) -> &str {
        id_part(&self.id, "certificates", 1)
    }
}

/// A pending create or renewal.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Operation {
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub status_details: Option<String>,
    #[serde(default)]
    pub error: Option<OperationError>,
    #[serde(default)]
    pub issuer: Option<IssuerProps>,
}

impl Operation {
    fn is_any(&self, of: &[&str]) -> bool {
        self.status
            .as_deref()
            .is_some_and(|status| of.iter().any(|s| status.eq_ignore_ascii_case(s)))
    }

    pub(crate) fn completed(&self) -> bool {
        self.is_any(&["completed"])
    }

    /// Ended, one way or another.
    pub(crate) fn terminal(&self) -> bool {
        self.is_any(&["completed", "failed", "canceled", "cancelled"])
    }

    fn issuer_is(&self, name: &str) -> bool {
        self.issuer
            .as_ref()
            .and_then(|i| i.name.as_deref())
            .is_some_and(|n| n.eq_ignore_ascii_case(name))
    }

    pub(crate) fn is_self_signed(&self) -> bool {
        self.issuer_is("Self")
    }

    /// Key Vault asks nobody to sign it: somebody takes its signing request
    /// to a certificate authority, and merges what comes back.
    pub(crate) fn is_signed_by_hand(&self) -> bool {
        self.issuer_is("Unknown")
    }

    /// Its ID, or empty when Key Vault gave none.
    pub(crate) fn id(&self) -> &str {
        self.request_id.as_deref().unwrap_or_default()
    }
}

/// What became of a request that was to be cancelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cancelled {
    /// Stopped and removed. An issuer may still go through with it: Key
    /// Vault can only ask, and won't be given the certificate.
    /// `confirmed`: Key Vault said that it removed the request too.
    Stopped { by_issuer: bool, confirmed: bool },
    /// It had failed or been cancelled already, and is removed.
    Cleared,
    /// The certificate was issued: there was nothing to cancel.
    Issued,
    /// There is no such request, or not any more.
    Gone,
    /// It has ended, and another request is there now. That one is left alone.
    Replaced,
}

impl Cancelled {
    /// Whether Key Vault's answer settles what became of the request, so the
    /// claim on the certificate can go. One that has gone may have been
    /// replaced.
    pub(crate) fn settled(self) -> bool {
        !matches!(
            self,
            Self::Gone
                | Self::Replaced
                | Self::Stopped {
                    confirmed: false,
                    ..
                }
        )
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct OperationError {
    #[serde(default)]
    pub code: Option<String>,
}

/// An issuer set up on the vault, from `GET /certificates/issuers`.
#[derive(Debug, Clone, Deserialize)]
pub struct IssuerItem {
    pub id: String,
}

impl IssuerItem {
    /// The issuer's name: the last part of its ID.
    pub fn name(&self) -> &str {
        self.id
            .split_once("/certificates/issuers/")
            .map(|(_, n)| n.trim_end_matches('/'))
            .unwrap_or_default()
    }
}

pub struct CertsApi<'a> {
    pub azure: &'a AzureClient,
    pub session: &'a Session,
    pub vault_url: String,
}

impl CertsApi<'_> {
    fn client(&self) -> VaultClient<'_> {
        VaultClient {
            azure: self.azure,
            session: self.session,
            vault_url: &self.vault_url,
        }
    }

    pub async fn list(&self) -> Result<Vec<CertItem>, AzureError> {
        let items: Vec<CertItem> = self
            .client()
            .list_sorted("/certificates", CertItem::name)
            .await?;
        for item in &items {
            self.client().check_list_id(&item.id, "certificates")?;
        }
        Ok(items)
    }

    /// The list with the certificates that have never been issued as well,
    /// which Key Vault leaves out of it unless asked: "certificates which are
    /// not completely provisioned".
    /// <https://learn.microsoft.com/rest/api/keyvault/certificates/get-certificates/get-certificates>
    pub async fn list_with_pending(&self) -> Result<Vec<CertItem>, AzureError> {
        let first = format!(
            "{}&includePending=true&maxresults={MAX_RESULTS}",
            self.client().url("/certificates")
        );
        let mut items: Vec<CertItem> = self.client().collect(first).await?;
        for item in &items {
            self.client().check_list_id(&item.id, "certificates")?;
        }
        items.sort_by(|a, b| super::paging::cmp_ascii_ci(a.name(), b.name()));
        Ok(items)
    }

    pub async fn versions(&self, name: &str) -> Result<Vec<CertItem>, AzureError> {
        self.client()
            .versions(
                "certificates",
                name,
                |c: &CertItem| c.id.as_str(),
                |c: &CertItem| c.attributes.created,
            )
            .await
    }

    /// The current version (with its policy) or a given one.
    pub async fn get_cert(
        &self,
        name: &str,
        version: Option<&str>,
    ) -> Result<CertBundle, AzureError> {
        let bundle: CertBundle = match version {
            Some(v) => {
                self.client()
                    .get(&format!("/certificates/{name}/{v}"))
                    .await?
            }
            None => self.client().get(&format!("/certificates/{name}")).await?,
        };
        self.client()
            .check_item_id(&bundle.id, "certificates", name, version)?;
        Ok(bundle)
    }

    /// A certificate's policy on its own, without the certificate.
    pub async fn policy(&self, name: &str) -> Result<Policy, AzureError> {
        self.client()
            .get(&format!("/certificates/{name}/policy"))
            .await
    }

    /// The pending operation, or `None` if there isn't one.
    pub async fn pending(&self, name: &str) -> Result<Option<Operation>, AzureError> {
        match self
            .client()
            .get(&format!("/certificates/{name}/pending"))
            .await
        {
            Ok(op) => Ok(Some(op)),
            Err(AzureError::Status { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Issuers set up on this vault, by name.
    pub async fn issuers(&self) -> Result<Vec<IssuerItem>, AzureError> {
        let first = format!(
            "{}&maxresults={MAX_RESULTS}",
            self.client().url("/certificates/issuers")
        );
        let mut items: Vec<IssuerItem> = self.client().collect(first).await?;
        items.retain(|i| crate::routes::vault_ctx::is_valid_object_name(i.name()));
        items.sort_by(|a, b| super::paging::cmp_ascii_ci(a.name(), b.name()));
        Ok(items)
    }

    /// Ask Key Vault to stop the pending request with this ID, then remove
    /// it. A certificate has one request at a time, so the one there may have
    /// taken the place of the one somebody was looking at. `id` is empty for
    /// a request that Key Vault gave no ID.
    /// Key Vault's reference: "Update Certificate Operation" (PATCH with
    /// `cancellation_requested`) and "Delete Certificate Operation".
    ///
    /// It answers 400 to the first for a request that isn't in progress any
    /// more. One that failed or was cancelled is then removed all the same;
    /// one that was completed is left alone, as the certificate is there.
    pub async fn cancel_pending(&self, name: &str, id: &str) -> Result<Cancelled, AzureError> {
        let mut url =
            reqwest::Url::parse(&self.client().url(&format!("/certificates/{name}/pending")))
                .map_err(|_| AzureError::Unreadable)?;
        if !id.is_empty() {
            url.query_pairs_mut().append_pair("request_id", id);
        }
        let asked: Result<Operation, _> = self
            .azure
            .send_json(
                self.session,
                Resource::KeyVault,
                Method::PATCH,
                url.as_str(),
                &serde_json::json!({ "cancellation_requested": true }),
            )
            .await;
        let done = match asked {
            Ok(op) => Cancelled::Stopped {
                by_issuer: !op.is_self_signed() && !op.is_signed_by_hand(),
                confirmed: true,
            },
            Err(AzureError::Status { status: 404, .. }) => return Ok(Cancelled::Gone),
            // Key Vault changed nothing, whatever becomes of asking why.
            Err(e @ AzureError::Status { status: 400, .. }) => match self.pending(name).await {
                Ok(None) => return Ok(Cancelled::Gone),
                Ok(Some(op)) if op.id() != id => return Ok(Cancelled::Replaced),
                Ok(Some(op)) if op.completed() => return Ok(Cancelled::Issued),
                Ok(Some(op)) if op.terminal() => Cancelled::Cleared,
                Ok(Some(_)) | Err(_) => return Err(e),
            },
            Err(e) => return Err(e),
        };
        match self
            .azure
            .send(
                self.session,
                Resource::KeyVault,
                Method::DELETE,
                url.as_str(),
                None,
            )
            .await
        {
            Ok(_) => Ok(done),
            Err(AzureError::Status { status: 404, .. }) => Ok(match done {
                // It went between the two calls, and may have been replaced.
                Cancelled::Stopped { by_issuer, .. } => Cancelled::Stopped {
                    by_issuer,
                    confirmed: false,
                },
                other => other,
            }),
            Err(err) => Err(err),
        }
    }

    /// Change a certificate version's properties: only what `body`
    /// carries is sent. Tags, when sent, replace the version's tags.
    pub async fn update(
        &self,
        name: &str,
        version: &str,
        body: &crate::azure::secrets::UpdateProperties,
    ) -> Result<CertBundle, AzureError> {
        let bundle: CertBundle = self
            .client()
            .send(
                Method::PATCH,
                &format!("/certificates/{name}/{version}"),
                body,
            )
            .await?;
        self.client()
            .check_item_id(&bundle.id, "certificates", name, Some(version))?;
        Ok(bundle)
    }

    /// Change what Key Vault does near expiry. Only `lifetime_actions` is sent,
    /// so the rest of the policy is left as it is. Key Vault's reference for
    /// "Update Certificate Policy" says to "set specified members in the
    /// certificate policy". It doesn't say what an empty list does: "do
    /// nothing" is sent as one, and that is still to be confirmed against a
    /// real vault (see `docs/real-vault-checklist.md`). The renewal page
    /// checks the policy Key Vault sends back, so a change that didn't take
    /// isn't reported as saved.
    pub async fn update_lifetime_actions(
        &self,
        name: &str,
        actions: &[LifetimeAction],
    ) -> Result<Policy, AzureError> {
        self.client()
            .send(
                Method::PATCH,
                &format!("/certificates/{name}/policy"),
                &lifetime_actions_body(actions),
            )
            .await
    }

    pub async fn import(&self, name: &str, body: &ImportCert) -> Result<CertBundle, AzureError> {
        let bundle: CertBundle = self
            .client()
            .send(Method::POST, &format!("/certificates/{name}/import"), body)
            .await?;
        self.client()
            .check_item_id(&bundle.id, "certificates", name, None)?;
        Ok(bundle)
    }

    pub async fn create(&self, name: &str, body: &CreateCert) -> Result<Operation, AzureError> {
        self.client()
            .send(Method::POST, &format!("/certificates/{name}/create"), body)
            .await
    }

    /// Delete, and what can happen after it.
    pub fn soft_delete(&self) -> SoftDelete<'_> {
        SoftDelete::new(self.azure, self.session, &self.vault_url, "certificates")
    }
}

/// The body of a policy update that changes only the lifetime actions.
fn lifetime_actions_body(actions: &[LifetimeAction]) -> serde_json::Value {
    serde_json::json!({ "lifetime_actions": actions })
}

/// Body for importing a `.pfx` or `.pem`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportCert {
    /// Base64 PFX, or the PEM text.
    #[serde(serialize_with = "expose")]
    pub value: crate::secret::Secret,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "expose_opt")]
    pub pwd: Option<crate::secret::Secret>,
    pub policy: Policy,
    pub attributes: Attributes,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<BTreeMap<String, String>>,
}

impl std::fmt::Debug for ImportCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ImportCert { .. }")
    }
}

fn expose<S: serde::Serializer>(v: &crate::secret::Secret, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(v.expose())
}

fn expose_opt<S: serde::Serializer>(
    v: &Option<crate::secret::Secret>,
    s: S,
) -> Result<S::Ok, S::Error> {
    match v {
        Some(v) => s.serialize_str(v.expose()),
        None => s.serialize_none(),
    }
}

/// Body for creating a certificate from a policy.
#[derive(Debug, Serialize)]
pub struct CreateCert {
    pub policy: Policy,
    pub attributes: Attributes,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<BTreeMap<String, String>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_thumbprint() {
        let c: CertItem = serde_json::from_value(serde_json::json!({
            "id": "https://kv.vault.azure.net/certificates/web-tls/abc123",
            "x5t": "fLi3U52HunIVNXubkEnf8tP6Wbo",
        }))
        .unwrap();
        assert_eq!(c.name(), "web-tls");
        assert_eq!(c.version(), "abc123");
        assert_eq!(c.thumbprint(), "7CB8B7539D87BA7215357B9B9049DFF2D3FA59BA");
        assert_eq!(thumbprint_hex(None), "");
    }

    #[test]
    fn issuer_names() {
        let i: IssuerItem = serde_json::from_value(serde_json::json!({
            "id": "https://kv.vault.azure.net/certificates/issuers/DigiCert-OV", "provider": "DigiCert"
        }))
        .unwrap();
        assert_eq!(i.name(), "DigiCert-OV");
    }

    #[test]
    fn policy_summaries() {
        let p: Policy = serde_json::from_value(serde_json::json!({
            "key_props": {"exportable": true, "kty": "RSA", "key_size": 2048},
            "lifetime_actions": [{"trigger": {"days_before_expiry": 30}, "action": {"action_type": "AutoRenew"}}],
            "issuer": {"name": "Self"}
        }))
        .unwrap();
        assert!(p.exportable());
        assert_eq!(
            p.renewal(),
            "Renews automatically 30 days before it expires"
        );
        assert_eq!(p.issuer_name(), "Self");
        assert_eq!(p.content_type(), "application/x-pkcs12");
        assert_eq!(Policy::default().renewal(), "Nothing happens automatically");
        assert!(!Policy::default().exportable());
    }

    #[test]
    fn a_renewal_that_didnt_happen_is_noticed_a_day_late() {
        const DAY: i64 = 86_400;
        let now = 1_800_000_000;
        // Valid for 100 days, with `left` of them to go.
        let of = |left: i64| Attributes {
            enabled: Some(true),
            not_before: Some(now - (100 - left) * DAY),
            expires: Some(now + left * DAY),
            ..Attributes::default()
        };
        let policy = |action: &str, days: Option<u32>, percentage: Option<u32>| Policy {
            issuer: Some(IssuerProps {
                name: Some("Self".into()),
            }),
            lifetime_actions: vec![LifetimeAction {
                trigger: LifetimeTrigger {
                    days_before_expiry: days,
                    lifetime_percentage: percentage,
                },
                action: LifetimeActionType {
                    action_type: action.into(),
                },
            }],
            ..Policy::default()
        };
        let by_days = policy("AutoRenew", Some(30), None);
        assert_eq!(by_days.renewal_missed(&of(31), now), None);
        assert_eq!(by_days.renewal_missed(&of(30), now), None, "due today");
        assert_eq!(by_days.renewal_missed(&of(29), now), Some(now - DAY));
        assert_eq!(by_days.renewal_missed(&of(-5), now), Some(now - 35 * DAY));
        // At 80 of its 100 days there are 20 left.
        let by_share = policy("AutoRenew", None, Some(80));
        assert_eq!(by_share.renewal_missed(&of(20), now), None);
        assert_eq!(by_share.renewal_missed(&of(19), now), Some(now - DAY));
        // Nothing was to renew it, or nothing says when.
        let emails = policy("EmailContacts", Some(30), None);
        assert_eq!(emails.renewal_missed(&of(1), now), None);
        assert_eq!(Policy::default().renewal_missed(&of(1), now), None);
        let mut off = of(1);
        off.enabled = Some(false);
        assert_eq!(by_days.renewal_missed(&off, now), None);
        let dateless = Attributes::default();
        assert_eq!(by_days.renewal_missed(&dateless, now), None);
        // An email that goes first says nothing of when it renews.
        let mut both = policy("EmailContacts", Some(60), None);
        both.lifetime_actions
            .extend(by_days.lifetime_actions.clone());
        assert_eq!(both.renewal_missed(&of(45), now), None);
        assert_eq!(both.renewal_missed(&of(29), now), Some(now - DAY));
        // Key Vault didn't request it, so it can't have missed renewing it.
        let mut by_hand = by_days.clone();
        by_hand.issuer.as_mut().unwrap().name = Some("Unknown".into());
        assert_eq!(by_hand.renewal_missed(&of(1), now), None);
        assert!(by_hand.renewal().contains("which Key Vault can't do"));
        // Turned on after that day: it has a day from then.
        let mut late = by_days.clone();
        for (hours, want) in [(1, None), (23, None), (24, Some(now - DAY))] {
            late.attributes = Some(Attributes {
                updated: Some(now - hours * 3_600),
                ..Attributes::default()
            });
            assert_eq!(late.renewal_missed(&of(29), now), want, "{hours} hours");
        }
        let sent = serde_json::to_value(&late).unwrap();
        assert!(sent.get("attributes").is_none(), "{sent}");
    }

    #[test]
    fn renewal_in_words() {
        for (action, trigger, says) in [
            (
                "AutoRenew",
                serde_json::json!({"lifetime_percentage": 80}),
                "Renews automatically at 80% of its lifetime",
            ),
            (
                "EmailContacts",
                serde_json::json!({"days_before_expiry": 1}),
                "Emails the vault's contacts 1 day before it expires",
            ),
            (
                "EmailContacts",
                serde_json::json!({}),
                "Emails the vault's contacts near expiry",
            ),
            (
                "Archive",
                serde_json::json!({"days_before_expiry": 9}),
                "Archive 9 days before it expires",
            ),
        ] {
            let p: Policy = serde_json::from_value(serde_json::json!({
                "issuer": {"name": "Self"},
                "lifetime_actions": [{"trigger": trigger, "action": {"action_type": action}}]
            }))
            .unwrap();
            assert_eq!(p.renewal(), says);
        }
    }

    #[test]
    fn policy_uses_key_vault_field_names() {
        let p = Policy {
            key_props: Some(KeyProps {
                key_size: Some(2048),
                reuse_key: Some(false),
                ..KeyProps::default()
            }),
            secret_props: Some(SecretProps {
                content_type: Some("application/x-pkcs12".into()),
            }),
            x509_props: Some(X509Props {
                validity_months: Some(12),
                sans: Some(SubjectAltNames {
                    dns_names: vec!["a.com".into()],
                    ..Default::default()
                }),
                ..Default::default()
            }),
            lifetime_actions: vec![LifetimeAction {
                trigger: LifetimeTrigger {
                    days_before_expiry: Some(30),
                    lifetime_percentage: None,
                },
                action: LifetimeActionType {
                    action_type: "AutoRenew".into(),
                },
            }],
            issuer: None,
            ..Policy::default()
        };
        let j = serde_json::to_value(&p).unwrap();
        assert_eq!(j["key_props"]["key_size"], 2048);
        assert_eq!(j["key_props"]["reuse_key"], false);
        assert_eq!(j["secret_props"]["contentType"], "application/x-pkcs12");
        assert_eq!(j["x509_props"]["validity_months"], 12);
        assert_eq!(j["x509_props"]["sans"]["dns_names"][0], "a.com");
        assert_eq!(
            j["lifetime_actions"][0]["trigger"]["days_before_expiry"],
            30
        );
        assert_eq!(
            j["lifetime_actions"][0]["action"]["action_type"],
            "AutoRenew"
        );
        let op: Operation = serde_json::from_value(serde_json::json!({
            "status": "inProgress", "status_details": "Pending", "cancellation_requested": false
        }))
        .unwrap();
        assert_eq!(op.status_details.as_deref(), Some("Pending"));
    }

    #[test]
    fn lifetime_action_update_sends_only_lifetime_actions() {
        let action = LifetimeAction {
            trigger: LifetimeTrigger {
                days_before_expiry: Some(14),
                lifetime_percentage: None,
            },
            action: LifetimeActionType {
                action_type: "EmailContacts".into(),
            },
        };
        let j = lifetime_actions_body(&[action]);
        assert_eq!(j.as_object().unwrap().len(), 1, "{j}");
        assert_eq!(
            j["lifetime_actions"][0]["trigger"]["days_before_expiry"],
            14
        );
        assert!(j["lifetime_actions"][0]["trigger"]["lifetime_percentage"].is_null());
        assert_eq!(
            j["lifetime_actions"][0]["action"]["action_type"],
            "EmailContacts"
        );
        // "Do nothing" is an empty list, still sent so Key Vault clears it.
        assert_eq!(
            lifetime_actions_body(&[]),
            serde_json::json!({ "lifetime_actions": [] })
        );
    }

    #[test]
    fn import_debug_hides_everything() {
        let body = ImportCert {
            value: crate::secret::Secret::new("MIIprivate"),
            pwd: Some(crate::secret::Secret::new("hunter2")),
            policy: Policy::default(),
            attributes: Attributes::default(),
            tags: None,
        };
        let dbg = format!("{body:?}");
        assert!(!dbg.contains("MIIprivate") && !dbg.contains("hunter2"));
        let json = serde_json::to_value(&body).unwrap();
        assert_eq!(json["pwd"], "hunter2");
    }
}
