//! Key Vault keys REST API, called as the signed-in user.
//!
//! Only public key parts are ever requested or returned. There is no
//! export, backup or release call anywhere in Keyring.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use reqwest::Method;
use serde::{Deserialize, Serialize};

use crate::auth::session::Session;
use crate::azure::paging::{EMPTY_TAGS, VaultClient, id_part, object_id};
use crate::azure::secrets::Attributes;
use crate::azure::soft_delete::SoftDelete;
use crate::azure::{AzureClient, AzureError};

pub use crate::azure::paging::API_VERSION;

/// Public key in JWK form. Private fields (`d`, `p`, `q`, `dp`, `dq`,
/// `qi`, `k`) are deliberately not here, so even if Key Vault sent them
/// they'd be dropped while parsing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct PublicJwk {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default)]
    pub kty: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_ops: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
}

impl PublicJwk {
    fn decode(v: &Option<String>) -> Option<Vec<u8>> {
        v.as_deref()
            .and_then(|s| URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok())
    }

    /// RSA modulus size in bits.
    pub fn rsa_bits(&self) -> Option<usize> {
        let n = Self::decode(&self.n)?;
        let n = &n[n.iter().position(|b| *b != 0)?..];
        Some(n.len() * 8 - n[0].leading_zeros() as usize)
    }

    /// "RSA 3072", "EC P-256", "RSA-HSM 2048" and so on.
    pub fn describe(&self) -> String {
        match (self.kty.as_str(), &self.crv) {
            (k, Some(crv)) if k.starts_with("EC") => format!("{k} {crv}"),
            (k, _) if k.starts_with("RSA") => match self.rsa_bits() {
                Some(b) => format!("{k} {b}"),
                None => k.to_owned(),
            },
            (k, _) => k.to_owned(),
        }
    }

    /// Public key as PEM (`PUBLIC KEY`, SubjectPublicKeyInfo). `None` for
    /// key types that have no public half, such as AES keys.
    pub fn to_pem(&self) -> Option<String> {
        let der = if self.kty.starts_with("RSA") {
            spki_rsa(&Self::decode(&self.n)?, &Self::decode(&self.e)?)
        } else if self.kty.starts_with("EC") {
            let (curve, size) = match self.crv.as_deref()? {
                "P-256" => (OID_P256, 32),
                "P-384" => (OID_P384, 48),
                "P-521" => (OID_P521, 66),
                "P-256K" => (OID_SECP256K1, 32),
                _ => return None,
            };
            let mut point = vec![0x04];
            for part in [&self.x, &self.y] {
                point.extend(fixed_size(&Self::decode(part)?, size)?);
            }
            spki_ec(curve, &point)
        } else {
            return None;
        };
        Some(crate::x509::to_pem("PUBLIC KEY", &der))
    }

    /// Pretty JWK JSON, public fields only.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default()
    }
}

// --- Minimal DER writer for SubjectPublicKeyInfo ---

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        let mut out = vec![0x80 | bytes.len() as u8];
        out.extend(bytes);
        out
    }
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(der_len(value.len()));
    out.extend_from_slice(value);
    out
}

/// A coordinate at its curve's full size, which a point in a file needs. A
/// service may leave out the zeros in front, as one in 256 has. `None` if it
/// is too long for the curve.
fn fixed_size(bytes: &[u8], size: usize) -> Option<Vec<u8>> {
    let zeros = bytes.iter().take_while(|b| **b == 0).count();
    let mut out = vec![0; size.checked_sub(bytes.len() - zeros)?];
    out.extend_from_slice(&bytes[zeros..]);
    Some(out)
}

/// Positive INTEGER from unsigned big-endian bytes.
fn der_uint(bytes: &[u8]) -> Vec<u8> {
    let trimmed: &[u8] = match bytes.iter().position(|b| *b != 0) {
        Some(i) => &bytes[i..],
        None => &[0],
    };
    let mut v = Vec::with_capacity(trimmed.len() + 1);
    if trimmed[0] & 0x80 != 0 {
        v.push(0);
    }
    v.extend_from_slice(trimmed);
    tlv(0x02, &v)
}

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut v = vec![0];
    v.extend_from_slice(bytes);
    tlv(0x03, &v)
}

const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
const OID_SECP256K1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x0a];

fn spki_rsa(n: &[u8], e: &[u8]) -> Vec<u8> {
    let alg = tlv(0x30, &[tlv(0x06, OID_RSA), vec![0x05, 0x00]].concat());
    let key = tlv(0x30, &[der_uint(n), der_uint(e)].concat());
    tlv(0x30, &[alg, bit_string(&key)].concat())
}

fn spki_ec(curve: &[u8], point: &[u8]) -> Vec<u8> {
    let alg = tlv(0x30, &[tlv(0x06, OID_EC), tlv(0x06, curve)].concat());
    tlv(0x30, &[alg, bit_string(point)].concat())
}

/// Key properties from the list and versions calls.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct KeyItem {
    #[serde(deserialize_with = "object_id")]
    pub kid: String,
    #[serde(default)]
    pub attributes: Attributes,
    #[serde(default)]
    pub tags: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub managed: Option<bool>,
}

impl KeyItem {
    pub fn name(&self) -> &str {
        id_part(&self.kid, "keys", 0)
    }
    pub fn version(&self) -> &str {
        id_part(&self.kid, "keys", 1)
    }
    pub fn tags(&self) -> &BTreeMap<String, String> {
        self.tags.as_ref().unwrap_or(&EMPTY_TAGS)
    }
}

/// A key version with its public JWK.
#[derive(Debug, Clone, Deserialize)]
pub struct KeyBundle {
    pub key: PublicJwk,
    #[serde(default)]
    pub attributes: Attributes,
    #[serde(default)]
    pub tags: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub managed: Option<bool>,
}

impl KeyBundle {
    pub fn kid(&self) -> &str {
        self.key.kid.as_deref().unwrap_or_default()
    }
    pub fn version(&self) -> &str {
        id_part(self.kid(), "keys", 1)
    }
}

/// Rotation policy. Durations are ISO 8601, for example `P90D`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RotationPolicy {
    #[serde(default)]
    pub lifetime_actions: Vec<RotationAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<RotationAttributes>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RotationAttributes {
    /// How long each new version lasts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiry_time: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct RotationAction {
    pub trigger: RotationTrigger,
    pub action: RotationActionType,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RotationTrigger {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_after_create: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_before_expiry: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct RotationActionType {
    /// `Rotate` or `Notify`.
    #[serde(rename = "type")]
    pub kind: String,
}

/// When the rotate trigger fires, with Key Vault's own duration string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RotateAt {
    /// `timeAfterCreate`.
    AfterCreate(String),
    /// `timeBeforeExpiry`.
    BeforeExpiry(String),
}

impl RotationPolicy {
    fn find(&self, kind: &str) -> Option<&RotationTrigger> {
        self.lifetime_actions
            .iter()
            .find(|a| a.action.kind.eq_ignore_ascii_case(kind))
            .map(|a| &a.trigger)
    }

    /// Days after creation that Key Vault rotates the key, if set.
    pub fn rotate_after_days(&self) -> Option<u32> {
        self.find("Rotate")
            .and_then(|t| t.time_after_create.as_deref())
            .and_then(iso_days)
    }

    /// Days before expiry that Key Vault rotates the key, if set that way.
    pub fn rotate_before_expiry_days(&self) -> Option<u32> {
        self.find("Rotate")
            .and_then(|t| t.time_before_expiry.as_deref())
            .and_then(iso_days)
    }

    /// Days before expiry that Key Vault sends a near-expiry event.
    pub fn notify_before_days(&self) -> Option<u32> {
        self.notify_before().and_then(iso_days)
    }

    /// Lifetime of each new version, in days.
    pub fn expiry_days(&self) -> Option<u32> {
        self.expiry().and_then(iso_days)
    }

    /// The rotate trigger as Key Vault wrote it.
    pub fn rotate_at(&self) -> Option<RotateAt> {
        let t = self.find("Rotate")?;
        match (&t.time_after_create, &t.time_before_expiry) {
            (Some(d), _) => Some(RotateAt::AfterCreate(d.clone())),
            (_, Some(d)) => Some(RotateAt::BeforeExpiry(d.clone())),
            _ => None,
        }
    }

    /// Will Key Vault rotate a key under this policy? One that goes by the
    /// expiry date needs the key's current version to have one (`expires`):
    /// the policy sets it only on the versions made after it.
    /// <https://learn.microsoft.com/azure/key-vault/keys/how-to-configure-key-rotation>
    pub fn rotates(&self, expires: bool) -> bool {
        match self.rotate_at() {
            Some(RotateAt::AfterCreate(_)) => true,
            Some(RotateAt::BeforeExpiry(_)) => expires,
            None => false,
        }
    }

    /// The notify trigger as Key Vault wrote it.
    pub fn notify_before(&self) -> Option<&str> {
        self.find("Notify")
            .and_then(|t| t.time_before_expiry.as_deref())
    }

    /// The expiry as Key Vault wrote it.
    pub fn expiry(&self) -> Option<&str> {
        self.attributes
            .as_ref()
            .and_then(|a| a.expiry_time.as_deref())
    }

    /// Key Vault answers a key with no policy set with a default: one
    /// Notify action 30 days before expiry, and no expiry, so it never
    /// fires. Keyring treats that as "no policy".
    pub fn is_key_vault_default(&self) -> bool {
        matches!(self.lifetime_actions.as_slice(), [a]
            if a.action.kind.eq_ignore_ascii_case("Notify")
                && a.trigger.time_after_create.is_none()
                && a.trigger.time_before_expiry.as_deref() == Some("P30D"))
            && self.expiry().is_none()
    }

    /// Parts of the policy that Keyring's form can't show, in words. Empty
    /// when the form can show all of it.
    pub fn unsupported(&self) -> Vec<String> {
        let mut out = Vec::new();
        let (mut rotates, mut notifies) = (0, 0);
        for a in &self.lifetime_actions {
            let t = &a.trigger;
            match a.action.kind.to_ascii_lowercase().as_str() {
                "rotate" => {
                    rotates += 1;
                    if t.time_after_create.is_some() == t.time_before_expiry.is_some() {
                        out.push("a rotate action that doesn't have exactly one trigger".into());
                    }
                }
                "notify" => {
                    notifies += 1;
                    if t.time_after_create.is_some() || t.time_before_expiry.is_none() {
                        out.push("a notify action that doesn't count back from expiry".into());
                    }
                }
                _ => out.push(format!("an action of type {}", a.action.kind)),
            }
            for d in [&t.time_after_create, &t.time_before_expiry]
                .into_iter()
                .flatten()
            {
                if iso_days(d).is_none() {
                    out.push(format!("the time {d}, which isn't a whole number of days"));
                }
            }
        }
        if rotates > 1 {
            out.push(format!("{rotates} rotate actions"));
        }
        if notifies > 1 {
            out.push(format!("{notifies} notify actions"));
        }
        if let Some(e) = self.expiry()
            && iso_days(e).is_none()
        {
            out.push(format!(
                "the expiry {e}, which isn't a whole number of days"
            ));
        }
        out
    }

    /// Build a policy. Durations are ISO 8601 strings. `None` leaves that
    /// part out.
    pub fn from_parts(
        rotate: Option<RotateAt>,
        notify_before: Option<String>,
        expiry: Option<String>,
    ) -> Self {
        let mut actions = Vec::new();
        if let Some(r) = rotate {
            let trigger = match r {
                RotateAt::AfterCreate(d) => RotationTrigger {
                    time_after_create: Some(d),
                    time_before_expiry: None,
                },
                RotateAt::BeforeExpiry(d) => RotationTrigger {
                    time_after_create: None,
                    time_before_expiry: Some(d),
                },
            };
            actions.push(RotationAction {
                trigger,
                action: RotationActionType {
                    kind: "Rotate".into(),
                },
            });
        }
        if let Some(d) = notify_before {
            actions.push(RotationAction {
                trigger: RotationTrigger {
                    time_after_create: None,
                    time_before_expiry: Some(d),
                },
                action: RotationActionType {
                    kind: "Notify".into(),
                },
            });
        }
        Self {
            lifetime_actions: actions,
            attributes: expiry.map(|d| RotationAttributes {
                expiry_time: Some(d),
            }),
        }
    }
}

/// The counts and units of an ISO 8601 duration as Key Vault uses them:
/// `P90D`, `P3M`, `P1Y6M`. `None` for one with a time part (`PT48H`).
fn iso_parts(s: &str) -> Option<Vec<(u32, char)>> {
    let mut rest = s.trim().strip_prefix('P').filter(|r| !r.is_empty())?;
    let mut parts = Vec::new();
    while !rest.is_empty() {
        let at = rest.find(|c: char| !c.is_ascii_digit())?;
        let unit = rest[at..].chars().next().filter(|c| "YMWD".contains(*c))?;
        parts.push((rest[..at].parse().ok()?, unit));
        rest = &rest[at + 1..];
    }
    Some(parts)
}

/// How many days a duration is, for the number in the form. A year has 365,
/// and a month a twelfth of that, so 12 months are as long as a year.
/// Keyring keeps the original string when saving an unchanged field, so
/// `P18M` stays `P18M`.
pub fn iso_days(s: &str) -> Option<u32> {
    let (mut days, mut months) = (0_u64, 0_u64);
    for (n, unit) in iso_parts(s)? {
        let n = u64::from(n);
        match unit {
            'Y' => months += 12 * n,
            'M' => months += n,
            'W' => days += 7 * n,
            _ => days += n,
        }
    }
    u32::try_from(days + (months * 365 + 6) / 12).ok()
}

/// A duration in its own units: "18 months", "1 year and 10 days". One that
/// has a time part is given as it is.
pub fn iso_words(s: &str) -> String {
    let Some(parts) = iso_parts(s) else {
        return s.to_owned();
    };
    let words: Vec<String> = parts
        .iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, unit)| {
            let unit = match unit {
                'Y' => "year",
                'M' => "month",
                'W' => "week",
                _ => "day",
            };
            crate::text::count(*n as usize, unit)
        })
        .collect();
    if words.is_empty() {
        crate::text::days(0)
    } else {
        crate::text::and(&words)
    }
}

/// The words and the days for a duration in months or years, whose number of
/// days is only about right.
pub fn about_days(s: &str) -> Option<(String, u32)> {
    let inexact = iso_parts(s)?.iter().any(|(_, unit)| "YM".contains(*unit));
    inexact.then_some((iso_words(s), iso_days(s)?))
}

/// Body for creating a key.
#[derive(Debug, Serialize)]
pub struct CreateKey {
    pub kty: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_size: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    pub key_ops: Vec<String>,
    pub attributes: Attributes,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<BTreeMap<String, String>>,
}

pub struct KeysApi<'a> {
    pub azure: &'a AzureClient,
    pub session: &'a Session,
    pub vault_url: String,
}

impl KeysApi<'_> {
    fn client(&self) -> VaultClient<'_> {
        VaultClient {
            azure: self.azure,
            session: self.session,
            vault_url: &self.vault_url,
        }
    }

    pub async fn list(&self) -> Result<Vec<KeyItem>, AzureError> {
        let items: Vec<KeyItem> = self.client().list_sorted("/keys", KeyItem::name).await?;
        for item in &items {
            self.client().check_list_id(&item.kid, "keys")?;
        }
        Ok(items)
    }

    pub async fn versions(&self, name: &str) -> Result<Vec<KeyItem>, AzureError> {
        self.client()
            .versions(
                "keys",
                name,
                |k: &KeyItem| k.kid.as_str(),
                |k: &KeyItem| k.attributes.created,
            )
            .await
    }

    /// Public key and properties. `GET /keys/{name}` never returns private
    /// material.
    pub async fn get(&self, name: &str, version: Option<&str>) -> Result<KeyBundle, AzureError> {
        let path = match version {
            Some(v) => format!("/keys/{name}/{v}"),
            None => format!("/keys/{name}"),
        };
        let bundle: KeyBundle = self.client().get(&path).await?;
        self.client()
            .check_item_id(bundle.kid(), "keys", name, version)?;
        Ok(bundle)
    }

    pub async fn create(&self, name: &str, body: &CreateKey) -> Result<KeyBundle, AzureError> {
        let bundle: KeyBundle = self
            .client()
            .send(Method::POST, &format!("/keys/{name}/create"), body)
            .await?;
        self.client()
            .check_item_id(bundle.kid(), "keys", name, None)?;
        Ok(bundle)
    }

    /// Make a new version now.
    pub async fn rotate(&self, name: &str) -> Result<KeyBundle, AzureError> {
        let bundle: KeyBundle = self
            .client()
            .send(
                Method::POST,
                &format!("/keys/{name}/rotate"),
                &serde_json::json!({}),
            )
            .await?;
        self.client()
            .check_item_id(bundle.kid(), "keys", name, None)?;
        Ok(bundle)
    }

    /// Change a key version's properties: only what `body` carries is
    /// sent. Tags, when sent, replace the version's tags as a whole.
    pub async fn update(
        &self,
        name: &str,
        version: &str,
        body: &crate::azure::secrets::UpdateProperties,
    ) -> Result<KeyBundle, AzureError> {
        let bundle: KeyBundle = self
            .client()
            .send(Method::PATCH, &format!("/keys/{name}/{version}"), body)
            .await?;
        self.client()
            .check_item_id(bundle.kid(), "keys", name, Some(version))?;
        Ok(bundle)
    }

    pub async fn rotation_policy(&self, name: &str) -> Result<RotationPolicy, AzureError> {
        self.client()
            .get(&format!("/keys/{name}/rotationpolicy"))
            .await
    }

    pub async fn set_rotation_policy(
        &self,
        name: &str,
        policy: &RotationPolicy,
    ) -> Result<RotationPolicy, AzureError> {
        self.client()
            .send(Method::PUT, &format!("/keys/{name}/rotationpolicy"), policy)
            .await
    }

    /// Delete, and what can happen after it.
    pub fn soft_delete(&self) -> SoftDelete<'_> {
        SoftDelete::new(self.azure, self.session, &self.vault_url, "keys")
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Public parts of a 2048-bit RSA test key and its openssl PEM.
    pub(crate) const RSA_N: &str = include_str!("../../tests/fixtures/test-rsa-n.txt");
    pub(crate) const RSA_PEM: &str = include_str!("../../tests/fixtures/test-rsa-pub.pem");
    const EC_X: &str = include_str!("../../tests/fixtures/test-ec-x.txt");
    const EC_Y: &str = include_str!("../../tests/fixtures/test-ec-y.txt");
    const EC_PEM: &str = include_str!("../../tests/fixtures/test-ec-pub.pem");

    #[test]
    fn rsa_pem_matches_openssl() {
        let jwk = PublicJwk {
            kty: "RSA".into(),
            n: Some(RSA_N.trim().into()),
            e: Some("AQAB".into()),
            ..PublicJwk::default()
        };
        assert_eq!(jwk.to_pem().unwrap(), RSA_PEM);
        assert_eq!(jwk.rsa_bits(), Some(2048));
        assert_eq!(jwk.describe(), "RSA 2048");
    }

    #[test]
    fn ec_pem_matches_openssl() {
        let jwk = PublicJwk {
            kty: "EC".into(),
            crv: Some("P-256".into()),
            x: Some(EC_X.trim().into()),
            y: Some(EC_Y.trim().into()),
            ..PublicJwk::default()
        };
        assert_eq!(jwk.to_pem().unwrap(), EC_PEM);
        assert_eq!(jwk.describe(), "EC P-256");
    }

    /// The public halves of throwaway keys that OpenSSL made and wrote out,
    /// one on each curve. The last one's `y` starts with a zero.
    #[test]
    fn every_curve_matches_openssl() {
        let made = [
            (
                "P-384",
                "x9PzAq2X-90McXRsEaVSQJpGLDwNtl9KyW6WuzCOGVGuftawMD2vzl5e8n4HPB78",
                "fMp-xlAvTscZg7xbdKGTwV3hwMJKDM9XO4QlOWNa0ZDwmrUCyk8Jinc-J5F9URIm",
                "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEx9PzAq2X+90McXRsEaVSQJpGLDwNtl9KyW6WuzCOGVGuftawMD2vzl5e8n4HPB78fMp+xlAvTscZg7xbdKGTwV3hwMJKDM9XO4QlOWNa0ZDwmrUCyk8Jinc+J5F9URIm",
            ),
            (
                "P-521",
                "AObiputHpjMVaIEvOcvApJai1vZzoRs8YcLgKbSKmfpgS_IihUmVoAkzWWg7b7yiPMdH4Qq2XmqQ3gyAvPObsEb_",
                "AapWCA7pf4ovpFx9TJzdhQcGTrhKiLzwxCaEYvYwz3ZhxYqLVhW-l4BjAPRWtlG5wU--pwGCUnU8gGe3CQmP-ja5",
                "MIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQA5uKm60emMxVogS85y8CklqLW9nOhGzxhwuAptIqZ+mBL8iKFSZWgCTNZaDtvvKI8x0fhCrZeapDeDIC885uwRv8BqlYIDul/ii+kXH1MnN2FBwZOuEqIvPDEJoRi9jDPdmHFiotWFb6XgGMA9Fa2UbnBT76nAYJSdTyAZ7cJCY/6Nrk=",
            ),
            (
                "P-256K",
                "7IOIqzVdJ_nP7mb_mGdcHbsSKtlXbx38c0XahuPjSD4",
                "t3hA476QQk8drdpkr8ZBx2I3CzzPtmj2KBIAnwIU3vo",
                "MFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAE7IOIqzVdJ/nP7mb/mGdcHbsSKtlXbx38c0XahuPjSD63eEDjvpBCTx2t2mSvxkHHYjcLPM+2aPYoEgCfAhTe+g==",
            ),
            (
                "P-256",
                "8ay6uZOn93dCnt1QdzVHDSXcj-ZJcyNVilzfvM7ost0",
                "AMiJX2S7YV_qK2Iwr46zI9IcSVzanK-2GcSIvOmy_jo",
                "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE8ay6uZOn93dCnt1QdzVHDSXcj+ZJcyNVilzfvM7ost0AyIlfZLthX+orYjCvjrMj0hxJXNqcr7YZxIi86bL+Og==",
            ),
        ];
        let pem = |crv: &str, x: &str, y: &str| {
            let jwk = PublicJwk {
                kty: "EC-HSM".into(),
                crv: Some(crv.into()),
                x: Some(x.into()),
                y: Some(y.into()),
                ..PublicJwk::default()
            };
            assert_eq!(jwk.describe(), format!("EC-HSM {crv}"));
            let pem = jwk.to_pem()?;
            Some(
                pem.lines()
                    .filter(|l| !l.contains("---"))
                    .collect::<String>(),
            )
        };
        for (crv, x, y, file) in made {
            assert_eq!(pem(crv, x, y).as_deref(), Some(file), "{crv}");
        }
        // Without its zero, which is the same number.
        let (crv, x, _, file) = made[3];
        let short = "yIlfZLthX-orYjCvjrMj0hxJXNqcr7YZxIi86bL-Og";
        assert_eq!(pem(crv, x, short).as_deref(), Some(file));
        // Not a point on the curve at all, so no file.
        assert_eq!(pem("P-256", made[0].1, made[0].2), None);
        assert_eq!(pem("P-9", x, short), None);
    }

    #[test]
    fn private_fields_are_dropped() {
        let jwk: PublicJwk = serde_json::from_value(serde_json::json!({
            "kty": "RSA", "n": "AQAB", "e": "AQAB", "d": "PRIVATE", "p": "PRIVATE", "q": "PRIVATE",
            "dp": "PRIVATE", "dq": "PRIVATE", "qi": "PRIVATE", "k": "PRIVATE"
        }))
        .unwrap();
        assert!(!jwk.to_json().contains("PRIVATE"));
        assert!(!format!("{jwk:?}").contains("PRIVATE"));
    }

    #[test]
    fn symmetric_keys_have_no_pem() {
        let jwk = PublicJwk {
            kty: "oct-HSM".into(),
            ..PublicJwk::default()
        };
        assert_eq!(jwk.to_pem(), None);
    }

    #[test]
    fn durations() {
        assert_eq!(iso_days("P90D"), Some(90));
        assert_eq!(iso_days("P3M"), Some(91));
        assert_eq!(iso_days("P1Y"), Some(365));
        assert_eq!(iso_days("P1Y6M"), Some(548));
        assert_eq!(iso_days("P2W"), Some(14));
        assert_eq!(iso_days("P1Y10D"), Some(375));
        for bad in [
            "",
            "P",
            "90D",
            "PT1H",
            "P1X",
            "P99999999999D",
            "P4294967295Y",
            "P5",
            "PD",
            "P1DT1H",
            "P1\u{e9}",
        ] {
            assert_eq!(iso_days(bad), None, "{bad}");
            assert_eq!(about_days(bad), None, "{bad}");
        }
    }

    /// However it is written, a time is as long: Key Vault takes a policy in
    /// one way as in another, so the form can't refuse one of them.
    #[test]
    fn the_same_time_written_two_ways_is_as_long() {
        for years in 1..=100_u32 {
            let days = iso_days(&format!("P{years}Y"));
            assert_eq!(days, Some(365 * years));
            assert_eq!(iso_days(&format!("P{}M", 12 * years)), days, "{years}");
        }
        // Each month is one of 28 to 31 days, and never fewer than the last.
        let days: Vec<u32> = (0..=1200)
            .map(|m| iso_days(&format!("P{m}M")).unwrap())
            .collect();
        for (m, two) in days.windows(2).enumerate() {
            assert!((30..=31).contains(&(two[1] - two[0])), "{m}: {two:?}");
        }
    }

    #[test]
    fn durations_in_words() {
        for (iso, words, about) in [
            ("P90D", "90 days", None),
            ("P1D", "1 day", None),
            ("P2W", "2 weeks", None),
            ("P18M", "18 months", Some(548)),
            ("P1Y", "1 year", Some(365)),
            ("P1Y6M", "1 year and 6 months", Some(548)),
            ("P1Y0M10D", "1 year and 10 days", Some(375)),
            ("P0D", "0 days", None),
            ("PT48H", "PT48H", None),
            ("P1DT12H", "P1DT12H", None),
        ] {
            assert_eq!(iso_words(iso), words);
            assert_eq!(
                about_days(iso),
                about.map(|d| (words.to_owned(), d)),
                "{iso}"
            );
        }
    }

    #[test]
    fn rotation_policy_round_trip() {
        let p = RotationPolicy::from_parts(
            Some(RotateAt::AfterCreate("P90D".into())),
            Some("P30D".into()),
            Some("P365D".into()),
        );
        assert_eq!(p.rotate_after_days(), Some(90));
        assert_eq!(p.notify_before_days(), Some(30));
        assert_eq!(p.expiry_days(), Some(365));
        let j = serde_json::to_value(&p).unwrap();
        assert_eq!(
            j["lifetimeActions"][0]["trigger"]["timeAfterCreate"],
            "P90D"
        );
        assert_eq!(j["lifetimeActions"][0]["action"]["type"], "Rotate");
        assert_eq!(
            j["lifetimeActions"][1]["trigger"]["timeBeforeExpiry"],
            "P30D"
        );
        assert_eq!(j["attributes"]["expiryTime"], "P365D");
        let empty = RotationPolicy::from_parts(None, None, None);
        assert!(empty.lifetime_actions.is_empty());
        let before =
            RotationPolicy::from_parts(Some(RotateAt::BeforeExpiry("P30D".into())), None, None);
        assert_eq!(before.rotate_before_expiry_days(), Some(30));
        assert_eq!(
            before.rotate_at(),
            Some(RotateAt::BeforeExpiry("P30D".into()))
        );
    }

    fn policy(v: serde_json::Value) -> RotationPolicy {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn key_vault_default_policy_is_spotted() {
        let default = policy(serde_json::json!({
            "lifetimeActions": [{"trigger": {"timeBeforeExpiry": "P30D"}, "action": {"type": "Notify"}}],
            "attributes": {"created": 1, "updated": 1}
        }));
        assert!(default.is_key_vault_default());
        assert!(default.unsupported().is_empty());
        let with_expiry = policy(serde_json::json!({
            "lifetimeActions": [{"trigger": {"timeBeforeExpiry": "P30D"}, "action": {"type": "Notify"}}],
            "attributes": {"expiryTime": "P1Y"}
        }));
        assert!(!with_expiry.is_key_vault_default());
    }

    #[test]
    fn unsupported_parts_are_named() {
        let p = policy(serde_json::json!({
            "lifetimeActions": [
                {"trigger": {"timeAfterCreate": "PT48H"}, "action": {"type": "Rotate"}},
                {"trigger": {"timeAfterCreate": "P10D"}, "action": {"type": "Rotate"}},
                {"trigger": {"timeBeforeExpiry": "P1DT12H"}, "action": {"type": "Notify"}}
            ],
            "attributes": {"expiryTime": "P90D"}
        }));
        let u = p.unsupported();
        assert!(u.iter().any(|x| x.contains("PT48H")), "{u:?}");
        assert!(u.iter().any(|x| x.contains("P1DT12H")), "{u:?}");
        assert!(u.iter().any(|x| x == "2 rotate actions"), "{u:?}");
        let simple = policy(serde_json::json!({
            "lifetimeActions": [{"trigger": {"timeBeforeExpiry": "P30D"}, "action": {"type": "rotate"}}],
            "attributes": {"expiryTime": "P18M"}
        }));
        assert!(simple.unsupported().is_empty());
        assert_eq!(simple.rotate_before_expiry_days(), Some(30));
    }

    /// Each part that the form would lose is named, alone.
    #[test]
    fn each_unsupported_part_is_named() {
        let act =
            |kind: &str, trigger| serde_json::json!({"trigger": trigger, "action": {"type": kind}});
        let after = serde_json::json!({"timeAfterCreate": "P30D"});
        let before = serde_json::json!({"timeBeforeExpiry": "P30D"});
        let both = serde_json::json!({"timeAfterCreate": "P30D", "timeBeforeExpiry": "P30D"});
        let neither = serde_json::json!({});
        let one = "a rotate action that doesn't have exactly one trigger";
        let back = "a notify action that doesn't count back from expiry";
        for (actions, expiry, says) in [
            (vec![act("Rotate", both.clone())], "P1Y", one),
            (vec![act("Rotate", neither.clone())], "P1Y", one),
            (vec![act("Notify", after.clone())], "P1Y", back),
            (vec![act("Notify", both)], "P1Y", back),
            (vec![act("Notify", neither)], "P1Y", back),
            (
                vec![act("Archive", before.clone())],
                "P1Y",
                "an action of type Archive",
            ),
            (
                vec![act("Notify", before.clone()), act("Notify", before.clone())],
                "P1Y",
                "2 notify actions",
            ),
            (
                vec![],
                "P1DT1H",
                "the expiry P1DT1H, which isn't a whole number of days",
            ),
            (vec![act("ROTATE", after), act("notify", before)], "P2Y", ""),
        ] {
            let p = policy(serde_json::json!({
                "lifetimeActions": actions,
                "attributes": {"expiryTime": expiry}
            }));
            let says: Vec<&str> = Some(says).filter(|s| !s.is_empty()).into_iter().collect();
            assert_eq!(p.unsupported(), says, "{p:?}");
        }
    }

    #[test]
    fn create_body_shape() {
        let b = CreateKey {
            kty: "RSA".into(),
            key_size: Some(3072),
            crv: None,
            key_ops: vec!["encrypt".into()],
            attributes: Attributes::default(),
            tags: None,
        };
        let j = serde_json::to_value(&b).unwrap();
        assert_eq!(j["key_size"], 3072);
        assert!(j.get("crv").is_none());
    }
}
