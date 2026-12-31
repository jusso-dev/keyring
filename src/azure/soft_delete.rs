//! Delete, and what can happen to an item after it: listed, read, recovered
//! or purged. Key Vault's calls and answers are the same for secrets,
//! certificates and keys, but for one word in the address and where the
//! item's ID is.

use serde::Deserialize;

use crate::auth::session::Session;
use crate::azure::paging::{VaultClient, id_part, vault_item_parts};
use crate::azure::secrets::{Attributes, Timestamp};
use crate::azure::{AzureClient, AzureError};

/// The soft delete calls for one kind of item in one vault, made as the
/// session's person.
pub struct SoftDelete<'a> {
    client: VaultClient<'a>,
    /// `secrets`, `certificates` or `keys`.
    collection: &'static str,
}

/// A soft-deleted secret, certificate or key.
#[derive(Debug, Clone)]
pub struct DeletedItem {
    pub name: String,
    pub deleted_date: Option<Timestamp>,
    pub scheduled_purge_date: Option<Timestamp>,
    /// Carries `recoveryLevel` and `recoverableDays`.
    pub attributes: Attributes,
    /// Only a secret has one.
    pub content_type: Option<String>,
    /// The secret or key behind a certificate. It was deleted with the
    /// certificate, and only comes back with it.
    pub managed: bool,
}

/// As Key Vault sends it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Raw {
    /// A secret's or a certificate's.
    #[serde(default)]
    id: Option<String>,
    /// A key's, in a list. Read on its own, a key has it inside `key`.
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    key: Option<Jwk>,
    #[serde(default)]
    recovery_id: Option<String>,
    #[serde(default)]
    deleted_date: Option<Timestamp>,
    #[serde(default)]
    scheduled_purge_date: Option<Timestamp>,
    #[serde(default)]
    attributes: Attributes,
    #[serde(default)]
    content_type: Option<String>,
    #[serde(default)]
    managed: Option<bool>,
}

/// Only the `kid` of a deleted key's JWK is kept.
#[derive(Deserialize)]
struct Jwk {
    #[serde(default)]
    kid: Option<String>,
}

impl<'a> SoftDelete<'a> {
    pub fn new(
        azure: &'a AzureClient,
        session: &'a Session,
        vault_url: &'a str,
        collection: &'static str,
    ) -> Self {
        Self {
            client: VaultClient {
                azure,
                session,
                vault_url,
            },
            collection,
        }
    }

    pub async fn delete(&self, name: &str) -> Result<(), AzureError> {
        self.client.delete(self.collection, name).await
    }

    /// Every deleted item, by name.
    pub async fn list(&self) -> Result<Vec<DeletedItem>, AzureError> {
        let raw: Vec<Raw> = self
            .client
            .list_all(&format!("/deleted{}", self.collection))
            .await?;
        let mut items = raw
            .into_iter()
            .map(|r| self.validate_raw(r, None))
            .collect::<Result<Vec<_>, _>>()?;
        items.sort_by(|a, b| crate::azure::paging::cmp_ascii_ci(&a.name, &b.name));
        Ok(items)
    }

    pub async fn get(&self, name: &str) -> Result<DeletedItem, AzureError> {
        let path = format!("/deleted{}/{name}", self.collection);
        let raw: Raw = self.client.get(&path).await?;
        self.validate_raw(raw, Some(name))
    }

    /// Verify every identity URL present on a deleted-item response belongs to
    /// this vault and collection and agrees on the item's name.
    fn validate_raw(
        &self,
        raw: Raw,
        expected_name: Option<&str>,
    ) -> Result<DeletedItem, AzureError> {
        let deleted_collection = format!("deleted{}", self.collection);
        let mut agreed_name: Option<&str> = None;
        let allow_cert_key = self.collection == "certificates";
        let urls = [
            (raw.id.as_deref(), false, false),
            (raw.kid.as_deref(), allow_cert_key, false),
            (
                raw.key.as_ref().and_then(|k| k.kid.as_deref()),
                allow_cert_key,
                false,
            ),
            (raw.recovery_id.as_deref(), false, true),
        ];
        for (url, allow_keys, is_recovery) in urls {
            let Some(url) = url else { continue };
            let ok =
                vault_item_parts(self.client.vault_url, url).is_some_and(|(coll, name, ver)| {
                    let coll_ok = if is_recovery {
                        coll == deleted_collection && ver.is_none()
                    } else {
                        coll == self.collection || (allow_keys && coll == "keys")
                    };
                    if !coll_ok || agreed_name.is_some_and(|prev| !prev.eq_ignore_ascii_case(name))
                    {
                        return false;
                    }
                    agreed_name = Some(name);
                    true
                });
            if !ok {
                tracing::warn!(
                    collection = self.collection,
                    "Key Vault deleted-item response did not match the requested vault or item"
                );
                return Err(AzureError::Unreadable);
            }
        }
        let Some(matched) = agreed_name else {
            return Err(AzureError::Unreadable);
        };
        if let Some(want) = expected_name
            && !matched.eq_ignore_ascii_case(want)
        {
            tracing::warn!(
                collection = self.collection,
                "Key Vault deleted-item response did not match the requested vault or item"
            );
            return Err(AzureError::Unreadable);
        }
        named(raw, self.collection)
    }

    pub async fn recover(&self, name: &str) -> Result<(), AzureError> {
        self.client.recover(self.collection, name).await
    }

    pub async fn purge(&self, name: &str) -> Result<(), AzureError> {
        self.client.purge(self.collection, name).await
    }
}

/// The item with its name, from its ID or else its recovery ID. Unreadable
/// without either: the answer isn't Key Vault's.
fn named(raw: Raw, collection: &str) -> Result<DeletedItem, AzureError> {
    let id = raw.id.or(raw.kid).or_else(|| raw.key.and_then(|k| k.kid));
    let part = |id: &Option<String>, collection: &str| {
        id_part(id.as_deref().unwrap_or_default(), collection, 0).to_owned()
    };
    let name = [
        part(&id, collection),
        part(&raw.recovery_id, &format!("deleted{collection}")),
    ]
    .into_iter()
    .find(|n| !n.is_empty())
    .ok_or(AzureError::Unreadable)?;
    Ok(DeletedItem {
        name,
        deleted_date: raw.deleted_date,
        scheduled_purge_date: raw.scheduled_purge_date,
        attributes: raw.attributes,
        content_type: raw.content_type,
        managed: raw.managed.unwrap_or(false),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn read(collection: &str, v: serde_json::Value) -> Result<DeletedItem, AzureError> {
        named(serde_json::from_value(v).unwrap(), collection)
    }

    /// Where Key Vault puts the ID. A deleted key's was seen on a real vault
    /// (22-11-2026): a list has `kid` at the top, one read on its own has it
    /// inside `key`.
    #[test]
    fn the_name_comes_from_whichever_id_there_is() {
        let v = "https://v.vault.azure.net";
        for (collection, body, name) in [
            ("secrets", json!({"id": format!("{v}/secrets/s1")}), "s1"),
            // A version after the name, and a name that is another kind's.
            (
                "certificates",
                json!({"id": format!("{v}/certificates/keys/01")}),
                "keys",
            ),
            ("keys", json!({"kid": format!("{v}/keys/k1")}), "k1"),
            (
                "keys",
                json!({"key": {"kid": format!("{v}/keys/k2/0123"), "kty": "RSA"}}),
                "k2",
            ),
            (
                "keys",
                json!({"recoveryId": format!("{v}/deletedkeys/k3")}),
                "k3",
            ),
            (
                "secrets",
                json!({"id": "x", "recoveryId": format!("{v}/deletedsecrets/s2")}),
                "s2",
            ),
        ] {
            assert_eq!(read(collection, body.clone()).unwrap().name, name, "{body}");
        }
        for body in [
            json!({}),
            json!({"id": ""}),
            json!({"id": format!("{v}/keys/k")}),
            json!({"recoveryId": format!("{v}/secrets/s")}),
        ] {
            assert!(read("secrets", body.clone()).is_err(), "{body}");
        }
    }

    #[test]
    fn the_rest_is_carried_over() {
        let d = read(
            "secrets",
            json!({
                "id": "https://v.vault.azure.net/secrets/s",
                "deletedDate": 5, "scheduledPurgeDate": 9, "contentType": "text/plain",
                "managed": true,
                "attributes": {"recoveryLevel": "CustomizedRecoverable+Purgeable", "recoverableDays": 7}
            }),
        )
        .unwrap();
        assert!(d.managed);
        assert_eq!((d.deleted_date, d.scheduled_purge_date), (Some(5), Some(9)));
        assert_eq!(d.content_type.as_deref(), Some("text/plain"));
        assert_eq!(d.attributes.recoverable_days, Some(7));
    }
}
