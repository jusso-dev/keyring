//! Find every Key Vault the signed-in user can see, across subscriptions,
//! with Azure Resource Graph.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use reqwest::Method;
use serde::{Deserialize, Serialize};

use crate::auth::session::Session;
use crate::azure::{AzureClient, AzureError, Resource};

pub const RESOURCE_GRAPH_API: &str = "2022-10-01";
/// Rows per Resource Graph page. 1000 is the service maximum.
pub const PAGE_SIZE: u32 = 1000;
/// Stop after this many pages (100,000 rows) in case paging never ends.
pub const MAX_PAGES: usize = 100;

pub const VAULTS_QUERY: &str = "resources \
| where type =~ 'microsoft.keyvault/vaults' \
| project id, name, resourceGroup, subscriptionId, location, tags, \
enableRbacAuthorization = properties.enableRbacAuthorization, \
enableSoftDelete = properties.enableSoftDelete, \
enablePurgeProtection = properties.enablePurgeProtection, \
publicNetworkAccess = properties.publicNetworkAccess, \
networkDefaultAction = properties.networkAcls.defaultAction, \
privateEndpointConnections = properties.privateEndpointConnections \
| order by name asc";

pub const SUBSCRIPTIONS_QUERY: &str = "resourcecontainers \
| where type =~ 'microsoft.resources/subscriptions' \
| project id, subscriptionId, name \
| order by name asc";

/// A vault as shown in the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vault {
    pub id: String,
    pub name: String,
    pub resource_group: String,
    pub subscription_id: String,
    pub subscription_name: String,
    pub location: String,
    pub tags: BTreeMap<String, String>,
    /// `true` for Azure RBAC, `false` for the older access policies.
    pub rbac: bool,
    pub purge_protection: bool,
    /// Settings for the health page, as Resource Graph reported them.
    pub health: HealthProps,
}

/// Vault settings for the health page. Missing values stay `None`, so the
/// page can tell "Azure didn't say" from a value and never guess a pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HealthProps {
    /// `properties.enableSoftDelete` as sent.
    pub soft_delete: Option<bool>,
    /// `properties.publicNetworkAccess`: `Enabled`, `Disabled`,
    /// `SecuredByPerimeter` or another value Azure adds later.
    pub public_access: Option<String>,
    /// `properties.networkAcls.defaultAction`: `Allow` or `Deny`.
    pub default_action: Option<String>,
    /// The status of each private endpoint connection (`Approved`,
    /// `Pending`, `Rejected`, `Disconnected`), empty text if it had none.
    pub private_endpoints: Vec<String>,
}

impl HealthProps {
    /// True when public network access is disabled or the firewall defaults
    /// to Deny, false when anyone on the internet can reach the vault.
    /// `None` for a setting Keyring doesn't know, such as one Azure added
    /// later: neither a pass nor a warning.
    pub fn network_restricted(&self) -> Option<bool> {
        let is = |v: &Option<String>, want: &str| {
            v.as_deref().is_some_and(|v| v.eq_ignore_ascii_case(want))
        };
        // A network security perimeter lets in only what its rules name, and
        // with none set, nothing.
        // <https://learn.microsoft.com/azure/private-link/network-security-perimeter-transition>
        if is(&self.public_access, "Disabled")
            || is(&self.public_access, "SecuredByPerimeter")
            || is(&self.default_action, "Deny")
        {
            return Some(true);
        }
        // Azure's defaults: public access is Enabled and the firewall allows
        // everything when the vault doesn't say otherwise.
        let open = (self.public_access.is_none() || is(&self.public_access, "Enabled"))
            && (self.default_action.is_none() || is(&self.default_action, "Allow"));
        open.then_some(false)
    }

    /// Public network access is off, whatever the firewall says.
    pub fn public_access_off(&self) -> bool {
        (self.public_access.as_deref()).is_some_and(|v| v.eq_ignore_ascii_case("Disabled"))
    }

    /// True when at least one private endpoint connection is Approved.
    pub fn has_approved_private_endpoint(&self) -> bool {
        self.private_endpoints
            .iter()
            .any(|s| s.eq_ignore_ascii_case("Approved"))
    }
}

#[derive(Serialize)]
struct QueryRequest<'a> {
    query: &'a str,
    options: QueryOptions<'a>,
}

#[derive(Serialize)]
struct QueryOptions<'a> {
    #[serde(rename = "$top")]
    top: u32,
    #[serde(rename = "$skipToken", skip_serializing_if = "Option::is_none")]
    skip_token: Option<&'a str>,
    #[serde(rename = "resultFormat")]
    result_format: &'static str,
}

/// Build one Resource Graph request body.
pub fn query_body(query: &str, skip_token: Option<&str>) -> serde_json::Value {
    serde_json::to_value(QueryRequest {
        query,
        options: QueryOptions {
            top: PAGE_SIZE,
            skip_token,
            result_format: "objectArray",
        },
    })
    .expect("query body serialises")
}

#[derive(Deserialize)]
struct QueryResponse<T> {
    data: Vec<T>,
    #[serde(rename = "$skipToken")]
    skip_token: Option<String>,
    /// "true" when Resource Graph cut the result short without a skip token.
    #[serde(default, rename = "resultTruncated")]
    result_truncated: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VaultRow {
    id: String,
    name: String,
    #[serde(default)]
    resource_group: String,
    #[serde(default)]
    subscription_id: String,
    #[serde(default)]
    location: String,
    #[serde(default)]
    tags: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(default)]
    enable_rbac_authorization: Option<bool>,
    #[serde(default)]
    enable_soft_delete: Option<bool>,
    #[serde(default)]
    enable_purge_protection: Option<bool>,
    #[serde(default)]
    public_network_access: Option<String>,
    #[serde(default)]
    network_default_action: Option<String>,
    #[serde(default)]
    private_endpoint_connections: Option<Vec<serde_json::Value>>,
}

/// The status of each private endpoint connection. Azure nests it as
/// `properties.privateLinkServiceConnectionState.status`.
fn endpoint_statuses(conns: Option<Vec<serde_json::Value>>) -> Vec<String> {
    conns
        .unwrap_or_default()
        .iter()
        .map(|c| {
            c.pointer("/properties/privateLinkServiceConnectionState/status")
                .and_then(|s| s.as_str())
                .unwrap_or_default()
                .to_owned()
        })
        .collect()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SubscriptionRow {
    subscription_id: String,
    name: String,
}

fn stringify_tags(raw: Option<BTreeMap<String, serde_json::Value>>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut dirty = Vec::new();
    for (raw_k, raw_v) in raw.unwrap_or_default() {
        let k = crate::text::one_line(&raw_k);
        if k.is_empty() {
            continue;
        }
        let v = match raw_v {
            serde_json::Value::String(s) => crate::text::one_line(&s),
            other => crate::text::one_line(&other.to_string()),
        };
        if k == raw_k {
            out.insert(k, v);
        } else {
            dirty.push((k, v));
        }
    }
    // Never let a tag key whose hidden/control characters were stripped
    // overwrite an existing clean key (case-insensitively, as environment and
    // owner lookups match vault tag names without case).
    for (k, v) in dirty {
        if !out.keys().any(|existing| existing.eq_ignore_ascii_case(&k)) {
            out.insert(k, v);
        }
    }
    out
}

/// Turn raw rows into vaults, filling in subscription names. Missing flags
/// get Azure's defaults: soft delete is on for every vault created since
/// 2020, RBAC and purge protection are off.
fn map_vaults(rows: Vec<VaultRow>, subs: &HashMap<String, String>) -> Vec<Vault> {
    let mut vaults: Vec<Vault> = rows
        .into_iter()
        .map(|r| {
            let sub_name = subs
                .get(&r.subscription_id.to_ascii_lowercase())
                .map(|s| crate::text::one_line(s))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| crate::text::one_line(&r.subscription_id));
            Vault {
                subscription_name: sub_name,
                id: r.id,
                name: r.name,
                resource_group: crate::text::one_line(&r.resource_group),
                subscription_id: r.subscription_id,
                location: crate::text::one_line(&r.location),
                tags: stringify_tags(r.tags),
                rbac: r.enable_rbac_authorization.unwrap_or(false),
                purge_protection: r.enable_purge_protection.unwrap_or(false),
                health: HealthProps {
                    soft_delete: r.enable_soft_delete,
                    public_access: r.public_network_access,
                    default_action: r.network_default_action,
                    private_endpoints: endpoint_statuses(r.private_endpoint_connections),
                },
            }
        })
        .collect();
    vaults.sort_by(|a, b| {
        crate::azure::paging::cmp_ascii_ci(&a.name, &b.name)
            .then_with(|| a.subscription_name.cmp(&b.subscription_name))
    });
    vaults
}

pub(crate) async fn run_query<T: serde::de::DeserializeOwned>(
    azure: &AzureClient,
    session: &Session,
    management_url: &str,
    query: &str,
) -> Result<Vec<T>, AzureError> {
    let url = format!(
        "{management_url}/providers/Microsoft.ResourceGraph/resources?api-version={RESOURCE_GRAPH_API}"
    );
    let mut rows = Vec::new();
    let mut token: Option<String> = None;
    let mut seen = HashSet::new();
    for _ in 0..MAX_PAGES {
        let req = QueryRequest {
            query,
            options: QueryOptions {
                top: PAGE_SIZE,
                skip_token: token.as_deref(),
                result_format: "objectArray",
            },
        };
        let page: QueryResponse<T> = azure
            .send_json(session, Resource::Management, Method::POST, &url, &req)
            .await?;
        rows.extend(page.data);
        let Some(next) = page.skip_token.filter(|t| !t.trim().is_empty()) else {
            // Without a continuation, only a complete answer can be cached
            // or used to decide which vaults to read.
            if page
                .result_truncated
                .is_some_and(|v| !v.eq_ignore_ascii_case("false"))
            {
                return Err(AzureError::Unreadable);
            }
            return Ok(rows);
        };
        if !seen.insert(next.clone()) {
            return Err(AzureError::Unreadable);
        }
        token = Some(next);
    }
    tracing::warn!(
        pages = MAX_PAGES,
        "Resource Graph paging stopped at the limit"
    );
    Err(AzureError::Unreadable)
}

/// Every vault the user can see, sorted by name, asked of Azure now. For a
/// page about the vaults themselves, and before writing to one of several or
/// emailing its owners.
pub async fn list_vaults(
    azure: &AzureClient,
    session: &Session,
    management_url: &str,
) -> Result<Vec<Vault>, AzureError> {
    let generation = session.permissions_generation();
    let (rows, subs) = tokio::join!(
        run_query::<VaultRow>(azure, session, management_url, VAULTS_QUERY),
        run_query::<SubscriptionRow>(azure, session, management_url, SUBSCRIPTIONS_QUERY),
    );
    let rows = rows?;
    // Nor is having none: they may have been given a role just now.
    let keep = subs.is_ok() && !rows.is_empty();
    // Missing subscription names aren't worth failing over; show the ID.
    let subs: HashMap<String, String> = subs
        .unwrap_or_default()
        .into_iter()
        .map(|s| (s.subscription_id.to_ascii_lowercase(), s.name))
        .collect();
    let all = map_vaults(rows, &subs);
    if keep {
        session.keep_vaults_at(Arc::new(all.clone()), Instant::now(), generation);
    }
    Ok(all)
}

/// The same, from the session's copy when it is under a minute old. Azure
/// answers each person 15 queries in five seconds, and a list takes two of
/// them: opening a few pages at once would have some of them wait.
/// <https://learn.microsoft.com/azure/governance/resource-graph/concepts/guidance-for-throttled-requests>
///
/// `vault` is one that the caller needs, or empty. If the copy doesn't have
/// it, Azure is asked again, so a new vault can be used as soon as Azure
/// lists it.
pub(crate) async fn recent_vaults(
    azure: &AzureClient,
    session: &Session,
    management_url: &str,
    vault: &str,
) -> Result<Arc<Vec<Vault>>, AzureError> {
    let kept = || {
        session.cached_vaults_at(Instant::now()).filter(|all| {
            vault.is_empty() || all.iter().any(|v| v.name.eq_ignore_ascii_case(vault))
        })
    };
    if let Some(all) = kept() {
        return Ok(all);
    }
    // One page may want the list for several things at once, and several pages
    // may open together. The first asks and the rest wait for its answer,
    // which is theirs too when their vault isn't in it: somebody with a role
    // on one secret may be listed no vault, on every page. If it got none,
    // they ask for themselves, side by side.
    let ask = || async {
        let all = list_vaults(azure, session, management_url).await;
        all.map(Arc::new)
    };
    let Ok(mut told) = session.listing_vaults.try_lock() else {
        let told = session.listing_vaults.lock().await.clone();
        return match told {
            Some((asked, all)) if asked == session.permissions_generation() => Ok(all),
            _ => ask().await,
        };
    };
    *told = None;
    let generation = session.permissions_generation();
    let all = ask().await;
    *told = all.as_ref().ok().map(|all| (generation, all.clone()));
    all
}

#[derive(Deserialize)]
struct TagsRow {
    name: String,
    #[serde(default)]
    tags: Option<BTreeMap<String, serde_json::Value>>,
}

/// One vault's ARM tags, from Resource Graph, as the signed-in person.
/// `None` when they can't see a vault of that name. `vault` must already
/// pass [`is_valid_vault_name`]: it goes into the query as a literal.
/// For the activity emails' `keyring-owners` (#259).
pub async fn vault_tags(
    azure: &AzureClient,
    session: &Session,
    management_url: &str,
    vault: &str,
) -> Result<Option<BTreeMap<String, String>>, AzureError> {
    if !is_valid_vault_name(vault) {
        return Ok(None);
    }
    let query = format!(
        "resources | where type =~ 'microsoft.keyvault/vaults' and name =~ '{vault}' | project name, tags"
    );
    let rows: Vec<TagsRow> = run_query(azure, session, management_url, &query).await?;
    Ok(rows
        .into_iter()
        .find(|r| r.name.eq_ignore_ascii_case(vault))
        .map(|r| stringify_tags(r.tags)))
}

/// Key Vault naming rules: 3 to 24 characters, letters, digits and
/// hyphens, starting with a letter, ending with a letter or digit, no two
/// hyphens in a row. Checked before a name is ever put into a URL.
pub fn is_valid_vault_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (3..=24).contains(&bytes.len())
        && bytes[0].is_ascii_alphabetic()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        && !name.contains("--")
}

/// Filters from the vault list's search form.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct VaultFilter {
    #[serde(default)]
    pub q: String,
    #[serde(default)]
    pub subscription: String,
    /// `key` or `key=value`.
    #[serde(default)]
    pub tag: String,
}

impl VaultFilter {
    pub fn is_empty(&self) -> bool {
        self.q.trim().is_empty() && self.subscription.is_empty() && self.tag.trim().is_empty()
    }

    pub fn matches(&self, v: &Vault) -> bool {
        let q = self.q.trim().to_lowercase();
        if !q.is_empty()
            && !v.name.to_lowercase().contains(&q)
            && !v.resource_group.to_lowercase().contains(&q)
        {
            return false;
        }
        if !self.subscription.is_empty()
            && !v.subscription_id.eq_ignore_ascii_case(&self.subscription)
        {
            return false;
        }
        let tag = self.tag.trim();
        if !tag.is_empty() {
            let (key, value) = match tag.split_once('=') {
                Some((k, v)) => (k.trim(), Some(v.trim())),
                None => (tag, None),
            };
            let hit = v.tags.iter().any(|(k, val)| {
                k.eq_ignore_ascii_case(key)
                    && value.is_none_or(|want| val.eq_ignore_ascii_case(want))
            });
            if !hit {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_body_shape() {
        let first = query_body(VAULTS_QUERY, None);
        assert_eq!(first["query"], VAULTS_QUERY);
        assert_eq!(first["options"]["$top"], 1000);
        assert_eq!(first["options"]["resultFormat"], "objectArray");
        assert!(first["options"].get("$skipToken").is_none());
        let next = query_body(VAULTS_QUERY, Some("abc"));
        assert_eq!(next["options"]["$skipToken"], "abc");
    }

    #[test]
    fn queries_target_the_right_types() {
        assert!(VAULTS_QUERY.contains("microsoft.keyvault/vaults"));
        assert!(VAULTS_QUERY.contains("enableRbacAuthorization"));
        assert!(VAULTS_QUERY.contains("properties.publicNetworkAccess"));
        assert!(VAULTS_QUERY.contains("properties.networkAcls.defaultAction"));
        assert!(VAULTS_QUERY.contains("properties.privateEndpointConnections"));
        assert!(SUBSCRIPTIONS_QUERY.contains("microsoft.resources/subscriptions"));
    }

    #[test]
    fn maps_rows_with_subscription_names_and_defaults() {
        let rows: Vec<VaultRow> = serde_json::from_value(serde_json::json!([
            {
                "id": "/subscriptions/S2/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/zeta",
                "name": "zeta", "resourceGroup": "rg", "subscriptionId": "S2",
                "location": "australiaeast", "tags": {"env": "prod", "n": 3},
                "enableRbacAuthorization": true, "enableSoftDelete": true, "enablePurgeProtection": true
            },
            {
                "id": "/subscriptions/s1/.../alpha", "name": "Alpha", "resourceGroup": "rg1",
                "subscriptionId": "s1", "location": "australiasoutheast", "tags": null,
                "enableRbacAuthorization": null, "enableSoftDelete": null, "enablePurgeProtection": null
            }
        ]))
        .unwrap();
        let subs = HashMap::from([("s2".to_owned(), "Production".to_owned())]);
        let v = map_vaults(rows, &subs);
        assert_eq!(v[0].name, "Alpha");
        assert_eq!(v[0].subscription_name, "s1", "falls back to the ID");
        assert!(!v[0].rbac && !v[0].purge_protection);
        assert_eq!(v[1].subscription_name, "Production");
        assert!(v[1].rbac && v[1].purge_protection);
        assert_eq!(v[1].tags.get("n").map(String::as_str), Some("3"));
        assert_eq!(v[0].health, HealthProps::default(), "missing stays missing");
    }

    #[test]
    fn maps_network_settings() {
        let rows: Vec<VaultRow> = serde_json::from_value(serde_json::json!([{
            "id": "/subscriptions/s/x/kv", "name": "kv",
            "publicNetworkAccess": "Disabled", "networkDefaultAction": "Deny",
            "privateEndpointConnections": [
                {"id": "/pe1", "properties": {"privateLinkServiceConnectionState": {"status": "Approved"}}},
                {"id": "/pe2", "properties": {}}
            ]
        }]))
        .unwrap();
        let v = map_vaults(rows, &HashMap::new());
        assert_eq!(v[0].health.public_access.as_deref(), Some("Disabled"));
        assert_eq!(v[0].health.default_action.as_deref(), Some("Deny"));
        assert_eq!(v[0].health.private_endpoints, ["Approved", ""]);
    }

    #[test]
    fn vault_name_rules() {
        for ok in ["abc", "kv-prod-01", "A1b", &"a".repeat(24)] {
            assert!(is_valid_vault_name(ok), "{ok}");
        }
        for bad in [
            "ab",
            "1abc",
            "abc-",
            "a--b",
            "kv.prod",
            "kv/../x",
            "kv@evil",
            &"a".repeat(25),
            "",
            "evil.com#",
        ] {
            assert!(!is_valid_vault_name(bad), "{bad}");
        }
    }

    fn vault(name: &str, sub: &str, tags: &[(&str, &str)]) -> Vault {
        Vault {
            id: format!("/x/{name}"),
            name: name.into(),
            resource_group: "rg-app".into(),
            subscription_id: sub.into(),
            subscription_name: sub.into(),
            location: "australiaeast".into(),
            tags: tags
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect(),
            rbac: true,
            purge_protection: false,
            health: HealthProps::default(),
        }
    }

    #[test]
    fn filter_by_name_subscription_and_tag() {
        let v = vault("kv-prod", "sub-a", &[("env", "Prod"), ("team", "data")]);
        let f = |q: &str, s: &str, t: &str| VaultFilter {
            q: q.into(),
            subscription: s.into(),
            tag: t.into(),
        };
        assert!(f("", "", "").is_empty());
        assert!(f("PROD", "", "").matches(&v));
        assert!(f("rg-app", "", "").matches(&v));
        assert!(!f("test", "", "").matches(&v));
        assert!(f("", "SUB-A", "").matches(&v));
        assert!(!f("", "sub-b", "").matches(&v));
        assert!(f("", "", "env").matches(&v));
        assert!(f("", "", "env=prod").matches(&v));
        assert!(!f("", "", "env=test").matches(&v));
        assert!(!f("", "", "owner").matches(&v));
    }

    #[test]
    fn maps_vaults_strips_bidi_and_control_chars_from_display_fields() {
        let rows: Vec<VaultRow> = serde_json::from_value(serde_json::json!([{
            "id": "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv-prod",
            "name": "kv-prod",
            "resourceGroup": "rg-\u{202E}fake\u{200B}",
            "subscriptionId": "s1",
            "location": "australia\x1beast",
            "tags": {
                "env": "prod",
                "env\u{202E}": "staging",
                "ENV\u{200B}": "dev",
                "team\u{202E}": "ops\u{202E}ved\u{200B}",
                "fa": "می‌خواهم 👩‍💻"
            }
        }]))
        .unwrap();
        let subs = HashMap::from([("s1".to_owned(), "Prod\u{202E}ved\nمی‌خواهم 👨‍👩‍👧‍👦".to_owned())]);
        let v = map_vaults(rows, &subs);
        assert_eq!(v[0].subscription_name, "Prod ved می‌خواهم 👨‍👩‍👧‍👦");
        assert_eq!(v[0].resource_group, "rg- fake");
        assert_eq!(v[0].location, "australia east");
        assert_eq!(
            v[0].tags.get("env").map(String::as_str),
            Some("prod"),
            "dirty tag keys must not overwrite an existing clean key"
        );
        assert_eq!(v[0].tags.get("team").map(String::as_str), Some("ops ved"));
        assert_eq!(v[0].tags.get("fa").map(String::as_str), Some("می‌خواهم 👩‍💻"));
    }
}
