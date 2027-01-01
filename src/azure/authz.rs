//! Who has access: Azure role assignments, PIM eligible assignments, role
//! definitions and a vault's access policies, read through ARM as the
//! signed-in person.
//!
//! Every call uses the person's on-behalf-of Management token. Reader on
//! the vault (or above) is enough: it carries
//! `Microsoft.Authorization/*/read` and the vault's own read.
//!
//! Principals are object IDs and a type only. Keyring doesn't call
//! Microsoft Graph, so it has no names for them.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::auth::session::Session;
use crate::azure::audit::is_safe_resource_id;
use crate::azure::{AzureClient, AzureError, Resource};

/// Role assignments and role definitions.
pub const AUTHORIZATION_API: &str = "2022-04-01";
/// PIM schedule instances.
pub const PIM_API: &str = "2020-10-01";
/// The vault resource, for its access model and access policies.
pub const VAULT_API: &str = "2023-07-01";
/// Stop following `nextLink` after this many pages.
pub const MAX_PAGES: usize = 100;

/// Making a role assignment, so any role at or below the scope it's held at.
const ASSIGN_ROLES: &str = "Microsoft.Authorization/roleAssignments/write";
/// The same through PIM: to have one now, or to be able to turn one on.
const ASK_PIM: &str = "Microsoft.Authorization/roleAssignmentScheduleRequests/write";
const MAKE_ELIGIBLE: &str = "Microsoft.Authorization/roleEligibilityScheduleRequests/write";
/// Changing who an access policy vault lets in: its policies on their own,
/// or the vault that holds them.
const CHANGE_POLICIES: &str = "Microsoft.KeyVault/vaults/accessPolicies/write";
/// Changes the vault itself: its access policies, and whether it goes by them.
/// <https://learn.microsoft.com/azure/key-vault/general/access-control-default>
const CHANGE_VAULT: &str = "Microsoft.KeyVault/vaults/write";
/// What Key Vault's data actions end in, for a role pattern that starts
/// with `*` and so doesn't name Key Vault, such as `*/read`.
const DATA_ACTIONS: [&str; 19] = [
    "Microsoft.KeyVault/vaults/secrets/getSecret/action",
    "Microsoft.KeyVault/vaults/secrets/setSecret/action",
    "Microsoft.KeyVault/vaults/secrets/readMetadata/action",
    "Microsoft.KeyVault/vaults/secrets/update/action",
    "Microsoft.KeyVault/vaults/secrets/backup/action",
    "Microsoft.KeyVault/vaults/secrets/restore/action",
    "Microsoft.KeyVault/vaults/secrets/recover/action",
    "Microsoft.KeyVault/vaults/secrets/purge/action",
    "Microsoft.KeyVault/vaults/secrets/delete",
    "Microsoft.KeyVault/vaults/certificates/read",
    "Microsoft.KeyVault/vaults/certificates/create/action",
    "Microsoft.KeyVault/vaults/certificates/import/action",
    "Microsoft.KeyVault/vaults/certificates/delete",
    "Microsoft.KeyVault/vaults/keys/read",
    "Microsoft.KeyVault/vaults/keys/decrypt/action",
    "Microsoft.KeyVault/vaults/keys/sign/action",
    "Microsoft.KeyVault/vaults/keys/delete",
    "Microsoft.KeyVault/vaults/keyrotationpolicies/write",
    "Microsoft.KeyVault/vaults/certificatecontacts/write",
];

/// Built-in roles always taken to be able to give their holder access they
/// don't have yet, whatever their permissions say.
const OWNER: &str = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635";
const CONTRIBUTOR: &str = "b24988ac-6180-42a0-ab88-20f7382dd24c";
const USER_ACCESS_ADMINISTRATOR: &str = "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9";

/// An active role assignment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleAssignment {
    /// Where it was made: a management group, subscription, resource
    /// group, the vault or one item.
    pub scope: String,
    pub role_definition_id: String,
    pub principal_id: String,
    /// `User`, `Group`, `ServicePrincipal`, `ForeignGroup` or `Device`.
    pub principal_type: String,
    /// An ABAC condition narrows what it allows.
    pub has_condition: bool,
    /// A share Keyring made (#286): the end date in its fixed description,
    /// Unix seconds at midnight UTC. `None` for every other assignment.
    pub shared_until: Option<i64>,
    /// When it applies: ARM lists eligible ones before they start. An active
    /// one has no times of its own here.
    pub span: super::pim::Span,
}

/// What an assignment, active or eligible, is made of. Both lists share it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AssignmentProps {
    #[serde(default)]
    scope: String,
    #[serde(default)]
    role_definition_id: String,
    #[serde(default)]
    principal_id: String,
    #[serde(default)]
    principal_type: Option<String>,
    #[serde(default)]
    condition: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    created_by: Option<String>,
    #[serde(default)]
    updated_by: Option<String>,
    #[serde(default)]
    start_date_time: Option<String>,
    #[serde(default)]
    end_date_time: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct Wrapped<P> {
    #[serde(default)]
    pub(crate) name: String,
    pub(crate) properties: P,
}

impl From<AssignmentProps> for RoleAssignment {
    fn from(p: AssignmentProps) -> Self {
        Self {
            scope: p.scope,
            role_definition_id: p.role_definition_id,
            principal_id: p.principal_id,
            principal_type: p.principal_type.unwrap_or_default(),
            has_condition: p.condition.is_some_and(|c| !c.trim().is_empty()),
            shared_until: crate::azure::share::marker_by(
                p.description.as_deref(),
                &[&p.created_by, &p.updated_by],
            )
            .map(|(_, until)| until),
            span: super::pim::Span::of(p.start_date_time.as_deref(), p.end_date_time.as_deref()),
        }
    }
}

/// A role, as far as Keyring needs it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoleDefinition {
    /// The role's GUID, the last part of its ID.
    pub name: String,
    pub role_name: String,
    /// What the role allows. What one set leaves out (`notActions`,
    /// `notDataActions`) doesn't take away from another.
    pub sets: Vec<PermissionSet>,
}

/// If `pat` covers any Azure Key Vault data action (literal `Microsoft.KeyVault/...`
/// or a wildcard whose provider and resource-type segments match Key Vault), return
/// its `Microsoft.KeyVault/...` pattern; otherwise `None`.
fn key_vault_action_pattern(pat: &str) -> Option<String> {
    let trimmed = pat.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.split_once('/') {
        None => {
            action_matches(trimmed, "Microsoft.KeyVault").then(|| "Microsoft.KeyVault/*".to_owned())
        }
        Some((provider, rest)) => {
            if !action_matches(provider, "Microsoft.KeyVault") || rest.is_empty() {
                return None;
            }
            let resource = rest.split('/').next().unwrap_or("");
            if action_matches(resource, "vaults") || action_matches(resource, "managedHSMs") {
                Some(format!("Microsoft.KeyVault/{rest}"))
            } else {
                None
            }
        }
    }
}

impl RoleDefinition {
    /// True when the role allows at least one Key Vault data action.
    pub fn has_key_vault_data_actions(&self) -> bool {
        self.sets
            .iter()
            .any(PermissionSet::has_key_vault_data_actions)
    }

    /// True when the role allows at least one data action on the items of one
    /// kind, `secrets`, `certificates` or `keys`. Key Vault Crypto User, say,
    /// reaches keys and no secret.
    pub fn reaches(&self, collection: &str) -> bool {
        let reaches = |c: &str| self.sets.iter().any(|s| s.reaches(c));
        reaches(collection) || (collection == "keys" && reaches("keyrotationpolicies"))
    }

    /// True when the role may not reach a vault's contents, but lets its
    /// holder give themselves access that does: by making a role assignment
    /// or asking PIM for one,
    /// by changing the vault, which can have it go by access policies and add
    /// one, or, where it does already (`rbac` is false), by changing those.
    /// That covers Owner, User Access Administrator, Role Based Access Control
    /// Administrator, Key Vault Data Access Administrator, Key Vault
    /// Contributor, and any custom role like them.
    pub fn can_grant_itself_access(&self, rbac: bool) -> bool {
        let n = self.name.to_ascii_lowercase();
        let allows = |action: &str| self.sets.iter().any(|s| s.allows_action(action));
        [OWNER, CONTRIBUTOR, USER_ACCESS_ADMINISTRATOR].contains(&n.as_str())
            || [ASSIGN_ROLES, ASK_PIM, MAKE_ELIGIBLE]
                .into_iter()
                .any(allows)
            || allows(CHANGE_VAULT)
            || (!rbac && allows(CHANGE_POLICIES))
    }
}

#[derive(Deserialize)]
struct DefinitionReply {
    #[serde(default)]
    name: String,
    properties: DefinitionProps,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DefinitionProps {
    #[serde(default)]
    role_name: String,
    #[serde(default)]
    permissions: Vec<PermissionSet>,
}

/// One entry in a vault's access policies.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessPolicy {
    #[serde(default)]
    pub object_id: String,
    /// Set for a "compound identity": this person, only through this app.
    #[serde(default)]
    pub application_id: Option<String>,
    #[serde(default)]
    pub permissions: PolicyPermissions,
}

/// The operations an access policy allows, by kind of item, as Azure lists
/// them (`get`, `list`, `set`, `all` and so on).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct PolicyPermissions {
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default)]
    pub keys: Vec<String>,
    #[serde(default)]
    pub certificates: Vec<String>,
}

/// How a vault decides who gets in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultAuthorisation {
    /// `true` for Azure RBAC, `false` for access policies.
    pub rbac: bool,
    /// Only used when `rbac` is false, but Azure keeps them either way.
    pub access_policies: Vec<AccessPolicy>,
}

#[derive(Deserialize)]
struct VaultReply {
    #[serde(default)]
    properties: VaultProps,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VaultProps {
    #[serde(default)]
    enable_rbac_authorization: Option<bool>,
    #[serde(default)]
    access_policies: Option<Vec<AccessPolicy>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListPage<T> {
    value: Vec<T>,
    #[serde(default)]
    next_link: Option<String>,
}

/// True when `link` is on the same scheme, host and port as
/// `management_url`, with no backslashes, control characters, userinfo,
/// dot-segment traversal, or oversized URL, so a `nextLink` can't send the
/// person's token anywhere else.
fn same_origin(management_url: &str, link: &str) -> bool {
    if link.is_empty()
        || link.len() > 8192
        || link.contains('\\')
        || link.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return false;
    }
    let (Ok(a), Ok(b)) = (
        reqwest::Url::parse(management_url),
        reqwest::Url::parse(link),
    ) else {
        return false;
    };
    if !matches!(a.scheme(), "http" | "https")
        || a.origin() != b.origin()
        || !a.username().is_empty()
        || a.password().is_some()
        || !b.username().is_empty()
        || b.password().is_some()
    {
        return false;
    }
    let Some((scheme, after_scheme)) = link.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let raw_path = after_scheme
        .find(['/', '?', '#'])
        .map(|i| &after_scheme[i..])
        .unwrap_or_default()
        .split(['?', '#'])
        .next()
        .unwrap_or_default();
    !(raw_path.split('/').any(|seg| seg == "." || seg == "..")
        || raw_path
            .as_bytes()
            .windows(3)
            .any(|w| w[0] == b'%' && w[1] == b'2' && (w[2] == b'e' || w[2] == b'E')))
}

/// GET `first` and follow `nextLink` on the same origin, up to
/// [`MAX_PAGES`], returning [`AzureError::Unreadable`] past that, on a cycle or
/// on a rejected continuation link, so callers do not mistake truncated ARM results for complete.
pub(crate) async fn list_all<T: DeserializeOwned>(
    azure: &AzureClient,
    session: &Session,
    management_url: &str,
    first: String,
) -> Result<Vec<T>, AzureError> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut url = first;
    for _ in 0..MAX_PAGES {
        if !seen.insert(url.clone()) {
            tracing::warn!("ARM nextLink cycled, not followed");
            return Err(AzureError::Unreadable);
        }
        let page: ListPage<T> = azure.get_json(session, Resource::Management, &url).await?;
        out.extend(page.value);
        match page.next_link.filter(|l| !l.is_empty()) {
            Some(next) if same_origin(management_url, &next) => url = next,
            Some(_) => {
                tracing::warn!("ARM nextLink rejected, not followed");
                return Err(AzureError::Unreadable);
            }
            None => return Ok(out),
        }
    }
    tracing::warn!(pages = MAX_PAGES, "ARM paging stopped at the limit");
    Err(AzureError::Unreadable)
}

/// Active role assignments at, above and below `scope`. Use [`applies_at`]
/// to keep the ones that reach it.
pub async fn role_assignments(
    azure: &AzureClient,
    session: &Session,
    management_url: &str,
    scope: &str,
) -> Result<Vec<RoleAssignment>, AzureError> {
    if !is_safe_resource_id(scope) {
        return Err(AzureError::Unreadable);
    }
    let url = format!(
        "{management_url}{scope}/providers/Microsoft.Authorization/roleAssignments?api-version={AUTHORIZATION_API}"
    );
    let rows: Vec<Wrapped<AssignmentProps>> = list_all(azure, session, management_url, url).await?;
    Ok(rows.into_iter().map(|w| w.properties.into()).collect())
}

/// PIM eligible assignments at or above `scope` (`atScope()`). A tenant
/// without PIM has none.
pub async fn eligible_assignments(
    azure: &AzureClient,
    session: &Session,
    management_url: &str,
    scope: &str,
) -> Result<Vec<RoleAssignment>, AzureError> {
    eligible(azure, session, management_url, scope, "&$filter=atScope()").await
}

/// PIM eligible assignments at, above and below `scope`: without the filter
/// Azure lists the ones made on single items too.
pub async fn eligible_assignments_below(
    azure: &AzureClient,
    session: &Session,
    management_url: &str,
    scope: &str,
) -> Result<Vec<RoleAssignment>, AzureError> {
    eligible(azure, session, management_url, scope, "").await
}

async fn eligible(
    azure: &AzureClient,
    session: &Session,
    management_url: &str,
    scope: &str,
    filter: &str,
) -> Result<Vec<RoleAssignment>, AzureError> {
    if !is_safe_resource_id(scope) {
        return Err(AzureError::Unreadable);
    }
    let url = format!(
        "{management_url}{scope}/providers/Microsoft.Authorization/roleEligibilityScheduleInstances?api-version={PIM_API}{filter}"
    );
    // Both atScope() and the unfiltered query have the same PIM requirement.
    let rows: Vec<Wrapped<AssignmentProps>> =
        match list_all(azure, session, management_url, url).await {
            Err(e) if super::share::no_licence(&e) => return Ok(Vec::new()),
            result => result?,
        };
    Ok(rows.into_iter().map(|w| w.properties.into()).collect())
}

/// One role, read by its GUID at `scope`. Built-in roles and custom roles
/// assignable there can be read at any scope they apply to, so this works
/// for a role assigned on a management group too, whose ID doesn't start
/// with `/subscriptions/`.
pub async fn role_definition(
    azure: &AzureClient,
    session: &Session,
    management_url: &str,
    scope: &str,
    role_guid: &str,
) -> Result<RoleDefinition, AzureError> {
    if !is_safe_resource_id(scope) || !is_guid(role_guid) {
        return Err(AzureError::Unreadable);
    }
    let url = format!(
        "{management_url}{scope}/providers/Microsoft.Authorization/roleDefinitions/{role_guid}?api-version={AUTHORIZATION_API}"
    );
    let reply: DefinitionReply = azure.get_json(session, Resource::Management, &url).await?;
    Ok(RoleDefinition {
        name: if reply.name.is_empty() {
            role_guid.to_owned()
        } else {
            reply.name
        },
        role_name: crate::text::one_line(&reply.properties.role_name),
        sets: reply.properties.permissions,
    })
}

/// The vault's access model and its access policies, from the vault
/// resource itself.
pub async fn vault_authorisation(
    azure: &AzureClient,
    session: &Session,
    management_url: &str,
    vault_id: &str,
) -> Result<VaultAuthorisation, AzureError> {
    if !is_safe_resource_id(vault_id) {
        return Err(AzureError::Unreadable);
    }
    let url = format!("{management_url}{vault_id}?api-version={VAULT_API}");
    let reply: VaultReply = azure.get_json(session, Resource::Management, &url).await?;
    Ok(VaultAuthorisation {
        rbac: reply.properties.enable_rbac_authorization.unwrap_or(false),
        access_policies: reply.properties.access_policies.unwrap_or_default(),
    })
}

/// What the signed-in person may do at one scope, from
/// `{scope}/providers/Microsoft.Authorization/permissions`. One set per role
/// they hold there (directly, through a group, or inherited from above).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Permissions {
    pub sets: Vec<PermissionSet>,
}

/// One role's permissions, as ARM lists them. Patterns may hold `*`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionSet {
    #[serde(default)]
    pub actions: Vec<String>,
    #[serde(default)]
    pub not_actions: Vec<String>,
    #[serde(default)]
    pub data_actions: Vec<String>,
    #[serde(default)]
    pub not_data_actions: Vec<String>,
}

impl Permissions {
    /// The person may give roles here: outright, or by asking PIM to.
    pub(crate) fn may_assign_roles(&self) -> bool {
        [ASSIGN_ROLES, ASK_PIM]
            .iter()
            .any(|a| self.sets.iter().any(|s| s.allows_action(a)))
    }
}

impl PermissionSet {
    /// This set allows the control-plane `action`: one of its `actions`
    /// matches and none of its `notActions` does.
    pub fn allows_action(&self, action: &str) -> bool {
        self.actions.iter().any(|p| action_matches(p, action))
            && !self.not_actions.iter().any(|p| action_matches(p, action))
    }

    /// True when this set allows at least one Key Vault data action, literal
    /// or wildcard, that its `notDataActions` don't completely leave out.
    fn has_key_vault_data_actions(&self) -> bool {
        self.data_actions.iter().any(|a| {
            key_vault_action_pattern(a).is_some_and(|kv_pat| {
                !self
                    .not_data_actions
                    .iter()
                    .any(|excl| action_matches(excl.trim(), &kv_pat))
            })
        }) || DATA_ACTIONS.iter().any(|a| self.allows_data_action(a))
    }

    /// [`Self::has_key_vault_data_actions`], for `vaults/{collection}/` only.
    fn reaches(&self, collection: &str) -> bool {
        let under = format!("Microsoft.KeyVault/vaults/{collection}/");
        let all = format!("{under}*");
        self.data_actions.iter().any(|a| {
            key_vault_action_pattern(a).is_some_and(|kv_pat| {
                may_start_with(&kv_pat, &under)
                    && !self
                        .not_data_actions
                        .iter()
                        .any(|excl| action_matches(excl, &kv_pat) || action_matches(excl, &all))
            })
        }) || DATA_ACTIONS
            .iter()
            .any(|a| a.starts_with(&under) && self.allows_data_action(a))
    }

    /// This set allows `action`: one of its `dataActions` matches and none
    /// of its `notDataActions` does.
    pub fn allows_data_action(&self, action: &str) -> bool {
        self.data_actions.iter().any(|p| action_matches(p, action))
            && !self
                .not_data_actions
                .iter()
                .any(|p| action_matches(p, action))
    }
}

impl Permissions {
    /// True when any one set allows `action`. Azure works the same way:
    /// `notDataActions` take away from the role they're in, not from the
    /// person's other roles, so they are not a deny.
    pub fn allows_data_action(&self, action: &str) -> bool {
        self.sets.iter().any(|s| s.allows_data_action(action))
    }
}

/// Zero-allocation ASCII case-insensitive substring search on byte slices.
fn find_ascii_ci(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0].to_ascii_lowercase();
    let max_i = haystack.len() - needle.len();
    for i in 0..=max_i {
        if haystack[i].to_ascii_lowercase() == first
            && haystack[i..i + needle.len()].eq_ignore_ascii_case(needle)
        {
            return Some(i);
        }
    }
    None
}

/// True when the action `pattern` from a role covers `action`. Both are
/// compared without regard to case, and `*` stands for any run of
/// characters, `/` included, wherever it appears
/// (`Microsoft.KeyVault/vaults/secrets/*`, `Microsoft.KeyVault/vaults/*/read`
/// or `*` on its own).
pub fn action_matches(pattern: &str, action: &str) -> bool {
    let p = pattern.trim().as_bytes();
    let a = action.trim().as_bytes();
    let mut parts = p.split(|&b| b == b'*');
    let Some(first) = parts.next() else {
        return false;
    };
    if a.len() < first.len() || !a[..first.len()].eq_ignore_ascii_case(first) {
        return false;
    }
    let mut rest = &a[first.len()..];
    let Some(mut prev) = parts.next() else {
        // No `*`: the whole action must match.
        return rest.is_empty();
    };
    for next in parts {
        match find_ascii_ci(rest, prev) {
            Some(i) => rest = &rest[i + prev.len()..],
            None => return false,
        }
        prev = next;
    }
    rest.len() >= prev.len() && rest[rest.len() - prev.len()..].eq_ignore_ascii_case(prev)
}

/// True when `pattern` covers something that starts with `start`, by the
/// rules of [`action_matches`].
fn may_start_with(pattern: &str, start: &str) -> bool {
    let (pattern, start) = (
        pattern.trim().to_ascii_lowercase(),
        start.to_ascii_lowercase(),
    );
    match pattern.split_once('*') {
        // A `*` can stand for whatever `start` still has after it.
        Some((fixed, _)) => fixed.starts_with(&start) || start.starts_with(fixed),
        None => pattern.starts_with(&start),
    }
}

/// The signed-in person's own permissions at `scope`: the vault's ARM ID,
/// or [`item_scope`] for one item. Follows `nextLink` like the lists.
pub async fn permissions(
    azure: &AzureClient,
    session: &Session,
    management_url: &str,
    scope: &str,
) -> Result<Permissions, AzureError> {
    if !is_safe_resource_id(scope) {
        return Err(AzureError::Unreadable);
    }
    let url = format!(
        "{management_url}{scope}/providers/Microsoft.Authorization/permissions?api-version={AUTHORIZATION_API}"
    );
    let sets: Vec<PermissionSet> = list_all(azure, session, management_url, url).await?;
    Ok(Permissions { sets })
}

/// The ARM scope of one secret, certificate or key, for item-level role
/// assignments. `collection` is `secrets`, `certificates` or `keys`.
pub fn item_scope(vault_id: &str, collection: &str, name: &str) -> String {
    format!("{}/{collection}/{name}", vault_id.trim_end_matches('/'))
}

/// True when an assignment made at `assigned` reaches `target`: the same
/// scope or one above it. Management groups and the root (`/`) are above
/// every subscription the person can see.
pub fn applies_at(assigned: &str, target: &str) -> bool {
    if assigned.is_empty() || target.is_empty() {
        return false;
    }
    if assigned == "/" {
        return target.starts_with('/');
    }
    let a = assigned.trim_end_matches('/').to_ascii_lowercase();
    let t = target.trim_end_matches('/').to_ascii_lowercase();
    if a.is_empty() || t.is_empty() {
        return false;
    }
    a.starts_with("/providers/microsoft.management/managementgroups/")
        || a == t
        || (t.starts_with(&a) && t.as_bytes().get(a.len()) == Some(&b'/'))
}

/// The GUID at the end of a role definition ID, if it is one.
pub fn role_guid(role_definition_id: &str) -> Option<&str> {
    let last = role_definition_id
        .trim_end_matches('/')
        .rsplit('/')
        .next()?;
    is_guid(last).then_some(last)
}

/// `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, hex digits in any case.
pub fn is_guid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// Distinct role GUIDs across `lists`, in a stable order.
pub fn distinct_roles<'a>(lists: impl IntoIterator<Item = &'a RoleAssignment>) -> Vec<String> {
    let mut seen = BTreeMap::new();
    for a in lists {
        if let Some(g) = role_guid(&a.role_definition_id) {
            seen.entry(g.to_ascii_lowercase()).or_insert(());
        }
    }
    seen.into_keys().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_list_is_not_an_empty_list() {
        let decode = serde_json::from_str::<ListPage<String>>;
        assert!(decode("{}").is_err());
        assert!(decode(r#"{"value":[]}"#).unwrap().value.is_empty());
    }

    const VAULT: &str =
        "/subscriptions/s1/resourceGroups/rg-app/providers/Microsoft.KeyVault/vaults/kv";

    #[test]
    fn scopes_at_or_above() {
        let item = item_scope(VAULT, "secrets", "db");
        assert!(item.ends_with("/vaults/kv/secrets/db"));
        assert!(applies_at(VAULT, VAULT));
        assert!(applies_at(VAULT, &item));
        assert!(
            applies_at("/subscriptions/S1", VAULT),
            "case doesn't matter"
        );
        assert!(applies_at("/subscriptions/s1/resourceGroups/rg-app", VAULT));
        assert!(applies_at("/", VAULT));
        assert!(applies_at(
            "/providers/Microsoft.Management/managementGroups/root",
            VAULT
        ));
        assert!(!applies_at(&item, VAULT), "below the vault");
        assert!(
            !applies_at("/subscriptions/s1/resourceGroups/rg", VAULT),
            "a prefix that isn't a parent"
        );
        assert!(!applies_at("/subscriptions/s2", VAULT));
        assert!(!applies_at(&item_scope(VAULT, "secrets", "db2"), &item));
    }

    #[test]
    fn role_guids() {
        assert_eq!(
            role_guid(
                "/subscriptions/s/providers/Microsoft.Authorization/roleDefinitions/4633458b-17de-408a-b874-0445c86b69e6"
            ),
            Some("4633458b-17de-408a-b874-0445c86b69e6")
        );
        assert_eq!(role_guid("/providers/x/roleDefinitions/not-a-guid"), None);
        assert_eq!(role_guid(""), None);
        assert!(!is_guid("4633458b-17de-408a-b874-0445c86b69e/"));
        assert!(!is_guid("4633458b?17de-408a-b874-0445c86b69e6"));
    }

    #[test]
    fn which_kinds_a_role_reaches() {
        let role = |sets: &[(&[&str], &[&str])]| {
            let own = |l: &[&str]| l.iter().map(|a| (*a).to_owned()).collect();
            let def = RoleDefinition {
                name: String::new(),
                role_name: String::new(),
                sets: sets
                    .iter()
                    .map(|(yes, no)| PermissionSet {
                        data_actions: own(yes),
                        not_data_actions: own(no),
                        ..PermissionSet::default()
                    })
                    .collect(),
            };
            ["secrets", "certificates", "keys"].map(|c| def.reaches(c))
        };
        const KV: &str = "Microsoft.KeyVault/vaults/*";
        for (yes, no, want) in [
            (
                &["Microsoft.KeyVault/vaults/secrets/getSecret/action"][..],
                &[][..],
                [true, false, false],
            ),
            (
                &["microsoft.keyvault/VAULTS/keys/sign/action"],
                &[],
                [false, false, true],
            ),
            (
                &["Microsoft.KeyVault/vaults/certificates/*"],
                &[],
                [false, true, false],
            ),
            (
                &["Microsoft.KeyVault/vaults/keyrotationpolicies/write"],
                &[],
                [false, false, true],
            ),
            // Not about any item.
            (
                &["Microsoft.KeyVault/vaults/certificatecontacts/write"],
                &[],
                [false; 3],
            ),
            (&["Microsoft.KeyVault/managedHSMs/keys/*"], &[], [false; 3]),
            (&["Microsoft.Storage/*"], &[], [false; 3]),
            // Wildcards that take in more than one kind.
            (&["*"], &[], [true; 3]),
            (&["Microsoft.KeyVault/*"], &[], [true; 3]),
            (&[KV], &[], [true; 3]),
            (&["Microsoft.KeyVault/vaults/*/read"], &[], [true; 3]),
            (&["Microsoft.KeyVault/vaults/s*"], &[], [true, false, false]),
            // Reading keys and certificates is `read`; no secret action is.
            (&["*/read"], &[], [false, true, true]),
            // What the same set leaves out.
            (
                &[KV],
                &["Microsoft.KeyVault/vaults/secrets/*"],
                [false, true, true],
            ),
            (
                &[KV],
                &["Microsoft.KeyVault/vaults/secrets/getSecret/action"],
                [true; 3],
            ),
            (&[KV], &["*"], [false; 3]),
            // One of several is enough.
            (
                &["Microsoft.Storage/*", "Microsoft.KeyVault/vaults/keys/*"],
                &[],
                [false, false, true],
            ),
        ] {
            assert_eq!(role(&[(yes, no)]), want, "{yes:?} without {no:?}");
        }
        // One set doesn't take away from another.
        assert_eq!(
            role(&[
                (&[KV], &[KV]),
                (&["Microsoft.KeyVault/vaults/secrets/setSecret/action"], &[])
            ]),
            [true, false, false]
        );
    }

    #[test]
    fn which_roles_matter() {
        let def = |name: &str, actions: &[&str]| RoleDefinition {
            name: name.into(),
            role_name: String::new(),
            sets: vec![PermissionSet {
                data_actions: actions.iter().map(|a| (*a).into()).collect(),
                ..PermissionSet::default()
            }],
        };
        let secrets_user = def(
            "4633458b-17de-408a-b874-0445c86b69e6",
            &["Microsoft.KeyVault/vaults/secrets/getSecret/action"],
        );
        assert!(secrets_user.has_key_vault_data_actions());
        assert!(!secrets_user.can_grant_itself_access(true));
        assert!(!secrets_user.can_grant_itself_access(false));
        assert!(def("x", &["*"]).has_key_vault_data_actions());
        assert!(
            !def(
                "x",
                &["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"]
            )
            .has_key_vault_data_actions()
        );
        let owner = def(&OWNER.to_ascii_uppercase(), &[]);
        assert!(owner.can_grant_itself_access(true));
        assert!(!owner.has_key_vault_data_actions());
        // `*` runs over `/`, so a role that names no provider reaches too.
        assert!(def("x", &["*/read"]).has_key_vault_data_actions());
        assert!(def("x", &["*/getSecret/action"]).has_key_vault_data_actions());
        assert!(!def("x", &["*/blobs/write"]).has_key_vault_data_actions());
        // One Keyring doesn't use itself still reaches the vault, unless any
        // one of the exclusions covers it.
        let storage = "Microsoft.KeyVault/vaults/storageaccounts/read";
        let mut role = def("x", &[storage]);
        assert!(role.has_key_vault_data_actions());
        role.sets[0].not_data_actions = vec!["Microsoft.Storage/*".into()];
        assert!(role.has_key_vault_data_actions());
        role.sets[0]
            .not_data_actions
            .push("Microsoft.KeyVault/vaults/storageaccounts/*".into());
        assert!(!role.has_key_vault_data_actions());
        assert!(!def("x", &["", " "]).has_key_vault_data_actions());
    }

    #[test]
    fn roles_that_can_grant_access_are_found_by_what_they_allow() {
        let list = |v: &[&str]| v.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>();
        let role = |sets: &[(&[&str], &[&str])]| RoleDefinition {
            name: "00000000-0000-0000-0000-00000000c0de".into(),
            role_name: String::new(),
            sets: sets
                .iter()
                .map(|(actions, not)| PermissionSet {
                    actions: list(actions),
                    not_actions: list(not),
                    ..PermissionSet::default()
                })
                .collect(),
        };
        // (actions, notActions), on an RBAC vault, on an access policy vault.
        type Case<'a> = (&'a [&'a str], &'a [&'a str], bool, bool);
        let cases: [Case<'_>; 11] = [
            // Role Based Access Control Administrator.
            (
                &["Microsoft.Authorization/roleAssignments/write", "*/read"],
                &[],
                true,
                true,
            ),
            // A custom role, any case, by wildcard.
            (&["microsoft.authorization/*"], &[], true, true),
            // Key Vault Contributor, who can have policies decide.
            (&["Microsoft.KeyVault/*"], &[], true, true),
            (
                &["Microsoft.KeyVault/vaults/accessPolicies/write"],
                &[],
                false,
                true,
            ),
            // A copy of Contributor under another ID.
            (&["*"], &["Microsoft.Authorization/*/Write"], true, true),
            // One that can't touch vaults either.
            (
                &["*"],
                &["Microsoft.Authorization/*", "Microsoft.KeyVault/*"],
                false,
                false,
            ),
            // PIM gives a role as well as anything does, now or to turn on.
            (
                &["Microsoft.Authorization/roleAssignmentScheduleRequests/write"],
                &[],
                true,
                true,
            ),
            (
                &["Microsoft.Authorization/roleEligibilityScheduleRequests/*"],
                &[],
                true,
                true,
            ),
            // Reader.
            (&["*/read"], &[], false, false),
            (
                &["Microsoft.Authorization/roleAssignments/read"],
                &[],
                false,
                false,
            ),
            (&[], &[], false, false),
        ];
        for (actions, not, rbac, policies) in cases {
            let r = role(&[(actions, not)]);
            assert_eq!(r.can_grant_itself_access(true), rbac, "{actions:?}");
            assert_eq!(r.can_grant_itself_access(false), policies, "{actions:?}");
        }
        // What one set leaves out doesn't take away from another.
        let two = role(&[
            (&["*"], &["Microsoft.Authorization/*"]),
            (&["Microsoft.Authorization/roleAssignments/*"], &[]),
        ]);
        assert!(two.can_grant_itself_access(true));
    }

    #[test]
    fn one_sets_not_data_actions_leave_the_others_alone() {
        let role = RoleDefinition {
            sets: vec![
                PermissionSet {
                    data_actions: vec!["Microsoft.KeyVault/vaults/secrets/*".into()],
                    ..PermissionSet::default()
                },
                PermissionSet {
                    data_actions: vec!["*".into()],
                    not_data_actions: vec!["Microsoft.KeyVault/*".into()],
                    ..PermissionSet::default()
                },
            ],
            ..RoleDefinition::default()
        };
        assert!(role.has_key_vault_data_actions());
        let other = RoleDefinition {
            sets: role.sets[1..].to_vec(),
            ..RoleDefinition::default()
        };
        assert!(!other.has_key_vault_data_actions());
    }

    #[test]
    fn wildcards_match_without_regard_to_case() {
        let get = "Microsoft.KeyVault/vaults/secrets/getSecret/action";
        assert!(action_matches(get, get));
        assert!(action_matches(
            "microsoft.keyvault/VAULTS/secrets/getsecret/ACTION",
            get
        ));
        assert!(action_matches("Microsoft.KeyVault/vaults/secrets/*", get));
        assert!(action_matches("Microsoft.KeyVault/vaults/*", get));
        assert!(action_matches("*", get));
        assert!(action_matches("Microsoft.KeyVault/*/action", get));
        assert!(action_matches(
            "Microsoft.KeyVault/vaults/*/read",
            "Microsoft.KeyVault/vaults/keys/read"
        ));
        assert!(!action_matches(
            "Microsoft.KeyVault/vaults/*/read",
            "Microsoft.KeyVault/vaults/keys/delete"
        ));
        assert!(!action_matches("Microsoft.KeyVault/vaults/keys/*", get));
        assert!(
            !action_matches("Microsoft.KeyVault/vaults/secrets", get),
            "no star: the whole action"
        );
        assert!(
            !action_matches("Microsoft.KeyVault/vaults/secrets/getSecret", get),
            "a prefix isn't a match"
        );
        assert!(
            !action_matches("Microsoft.KeyVault/vaults/secretsX/*", get),
            "a near name isn't a match"
        );
        assert!(!action_matches("", get));
        assert!(action_matches("a*b*c", "aXbYc"));
        assert!(!action_matches("a*b*c", "aXcYb"));
    }

    #[test]
    fn not_data_actions_take_away_from_their_own_role() {
        let set = |data: &[&str], not: &[&str]| PermissionSet {
            data_actions: data.iter().map(|a| (*a).into()).collect(),
            not_data_actions: not.iter().map(|a| (*a).into()).collect(),
            ..PermissionSet::default()
        };
        let get = "Microsoft.KeyVault/vaults/secrets/getSecret/action";
        let purge = "Microsoft.KeyVault/vaults/secrets/purge/action";
        let no_purge = set(
            &["Microsoft.KeyVault/vaults/secrets/*"],
            &["microsoft.keyvault/vaults/secrets/PURGE/*"],
        );
        assert!(no_purge.allows_data_action(get));
        assert!(!no_purge.allows_data_action(purge));
        let one = Permissions {
            sets: vec![no_purge.clone()],
        };
        assert!(!one.allows_data_action(purge));
        // Another role that allows it still does: notDataActions aren't a deny.
        let two = Permissions {
            sets: vec![no_purge, set(&["Microsoft.KeyVault/vaults/*"], &[])],
        };
        assert!(two.allows_data_action(purge));
        assert!(!set(&["*"], &["*"]).allows_data_action(get));
        assert!(!Permissions::default().allows_data_action(get));
    }

    #[test]
    fn parses_permissions() {
        let page: ListPage<PermissionSet> = serde_json::from_value(serde_json::json!({
            "value": [{
                "actions": ["Microsoft.KeyVault/vaults/*/read"],
                "notActions": [],
                "dataActions": ["Microsoft.KeyVault/vaults/secrets/readMetadata/action"],
                "notDataActions": []
            }, {"actions": ["*"]}]
        }))
        .unwrap();
        assert_eq!(page.value.len(), 2);
        assert_eq!(page.value[0].data_actions.len(), 1);
        assert!(page.value[1].data_actions.is_empty());
    }

    #[test]
    fn next_links_stay_on_arm() {
        let arm = "https://management.azure.com";
        assert!(same_origin(
            arm,
            "https://management.azure.com/subscriptions/x?skiptoken=1"
        ));
        assert!(same_origin(arm, "https://management.azure.com:443/x"));
        assert!(!same_origin(arm, "https://evil.example/x"));
        assert!(!same_origin(
            arm,
            "https://management.azure.com.evil.example/x"
        ));
        assert!(!same_origin(arm, "https://user@management.azure.com/x"));
        assert!(!same_origin(arm, "http://management.azure.com/x"));
        assert!(!same_origin(arm, "not a url"));
        assert!(same_origin(arm, "https://management.azure.com/a%20b"));
        for bad in [
            // A URL parser reads each of these as an address on ARM.
            "https:management.azure.com/x",
            "https:/management.azure.com/x",
            "https://management.azure.com/x\ny",
            "https://management.azure.com\\x",
            "https://management.azure.com/a/../x",
            "https://management.azure.com/./x",
            "https://management.azure.com/a/%2e%2e/x",
            "https://management.azure.com/a/.%2E/x",
        ] {
            assert!(!same_origin(arm, bad), "{bad:?}");
        }
    }

    #[test]
    fn parses_assignments_and_policies() {
        let page: ListPage<Wrapped<AssignmentProps>> = serde_json::from_value(serde_json::json!({
            "value": [{"properties": {
                "scope": VAULT, "roleDefinitionId": "/x/roleDefinitions/g",
                "principalId": "p", "principalType": "Group", "condition": "@Resource[x] StringEquals 'y'"
            }}, {"properties": {"scope": "/", "roleDefinitionId": "", "principalId": "q", "condition": null}}],
            "nextLink": null
        }))
        .unwrap();
        let rows: Vec<RoleAssignment> = page
            .value
            .into_iter()
            .map(|w| w.properties.into())
            .collect();
        assert!(rows[0].has_condition && rows[0].principal_type == "Group");
        assert!(!rows[1].has_condition && rows[1].principal_type.is_empty());

        let v: VaultReply = serde_json::from_value(serde_json::json!({"properties": {
            "enableRbacAuthorization": false,
            "accessPolicies": [{"tenantId": "t", "objectId": "o", "permissions": {"secrets": ["get", "list"], "keys": [], "storage": ["get"]}}]
        }}))
        .unwrap();
        let p = v.properties.access_policies.unwrap();
        assert_eq!(p[0].permissions.secrets, ["get", "list"]);
        assert!(p[0].permissions.certificates.is_empty());
        let none: VaultReply = serde_json::from_value(serde_json::json!({})).unwrap();
        assert!(none.properties.enable_rbac_authorization.is_none());
    }
}
