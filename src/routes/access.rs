//! Access: who can reach a vault or one of its items, from Azure role
//! assignments (active and PIM eligible) and, on older vaults, access
//! policies. Read through ARM as the signed-in person. Only reads, so it
//! writes no audit event.
//!
//! Principals are shown as object IDs and a type, with a link to the
//! portal. Keyring doesn't call Microsoft Graph, so it has no names.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use askama::Template;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::AppState;
use crate::auth::CurrentSession;
use crate::auth::session::Session;
use crate::azure::authz::{
    self, AccessPolicy, RoleAssignment, RoleDefinition, applies_at, distinct_roles, is_guid,
};
use crate::azure::pim::When;
use crate::azure::{AzureClient, AzureError};
use crate::csv::CsvWriter;
use crate::routes::assets::render;
use crate::routes::lifecycle::Kind;
use crate::routes::shell::{Section, Shell};
use crate::routes::vault_ctx;

/// Time for the whole read on the vault's Access page.
pub(crate) const PAGE_TIMEOUT: Duration = Duration::from_secs(20);
/// Time for the read on an item's page. It runs beside the item's own
/// reads, so the page waits no longer than this for it.
pub(crate) const ITEM_TIMEOUT: Duration = Duration::from_secs(5);
/// Most distinct roles looked up for one page.
pub(crate) const MAX_ROLES: usize = 50;
/// Role definitions read at once.
const ROLE_CONCURRENCY: usize = 6;

/// Where an assignment was made, relative to the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Origin {
    Item,
    Vault,
    ResourceGroup,
    Subscription,
    ManagementGroup,
    Root,
    /// Above the vault, but not a shape Keyring names.
    Above,
}

impl Origin {
    pub(crate) fn of(scope: &str, vault_id: &str) -> Self {
        let s = scope.trim_end_matches('/').to_ascii_lowercase();
        let v = vault_id.trim_end_matches('/').to_ascii_lowercase();
        if s.is_empty() {
            return Self::Root;
        }
        if s == v {
            return Self::Vault;
        }
        if s.starts_with(&format!("{v}/")) {
            return Self::Item;
        }
        if s.starts_with("/providers/microsoft.management/managementgroups/") {
            return Self::ManagementGroup;
        }
        let parts: Vec<&str> = s.trim_start_matches('/').split('/').collect();
        match parts.as_slice() {
            ["subscriptions", _] => Self::Subscription,
            ["subscriptions", _, "resourcegroups", _] => Self::ResourceGroup,
            _ => Self::Above,
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Item => "This item",
            Self::Vault => "The vault",
            Self::ResourceGroup => "Resource group",
            Self::Subscription => "Subscription",
            Self::ManagementGroup => "Management group",
            Self::Root => "Whole tenant",
            Self::Above => "Above the vault",
        }
    }
}

/// One person, group or app and one role they hold here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub principal_id: String,
    pub principal_type: &'static str,
    pub is_group: bool,
    /// Empty when Keyring has no portal page for this type.
    pub portal_url: String,
    pub role: String,
    pub origin: Origin,
    pub scope: String,
    /// A PIM eligible assignment: they can turn it on, but it isn't on.
    pub eligible: bool,
    /// The day from which they can, when that is still to come.
    pub eligible_from: Option<String>,
    /// See [`RoleDefinition::can_grant_itself_access`]. False for a role that
    /// wasn't read, of which nobody can tell.
    pub can_grant: bool,
    /// Its role couldn't be looked up.
    pub role_unread: bool,
    pub reach: Reach,
    pub has_condition: bool,
    /// A share Keyring made whose end date has passed, but which Azure
    /// hasn't removed (a plain assignment, #286). `DD-MM-YYYY`.
    pub overdue_share: Option<String>,
}

/// Which kinds of item a role reaches. All of them for one that can grant
/// itself more, or that couldn't be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Reach {
    pub secrets: bool,
    pub certificates: bool,
    pub keys: bool,
}

impl Reach {
    pub(crate) const ALL: Self = Self {
        secrets: true,
        certificates: true,
        keys: true,
    };

    fn of(role: &RoleDefinition) -> Self {
        Self {
            secrets: role.reaches("secrets"),
            certificates: role.reaches("certificates"),
            keys: role.reaches("keys"),
        }
    }

    fn collection(self, name: &str) -> bool {
        match name {
            "secrets" => self.secrets,
            "certificates" => self.certificates,
            "keys" => self.keys,
            _ => false,
        }
    }

    /// "keys only", for a role that doesn't reach every kind of item.
    fn only(self) -> Option<String> {
        let kinds: Vec<String> = ["secrets", "certificates", "keys"]
            .into_iter()
            .filter(|c| self.collection(c))
            .map(str::to_owned)
            .collect();
        match kinds.len() {
            0 => Some("no secret, certificate or key".into()),
            3 => None,
            _ => Some(format!("{} only", crate::text::and(&kinds))),
        }
    }
}

/// Where what an item holds is kept: a certificate's private key is in a
/// secret and a key of the same name.
pub(crate) fn collections(kind: Kind) -> &'static [&'static str] {
    match kind {
        Kind::Secret => &["secrets"],
        Kind::Certificate => &["certificates", "secrets", "keys"],
        Kind::Key => &["keys"],
    }
}

impl Entry {
    /// "Active", "Eligible", or from when it is eligible.
    pub(crate) fn assigned(&self) -> String {
        match &self.eligible_from {
            _ if !self.eligible => "Active".into(),
            Some(day) => format!("Eligible from {day}"),
            None => "Eligible".into(),
        }
    }

    /// Whether it reaches an item kept in `collections`. One made on a single
    /// item reaches that and nothing beside it.
    pub(crate) fn reaches(&self, collections: &[&str]) -> bool {
        let made_on = (self.origin == Origin::Item)
            .then(|| self.scope.trim_end_matches('/').rsplit('/').nth(1))
            .flatten();
        collections.iter().any(|c| {
            self.reach.collection(c) && made_on.is_none_or(|on| on.eq_ignore_ascii_case(c))
        })
    }

    /// The kinds it is limited to, for a list about the whole vault.
    pub(crate) fn only(&self) -> Option<String> {
        self.reach.only()
    }
}

/// One access policy, in plain words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PolicyRow {
    pub object_id: String,
    /// Only through this app (a compound identity).
    pub application_id: String,
    /// (kind, what it allows), for each kind with any permission.
    pub lines: Vec<(&'static str, String)>,
    pub reads_secret_values: bool,
}

/// Why something couldn't be shown, and what to ask for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unavailable {
    pub message: String,
    pub hint: String,
    pub status: StatusCode,
    pub outcome: crate::audit::Outcome,
    pub reason_code: String,
}

/// Everything the Access page or section shows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Access {
    /// Set when nothing could be read: shown in place of everything else.
    pub unavailable: Option<Unavailable>,
    /// `true` for Azure RBAC, `false` for access policies.
    pub rbac: bool,
    /// On the page of an item of this kind, rather than the vault's. For a
    /// certificate its secret and key count too.
    pub item: Option<Kind>,
    pub entries: Vec<Entry>,
    /// Set when role assignments couldn't be read: shown in place of them.
    pub assignments_unavailable: Option<Unavailable>,
    pub policies: Vec<PolicyRow>,
    /// Smaller things left out, such as eligible assignments.
    pub notes: Vec<String>,
    /// Role assignments are retained even when the definition lookup hits its limit.
    pub role_limit_note: Option<String>,
    /// Eligible assignments at or above the requested scope weren't read.
    pub eligible_unread: bool,
    /// Eligible assignments on single items weren't read.
    pub eligible_on_items_unread: bool,
    /// On the vault's page: how many made on a single item were left out of
    /// the list.
    pub on_items: usize,
}

impl Access {
    fn unavailable(
        status: StatusCode,
        outcome: crate::audit::Outcome,
        reason_code: impl Into<String>,
        message: impl Into<String>,
        hint: impl Into<String>,
    ) -> Self {
        Self {
            unavailable: Some(Unavailable {
                message: message.into(),
                hint: hint.into(),
                status,
                outcome,
                reason_code: reason_code.into(),
            }),
            ..Self::default()
        }
    }

    pub(crate) fn for_item(&self) -> bool {
        self.item.is_some()
    }

    pub(crate) fn for_certificate(&self) -> bool {
        self.item == Some(Kind::Certificate)
    }

    /// Where an assignment comes from, for the table.
    pub(crate) fn comes_from(&self, e: &Entry) -> &'static str {
        let on = |collection: &str| {
            e.scope
                .to_ascii_lowercase()
                .contains(&format!("/{collection}/"))
        };
        match e.origin {
            Origin::Item if self.for_certificate() && on("secrets") => {
                "Its secret (the private key)"
            }
            Origin::Item if self.for_certificate() && on("keys") => "Its key",
            other => other.label(),
        }
    }

    pub(crate) fn groups(&self) -> usize {
        self.entries.iter().filter(|e| e.is_group).count()
    }
}

const READER_HINT: &str = "the Reader role on the vault, its resource group or its subscription. Reader lets you see who has access without giving any access to the vault's contents.";

fn arm_status(e: &AzureError) -> StatusCode {
    match e {
        AzureError::Status { status: 403, .. } => StatusCode::FORBIDDEN,
        AzureError::Status { status: 404, .. } => StatusCode::NOT_FOUND,
        AzureError::Status { status: 429, .. } => StatusCode::SERVICE_UNAVAILABLE,
        AzureError::Token(
            crate::azure::TokenError::SignInAgain | crate::azure::TokenError::WantsMore { .. },
        ) => StatusCode::UNAUTHORIZED,
        AzureError::Token(
            crate::azure::TokenError::ConsentNeeded
            | crate::azure::TokenError::MfaStillNeeded { .. }
            | crate::azure::TokenError::PolicyNotMet { .. }
            | crate::azure::TokenError::Refused { .. },
        ) => StatusCode::FORBIDDEN,
        _ => StatusCode::BAD_GATEWAY,
    }
}

/// Plain words for a failed ARM read. Never Azure's message.
pub(crate) fn arm_reason(e: &AzureError) -> String {
    match e {
        AzureError::Status { status: 429, .. } => {
            "Azure was throttling requests. Try again in a minute".into()
        }
        AzureError::Status { status: 404, .. } => "Azure couldn't find the vault".into(),
        AzureError::Network(_) => "Keyring couldn't reach Azure Resource Manager".into(),
        AzureError::Token(t) => t.in_short().into(),
        AzureError::Unreadable => "Azure's answer wasn't one Keyring could read".into(),
        _ => "Azure returned an error".into(),
    }
}

fn principal(kind: &str, id: &str) -> (&'static str, bool, String) {
    let k = kind.to_ascii_lowercase();
    let (label, path) = match k.as_str() {
        "user" => (
            "User",
            "Microsoft_AAD_UsersAndTenants/UserProfileMenuBlade/~/overview/userId/",
        ),
        "group" => (
            "Group",
            "Microsoft_AAD_IAM/GroupDetailsMenuBlade/~/Overview/groupId/",
        ),
        "serviceprincipal" => (
            "App or managed identity",
            "Microsoft_AAD_IAM/ManagedAppMenuBlade/~/Overview/objectId/",
        ),
        "foreigngroup" => ("Group in another tenant", ""),
        "device" => ("Device", ""),
        "unknown" => ("Unknown (check in Entra ID)", ""),
        "" => ("Type not given", ""),
        _ => ("Other", ""),
    };
    let url = if !path.is_empty() && is_guid(id) {
        format!("https://portal.azure.com/#view/{path}{id}")
    } else {
        String::new()
    };
    (label, k == "group" || k == "foreigngroup", url)
}

/// Words for an access policy operation. Unknown ones are shown as Azure
/// names them.
fn op_words(kind: &str, op: &str) -> String {
    let o = op.to_ascii_lowercase();
    let w = match (kind, o.as_str()) {
        (_, "all") => "everything",
        ("secrets", "get") => "read values",
        ("keys", "get") => "read the public key",
        (_, "get") => "read",
        (_, "list") => "list",
        ("secrets", "set") => "set values",
        (_, "delete") => "delete",
        (_, "recover") => "recover",
        (_, "backup") => "back up",
        (_, "restore") => "restore",
        (_, "purge") => "purge",
        (_, "create") => "create",
        (_, "import") => "import",
        (_, "update") => "change details",
        (_, "rotate") => "rotate",
        (_, "getrotationpolicy") => "read the rotation policy",
        (_, "setrotationpolicy") => "change the rotation policy",
        (_, "decrypt") => "decrypt",
        (_, "encrypt") => "encrypt",
        (_, "unwrapkey") => "unwrap keys",
        (_, "wrapkey") => "wrap keys",
        (_, "sign") => "sign",
        (_, "verify") => "verify",
        (_, "release") => "release",
        (_, "managecontacts") => "manage contacts",
        (_, "getissuers") => "read issuers",
        (_, "listissuers") => "list issuers",
        (_, "setissuers") => "set issuers",
        (_, "deleteissuers") => "delete issuers",
        (_, "manageissuers") => "manage issuers",
        _ => return op.to_owned(),
    };
    w.to_owned()
}

/// `only` keeps what covers that kind of item. For a certificate that is
/// everything: its private key is held as a secret and a key.
fn policy_row(p: &AccessPolicy, only: Option<Kind>) -> PolicyRow {
    let only = only.filter(|k| *k != Kind::Certificate);
    let perms = &p.permissions;
    let kinds: [(&'static str, &str, Kind, &Vec<String>); 3] = [
        ("Secrets", "secrets", Kind::Secret, &perms.secrets),
        ("Keys", "keys", Kind::Key, &perms.keys),
        (
            "Certificates",
            "certificates",
            Kind::Certificate,
            &perms.certificates,
        ),
    ];
    let lines = kinds
        .iter()
        .filter(|(_, _, k, ops)| !ops.is_empty() && only.is_none_or(|o| o == *k))
        .map(|(label, key, _, ops)| {
            let words: Vec<String> = ops.iter().map(|o| op_words(key, o)).collect();
            (*label, words.join(", "))
        })
        .collect();
    let reads_secret_values = perms
        .secrets
        .iter()
        .any(|o| o.eq_ignore_ascii_case("get") || o.eq_ignore_ascii_case("all"));
    PolicyRow {
        object_id: p.object_id.clone(),
        application_id: p.application_id.clone().unwrap_or_default(),
        lines,
        reads_secret_values,
    }
}

/// Read every role used, a few at a time. A role that can't be read is
/// left out of the map.
pub(crate) async fn definitions(
    azure: &AzureClient,
    session: &Arc<Session>,
    management_url: &str,
    vault_id: &str,
    guids: Vec<String>,
) -> HashMap<String, RoleDefinition> {
    let permits = Arc::new(Semaphore::new(ROLE_CONCURRENCY));
    let mut set = JoinSet::new();
    for g in guids {
        let (azure, session, url, scope, permits) = (
            azure.clone(),
            session.clone(),
            management_url.to_owned(),
            vault_id.to_owned(),
            permits.clone(),
        );
        set.spawn(async move {
            let _permit = permits.acquire_owned().await;
            let r = authz::role_definition(&azure, &session, &url, &scope, &g).await;
            (g, r)
        });
    }
    let mut out = HashMap::new();
    while let Some(done) = set.join_next().await {
        match done {
            Ok((g, Ok(d))) => {
                out.insert(g, d);
            }
            Ok((_, Err(e))) => tracing::info!(error = %e, "couldn't read a role definition"),
            Err(_) => tracing::warn!("role definition read failed inside Keyring"),
        }
    }
    out
}

/// What to do with roles given on a single item, when reading a vault's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OnItems {
    LeaveOut,
    Count,
    List,
}

/// The role assignments that reach `scope`, with role names, filtered to
/// the roles that matter for a vault. For a certificate, roles given on the
/// secret and the key that hold its private key are added.
async fn assignments(
    state: &AppState,
    session: &Arc<Session>,
    vault_id: &str,
    scope: &str,
    only_can_grant: bool,
    on_items: OnItems,
    access: &mut Access,
) {
    let url = &state.config.management_url;
    // The list at the vault leaves out what was given on single items.
    let eligible_on_items = async {
        if on_items != OnItems::LeaveOut && !only_can_grant {
            Some(authz::eligible_assignments_below(&state.azure, session, url, scope).await)
        } else {
            None
        }
    };
    let read = async |scope: Option<&str>| match scope {
        Some(scope) => tokio::join!(
            authz::role_assignments(&state.azure, session, url, scope),
            authz::eligible_assignments(&state.azure, session, url, scope),
        ),
        None => (Ok(Vec::new()), Ok(Vec::new())),
    };
    // Same name as the certificate. Data roles don't count on an access
    // policy vault, so there is nothing to ask for there.
    let behind = ["secrets", "keys"].map(|collection| {
        let name = scope.rsplit('/').next().unwrap_or_default();
        (access.for_certificate() && !only_can_grant)
            .then(|| authz::item_scope(vault_id, collection, name))
    });
    let [secret, key] = behind.each_ref().map(Option::as_deref);
    let ((active, eligible), eligible_on_items, on_secret, on_key) = tokio::join!(
        read(Some(scope)),
        eligible_on_items,
        read(secret),
        read(key)
    );
    let active = match active {
        Ok(a) => a,
        Err(ref e @ AzureError::Status { status: 403, .. }) => {
            let (outcome, reason_code) = crate::audit::of_azure_error(e);
            access.assignments_unavailable = Some(Unavailable {
                message: "You can't read the role assignments here, so Keyring can't show who has access. That doesn't mean nobody has it.".into(),
                hint: READER_HINT.into(),
                status: StatusCode::FORBIDDEN,
                outcome,
                reason_code,
            });
            return;
        }
        Err(e) => {
            tracing::info!(error = %e, "couldn't read role assignments");
            let (outcome, reason_code) = crate::audit::of_azure_error(&e);
            access.assignments_unavailable = Some(Unavailable {
                message: format!(
                    "Keyring couldn't read the role assignments: {}.",
                    arm_reason(&e)
                ),
                hint: String::new(),
                status: arm_status(&e),
                outcome,
                reason_code,
            });
            return;
        }
    };
    access.eligible_unread = eligible.is_err();
    access.eligible_on_items_unread = matches!(&eligible_on_items, Some(Err(_)));
    let eligible = match eligible {
        Ok(e) => e,
        Err(AzureError::Status { status: 403, .. }) => {
            access
                .notes
                .push(format!("{NOT_ELIGIBLE} you can't read them here."));
            Vec::new()
        }
        Err(e) => {
            tracing::info!(error = %e, "couldn't read eligible role assignments");
            access
                .notes
                .push(format!("{NOT_ELIGIBLE} {}.", arm_reason(&e)));
            Vec::new()
        }
    };
    // Unless left out, assignments made on one item in the vault are kept
    // too, for the access review's per-item column.
    let keep = |a: &RoleAssignment| {
        applies_at(&a.scope, scope)
            || (on_items != OnItems::LeaveOut
                && !only_can_grant
                && Origin::of(&a.scope, vault_id) == Origin::Item)
    };
    let mut active: Vec<RoleAssignment> = active.into_iter().filter(keep).collect();
    let mut eligible: Vec<RoleAssignment> = eligible.into_iter().filter(keep).collect();
    match eligible_on_items {
        None => {}
        Some(Ok(list)) => {
            let on_item = |a: &RoleAssignment| Origin::of(&a.scope, vault_id) == Origin::Item;
            eligible.retain(|a| !on_item(a));
            eligible.extend(list.into_iter().filter(on_item));
        }
        // Said already when the other list failed too.
        Some(Err(_)) if access.eligible_unread => {}
        Some(Err(e)) => {
            tracing::info!(error = %e, "couldn't read eligible role assignments on items");
            access.notes.push(format!(
                "Eligible (PIM) roles given on a single item aren't listed: {}. The item's own page has them.",
                arm_reason(&e)
            ));
        }
    }
    let mut behind_unread = false;
    for (at, (more_active, more_eligible)) in [(secret, on_secret), (key, on_key)] {
        // Only what was given on it: the rest is in the lists above.
        let own = |a: &RoleAssignment| at.is_some_and(|s| a.scope.eq_ignore_ascii_case(s));
        for (from, to) in [(more_active, &mut active), (more_eligible, &mut eligible)] {
            match from {
                Ok(list) => to.extend(list.into_iter().filter(own)),
                Err(e) => {
                    tracing::info!(error = %e, "couldn't read the roles on a certificate's secret or key");
                    behind_unread = true;
                }
            }
        }
    }
    if behind_unread {
        access.notes.push("Some roles given on this certificate's secret or key couldn't be read, so people who can reach its private key that way may be missing.".into());
    }
    let now = crate::azure::secrets::now_ts();
    eligible.retain(|a| a.span.when(now) != When::Over);
    // Those only to be counted come after the rest, and have no word in the
    // notes: the page doesn't show them.
    let only_counted = |a: &RoleAssignment| {
        on_items == OnItems::Count && Origin::of(&a.scope, vault_id) == Origin::Item
    };
    let all = || active.iter().chain(eligible.iter());
    let mut guids = distinct_roles(all().filter(|a| !only_counted(a)));
    let others = distinct_roles(all().filter(|a| only_counted(a)));
    if guids.len() > MAX_ROLES {
        access.role_limit_note = Some(format!(
            "More than {MAX_ROLES} different roles are used here. Keyring looked up the first {MAX_ROLES}; assignments of the others are listed as \"Role not read\"."
        ));
        guids.truncate(MAX_ROLES);
    }
    let room = MAX_ROLES - guids.len();
    let more: Vec<String> = (others.into_iter().filter(|g| !guids.contains(g)))
        .take(room)
        .collect();
    guids.extend(more);
    let defs = definitions(&state.azure, session, url, vault_id, guids).await;
    let mut unread_roles = 0;
    let mut entries = Vec::new();
    for (a, is_eligible) in active
        .iter()
        .map(|a| (a, false))
        .chain(eligible.iter().map(|a| (a, true)))
    {
        let guid = authz::role_guid(&a.role_definition_id).map(str::to_ascii_lowercase);
        let def = guid.as_deref().and_then(|g| defs.get(g));
        let (role, can_grant, reach) = match def {
            Some(d) if d.can_grant_itself_access(!only_can_grant) => {
                (d.role_name.clone(), true, Reach::ALL)
            }
            Some(d) if d.has_key_vault_data_actions() && !only_can_grant => {
                (d.role_name.clone(), false, Reach::of(d))
            }
            Some(_) => continue,
            None => {
                unread_roles += usize::from(!only_counted(a));
                ("Role not read".to_owned(), false, Reach::ALL)
            }
        };
        if only_counted(a) {
            access.on_items += 1;
            continue;
        }
        let (principal_type, is_group, portal_url) = principal(&a.principal_type, &a.principal_id);
        entries.push(Entry {
            principal_id: a.principal_id.clone(),
            principal_type,
            is_group,
            portal_url,
            role: if role.is_empty() {
                guid.unwrap_or_default()
            } else {
                role
            },
            origin: Origin::of(&a.scope, vault_id),
            scope: a.scope.clone(),
            eligible: is_eligible,
            eligible_from: match a.span.when(now) {
                When::Later(t) if is_eligible => Some(crate::dates::format_date(t)),
                _ => None,
            },
            can_grant,
            role_unread: def.is_none(),
            reach,
            has_condition: a.has_condition,
            overdue_share: a
                .shared_until
                .filter(|u| *u < now.div_euclid(86_400) * 86_400)
                .map(crate::dates::format_date),
        });
    }
    if unread_roles > 0 {
        let (uses, reaches, listed) = if unread_roles == 1 {
            ("assignment uses", "it reaches", "It is")
        } else {
            ("assignments use", "they reach", "They are")
        };
        access.notes.push(format!(
            "{unread_roles} {uses} a role Keyring couldn't look up, so it can't tell whether {reaches} the vault's contents. {listed} listed as \"Role not read\"."
        ));
    }
    entries.sort_by(|a, b| {
        (
            a.origin,
            a.eligible,
            a.role.to_ascii_lowercase(),
            &a.principal_id,
        )
            .cmp(&(
                b.origin,
                b.eligible,
                b.role.to_ascii_lowercase(),
                &b.principal_id,
            ))
    });
    // An item's own page is about who reaches that item.
    if let Some(kind) = access.item {
        entries.retain(|e| e.reaches(collections(kind)));
    }
    access.entries = entries;
}

/// Starts the note that says why eligible assignments are missing.
const NOT_ELIGIBLE: &str = "Eligible (PIM) assignments aren't listed:";

/// Read who has access to `vault`, or to one item in it when `item` is
/// set. Never fails: anything that couldn't be read is in the result with
/// a reason.
async fn read(
    state: &AppState,
    session: &CurrentSession,
    vault: &str,
    item: Option<(Kind, &str)>,
    on_items: OnItems,
) -> Access {
    let vault_id = match super::audit::vault_id(state, session, vault).await {
        Ok(Some(id)) => id,
        Ok(None) => {
            return Access::unavailable(
                StatusCode::FORBIDDEN,
                crate::audit::Outcome::Denied,
                "not_listed",
                "Keyring couldn't find this vault in the list of vaults you can see in Azure, so it can't read who has access.",
                READER_HINT,
            );
        }
        Err(e) => {
            let (outcome, reason_code) = crate::audit::of_azure_error(&e);
            return Access::unavailable(
                arm_status(&e),
                outcome,
                reason_code,
                format!("Keyring couldn't look up the vault: {}.", arm_reason(&e)),
                "",
            );
        }
    };
    let url = &state.config.management_url;
    let auth = match authz::vault_authorisation(&state.azure, &session.0, url, &vault_id).await {
        Ok(a) => a,
        Err(ref e @ AzureError::Status { status: 403, .. }) => {
            let (outcome, reason_code) = crate::audit::of_azure_error(e);
            return Access::unavailable(
                StatusCode::FORBIDDEN,
                outcome,
                reason_code,
                "You can't read this vault's settings in Azure, so Keyring can't show who has access. That doesn't mean nobody has it.",
                READER_HINT,
            );
        }
        Err(e) => {
            tracing::info!(error = %e, "couldn't read the vault's access settings");
            let (outcome, reason_code) = crate::audit::of_azure_error(&e);
            return Access::unavailable(
                arm_status(&e),
                outcome,
                reason_code,
                format!(
                    "Keyring couldn't read the vault's settings: {}.",
                    arm_reason(&e)
                ),
                "",
            );
        }
    };
    let mut access = Access {
        rbac: auth.rbac,
        item: item.map(|(k, _)| k),
        ..Access::default()
    };
    let scope = match item {
        Some((kind, name)) => authz::item_scope(&vault_id, kind.plural(), name),
        None => vault_id.clone(),
    };
    if !auth.rbac {
        access.policies = auth
            .access_policies
            .iter()
            .map(|p| policy_row(p, item.map(|(k, _)| k)))
            .filter(|r| !r.lines.is_empty())
            .collect();
    }
    // On an access policy vault, data roles don't apply, but anyone who
    // can change the vault can add themselves a policy.
    assignments(
        state,
        &session.0,
        &vault_id,
        &scope,
        !auth.rbac,
        on_items,
        &mut access,
    )
    .await;
    access
}

/// [`read`] within `limit`. Past it, a reason in place of the list.
pub(crate) async fn read_within(
    state: &AppState,
    session: &CurrentSession,
    vault: &str,
    item: Option<(Kind, &str)>,
    limit: Duration,
) -> Access {
    read_limited(state, session, vault, item, OnItems::LeaveOut, limit).await
}

/// The vault's access with the assignments made on single items in it
/// kept too (their `origin` is [`Origin::Item`]), for the access review.
pub(crate) async fn with_items_within(
    state: &AppState,
    session: &CurrentSession,
    vault: &str,
    limit: Duration,
) -> Access {
    read_limited(state, session, vault, None, OnItems::List, limit).await
}

async fn read_limited(
    state: &AppState,
    session: &CurrentSession,
    vault: &str,
    item: Option<(Kind, &str)>,
    on_items: OnItems,
    limit: Duration,
) -> Access {
    match tokio::time::timeout(limit, read(state, session, vault, item, on_items)).await {
        Ok(a) => a,
        Err(_) => Access {
            item: item.map(|(k, _)| k),
            ..Access::unavailable(
                StatusCode::GATEWAY_TIMEOUT,
                crate::audit::Outcome::Failed,
                "timeout",
                format!(
                    "Azure didn't answer within {} seconds, so Keyring stopped waiting. Refresh the page to try again.",
                    limit.as_secs()
                ),
                "",
            )
        },
    }
}

/// For the secret, certificate and key pages.
pub(crate) async fn for_item(
    state: &AppState,
    session: &CurrentSession,
    vault: &str,
    kind: Kind,
    name: &str,
) -> Access {
    read_within(state, session, vault, Some((kind, name)), ITEM_TIMEOUT).await
}

#[derive(Template)]
#[template(path = "access.html")]
struct AccessPage {
    shell: Shell,
    vault: String,
    access: Access,
    csv_url: String,
    review_url: String,
}

pub(super) async fn page(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
) -> crate::routes::error::PageResult {
    let (vault, shell) = vault_ctx::path_vault(&session, shell, Section::Access, &vault)?;
    // Who can reach the vault is the page's subject. The rest are counted, and
    // are in the CSV.
    let access = read_limited(&state, &session, &vault, None, OnItems::Count, PAGE_TIMEOUT).await;
    Ok(render(&AccessPage {
        csv_url: vault_ctx::vault_path(&vault, "/access.csv"),
        review_url: vault_ctx::vault_path(&vault, "/access/review"),
        shell,
        vault,
        access,
    })
    .into_response())
}

/// What neither page nor file ever has. The page says it once, at the top.
pub(crate) const NEVER_READ: &str = "Keyring doesn't read deny assignments, which can block somebody listed here, or who is in each group";

/// CSV of the vault's access list. Fields are formula-guarded.
pub(crate) fn to_csv(access: &Access) -> String {
    let mut w = CsvWriter::with_header(
        "Principal object ID,Principal type,Role or permissions,Assignment,Comes from,Scope,Can grant itself access,Condition,Notes\r\n",
        (access.entries.len() + access.policies.len()) * 128 + 256,
    );
    for e in &access.entries {
        w.field(&e.principal_id);
        w.field(e.principal_type);
        let overdue = |day: &String| format!("shared through Keyring until {day}, OVERDUE");
        let only = e.only().filter(|_| e.origin != Origin::Item);
        let marks = [only, e.overdue_share.as_ref().map(overdue)];
        let marks: Vec<String> = marks.into_iter().flatten().collect();
        w.field(&e.role);
        w.field(&e.assigned());
        // The scope says which.
        w.field(match e.origin {
            Origin::Item => "One item",
            other => other.label(),
        });
        w.field(&e.scope);
        w.raw(match (e.role_unread, e.can_grant) {
            (true, _) => "Not known",
            (false, true) => "Yes",
            (false, false) => "No",
        });
        w.raw(if e.has_condition { "Yes" } else { "No" });
        w.field(&marks.join("; "));
        w.end_row();
    }
    for p in &access.policies {
        let perms: Vec<String> = p.lines.iter().map(|(k, w)| format!("{k}: {w}")).collect();
        let who = if p.application_id.is_empty() {
            "Type not given".to_owned()
        } else {
            format!("Only through app {}", p.application_id)
        };
        w.field(&p.object_id);
        w.field(&who);
        w.field(&perms.join("; "));
        w.raw("Access policy");
        w.raw("The vault");
        w.raw("");
        w.raw("No");
        w.raw("No");
        w.raw("");
        w.end_row();
    }
    let not_read = access
        .assignments_unavailable
        .iter()
        .map(|u| ("NOT READ", u.message.as_str()))
        .chain(
            access
                .notes
                .iter()
                .map(|note| ("PARTLY READ", note.as_str())),
        )
        .chain(
            access
                .role_limit_note
                .as_deref()
                .map(|why| ("CUT OFF", why)),
        )
        .chain([("NOTE", NEVER_READ)]);
    for (what, note) in not_read {
        w.raw(what);
        w.raw("");
        w.field(note);
        for _ in 3..9 {
            w.raw("");
        }
        w.end_row();
    }
    w.into_string()
}

pub(super) async fn csv(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
) -> crate::routes::error::PageResult {
    let (vault, shell) = vault_ctx::path_vault(&session, shell, Section::Access, &vault)?;
    // The whole list, as the access review says it is.
    let access = with_items_within(&state, &session, &vault, PAGE_TIMEOUT).await;
    // Nothing read at all: the page's explanation, never an empty file
    // that reads as "nobody has access".
    if access.unavailable.is_some()
        || (access.assignments_unavailable.is_some() && access.policies.is_empty())
    {
        let (status, outcome, reason_code) = access
            .unavailable
            .as_ref()
            .or(access.assignments_unavailable.as_ref())
            .map_or(
                (StatusCode::FORBIDDEN, crate::audit::Outcome::Denied, ""),
                |u| (u.status, u.outcome, u.reason_code.as_str()),
            );
        crate::audit::end(outcome, reason_code);
        let page = AccessPage {
            csv_url: vault_ctx::vault_path(&vault, "/access.csv"),
            review_url: vault_ctx::vault_path(&vault, "/access/review"),
            shell,
            vault,
            access,
        };
        return Ok((status, render(&page)).into_response());
    }
    Ok(crate::routes::forms::csv_response(
        &format!("keyring-access-{vault}.csv"),
        to_csv(&access),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::azure::authz::PolicyPermissions;

    const VAULT: &str =
        "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv";

    #[test]
    fn origins() {
        assert_eq!(Origin::of(VAULT, VAULT), Origin::Vault);
        assert_eq!(
            Origin::of(&format!("{VAULT}/secrets/db"), VAULT),
            Origin::Item
        );
        assert_eq!(
            Origin::of("/subscriptions/S1/resourceGroups/RG", VAULT),
            Origin::ResourceGroup
        );
        assert_eq!(Origin::of("/subscriptions/s1", VAULT), Origin::Subscription);
        assert_eq!(Origin::of("/", VAULT), Origin::Root);
        assert_eq!(
            Origin::of("/providers/Microsoft.Management/managementGroups/mg", VAULT),
            Origin::ManagementGroup
        );
    }

    #[test]
    fn portal_links_only_for_known_types_and_guids() {
        let id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let (label, group, url) = principal("Group", id);
        assert_eq!(label, "Group");
        assert!(group);
        assert!(url.starts_with("https://portal.azure.com/#view/") && url.ends_with(id));
        assert!(principal("User", "not-a-guid\"><x").2.is_empty());
        assert!(principal("", id).2.is_empty());
        assert_eq!(
            principal("ServicePrincipal", id).0,
            "App or managed identity"
        );
        let (unknown_label, unknown_group, unknown_url) = principal("Unknown", id);
        assert_eq!(unknown_label, "Unknown (check in Entra ID)");
        assert!(!unknown_group);
        assert!(unknown_url.is_empty());
    }

    #[test]
    fn policies_in_plain_words() {
        let p = AccessPolicy {
            object_id: "o".into(),
            application_id: None,
            permissions: PolicyPermissions {
                secrets: vec!["Get".into(), "List".into()],
                keys: vec!["all".into()],
                certificates: vec![],
            },
        };
        let row = policy_row(&p, None);
        assert_eq!(
            row.lines,
            [
                ("Secrets", "read values, list".to_owned()),
                ("Keys", "everything".to_owned())
            ]
        );
        assert!(row.reads_secret_values);
        let keys_only = policy_row(&p, Some(Kind::Key));
        assert_eq!(keys_only.lines.len(), 1);
        assert_eq!(
            policy_row(&p, Some(Kind::Certificate)).lines,
            row.lines,
            "what reaches its private key's secret and key counts"
        );
        assert_eq!(policy_row(&p, Some(Kind::Secret)).lines.len(), 1);
    }

    /// Every permission that an access policy can give has words of its own,
    /// however Azure writes it.
    /// <https://learn.microsoft.com/rest/api/keyvault/keyvault/vaults/create-or-update>
    #[test]
    fn every_policy_permission_has_words() {
        for (kind, all) in [
            (
                "secrets",
                "all backup delete get list purge recover restore set",
            ),
            (
                "keys",
                "all backup create decrypt delete encrypt get getrotationpolicy import list purge recover release restore rotate setrotationpolicy sign unwrapKey update verify wrapKey",
            ),
            (
                "certificates",
                "all backup create delete deleteissuers get getissuers import list listissuers managecontacts manageissuers purge recover restore setissuers update",
            ),
        ] {
            let ops: Vec<&str> = all.split(' ').collect();
            let words: Vec<String> = ops.iter().map(|op| op_words(kind, op)).collect();
            let distinct: std::collections::BTreeSet<_> = words.iter().collect();
            assert_eq!(distinct.len(), ops.len(), "{kind}: {words:?}");
            for (op, words) in ops.iter().zip(&words) {
                assert_eq!(op_words(kind, &op.to_uppercase()), *words, "{kind} {op}");
                // A single plain word may stay as it is, a joined one not.
                let joined = ["issuers", "contacts", "policy", "Key"];
                let joined = joined.iter().any(|j| op.ends_with(j));
                assert!(words.contains(' ') || !joined, "{kind} {op}: {words}");
            }
        }
        assert_eq!(op_words("secrets", "Teleport"), "Teleport", "a new one");
    }

    /// Why a read failed is said without a word of Azure's.
    #[test]
    fn each_failed_read_has_its_own_reason() {
        let status = |status| AzureError::Status {
            status,
            code: Some("Code".into()),
            message: Some("private detail".into()),
            inner_message: None,
        };
        let token = AzureError::Token(crate::azure::TokenError::SignInAgain);
        let failures = [
            status(429),
            status(404),
            status(500),
            AzureError::Network("private detail".into()),
            token,
            AzureError::Unreadable,
        ];
        let reasons: Vec<String> = failures.iter().map(arm_reason).collect();
        let distinct: std::collections::BTreeSet<_> = reasons.iter().collect();
        assert_eq!(distinct.len(), failures.len(), "{reasons:?}");
        for r in &reasons {
            assert!(!r.contains("private detail") && !r.ends_with('.'), "{r}");
        }
    }

    #[test]
    fn csv_guards_formulas_and_says_what_it_left_out() {
        let access = Access {
            rbac: true,
            entries: vec![Entry {
                principal_id: "=cmd()".into(),
                principal_type: "User",
                is_group: false,
                portal_url: String::new(),
                role: "Key Vault Secrets User".into(),
                origin: Origin::Vault,
                scope: VAULT.into(),
                eligible: true,
                eligible_from: None,
                can_grant: false,
                role_unread: false,
                reach: Reach::ALL,
                has_condition: false,
                overdue_share: None,
            }],
            notes: vec!["Eligible (PIM) assignments aren't listed.".into()],
            ..Access::default()
        };
        let csv = to_csv(&access);
        assert!(csv.contains("'=cmd()"));
        assert!(csv.contains(",Eligible,The vault,"));
        assert!(csv.contains("PARTLY READ,,Eligible (PIM)"));
        // Nobody can tell of a role that wasn't read, and a "No" there would
        // clear somebody who may well be able to.
        for (unread, can, says) in [
            (true, false, "Not known"),
            (false, true, "Yes"),
            (false, false, "No"),
        ] {
            let mut a = access.clone();
            a.entries[0].role_unread = unread;
            a.entries[0].can_grant = can;
            let row = to_csv(&a).lines().nth(1).unwrap().to_owned();
            assert!(row.ends_with(&format!(",{says},No,")), "{row}");
        }
    }
}
