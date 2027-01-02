//! Sharing a secret (#286): a time-limited Key Vault Secrets User role
//! assignment on the one secret's scope, made with the sharer's own
//! on-behalf-of Management token. Keyring's managed identity makes no
//! assignment, and Keyring keeps nothing: what it knows about a share is
//! read back from Azure each time.
//!
//! - **With PIM:** `PUT {secret}/providers/Microsoft.Authorization/
//!   roleAssignmentScheduleRequests/{new GUID}` (api-version 2020-10-01),
//!   `requestType` `AdminAssign`, `scheduleInfo.expiration.type`
//!   `AfterDateTime` with `endDateTime`. Azure removes it at the end.
//! - **Without PIM** (the tenant has no licence for it):
//!   `PUT {secret}/providers/Microsoft.Authorization/roleAssignments/
//!   {new GUID}` (api-version 2022-04-01). Azure has no end date for
//!   these, so the `description` records it in a fixed form, and Keyring
//!   shows the share as overdue once the date has passed.
//!
//! Both carry the same fixed text, [`marker`]: as the PIM request's
//! `justification` and the plain assignment's `description`. That is how
//! Keyring tells its own shares from other assignments, and nothing else
//! is ever put in either.
//!
//! Shapes are from Microsoft's REST references for
//! `roleAssignmentScheduleRequests` (Create, List For Scope),
//! `roleAssignmentScheduleInstances` and `roleAssignments` (Create, Delete,
//! List For Scope), and "Grant permission to applications to access an
//! Azure key vault using Azure RBAC" for the per-secret scope.

use reqwest::Method;
use serde::{Deserialize, Serialize};

use crate::auth::session::Session;
use crate::azure::audit::is_safe_resource_id;
use crate::azure::authz::{AUTHORIZATION_API, is_guid, list_all, role_guid};
use crate::azure::client::acknowledged;
use crate::azure::pim::{Answer, Outcome, PIM_API, parse_time};
use crate::azure::{AzureClient, AzureError, Resource};

/// Key Vault Secrets User: read a secret's value. The only role Keyring
/// shares, fixed here and never taken from a form.
pub const SECRETS_USER: &str = "4633458b-17de-408a-b874-0445c86b69e6";

/// What starts every share's description and justification.
pub const MARKER_PREFIX: &str = "Shared by Keyring by ";

/// ARM's code when PIM isn't licensed in the tenant (Entra ID P2).
pub const LICENCE_REQUIRED: &str = "AadPremiumLicenseRequired";

/// The tenant has no licence for PIM, so nothing in it was made through PIM.
pub fn no_licence(e: &AzureError) -> bool {
    matches!(e, AzureError::Status { code: Some(c), .. } if c == LICENCE_REQUIRED)
}

/// The ARM scope of one secret: `{vault ID}/secrets/{name}`, built only
/// from a checked vault resource ID and a checked secret name.
pub fn secret_scope(vault_id: &str, name: &str) -> Option<String> {
    let v = vault_id.trim_end_matches('/');
    let is_vault = is_safe_resource_id(v)
        && v.to_ascii_lowercase()
            .rsplit_once("/providers/microsoft.keyvault/vaults/")
            .is_some_and(|(_, n)| crate::azure::vaults::is_valid_vault_name(n));
    (is_vault && crate::routes::vault_ctx::is_valid_object_name(name))
        .then(|| format!("{v}/secrets/{name}"))
}

/// The secret's name, if `scope` is exactly one secret in `vault_id`.
pub fn secret_in(scope: &str, vault_id: &str) -> Option<String> {
    let v = vault_id.trim_end_matches('/').to_ascii_lowercase();
    let s = scope.trim_end_matches('/');
    let rest = s.to_ascii_lowercase();
    let name_at = rest.strip_prefix(&format!("{v}/secrets/"))?.len();
    let name = &s[s.len() - name_at..];
    crate::routes::vault_ctx::is_valid_object_name(name).then(|| name.to_owned())
}

/// The fixed text on a share: `Shared by Keyring by <oid> until
/// <DD-MM-YYYY>`. No free text.
pub fn marker(sharer_oid: &str, until: i64) -> String {
    format!(
        "{MARKER_PREFIX}{} until {}",
        sharer_oid.to_ascii_lowercase(),
        crate::dates::format_dmy(until)
    )
}

/// Read [`marker`] back: the sharer's object ID and the end date (Unix
/// seconds, midnight UTC). `None` for anything not exactly that form.
pub fn read_marker(text: &str) -> Option<(String, i64)> {
    let rest = text.strip_prefix(MARKER_PREFIX)?;
    let (oid, date) = rest.split_once(" until ")?;
    if !is_guid(oid) || date.len() != 10 || !date.is_ascii() {
        return None;
    }
    let (d, m, y) = (&date[0..2], &date[3..5], &date[6..10]);
    let day = crate::dates::parse_iso_date(&format!("{y}-{m}-{d}"))?;
    // Exactly what [`marker`] writes, and nothing more.
    (marker(oid, day) == text).then(|| (oid.to_ascii_lowercase(), day))
}

/// How a share was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Path {
    /// A PIM schedule: Azure removes it at the end date.
    Pim,
    /// A plain role assignment: it stays until someone removes it.
    Plain,
}

impl Path {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pim => "pim",
            Self::Plain => "plain",
        }
    }
}

/// `2026-11-25T23:59:59Z`: the last second of the end date, UTC.
pub fn end_of_day(day: i64) -> String {
    let (y, m, d) = crate::dates::civil_from_days(day.div_euclid(86_400));
    format!("{y:04}-{m:02}-{d:02}T23:59:59Z")
}

fn role_definition_id(vault_id: &str) -> String {
    // Built-in roles can be named at any scope under the subscription.
    let sub = vault_id
        .trim_start_matches('/')
        .split('/')
        .take(2)
        .collect::<Vec<_>>()
        .join("/");
    format!("/{sub}/providers/Microsoft.Authorization/roleDefinitions/{SECRETS_USER}")
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScheduleBody<'a> {
    properties: ScheduleProps<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScheduleProps<'a> {
    principal_id: &'a str,
    role_definition_id: &'a str,
    request_type: &'static str,
    justification: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    schedule_info: Option<Schedule>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Schedule {
    start_date_time: String,
    expiration: Expiration,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Expiration {
    #[serde(rename = "type")]
    kind: &'static str,
    end_date_time: String,
}

#[derive(Deserialize, Default)]
struct StatusReply {
    #[serde(default)]
    properties: StatusProps,
}

#[derive(Deserialize, Default)]
struct StatusProps {
    #[serde(default)]
    status: Option<String>,
}

/// What a share request is made of, already checked.
#[derive(Debug, Clone)]
pub struct Grant<'a> {
    pub vault_id: &'a str,
    pub secret: &'a str,
    /// The recipient's object ID, confirmed through Graph.
    pub principal_id: &'a str,
    /// ARM's `principalType`: `User` or `Group`.
    pub principal_type: &'static str,
    pub sharer_oid: &'a str,
    /// The end date, Unix seconds at midnight UTC.
    pub until: i64,
}

impl Grant<'_> {
    fn checked(&self) -> Result<String, AzureError> {
        let scope = secret_scope(self.vault_id, self.secret).ok_or(AzureError::Unreadable)?;
        if !is_guid(self.principal_id)
            || !is_guid(self.sharer_oid)
            || !matches!(self.principal_type, "User" | "Group")
        {
            return Err(AzureError::Unreadable);
        }
        Ok(scope)
    }
}

/// PIM `AdminAssign` with an end date, at the secret's scope. Returns
/// ARM's `status` as an [`Outcome`].
pub async fn grant_pim(
    azure: &AzureClient,
    session: &Session,
    management_url: &str,
    g: &Grant<'_>,
) -> Result<Answer, AzureError> {
    let scope = g.checked()?;
    let role = role_definition_id(g.vault_id);
    let text = marker(g.sharer_oid, g.until);
    let body = ScheduleBody {
        properties: ScheduleProps {
            principal_id: g.principal_id,
            role_definition_id: &role,
            request_type: "AdminAssign",
            justification: &text,
            schedule_info: Some(Schedule {
                start_date_time: crate::audit::rfc3339_millis(std::time::SystemTime::now()),
                expiration: Expiration {
                    kind: "AfterDateTime",
                    end_date_time: end_of_day(g.until),
                },
            }),
        },
    };
    let url = format!(
        "{management_url}{scope}/providers/Microsoft.Authorization/roleAssignmentScheduleRequests/{}?api-version={PIM_API}",
        crate::audit::new_uuid()
    );
    let reply: StatusReply = azure
        .send_json(session, Resource::Management, Method::PUT, &url, &body)
        .await?;
    Answer::read(reply.properties.status)
}

/// PIM `AdminRemove` for a share Keyring made through PIM.
pub async fn revoke_pim(
    azure: &AzureClient,
    session: &Session,
    management_url: &str,
    vault_id: &str,
    secret: &str,
    principal_id: &str,
    sharer_oid: &str,
) -> Result<Answer, AzureError> {
    let scope = secret_scope(vault_id, secret).ok_or(AzureError::Unreadable)?;
    if !is_guid(principal_id) || !is_guid(sharer_oid) {
        return Err(AzureError::Unreadable);
    }
    let role = role_definition_id(vault_id);
    let text = format!("Revoked by Keyring by {}", sharer_oid.to_ascii_lowercase());
    let body = ScheduleBody {
        properties: ScheduleProps {
            principal_id,
            role_definition_id: &role,
            request_type: "AdminRemove",
            justification: &text,
            schedule_info: None,
        },
    };
    let url = format!(
        "{management_url}{scope}/providers/Microsoft.Authorization/roleAssignmentScheduleRequests/{}?api-version={PIM_API}",
        crate::audit::new_uuid()
    );
    let reply: StatusReply = azure
        .send_json(session, Resource::Management, Method::PUT, &url, &body)
        .await?;
    Answer::read(reply.properties.status)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AssignBody<'a> {
    properties: AssignProps<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AssignProps<'a> {
    principal_id: &'a str,
    principal_type: &'a str,
    role_definition_id: &'a str,
    description: &'a str,
}

#[derive(Deserialize)]
struct Named {
    #[serde(default)]
    name: String,
}

/// A plain role assignment at the secret's scope, with the fixed
/// description. Returns the new assignment's name (a GUID).
pub async fn grant_plain(
    azure: &AzureClient,
    session: &Session,
    management_url: &str,
    g: &Grant<'_>,
) -> Result<String, AzureError> {
    let scope = g.checked()?;
    let role = role_definition_id(g.vault_id);
    let text = marker(g.sharer_oid, g.until);
    let name = crate::audit::new_uuid();
    let body = AssignBody {
        properties: AssignProps {
            principal_id: g.principal_id,
            principal_type: g.principal_type,
            role_definition_id: &role,
            description: &text,
        },
    };
    let url = format!(
        "{management_url}{scope}/providers/Microsoft.Authorization/roleAssignments/{name}?api-version={AUTHORIZATION_API}"
    );
    let reply: Named = azure
        .send_json(session, Resource::Management, Method::PUT, &url, &body)
        .await?;
    Ok(if is_guid(&reply.name) {
        reply.name.to_ascii_lowercase()
    } else {
        name
    })
}

/// Remove a plain assignment by its name, at exactly the secret's scope.
pub async fn revoke_plain(
    azure: &AzureClient,
    session: &Session,
    management_url: &str,
    vault_id: &str,
    secret: &str,
    assignment: &str,
) -> Result<(), AzureError> {
    let scope = secret_scope(vault_id, secret).ok_or(AzureError::Unreadable)?;
    if !is_guid(assignment) {
        return Err(AzureError::Unreadable);
    }
    let url = format!(
        "{management_url}{scope}/providers/Microsoft.Authorization/roleAssignments/{}?api-version={AUTHORIZATION_API}",
        assignment.to_ascii_lowercase()
    );
    let body = azure
        .send(session, Resource::Management, Method::DELETE, &url, None)
        .await?;
    // 200 with the assignment, or 204 when it was already gone.
    acknowledged(Resource::Management, &Method::DELETE, &url, &body, true)
}

/// A role assignment as a share needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment {
    /// The assignment's name, a GUID, lower case.
    pub name: String,
    pub scope: String,
    /// The role's GUID, lower case.
    pub role: String,
    pub principal_id: String,
    pub principal_type: String,
    /// Set when the description is exactly Keyring's: (sharer, end date).
    pub keyring: Option<(String, i64)>,
}

use crate::azure::authz::Wrapped;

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
    description: Option<String>,
    /// Object IDs, from Azure's own record.
    #[serde(default)]
    created_by: Option<String>,
    #[serde(default)]
    updated_by: Option<String>,
}

/// [`read_marker`], when it was written by whom it names. Anyone who can
/// assign roles can put any text on an assignment or a request. Keyring's are
/// made as the sharer, so where Azure says that someone else made or changed
/// it, the text says nothing.
pub(super) fn marker_by(
    text: Option<&str>,
    azure_says: &[&Option<String>],
) -> Option<(String, i64)> {
    let (sharer, until) = read_marker(text?)?;
    azure_says
        .iter()
        .filter_map(|id| id.as_deref())
        .filter(|id| !id.is_empty())
        .all(|id| id.eq_ignore_ascii_case(&sharer))
        .then_some((sharer, until))
}

fn assignment(w: Wrapped<AssignmentProps>) -> Option<Assignment> {
    let p = w.properties;
    // One given above every subscription reaches here too.
    let safe = crate::azure::pim::is_known_scope(&p.scope);
    if !is_guid(&w.name) || !is_guid(&p.principal_id) || !safe {
        return None;
    }
    let role = role_guid(&p.role_definition_id)?.to_ascii_lowercase();
    Some(Assignment {
        name: w.name.to_ascii_lowercase(),
        scope: p.scope,
        role,
        principal_id: p.principal_id.to_ascii_lowercase(),
        principal_type: p
            .principal_type
            .filter(|t| t.bytes().all(|b| b.is_ascii_alphabetic()) && t.len() <= 32)
            .unwrap_or_default(),
        keyring: marker_by(p.description.as_deref(), &[&p.created_by, &p.updated_by]),
    })
}

/// Role assignments ARM lists for `scope` with `filter` (empty for none).
/// Rows with anything but plain IDs are dropped.
pub async fn assignments(
    azure: &AzureClient,
    session: &Session,
    management_url: &str,
    scope: &str,
    filter: &str,
) -> Result<Vec<Assignment>, AzureError> {
    if !is_safe_resource_id(scope) {
        return Err(AzureError::Unreadable);
    }
    let filter = if filter.is_empty() {
        String::new()
    } else {
        format!("&$filter={filter}")
    };
    let url = format!(
        "{management_url}{scope}/providers/Microsoft.Authorization/roleAssignments?api-version={AUTHORIZATION_API}{filter}"
    );
    let rows: Vec<Wrapped<AssignmentProps>> = list_all(azure, session, management_url, url).await?;
    Ok(rows.into_iter().filter_map(assignment).collect())
}

/// A share Keyring made through PIM, from its `AdminAssign` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PimShare {
    pub scope: String,
    pub principal_id: String,
    pub principal_type: String,
    /// The sharer, from the request's fixed justification.
    pub sharer: String,
    /// The end date from the justification, midnight UTC.
    pub until: i64,
    /// When the request was made, for telling a later share from an
    /// earlier revoke.
    pub created: Option<i64>,
}

/// Azure can take a few minutes to list the assignment that PIM made. One
/// that isn't there after this long has been removed.
const PIM_SETTLES: i64 = 15 * 60;

impl PimShare {
    /// Made so lately that Azure may not list its assignment yet.
    pub fn is_new(&self, now: i64) -> bool {
        self.created.is_some_and(|c| c + PIM_SETTLES >= now)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RequestProps {
    #[serde(default)]
    scope: String,
    #[serde(default)]
    role_definition_id: String,
    #[serde(default)]
    principal_id: String,
    #[serde(default)]
    principal_type: Option<String>,
    #[serde(default)]
    request_type: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    justification: Option<String>,
    #[serde(default)]
    created_on: Option<String>,
    #[serde(default)]
    requestor_id: Option<String>,
    #[serde(default)]
    schedule_info: Option<ScheduleInfo>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScheduleInfo {
    #[serde(default)]
    start_date_time: Option<String>,
    #[serde(default)]
    expiration: Option<Ends>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Ends {
    #[serde(default, rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    end_date_time: Option<String>,
    #[serde(default)]
    duration: Option<String>,
}

/// What PIM was asked to do to a share after it was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    /// The same role was given anew, so what was there before had ended.
    GivenAnew,
    Removed,
    GivenForGood,
    /// Its end was moved, to this when the request says so in a way that
    /// Keyring reads. Only `renewed` brings back one that had ended.
    Moved {
        to: Option<i64>,
        renewed: bool,
    },
}

impl RequestProps {
    fn change(&self) -> Option<Change> {
        let renewed = match self.request_type.as_deref()? {
            "AdminAssign" => return Some(Change::GivenAnew),
            "AdminRemove" => return Some(Change::Removed),
            "AdminRenew" => true,
            "AdminUpdate" | "AdminExtend" => false,
            _ => return None,
        };
        let info = self.schedule_info.as_ref();
        let Some(ends) = info.and_then(|i| i.expiration.as_ref()) else {
            return Some(Change::Moved { to: None, renewed });
        };
        if ends
            .kind
            .as_deref()
            .is_some_and(|k| k.eq_ignore_ascii_case("NoExpiration"))
        {
            return Some(Change::GivenForGood);
        }
        let at = |t: &Option<String>| t.as_deref().and_then(parse_time);
        let to = at(&ends.end_date_time).or_else(|| {
            let from = info
                .and_then(|i| at(&i.start_date_time))
                .or(at(&self.created_on))?;
            from.checked_add(crate::dates::iso_seconds(ends.duration.as_deref()?)?)
        });
        Some(Change::Moved { to, renewed })
    }
}

const DAY: i64 = 86_400;

/// Keyring's PIM shares among the schedule requests at `scope` (`filter`
/// `atScope()` at a secret, or `asRequestor()` at a vault): `AdminAssign`
/// of Key Vault Secrets User with Keyring's fixed justification, that PIM
/// accepted. What was asked for the same principal and scope since is taken
/// into account, whoever asked, if ARM lists it (see [`still_stands`]): with
/// `asRequestor()` only the signed-in person's own requests are, so a removal
/// by someone else shows at the secret but not in their own list.
pub async fn pim_shares(
    azure: &AzureClient,
    session: &Session,
    management_url: &str,
    scope: &str,
    filter: &str,
) -> Result<Vec<PimShare>, AzureError> {
    if !is_safe_resource_id(scope) || !matches!(filter, "atScope()" | "asRequestor()") {
        return Err(AzureError::Unreadable);
    }
    let url = format!(
        "{management_url}{scope}/providers/Microsoft.Authorization/roleAssignmentScheduleRequests?api-version={PIM_API}&$filter={filter}"
    );
    Ok(standing(
        list_all(azure, session, management_url, url).await?,
    ))
}

/// Something done to whatever one principal had at a scope, and when.
struct Later {
    scope: String,
    principal_id: String,
    at: Option<i64>,
    change: Change,
}

/// The shares still standing among PIM's schedule requests. Rows with
/// anything but plain IDs are dropped.
fn standing(rows: Vec<Wrapped<RequestProps>>) -> Vec<PimShare> {
    let mut shares: Vec<PimShare> = Vec::new();
    let mut later: Vec<Later> = Vec::new();
    for w in rows {
        let p = w.properties;
        let is_su =
            role_guid(&p.role_definition_id).is_some_and(|g| g.eq_ignore_ascii_case(SECRETS_USER));
        let done = p
            .status
            .as_deref()
            .is_some_and(|s| Outcome::of(s) == Some(Outcome::Done));
        if !is_su || !done || !is_guid(&p.principal_id) || !is_safe_resource_id(&p.scope) {
            continue;
        }
        let Some(change) = p.change() else { continue };
        let principal_id = p.principal_id.to_ascii_lowercase();
        let at = p.created_on.as_deref().and_then(parse_time);
        // `Revoked` on a request to assign means it was taken back.
        let made = change == Change::GivenAnew && p.status.as_deref() != Some("Revoked");
        let by_keyring = marker_by(p.justification.as_deref(), &[&p.requestor_id]);
        if let (true, Some((sharer, until))) = (made, by_keyring) {
            shares.push(PimShare {
                scope: p.scope.clone(),
                principal_id: principal_id.clone(),
                principal_type: p
                    .principal_type
                    .filter(|t| t.bytes().all(|b| b.is_ascii_alphabetic()) && t.len() <= 32)
                    .unwrap_or_default(),
                sharer,
                until,
                created: at,
            });
        }
        later.push(Later {
            scope: p.scope,
            principal_id,
            at,
            change,
        });
    }
    // The latest last, and one with no time as if it were.
    later.sort_by_key(|l| l.at.unwrap_or(i64::MAX));
    shares.retain_mut(|s| still_stands(s, &later));
    shares
}

/// Take `share` through what was done since, in order, and leave its end as
/// it is now. False once it is no share of Keyring's: it was taken back,
/// given for good, or the role was given anew. A change made after it had
/// ended was to somebody else's assignment and says nothing about this one.
fn still_stands(share: &mut PimShare, later: &[Later]) -> bool {
    let mut ends = share.until + DAY - 1;
    for l in later {
        if l.principal_id != share.principal_id || !l.scope.eq_ignore_ascii_case(&share.scope) {
            continue;
        }
        let since = l.at.zip(share.created).map(|(at, made)| at - made);
        match l.change {
            // Its own request is in the list too.
            Change::GivenAnew if since.is_some_and(|s| s > 0) => return false,
            Change::GivenAnew => {}
            _ if since.is_some_and(|s| s < 0) => {}
            Change::Moved { renewed: false, .. } if l.at.is_some_and(|at| at > ends) => {}
            Change::Moved { to, .. } => ends = to.unwrap_or(ends),
            Change::Removed | Change::GivenForGood => return false,
        }
    }
    share.until = ends.div_euclid(DAY) * DAY;
    true
}

/// The Azure code that means PIM can't be used for this share, so Keyring
/// makes a plain assignment instead: the tenant has no licence for it.
///
/// A PIM setting that refuses the request (multifactor sign-in, a shorter
/// longest time, a ticket) is not one: a plain assignment has no end date
/// and would step round the rule the organisation set, so the share is
/// refused and the page names the rule.
pub fn falls_back(err: &AzureError) -> bool {
    matches!(
        err,
        AzureError::Status { code: Some(c), .. } if c == LICENCE_REQUIRED
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const VAULT: &str =
        "/subscriptions/sub-a/resourceGroups/rg-kv/providers/Microsoft.KeyVault/vaults/kv-test";
    const OID: &str = "aaaaaaaa-0000-0000-0000-000000000001";
    const OTHER: &str = "aaaaaaaa-0000-0000-0000-000000000002";

    #[test]
    fn scopes_come_only_from_checked_parts() {
        assert_eq!(
            secret_scope(VAULT, "db-password").as_deref(),
            Some(&*format!("{VAULT}/secrets/db-password"))
        );
        for bad in ["", "-x", "a/b", "../x", "a b", "a?b"] {
            assert!(secret_scope(VAULT, bad).is_none(), "{bad}");
        }
        for bad in [
            "/subscriptions/s/resourceGroups/rg",
            "https://evil.example/subscriptions/s/providers/Microsoft.KeyVault/vaults/kv",
            "/subscriptions/s/providers/Microsoft.KeyVault/vaults/kv/../x",
            "/subscriptions/s/providers/Microsoft.KeyVault/vaults/k_v",
        ] {
            assert!(secret_scope(bad, "db").is_none(), "{bad}");
        }
        let s = secret_scope(VAULT, "db").unwrap();
        assert_eq!(secret_in(&s, VAULT).as_deref(), Some("db"));
        assert_eq!(
            secret_in(&s.to_ascii_uppercase(), VAULT).as_deref(),
            Some("DB")
        );
        assert!(secret_in(VAULT, VAULT).is_none());
        assert!(secret_in(&format!("{VAULT}/secrets/db/x"), VAULT).is_none());
        assert!(secret_in(&format!("{VAULT}/keys/db"), VAULT).is_none());
        assert!(role_definition_id(VAULT).starts_with("/subscriptions/sub-a/providers/"));
    }

    /// Nothing goes to Azure for a share unless everything in it is what it
    /// should be.
    #[test]
    fn a_share_is_checked_before_it_is_asked_for() {
        let good = Grant {
            vault_id: VAULT,
            secret: "db",
            principal_id: OTHER,
            principal_type: "User",
            sharer_oid: OID,
            until: 0,
        };
        assert_eq!(good.checked().unwrap(), format!("{VAULT}/secrets/db"));
        for bad in [
            Grant {
                secret: "../x",
                ..good
            },
            Grant {
                principal_id: "x",
                ..good
            },
            Grant {
                sharer_oid: "x",
                ..good
            },
            Grant {
                principal_type: "ServicePrincipal",
                ..good
            },
        ] {
            assert!(bad.checked().is_err());
        }
    }

    #[test]
    fn markers_are_fixed_form() {
        let day = crate::dates::parse_iso_date("2026-11-25").unwrap();
        let m = marker(OID, day);
        assert_eq!(
            m,
            "Shared by Keyring by aaaaaaaa-0000-0000-0000-000000000001 until 25-11-2026"
        );
        assert_eq!(read_marker(&m), Some((OID.to_owned(), day)));
        for bad in [
            "",
            "Shared by Keyring by x until 25-11-2026",
            "Shared by Keyring by aaaaaaaa-0000-0000-0000-000000000001 until 31-02-2026",
            "Shared by Keyring by aaaaaaaa-0000-0000-0000-000000000001 until 2026-11-25",
            "Shared by Keyring by aaaaaaaa-0000-0000-0000-000000000001 until 25-11-2026 and more",
            "shared by someone",
        ] {
            assert_eq!(read_marker(bad), None, "{bad}");
        }
        assert_eq!(end_of_day(day), "2026-11-25T23:59:59Z");
    }

    /// ARM's rows name who is shared with and what: one with an ID that
    /// isn't an ID is dropped, not shown or acted on.
    #[test]
    fn rows_with_anything_but_plain_ids_are_dropped() {
        let role = format!("/x/roleDefinitions/{SECRETS_USER}");
        let scope = secret_scope(VAULT, "db").unwrap();
        let day = crate::dates::parse_iso_date("2026-11-25").unwrap();
        let row = |name: &str, principal: &str, scope: &str, role: &str| {
            serde_json::json!({"name": name, "properties": {
                "scope": scope, "roleDefinitionId": role, "principalId": principal,
                "principalType": "User", "description": marker(OID, day),
                "requestType": "AdminAssign", "status": "Provisioned",
                "justification": marker(OID, day), "createdOn": "2026-11-18T00:00:00Z",
            }})
        };
        let good = row(OID, &OID.to_ascii_uppercase(), &scope, &role);
        let a = assignment(serde_json::from_value(good.clone()).unwrap()).unwrap();
        assert_eq!(a.principal_id, OID);
        assert_eq!(a.keyring, Some((OID.to_owned(), day)));
        let pim = |v: serde_json::Value| standing(vec![serde_json::from_value(v).unwrap()]);
        assert_eq!(pim(good).len(), 1);

        assert!(
            assignment(serde_json::from_value(row("x", OID, &scope, &role)).unwrap()).is_none()
        );
        for bad in [
            row(OID, "someone", &scope, &role),
            row(OID, OID, "/subscriptions/s/../t", &role),
            row(OID, OID, "", &role),
            row(OID, OID, &scope, "/x/roleDefinitions/owner"),
        ] {
            assert!(
                assignment(serde_json::from_value(bad.clone()).unwrap()).is_none(),
                "{bad}"
            );
            assert!(pim(bad.clone()).is_empty(), "{bad}");
        }
        // The text on one that Azure says someone else made, or changed, isn't
        // Keyring's. An older answer without the fields is taken as it is.
        let good = row(OID, OID, &scope, &role);
        for (field, who, ours) in [
            ("createdBy", OID.to_ascii_uppercase(), true),
            ("createdBy", String::new(), true),
            ("createdBy", OTHER.to_owned(), false),
            ("updatedBy", OTHER.to_owned(), false),
        ] {
            let mut v = good.clone();
            v["properties"][field] = who.clone().into();
            let a = assignment(serde_json::from_value(v).unwrap()).unwrap();
            assert_eq!(a.keyring.is_some(), ours, "{field} {who}");
            let mut v = good.clone();
            v["properties"]["requestorId"] = who.into();
            assert_eq!(pim(v).len(), usize::from(ours));
        }
        // PIM's list is only of the one role Keyring shares.
        let reader = "/x/roleDefinitions/21090545-7ca7-4776-b22c-e363652d74d2";
        assert!(pim(row(OID, OID, &scope, reader)).is_empty());
    }

    /// Whatever order ARM lists them in, a share stands unless it was taken
    /// back or removed after it was made.
    #[test]
    fn a_later_removal_ends_a_share_and_an_earlier_one_does_not() {
        let role = format!("/x/roleDefinitions/{SECRETS_USER}");
        let scope = secret_scope(VAULT, "db").unwrap();
        let day = crate::dates::parse_iso_date("2026-11-25").unwrap();
        let row = |kind: &str, status: &str, created: Option<&str>, scope: &str| {
            serde_json::json!({"name": OID, "properties": {
                "scope": scope, "roleDefinitionId": role, "principalId": OID,
                "requestType": kind, "status": status,
                "justification": marker(OID, day), "createdOn": created,
            }})
        };
        let count = |rows: &[&serde_json::Value]| {
            standing(
                rows.iter()
                    .map(|v| serde_json::from_value((*v).clone()).unwrap())
                    .collect(),
            )
            .len()
        };
        let early = Some("2026-11-18T01:00:00Z");
        let late = Some("2026-11-18T02:00:00Z");
        let share = row("AdminAssign", "Provisioned", early, &scope);
        for (removal, left, why) in [
            (row("AdminRemove", "Revoked", late, &scope), 0, "later"),
            (
                row("AdminRemove", "Revoked", early, &scope),
                0,
                "same second",
            ),
            (
                row("AdminRemove", "Revoked", None, &scope),
                0,
                "no time given",
            ),
            (
                row("AdminRemove", "Revoked", late, &scope.to_ascii_uppercase()),
                0,
                "scope in another case",
            ),
            (
                row("AdminRemove", "Failed", late, &scope),
                1,
                "never applied",
            ),
            (
                row("AdminRemove", "Revoked", late, &format!("{scope}2")),
                1,
                "another secret",
            ),
        ] {
            assert_eq!(count(&[&share, &removal]), left, "{why}");
            assert_eq!(count(&[&removal, &share]), left, "{why}, listed first");
        }
        let again = row("AdminAssign", "Provisioned", late, &scope);
        let removed = row("AdminRemove", "Revoked", early, &scope);
        assert_eq!(count(&[&again, &removed]), 1, "shared again since");
        assert_eq!(count(&[&row("AdminAssign", "Revoked", early, &scope)]), 0);
        assert_eq!(count(&[&row("AdminAssign", "Denied", early, &scope)]), 0);
        assert_eq!(
            count(&[&row("SelfActivate", "Provisioned", early, &scope)]),
            0
        );
    }

    /// An admin moves a share's end in the portal. The page has the new day,
    /// and one given for good isn't Keyring's to end any more.
    #[test]
    fn a_share_has_the_end_that_it_was_given_last() {
        let role = format!("/x/roleDefinitions/{SECRETS_USER}");
        let scope = secret_scope(VAULT, "db").unwrap();
        let day = |d: &str| crate::dates::parse_iso_date(d).unwrap();
        let row = |kind: &str, status: &str, at: &str, ends: Option<&str>| {
            serde_json::json!({"name": OID, "properties": {
                "scope": scope, "roleDefinitionId": role, "principalId": OID,
                "requestType": kind, "status": status, "createdOn": format!("2026-11-18T{at}:00Z"),
                "justification": if kind == "AdminAssign" { marker(OID, day("2026-11-25")) } else { "Longer".into() },
                "scheduleInfo": {"expiration": {
                    "type": if ends.is_some() { "AfterDateTime" } else { "NoExpiration" },
                    "endDateTime": ends,
                }},
            }})
        };
        let share = row(
            "AdminAssign",
            "Provisioned",
            "01:00",
            Some("2026-11-25T23:59:59Z"),
        );
        let longer = row(
            "AdminExtend",
            "Provisioned",
            "02:00",
            Some("2026-12-24T09:30:00Z"),
        );
        let shorter = row(
            "AdminUpdate",
            "Provisioned",
            "03:00",
            Some("2026-11-20T00:00:00Z"),
        );
        let for_good = row("AdminUpdate", "Provisioned", "04:00", None);
        let refused = row("AdminUpdate", "Denied", "05:00", None);
        let before = row("AdminUpdate", "Provisioned", "00:30", None);
        for (rows, until) in [
            (vec![&share], Some("2026-11-25")),
            (vec![&share, &longer], Some("2026-12-24")),
            (vec![&shorter, &longer, &share], Some("2026-11-20")),
            (vec![&share, &longer, &refused], Some("2026-12-24")),
            (vec![&before, &share], Some("2026-11-25")),
            (vec![&for_good, &share, &longer], None),
        ] {
            let rows = rows
                .into_iter()
                .map(|v| serde_json::from_value(v.clone()).unwrap());
            let ends: Vec<i64> = standing(rows.collect()).iter().map(|s| s.until).collect();
            assert_eq!(
                ends,
                until.map(day).into_iter().collect::<Vec<_>>(),
                "{until:?}"
            );
        }
    }

    /// The end of a request comes in three shapes. One that Keyring can't read
    /// leaves the end that it knows, and only `NoExpiration` means for good.
    #[test]
    fn an_end_is_a_time_a_length_or_none_at_all() {
        let change = |kind: &str, info: serde_json::Value| {
            let p: RequestProps = serde_json::from_value(serde_json::json!({
                "requestType": kind, "createdOn": "2026-11-18T00:00:00Z", "scheduleInfo": info,
            }))
            .unwrap();
            p.change()
        };
        let made = parse_time("2026-11-18T00:00:00Z").unwrap();
        let moved = |to: Option<i64>| Some(Change::Moved { to, renewed: false });
        for (info, want) in [
            (
                serde_json::json!({"expiration": {"type": "AfterDateTime", "endDateTime": "2026-11-20T00:00:00Z", "duration": null}}),
                moved(Some(made + 2 * DAY)),
            ),
            (
                serde_json::json!({"startDateTime": "2026-11-19T00:00:00Z", "expiration": {"type": "AfterDuration", "endDateTime": null, "duration": "P3D"}}),
                moved(Some(made + 4 * DAY)),
            ),
            (
                serde_json::json!({"expiration": {"type": "AfterDuration", "duration": "PT8H"}}),
                moved(Some(made + 8 * 3600)),
            ),
            (
                serde_json::json!({"expiration": {"type": "AfterDuration", "duration": "soon"}}),
                moved(None),
            ),
            (serde_json::json!({"expiration": null}), moved(None)),
            (serde_json::json!(null), moved(None)),
            (
                serde_json::json!({"expiration": {"type": "noExpiration"}}),
                Some(Change::GivenForGood),
            ),
        ] {
            assert_eq!(change("AdminUpdate", info.clone()), want, "{info}");
            assert_eq!(change("AdminRemove", info), Some(Change::Removed));
        }
        assert_eq!(change("SelfActivate", serde_json::json!(null)), None);
    }

    /// A share that ended stays ended, whatever somebody else does later with
    /// the same role for the same person: that is theirs to take away.
    #[test]
    fn a_share_that_ended_is_not_brought_back_by_another_assignment() {
        let role = format!("/x/roleDefinitions/{SECRETS_USER}");
        let scope = secret_scope(VAULT, "db").unwrap();
        let day = |d: &str| crate::dates::parse_iso_date(d).unwrap();
        // A request made on a day at noon. A share says who made it and until
        // when; anything else is an admin's.
        let row = |kind: &str, on: &str, share_until: Option<&str>, ends: Option<&str>| {
            let text = share_until.map_or("Needs it".to_owned(), |u| marker(OID, day(u)));
            serde_json::json!({"name": OID, "properties": {
                "scope": scope, "roleDefinitionId": role, "principalId": OTHER,
                "requestType": kind, "status": "Provisioned",
                "createdOn": format!("{on}T12:00:00Z"), "justification": text,
                "scheduleInfo": {"expiration": {
                    "type": if ends.is_some() { "AfterDateTime" } else { "NoExpiration" },
                    "endDateTime": ends.map(|e| format!("{e}T23:59:59Z")),
                }},
            }})
        };
        let end = Some("2026-12-31");
        let share = row(
            "AdminAssign",
            "2026-10-01",
            Some("2026-10-10"),
            Some("2026-10-10"),
        );
        let theirs = row("AdminAssign", "2026-11-01", None, None);
        let longer = row("AdminExtend", "2026-11-05", None, end);
        let updated = row("AdminUpdate", "2026-11-05", None, end);
        let renewed = row("AdminRenew", "2026-10-12", None, end);
        let in_time = row("AdminExtend", "2026-10-10", None, end);
        let again = row(
            "AdminAssign",
            "2026-11-01",
            Some("2026-11-20"),
            Some("2026-11-20"),
        );
        let early = row(
            "AdminAssign",
            "2026-10-05",
            Some("2026-11-20"),
            Some("2026-11-20"),
        );
        for (why, rows, until) in [
            ("alone", vec![&share], vec!["2026-10-10"]),
            ("given by an admin", vec![&share, &theirs], vec![]),
            ("and extended", vec![&share, &theirs, &longer], vec![]),
            (
                "their request isn't listed",
                vec![&share, &updated],
                vec!["2026-10-10"],
            ),
            (
                "extended on its last day",
                vec![&share, &in_time],
                vec!["2026-12-31"],
            ),
            (
                "renewed after its end",
                vec![&share, &renewed],
                vec!["2026-12-31"],
            ),
            (
                "renewed, then given anew",
                vec![&share, &renewed, &theirs],
                vec![],
            ),
            ("shared again", vec![&share, &again], vec!["2026-11-20"]),
            (
                "shared again before its end",
                vec![&share, &early],
                vec!["2026-11-20"],
            ),
            (
                "again, and extended",
                vec![&share, &again, &updated],
                vec!["2026-12-31"],
            ),
        ] {
            for turned in [false, true] {
                let mut rows: Vec<Wrapped<RequestProps>> = rows
                    .iter()
                    .map(|v| serde_json::from_value((*v).clone()).unwrap())
                    .collect();
                if turned {
                    rows.reverse();
                }
                let ends: Vec<i64> = standing(rows).iter().map(|s| s.until).collect();
                let want: Vec<i64> = until.iter().map(|u| day(u)).collect();
                assert_eq!(ends, want, "{why}");
            }
        }
    }

    #[test]
    fn only_licence_and_policy_fall_back() {
        let e = |status, code: &str| AzureError::Status {
            status,
            code: Some(code.into()),
            message: None,
            inner_message: None,
        };
        assert!(falls_back(&e(400, LICENCE_REQUIRED)));
        assert!(!falls_back(&e(400, crate::azure::pim::POLICY_FAILED)));
        assert!(!falls_back(&e(403, "AuthorizationFailed")));
        assert!(!falls_back(&AzureError::Unreadable));
    }

    #[test]
    fn requests_are_documented_shapes() {
        let day = crate::dates::parse_iso_date("2026-11-25").unwrap();
        let body = ScheduleBody {
            properties: ScheduleProps {
                principal_id: OID,
                role_definition_id: "/r",
                request_type: "AdminAssign",
                justification: "j",
                schedule_info: Some(Schedule {
                    start_date_time: "2026-11-18T00:00:00.000Z".into(),
                    expiration: Expiration {
                        kind: "AfterDateTime",
                        end_date_time: end_of_day(day),
                    },
                }),
            },
        };
        let v = serde_json::to_value(&body).unwrap();
        assert_eq!(v["properties"]["requestType"], "AdminAssign");
        assert_eq!(
            v["properties"]["scheduleInfo"]["expiration"],
            serde_json::json!({"type": "AfterDateTime", "endDateTime": "2026-11-25T23:59:59Z"})
        );
    }
}
