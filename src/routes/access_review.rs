//! Access review: one page and one CSV per vault, for a reviewer to export
//! each quarter. A row per secret, certificate and key, with its owner,
//! description, expiry, when its value last changed, who used it in the
//! last 90 days, who has access to it and what its rotation tags claim.
//!
//! It only reads, as the signed-in person, so like the access view and the
//! audit reports it writes none of Keyring's own audit events. It never
//! reads a value: the lists are list calls, the access is ARM's role
//! assignments and the vault resource, and "used by" is one query per Log
//! Analytics workspace the vault logs to, whatever the number of items
//! (see [`crate::azure::access_review`]).
//!
//! The three reads run side by side, each within the fan-out's limits, so
//! the page comes back inside the request limit with what it has. What it
//! couldn't read is said once at the top and marked on every cell it
//! touches ("Not known"), on the page and in the CSV, so neither can pass
//! for a full report when it isn't one. An empty cell never reads as
//! "unused" or "nobody has access".

use std::collections::HashMap;

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;

use crate::AppState;
use crate::age::{self, Band};
use crate::auth::CurrentSession;
use crate::azure::AzureError;
use crate::azure::access_review::{self as review, Answer, ItemUse, ReviewQuery};
use crate::azure::audit;
use crate::azure::fanout::{self, Limits};
use crate::azure::secrets::now_ts;
use crate::azure::used_by::{self, Caller};
use crate::csv::CsvWriter;
use crate::dates;
use crate::expiry::{Group, Item, ItemType};
use crate::owner;
use crate::rotation::Rotation;
use crate::routes::access::{self, Access, Entry, Origin, PolicyRow};
use crate::routes::assets::render;
use crate::routes::lifecycle::Kind;
use crate::routes::paging::{PageQuery, Pager, paginate};
use crate::routes::shell::{Section, Shell};
use crate::routes::used_by::{
    CallerRow, HINT_ARRIVED, HINT_LOGGING, HINT_READER, HINT_WORKSPACE, first_event, incomplete_log,
};
use crate::routes::vault_ctx;

/// Most access entries in one CSV cell, before "and N more".
pub(crate) const MAX_ACCESS_IN_CELL: usize = 50;

/// "Used by" for the whole report: what was looked at, and what wasn't.
#[derive(Debug, Default)]
pub(crate) struct Usage {
    /// Why nothing could be told about any item. `None` when some of the
    /// log was read and events from the vault were found.
    pub unavailable: Option<String>,
    /// What to ask for. May be empty.
    pub hint: String,
    /// Gaps in what was read, in plain words. Any gap marks every empty
    /// cell "Not known".
    pub notes: Vec<(&'static str, String)>,
    /// Workspaces the vault logs to. Zero when not known.
    pub workspaces: usize,
    pub answered: usize,
    pub newest: String,
    /// Time of the first event from the vault that any workspace has.
    pub oldest: String,
    /// Unix seconds of that event, when it leaves part of the 90 days out.
    since: Option<i64>,
    answers: Vec<Answer>,
}

impl Usage {
    fn unavailable(mut self, why: impl Into<String>, hint: &str) -> Self {
        self.unavailable = Some(why.into());
        self.hint = hint.to_owned();
        self
    }

    /// What was looked at, when the workspaces are known.
    pub(crate) fn coverage(&self) -> Option<String> {
        crate::routes::used_by::coverage_text(
            review::DAYS,
            self.answered,
            self.answers
                .iter()
                .filter(|a| a.incomplete || a.cut_at.is_some())
                .count(),
            self.workspaces,
            &self.oldest,
            &self.newest,
        )
    }

    /// The day the vault's log starts, when that is later than the 90 days.
    pub(crate) fn since(&self) -> Option<String> {
        self.since.map(dates::format_date)
    }

    pub(crate) fn limits(&self) -> &'static str {
        "Only allowed reads of a secret's value, reads of a certificate's backing secret (its private key) and key operations (sign, verify, wrap, unwrap, encrypt, decrypt) that the vault's diagnostic setting sends to Log Analytics are counted. Events can take a while to arrive, and nothing from before the setting was turned on, or past the workspace's retention, is there. The log is read from the table the setting names now, and from the other one for the time before that starts. Listing an item or reading its properties isn't counted. When a vault logs to more than one workspace, each has its own copy of the log, so counts are the highest any one of them has, and can be low if one is missing events."
    }

    /// The callers of one item, from every workspace that answered.
    fn of(&self, kind: ItemType, name: &str) -> UseCell {
        if self.unavailable.is_some() {
            return UseCell::NotKnown;
        }
        let name = name.to_ascii_lowercase();
        let keys: Vec<(String, String)> = match kind {
            ItemType::Secret => vec![(review::SECRET.into(), name)],
            ItemType::Key => vec![(review::KEY.into(), name)],
            // A certificate's private key is read through its backing
            // secret, and signing goes through its backing key.
            ItemType::Certificate => vec![
                (review::SECRET.into(), name.clone()),
                (review::KEY.into(), name),
            ],
        };
        let mut lists: Vec<Vec<Caller>> = Vec::new();
        let (mut more, mut cut) = (false, false);
        for k in &keys {
            let mut copies: Vec<Vec<Caller>> = Vec::new();
            for a in &self.answers {
                cut |= a.cut_before(k);
                if let Some(ItemUse { callers, capped }) = a.items.get(k) {
                    more |= *capped;
                    copies.push(callers.clone());
                }
            }
            lists.push(used_by::merge(copies).0);
        }
        let mut callers = used_by::add(lists);
        if callers.len() > review::MAX_PER_ITEM {
            callers.truncate(review::MAX_PER_ITEM);
            more = true;
        }
        let gaps = !self.notes.is_empty() || cut;
        if callers.is_empty() {
            return if gaps {
                UseCell::NotKnown
            } else {
                UseCell::NoneFound { since: self.since }
            };
        }
        UseCell::Callers {
            callers: callers.iter().map(CallerRow::from).collect(),
            more,
            gaps,
        }
    }
}

/// One item's "used by" cell.
pub(crate) enum UseCell {
    /// The log couldn't tell, or some of it is missing and nothing was found.
    NotKnown,
    /// Every workspace answered in full and none had a use of it, since
    /// the vault's first event when that leaves part of the period out.
    NoneFound { since: Option<i64> },
    Callers {
        callers: Vec<CallerRow>,
        /// More callers than [`review::MAX_PER_ITEM`].
        more: bool,
        /// Some of the log is missing, so there may be others.
        gaps: bool,
    },
}

impl UseCell {
    /// What the page says for [`Self::NoneFound`].
    pub(crate) fn none_found(&self) -> String {
        match self {
            Self::NoneFound { since: Some(t) } => {
                format!("None found since {}", dates::format_date(*t))
            }
            _ => "None found".to_owned(),
        }
    }

    fn csv(&self) -> String {
        match self {
            Self::NotKnown => "NOT KNOWN: see the notes at the end".into(),
            Self::NoneFound { since: None } => "None found in the available logs".into(),
            Self::NoneFound { since: Some(t) } => format!(
                "None found in the available logs, whose first event is from {}",
                dates::iso_date(*t)
            ),
            Self::Callers {
                callers,
                more,
                gaps,
            } => {
                let mut list: Vec<String> = callers
                    .iter()
                    .map(|c| {
                        let mut s = format!("{} ({}", c.who, c.kind);
                        if !c.object_id.is_empty() {
                            s.push_str(&format!(", object ID {}", c.object_id));
                        }
                        if let Some(n) = c.reads {
                            s.push_str(&format!(", {n} uses"));
                        } else {
                            s.push_str(", use count not known");
                        }
                        s.push_str(&format!(", last {})", c.last));
                        s
                    })
                    .collect();
                if *more {
                    list.push(format!(
                        "and more: only the {} most recent are listed",
                        review::MAX_PER_ITEM
                    ));
                }
                if *gaps {
                    list.push("some of the log is missing, so there may be others".into());
                }
                list.join("; ")
            }
        }
    }
}

/// One item's "access on this item" cell.
pub(crate) enum AccessCell {
    NotKnown,
    /// No assignment is made on the item itself: what reaches it is the
    /// vault's. False when only the active ones could be read, so somebody may
    /// be eligible for a role on it.
    AsVault(bool),
    /// The assignments on the item, and whether all of them could be read, as
    /// for the one above.
    Own(Vec<Entry>, bool),
}

/// One row of the report.
pub(crate) struct Row {
    pub kind: ItemType,
    pub name: String,
    pub enabled: bool,
    pub expires: String,
    pub expired: bool,
    pub expires_iso: String,
    pub owner: owner::Display,
    pub owner_raw: String,
    pub notify: String,
    pub description: String,
    pub changed: String,
    pub changed_iso: String,
    pub days: String,
    pub band: Band,
    pub stale: String,
    pub used: UseCell,
    pub access: AccessCell,
    pub rotation: Option<Rotation>,
    pub open_url: String,
}

impl Row {
    /// For a certificate, which part of it a role given on the item reaches:
    /// its secret (the private key) or its key. `None` for a role on the item
    /// the row names.
    pub(crate) fn through(&self, e: &Entry) -> Option<&'static str> {
        if self.kind != ItemType::Certificate {
            return None;
        }
        let scope = e.scope.to_ascii_lowercase();
        let (rest, _) = scope.trim_end_matches('/').rsplit_once('/')?;
        match rest.rsplit_once('/')?.1 {
            "secrets" => Some("secret, which holds the private key"),
            "keys" => Some("key"),
            _ => None,
        }
    }
}

/// The whole report.
pub(crate) struct Report {
    pub vault: String,
    pub rows: Vec<Row>,
    /// Why the vault's lists were read only in part, or not at all.
    pub lists_not_read: Option<String>,
    /// Lists missing from a partial inventory. Empty for a complete or wholly unread inventory.
    pub missing_lists: String,
    pub usage: Usage,
    /// Access to the whole vault, without the assignments made on single
    /// items (those are on each row).
    pub access: Access,
    /// How many of those are on an item that has no row.
    pub on_no_row: usize,
}

impl Report {
    /// Roles on single items that no row shows, in plain words.
    pub(crate) fn on_no_row(&self) -> Option<String> {
        let n = self.on_no_row;
        (n > 0).then(|| {
            format!(
                "{} on a single item {} on no row here, because the item couldn't be listed or was deleted. The vault's Access CSV has {}",
                crate::text::count(n, "role"),
                if n == 1 { "is" } else { "are" },
                if n == 1 { "it" } else { "them" },
            )
        })
    }
}

/// Pre-indexed view of a vault's access assignments and policies so per-item
/// review rows are built in O(1) amortized instead of O(I * E).
struct AccessIndex {
    /// The vault or item eligibility query failed.
    eligible_unread: bool,
    unavailable: bool,
    assignments_unavailable: bool,
    /// Pre-formatted vault-wide entries (excluding item-scoped entries) that
    /// reach each kind of item.
    vault_wide_secret: Vec<String>,
    vault_wide_cert: Vec<String>,
    vault_wide_key: Vec<String>,
    /// Pre-formatted access policies per item kind (only when `!access.rbac`).
    policies_secret: Vec<String>,
    policies_cert: Vec<String>,
    policies_key: Vec<String>,
    /// Item-scoped entries grouped by `(ItemType, lowercase_item_name)`.
    by_item: std::collections::HashMap<(ItemType, String), Vec<Entry>>,
}

impl AccessIndex {
    fn build(access: &Access) -> Self {
        let mut vault_wide = Vec::new();
        let mut by_item: std::collections::HashMap<(ItemType, String), Vec<Entry>> =
            std::collections::HashMap::new();
        if access.unavailable.is_none() && access.assignments_unavailable.is_none() {
            for e in &access.entries {
                if e.origin == Origin::Item {
                    let trimmed = e.scope.trim_end_matches('/');
                    if let Some((rest, item_name)) = trimmed.rsplit_once('/')
                        && let Some((_, coll)) = rest.rsplit_once('/')
                    {
                        let kind = if coll.eq_ignore_ascii_case("secrets") {
                            Some(ItemType::Secret)
                        } else if coll.eq_ignore_ascii_case("certificates") {
                            Some(ItemType::Certificate)
                        } else if coll.eq_ignore_ascii_case("keys") {
                            Some(ItemType::Key)
                        } else {
                            None
                        };
                        if let Some(kind) = kind {
                            by_item
                                .entry((kind, item_name.to_ascii_lowercase()))
                                .or_default()
                                .push(e.clone());
                        }
                    }
                } else {
                    vault_wide.push(e);
                }
            }
        }
        let collect_policies = |kind: ItemType| -> Vec<String> {
            if access.unavailable.is_some() || access.rbac {
                Vec::new()
            } else {
                access
                    .policies
                    .iter()
                    .flat_map(|p| policy_texts(p, kind))
                    .collect()
            }
        };
        let reaching = |kind: ItemType| -> Vec<String> {
            vault_wide
                .iter()
                .filter(|e| e.reaches(collections(kind)))
                .map(|e| entry_text(e))
                .collect()
        };
        Self {
            eligible_unread: access.eligible_unread || access.eligible_on_items_unread,
            unavailable: access.unavailable.is_some(),
            assignments_unavailable: access.assignments_unavailable.is_some(),
            vault_wide_secret: reaching(ItemType::Secret),
            vault_wide_cert: reaching(ItemType::Certificate),
            vault_wide_key: reaching(ItemType::Key),
            policies_secret: collect_policies(ItemType::Secret),
            policies_cert: collect_policies(ItemType::Certificate),
            policies_key: collect_policies(ItemType::Key),
            by_item,
        }
    }

    fn policies(&self, kind: ItemType) -> &[String] {
        match kind {
            ItemType::Secret => &self.policies_secret,
            ItemType::Certificate => &self.policies_cert,
            ItemType::Key => &self.policies_key,
        }
    }

    fn vault_wide(&self, kind: ItemType) -> &[String] {
        match kind {
            ItemType::Secret => &self.vault_wide_secret,
            ItemType::Certificate => &self.vault_wide_cert,
            ItemType::Key => &self.vault_wide_key,
        }
    }

    /// The roles given on the item itself. A certificate's private key is
    /// read through the secret of the same name and used through the key, and
    /// neither has a row of its own, so roles on those count as its own.
    fn own(&self, kind: ItemType, name: &str) -> Vec<Entry> {
        let kinds: &[ItemType] = match kind {
            ItemType::Certificate => &[ItemType::Certificate, ItemType::Secret, ItemType::Key],
            ItemType::Secret => &[ItemType::Secret],
            ItemType::Key => &[ItemType::Key],
        };
        let name = name.to_ascii_lowercase();
        kinds
            .iter()
            .filter_map(|k| self.by_item.get(&(*k, name.clone())))
            .flatten()
            .filter(|e| e.reaches(collections(kind)))
            .cloned()
            .collect()
    }

    /// How many roles on single items are on ones that `rows` doesn't have.
    fn on_no_row(&self, rows: &[Row]) -> usize {
        let has = |kind: ItemType, name: &str| {
            rows.iter().any(|r| {
                (r.kind == kind || r.kind == ItemType::Certificate)
                    && r.name.eq_ignore_ascii_case(name)
            })
        };
        self.by_item
            .iter()
            .filter(|((kind, name), _)| !has(*kind, name))
            .flat_map(|((kind, _), list)| list.iter().filter(|e| e.reaches(collections(*kind))))
            .count()
    }

    fn access_cell(&self, kind: ItemType, name: &str) -> AccessCell {
        if self.unavailable || self.assignments_unavailable {
            return AccessCell::NotKnown;
        }
        let own = self.own(kind, name);
        if own.is_empty() {
            AccessCell::AsVault(!self.eligible_unread)
        } else {
            AccessCell::Own(own, !self.eligible_unread)
        }
    }

    fn access_all(&self, kind: ItemType, own: &[Entry]) -> String {
        if self.unavailable {
            return "NOT KNOWN: see the notes at the end".into();
        }
        let policies = self.policies(kind);
        let vault_wide = self.vault_wide(kind);
        let total = policies.len() + vault_wide.len() + own.len();
        let mut out = String::new();
        let mut written = 0usize;
        let mut push_part = |s: &str| -> bool {
            if written >= MAX_ACCESS_IN_CELL {
                return false;
            }
            if written > 0 {
                out.push_str("; ");
            }
            out.push_str(s);
            written += 1;
            true
        };
        for p in policies {
            if !push_part(p) {
                break;
            }
        }
        for v in vault_wide {
            if !push_part(v) {
                break;
            }
        }
        for e in own {
            if !push_part(&entry_text(e)) {
                break;
            }
        }
        if total > MAX_ACCESS_IN_CELL {
            let n = total - MAX_ACCESS_IN_CELL;
            if written > 0 {
                out.push_str("; ");
            }
            out.push_str(&format!(
                "and {n} more: see the vault's Access CSV for the full list"
            ));
        }
        if self.assignments_unavailable || self.eligible_unread {
            let prefix = if self.assignments_unavailable {
                "NOT KNOWN: role assignments couldn't be read"
            } else {
                "NOT KNOWN: eligible assignments couldn't be read"
            };
            if out.is_empty() {
                prefix.to_owned()
            } else {
                format!("{prefix}; {out}")
            }
        } else if out.is_empty() {
            "No role assignment or access policy found that reaches it".into()
        } else {
            out
        }
    }
}

#[cfg(test)]
fn access_all(access: &Access, kind: ItemType, name: &str) -> String {
    let idx = AccessIndex::build(access);
    idx.access_all(kind, &idx.own(kind, name))
}

#[cfg(test)]
fn access_cell(access: &Access, kind: ItemType, name: &str) -> AccessCell {
    AccessIndex::build(access).access_cell(kind, name)
}

fn collections(kind: ItemType) -> &'static [&'static str] {
    access::collections(match kind {
        ItemType::Secret => Kind::Secret,
        ItemType::Certificate => Kind::Certificate,
        ItemType::Key => Kind::Key,
    })
}

fn policy_kind(kind: ItemType) -> &'static str {
    match kind {
        ItemType::Secret => "Secrets",
        ItemType::Certificate => "Certificates",
        ItemType::Key => "Keys",
    }
}

fn entry_text(e: &Entry) -> String {
    let mut s = format!("{} ({}): {}", e.principal_id, e.principal_type, e.role);
    if e.eligible {
        s.push_str(", ");
        s.push_str(&e.assigned().to_lowercase());
    }
    if e.can_grant {
        s.push_str(", can grant itself access");
    }
    if e.has_condition {
        s.push_str(", with a condition");
    }
    if let Some(d) = &e.overdue_share {
        s.push_str(&format!(", shared through Keyring until {d}, OVERDUE"));
    }
    let scope = if e.scope.is_empty() { "/" } else { &e.scope };
    s.push_str(&format!(" at {} {scope}", e.origin.label()));
    s
}

/// What a policy allows on an item of `kind`. For a certificate that is
/// also what it allows on the secret that holds its private key and on its
/// key, as [`AccessIndex::own`] does for roles.
fn policy_texts(p: &PolicyRow, kind: ItemType) -> Vec<String> {
    let through: &[(ItemType, &str)] = match kind {
        ItemType::Certificate => &[
            (ItemType::Certificate, ""),
            (
                ItemType::Secret,
                " (on its secret, which holds the private key)",
            ),
            (ItemType::Key, " (on its key)"),
        ],
        ItemType::Secret => &[(ItemType::Secret, "")],
        ItemType::Key => &[(ItemType::Key, "")],
    };
    let line = |k: ItemType| p.lines.iter().find(|(l, _)| *l == policy_kind(k));
    through
        .iter()
        .filter_map(|(k, on)| {
            let (_, words) = line(*k)?;
            let mut s = format!("{}: access policy, {words}{on}", p.object_id);
            if !p.application_id.is_empty() {
                s.push_str(&format!(", only through app {}", p.application_id));
            }
            Some(s)
        })
        .collect()
}

/// Plain words for an error that stopped the whole "used by" read, as the
/// panel says them.
fn usage_failed(u: Usage, e: &AzureError) -> Usage {
    let (why, hint) = crate::routes::used_by::failure_reason(e, "these items");
    u.unavailable(why, hint)
}

const NOT_ARRIVED: &str = "No audit events from this vault have arrived in its Log Analytics workspace in the last 90 days, so Keyring can't tell who used these items. A diagnostic setting that was just turned on can take a while to send its first events.";

/// Who used every item, one query per workspace, within `limits`.
async fn read_usage(
    state: &AppState,
    session: &CurrentSession,
    vault: &str,
    limits: Limits,
) -> Usage {
    let start = tokio::time::Instant::now();
    let u = Usage::default();
    let Ok(q) = ReviewQuery::new(vault) else {
        return u.unavailable("Keyring can't read the audit log for this vault name.", "");
    };
    let setup = async {
        let id = crate::routes::audit::vault_id(state, session, vault).await?;
        let Some(id) = id else {
            return Ok(None);
        };
        audit::workspaces(&state.azure, &session.0, &state.config.management_url, &id)
            .await
            .map(Some)
    };
    let workspaces = match tokio::time::timeout(limits.vault_timeout, setup).await {
        Err(_) => {
            return u.unavailable(
                format!(
                    "Azure didn't say where this vault's audit log goes within {} seconds, so Keyring stopped waiting. Refresh the page to try again.",
                    limits.vault_timeout.as_secs()
                ),
                "",
            );
        }
        Ok(Ok(Some(w))) => w,
        Ok(Ok(None)) => {
            return u.unavailable(
                "Keyring couldn't find this vault in Azure Resource Graph, so it can't find its audit log.",
                HINT_READER,
            );
        }
        Ok(Err(AzureError::Status { status: 403, .. })) => {
            return u.unavailable(
                "You can't read this vault's diagnostic settings, so Keyring can't find its audit log.",
                HINT_READER,
            );
        }
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "access review diagnostic settings read failed");
            return usage_failed(u, &e);
        }
    };
    if workspaces.is_empty() {
        return u.unavailable(
            "This vault doesn't send its audit log to a Log Analytics workspace, so Keyring can't tell who used its items.",
            HINT_LOGGING,
        );
    }
    // One query per workspace, a few at a time, in what is left of the
    // deadline.
    let left = limits.deadline.saturating_sub(start.elapsed());
    let ws_limits = Limits {
        concurrency: limits.concurrency,
        vault_timeout: limits.vault_timeout.min(left),
        deadline: left,
    };
    let by_key: HashMap<String, audit::Workspace> = workspaces
        .iter()
        .enumerate()
        .map(|(i, w)| (i.to_string(), w.clone()))
        .collect();
    let fanned = fanout::read_each_within(
        (0..workspaces.len()).map(|i| i.to_string()),
        |key| {
            let azure = state.azure.clone();
            let sess = session.0.clone();
            let url = state.config.loganalytics_url.clone();
            let ws = by_key.get(&key).cloned();
            let q = q.clone();
            // What the report can do without is given up a little early.
            let until = tokio::time::Instant::now() + ws_limits.vault_timeout * 4 / 5;
            async move {
                let Some(ws) = ws else {
                    return (Err(AzureError::Unreadable), None);
                };
                (
                    review::query(&azure, &sess, &url, &ws, &q, until).await,
                    None,
                )
            }
        },
        ws_limits,
    )
    .await;
    let mut u = u;
    let m = workspaces.len();
    u.workspaces = m;
    let (mut denied, mut failed, mut missing, mut gone) = (0, 0, 0, 0);
    let mut failure = None;
    for (_, r) in fanned.read {
        match r {
            Ok(a) => u.answers.push(a),
            Err(AzureError::Status { status: 403, .. }) => denied += 1,
            Err(e) if used_by::is_missing_table(&e) => missing += 1,
            Err(e) => {
                tracing::warn!(error = %e, "access review workspace query failed");
                failed += 1;
                gone += usize::from(crate::routes::used_by::is_gone(&e));
                crate::routes::used_by::keep_worse(&mut failure, e);
            }
        }
    }
    // Workspaces not reached in time.
    failed += fanned.skipped.len();
    u.answered = u.answers.len() + missing;
    if denied > 0 && denied + gone == m {
        return u.unavailable(
            "You don't have access to the Log Analytics workspace this vault logs to, so Keyring can't tell who used its items.",
            HINT_WORKSPACE,
        );
    }
    if u.answered == 0 {
        // One that is gone isn't the one to go by when another was only slow.
        let slow = !fanned.skipped.is_empty();
        if let Some(e) = failure.filter(|e| !(slow && crate::routes::used_by::is_gone(e))) {
            let (why, hint) = crate::routes::used_by::workspace_failure_reason(&e, "these items");
            return u.unavailable(why, hint);
        }
        return u.unavailable(
            "Log Analytics didn't answer in time, so Keyring can't tell who used these items. Refresh the page to try again.",
            "",
        );
    }
    u.newest = u
        .answers
        .iter()
        .map(|a| a.newest.as_str())
        .max_by_key(|t| dates::log_time_key(t))
        .unwrap_or_default()
        .to_owned();
    u.oldest = first_event(u.answers.iter().map(|a| a.oldest.as_str()));
    u.since = audit::starts_late(&u.oldest, review::DAYS, now_ts());
    let with_events = u
        .answers
        .iter()
        .filter(|a| a.vault_events > Some(0) || !a.items.is_empty())
        .count();
    let quiet = missing
        + u.answers
            .iter()
            .filter(|a| !a.incomplete && a.vault_events == Some(0) && a.items.is_empty())
            .count();
    let of = |n: usize| {
        let noun = if m == 1 { "workspace" } else { "workspaces" };
        format!("{n} of {m} Log Analytics {noun} this vault logs to")
    };
    let unread = denied + failed;
    if unread > 0 {
        u.notes.push((
            "NOT READ",
            format!(
                "{} couldn't be read, so some callers may be missing.",
                of(unread)
            ),
        ));
    }
    let incomplete = u.answers.iter().any(|a| a.incomplete);
    if incomplete {
        u.notes.push(("PARTIAL", "Log Analytics returned only part of the answer. Some callers may be missing and counts may be low or unknown.".into()));
    }
    if u.answers.iter().any(|a| a.cut_at.is_some()) {
        u.notes.push(("CUT OFF", format!(
            "The log had more than {} item and caller pairs for this vault, so Keyring stopped there. Items it didn't reach are marked \"Not known\". Each item's own page shows its callers for the last 30 days.",
            review::MAX_ROWS
        )));
    }
    if with_events == 0 {
        if incomplete || unread > 0 {
            let (why, hint) = incomplete_log(denied);
            return u.unavailable(why, hint);
        }
        return u.unavailable(NOT_ARRIVED, HINT_ARRIVED);
    }
    if quiet > 0 {
        u.notes.push(("NO EVENTS", format!(
            "{} had no events from this vault in the last 90 days, so its callers, if any, aren't shown.",
            of(quiet)
        )));
    }
    u
}

/// Read everything the report needs, side by side, each within the
/// fan-out's limits.
async fn read(state: &AppState, session: &CurrentSession, vault: &str) -> Report {
    let limits = state.fanout;
    let access_limit = access::PAGE_TIMEOUT.min(limits.deadline);
    let (lists, access, usage) = tokio::join!(
        crate::routes::every_vault::read(state, session, vec![vault.to_owned()]),
        access::with_items_within(state, session, vault, access_limit),
        read_usage(state, session, vault, limits),
    );
    let skipped = lists.skipped.first();
    let lists_not_read = skipped.map(|s| s.reason.clone());
    let missing_lists = skipped
        .filter(|s| s.partial())
        .map(|s| s.missing_lists.join(" and "))
        .unwrap_or_default();
    // Secrets and keys that back a certificate change with it and are
    // listed as the certificate, as on the age view.
    let mut items: Vec<Item> = lists
        .read
        .iter()
        .flat_map(|(_, v)| v.iter())
        .filter(|i| !i.managed)
        .cloned()
        .collect();
    items.sort_by(|a, b| (a.kind, &a.name).cmp(&(b.kind, &b.name)));
    let now = now_ts();
    let after = state.config.stale_after_days;
    let access_idx = AccessIndex::build(&access);
    let rows: Vec<Row> = items
        .iter()
        .map(|i| Row {
            kind: i.kind,
            name: i.name.clone(),
            enabled: i.enabled,
            expires: i.expires_text(),
            expired: Group::of(i.expires, now) == Group::Expired,
            expires_iso: i.expires.map(dates::iso_date).unwrap_or_default(),
            owner: owner::Display::of_owner(i.owner()),
            owner_raw: crate::text::one_line(i.owner()),
            notify: crate::text::one_line(i.notify()),
            description: crate::text::clean_multiline(i.description()),
            changed: i.created.map(dates::format_date).unwrap_or_default(),
            changed_iso: i.created.map(dates::iso_date).unwrap_or_default(),
            days: i
                .created
                .map(|c| age::days_since(c, now).to_string())
                .unwrap_or_default(),
            band: Band::of(i.created, now),
            stale: age::stale_badge(i.created, i.managed, after, now),
            used: usage.of(i.kind, &i.name),
            access: access_idx.access_cell(i.kind, &i.name),
            rotation: Rotation::from_tags(&i.tags),
            open_url: vault_ctx::vault_path(vault, &format!("{}/{}", i.kind.path(), i.name)),
        })
        .collect();
    let on_no_row = access_idx.on_no_row(&rows);
    let mut vault_access = access;
    vault_access.entries.retain(|e| e.origin != Origin::Item);
    Report {
        vault: vault.to_owned(),
        rows,
        lists_not_read,
        missing_lists,
        usage,
        access: vault_access,
        on_no_row,
    }
}

const CSV_HEADER: &str = "Vault,Type,Name,Enabled,Expires (UTC),Owner,Notify,Description,Value changed (UTC),Days since,Band,Used by (last 90 days),Access on this item,Who has access,Rotation status,Rotated by,Last rotation\r\n";
const CSV_COLUMNS: usize = 17;

/// The report as CSV. Every free-text field is formula-guarded.
/// Notes on what wasn't read come last, one row each.
pub(crate) fn to_csv(r: &Report) -> String {
    let access_idx = AccessIndex::build(&r.access);
    let mut w = CsvWriter::with_header(CSV_HEADER, r.rows.len() * 256 + 256);
    for row in &r.rows {
        let (own, own_entries): (String, &[Entry]) = match &row.access {
            AccessCell::NotKnown => ("NOT KNOWN: see the notes at the end".to_owned(), &[]),
            AccessCell::AsVault(true) => ("As the vault".to_owned(), &[]),
            AccessCell::AsVault(false) => (
                "As the vault. NOT KNOWN: who is eligible for a role on it".to_owned(),
                &[],
            ),
            AccessCell::Own(list, whole) => {
                let mut all: Vec<String> = list.iter().map(entry_text).collect();
                if !whole {
                    all.push("NOT KNOWN: who else is eligible for a role on it".into());
                }
                (all.join("; "), list.as_slice())
            }
        };
        let (status, by, last) = match &row.rotation {
            Some(rot) if rot.reported => (rot.status.label(), rot.by.as_str(), rot.last.as_str()),
            // Only the `rotation` tag, which may be a note of any kind.
            Some(rot) => ("No result", rot.by.as_str(), ""),
            None => ("Not tagged", "", ""),
        };
        w.field(&r.vault);
        w.raw(row.kind.label());
        w.field(&row.name);
        w.raw(if row.enabled { "Yes" } else { "No" });
        w.raw(&row.expires_iso);
        w.field(&row.owner_raw);
        w.field(&row.notify);
        w.field(&row.description);
        w.raw(&row.changed_iso);
        w.raw(&row.days);
        w.raw(row.band.label());
        w.field(&row.used.csv());
        w.field(&own);
        w.field(&access_idx.access_all(row.kind, own_entries));
        w.raw(status);
        w.field(by);
        w.field(last);
        w.end_row();
    }
    if r.access.unavailable.is_none() {
        let has_secret = r.rows.iter().any(|row| row.kind == ItemType::Secret);
        let has_cert = r.rows.iter().any(|row| row.kind == ItemType::Certificate);
        let has_key = r.rows.iter().any(|row| row.kind == ItemType::Key);
        if !r.access.rbac {
            for p in &r.access.policies {
                let uncovered: Vec<String> = p
                    .lines
                    .iter()
                    .filter(|(kind, _)| match *kind {
                        "Secrets" => !has_secret && !has_cert,
                        "Certificates" => !has_cert,
                        "Keys" => !has_key && !has_cert,
                        _ => true,
                    })
                    .map(|(kind, perms)| format!("{kind}: {perms}"))
                    .collect();
                if !uncovered.is_empty() {
                    let who = if p.application_id.is_empty() {
                        p.object_id.clone()
                    } else {
                        format!("{} (through app {})", p.object_id, p.application_id)
                    };
                    let text = format!("{who}: access policy, {}", uncovered.join("; "));
                    w.status_row(&r.vault, "VAULT ACCESS", &text, CSV_COLUMNS);
                }
            }
        }
        if r.access.assignments_unavailable.is_none() {
            for e in &r.access.entries {
                if e.origin == Origin::Item {
                    continue;
                }
                let covered = (has_secret && e.reaches(collections(ItemType::Secret)))
                    || (has_cert && e.reaches(collections(ItemType::Certificate)))
                    || (has_key && e.reaches(collections(ItemType::Key)));
                if !covered {
                    let mut text = entry_text(e);
                    if let Some(only) = e.only() {
                        text.push_str(&format!(", {only}"));
                    }
                    w.status_row(&r.vault, "VAULT ACCESS", &text, CSV_COLUMNS);
                }
            }
        }
    }
    for (status, n) in notes(r) {
        w.status_row(&r.vault, status, &n, CSV_COLUMNS);
    }
    if r.access.unavailable.is_none() {
        let says = format!("Access: {}", access::NEVER_READ);
        w.status_row(&r.vault, "NOTE", &says, CSV_COLUMNS);
    }
    if let Some(looked_at) = looked_at(r) {
        w.status_row(&r.vault, "LOOKED AT", &looked_at, CSV_COLUMNS);
    }
    w.into_string()
}

/// What the "Used by" column was worked out from, and what such a log can't
/// show. The file may be read long after, by somebody who never saw the page.
fn looked_at(r: &Report) -> Option<String> {
    let coverage = r.usage.coverage()?;
    Some(format!(
        "Used by: {} {}",
        coverage.trim_start_matches("Looked at: "),
        r.usage.limits()
    ))
}

/// What a log that starts inside the 90 days leaves out.
pub(crate) fn starts(day: &str) -> String {
    format!(
        "The first event from this vault in the last 90 days is from {day}. If its log starts there, the report can't tell who used anything before then."
    )
}

/// Everything the report couldn't read, in plain words, for the CSV.
fn notes(r: &Report) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    if let Some(why) = &r.lists_not_read {
        if r.missing_lists.is_empty() {
            out.push((
                "NOT READ",
                format!(
                    "Secrets, certificates and keys: {why}. Items not read aren't in this file"
                ),
            ));
        } else {
            out.push((
                "PARTIAL",
                format!(
                    "{} listed. Missing lists: {}. {why}",
                    crate::text::count(r.rows.len(), "item"),
                    r.missing_lists
                ),
            ));
        }
    }
    if let Some(why) = &r.usage.unavailable {
        let status = if r.usage.answered == 0 {
            "NOT READ"
        } else if r.usage.notes.is_empty() {
            "NO EVENTS"
        } else {
            "PARTIAL"
        };
        out.push((status, format!("Used by: {why}")));
        if !r.usage.hint.is_empty() {
            out.push((
                "NOTE",
                format!("Used by: What to ask for: {}", r.usage.hint),
            ));
        }
    }
    for (status, n) in &r.usage.notes {
        out.push((*status, format!("Used by: {n}")));
    }
    if let Some(day) = r.usage.since() {
        out.push(("FIRST EVENT", format!("Used by: {}", starts(&day))));
    }
    if let Some(u) = &r.access.unavailable {
        out.push(("NOT READ", format!("Access: {}", u.message)));
    }
    if let Some(u) = &r.access.assignments_unavailable {
        out.push(("NOT READ", format!("Access: {}", u.message)));
    }
    if let Some(n) = &r.access.role_limit_note {
        out.push(("CUT OFF", format!("Access: {n}")));
    }
    for n in &r.access.notes {
        out.push(("PARTIAL", format!("Access: {n}")));
    }
    if let Some(n) = r.on_no_row() {
        out.push(("PARTIAL", format!("Access: {n}")));
    }
    out
}

#[derive(Template)]
#[template(path = "access_review.html")]
struct ReviewPage {
    shell: Shell,
    generated_utc: String,
    vault: String,
    /// With one page of the rows: a vault of thousands is a page of
    /// megabytes otherwise. The CSV has them all.
    report: Report,
    /// Every row there is.
    total: usize,
    pager: Pager,
    access: Access,
    csv_url: String,
    access_url: String,
}

pub(super) async fn page(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
    Query(asked): Query<PageQuery>,
) -> crate::routes::error::PageResult {
    let (vault, shell) = vault_ctx::path_vault(&session, shell, Section::Access, &vault)?;
    let mut report = read(&state, &session, &vault).await;
    let access = std::mem::take(&mut report.access);
    let total = report.rows.len();
    let here = vault_ctx::vault_path(&vault, "/access/review");
    let (rows, pager) = paginate(report.rows, asked.page, "items", |p| {
        format!("{here}?page={p}#review-items-heading")
    });
    report.rows = rows;
    Ok(render(&ReviewPage {
        generated_utc: dates::format_datetime(now_ts()),
        total,
        pager,
        csv_url: vault_ctx::vault_path(&vault, "/access/review.csv"),
        access_url: vault_ctx::vault_path(&vault, "/access"),
        shell,
        vault,
        report,
        access,
    })
    .into_response())
}

pub(super) async fn csv(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
) -> crate::routes::error::PageResult {
    let (vault, _) = vault_ctx::path_vault(&session, shell, Section::Access, &vault)?;
    let report = read(&state, &session, &vault).await;
    let date = dates::iso_date(now_ts());
    Ok(crate::routes::forms::csv_response(
        &format!("keyring-access-review-{vault}-{date}.csv"),
        to_csv(&report),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str, origin: Origin, scope: &str) -> Entry {
        Entry {
            principal_id: id.into(),
            principal_type: "User",
            is_group: false,
            portal_url: String::new(),
            role: "Key Vault Secrets User".into(),
            origin,
            scope: scope.into(),
            eligible: false,
            eligible_from: None,
            can_grant: false,
            role_unread: false,
            reach: access::Reach::ALL,
            has_condition: false,
            overdue_share: None,
        }
    }

    const V: &str = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv";

    #[test]
    fn item_cells_show_only_their_own_and_the_csv_is_complete() {
        let access = Access {
            rbac: true,
            entries: vec![
                entry("=a", Origin::Vault, V),
                entry("b", Origin::Item, &format!("{V}/secrets/DB")),
                entry("c", Origin::Item, &format!("{V}/keys/db")),
            ],
            ..Access::default()
        };
        match access_cell(&access, ItemType::Secret, "db") {
            AccessCell::Own(l, _) => assert_eq!(l.len(), 1),
            _ => panic!("own"),
        }
        // A certificate's private key is reached through its secret and key.
        match access_cell(&access, ItemType::Certificate, "db") {
            AccessCell::Own(l, _) => {
                let who: Vec<&str> = l.iter().map(|e| e.principal_id.as_str()).collect();
                assert_eq!(who, ["b", "c"]);
            }
            _ => panic!("own"),
        }
        assert!(matches!(
            access_cell(&access, ItemType::Certificate, "other"),
            AccessCell::AsVault(true)
        ));
        let all = access_all(&access, ItemType::Secret, "db");
        assert!(all.starts_with("=a (User)") && all.contains("b (User)") && !all.contains("c ("));
        assert!(crate::csv::csv_field(&all).starts_with("'=a"));
    }

    #[test]
    fn unknown_access_is_never_an_empty_list() {
        let access = Access {
            rbac: true,
            assignments_unavailable: Some(access::Unavailable {
                message: "x".into(),
                hint: String::new(),
                status: axum::http::StatusCode::FORBIDDEN,
                outcome: crate::audit::Outcome::Denied,
                reason_code: "AuthorizationFailed".into(),
            }),
            ..Access::default()
        };
        assert!(matches!(
            access_cell(&access, ItemType::Key, "k"),
            AccessCell::NotKnown
        ));
        assert!(access_all(&access, ItemType::Key, "k").starts_with("NOT KNOWN"));
        let none = Access {
            rbac: true,
            ..Access::default()
        };
        assert_eq!(
            access_all(&none, ItemType::Key, "k"),
            "No role assignment or access policy found that reaches it"
        );
    }

    /// Azure keeps a vault's access policies when it moves to RBAC, where
    /// they allow nothing.
    #[test]
    fn an_rbac_vaults_old_policies_arent_access() {
        let policy = PolicyRow {
            object_id: "old-app".into(),
            application_id: String::new(),
            lines: vec![("Secrets", "Get".into())],
            reads_secret_values: true,
        };
        for rbac in [true, false] {
            let access = Access {
                rbac,
                policies: vec![policy.clone()],
                ..Access::default()
            };
            let all = access_all(&access, ItemType::Secret, "db");
            assert_eq!(all.contains("old-app"), !rbac, "{all}");
        }
    }

    #[test]
    fn long_access_lists_are_capped_with_a_count() {
        let access = Access {
            rbac: true,
            entries: (0..MAX_ACCESS_IN_CELL + 7)
                .map(|i| entry(&format!("p{i}"), Origin::Vault, V))
                .collect(),
            ..Access::default()
        };
        let all = access_all(&access, ItemType::Secret, "s");
        assert!(all.ends_with("and 7 more: see the vault's Access CSV for the full list"));
        assert_eq!(all.matches(" (User)").count(), MAX_ACCESS_IN_CELL);
    }

    #[test]
    fn gaps_turn_empty_cells_into_not_known() {
        let mut u = Usage {
            answers: vec![Answer::default()],
            ..Usage::default()
        };
        assert!(matches!(
            u.of(ItemType::Secret, "x"),
            UseCell::NoneFound { since: None }
        ));
        u.notes
            .push(("NOT READ", "one workspace couldn't be read".into()));
        assert!(matches!(u.of(ItemType::Secret, "x"), UseCell::NotKnown));
        let u = Usage::default().unavailable("no log", "");
        assert!(matches!(u.of(ItemType::Key, "x"), UseCell::NotKnown));
    }

    /// Each list is within the limit, but a certificate's two together
    /// aren't: the cell is cut and says there are more.
    #[test]
    fn callers_of_a_certificate_are_cut_after_its_two_lists_are_added() {
        let used = |from: usize, n: usize| review::ItemUse {
            callers: (from..from + n)
                .map(|i| Caller {
                    upn: String::new(),
                    app_id: String::new(),
                    object_id: format!("p{i}"),
                    managed: false,
                    reads: Some(1),
                    last: "2026-11-01T00:00:00Z".into(),
                    client_info: String::new(),
                    ip: String::new(),
                })
                .collect(),
            capped: false,
        };
        let cell = |keys: usize| {
            let mut a = Answer::default();
            a.items
                .insert((review::SECRET.into(), "x".into()), used(0, 1));
            a.items
                .insert((review::KEY.into(), "x".into()), used(1, keys));
            let u = Usage {
                answers: vec![a],
                ..Usage::default()
            };
            match u.of(ItemType::Certificate, "X") {
                UseCell::Callers { callers, more, .. } => (callers.len(), more),
                _ => panic!("callers"),
            }
        };
        assert_eq!(
            cell(review::MAX_PER_ITEM - 1),
            (review::MAX_PER_ITEM, false)
        );
        assert_eq!(cell(review::MAX_PER_ITEM), (review::MAX_PER_ITEM, true));
    }

    #[test]
    fn csv_rows_line_up_with_the_header() {
        assert_eq!(CSV_HEADER.trim_end().split(',').count(), CSV_COLUMNS);
        assert_eq!(
            crate::csv::not_read_csv_row("kv", "why, then", CSV_COLUMNS)
                .trim_end()
                .matches(',')
                .count(),
            CSV_COLUMNS - 1 + 1,
            "one comma inside the quoted reason"
        );
    }
}
