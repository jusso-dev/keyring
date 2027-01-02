//! Keyring activity: Keyring's own audit events for one vault, from
//! `KeyringAudit_CL`, beside the audit page's Key Vault log. Only when
//! `KEYRING_AUDIT_WORKSPACE_ID` is set. Read as the signed-in person with
//! their Log Analytics token, never Keyring's managed identity.

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde::Deserialize;

use crate::AppState;
use crate::audit::Action;
use crate::auth::CurrentSession;
use crate::azure::AzureError;
use crate::azure::audit::{MAX_ROWS, Period, QueryRows, Range};
use crate::azure::audit_keyring::{self, KeyringEvent, KeyringQuery};
use crate::azure::pim;
use crate::csv::CsvWriter;
use crate::dates;
use crate::routes::assets::render;
use crate::routes::error::{Halt, Need, PageError, PageResult, Problem};
use crate::routes::forms::{FieldError, FieldErrors};
use crate::routes::shell::{Section, Shell};
use crate::routes::vault_ctx::{self, vault_path};

#[derive(Debug, Default, Deserialize, Clone)]
pub(super) struct KeyringFilter {
    #[serde(default)]
    pub range: String,
    #[serde(default)]
    pub item: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub person: String,
    /// As on [`super::audit::AuditFilter`].
    #[serde(default)]
    pub until: String,
    #[serde(default)]
    pub before: String,
}

impl KeyringFilter {
    /// Every filter but `before`.
    fn query_string(&self) -> String {
        let enc = crate::auth::return_to::encode;
        let mut q = format!(
            "range={}&item={}&action={}&person={}",
            enc(&self.range),
            enc(&self.item),
            enc(&self.action),
            enc(&self.person)
        );
        if !self.until.is_empty() {
            q.push_str(&format!("&until={}", enc(&self.until)));
        }
        q
    }
}

pub(super) struct Row {
    /// The same time for the cell: short to show, ISO in `<time>`.
    pub when: crate::dates::LogTime,
    /// The action's plain label, or the dotted name when this version
    /// doesn't know it.
    pub label: String,
    /// No person: Keyring itself (an email, a webhook, an expired session).
    pub system: bool,
    pub who: String,
    pub action: String,
    pub item: String,
    /// Which value of the item it was about, or empty.
    pub version: String,
    /// `success`, `denied`, `refused`, `failed` or empty.
    pub outcome: String,
    /// Recorded as failed, but Azure gave no clear answer, or the request
    /// ended before one came, so it may have been done.
    pub unknown: bool,
    /// Taken by PIM, which waits for someone to approve it.
    pub waiting: bool,
    pub client_ip: String,
    /// The reason code, then the free text a person typed. Askama escapes it.
    pub why: String,
    pub ticket: String,
}

impl Row {
    fn review_import(&self) -> bool {
        self.action == Action::SecretImport.as_str()
            && self.outcome == "success"
            && !self.unknown
            && vault_ctx::is_valid_object_name(&self.item)
            && crate::azure::secrets::is_valid_version(&self.version)
    }

    /// How it ended, in the words of the page's badge.
    fn result(&self) -> &'static str {
        match self.outcome.as_str() {
            _ if self.waiting => "Needs approval",
            "success" => "Done",
            "denied" => "Denied by Azure",
            "refused" => "Refused by Keyring",
            "failed" if !self.unknown => "Failed",
            _ => "Unknown",
        }
    }

    fn from(e: &KeyringEvent) -> Self {
        Self {
            when: crate::dates::log_time(&e.time),
            label: Action::label_for(&e.action)
                .map(str::to_owned)
                .unwrap_or_else(|| e.action.clone()),
            system: e.actor_upn.is_empty() && e.actor_oid.is_empty(),
            who: [&e.actor_upn, &e.actor_oid]
                .into_iter()
                .find(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| "Keyring".into()),
            action: e.action.clone(),
            item: e.item_name.clone(),
            version: e.item_version.clone(),
            outcome: e.outcome.clone(),
            unknown: [crate::audit::OUTCOME_UNKNOWN, crate::audit::CANCELLED]
                .contains(&e.reason_code.as_str()),
            waiting: pim::Outcome::of(&e.reason_code) == Some(pim::Outcome::Waiting),
            client_ip: e.client_ip.clone(),
            why: [e.reason_code.as_str(), e.reason.as_str()]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(": "),
            ticket: e.ticket.clone(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Unavailable {
    /// The person can't read the workspace.
    Access,
    /// The configured audit workspace wasn't found.
    WorkspaceGone,
    /// `KeyringAudit_CL` wasn't found in the configured workspace.
    TableMissing,
    /// `KeyringAudit_CL` is on the Basic or Auxiliary plan.
    TablePlan,
}

impl Unavailable {
    fn status(self) -> StatusCode {
        match self {
            Self::Access => StatusCode::FORBIDDEN,
            Self::WorkspaceGone | Self::TableMissing | Self::TablePlan => StatusCode::NOT_FOUND,
        }
    }
}

#[derive(Template)]
#[template(path = "audit_keyring.html")]
struct KeyringPage {
    shell: Shell,
    vault: String,
    filter: KeyringFilter,
    ranges: [Range; 4],
    range: Range,
    /// Each action's code and its plain label, for the filter.
    actions: Vec<(&'static str, &'static str)>,
    rows: Vec<Row>,
    /// Why Keyring's audit workspace couldn't be read.
    unavailable: Option<Unavailable>,
    capped: bool,
    /// As on the page of Key Vault's log.
    older_url: Option<String>,
    paging_warning: Option<&'static str>,
    before: Option<(String, String)>,
    /// Key Vault's log, with the filters that it has as well.
    vault_log_url: String,
    csv_url: String,
    /// Log Analytics said some rows may be missing.
    partial: bool,
    /// See [`since_notice`].
    since: Option<String>,
    errors: FieldErrors,
}

impl KeyringPage {
    fn no_access(&self) -> bool {
        self.unavailable == Some(Unavailable::Access)
    }

    fn workspace_gone(&self) -> bool {
        self.unavailable == Some(Unavailable::WorkspaceGone)
    }

    fn table_missing(&self) -> bool {
        self.unavailable == Some(Unavailable::TableMissing)
    }

    fn table_plan(&self) -> bool {
        self.unavailable == Some(Unavailable::TablePlan)
    }
}

/// The checked query, or the field at fault.
fn build_query(vault: &str, f: &KeyringFilter) -> Result<KeyringQuery, FieldError> {
    let period = super::audit::period(Range::parse(&f.range), &f.until, &f.before)?;
    KeyringQuery::new(vault, period, &f.item, &f.action, &f.person).map_err(|e| {
        let (field, message) = match e.0 {
            "item" => ("item", "Item names use letters, numbers and hyphens."),
            "person" => ("person", crate::azure::audit::PERSON_HELP),
            "operation" => ("action", "Pick an action from the list."),
            _ => ("", "Pick a vault first."),
        };
        FieldError {
            field,
            message: message.into(),
        }
    })
}

/// The page's address with these filters, and `more` after them.
fn here(vault: &str, filter: &KeyringFilter, more: &str) -> String {
    let same = filter.query_string();
    vault_path(vault, &format!("/audit/keyring?{same}{more}"))
}

fn empty_page(shell: Shell, vault: &str, filter: &KeyringFilter) -> KeyringPage {
    let before = filter.before.parse::<i64>().ok();
    let more = before.map_or_else(String::new, |t| format!("&before={t}"));
    KeyringPage {
        older_url: None,
        paging_warning: None,
        before: before.map(|t| (crate::dates::format_datetime(t), here(vault, filter, ""))),
        vault_log_url: super::audit::other_log(
            &vault_path(vault, "/audit"),
            [
                &filter.range,
                &filter.item,
                &filter.person,
                &filter.until,
                &filter.before,
            ],
        ),
        csv_url: vault_path(
            vault,
            &format!("/audit/keyring.csv?{}{more}", filter.query_string()),
        ),
        shell,
        vault: vault.to_owned(),
        filter: filter.clone(),
        ranges: Range::ALL,
        range: Range::parse(&filter.range),
        actions: Action::ALL
            .iter()
            .map(|a| (a.as_str(), a.label()))
            .collect(),
        rows: Vec::new(),
        unavailable: None,
        capped: false,
        partial: false,
        since: None,
        errors: FieldErrors::new(),
    }
}

/// Read the events, as the person. `Ok(Err(_))` when the workspace can't be
/// queried for a known reason.
async fn load(
    state: &AppState,
    session: &CurrentSession,
    workspace: &str,
    q: &KeyringQuery,
) -> Result<Result<QueryRows<audit_keyring::Read>, Unavailable>, AzureError> {
    let url = &state.config.loganalytics_url;
    match audit_keyring::query(&state.azure, &session.0, url, workspace, q).await {
        Ok(read) => Ok(Ok(read)),
        Err(AzureError::Status { status: 403, .. }) => Ok(Err(Unavailable::Access)),
        Err(AzureError::Status { status: 404, .. }) => Ok(Err(Unavailable::WorkspaceGone)),
        Err(e) if audit_keyring::is_missing_keyring_table(&e) => Ok(Err(Unavailable::TableMissing)),
        Err(e) if crate::azure::used_by::is_other_plan(&e) => Ok(Err(Unavailable::TablePlan)),
        Err(e) => Err(e),
    }
}

/// Where Keyring's log leaves part of the time out, for want of events of any
/// vault: an empty list isn't one that says that nothing was done.
fn since_notice(answer: &QueryRows<audit_keyring::Read>, period: Period) -> Option<String> {
    if answer.partial {
        return None;
    }
    let read = &answer.rows;
    if read.in_table == Some(0) && period.before.is_none() {
        return Some("The log has no event at all in this time, of any vault. Keyring may not have been sending its events there yet.".into());
    }
    let day = dates::format_date(read.starts(period)?);
    Some(format!(
        "The first event in Keyring's log in this time, of any vault, is from {day}. Keyring may not have been sending its events there before then."
    ))
}

/// The page for a failed [`load`], with the way back to the same filters.
fn load_problem(shell: Shell, e: &AzureError, vault: &str, filter: &KeyringFilter) -> Halt {
    let problem = Problem::from_azure(e, Need::ReadAuditLogs);
    let before = super::audit::with_before(&filter.before);
    PageError::new(shell, problem.returning_to(&here(vault, filter, &before))).into()
}

pub(super) async fn page(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
    Query(filter): Query<KeyringFilter>,
) -> PageResult {
    let (vault, shell) = vault_ctx::path_vault(&session, shell, Section::Audit, &vault)?;
    // Without the setting there is no such view.
    let Some(workspace) = state.config.activity_workspace() else {
        return Err(PageError::new(shell, Problem::not_found()).into());
    };
    let mut page = empty_page(shell, &vault, &filter);
    let q = match build_query(&vault, &filter) {
        Ok(q) => q,
        Err(e) => {
            page.errors.push(e.field, e.message);
            return Ok((StatusCode::UNPROCESSABLE_ENTITY, render(&page)).into_response());
        }
    };
    match load(&state, &session, workspace, &q).await {
        Ok(Ok(read)) => {
            page.capped = read.rows.events.len() >= MAX_ROWS as usize;
            if let Some(older) = super::audit::older_than(&read.rows.events, |e| &e.time) {
                page.older_url = Some(here(&vault, &filter, &format!("&before={}", older.before)));
                page.paging_warning = older.warning;
            }
            page.partial = read.partial;
            page.since = since_notice(&read, q.period);
            page.rows = read.rows.events.iter().map(Row::from).collect();
        }
        Ok(Err(why)) => page.unavailable = Some(why),
        Err(e) => return Err(load_problem(page.shell, &e, &vault, &filter)),
    }
    Ok(render(&page).into_response())
}

/// CSV of the events that the page shows for these filters.
pub(super) async fn csv(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
    Query(filter): Query<KeyringFilter>,
) -> PageResult {
    const COLUMNS: usize = 12;
    let (vault, shell) = vault_ctx::path_vault(&session, shell, Section::Audit, &vault)?;
    let Some(workspace) = state.config.activity_workspace() else {
        return Err(PageError::new(shell, Problem::not_found()).into());
    };
    let q = match build_query(&vault, &filter) {
        Ok(q) => q,
        Err(e) => {
            let problem = Problem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Those filters aren't valid",
                e.message,
            );
            return Err(PageError::new(shell, problem).into());
        }
    };
    let read = match load(&state, &session, workspace, &q).await {
        Ok(Ok(read)) => read,
        // The page says why there is nothing to save.
        Ok(Err(why)) => {
            let mut page = empty_page(shell, &vault, &filter);
            page.unavailable = Some(why);
            return Ok((why.status(), render(&page)).into_response());
        }
        Err(e) => return Err(load_problem(shell, &e, &vault, &filter)),
    };
    let mut w = CsvWriter::with_header(
        "Time (UTC),Who,Object ID,Action,Code,Item,Result,Reason code,Reason,Ticket,Client IP,Version\r\n",
        read.rows.events.len() * 160 + 256,
    );
    for e in &read.rows.events {
        let r = Row::from(e);
        w.field(&e.time);
        w.field(&r.who);
        w.field(&e.actor_oid);
        w.field(&r.label);
        w.field(&r.action);
        w.field(&r.item);
        w.raw(r.result());
        w.field(&e.reason_code);
        w.field(&e.reason);
        w.field(&r.ticket);
        w.field(&r.client_ip);
        w.field(&r.version);
        w.end_row();
    }
    // As in the CSV of Key Vault's log: the first column says what a row is.
    let mut note = |what: &str, says: &str| {
        w.raw(what);
        w.field(says);
        for _ in 2..COLUMNS {
            w.raw("");
        }
        w.end_row();
    };
    if let Some(last) = read
        .rows
        .events
        .last()
        .filter(|_| read.rows.events.len() >= MAX_ROWS as usize)
    {
        note(
            "CUT OFF",
            &format!(
                "Only the newest {MAX_ROWS} events of this time are here, back to {}. For older ones, set Up to to an earlier day, or select Older events on the page and download again",
                last.time
            ),
        );
    }
    if let Some(warning) =
        super::audit::older_than(&read.rows.events, |e| &e.time).and_then(|o| o.warning)
    {
        note("CUT OFF", warning);
    }
    if read.partial {
        note(
            "PARTIAL",
            "Log Analytics returned only part of the result, so some events may be missing",
        );
    }
    if let Some(says) = since_notice(&read, q.period) {
        let status = if read.rows.in_table == Some(0) {
            "NO EVENTS"
        } else {
            "FIRST EVENT"
        };
        note(status, &says);
    }
    let filters = [
        ("item", &q.item),
        ("action", &q.action),
        ("person", &q.person),
    ];
    note(
        "PERIOD",
        &super::audit::covers("Keyring's own log", &vault, q.period, &filters),
    );
    Ok(crate::routes::forms::csv_response(
        &format!("keyring-activity-{vault}.csv"),
        w.into_string(),
    ))
}
