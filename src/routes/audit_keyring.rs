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
use crate::azure::audit::{MAX_ROWS, Range};
use crate::azure::audit_keyring::{self, KeyringEvent, KeyringQuery};
use crate::azure::pim;
use crate::routes::assets::render;
use crate::routes::error::{Need, PageError, PageResult, Problem};
use crate::routes::forms::FieldErrors;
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
    /// The person can't read the workspace.
    no_access: bool,
    capped: bool,
    /// As on the page of Key Vault's log.
    older_url: Option<String>,
    before: Option<(String, String)>,
    /// Key Vault's log, with the filters that it has as well.
    vault_log_url: String,
    /// Log Analytics said some rows may be missing.
    partial: bool,
    errors: FieldErrors,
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
    let Some(workspace) = state.config.audit_workspace_id.clone() else {
        return Err(PageError::new(shell, Problem::not_found()).into());
    };
    let range = Range::parse(&filter.range);
    let here = |more: &str| {
        let same = filter.query_string();
        vault_path(&vault, &format!("/audit/keyring?{same}{more}"))
    };
    let mut page = KeyringPage {
        older_url: None,
        before: (filter.before.parse::<i64>().ok())
            .map(|t| (crate::dates::format_datetime(t), here(""))),
        vault_log_url: super::audit::other_log(
            &vault_path(&vault, "/audit"),
            [&filter.range, &filter.item, &filter.person, &filter.until],
        ),
        shell,
        vault: vault.clone(),
        filter: filter.clone(),
        ranges: Range::ALL,
        range,
        actions: Action::ALL
            .iter()
            .map(|a| (a.as_str(), a.label()))
            .collect(),
        rows: Vec::new(),
        no_access: false,
        capped: false,
        partial: false,
        errors: FieldErrors::new(),
    };
    let period = match super::audit::period(range, &filter.until, &filter.before) {
        Ok(p) => p,
        Err(e) => {
            page.errors.push(e.field, e.message);
            return Ok((StatusCode::UNPROCESSABLE_ENTITY, render(&page)).into_response());
        }
    };
    let q = match KeyringQuery::new(&vault, period, &filter.item, &filter.action, &filter.person) {
        Ok(q) => q,
        Err(e) => {
            let (field, message) = match e.0 {
                "item" => ("item", "Item names use letters, numbers and hyphens."),
                "person" => (
                    "person",
                    "Search for a person by part of their sign-in name, email or ID: letters, numbers, @, dots, _ and - only.",
                ),
                "operation" => ("action", "Pick an action from the list."),
                _ => ("", "Pick a vault first."),
            };
            page.errors.push(field, message);
            return Ok((StatusCode::UNPROCESSABLE_ENTITY, render(&page)).into_response());
        }
    };
    match audit_keyring::query(
        &state.azure,
        &session.0,
        &state.config.loganalytics_url,
        &workspace,
        &q,
    )
    .await
    {
        Ok(result) => {
            page.capped = result.rows.len() >= MAX_ROWS as usize;
            page.older_url = (result.rows.last().filter(|_| page.capped))
                .and_then(|e| super::audit::older_than(&e.time, period))
                .map(|t| here(&format!("&before={t}")));
            page.partial = result.partial;
            page.rows = result.rows.iter().map(Row::from).collect();
        }
        Err(AzureError::Status { status: 403, .. }) => page.no_access = true,
        Err(e) => {
            return Err(PageError::new(
                page.shell,
                Problem::from_azure(&e, Need::ReadAuditLogs).returning_to(&here("")),
            )
            .into());
        }
    }
    Ok(render(&page).into_response())
}
