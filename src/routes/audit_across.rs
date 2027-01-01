//! Audit across every vault the person can see: fixed reports, such as
//! secret values read in the last 7 days, over the Log Analytics
//! workspaces the vaults send their audit logs to.
//!
//! 1. List the vaults (Resource Graph), the first [`MAX_VAULTS`] by name,
//!    through [`every_vault::choose`].
//! 2. Read each vault's diagnostic settings through the shared fan-out,
//!    within `state.fanout`.
//! 3. Group the vaults by workspace and table, and send one query per
//!    group, a few at a time.
//!
//! All of it as the signed-in person, with their ARM and Log Analytics
//! on-behalf-of tokens. Vaults that log nowhere, vaults whose settings
//! can't be read and workspaces that can't be read are listed, on the page
//! and in the CSV. This page only reads, so it writes no audit event.

use std::collections::{HashMap, HashSet};

use askama::Template;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde::Deserialize;

use crate::AppState;
use crate::auth::CurrentSession;
use crate::azure::audit::{self, Range, Workspace};
use crate::azure::audit_across::{
    self, Answer, Refusal, Report, ReportQuery, VaultEvent, WorkspaceGroup,
};
use crate::azure::fanout::{self, Limits};
use crate::azure::vaults::is_valid_vault_name;
use crate::azure::{AzureError, TokenError};
use crate::csv::CsvWriter;
use crate::routes::assets::render;
use crate::routes::audit::EventRow;
use crate::routes::error::{Need, PageError, PageResult, Problem};
use crate::routes::every_vault::{self, MAX_VAULTS};
use crate::routes::forms::FieldError;
use crate::routes::shell::{Section, Shell};
use crate::routes::vault_ctx::{is_valid_object_name, vault_path};

/// The page reads in two stages, diagnostic settings then workspace
/// queries, so each gets half of the fan-out's deadline (`state.fanout`),
/// and the whole page keeps to the same minute as the other pages across
/// vaults. Each vault or workspace keeps the fan-out's own time limit,
/// within its half.
fn stage_limits(all: Limits) -> Limits {
    let deadline = all.deadline / 2;
    Limits {
        concurrency: all.concurrency,
        vault_timeout: all.vault_timeout.min(deadline),
        deadline,
    }
}

const SETTINGS_OUT_OF_TIME: &str =
    "Not read in time. Open the vault's own audit page to see its events";
const WORKSPACE_OUT_OF_TIME: &str =
    "Not read in time. Open one of its vaults' own audit page to see its events";

#[derive(Debug, Default, Deserialize, Clone)]
pub(super) struct ReportFilter {
    #[serde(default)]
    pub report: String,
    #[serde(default)]
    pub range: String,
    #[serde(default)]
    pub person: String,
    /// As on [`super::audit::AuditFilter`].
    #[serde(default)]
    pub until: String,
    #[serde(default)]
    pub before: String,
}

impl ReportFilter {
    /// The checked query, or the field at fault.
    fn query(&self, report: Report) -> Result<ReportQuery, FieldError> {
        let period = super::audit::period(self.range(report), &self.until, &self.before)?;
        ReportQuery::new(report, period, &self.person).map_err(|_| FieldError {
            field: "person",
            message: audit::PERSON_HELP.into(),
        })
    }

    /// The time of the report, as an address has it.
    fn when(&self, report: Report) -> String {
        let mut when = format!("range={}", self.range(report).slug());
        if !self.until.is_empty() {
            let until = crate::auth::return_to::encode(&self.until);
            when.push_str(&format!("&until={until}"));
        }
        when
    }

    /// Every filter of the report but `before`.
    fn query_string(&self, report: Report) -> String {
        format!(
            "report={}&{}&person={}",
            report.slug(),
            self.when(report),
            crate::auth::return_to::encode(self.person.trim())
        )
    }

    fn range(&self, report: Report) -> Range {
        if self.range.is_empty() {
            report.default_range()
        } else {
            Range::parse(&self.range)
        }
    }
}

/// A vault that couldn't be covered, and why in plain words.
pub(super) struct NotRead {
    pub name: String,
    pub reason: String,
}

/// A workspace that couldn't be read, the vaults it covers, and why.
pub(super) struct WorkspaceNotRead {
    pub partial: bool,
    pub name: String,
    pub vaults: String,
    pub reason: String,
}

/// Count distinct IDs, including workspaces queried for both table types.
/// One missing part makes the whole ID partial if another part answered.
#[derive(Default)]
struct Coverage {
    complete: usize,
    partial: usize,
    unread: usize,
}

impl Coverage {
    fn of(total: usize, answered: &HashSet<String>, unsure: &HashSet<String>) -> Self {
        let partial = answered.intersection(unsure).count();
        Self {
            complete: answered.len() - partial,
            partial,
            unread: total.saturating_sub(answered.len()),
        }
    }

    fn summary(&self, noun: &str) -> String {
        let total = self.complete + self.partial + self.unread;
        format!(
            "{} in scope, {} complete, {} partial, {} not read.",
            crate::text::count(total, noun),
            self.complete,
            self.partial,
            self.unread
        )
    }
}

struct Loaded {
    answer: Answer,
    /// Rows were left out to stay within [`audit::MAX_ROWS`].
    capped: bool,
    /// Vaults read, so the page can say what it covers.
    vaults: Coverage,
    workspaces: Coverage,
    /// Vaults whose log was read and has nothing at all in the period: nobody
    /// used them, or their events don't arrive.
    silent: Vec<String>,
    /// Vaults whose first event is well inside the period, and its day.
    late: Vec<(String, String)>,
    no_logging: Vec<String>,
    settings_not_read: Vec<NotRead>,
    workspaces_not_read: Vec<WorkspaceNotRead>,
    /// More vaults than [`MAX_VAULTS`], so only the first were read.
    vaults_total: usize,
    capped_vaults: bool,
    /// ARM ID (lower case) to vault name, for the rows.
    names: HashMap<String, String>,
}

fn settings_reason(err: &AzureError) -> String {
    match err {
        AzureError::Status { status: 403, .. } => {
            "You can't see where it sends its logs. Ask for the Reader role on the vault".into()
        }
        other => fanout::reason(other),
    }
}

fn workspace_reason(err: &AzureError) -> String {
    match err {
        AzureError::Status { status: 403, .. } => {
            "You don't have the Log Analytics Reader role on it".into()
        }
        AzureError::Status { status: 404, .. } => {
            "Not found. It may have been deleted, or be in another tenant".into()
        }
        e if crate::azure::used_by::is_missing_table(e) => {
            "No Key Vault event has reached it yet. New ones can take a few minutes to arrive"
                .into()
        }
        e if crate::azure::used_by::is_other_plan(e) => {
            "Its Key Vault log is in a table on the Basic or Auxiliary plan, which Keyring can't query. On the Analytics plan it can"
                .into()
        }
        other => fanout::reason(other),
    }
}

/// Why a vault with no events is named.
const SILENT: &str = "Keyring can't tell a vault that nobody used from one whose events don't arrive. If its diagnostic setting changed lately, look on the vault's own audit page, which reads the earlier log too for 7 or 31 days.";

/// What a vault's first event may mean when it is well inside the period.
const LATE: &str = "Nothing may have used it before then, its log may start there, or earlier events may be in a log or table that this report didn't read: for 7 or 31 days, the vault's own audit page reads both tables.";

/// The last part of an ARM ID, for showing a workspace.
fn last_segment(id: &str) -> &str {
    id.rsplit('/').next().unwrap_or(id)
}

async fn load(
    state: &AppState,
    session: &CurrentSession,
    q: &ReportQuery,
) -> Result<Loaded, AzureError> {
    let chosen = every_vault::choose(state, session, "").await?;
    let vaults_total = chosen.vault_names.len();
    let (vaults, unusable): (Vec<(String, String)>, Vec<_>) = chosen
        .ids
        .into_iter()
        .partition(|(_, id)| audit::is_safe_resource_id(id));
    let limits = stage_limits(state.fanout);
    let ids: HashMap<String, String> = vaults.iter().cloned().collect();
    let names: HashMap<String, String> = vaults
        .iter()
        .map(|(n, id)| (id.to_ascii_lowercase(), n.clone()))
        .collect();

    // Each vault's diagnostic settings.
    let settings = fanout::read_each_within(
        vaults.iter().map(|(n, _)| n.clone()),
        |vault| {
            let azure = state.azure.clone();
            let sess = session.0.clone();
            let url = state.config.management_url.clone();
            let id = ids.get(&vault).cloned().unwrap_or_default();
            async move {
                match audit::workspaces(&azure, &sess, &url, &id).await {
                    Ok(w) => ((id, w), None),
                    Err(e) => ((id, Vec::new()), Some(settings_reason(&e))),
                }
            }
        },
        limits,
    )
    .await;
    let mut no_logging = Vec::new();
    let mut logging: Vec<(String, Vec<Workspace>)> = Vec::new();
    let skipped: Vec<&str> = settings.skipped.iter().map(|s| s.vault.as_str()).collect();
    for (name, (id, ws)) in settings.read {
        if skipped.contains(&name.as_str()) {
            continue;
        }
        if ws.is_empty() {
            no_logging.push(name);
        } else {
            logging.push((id, ws));
        }
    }
    no_logging.sort();
    let settings_not_read: Vec<NotRead> = settings
        .skipped
        .into_iter()
        .map(|s| NotRead {
            reason: if s.reason == fanout::OUT_OF_TIME {
                SETTINGS_OUT_OF_TIME.into()
            } else {
                s.reason
            },
            name: s.vault,
        })
        .chain(unusable.into_iter().map(|(name, _)| NotRead {
            name,
            reason: "Its Azure resource ID has characters Keyring doesn't use in a request".into(),
        }))
        .collect();

    // One query per workspace and table.
    let groups = audit_across::group(&logging);
    let by_key: HashMap<String, WorkspaceGroup> = groups
        .iter()
        .enumerate()
        .map(|(i, g)| (i.to_string(), g.clone()))
        .collect();
    let answers = fanout::read_each_within(
        (0..groups.len()).map(|i| i.to_string()),
        |key| {
            let azure = state.azure.clone();
            let sess = session.0.clone();
            let url = state.config.loganalytics_url.clone();
            let group = by_key.get(&key).cloned();
            let q = q.clone();
            async move {
                let Some(group) = group else {
                    return (Err(AzureError::Unreadable), None);
                };
                (
                    audit_across::query(&azure, &sess, &url, &group, &q).await,
                    None,
                )
            }
        },
        limits,
    )
    .await;
    let vault_list = |g: &WorkspaceGroup| {
        let mut v: Vec<&str> = g
            .vault_ids
            .iter()
            .map(|id| {
                names
                    .get(&id.to_ascii_lowercase())
                    .map(String::as_str)
                    .unwrap_or_else(|| last_segment(id))
            })
            .collect();
        v.sort();
        v.join(", ")
    };
    let mut ok = Vec::new();
    // One workspace is asked twice when its vaults log to two tables.
    let mut workspaces_read = HashSet::new();
    let mut unsure_workspaces = HashSet::new();
    let workspace_count = groups
        .iter()
        .map(|g| g.workspace.resource_id.to_ascii_lowercase())
        .collect::<HashSet<_>>()
        .len();
    let mut workspaces_not_read = Vec::new();
    let mut vaults_read = HashSet::new();
    // Vaults that sent something, and ones whose log wasn't read whole.
    let mut heard: HashMap<String, Vec<String>> = HashMap::new();
    let mut unsure = HashSet::new();
    let lower =
        |ids: &[String]| -> Vec<String> { ids.iter().map(|id| id.to_ascii_lowercase()).collect() };
    let mut first_error = None;
    for (key, result) in answers.read {
        let Some(group) = by_key.get(&key) else {
            continue;
        };
        match result {
            Ok(a) => {
                vaults_read.extend(lower(&group.vault_ids));
                for (id, first) in a.rows.heard {
                    let times: &mut Vec<String> = heard.entry(id.to_ascii_lowercase()).or_default();
                    times.push(first);
                }
                if a.partial {
                    unsure.extend(lower(&group.vault_ids));
                    unsure_workspaces.insert(group.workspace.resource_id.to_ascii_lowercase());
                    workspaces_not_read.push(WorkspaceNotRead {
                        partial: true,
                        name: last_segment(&group.workspace.resource_id).to_owned(),
                        vaults: vault_list(group),
                        reason: "Azure returned partial results. Some events may be missing".into(),
                    });
                }
                workspaces_read.insert(group.workspace.resource_id.to_ascii_lowercase());
                ok.push(a.rows.answer);
            }
            Err(e) => {
                unsure.extend(lower(&group.vault_ids));
                unsure_workspaces.insert(group.workspace.resource_id.to_ascii_lowercase());
                if !matches!(e, AzureError::Status { status: 403, .. }) {
                    tracing::warn!(error = %e, "audit workspace query failed");
                }
                workspaces_not_read.push(WorkspaceNotRead {
                    partial: false,
                    name: last_segment(&group.workspace.resource_id).to_owned(),
                    vaults: vault_list(group),
                    reason: workspace_reason(&e),
                });
                first_error.get_or_insert(e);
            }
        }
    }
    for s in answers.skipped {
        let Some(group) = by_key.get(&s.vault) else {
            continue;
        };
        unsure.extend(lower(&group.vault_ids));
        unsure_workspaces.insert(group.workspace.resource_id.to_ascii_lowercase());
        workspaces_not_read.push(WorkspaceNotRead {
            partial: false,
            name: last_segment(&group.workspace.resource_id).to_owned(),
            vaults: vault_list(group),
            reason: if s.reason == fanout::OUT_OF_TIME {
                WORKSPACE_OUT_OF_TIME.into()
            } else {
                s.reason
            },
        });
    }
    workspaces_not_read
        .sort_by(|a, b| (&a.name, &a.reason, &a.vaults).cmp(&(&b.name, &b.reason, &b.vaults)));
    workspaces_not_read.dedup_by(|next, kept| {
        let same = next.name == kept.name && next.reason == kept.reason;
        if same && next.vaults != kept.vaults {
            kept.vaults = format!("{}, {}", kept.vaults, next.vaults);
        }
        same
    });
    // Sign-in trouble (consent for Log Analytics, an expired session) is
    // the same for every workspace: show it as the page's error.
    if ok.is_empty()
        && let Some(e @ AzureError::Token(_)) = first_error
    {
        return Err(e);
    }
    let mut silent: Vec<String> = vaults_read
        .iter()
        .filter(|id| !heard.contains_key(*id) && !unsure.contains(*id))
        .map(|id| vault_name(&names, id))
        .collect();
    silent.sort();
    // Older events of a report that is cut were asked for by when they end.
    let end = q.period.end_or(crate::azure::secrets::now_ts());
    let mut late: Vec<(String, String)> = heard
        .iter()
        .filter(|(id, _)| !unsure.contains(*id))
        .filter_map(|(id, times)| {
            let first = super::used_by::first_event(times.iter().map(String::as_str));
            let day = audit::starts_late(&first, q.period.range.days(), end)?;
            Some((vault_name(&names, id), crate::dates::format_date(day)))
        })
        .collect();
    late.sort();
    let (answer, capped) = audit_across::merge(ok, q.report.grouped());
    Ok(Loaded {
        answer,
        capped,
        vaults: Coverage::of(vaults_total, &vaults_read, &unsure),
        workspaces: Coverage::of(workspace_count, &workspaces_read, &unsure_workspaces),
        silent,
        late,
        no_logging,
        settings_not_read,
        workspaces_not_read,
        capped_vaults: chosen.capped,
        vaults_total,
        names,
    })
}

/// The vault name for an ARM ID in a row.
fn vault_name(names: &HashMap<String, String>, id: &str) -> String {
    if let Some(n) = names.get(&id.to_ascii_lowercase()) {
        return n.clone();
    }
    let last = last_segment(id);
    if is_valid_vault_name(last) {
        last.to_owned()
    } else {
        String::new()
    }
}

/// The kind an operation is about, for the way back from the vault's
/// audit page to the item.
fn kind_of(operation: &str) -> &'static str {
    if operation.starts_with("Secret") {
        "secret"
    } else if operation.starts_with("Certificate") {
        "certificate"
    } else if operation.starts_with("Key") {
        "key"
    } else {
        ""
    }
}

pub(super) struct Row {
    pub vault: String,
    pub event: EventRow,
    /// The vault's own audit page, filtered to the item where there is one.
    pub detail_url: String,
}

pub(super) struct RefusalRow {
    pub vault: String,
    /// The request had no token, or not one Key Vault could read.
    pub no_caller: bool,
    pub who: String,
    pub count: String,
    pub last: String,
    /// `last` for the cell: short to show, ISO in `<time>`.
    pub last_when: crate::dates::LogTime,
    pub operations: String,
    pub detail_url: String,
}

/// `when` is [`ReportFilter::when`].
fn detail_url(vault: &str, when: &str, item: &str, person: &str, from: &str) -> String {
    if vault.is_empty() {
        return String::new();
    }
    let enc = crate::auth::return_to::encode;
    let mut url = vault_path(vault, &format!("/audit?{when}"));
    if is_valid_object_name(item) {
        url.push_str(&format!("&item={}", enc(item)));
        if !from.is_empty() {
            url.push_str(&format!("&from={from}"));
        }
    }
    if !person.is_empty() && crate::azure::audit::is_person(person) {
        url.push_str(&format!("&person={}", enc(person)));
    }
    url
}

fn rows(events: &[VaultEvent], names: &HashMap<String, String>, when: &str) -> Vec<Row> {
    events
        .iter()
        .map(|e| {
            let vault = vault_name(names, &e.vault_id);
            Row {
                detail_url: detail_url(
                    &vault,
                    when,
                    &e.event.item,
                    "",
                    kind_of(&e.event.operation),
                ),
                vault,
                event: EventRow::from(&e.event),
            }
        })
        .collect()
}

fn refusal_rows(list: &[Refusal], names: &HashMap<String, String>, when: &str) -> Vec<RefusalRow> {
    list.iter()
        .map(|r| {
            let vault = vault_name(names, &r.vault_id);
            RefusalRow {
                detail_url: detail_url(&vault, when, "", &r.who, ""),
                vault,
                no_caller: r.who.is_empty(),
                who: if r.who.is_empty() {
                    "No caller given".into()
                } else {
                    r.who.clone()
                },
                count: r
                    .count
                    .map_or_else(|| "Not known".into(), |n| n.to_string()),
                last_when: crate::dates::log_time(&r.last),
                last: r
                    .last
                    .replace('T', " ")
                    .trim_end_matches('Z')
                    .split('.')
                    .next()
                    .unwrap_or_default()
                    .to_owned()
                    + " UTC",
                operations: crate::azure::used_by::first_of(
                    &r.operations,
                    audit_across::MAX_OPERATIONS,
                ),
            }
        })
        .collect()
}

#[derive(Template)]
#[template(path = "audit_across.html")]
struct AcrossPage {
    shell: Shell,
    reports: [Report; 5],
    report: Option<Report>,
    filter: ReportFilter,
    ranges: [Range; 4],
    range: Range,
    /// The person report is open with no person given yet.
    needs_person: bool,
    ran: bool,
    rows: Vec<Row>,
    refusals: Vec<RefusalRow>,
    capped: bool,
    /// As on the page of one vault's log.
    older_url: Option<String>,
    paging_warning: Option<&'static str>,
    before: Option<(String, String)>,
    vaults: Coverage,
    workspaces: Coverage,
    silent: Vec<String>,
    /// Vaults whose first event is well inside the period, and its day.
    late: Vec<(String, String)>,
    no_logging: Vec<String>,
    settings_not_read: Vec<NotRead>,
    workspaces_not_read: Vec<WorkspaceNotRead>,
    capped_vaults: bool,
    vaults_total: usize,
    max_vaults: usize,
    csv_url: String,
    errors: crate::routes::forms::FieldErrors,
}

impl AcrossPage {
    fn some_without_caller(&self) -> bool {
        self.refusals.iter().any(|r| r.no_caller)
    }

    fn is_report(&self, r: &Report) -> bool {
        self.report == Some(*r)
    }

    fn is_person_report(&self) -> bool {
        self.report == Some(Report::Person)
    }

    /// Another report, of the time that this one is of. Each has a length of
    /// time of its own when nobody has picked one.
    fn tab_url(&self, to: &Report) -> String {
        let mut same = ReportFilter::default();
        if self.report.is_some_and(|r| self.range != r.default_range()) {
            same.range = self.range.slug().to_owned();
        }
        if super::audit::period(self.range, &self.filter.until, "").is_ok() {
            same.until.clone_from(&self.filter.until);
        }
        format!("/audit?report={}&{}", to.slug(), same.when(*to))
    }

    fn is_grouped(&self) -> bool {
        self.report.is_some_and(Report::grouped)
    }

    /// Said in place of an empty report when no vault's log was read: an
    /// empty one would read as nothing having happened.
    fn nothing_read(&self) -> &'static str {
        "No vault's audit log was read, so this report can't say what happened."
    }

    fn silent_note(&self) -> &'static str {
        SILENT
    }

    /// Every log that was read is empty, whatever the report asks for.
    fn heard_nothing(&self) -> bool {
        self.vaults.partial == 0
            && self.vaults.complete > 0
            && self.silent.len() == self.vaults.complete
    }

    /// The vaults in [`Loaded::silent`], the first few by name.
    fn silent_vaults(&self) -> String {
        first_few(self.silent.iter().cloned())
    }

    fn late_note(&self) -> &'static str {
        LATE
    }

    /// The vaults in [`Loaded::late`], and since when, the first few by name.
    fn late_vaults(&self) -> String {
        first_few(self.late.iter().map(|(v, day)| format!("{v} ({day})")))
    }

    /// Some of what the person can see isn't in the report.
    fn left_out(&self) -> bool {
        self.vaults.partial > 0
            || self.vaults.unread > 0
            || !self.silent.is_empty()
            || !self.late.is_empty()
    }
}

fn first_few(all: impl ExactSizeIterator<Item = String>) -> String {
    const NAMED: usize = 10;
    let more = all.len().saturating_sub(NAMED);
    let mut parts: Vec<String> = all.take(NAMED).collect();
    if more > 0 {
        parts.push(format!("{more} more"));
    }
    crate::text::and(&parts)
}

fn empty_page(shell: Shell, filter: ReportFilter, report: Option<Report>) -> AcrossPage {
    let range = report.map_or(Range::Week, |r| filter.range(r));
    let same = report.map_or_else(String::new, |r| filter.query_string(r));
    let before = filter.before.parse::<i64>().ok();
    AcrossPage {
        csv_url: match before {
            Some(t) => format!("/audit.csv?{same}&before={t}"),
            None => format!("/audit.csv?{same}"),
        },
        older_url: None,
        paging_warning: None,
        before: before.map(|t| (crate::dates::format_datetime(t), format!("/audit?{same}"))),
        shell: shell.at(Section::Audit),
        reports: Report::ALL,
        report,
        needs_person: false,
        filter,
        ranges: Range::ALL,
        range,
        ran: false,
        rows: Vec::new(),
        refusals: Vec::new(),
        capped: false,
        vaults: Coverage::default(),
        workspaces: Coverage::default(),
        silent: Vec::new(),
        late: Vec::new(),
        no_logging: Vec::new(),
        settings_not_read: Vec::new(),
        workspaces_not_read: Vec::new(),
        capped_vaults: false,
        vaults_total: 0,
        max_vaults: MAX_VAULTS,
        errors: crate::routes::forms::FieldErrors::new(),
    }
}

/// `/audit`: audit reports across vaults.
pub(super) async fn page(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Query(filter): Query<ReportFilter>,
) -> PageResult {
    let report = Report::parse(&filter.report);
    let mut page = empty_page(shell, filter.clone(), report);
    let Some(report) = report else {
        return Ok(render(&page).into_response());
    };
    if report == Report::Person && filter.person.trim().is_empty() {
        page.needs_person = true;
        return Ok(render(&page).into_response());
    }
    let q = match filter.query(report) {
        Ok(q) => q,
        Err(e) => {
            page.errors.push(e.field, e.message);
            return Ok((StatusCode::UNPROCESSABLE_ENTITY, render(&page)).into_response());
        }
    };
    let loaded = match load(&state, &session, &q).await {
        Ok(l) => l,
        Err(e) => {
            return Err(PageError::new(
                page.shell,
                Problem::from_azure(&e, need_for(&e)).returning_to(&format!(
                    "/audit?{}{}",
                    filter.query_string(report),
                    super::audit::with_before(&filter.before)
                )),
            )
            .into());
        }
    };
    page.ran = true;
    page.capped = loaded.capped;
    match &loaded.answer {
        Answer::Events(e) => {
            // To what the vault's own page shows for the same time.
            let when = filter.when(report) + &super::audit::with_before(&filter.before);
            page.rows = rows(e, &loaded.names, &when);
            if loaded.capped
                && let Some(older) = super::audit::older_than(e, |e| &e.event.time)
            {
                page.older_url = Some(format!(
                    "/audit?{}&before={}",
                    filter.query_string(report),
                    older.before
                ));
                page.paging_warning = older.warning;
            }
        }
        Answer::Refusals(r) => {
            page.refusals = refusal_rows(r, &loaded.names, &filter.when(report));
        }
    }
    page.vaults = loaded.vaults;
    page.workspaces = loaded.workspaces;
    page.silent = loaded.silent;
    page.late = loaded.late;
    page.no_logging = loaded.no_logging;
    page.settings_not_read = loaded.settings_not_read;
    page.workspaces_not_read = loaded.workspaces_not_read;
    page.capped_vaults = loaded.capped_vaults;
    page.vaults_total = loaded.vaults_total;
    Ok(render(&page).into_response())
}

/// A Resource Graph failure is about listing vaults; a token failure on
/// the queries is about Log Analytics.
fn need_for(e: &AzureError) -> Need {
    match e {
        AzureError::Token(TokenError::ConsentNeeded) => Need::ReadAuditLogs,
        _ => Need::ListVaults,
    }
}

/// CSV of the report. Rows that couldn't be read are named at the end, so
/// the file can't pass for a full report.
fn to_csv(loaded: &Loaded, q: &ReportQuery) -> String {
    let (mut w, cols) = match &loaded.answer {
        Answer::Events(events) => {
            let mut w = CsvWriter::with_header(
                "Vault,Time (UTC),Who,Action,Operation,Item,Outcome,Result,Client IP\r\n",
                events.len() * 140,
            );
            for r in rows(events, &loaded.names, "") {
                let e = &r.event;
                w.field(&r.vault);
                w.field(&e.time);
                w.field(&e.who);
                w.field(&e.what);
                w.field(&e.operation);
                w.field(&e.item);
                w.raw(e.outcome.label());
                w.field(&e.result);
                w.field(&e.client_ip);
                w.end_row();
            }
            (w, 9)
        }
        Answer::Refusals(list) => {
            let mut w = CsvWriter::with_header(
                "Vault,Who,Refused,Last refused (UTC),Operations\r\n",
                list.len() * 100,
            );
            for r in refusal_rows(list, &loaded.names, "") {
                w.field(&r.vault);
                w.field(&r.who);
                w.raw(&r.count);
                w.field(&r.last);
                w.field(&r.operations);
                w.end_row();
            }
            (w, 5)
        }
    };
    for v in &loaded.no_logging {
        w.not_read(
            v,
            "Doesn't send its audit logs to a Log Analytics workspace",
            cols,
        );
    }
    for v in &loaded.settings_not_read {
        w.not_read(&v.name, &v.reason, cols);
    }
    for v in &loaded.silent {
        w.status_row(
            v,
            "NO EVENTS",
            &format!(
                "The log Keyring read has no event of any kind from it in this time range. {SILENT}"
            ),
            cols,
        );
    }
    for (v, day) in &loaded.late {
        let says = format!("Its first event in this time range is from {day}. {LATE}");
        w.status_row(v, "FIRST EVENT", &says, cols);
    }
    for ws in &loaded.workspaces_not_read {
        w.status_row(
            &ws.vaults,
            if ws.partial { "PARTIAL" } else { "NOT READ" },
            &format!("Workspace {}: {}", ws.name, ws.reason),
            cols,
        );
    }
    if loaded.capped_vaults {
        w.status_row(
            "",
            "CUT OFF",
            &format!(
                "Only the first {MAX_VAULTS} of {} vaults by name were checked",
                loaded.vaults_total
            ),
            cols,
        );
    }
    if loaded.capped {
        if let Answer::Events(events) = &loaded.answer
            && let Some(warning) =
                super::audit::older_than(events, |e| &e.event.time).and_then(|o| o.warning)
        {
            w.status_row("", "CUT OFF", warning, cols);
        }
        w.status_row(
            "",
            "CUT OFF",
            &format!(
                "Only the first {} rows are included. Use a shorter time range, or set Up to to an earlier day",
                audit::MAX_ROWS
            ),
            cols,
        );
    }
    let end = q.period.end_or(crate::azure::secrets::now_ts());
    let at = crate::dates::format_datetime;
    let mut covers = format!(
        "{} from {} to {}",
        q.report.title(),
        at(end - q.period.range.seconds()),
        at(q.period.last().unwrap_or(end))
    );
    if let Some(p) = &q.person {
        covers.push_str(&format!(", person {p}"));
    }
    covers.push_str(&format!(
        ". {} {}",
        loaded.vaults.summary("vault"),
        loaded.workspaces.summary("Log Analytics workspace")
    ));
    w.status_row("", "PERIOD", &covers, cols);
    w.into_string()
}

/// `/audit.csv`: CSV export for an across-vaults audit report.
pub(super) async fn csv(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Query(filter): Query<ReportFilter>,
) -> PageResult {
    let Some(report) = Report::parse(&filter.report) else {
        return Err(PageError::new(shell.at(Section::Audit), Problem::not_found()).into());
    };
    let q = match filter.query(report) {
        Ok(q) => q,
        Err(e) => {
            return Err(PageError::new(
                shell.at(Section::Audit),
                Problem::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Those filters aren't valid",
                    e.message,
                ),
            )
            .into());
        }
    };
    let loaded = match load(&state, &session, &q).await {
        Ok(l) => l,
        Err(e) => {
            return Err(PageError::new(
                shell.at(Section::Audit),
                Problem::from_azure(&e, need_for(&e)),
            )
            .into());
        }
    };
    Ok(crate::routes::forms::csv_response(
        &format!("keyring-audit-{}.csv", report.slug()),
        to_csv(&loaded, &q),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn both_stages_fit_inside_the_request_limit() {
        let stage = stage_limits(Limits::STANDARD);
        assert_eq!(stage.deadline * 2, Limits::STANDARD.deadline);
        assert!(
            stage.deadline * 2 + Duration::from_secs(20) <= crate::routes::headers::REQUEST_TIMEOUT
        );
        assert!(stage.vault_timeout < stage.deadline);
        // Shortened limits in tests shorten both stages.
        let quick = stage_limits(Limits {
            concurrency: 2,
            vault_timeout: Duration::from_secs(5),
            deadline: Duration::from_secs(2),
        });
        assert_eq!(quick.vault_timeout, Duration::from_secs(1));
    }

    #[test]
    fn detail_links_stay_on_the_vaults_own_page() {
        assert_eq!(
            detail_url("kv-a", "range=7d", "db-password", "", "secret"),
            "/v/kv-a/audit?range=7d&item=db-password&from=secret"
        );
        assert_eq!(
            detail_url("kv-a", "range=31d", "", "sam@example.com", ""),
            "/v/kv-a/audit?range=31d&person=sam%40example.com"
        );
        // Values that couldn't be a name or a person are left out.
        assert_eq!(
            detail_url("kv-a", "range=24h", "a b", "x\"y", "secret"),
            "/v/kv-a/audit?range=24h"
        );
        assert_eq!(detail_url("", "range=24h", "db", "", ""), "");
    }
}
