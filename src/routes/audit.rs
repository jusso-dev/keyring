//! Audit view: who did what in a vault, from its diagnostic logs in Log
//! Analytics. Read as the signed-in user, with the Log Analytics OBO token.

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde::Deserialize;

use crate::AppState;
use crate::auth::CurrentSession;
use crate::azure::AzureError;
use crate::azure::audit::{self, AuditQuery, Event, OPERATIONS, Outcome, Period, Range};
use crate::azure::vaults;
use crate::csv::CsvWriter;
use crate::routes::assets::render;
use crate::routes::error::{Halt, Need, PageError, PageResult, Problem};
use crate::routes::forms::{FieldError, FieldErrors};
use crate::routes::shell::{Section, Shell};
use crate::routes::vault_ctx::{self, vault_path};

#[derive(Debug, Default, Deserialize, Clone)]
pub(super) struct AuditFilter {
    #[serde(default)]
    pub range: String,
    #[serde(default)]
    pub item: String,
    #[serde(default)]
    pub operation: String,
    #[serde(default)]
    pub person: String,
    /// The last day to show, as YYYY-MM-DD. Today without it.
    #[serde(default)]
    pub until: String,
    /// See [`older_than`].
    #[serde(default)]
    pub before: String,
    /// `secret`, `certificate` or `key`: what the item is, for the link back to
    /// it and to leave out another kind's of the same name.
    #[serde(default)]
    pub from: String,
    /// The item that `from` is of, as the page's own form sends it back.
    #[serde(default)]
    pub of: String,
}

impl AuditFilter {
    /// Without `from` once another item is asked for: that was of the item the
    /// person came from.
    fn known(mut self) -> Self {
        if !self.of.is_empty() && !self.of.trim().eq_ignore_ascii_case(self.item.trim()) {
            self.from.clear();
        }
        self.of.clear();
        self
    }

    /// Every filter but `before`.
    fn query_string(&self) -> String {
        let enc = crate::auth::return_to::encode;
        let mut q = format!(
            "range={}&item={}&operation={}&person={}",
            enc(&self.range),
            enc(&self.item),
            enc(&self.operation),
            enc(&self.person)
        );
        for (name, value) in [("until", &self.until), ("from", &self.from)] {
            if !value.is_empty() {
                q.push_str(&format!("&{name}={}", enc(value)));
            }
        }
        q
    }
}

/// `before` for the end of an address, when there is one.
pub(super) fn with_before(before: &str) -> String {
    before
        .parse::<i64>()
        .map_or_else(|_| String::new(), |t| format!("&before={t}"))
}

/// The address of the vault's other log at `path`, with the filters that both
/// have, so far as they are set.
pub(super) fn other_log(path: &str, [range, item, person, until, before]: [&str; 5]) -> String {
    let both = [
        ("range", range),
        ("item", item),
        ("person", person),
        ("until", until),
        ("before", before),
    ];
    let set: Vec<String> = (both.iter().filter(|(_, v)| !v.is_empty()))
        .map(|(k, v)| format!("{k}={}", crate::auth::return_to::encode(v)))
        .collect();
    if set.is_empty() {
        return path.to_owned();
    }
    format!("{path}?{}", set.join("&"))
}

/// The time that a log page is about: `range` long, up to the end of the day
/// `until`. `before` (Unix seconds) is where a link to older events left off.
pub(super) fn period(range: Range, until: &str, before: &str) -> Result<Period, FieldError> {
    const DAY: i64 = 86_400;
    let until = match until.trim() {
        "" => None,
        day => Some(
            crate::dates::parse_iso_date(day).ok_or_else(|| FieldError {
                field: "until",
                message: "Enter a real date as YYYY-MM-DD.".into(),
            })? + DAY,
        ),
    };
    let past = 0..crate::azure::secrets::now_ts();
    Ok(Period {
        range,
        end: until.filter(|t| past.contains(t)),
        before: before.parse::<i64>().ok().filter(|t| past.contains(t)),
    })
}

/// Ordinarily replay the oldest second in case the page ended mid-second.
/// A full page in one second would repeat forever. Step past it and tell
/// the reader exactly what the next page may leave out.
pub(super) struct Older {
    pub before: i64,
    pub warning: Option<&'static str>,
}

pub(super) fn older_than<T>(events: &[T], time: impl Fn(&T) -> &str) -> Option<Older> {
    if events.len() < audit::MAX_ROWS as usize {
        return None;
    }
    let second = |e: &T| crate::dates::parse_rfc3339(time(e), true);
    let last = second(events.last()?)?;
    let busy = second(events.first()?)? == last;
    Some(Older {
        before: if busy { last } else { last + 1 },
        warning: busy.then_some("More events may exist in this second. The next page starts before this second. Narrow the filters or check Log Analytics for the full second."),
    })
}

pub(super) struct EventRow {
    pub time: String,
    /// The same time for the cell: short to show, ISO in `<time>`.
    pub when: crate::dates::LogTime,
    pub who: String,
    pub what: String,
    pub operation: String,
    pub item: String,
    /// How it ended, by the one rule in [`Outcome::of`].
    pub outcome: Outcome,
    /// What Azure wrote: the status code and `ResultSignature`, such as
    /// `202 Accepted`.
    pub result: String,
    pub client_ip: String,
}

impl EventRow {
    pub(super) fn from(e: &Event) -> Self {
        Self {
            when: crate::dates::log_time(&e.time),
            time: e
                .time
                .replace('T', " ")
                .trim_end_matches('Z')
                .split('.')
                .next()
                .unwrap_or_default()
                .to_owned()
                + " UTC",
            who: if e.who.is_empty() {
                "Unknown".into()
            } else {
                e.who.clone()
            },
            what: audit::describe(&e.operation),
            operation: e.operation.clone(),
            item: e.item.clone(),
            outcome: e.outcome(),
            result: result_detail(e),
            client_ip: e.client_ip.clone(),
        }
    }
}

/// The status code and signature as Azure wrote them, without repeating
/// one that is the same number.
fn result_detail(e: &Event) -> String {
    let sig = e.result.trim();
    match e.status {
        Some(code) if sig.is_empty() || sig == code.to_string() => code.to_string(),
        Some(code) => format!("{code} {sig}"),
        None => sig.to_owned(),
    }
}

impl EventRow {
    pub(super) fn is_allowed(&self) -> bool {
        self.outcome == Outcome::Allowed
    }
    pub(super) fn is_accepted(&self) -> bool {
        self.outcome == Outcome::Accepted
    }
    pub(super) fn is_refused(&self) -> bool {
        self.outcome == Outcome::Refused
    }
    pub(super) fn is_failed(&self) -> bool {
        self.outcome == Outcome::Failed
    }
}

/// What's missing, so there's nothing to show.
pub(super) enum Unavailable {
    Logging,
    WorkspaceAccess,
    WorkspaceGone,
    /// On a table plan that takes no queries like Keyring's.
    TablePlan,
    SettingsAccess,
}

impl Unavailable {
    /// Status for a CSV export that has nothing to export.
    fn status(&self) -> StatusCode {
        match self {
            Self::Logging | Self::WorkspaceGone | Self::TablePlan => StatusCode::NOT_FOUND,
            Self::WorkspaceAccess | Self::SettingsAccess => StatusCode::FORBIDDEN,
        }
    }
}

/// Events from the workspaces that answered, and a count of those that
/// didn't.
pub(super) struct Loaded {
    pub events: Vec<Event>,
    /// Workspaces the vault logs to.
    pub workspaces: usize,
    /// Workspaces that refused the user (403).
    pub denied: usize,
    /// Workspaces that failed some other way (throttling, a 5xx, no answer).
    pub failed: usize,
    /// Workspaces that aren't there (404).
    pub gone: usize,
    partial_workspaces: Vec<String>,
    unread_workspaces: Vec<String>,
    /// The day of the vault's first event, when it leaves part of the time
    /// range out.
    since: Option<String>,
    /// Everything was read, and has no event of any kind from the vault.
    silent: bool,
}

impl Loaded {
    fn unread(&self) -> usize {
        self.denied + self.failed + self.gone
    }

    fn partial_notice(&self) -> Option<String> {
        (!self.partial_workspaces.is_empty()).then(|| {
            format!(
                "Azure returned partial results from {} of {} Log Analytics {} ({}). Some events may be missing.",
                self.partial_workspaces.len(), self.workspaces, if self.workspaces == 1 { "workspace" } else { "workspaces" }, self.partial_workspaces.join(", ")
            )
        })
    }

    fn since_notice(&self) -> Option<String> {
        let day = self.since.as_ref()?;
        // With some of the log unread, there may be earlier ones in that.
        Some(
            if self.unread() > 0 || !self.partial_workspaces.is_empty() {
                format!(
                    "The first event from this vault that Keyring could read in this time is from {day}."
                )
            } else {
                format!(
                    "The first event from this vault in this time is from {day}. Either nothing used it before then, or its log starts there."
                )
            },
        )
    }

    /// An empty log isn't one that says that nothing was done.
    fn silent_notice(&self, up_to_now: bool) -> Option<String> {
        let why = if up_to_now {
            "nothing used it, its log wasn't sent or kept then, or its newest events haven't arrived yet"
        } else {
            "nothing used it, or its log wasn't sent or kept then"
        };
        self.silent.then(|| {
            format!("The log has no event of any kind from this vault in this time: {why}")
        })
    }

    fn unread_notice(&self) -> Option<String> {
        if self.unread() == 0 {
            return None;
        }
        let why = match (self.denied, self.failed, self.gone) {
            (_, 0, 0) => "you don't have the Log Analytics Reader role on it",
            (0, _, 0) => "Azure didn't answer in time or returned an error. Try again in a minute",
            (0, 0, _) => {
                "it wasn't found. It may have been deleted, or be in another tenant, and the vault's diagnostic settings still name it"
            }
            (_, _, 0) => {
                "you don't have the Log Analytics Reader role on some, and others returned an error"
            }
            (0, _, _) => {
                "some weren't found and may have been deleted, and others returned an error"
            }
            (_, 0, _) => {
                "you don't have the Log Analytics Reader role on some, and others weren't found and may have been deleted"
            }
            _ => {
                "you don't have the Log Analytics Reader role on some, others weren't found and may have been deleted, and others returned an error"
            }
        };
        let (n, m) = (self.unread(), self.workspaces);
        let noun = if m == 1 { "workspace" } else { "workspaces" };
        Some(format!(
            "{n} of {m} Log Analytics {noun} this vault logs to couldn't be read ({why}), so some events may be missing. The unread workspaces were {}.",
            self.unread_workspaces.join(", ")
        ))
    }
}

#[derive(Template)]
#[template(path = "audit.html")]
struct AuditPage {
    shell: Shell,
    vault: String,
    filter: AuditFilter,
    ranges: [Range; 4],
    range: Range,
    operations: &'static [(&'static str, &'static str)],
    rows: Vec<EventRow>,
    unavailable: Option<Unavailable>,
    /// Some workspaces couldn't be read, in plain words.
    partial: Option<String>,
    /// Where the log starts, when that is inside the time range.
    since: Option<String>,
    /// It has nothing at all from this vault.
    silent: Option<String>,
    /// New events may be on their way.
    up_to_now: bool,
    capped: bool,
    /// The events before the oldest here, when there are more.
    older_url: Option<String>,
    paging_warning: Option<&'static str>,
    /// These are older ones: before when, and the way back to the newest.
    before: Option<(String, String)>,
    /// Keyring's own log, with the filters that it has as well.
    keyring_url: String,
    csv_url: String,
    /// A filter that isn't valid, tied to its field.
    errors: FieldErrors,
    /// `KEYRING_AUDIT_WORKSPACE_ID` is set, so the Keyring activity view
    /// exists.
    keyring_activity: bool,
}

impl AuditPage {
    /// Link back to the item this view is filtered to, if we know its kind.
    fn back_url(&self) -> Option<String> {
        let base = match self.filter.from.as_str() {
            "secret" => "/secrets",
            "certificate" => "/certificates",
            "key" => "/keys",
            _ => return None,
        };
        crate::routes::vault_ctx::is_valid_object_name(&self.filter.item)
            .then(|| vault_path(&self.vault, &format!("{base}/{}", self.filter.item)))
    }

    fn is_no_logging(&self) -> bool {
        matches!(self.unavailable, Some(Unavailable::Logging))
    }
    fn is_no_workspace_access(&self) -> bool {
        matches!(self.unavailable, Some(Unavailable::WorkspaceAccess))
    }
    fn is_no_workspace(&self) -> bool {
        matches!(self.unavailable, Some(Unavailable::WorkspaceGone))
    }
    fn is_other_plan(&self) -> bool {
        matches!(self.unavailable, Some(Unavailable::TablePlan))
    }
    fn is_no_settings_access(&self) -> bool {
        matches!(self.unavailable, Some(Unavailable::SettingsAccess))
    }
}

/// The ARM ID of the vault in the address, from the session's copy or
/// Resource Graph. The session keeps one ID, for the vault last used, so
/// the copy is only used (or stored) while that is this vault: another tab
/// may have moved on to a different one.
pub(super) async fn vault_id(
    state: &AppState,
    session: &CurrentSession,
    vault: &str,
) -> Result<Option<String>, AzureError> {
    if let Some(id) = session.0.vault_id_for(vault) {
        return Ok(Some(id));
    }
    let url = &state.config.management_url;
    let all = vaults::recent_vaults(&state.azure, &session.0, url, vault).await?;
    let id = all
        .iter()
        .find(|v| v.name.eq_ignore_ascii_case(vault))
        .map(|v| v.id.clone());
    if let Some(id) = &id {
        session.0.set_vault_id_for(vault, id.clone());
    }
    Ok(id)
}

/// The page for a failed [`load`].
fn load_problem(shell: Shell, err: &AzureError, vault: &str, filter: &AuditFilter) -> Halt {
    let problem = match err {
        AzureError::Status { code: Some(c), .. } if c == NOT_LISTED => {
            Problem::vault_not_listed(vault)
        }
        _ => {
            let same = filter.query_string();
            let before = with_before(&filter.before);
            let same = vault_path(vault, &format!("/audit?{same}{before}"));
            Problem::from_azure(err, Need::ReadAuditLogs).returning_to(&same)
        }
    };
    PageError::new(shell, problem).into()
}

/// The code [`load`] gives when Resource Graph doesn't list the vault.
const NOT_LISTED: &str = "VaultNotFound";

/// Load events for the current vault and filter. A workspace that can't be
/// read doesn't hide the others: the result says how many were left out.
/// Only when none could be read is it an error or [`Unavailable`].
pub(super) async fn load(
    state: &AppState,
    session: &CurrentSession,
    vault: &str,
    q: &AuditQuery,
) -> Result<Result<Loaded, Unavailable>, AzureError> {
    let Some(id) = vault_id(state, session, vault).await? else {
        return Err(AzureError::Status {
            status: 404,
            code: Some(NOT_LISTED.into()),
            message: None,
            inner_message: None,
        });
    };
    let workspaces = match audit::workspaces(
        &state.azure,
        &session.0,
        &state.config.management_url,
        &id,
    )
    .await
    {
        Ok(w) => w,
        Err(AzureError::Status { status: 403, .. }) => {
            return Ok(Err(Unavailable::SettingsAccess));
        }
        Err(e) => return Err(e),
    };
    if workspaces.is_empty() {
        return Ok(Err(Unavailable::Logging));
    }
    let mut events = Vec::new();
    let mut oldest = Vec::new();
    let mut partial_workspaces = Vec::new();
    let mut unread_workspaces = Vec::new();
    let mut denied = 0;
    let mut failure = None;
    let mut failed = 0;
    let mut gone = 0;
    let ws_count = workspaces.len();
    let mut set = tokio::task::JoinSet::new();
    for ws in workspaces {
        let azure = state.azure.clone();
        let sess = session.0.clone();
        let url = state.config.loganalytics_url.clone();
        let q = q.clone();
        set.spawn(async move {
            let res = audit::query(&azure, &sess, &url, &ws, &q).await;
            (ws.resource_id, res)
        });
    }
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((ws_id, Ok(result))) => {
                if result.partial {
                    partial_workspaces.push(ws_id);
                }
                events.push(result.events);
                oldest.push(result.oldest);
            }
            Ok((ws_id, Err(AzureError::Status { status: 403, .. }))) => {
                unread_workspaces.push(ws_id);
                denied += 1;
            }
            Ok((ws_id, Err(e))) => {
                tracing::warn!(error = %e, "audit workspace query failed");
                unread_workspaces.push(ws_id);
                if matches!(e, AzureError::Status { status: 404, .. }) {
                    gone += 1;
                    continue;
                }
                failed += 1;
                failure.get_or_insert(e);
            }
            Err(_) => {
                tracing::warn!("audit workspace task panicked");
                failed += 1;
            }
        }
    }
    if gone == ws_count {
        return Ok(Err(Unavailable::WorkspaceGone));
    }
    // A role on one would do, whatever became of the others.
    if denied + gone == ws_count {
        return Ok(Err(Unavailable::WorkspaceAccess));
    }
    if denied + failed + gone == ws_count
        && let Some(e) = failure
    {
        if crate::azure::used_by::is_other_plan(&e) {
            return Ok(Err(Unavailable::TablePlan));
        }
        return Err(e);
    }
    let mut events = audit::without_copies(events);
    events.sort_by(|a, b| {
        crate::dates::log_time_key(&b.time).cmp(crate::dates::log_time_key(&a.time))
    });
    events.truncate(audit::MAX_ROWS as usize);
    let first = crate::routes::used_by::first_event(oldest.iter().map(String::as_str));
    let end = q.period.end_or(crate::azure::secrets::now_ts());
    let since =
        audit::starts_late(&first, q.period.range.days(), end).map(crate::dates::format_date);
    let read = partial_workspaces.len() + denied + failed + gone;
    Ok(Ok(Loaded {
        silent: first.is_empty() && events.is_empty() && read == 0 && q.period.before.is_none(),
        events,
        workspaces: ws_count,
        partial_workspaces,
        unread_workspaces,
        denied,
        failed,
        gone,
        since,
    }))
}

/// On a bad filter, the field at fault (empty for the vault, which has no
/// field on the page) and what to do about it.
fn build_query(vault: &str, f: &AuditFilter) -> Result<AuditQuery, FieldError> {
    let period = period(Range::parse(&f.range), &f.until, &f.before)?;
    let q = AuditQuery::new(vault, period, &f.item, &f.operation, &f.person);
    q.map(|q| q.of_kind(&f.from)).map_err(|e| {
        let (field, message) = match e.0 {
            "item" => ("item", "Item names use letters, numbers and hyphens."),
            "person" => ("person", audit::PERSON_HELP),
            "operation" => ("operation", "Pick an action from the list."),
            _ => ("", "Pick a vault first."),
        };
        FieldError {
            field,
            message: message.into(),
        }
    })
}

fn current_vault(
    session: &CurrentSession,
    shell: Shell,
    vault: &str,
) -> Result<(String, Shell), Halt> {
    vault_ctx::path_vault(session, shell, Section::Audit, vault)
}

fn empty_page(state: &AppState, shell: Shell, vault: &str, filter: &AuditFilter) -> AuditPage {
    let mut csv_url = vault_path(vault, &format!("/audit.csv?{}", filter.query_string()));
    let before = filter.before.parse::<i64>().ok().map(|t| {
        csv_url.push_str(&format!("&before={t}"));
        (
            crate::dates::format_datetime(t),
            vault_path(vault, &format!("/audit?{}", filter.query_string())),
        )
    });
    AuditPage {
        csv_url,
        before,
        older_url: None,
        paging_warning: None,
        keyring_url: other_log(
            &vault_path(vault, "/audit/keyring"),
            [
                &filter.range,
                &filter.item,
                &filter.person,
                &filter.until,
                &filter.before,
            ],
        ),
        shell,
        vault: vault.to_owned(),
        filter: filter.clone(),
        ranges: Range::ALL,
        range: Range::parse(&filter.range),
        operations: &OPERATIONS,
        rows: Vec::new(),
        unavailable: None,
        partial: None,
        since: None,
        silent: None,
        up_to_now: true,
        capped: false,
        errors: FieldErrors::new(),
        keyring_activity: state.config.activity_workspace().is_some(),
    }
}

pub(super) async fn page(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
    Query(filter): Query<AuditFilter>,
) -> PageResult {
    let filter = filter.known();
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    let mut page = empty_page(&state, shell, &vault, &filter);
    let q = match build_query(&vault, &filter) {
        Ok(q) => q,
        Err(e) => {
            page.errors.push(e.field, e.message);
            return Ok((StatusCode::UNPROCESSABLE_ENTITY, render(&page)).into_response());
        }
    };
    match load(&state, &session, &vault, &q).await {
        Ok(Ok(loaded)) => {
            page.capped = loaded.events.len() >= audit::MAX_ROWS as usize;
            if let Some(older) = older_than(&loaded.events, |e| &e.time) {
                let same = filter.query_string();
                page.older_url = Some(vault_path(
                    &vault,
                    &format!("/audit?{same}&before={}", older.before),
                ));
                page.paging_warning = older.warning;
            }
            page.rows = loaded.events.iter().map(EventRow::from).collect();
            let notices = [loaded.unread_notice(), loaded.partial_notice()]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>();
            page.since = loaded.since_notice();
            page.up_to_now = q.period.end.is_none();
            page.silent = loaded.silent_notice(page.up_to_now);
            page.partial = (!notices.is_empty()).then(|| notices.join(" "));
        }
        Ok(Err(u)) => page.unavailable = Some(u),
        Err(e) => {
            return Err(load_problem(page.shell, &e, &vault, &filter));
        }
    }
    Ok(render(&page).into_response())
}

/// What the file is of, so that it says so without its name or the page: with
/// no events in it as well.
pub(super) fn covers(
    log: &str,
    vault: &str,
    period: Period,
    filters: &[(&str, &Option<String>)],
) -> String {
    let end = period.end_or(crate::azure::secrets::now_ts());
    let at = crate::dates::format_datetime;
    let mut said = format!(
        "{log} of {vault} from {} to {}",
        at(end - period.range.seconds()),
        at(period.last().unwrap_or(end))
    );
    for (what, value) in filters {
        if let Some(v) = value {
            said.push_str(&format!(", {what} {v}"));
        }
    }
    said
}

/// CSV of the same rows the page shows for these filters.
pub(super) fn to_csv(events: &[Event]) -> String {
    let mut w = CsvWriter::with_header(
        "Time (UTC),Who,Action,Operation,Item,Outcome,Result,Client IP\r\n",
        events.len() * 128 + 128,
    );
    for e in events {
        let r = EventRow::from(e);
        w.field(&e.time);
        w.field(&r.who);
        w.field(&r.what);
        w.field(&r.operation);
        w.field(&r.item);
        w.raw(r.outcome.label());
        w.field(&r.result);
        w.field(&r.client_ip);
        w.end_row();
    }
    w.into_string()
}

pub(super) async fn csv(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
    Query(filter): Query<AuditFilter>,
) -> PageResult {
    let filter = filter.known();
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    let q = match build_query(&vault, &filter) {
        Ok(q) => q,
        Err(e) => {
            return Err(PageError::new(
                shell,
                Problem::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Those filters aren't valid",
                    e.message,
                ),
            )
            .into());
        }
    };
    let loaded = match load(&state, &session, &vault, &q).await {
        Ok(Ok(l)) => l,
        // Nothing to export. Show the same explanation as the page, with
        // a status that says so, rather than an empty file that reads as
        // "no events".
        Ok(Err(u)) => {
            let status = u.status();
            let mut page = empty_page(&state, shell, &vault, &filter);
            page.unavailable = Some(u);
            return Ok((status, render(&page)).into_response());
        }
        Err(e) => {
            return Err(load_problem(shell, &e, &vault, &filter));
        }
    };
    let mut w = CsvWriter::with_header(&to_csv(&loaded.events), 256);
    let capped = loaded
        .events
        .last()
        .filter(|_| loaded.events.len() >= audit::MAX_ROWS as usize)
        .map(|e| {
            format!(
                "Only the newest {} events of this time are here, back to {}. For older ones, set Up to to an earlier day, or select Older events on the page and download again",
                audit::MAX_ROWS,
                EventRow::from(e).time
            )
        });
    for (status, notice) in [
        ("CUT OFF", capped),
        (
            "CUT OFF",
            older_than(&loaded.events, |e| &e.time)
                .and_then(|o| o.warning)
                .map(str::to_owned),
        ),
        ("NOT READ", loaded.unread_notice()),
        ("PARTIAL", loaded.partial_notice()),
        ("FIRST EVENT", loaded.since_notice()),
        ("NO EVENTS", loaded.silent_notice(q.period.end.is_none())),
        (
            "PERIOD",
            Some(covers(
                "Key Vault's log",
                &vault,
                q.period,
                &[
                    ("item", &q.item),
                    ("kind", &q.kind()),
                    ("operation", &q.operation),
                    ("person", &q.person),
                ],
            )),
        ),
    ] {
        let Some(note) = notice else { continue };
        w.raw(status);
        w.field(&note);
        for _ in 2..8 {
            w.raw("");
        }
        w.end_row();
    }
    Ok(crate::routes::forms::csv_response(
        &format!("keyring-audit-{vault}.csv"),
        w.into_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_result_isnt_said_twice() {
        for (status, result, says) in [
            (Some(200), "OK", "200 OK"),
            (Some(200), "200", "200"),
            (Some(200), " ", "200"),
            (None, "Forbidden", "Forbidden"),
            (None, "", ""),
        ] {
            let event = Event {
                time: String::new(),
                who: String::new(),
                operation: String::new(),
                item: String::new(),
                result: result.into(),
                client_ip: String::new(),
                status,
                result_type: String::new(),
            };
            assert_eq!(result_detail(&event), says);
        }
    }
}
