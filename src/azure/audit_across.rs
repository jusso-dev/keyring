//! Audit across vaults: fixed reports over the Log Analytics workspaces the
//! person's vaults send their audit logs to, read as the signed-in person.
//!
//! Vaults that log to the same workspace and table are covered by one
//! query. Their ARM resource IDs reach the query only as escaped string
//! literals in `let` lines at the top (see [`kql_string`]), and the person
//! filter is checked first and then goes in the same way. The rest of the
//! query is fixed text: each report is a fixed body, and time ranges come
//! from a fixed list.

use std::collections::BTreeMap;

use crate::auth::session::Session;
use crate::azure::audit::{
    BadFilter, Event, MAX_ROWS, Outcome, Period, Range, WHO_MATCHES_KQL, Workspace, is_person,
    is_safe_resource_id, kql_string, kv_event_fields_kql, kv_source_kql, outcome_kql,
};
use crate::azure::{AzureClient, AzureError};
use crate::dates::log_time_key;

/// The fixed reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Report {
    /// Secret values read (allowed `SecretGet`).
    Reads,
    /// Secret reads of a certificate's backing secret, which carries the
    /// private key.
    PrivateKeys,
    /// Deletes, purges and recoveries.
    Changes,
    /// Refused requests (401 or 403), grouped by person and vault.
    Refused,
    /// Everything one person did.
    Person,
}

/// Operations the deletes report covers. All are in [`super::audit::OPERATIONS`].
pub const CHANGE_OPERATIONS: [&str; 9] = [
    "SecretDelete",
    "SecretPurge",
    "SecretRecover",
    "CertificateDelete",
    "CertificatePurge",
    "CertificateRecover",
    "KeyDelete",
    "KeyPurge",
    "KeyRecover",
];

impl Report {
    pub const ALL: [Report; 5] = [
        Report::Reads,
        Report::PrivateKeys,
        Report::Changes,
        Report::Refused,
        Report::Person,
    ];

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.slug() == s)
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::Reads => "reads",
            Self::PrivateKeys => "private-keys",
            Self::Changes => "deletes",
            Self::Refused => "refused",
            Self::Person => "person",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::Reads => "Secret values read",
            Self::PrivateKeys => "Private keys downloaded",
            Self::Changes => "Deletes, purges and recoveries",
            Self::Refused => "Refused requests",
            Self::Person => "Activity by one person",
        }
    }

    /// What the report shows, in one or two plain sentences.
    pub fn about(self) -> &'static str {
        match self {
            Self::Reads => "Every allowed read of a secret's value.",
            Self::PrivateKeys => {
                "Reads of a certificate's backing secret, which holds its private key. A secret read counts when somebody read or changed a certificate with that name in the same vault and period. Keyring's own download always does, other tools may not."
            }
            Self::Changes => {
                "Every delete, permanent delete (purge) and recovery of a secret, certificate or key, allowed or refused."
            }
            Self::Refused => {
                "Requests Key Vault refused (401 or 403), counted by person and vault, most refused first. Requests with no caller come last."
            }
            Self::Person => {
                "Everything one person did, by part of their sign-in name, email or ID."
            }
        }
    }

    /// The range a fixed link opens with.
    pub fn default_range(self) -> Range {
        match self {
            Self::PrivateKeys | Self::Changes => Range::Month,
            Self::Reads | Self::Refused | Self::Person => Range::Week,
        }
    }

    /// True for the report whose rows are counts, not events.
    pub fn grouped(self) -> bool {
        matches!(self, Self::Refused)
    }

    /// The fixed text after the `let` lines and the shared source: what the
    /// report finds, as `found`.
    fn body(self) -> String {
        let allowed = format!(
            "| where Outcome in ('{}', '{}')\n",
            Outcome::Allowed.kql(),
            Outcome::Accepted.kql()
        );
        let latest = format!("| order by TimeGenerated desc\n| take {MAX_ROWS}");
        match self {
            Self::Reads => {
                format!(
                    "let found = audit\n| where OperationName == 'SecretGet'\n{allowed}{latest}"
                )
            }
            Self::PrivateKeys => format!(
                "let certificates = audit\n\
                 | where OperationName startswith 'Certificate' and isnotempty(Item)\n\
                 {allowed}\
                 | extend Key = tolower(Item)\n\
                 | distinct VaultId, Key;\n\
                 let found = audit\n\
                 | where OperationName == 'SecretGet'\n\
                 {allowed}\
                 | extend Key = tolower(Item)\n\
                 | join kind=leftsemi certificates on VaultId, Key\n\
                 | project-away Key\n\
                 {latest}"
            ),
            Self::Changes => {
                let ops: Vec<String> = CHANGE_OPERATIONS.iter().map(|o| format!("'{o}'")).collect();
                format!(
                    "let found = audit\n| where OperationName in ({})\n{latest}",
                    ops.join(", ")
                )
            }
            Self::Refused => format!(
                "let found = audit\n\
                 | where Outcome == '{refused}'\n\
                 | summarize Refused = count(), LastSeen = max(TimeGenerated), Operations = strcat_array(make_set(OperationName, {asked}), '\\n') by VaultId, Who\n\
                 | extend NoCaller = isempty(Who)\n\
                 | order by NoCaller asc, Refused desc\n\
                 | take {MAX_ROWS}",
                refused = Outcome::Refused.kql(),
                asked = MAX_OPERATIONS + 1,
            ),
            Self::Person => format!("let found = audit\n| where {WHO_MATCHES_KQL}\n{latest}"),
        }
    }
}

/// A report with its filters, already checked. Build with [`ReportQuery::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportQuery {
    pub report: Report,
    pub period: Period,
    /// Only for [`Report::Person`], where it is required.
    pub person: Option<String>,
}

impl ReportQuery {
    pub fn new(report: Report, period: impl Into<Period>, person: &str) -> Result<Self, BadFilter> {
        let person = person.trim();
        let person = if report == Report::Person {
            if !is_person(person) {
                return Err(BadFilter("person"));
            }
            Some(person.to_owned())
        } else {
            None
        };
        Ok(Self {
            report,
            period: period.into(),
            person,
        })
    }

    /// The KQL for one workspace and table, covering `vault_ids` (ARM
    /// resource IDs). Values only appear as escaped string literals in
    /// `let` lines; everything else is fixed text.
    pub fn kql(&self, vault_ids: &[String], resource_specific: bool) -> String {
        let mut q = String::new();
        let mut names = Vec::with_capacity(vault_ids.len());
        for (i, id) in vault_ids.iter().enumerate() {
            q.push_str(&format!("let vault{i} = {};\n", kql_string(id)));
            names.push(format!("vault{i}"));
        }
        q.push_str(&format!(
            "let who = {};\n",
            kql_string(self.person.as_deref().unwrap_or(""))
        ));
        let vaults = names.join(", ");
        let to = self.period.end.map_or_else(String::new, |t| {
            format!(
                "\n| where TimeGenerated < datetime({})",
                crate::dates::rfc3339(t)
            )
        });
        q.push_str(&kv_source_kql(
            "let audit = ",
            resource_specific,
            &self.period.start_kql(),
            &format!("_ResourceId in~ ({vaults}){to}"),
        ));
        q.push_str(kv_event_fields_kql(resource_specific));
        q.push_str(&outcome_kql());
        q.push_str("| project TimeGenerated, VaultId = _ResourceId, Who, ObjectId, OperationName, Item, ResultSignature = tostring(column_ifexists('ResultSignature', '')), CallerIpAddress = Client, Status, ResultType = tostring(column_ifexists('ResultType', '')), Outcome;\n");
        // Cut here and not above: the certificates that say which reads are of
        // a private key may have been used after them.
        let before = self.period.before.map_or_else(String::new, |t| {
            format!(
                "\n| where TimeGenerated < datetime({})",
                crate::dates::rfc3339(t)
            )
        });
        q.push_str(
            &self
                .report
                .body()
                .replace("let found = audit", &format!("let found = audit{before}")),
        );
        q.push_str(VAULTS_HEARD_KQL);
        q
    }
}

/// Added to what a report finds: how many events of any kind each vault has in
/// the period, and when its first was. One with none isn't in it, so a vault
/// whose log never arrives, or starts late, can be told apart from one where
/// the report finds nothing.
const VAULTS_HEARD_KQL: &str = ";\nunion found, (audit | summarize VaultEvents = count(), Oldest = min(TimeGenerated) by VaultId)";

/// How many kinds of refused operation a row names. It asks for one more, to
/// tell whether there are.
pub const MAX_OPERATIONS: usize = 10;

/// One query's worth: a workspace and table, and the vaults that log there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceGroup {
    pub workspace: Workspace,
    /// ARM resource IDs of the vaults, in the order given.
    pub vault_ids: Vec<String>,
}

/// Group vaults by the workspace and table they log to, so vaults that
/// share one are covered by one query. `vaults` is each vault's ARM ID and
/// its audit workspaces. Sorted by workspace ID, so the order is stable.
pub fn group(vaults: &[(String, Vec<Workspace>)]) -> Vec<WorkspaceGroup> {
    let mut by: BTreeMap<(String, bool), WorkspaceGroup> = BTreeMap::new();
    for (vault_id, workspaces) in vaults {
        for ws in workspaces {
            let key = (ws.resource_id.to_ascii_lowercase(), ws.resource_specific);
            let g = by.entry(key).or_insert_with(|| WorkspaceGroup {
                workspace: ws.clone(),
                vault_ids: Vec::new(),
            });
            if !g.vault_ids.iter().any(|v| v.eq_ignore_ascii_case(vault_id)) {
                g.vault_ids.push(vault_id.clone());
            }
        }
    }
    by.into_values().collect()
}

/// An event, with the ARM ID of the vault it came from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VaultEvent {
    pub vault_id: String,
    pub event: Event,
}

/// Refused requests from one person to one vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub vault_id: String,
    pub who: String,
    pub count: Option<u64>,
    /// Time of the latest, as Log Analytics gave it.
    pub last: String,
    /// Operation names, a line each, up to one more than [`MAX_OPERATIONS`].
    pub operations: String,
}

/// What one query returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Events(Vec<VaultEvent>),
    Refusals(Vec<Refusal>),
}

/// An [`Answer`], and the vaults that sent any event at all in the period: the
/// ARM ID of each, and the time of its first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub answer: Answer,
    pub heard: Vec<(String, String)>,
}

use super::audit::{QueryResult, QueryRows, has_detail, row_count, row_text};

fn parse(result: Option<QueryResult>, grouped: bool) -> QueryRows<Found> {
    // A 204 is explicitly empty. A 200 must include a table and its rows.
    let mut partial = result
        .as_ref()
        .is_some_and(|r| r.error.is_some() || r.tables.is_empty());
    let mut heard = Vec::new();
    let mut refusals = Vec::new();
    let mut events = Vec::new();
    if let Some(t) = result.and_then(|r| r.tables.into_iter().next()) {
        let (count, vault, oldest) = (t.col("VaultEvents"), t.col("VaultId"), t.col("Oldest"));
        let (who, refused, last, ops) = (
            t.col("Who"),
            t.col("Refused"),
            t.col("LastSeen"),
            t.col("Operations"),
        );
        let cols = t.event_cols();
        partial |= t.missing_rows || count.is_none();
        for row in &t.rows {
            let vault_id = row_text(row, vault);
            partial |= vault_id.is_empty();
            if !has_detail(row, &[vault, count, oldest]) {
                // A grouped summary has one positive count per active vault.
                if !vault_id.is_empty() && row_count(row, count).is_some_and(|n| n > 0) {
                    heard.push((vault_id, row_text(row, oldest)));
                } else {
                    partial = true;
                }
            } else if grouped {
                let count = row_count(row, refused).filter(|n| *n > 0);
                partial |= count.is_none();
                refusals.push(Refusal {
                    vault_id,
                    who: row_text(row, who),
                    count,
                    last: row_text(row, last),
                    operations: row_text(row, ops),
                });
            } else {
                events.push(VaultEvent {
                    vault_id,
                    event: cols.row(row),
                });
            }
        }
        // A detail row itself proves the vault was active. A lost summary
        // must not make that vault appear silent.
        let missing = |id: &str| !heard.iter().any(|(v, _)| v.eq_ignore_ascii_case(id));
        partial |= events.iter().any(|e| missing(&e.vault_id))
            || refusals.iter().any(|r| missing(&r.vault_id));
    }
    let answer = if grouped {
        Answer::Refusals(refusals)
    } else {
        Answer::Events(events)
    };
    QueryRows {
        rows: Found { answer, heard },
        partial,
    }
}

/// Run the report against one workspace, for the vaults in `group`, as the
/// signed-in person.
pub async fn query(
    azure: &AzureClient,
    session: &Session,
    loganalytics_url: &str,
    group: &WorkspaceGroup,
    q: &ReportQuery,
) -> Result<super::audit::QueryRows<Found>, AzureError> {
    if group.vault_ids.is_empty() || !group.vault_ids.iter().all(|v| is_safe_resource_id(v)) {
        return Err(AzureError::Unreadable);
    }
    let timespan = q.period.iso();
    let ask = |resource_specific| {
        super::audit::run_kql(
            azure,
            session,
            loganalytics_url,
            &group.workspace.resource_id,
            q.kql(&group.vault_ids, resource_specific),
            &timespan,
        )
    };
    let named = group.workspace.resource_specific;
    let result = match ask(named).await {
        // The table isn't there until the first event reaches it. Before
        // that, the vaults may have logged to the other one.
        Err(e) if super::used_by::is_missing_table(&e) => ask(!named).await?,
        result => result?,
    };
    Ok(parse(result, q.report.grouped()))
}

/// Answers from several workspaces as one: events newest first, refusals by
/// vault and person, most first. A vault that logs to two workspaces has a
/// full copy in each, so its events are listed once and its refusals counted
/// once ([`super::audit::without_copies`]). At most [`MAX_ROWS`] either way.
/// The flag says whether rows were left out.
pub fn merge(answers: Vec<Answer>, grouped: bool) -> (Answer, bool) {
    let max = MAX_ROWS as usize;
    if grouped {
        let mut by: BTreeMap<(String, String), Refusal> = BTreeMap::new();
        let mut capped = false;
        for a in answers {
            let Answer::Refusals(list) = a else { continue };
            capped |= list.len() >= max;
            for r in list {
                let key = (r.vault_id.to_ascii_lowercase(), r.who.clone());
                match by.get_mut(&key) {
                    Some(e) => {
                        e.count = e.count.max(r.count);
                        if log_time_key(&r.last) > log_time_key(&e.last) {
                            e.last = r.last;
                        }
                        for op in r.operations.lines().filter(|o| !o.is_empty()) {
                            if !e.operations.lines().any(|x| x == op) {
                                if !e.operations.is_empty() {
                                    e.operations.push('\n');
                                }
                                e.operations.push_str(op);
                            }
                        }
                    }
                    None => {
                        by.insert(key, r);
                    }
                }
            }
        }
        let mut list: Vec<Refusal> = by.into_values().collect();
        list.sort_by(|a, b| {
            // Requests with no caller come last: every client of Azure's own
            // SDKs starts with one, so there are always many.
            (a.who.is_empty().cmp(&b.who.is_empty()))
                .then_with(|| b.count.cmp(&a.count))
                .then_with(|| log_time_key(&b.last).cmp(log_time_key(&a.last)))
        });
        capped |= list.len() > max;
        list.truncate(max);
        (Answer::Refusals(list), capped)
    } else {
        let mut list = Vec::new();
        let mut capped = false;
        for a in answers {
            let Answer::Events(e) = a else { continue };
            capped |= e.len() >= max;
            list.push(e);
        }
        let mut list = super::audit::without_copies(list);
        list.sort_by(|a, b| log_time_key(&b.event.time).cmp(log_time_key(&a.event.time)));
        capped |= list.len() > max;
        list.truncate(max);
        (Answer::Events(list), capped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KV_A: &str =
        "/subscriptions/s/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv-a";
    const KV_B: &str =
        "/subscriptions/s/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv-b";

    fn ws(name: &str, resource_specific: bool) -> Workspace {
        Workspace {
            resource_id: format!(
                "/subscriptions/s/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/{name}"
            ),
            resource_specific,
        }
    }

    /// The query's shape: `let` lines first, each a name and one string
    /// literal (or the fixed tabular lets), quotes and brackets balanced,
    /// pipes only at the start of a line, and one of the two Key Vault
    /// tables. Not a full KQL parser, but it catches a value that escaped
    /// its literal or a body that lost a bracket.
    fn assert_shape(k: &str) {
        let mut lines = k.lines().peekable();
        let mut lets = 0;
        while let Some(line) = lines.peek() {
            let Some(rest) = line.strip_prefix("let ") else {
                break;
            };
            if rest.starts_with("audit = ") {
                break;
            }
            let (name, lit) = rest.split_once(" = ").expect("let name = value");
            assert!(
                name.chars().all(|c| c.is_ascii_alphanumeric()),
                "let name {name}"
            );
            let lit = lit.strip_suffix(';').expect("let ends with ;");
            assert!(lit.starts_with('"') && lit.ends_with('"') && lit.len() >= 2);
            let inner = &lit[1..lit.len() - 1];
            let mut slashes = 0;
            for c in inner.chars() {
                if c == '"' {
                    assert!(slashes % 2 == 1, "unescaped quote in {line}");
                }
                slashes = if c == '\\' { slashes + 1 } else { 0 };
            }
            lets += 1;
            lines.next();
        }
        assert!(lets >= 2, "a vault and who");
        let rest: Vec<&str> = lines.collect();
        assert!(
            rest[0] == "let audit = AZKVAuditLogs" || rest[0] == "let audit = AzureDiagnostics",
            "{}",
            rest[0]
        );
        let body = rest.join("\n");
        // Outside the let lines, no double quotes at all: every value is a
        // let literal, and fixed text uses single quotes.
        assert!(!body.contains('"'), "double quote in the fixed text");
        let mut depth = 0i32;
        let mut in_single = false;
        for c in body.chars() {
            match c {
                '\'' => in_single = !in_single,
                '(' | '[' if !in_single => depth += 1,
                ')' | ']' if !in_single => depth -= 1,
                _ => {}
            }
            assert!(depth >= 0, "closing bracket before opening");
        }
        assert_eq!(depth, 0, "brackets balance");
        assert!(!in_single, "single quotes balance");
        for line in &rest[1..] {
            let t = line.trim_start();
            assert!(
                t.starts_with("| ")
                    || t.starts_with("tostring(")
                    || t.starts_with("let certificates = audit")
                    || t.starts_with("let found = audit")
                    || t.starts_with("union found, (audit | "),
                "unexpected line: {line}"
            );
        }
        assert!(body.ends_with(&format!("| take {MAX_ROWS}{VAULTS_HEARD_KQL}")));
    }

    #[test]
    fn every_report_has_a_well_formed_query_on_both_tables() {
        for report in Report::ALL {
            let q = ReportQuery::new(report, report.default_range(), "alex@example.com").unwrap();
            for resource_specific in [true, false] {
                let k = q.kql(&[KV_A.into(), KV_B.into()], resource_specific);
                assert_shape(&k);
                assert!(k.contains("| where _ResourceId in~ (vault0, vault1)"));
                assert!(k.contains(&format!("ago({})", report.default_range().kql())));
            }
        }
    }

    #[test]
    fn reports_have_their_own_filters() {
        let k = |r: Report| {
            ReportQuery::new(r, Range::Week, "alex")
                .unwrap()
                .kql(&[KV_A.into()], true)
        };
        assert!(k(Report::Reads).contains("| where OperationName == 'SecretGet'"));
        // Allowed means the shared outcome rule, so 202 Accepted counts.
        assert!(k(Report::Reads).contains("| where Outcome in ('allowed', 'accepted')"));
        assert!(k(Report::Reads).contains(&crate::azure::audit::outcome_kql()));
        assert!(k(Report::Refused).contains("| where Outcome == 'refused'"));
        assert!(!k(Report::Refused).contains("Status == 403"));
        assert!(k(Report::PrivateKeys).contains("join kind=leftsemi certificates on VaultId, Key"));
        let changes = k(Report::Changes);
        for op in CHANGE_OPERATIONS {
            assert!(changes.contains(&format!("'{op}'")), "{op}");
            assert!(
                crate::azure::audit::OPERATIONS
                    .iter()
                    .any(|(o, _)| *o == op),
                "{op} has plain words"
            );
        }
        assert!(k(Report::Refused).contains("summarize Refused = count()"));
        assert!(k(Report::Refused).contains("by VaultId, Who"));
        assert!(k(Report::Refused).contains("| order by NoCaller asc, Refused desc\n"));
        assert!(k(Report::Person).contains("| where Who contains who"));
        assert!(k(Report::Person).contains("let who = \"alex\";"));
        assert!(k(Report::Person).contains("strlen(who) >= 8 and ObjectId contains who"));
        // Other reports carry an empty who and never filter on it.
        assert!(k(Report::Reads).contains("let who = \"\";"));
        assert!(!k(Report::Reads).contains("Who contains"));
    }

    #[test]
    fn the_person_filter_is_checked_and_required() {
        assert!(ReportQuery::new(Report::Person, Range::Week, "alex@example.com").is_ok());
        for bad in ["", "a b", "a\"; drop", "x\" | union *"] {
            assert_eq!(
                ReportQuery::new(Report::Person, Range::Week, bad).err(),
                Some(BadFilter("person")),
                "{bad}"
            );
        }
        // Other reports ignore it, so a stale value can't reach a query.
        let q = ReportQuery::new(Report::Reads, Range::Week, "a\"; drop").unwrap();
        assert_eq!(q.person, None);
    }

    #[test]
    fn vault_ids_only_appear_as_let_literals() {
        let q = ReportQuery::new(Report::Reads, Range::Week, "").unwrap();
        let k = q.kql(&[KV_A.into(), KV_B.into()], false);
        assert!(k.starts_with(&format!(
            "let vault0 = \"{KV_A}\";\nlet vault1 = \"{KV_B}\";\nlet who = \"\";\n"
        )));
        for id in [KV_A, KV_B] {
            assert_eq!(k.matches(id).count(), 1, "{id}");
        }
        // An ID that tries to end its literal stays one literal. These are
        // refused before a query is sent (see `query`), and escaped here
        // as the second guard.
        for nasty in [
            "/subscriptions/x\"); AzureActivity | take 1; //",
            "/subscriptions/x\\\") | union *",
            "/subscriptions/x\n| union *",
        ] {
            let k = q.kql(&[nasty.into()], true);
            assert_shape(&k);
            assert!(!k.contains("\n| union *"));
            assert!(!is_safe_resource_id(nasty));
        }
    }

    #[test]
    fn vaults_sharing_a_workspace_are_one_group() {
        let groups = group(&[
            (KV_A.into(), vec![ws("logs", true)]),
            (KV_B.into(), vec![ws("LOGS", true), ws("logs", false)]),
            ("/subscriptions/s/x/vaults/kv-c".into(), vec![]),
        ]);
        assert_eq!(groups.len(), 2);
        let rs = groups
            .iter()
            .find(|g| g.workspace.resource_specific)
            .unwrap();
        assert_eq!(rs.vault_ids, [KV_A, KV_B]);
        let diag = groups
            .iter()
            .find(|g| !g.workspace.resource_specific)
            .unwrap();
        assert_eq!(diag.vault_ids, [KV_B]);
    }

    #[test]
    fn parses_events_and_refusals() {
        let r: QueryResult = serde_json::from_value(serde_json::json!({"tables": [{
            "columns": [{"name": "TimeGenerated"}, {"name": "VaultId"}, {"name": "Who"}, {"name": "OperationName"}, {"name": "Item"}, {"name": "ResultSignature"}, {"name": "CallerIpAddress"}, {"name": "Status"}],
            "rows": [["2026-11-09T10:00:00Z", KV_A, "alex@example.com", "SecretGet", "db", "OK", "203.0.113.5", 200]]
        }]}))
        .unwrap();
        let Answer::Events(e) = parse(Some(r), false).rows.answer else {
            panic!("events")
        };
        assert_eq!(e[0].vault_id, KV_A);
        assert_eq!(e[0].event.item, "db");
        let r: QueryResult = serde_json::from_value(serde_json::json!({"tables": [{
            "columns": [{"name": "VaultId"}, {"name": "Who"}, {"name": "Refused"}, {"name": "LastSeen"}, {"name": "Operations"}],
            "rows": [[KV_A, "sam@example.com", 4, "2026-11-09T10:00:00Z", "SecretGet\nSecretList"]]
        }]}))
        .unwrap();
        let Answer::Refusals(r) = parse(Some(r), true).rows.answer else {
            panic!("refusals")
        };
        assert_eq!(r[0].count, Some(4));
        assert_eq!(r[0].operations, "SecretGet\nSecretList");
    }

    #[test]
    fn merge_counts_copies_once_and_keeps_the_newest_events() {
        let refusal = |n, last: &str, ops: &str| Refusal {
            vault_id: KV_A.into(),
            who: "sam".into(),
            count: Some(n),
            last: last.into(),
            operations: ops.into(),
        };
        let (a, capped) = merge(
            vec![
                Answer::Refusals(vec![refusal(2, "2026-11-01", "SecretGet")]),
                Answer::Refusals(vec![refusal(3, "2026-11-02", "SecretGet\nKeyGet")]),
            ],
            true,
        );
        assert!(!capped);
        let Answer::Refusals(r) = a else { panic!() };
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].count, r[0].last.as_str()), (Some(3), "2026-11-02"));
        assert_eq!(r[0].operations, "SecretGet\nKeyGet");
        // An operation both copies name is listed once, wherever it comes.
        let (a, _) = merge(
            vec![
                Answer::Refusals(vec![refusal(1, "2026-11-01", "SecretGet\nKeyGet")]),
                Answer::Refusals(vec![refusal(
                    1,
                    "2026-11-01",
                    "KeyGet\nSecretList\nSecretGet",
                )]),
            ],
            true,
        );
        let Answer::Refusals(r) = a else { panic!() };
        assert_eq!(r[0].operations, "SecretGet\nKeyGet\nSecretList");
        // A full answer may have been cut short, so it says so.
        for (n, cut) in [(MAX_ROWS - 1, false), (MAX_ROWS, true)] {
            let full = (0..n)
                .map(|i| Refusal {
                    who: format!("p{i}"),
                    ..refusal(1, "2026-11-01", "SecretGet")
                })
                .collect();
            assert_eq!(merge(vec![Answer::Refusals(full)], true).1, cut, "{n}");
        }

        let ev = |t: &str| VaultEvent {
            vault_id: KV_A.into(),
            event: Event {
                time: t.into(),
                who: String::new(),
                operation: String::new(),
                item: String::new(),
                result: String::new(),
                client_ip: String::new(),
                status: None,
                result_type: String::new(),
            },
        };
        // Two workspaces that both gave all they had can still be too many.
        let max = MAX_ROWS as usize;
        let events = |from: usize, n: usize| {
            let at = |i| ev(&format!("2026-11-01T00:00:00.{i:03}Z"));
            Answer::Events((from..from + n).map(at).collect())
        };
        let refusals = |from: usize, n: usize| {
            let by = |i| Refusal {
                who: format!("p{i}"),
                ..refusal(1, "2026-11-01", "SecretGet")
            };
            Answer::Refusals((from..from + n).map(by).collect())
        };
        for (one, two, cut) in [
            ((0, max - 1), (0, max - 1), false),
            ((0, max / 2), (max / 2, max / 2), false),
            ((0, max / 2 + 1), (max / 2 + 1, max / 2), true),
            ((0, max), (0, 1), true),
        ] {
            let (a, b) = (events(one.0, one.1), events(two.0, two.1));
            assert_eq!(merge(vec![a, b], false).1, cut, "{one:?} {two:?}");
            let (a, b) = (refusals(one.0, one.1), refusals(two.0, two.1));
            assert_eq!(merge(vec![a, b], true).1, cut, "{one:?} {two:?}");
        }
        // Azure gives one vault's ID in more than one case.
        let shouted = Refusal {
            vault_id: KV_A.to_uppercase(),
            ..refusal(1, "2026-11-01", "SecretGet")
        };
        let both = vec![
            Answer::Refusals(vec![refusal(1, "2026-11-01", "SecretGet")]),
            Answer::Refusals(vec![shouted]),
        ];
        let Answer::Refusals(r) = merge(both, true).0 else {
            panic!()
        };
        assert_eq!(r.len(), 1);

        let many: Vec<VaultEvent> = (0..MAX_ROWS).map(|_| ev("2026-11-01")).collect();
        let (a, capped) = merge(
            vec![Answer::Events(many), Answer::Events(vec![ev("2026-11-09")])],
            false,
        );
        assert!(capped);
        let Answer::Events(e) = a else { panic!() };
        assert_eq!(e.len(), MAX_ROWS as usize);
        assert_eq!(e[0].event.time, "2026-11-09");
    }

    #[test]
    fn only_explicit_empty_grouped_results_can_be_quiet() {
        use serde_json::json;
        for grouped in [true, false] {
            let read = |table| {
                parse(
                    Some(serde_json::from_value(json!({"tables":[table]})).unwrap()),
                    grouped,
                )
            };
            let mut table =
                json!({"columns":[{"name":"VaultId"},{"name":"VaultEvents"},{"name":"Oldest"}]});
            assert!(read(table.clone()).partial);
            table["rows"] = json!([]);
            assert!(!read(table.clone()).partial);
            assert!(!parse(None, grouped).partial);
            for count in [json!(null), json!(0), json!("bad"), json!(-1)] {
                table["rows"] = json!([[KV_A, count, "2026-11-09"]]);
                let r = read(table.clone());
                assert!(r.partial && r.rows.heard.is_empty());
                match r.rows.answer {
                    Answer::Events(e) => assert!(e.is_empty()),
                    Answer::Refusals(r) => assert!(r.is_empty()),
                }
            }
        }
    }

    #[test]
    fn unknown_refusals_keep_the_person_without_inventing_a_count() {
        use serde_json::json;
        for count in [json!(null), json!("bad"), json!(-1)] {
            let result = serde_json::from_value(json!({"tables":[{
                "columns":[{"name":"VaultId"},{"name":"Who"},{"name":"Refused"},{"name":"VaultEvents"}],
                "rows":[[KV_A,"sam",count,null],[KV_A,"lee","2",null],[KV_A,null,null,8]]
            }]})).unwrap();
            let r = parse(Some(result), true);
            assert!(r.partial);
            let Answer::Refusals(rows) = r.rows.answer else {
                panic!()
            };
            assert_eq!(rows.len(), 2);
            assert_eq!((rows[0].who.as_str(), rows[0].count), ("sam", None));
            assert_eq!(rows[1].count, Some(2));
        }
    }
}
