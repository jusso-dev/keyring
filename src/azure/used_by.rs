//! Who used a secret, certificate or key in the last 30 days, from Key
//! Vault's audit log in Log Analytics, read as the signed-in person.
//!
//! One fixed query per workspace counts allowed reads (or, for a key, the
//! cryptographic operations) by caller identity with `summarize`. The vault
//! and item names reach the query only as escaped string literals in `let`
//! lines at the top (see [`kql_string`]); the rest is fixed text.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::auth::session::Session;
use crate::azure::audit::{
    BadFilter, VAULT_SUMMARY_KQL, Workspace, kql_string, kv_caller_claims_kql, kv_vault_events_kql,
};
use crate::azure::{AzureClient, AzureError};
use crate::dates::log_time_key;

/// Days looked back. Fixed: the query text and the API's timespan.
pub const DAYS: u32 = 30;
/// Most callers one query returns, and the panel shows.
pub const MAX_CALLERS: usize = 100;
/// Most distinct client infos or IP addresses kept for one caller.
pub(crate) const MAX_SEEN: usize = 3;

/// Operations that count as using a key. All are in
/// [`super::audit::OPERATIONS`].
pub const KEY_OPERATIONS: [&str; 6] = [
    "KeySign",
    "KeyVerify",
    "KeyWrap",
    "KeyUnwrap",
    "KeyEncrypt",
    "KeyDecrypt",
];

/// What counts as a use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Usage {
    /// Reads of a secret's value (`SecretGet`). A certificate's private key
    /// is read through its backing secret, so certificates use this too.
    SecretReads,
    /// Sign, verify, wrap, unwrap, encrypt and decrypt with a key.
    KeyOperations,
}

/// What kind of caller, from the identity claims Key Vault logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerKind {
    Person,
    ManagedIdentity,
    App,
    Unknown,
}

impl CallerKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Person => "Person",
            Self::ManagedIdentity => "Managed identity",
            Self::App => "App",
            Self::Unknown => "Unknown",
        }
    }
}

/// One distinct caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// Sign-in name, for a person.
    pub upn: String,
    /// The app the token was issued to.
    pub app_id: String,
    pub object_id: String,
    /// The token carried a managed identity's resource ID.
    pub managed: bool,
    pub reads: Option<u64>,
    /// Time of the latest, as Log Analytics gave it.
    pub last: String,
    /// Up to three user agents, comma separated.
    pub client_info: String,
    /// Up to three IP addresses, comma separated.
    pub ip: String,
}

impl Caller {
    pub fn kind(&self) -> CallerKind {
        if !self.upn.is_empty() {
            CallerKind::Person
        } else if self.managed {
            CallerKind::ManagedIdentity
        } else if !self.app_id.is_empty() {
            CallerKind::App
        } else {
            CallerKind::Unknown
        }
    }
}

/// The vault and item, already checked. Build with [`UsedByQuery::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsedByQuery {
    pub vault: String,
    pub item: String,
    pub usage: Usage,
    /// Only what is older than this (Unix seconds).
    before: Option<i64>,
}

impl UsedByQuery {
    pub fn new(vault: &str, item: &str, usage: Usage) -> Result<Self, BadFilter> {
        if !crate::azure::vaults::is_valid_vault_name(vault) {
            return Err(BadFilter("vault"));
        }
        if !crate::routes::vault_ctx::is_valid_object_name(item) {
            return Err(BadFilter("item"));
        }
        Ok(Self {
            vault: vault.to_owned(),
            item: item.to_owned(),
            usage,
            before: None,
        })
    }

    /// The KQL. Values only appear as escaped string literals in the
    /// `let vaultName` and `let itemName` lines; the rest of the query is
    /// fixed text. The answer is the callers, then one more row with the
    /// count and newest time of all this vault's events in the period, so
    /// an empty list can be told apart from logs that haven't arrived.
    pub fn kql(&self, resource_specific: bool) -> String {
        let mut q = String::new();
        q.push_str(&format!("let vaultName = {};\n", kql_string(&self.vault)));
        q.push_str(&format!("let itemName = {};\n", kql_string(&self.item)));
        let ops = match self.usage {
            Usage::SecretReads => "'SecretGet'".to_owned(),
            Usage::KeyOperations => KEY_OPERATIONS
                .iter()
                .map(|o| format!("'{o}'"))
                .collect::<Vec<_>>()
                .join(", "),
        };
        q.push_str(&kv_vault_events_kql(
            resource_specific,
            &format!("ago({DAYS}d)"),
            self.before,
        ));
        let item_expr = if resource_specific {
            "tostring(split(tostring(parse_url(column_ifexists('RequestUri', '')).Path), '/')[2])"
        } else {
            "tostring(split(tostring(parse_url(tostring(column_ifexists('requestUri_s', ''))).Path), '/')[2])"
        };
        q.push_str(&format!(
            "let callers = vaultEvents\n\
             | where OperationName in ({ops})\n\
             | extend Item = {item_expr}\n\
             | where Item =~ itemName\n"
        ));
        q.push_str(kv_caller_claims_kql(resource_specific, true));
        // Allowed or accepted, by the audit view's one rule.
        q.push_str(&crate::azure::audit::outcome_kql());
        q.push_str("| where Outcome in ('allowed', 'accepted')\n");
        q.push_str(&format!(
            "| summarize Reads = count(), LastRead = max(TimeGenerated), Managed = countif(isnotempty(ManagedId)), ClientInfo = strcat_array(make_set(ClientInfo, {asked}), '\\n'), CallerIp = strcat_array(make_set(CallerIp, {asked}), '\\n') by ObjectId, AppId, Upn\n\
             | order by LastRead desc\n\
             | take {MAX_CALLERS};\n\
             union callers, {VAULT_SUMMARY_KQL}",
            asked = MAX_SEEN + 1,
        ));
        q
    }
}

use super::audit::{QueryResult, row_count, row_text};

/// One workspace's answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answer {
    pub callers: Vec<Caller>,
    /// Audit events from this vault, of any kind, in the period. Zero
    /// means the vault's logs haven't arrived in this workspace (a new
    /// diagnostic setting, or one that was off), not that nobody used
    /// the item.
    pub vault_events: Option<u64>,
    /// Times of the vault's first and last event in the period, as Log
    /// Analytics gave them.
    pub oldest: String,
    pub newest: String,
    /// Log Analytics reported a partial answer or left out required data.
    pub incomplete: bool,
}

fn parse(result: QueryResult) -> Answer {
    let mut incomplete = result.error.is_some();
    let Some(mut t) = result.tables.into_iter().next() else {
        return Answer {
            incomplete: true,
            ..Answer::default()
        };
    };
    let vault = t.vault_summary();
    let idx = |name: &str| t.col(name);
    let get = |row: &Vec<Value>, i: Option<usize>| row_text(row, i);
    let (oi, ai, ui, ri, li, mi, ci, pi) = (
        idx("ObjectId"),
        idx("AppId"),
        idx("Upn"),
        idx("Reads"),
        idx("LastRead"),
        idx("Managed"),
        idx("ClientInfo"),
        idx("CallerIp"),
    );
    let callers = t
        .rows
        .iter()
        .map(|r| {
            let reads = row_count(r, ri).filter(|n| *n > 0);
            incomplete |= reads.is_none();
            Caller {
                object_id: get(r, oi),
                app_id: get(r, ai),
                upn: get(r, ui),
                reads,
                last: get(r, li),
                managed: get(r, mi).parse::<u64>().unwrap_or(0) > 0,
                client_info: get(r, ci),
                ip: get(r, pi),
            }
        })
        .collect();
    Answer {
        callers,
        vault_events: vault.events,
        oldest: vault.oldest,
        newest: vault.newest,
        incomplete: incomplete || vault.events.is_none(),
    }
}

impl super::audit::LogPart for Answer {
    fn oldest(&self) -> &str {
        &self.oldest
    }

    fn is_part(&self) -> bool {
        self.incomplete
    }

    fn mark_part(&mut self) {
        self.incomplete = true;
    }

    fn after(mut self, earlier: Self) -> Self {
        self.callers = add(vec![self.callers, earlier.callers]);
        self.vault_events = super::audit::confirmed_sum(self.vault_events, earlier.vault_events);
        if !earlier.oldest.is_empty() {
            self.oldest = earlier.oldest;
        }
        if self.newest.is_empty() {
            self.newest = earlier.newest;
        }
        self.incomplete |= earlier.incomplete;
        self
    }
}

/// Log Analytics couldn't find the table: `AzureDiagnostics` doesn't
/// exist in a workspace until the first diagnostic data arrives, and
/// `AZKVAuditLogs` not until the first resource-specific Key Vault event.
/// Azure's message is matched here only, never logged or shown.
pub fn is_missing_table(e: &AzureError) -> bool {
    match e {
        AzureError::Status {
            status: 400,
            code,
            message,
            inner_message,
        } => {
            let has_text = |m: &str| m.contains("Failed to resolve table");
            matches!(code.as_deref(), Some("SEM0100" | "SemanticError"))
                || message.as_deref().is_some_and(has_text)
                || inner_message.as_deref().is_some_and(has_text)
        }
        _ => false,
    }
}

/// The table is on the Basic or Auxiliary plan, which this API doesn't read:
/// 400 `UnsupportedApiQueryValidationError`, inside `BadArgumentError`.
/// <https://learn.microsoft.com/azure/azure-monitor/logs/basic-logs-query>
pub fn is_other_plan(e: &AzureError) -> bool {
    const CODE: &str = "UnsupportedApiQueryValidationError";
    matches!(e, AzureError::Status { status: 400, code, message, inner_message }
        if code.as_deref() == Some(CODE)
            || message.as_deref().is_some_and(|m| m.contains(CODE))
            || inner_message.as_deref().is_some_and(|m| m.contains(CODE)))
}

/// Run the query against one workspace, as the signed-in person.
pub async fn query(
    azure: &AzureClient,
    session: &Session,
    loganalytics_url: &str,
    workspace: &Workspace,
    q: &UsedByQuery,
    until: tokio::time::Instant,
) -> Result<Answer, AzureError> {
    super::audit::both_tables(
        workspace.resource_specific,
        (DAYS, crate::azure::secrets::now_ts()),
        until,
        |resource_specific, before| {
            let q = UsedByQuery {
                before,
                ..q.clone()
            };
            async move {
                super::audit::run_kql(
                    azure,
                    session,
                    loganalytics_url,
                    &workspace.resource_id,
                    q.kql(resource_specific),
                    &format!("P{DAYS}D"),
                )
                .await
                .map(|reply| {
                    reply.map(parse).unwrap_or_else(|| Answer {
                        vault_events: Some(0),
                        ..Answer::default()
                    })
                })
            }
        },
    )
    .await
}

/// The first `most` of a list with a line each, and that there are more when
/// it has more. A program's name may have commas in it.
pub(crate) fn first_of(list: &str, most: usize) -> String {
    let all: Vec<&str> = list.lines().collect();
    let more = if all.len() > most { " and more" } else { "" };
    all[..most.min(all.len())].join(", ") + more
}

/// Add `more` to a list of up to one more than [`MAX_SEEN`] values, the last
/// of which only says that there are more, skipping repeats.
fn add_seen(list: &mut String, more: &str) {
    for v in more.lines().filter(|v| !v.is_empty()) {
        if list.lines().count() > MAX_SEEN {
            return;
        }
        if !list.lines().any(|x| x == v) {
            if !list.is_empty() {
                list.push('\n');
            }
            list.push_str(v);
        }
    }
}

/// Add `list` to `by`, one entry per caller. `count` says what the same
/// caller's two counts come to.
fn fold(
    by: &mut BTreeMap<(String, String, String), Caller>,
    list: Vec<Caller>,
    count: fn(Option<u64>, Option<u64>) -> Option<u64>,
) {
    for c in list {
        let key = (
            c.object_id.to_ascii_lowercase(),
            c.app_id.to_ascii_lowercase(),
            c.upn.to_ascii_lowercase(),
        );
        match by.get_mut(&key) {
            Some(e) => {
                e.reads = count(e.reads, c.reads);
                e.managed |= c.managed;
                if log_time_key(&c.last) > log_time_key(&e.last) {
                    e.last = c.last;
                }
                add_seen(&mut e.client_info, &c.client_info);
                add_seen(&mut e.ip, &c.ip);
            }
            None => {
                by.insert(key, c);
            }
        }
    }
}

fn latest_first(by: BTreeMap<(String, String, String), Caller>) -> Vec<Caller> {
    let mut list: Vec<Caller> = by.into_values().collect();
    list.sort_by(|a, b| {
        log_time_key(&b.last)
            .cmp(log_time_key(&a.last))
            .then_with(|| b.reads.cmp(&a.reads))
    });
    list
}

/// Callers of different things as one list: the same caller's reads added
/// up, latest first.
pub fn add(lists: Vec<Vec<Caller>>) -> Vec<Caller> {
    let mut by = BTreeMap::new();
    for list in lists {
        fold(&mut by, list, super::audit::confirmed_sum);
    }
    latest_first(by)
}

/// Callers of one thing from several workspaces, latest first, at most
/// [`MAX_CALLERS`]. The flag says whether any were left out. Each diagnostic
/// setting gets its own full copy of the vault's log, so the same caller in
/// two workspaces is the same reads twice: the larger count is kept, not
/// the sum. It is at least that many: a workspace can miss events another
/// has, and the pages say so.
pub fn merge(answers: Vec<Vec<Caller>>) -> (Vec<Caller>, bool) {
    let mut capped = false;
    let mut by = BTreeMap::new();
    for list in answers {
        capped |= list.len() >= MAX_CALLERS;
        fold(&mut by, add(vec![list]), std::cmp::max);
    }
    let mut list = latest_first(by);
    capped |= list.len() > MAX_CALLERS;
    list.truncate(MAX_CALLERS);
    (list, capped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::azure::audit::LogPart as _;

    fn caller(oid: &str, upn: &str, reads: u64, last: &str, ip: &str) -> Caller {
        Caller {
            upn: upn.into(),
            app_id: "app-1".into(),
            object_id: oid.into(),
            managed: false,
            reads: Some(reads),
            last: last.into(),
            client_info: String::new(),
            ip: ip.into(),
        }
    }

    /// The last event is the newer table's, when that has any.
    #[test]
    fn an_earlier_answer_goes_behind() {
        let of = |newest: &str, reads: u64| Answer {
            callers: vec![caller("o1", "sam@example.com", reads, newest, "10.0.0.1")],
            vault_events: Some(1),
            oldest: format!("first before {newest}"),
            newest: newest.into(),
            incomplete: false,
        };
        let (new, old) = ("2026-11-20T00:00:00Z", "2026-11-01T00:00:00Z");
        let a = of(new, 2).after(of(old, 3));
        assert_eq!((a.newest.as_str(), a.vault_events), (new, Some(2)));
        assert_eq!(a.oldest, format!("first before {old}"));
        assert_eq!((a.callers.len(), a.callers[0].reads), (1, Some(5)));
        let a = Answer::default().after(of(old, 3));
        assert_eq!(a.newest, old);
    }

    /// Whatever is joined with a part that was cut short is cut short, and an
    /// identity that either log calls managed is.
    #[test]
    fn what_one_part_says_the_whole_says() {
        for (a, b) in [(false, false), (false, true), (true, false), (true, true)] {
            let part = |incomplete| Answer {
                incomplete,
                ..Answer::default()
            };
            assert_eq!(part(a).after(part(b)).incomplete, a || b, "{a} {b}");
            let seen = |managed| {
                vec![Caller {
                    managed,
                    ..caller("o1", "", 1, "2026-11-20T00:00:00Z", "")
                }]
            };
            assert_eq!(add(vec![seen(a), seen(b)])[0].managed, a || b, "{a} {b}");
        }
    }

    /// A workspace gives [`MAX_CALLERS`] at most, so that many may be all
    /// there were or not, and the page can't call it all of them.
    #[test]
    fn callers_left_out_are_never_passed_over() {
        let some = |from: usize, n: usize| -> Vec<Caller> {
            (from..from + n)
                .map(|i| caller(&format!("o{i}"), "", 1, "2026-11-20T00:00:00Z", ""))
                .collect()
        };
        let half = MAX_CALLERS / 2;
        for (lists, listed, capped) in [
            (vec![some(0, MAX_CALLERS - 1)], MAX_CALLERS - 1, false),
            (vec![some(0, MAX_CALLERS)], MAX_CALLERS, true),
            (vec![some(0, half), some(half, half)], MAX_CALLERS, false),
            (
                vec![some(0, half + 1), some(half + 1, half)],
                MAX_CALLERS,
                true,
            ),
            (vec![some(0, half), some(0, half)], half, false),
        ] {
            let lens: Vec<usize> = lists.iter().map(Vec::len).collect();
            let (all, cut) = merge(lists);
            assert_eq!((all.len(), cut), (listed, capped), "{lens:?}");
        }
    }

    /// Someone seen in two logs keeps every address and program, each once.
    #[test]
    fn one_caller_keeps_what_each_log_saw() {
        let mut a = caller(
            "o1",
            "sam@example.com",
            2,
            "2026-11-20T00:00:00Z",
            "10.0.0.1",
        );
        a.client_info = "azsdk-python".into();
        let mut b = caller(
            "O1",
            "Sam@example.com",
            3,
            "2026-11-01T00:00:00Z",
            "10.0.0.2",
        );
        b.client_info = "curl\nazsdk-python".into();
        let all = add(vec![vec![a], vec![b]]);
        assert_eq!((all.len(), all[0].reads), (1, Some(5)));
        assert_eq!(all[0].client_info, "azsdk-python\ncurl");
        assert_eq!(all[0].ip, "10.0.0.1\n10.0.0.2");
    }

    #[test]
    fn names_are_checked_first() {
        assert!(UsedByQuery::new("kv-test", "db-password", Usage::SecretReads).is_ok());
        for bad in [
            "x\" or 1==1",
            "a\nb",
            "",
            "-",
            "db\"; AzureActivity | take 1; //",
            "db'",
            "db\\",
        ] {
            assert_eq!(
                UsedByQuery::new("kv-test", bad, Usage::SecretReads).err(),
                Some(BadFilter("item")),
                "{bad:?}"
            );
        }
        for bad in ["bad vault", "kv\"x", "kv'x", ""] {
            assert_eq!(
                UsedByQuery::new(bad, "db", Usage::KeyOperations).err(),
                Some(BadFilter("vault")),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn kql_puts_names_only_in_let_literals() {
        for usage in [Usage::SecretReads, Usage::KeyOperations] {
            let q = UsedByQuery::new("kv-test", "db-password", usage).unwrap();
            for resource_specific in [true, false] {
                let k = q.kql(resource_specific);
                assert!(k.starts_with(
                    "let vaultName = \"kv-test\";\nlet itemName = \"db-password\";\n"
                ));
                for v in ["kv-test", "db-password"] {
                    assert_eq!(k.matches(v).count(), 1, "{v} appears once");
                }
                assert_eq!(
                    k.lines().filter(|l| l.starts_with("let ")).count(),
                    4,
                    "the two name lines and two fixed ones"
                );
                assert!(k.contains("\nlet vaultEvents = "));
                // Not materialised: a busy vault's 30 days would not fit the cache.
                assert!(!k.contains("materialize"));
                assert!(k.contains("\nlet callers = vaultEvents\n"));
                assert!(k.contains("ago(30d)"));
                assert!(k.contains("| summarize Reads = count(), LastRead = max(TimeGenerated)"));
                assert!(k.contains("by ObjectId, AppId, Upn"));
                assert!(k.contains(&format!("| take {MAX_CALLERS};\n")));
                assert!(k.ends_with(VAULT_SUMMARY_KQL));
            }
        }
    }

    #[test]
    fn each_table_uses_its_own_column_names() {
        let q = UsedByQuery::new("kv-test", "db", Usage::SecretReads).unwrap();
        let rs = q.kql(true);
        assert!(rs.contains("AZKVAuditLogs"));
        assert!(rs.contains("_ResourceId endswith"));
        for col in [
            "column_ifexists('Identity', dynamic(null))",
            "column_ifexists('ClientInfo', '')",
            "column_ifexists('CallerIpAddress', '')",
            "column_ifexists('HttpStatusCode', int(null))",
        ] {
            assert!(rs.contains(col), "{col}");
        }
        assert!(!rs.contains("AzureDiagnostics") && !rs.contains("_g'"));
        let d = q.kql(false);
        assert!(d.contains("AzureDiagnostics"));
        for col in [
            "column_ifexists('identity_claim_appid_g', '')",
            "column_ifexists('identity_claim_oid_g', '')",
            "column_ifexists('identity_claim_upn_s', '')",
            "column_ifexists('identity_claim_xms_mirid_s', '')",
            "column_ifexists('clientInfo_s', '')",
            "column_ifexists('CallerIPAddress', '')",
            "column_ifexists('httpStatusCode_d', real(null))",
        ] {
            assert!(d.contains(col), "{col}");
        }
        assert!(!d.contains("AZKVAuditLogs") && !d.contains("'CallerIpAddress'"));
    }

    #[test]
    fn what_counts_as_a_use() {
        let s = UsedByQuery::new("kv-test", "db", Usage::SecretReads)
            .unwrap()
            .kql(true);
        assert!(s.contains("| where OperationName in ('SecretGet')\n"));
        let k = UsedByQuery::new("kv-test", "db", Usage::KeyOperations)
            .unwrap()
            .kql(false);
        assert!(k.contains(
            "| where OperationName in ('KeySign', 'KeyVerify', 'KeyWrap', 'KeyUnwrap', 'KeyEncrypt', 'KeyDecrypt')\n"
        ));
        for op in KEY_OPERATIONS {
            assert!(
                super::super::audit::OPERATIONS
                    .iter()
                    .any(|(o, _)| *o == op),
                "{op}"
            );
        }
        // Only allowed calls count, by the audit view's one rule.
        assert!(s.contains(&crate::azure::audit::outcome_kql()));
        assert!(s.contains("| where Outcome in ('allowed', 'accepted')"));
    }

    #[test]
    fn parses_summarised_rows() {
        let r: QueryResult = serde_json::from_value(serde_json::json!({"tables": [{
            "columns": [{"name": "ObjectId"}, {"name": "AppId"}, {"name": "Upn"}, {"name": "Reads"},
                        {"name": "LastRead"}, {"name": "Managed"}, {"name": "ClientInfo"}, {"name": "CallerIp"}],
            "rows": [
                ["oid-1", "app-1", "alex@example.com", 12, "2026-11-10T10:00:00Z", 0, "Mozilla/5.0", "203.0.113.5"],
                ["oid-2", "app-2", "", 400, "2026-11-11T10:00:00Z", 400, "azsdk-net", "10.0.0.4"],
                ["oid-3", "app-3", null, 2, "2026-11-09T10:00:00Z", 0, "", ""],
                ["", "", "", 1, "2026-11-08T10:00:00Z", 0, "", ""]
            ]
        }]}))
        .unwrap();
        let a = parse(r);
        // The caller rows are usable, but the vault summary is missing.
        assert_eq!((a.vault_events, a.incomplete), (None, true));
        let c = a.callers;
        assert_eq!(c.len(), 4);
        assert_eq!(c[0].kind(), CallerKind::Person);
        assert_eq!(c[0].reads, Some(12));
        assert_eq!(c[1].kind(), CallerKind::ManagedIdentity);
        assert_eq!(c[2].kind(), CallerKind::App);
        assert_eq!(c[3].kind(), CallerKind::Unknown);
        let none = parse(QueryResult {
            tables: vec![],
            error: None,
        });
        assert!(none.incomplete && none.callers.is_empty());
    }

    #[test]
    fn the_vault_row_is_kept_apart_from_callers() {
        let r: QueryResult = serde_json::from_value(serde_json::json!({
            "tables": [{
                "columns": [{"name": "ObjectId"}, {"name": "AppId"}, {"name": "Upn"}, {"name": "Reads"},
                            {"name": "LastRead"}, {"name": "Managed"}, {"name": "ClientInfo"}, {"name": "CallerIp"},
                            {"name": "VaultEvents"}, {"name": "Newest"}],
                "rows": [
                    ["oid-1", "app-1", "", 2, "2026-11-10T10:00:00Z", 0, "", "", null, null],
                    [null, null, null, null, null, null, null, null, 57, "2026-11-12T10:00:00Z"]
                ]
            }],
            "error": {"code": "PartialError"}
        }))
        .unwrap();
        let a = parse(r);
        assert_eq!(a.callers.len(), 1);
        assert_eq!(a.vault_events, Some(57));
        assert_eq!(a.newest, "2026-11-12T10:00:00Z");
        assert!(a.incomplete);
        // No events from the vault at all: count 0, no time.
        let r: QueryResult = serde_json::from_value(serde_json::json!({"tables": [{
            "columns": [{"name": "ObjectId"}, {"name": "VaultEvents"}, {"name": "Newest"}],
            "rows": [[null, 0, null]]
        }]}))
        .unwrap();
        let a = parse(r);
        assert!(a.callers.is_empty());
        assert_eq!((a.vault_events, a.newest.as_str()), (Some(0), ""));
    }

    #[test]
    fn a_missing_table_is_told_apart() {
        let status = |status, code: &str, message: &str| AzureError::Status {
            status,
            code: Some(code.into()),
            message: Some(message.into()),
            inner_message: None,
        };
        assert!(is_missing_table(&status(400, "SEM0100", "x")));
        assert!(is_missing_table(&status(400, "SemanticError", "x")));
        assert!(is_missing_table(&status(
            400,
            "BadArgumentError",
            "'where' operator: Failed to resolve table or column expression named 'AZKVAuditLogs'"
        )));
        assert!(!is_missing_table(&status(400, "BadArgumentError", "x")));
        assert!(!is_missing_table(&status(403, "SEM0100", "x")));
        assert!(!is_missing_table(&AzureError::Unreadable));
    }

    #[test]
    fn merges_the_same_caller_across_workspaces() {
        let (list, capped) = merge(vec![
            vec![
                caller("oid-1", "alex@example.com", 3, "2026-11-10", "203.0.113.5"),
                caller("oid-2", "", 1, "2026-11-01", ""),
            ],
            vec![caller(
                "OID-1",
                "Alex@example.com",
                2,
                "2026-11-12",
                "198.51.100.7",
            )],
        ]);
        assert!(!capped);
        assert_eq!(list.len(), 2);
        assert_eq!(
            list[0].reads,
            Some(3),
            "each workspace has a copy of the log"
        );
        assert_eq!(list[0].last, "2026-11-12");
        assert_eq!(list[0].ip, "203.0.113.5\n198.51.100.7");
        let many: Vec<Caller> = (0..MAX_CALLERS + 5)
            .map(|i| caller(&format!("oid-{i}"), "", 1, "2026-11-01", ""))
            .collect();
        let (list, capped) = merge(vec![many]);
        assert!(capped);
        assert_eq!(list.len(), MAX_CALLERS);
    }

    #[test]
    fn shows_at_most_three_of_each_and_says_when_there_are_more() {
        let mut s = "a\nb (x, y)".to_owned();
        add_seen(&mut s, "b (x, y)\nc");
        assert_eq!(first_of(&s, MAX_SEEN), "a, b (x, y), c");
        add_seen(&mut s, "a\nd\ne");
        assert_eq!(s, "a\nb (x, y)\nc\nd", "one more tells enough");
        assert_eq!(first_of(&s, MAX_SEEN), "a, b (x, y), c and more");
        assert_eq!(first_of("", MAX_SEEN), "");
        let mut e = String::new();
        add_seen(&mut e, "x");
        assert_eq!(e, "x");
    }

    #[test]
    fn missing_or_bad_reads_preserve_the_caller_and_known_copies() {
        use serde_json::json;
        for column in ["Reads", "Missing"] {
            let answer = parse(
                serde_json::from_value(json!({"tables":[{
                    "columns":[{"name":"Upn"},{"name":column},{"name":"VaultEvents"}],
                    "rows":[["sam@example.com","bad",null],[null,null,"5"]]
                }]}))
                .unwrap(),
            );
            assert!(answer.incomplete);
            assert_eq!(answer.vault_events, Some(5));
            assert_eq!(answer.callers.len(), 1);
            let mut known = answer.callers[0].clone();
            assert_eq!(known.upn, "sam@example.com");
            assert_eq!(known.reads, None);
            known.reads = Some(4);
            let (merged, _) = merge(vec![answer.callers, vec![known]]);
            assert_eq!(merged[0].reads, Some(4));
        }
    }
}
