//! Who used each item in a vault in the last 90 days, for the access
//! review report, from Key Vault's audit log in Log Analytics, read as the
//! signed-in person.
//!
//! "Used by" on an item's page asks about one item. A report over a whole
//! vault can't ask once per item, so this is one fixed query per workspace
//! that groups allowed uses by item and caller, keeps the most recent
//! [`MAX_PER_ITEM`] callers of each item (plus one, to tell when there
//! were more), and at most [`MAX_ROWS`] rows in all (plus one). It ends with
//! the same `VaultEvents` row as "Used by", so a log with no events from
//! the vault can be told apart from items nobody read in it.
//!
//! The vault name reaches the query only as an escaped string literal in
//! the `let vaultName` line (see [`kql_string`]); the rest is fixed text.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::auth::session::Session;
use crate::azure::audit::{
    BadFilter, VAULT_SUMMARY_KQL, Workspace, kql_string, kv_caller_claims_kql, kv_vault_events_kql,
    outcome_kql,
};
use crate::azure::used_by::{Caller, KEY_OPERATIONS, add};
use crate::azure::{AzureClient, AzureError};
use crate::dates::log_time_key;

/// Days looked back. The report's own: "Used by" keeps its 30.
pub const DAYS: u32 = 90;
/// Most callers kept for one item, most recent first.
pub const MAX_PER_ITEM: usize = 20;
/// Most item and caller rows one workspace returns.
pub const MAX_ROWS: usize = 2000;

/// What a use is, as the query names it: `secret` for a read of a
/// secret's value (a certificate's private key is read through its
/// backing secret, so certificates use it too), `key` for a cryptographic
/// operation with a key.
pub const SECRET: &str = "secret";
pub const KEY: &str = "key";

/// The vault, already checked. Build with [`ReviewQuery::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewQuery {
    pub vault: String,
    /// Only what is older than this (Unix seconds).
    before: Option<i64>,
}

impl ReviewQuery {
    pub fn new(vault: &str) -> Result<Self, BadFilter> {
        if !crate::azure::vaults::is_valid_vault_name(vault) {
            return Err(BadFilter("vault"));
        }
        Ok(Self {
            vault: vault.to_owned(),
            before: None,
        })
    }

    /// The KQL. The vault name only appears as an escaped string literal
    /// in the `let vaultName` line; the rest is fixed text. Rows come back
    /// sorted by use and item, so when the row cap cuts the answer, the
    /// last row says where.
    pub fn kql(&self, resource_specific: bool) -> String {
        let mut q = format!("let vaultName = {};\n", kql_string(&self.vault));
        let ops = std::iter::once("SecretGet")
            .chain(KEY_OPERATIONS)
            .map(|o| format!("'{o}'"))
            .collect::<Vec<_>>()
            .join(", ");
        q.push_str(&kv_vault_events_kql(
            resource_specific,
            &format!("ago({DAYS}d)"),
            self.before,
        ));
        let item_expr = if resource_specific {
            "tolower(tostring(split(tostring(parse_url(column_ifexists('RequestUri', '')).Path), '/')[2]))"
        } else {
            "tolower(tostring(split(tostring(parse_url(tostring(column_ifexists('requestUri_s', ''))).Path), '/')[2]))"
        };
        q.push_str(&format!(
            "let callers = vaultEvents\n\
             | where OperationName in ({ops})\n\
             | extend Item = {item_expr}\n"
        ));
        q.push_str(kv_caller_claims_kql(resource_specific, false));
        q.push_str("| where isnotempty(Item)\n");
        q.push_str(&format!(
            "| extend Use = iff(OperationName == 'SecretGet', '{SECRET}', '{KEY}')\n"
        ));
        // Allowed or accepted, by the audit view's one rule.
        q.push_str(&outcome_kql());
        q.push_str("| where Outcome in ('allowed', 'accepted')\n");
        q.push_str(&format!(
            "| summarize Uses = count(), LastUse = max(TimeGenerated), Managed = countif(isnotempty(ManagedId)) by Use, Item, ObjectId, AppId, Upn\n\
             | sort by Use asc, Item asc, LastUse desc\n\
             | extend Rank = row_number(1, prev(Use) != Use or prev(Item) != Item)\n\
             | where Rank <= {per_item}\n\
             | take {rows};\n\
             union callers, {VAULT_SUMMARY_KQL}",
            per_item = MAX_PER_ITEM + 1,
            rows = MAX_ROWS + 1,
        ));
        q
    }
}

/// The callers of one item in one workspace.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ItemUse {
    /// The most recent callers, at most [`MAX_PER_ITEM`].
    pub callers: Vec<Caller>,
    /// It had more callers than that.
    pub capped: bool,
}

/// One workspace's answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answer {
    /// By ([`SECRET`] or [`KEY`], item name in lower case).
    pub items: BTreeMap<(String, String), ItemUse>,
    /// Audit events from this vault, of any kind, in the period. Zero
    /// means the vault's logs haven't arrived in this workspace, not that
    /// its items went unread.
    pub vault_events: Option<u64>,
    /// Times of the vault's first and last event in the period, as Log
    /// Analytics gave them.
    pub oldest: String,
    pub newest: String,
    /// Log Analytics reported a partial answer or left out required data.
    pub incomplete: bool,
    /// The answer reached [`MAX_ROWS`]. Items after this one (in the
    /// query's order) weren't returned, and this one may be short.
    pub cut_at: Option<(String, String)>,
}

impl Answer {
    /// True when this workspace's answer may be missing callers of
    /// `(use, item)` because the row cap cut it there or before.
    pub fn cut_before(&self, key: &(String, String)) -> bool {
        self.cut_at.as_ref().is_some_and(|c| key >= c)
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
        for (key, older) in earlier.items {
            let entry = self.items.entry(key).or_default();
            let mut callers = add(vec![std::mem::take(&mut entry.callers), older.callers]);
            entry.capped |= older.capped || callers.len() > MAX_PER_ITEM;
            callers.truncate(MAX_PER_ITEM);
            entry.callers = callers;
        }
        self.vault_events = super::audit::confirmed_sum(self.vault_events, earlier.vault_events);
        if !earlier.oldest.is_empty() {
            self.oldest = earlier.oldest;
        }
        if self.newest.is_empty() {
            self.newest = earlier.newest;
        }
        self.incomplete |= earlier.incomplete;
        // Either being cut leaves everything after that point unsure.
        self.cut_at = match (self.cut_at, earlier.cut_at) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        self
    }
}

use super::audit::{QueryResult, row_count, row_text};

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
    let (usei, ii, oi, ai, ui, ci, li, mi) = (
        idx("Use"),
        idx("Item"),
        idx("ObjectId"),
        idx("AppId"),
        idx("Upn"),
        idx("Uses"),
        idx("LastUse"),
        idx("Managed"),
    );
    let mut rows: Vec<((String, String), Caller)> = t
        .rows
        .iter()
        .filter_map(|r| {
            let kind = get(r, usei);
            let kind = match kind.as_str() {
                SECRET | KEY => kind,
                _ => {
                    incomplete = true;
                    return None;
                }
            };
            let item = get(r, ii).to_ascii_lowercase();
            if item.is_empty() {
                incomplete = true;
                return None;
            }
            let reads = row_count(r, ci).filter(|n| *n > 0);
            incomplete |= reads.is_none();
            Some((
                (kind, item),
                Caller {
                    object_id: get(r, oi),
                    app_id: get(r, ai),
                    upn: get(r, ui),
                    reads,
                    last: get(r, li),
                    managed: get(r, mi).parse::<u64>().unwrap_or(0) > 0,
                    client_info: String::new(),
                    ip: String::new(),
                },
            ))
        })
        .collect();
    // The query's order, kept whatever order the union gave.
    rows.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| log_time_key(&b.1.last).cmp(log_time_key(&a.1.last)))
    });
    let mut cut_at = None;
    if rows.len() > MAX_ROWS {
        rows.truncate(MAX_ROWS);
        cut_at = rows.last().map(|(k, _)| k.clone());
    }
    let mut items: BTreeMap<(String, String), ItemUse> = BTreeMap::new();
    for (key, caller) in rows {
        let entry = items.entry(key).or_default();
        if entry.callers.len() < MAX_PER_ITEM {
            entry.callers.push(caller);
        } else {
            entry.capped = true;
        }
    }
    Answer {
        items,
        vault_events: vault.events,
        oldest: vault.oldest,
        newest: vault.newest,
        incomplete: incomplete || vault.events.is_none(),
        cut_at,
    }
}

/// Run the query against one workspace, as the signed-in person.
pub async fn query(
    azure: &AzureClient,
    session: &Session,
    loganalytics_url: &str,
    workspace: &Workspace,
    q: &ReviewQuery,
    until: tokio::time::Instant,
) -> Result<Answer, AzureError> {
    super::audit::both_tables(
        workspace.resource_specific,
        (DAYS, crate::azure::secrets::now_ts()),
        until,
        |resource_specific, before| {
            let q = ReviewQuery {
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

#[cfg(test)]
mod tests {
    /// Two halves of one log: uses add up, and a cut in either leaves what
    /// comes after it unsure.
    #[test]
    fn an_earlier_answer_goes_behind() {
        let of = |n: usize, cut: Option<&str>| {
            let mut a = Answer {
                vault_events: Some(2),
                cut_at: cut.map(|c| (SECRET.into(), c.into())),
                ..Answer::default()
            };
            a.items.insert(
                (SECRET.into(), "x".into()),
                ItemUse {
                    callers: (0..n)
                        .map(|i| Caller {
                            upn: format!("p{i}@example.com"),
                            app_id: String::new(),
                            object_id: String::new(),
                            managed: false,
                            reads: Some(1),
                            last: format!("2026-11-01T00:00:{i:02}Z"),
                            client_info: String::new(),
                            ip: String::new(),
                        })
                        .collect(),
                    capped: false,
                },
            );
            a
        };
        let a = of(2, Some("m")).after(of(3, Some("c")));
        let x = &a.items[&(SECRET.to_owned(), "x".to_owned())];
        let reads: Vec<u64> = x.callers.iter().map(|c| c.reads.unwrap()).collect();
        assert_eq!((reads, x.capped), (vec![1, 2, 2], false));
        assert_eq!(a.vault_events, Some(4));
        assert_eq!(a.cut_at.unwrap().1, "c");
        assert_eq!(of(0, None).after(of(0, Some("c"))).cut_at.unwrap().1, "c");
        for (one, two) in [(false, false), (false, true), (true, false)] {
            let part = |incomplete, newest: &str| Answer {
                incomplete,
                newest: newest.into(),
                ..Answer::default()
            };
            let a = part(one, "2026-11-20").after(part(two, "2026-11-01"));
            assert_eq!(
                (a.incomplete, a.newest.as_str()),
                (one || two, "2026-11-20")
            );
            let a = part(one, "").after(part(two, "2026-11-01"));
            assert_eq!(a.newest, "2026-11-01", "this half had nothing");
        }
        let full = of(1, None).after(of(MAX_PER_ITEM + 1, None));
        let x = &full.items[&(SECRET.to_owned(), "x".to_owned())];
        assert_eq!((x.callers.len(), x.capped), (MAX_PER_ITEM, true));
    }

    use super::*;
    use crate::azure::audit::LogPart as _;

    #[test]
    fn the_vault_name_is_checked_first() {
        assert!(ReviewQuery::new("kv-test").is_ok());
        for bad in ["bad vault", "kv\"x", "kv'x", "", "kv\n|take 1"] {
            assert_eq!(
                ReviewQuery::new(bad).err(),
                Some(BadFilter("vault")),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn kql_puts_the_name_only_in_its_let_literal() {
        let q = ReviewQuery::new("kv-test").unwrap();
        for resource_specific in [true, false] {
            let k = q.kql(resource_specific);
            assert!(k.starts_with("let vaultName = \"kv-test\";\nlet vaultEvents = "));
            assert_eq!(k.matches("kv-test").count(), 1);
            assert_eq!(k.lines().filter(|l| l.starts_with("let ")).count(), 3);
            assert!(!k.contains("materialize"));
            assert!(k.contains("ago(90d)") && !k.contains("ago(30d)"));
            assert!(k.contains(&outcome_kql()));
            assert!(k.contains("| where Outcome in ('allowed', 'accepted')"));
            assert!(k.contains(
                "| summarize Uses = count(), LastUse = max(TimeGenerated), Managed = countif(isnotempty(ManagedId)) by Use, Item, ObjectId, AppId, Upn\n"
            ));
            assert!(k.contains(&format!("| where Rank <= {}\n", MAX_PER_ITEM + 1)));
            assert!(k.contains(&format!("| take {};\n", MAX_ROWS + 1)));
            assert!(k.contains(
                "| where OperationName in ('SecretGet', 'KeySign', 'KeyVerify', 'KeyWrap', 'KeyUnwrap', 'KeyEncrypt', 'KeyDecrypt')\n"
            ));
            assert!(k.ends_with(VAULT_SUMMARY_KQL));
            // No item name: one query covers every item.
            assert!(!k.contains("itemName"));
            // The page doesn't show where a read came from, so it isn't asked for.
            assert!(!k.contains("CallerIp") && !k.contains("ClientInfo"));
        }
        assert!(q.kql(true).contains("AZKVAuditLogs") && !q.kql(true).contains("AzureDiagnostics"));
        assert!(q.kql(false).contains("identity_claim_appid_g"));
    }

    fn row(kind: &str, item: &str, oid: &str, uses: u64, last: &str) -> Value {
        serde_json::json!([kind, item, oid, "app", "", uses, last, 0, null, null])
    }

    fn result(rows: Vec<Value>, partial: bool) -> QueryResult {
        let mut v = serde_json::json!({"tables": [{
            "columns": [{"name": "Use"}, {"name": "Item"}, {"name": "ObjectId"}, {"name": "AppId"},
                        {"name": "Upn"}, {"name": "Uses"}, {"name": "LastUse"}, {"name": "Managed"},
                        {"name": "VaultEvents"}, {"name": "Newest"}],
            "rows": rows
        }]});
        if partial {
            v["error"] = serde_json::json!({"code": "PartialError"});
        }
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn incomplete_log_without_summary_keeps_known_callers() {
        assert!(parse(QueryResult::default()).incomplete);
        let a = parse(result(
            vec![row("secret", "db", "o1", 2, "2026-11-10")],
            false,
        ));
        assert!(a.incomplete);
        assert_eq!(a.items.len(), 1);
    }

    #[test]
    fn groups_by_item_and_keeps_the_vault_row_apart() {
        let a = parse(result(
            vec![
                row("secret", "DB", "o1", 2, "2026-11-10"),
                serde_json::json!([
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    9,
                    "2026-11-12"
                ]),
                row("key", "k", "o2", 1, "2026-11-01"),
                row("secret", "db", "o3", 5, "2026-11-11"),
                row("other", "x", "o4", 1, "2026-11-11"),
            ],
            true,
        ));
        assert_eq!(a.vault_events, Some(9));
        assert_eq!(a.newest, "2026-11-12");
        assert!(a.incomplete);
        assert_eq!(a.cut_at, None);
        let db = &a.items[&(SECRET.into(), "db".into())];
        assert_eq!(db.callers.len(), 2);
        assert_eq!(db.callers[0].object_id, "o3", "latest first");
        assert!(!db.capped);
        assert_eq!(a.items.len(), 2);
    }

    #[test]
    fn caps_per_item_and_overall() {
        let rows: Vec<Value> = (0..=MAX_PER_ITEM)
            .map(|i| {
                row(
                    "secret",
                    "busy",
                    &format!("o{i}"),
                    1,
                    &format!("2026-11-{:02}", i % 28 + 1),
                )
            })
            .collect();
        let a = parse(result(rows, false));
        let busy = &a.items[&(SECRET.into(), "busy".into())];
        assert_eq!(busy.callers.len(), MAX_PER_ITEM);
        assert!(busy.capped);
        assert_eq!(a.cut_at, None);

        let rows: Vec<Value> = (0..=MAX_ROWS)
            .map(|i| row("secret", &format!("s{i:05}"), "o", 1, "2026-11-01"))
            .collect();
        let a = parse(result(rows, false));
        let cut = a.cut_at.clone().expect("cut");
        assert_eq!(cut, (SECRET.to_owned(), format!("s{:05}", MAX_ROWS - 1)));
        assert!(a.cut_before(&(SECRET.into(), format!("s{:05}", MAX_ROWS))));
        assert!(a.cut_before(&cut));
        assert!(!a.cut_before(&(SECRET.into(), "s00000".into())));
        assert!(
            !a.cut_before(&(KEY.into(), "zzz".into())),
            "keys sort first"
        );
    }

    #[test]
    fn a_bad_use_count_keeps_the_caller_and_marks_the_log_partial() {
        use serde_json::json;
        for count in [json!(null), json!(-1), json!("oops"), json!(0)] {
            let mut bad = row("secret", "db", "o1", 1, "2026-11-11");
            bad[5] = count;
            let a = parse(result(
                vec![
                    bad,
                    row("secret", "db", "o2", 2, "2026-11-10"),
                    json!([
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        9,
                        "2026-11-12"
                    ]),
                ],
                false,
            ));
            let callers = &a.items[&(SECRET.into(), "db".into())].callers;
            assert!(a.incomplete);
            assert_eq!(callers.len(), 2);
            assert_eq!(
                (callers[0].object_id.as_str(), callers[0].reads),
                ("o1", None)
            );
            assert_eq!(callers[1].reads, Some(2));
        }
    }
}
