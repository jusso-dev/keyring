//! Keyring's own audit events for one vault, from `KeyringAudit_CL`, read
//! as the signed-in person with their Log Analytics token.
//!
//! Not Key Vault's log (`super::audit`): this is the table the audit sink
//! writes (`crate::audit::sink`). Keyring's managed identity can only write
//! to it, and is never used to read it: reading as the identity would show
//! people rows they have no right to see.
//!
//! The workspace is `KEYRING_AUDIT_WORKSPACE_ID`, checked at start. As in
//! [`super::audit`], user input never goes into the query as raw text: every
//! value is checked against a strict pattern, then written as a KQL string
//! literal in a `let` line at the top.

use serde_json::Value;

use super::audit::{BadFilter, MAX_ROWS, Period, is_person, kql_string, starts_late};
use crate::audit::Action;
use crate::auth::session::Session;
use crate::azure::{AzureClient, AzureError};

/// The table the audit sink writes.
pub const TABLE: &str = "KeyringAudit_CL";

/// The columns the query reads, all from `crate::audit::sink::COLUMNS`
/// (`tests/integration/audit_keyring.rs` checks).
pub const COLUMNS_READ: [&str; 12] = [
    "TimeGenerated",
    "Action",
    "Outcome",
    "ReasonCode",
    "ActorUpn",
    "ActorObjectId",
    "ItemKind",
    "ItemName",
    "ClientIp",
    "Reason",
    "Ticket",
    "ItemVersion",
];

/// Filters, already checked. Build with [`KeyringQuery::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyringQuery {
    pub vault: String,
    pub period: Period,
    /// Item name, exact match (ignoring case).
    pub item: Option<String>,
    /// One of Keyring's own action names, from [`Action::ALL`] only.
    pub action: Option<String>,
    /// Part of a sign-in name, or an object ID.
    pub person: Option<String>,
}

impl KeyringQuery {
    pub fn new(
        vault: &str,
        period: impl Into<Period>,
        item: &str,
        action: &str,
        person: &str,
    ) -> Result<Self, BadFilter> {
        if !crate::azure::vaults::is_valid_vault_name(vault) {
            return Err(BadFilter("vault"));
        }
        let item = item.trim();
        if !item.is_empty() && !crate::routes::vault_ctx::is_valid_object_name(item) {
            return Err(BadFilter("item"));
        }
        let action = action.trim();
        if !action.is_empty() && !Action::ALL.iter().any(|a| a.as_str() == action) {
            return Err(BadFilter("operation"));
        }
        let person = person.trim();
        if !person.is_empty() && !is_person(person) {
            return Err(BadFilter("person"));
        }
        let some = |s: &str| (!s.is_empty()).then(|| s.to_owned());
        Ok(Self {
            vault: vault.to_owned(),
            period: period.into(),
            item: some(item),
            action: some(action),
            person: some(person),
        })
    }

    /// The KQL, and a row about the whole table: how many events it has in the
    /// time, of any vault, and when the first was. A list that is empty, or
    /// starts late, can then be told apart from a log that wasn't kept yet.
    /// A batch that Azure took, but whose answer was lost, is sent
    /// again, so an event can be in the table twice: `EventId` tells. Values
    /// only appear as escaped string literals in `let`
    /// lines; the rest is fixed text.
    pub fn kql(&self) -> String {
        let lit = |v: &Option<String>| kql_string(v.as_deref().unwrap_or(""));
        let to = self.period.last().map_or_else(String::new, |t| {
            format!(
                " and TimeGenerated < datetime({})",
                crate::dates::rfc3339(t)
            )
        });
        format!(
            "let vaultName = {vault};\n\
             let itemName = {item};\n\
             let act = {action};\n\
             let who = {person};\n\
             let events = {TABLE}\n\
             | where TimeGenerated >= {from}{to}\n\
             | where Vault =~ vaultName\n\
             | where isempty(itemName) or ItemName =~ itemName\n\
             | where isempty(act) or Action == act\n\
             | where isempty(who) or ActorUpn contains who or (strlen(who) >= 8 and ActorObjectId contains who)\n\
             | summarize take_any(*) by EventId, TimeGenerated\n\
             | project {columns}\n\
             | order by TimeGenerated desc\n\
             | take {MAX_ROWS};\n\
             union events, ({TABLE} | where TimeGenerated >= {from}{to} | summarize TableEvents = count(), Oldest = min(TimeGenerated))",
            vault = kql_string(&self.vault),
            item = lit(&self.item),
            action = lit(&self.action),
            person = lit(&self.person),
            from = self.period.start_kql(),
            columns = COLUMNS_READ.join(", "),
        )
    }
}

/// One of Keyring's own events. `reason` and `ticket` are free text a
/// person typed: show them escaped, never as markup.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyringEvent {
    pub time: String,
    pub action: String,
    pub outcome: String,
    pub reason_code: String,
    pub actor_upn: String,
    pub actor_oid: String,
    pub item_kind: String,
    pub item_name: String,
    pub client_ip: String,
    pub reason: String,
    pub ticket: String,
    /// The version that was read or written, when the event has one.
    pub item_version: String,
}

use super::audit::{QueryResult, QueryRows, row_text};

/// The events, newest first, and what the whole table has in the time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Read {
    pub events: Vec<KeyringEvent>,
    /// Events of any vault. `None` when Azure didn't say.
    pub in_table: Option<u64>,
    /// The time of the first of them, as Log Analytics gave it.
    pub oldest: String,
}

impl Read {
    /// The day the log starts, when that is well inside the time asked for.
    pub fn starts(&self, period: Period) -> Option<i64> {
        let end = period.end_or(crate::azure::secrets::now_ts());
        starts_late(&self.oldest, period.range.days(), end)
    }
}

fn parse(result: QueryResult) -> Read {
    let Some(mut t) = result.tables.into_iter().next() else {
        return Read::default();
    };
    let summary = t.take_summary("TableEvents");
    let mut read = Read {
        in_table: summary.events,
        oldest: summary.oldest,
        ..Read::default()
    };
    let at: Vec<Option<usize>> = COLUMNS_READ.iter().map(|c| t.col(c)).collect();
    let get = |row: &[Value], i: usize| row_text(row, at[i]);
    read.events = t
        .rows
        .iter()
        .take(MAX_ROWS as usize)
        .map(|r| KeyringEvent {
            time: get(r, 0),
            action: get(r, 1),
            outcome: get(r, 2),
            reason_code: get(r, 3),
            actor_upn: get(r, 4),
            actor_oid: get(r, 5),
            item_kind: get(r, 6),
            item_name: get(r, 7),
            client_ip: get(r, 8),
            reason: get(r, 9),
            ticket: get(r, 10),
            item_version: get(r, 11),
        })
        .collect();
    // A union gives its rows in no order.
    read.events.sort_by(|a, b| {
        crate::dates::log_time_key(&b.time).cmp(crate::dates::log_time_key(&a.time))
    });
    read
}

/// Log Analytics reported that `KeyringAudit_CL` itself does not exist in the
/// configured workspace (`SEM0100` naming `KeyringAudit_CL`), distinct from
/// other semantic errors or a quiet table.
pub(crate) fn is_missing_keyring_table(e: &AzureError) -> bool {
    match e {
        AzureError::Status {
            status: 400,
            code,
            message,
            inner_message,
        } => {
            let matches_text = |m: &str| {
                m.contains("KeyringAudit_CL")
                    && (m.contains("Failed to resolve table") || m.contains("could not be found"))
            };
            matches!(code.as_deref(), Some("SEM0100" | "SemanticError"))
                && (message.as_deref().is_some_and(matches_text)
                    || inner_message.as_deref().is_some_and(matches_text))
        }
        _ => false,
    }
}

/// Run the query against the workspace, as the person. `workspace_id` is
/// the ARM resource ID from `KEYRING_AUDIT_WORKSPACE_ID`.
pub async fn query(
    azure: &AzureClient,
    session: &Session,
    loganalytics_url: &str,
    workspace_id: &str,
    q: &KeyringQuery,
) -> Result<QueryRows<Read>, AzureError> {
    let Some(result) = super::audit::run_kql(
        azure,
        session,
        loganalytics_url,
        workspace_id,
        q.kql(),
        &q.period.iso(),
    )
    .await?
    else {
        return Ok(QueryRows {
            partial: false,
            rows: Read {
                in_table: Some(0),
                ..Read::default()
            },
        });
    };
    let partial = result.error.is_some();
    let rows = parse(result);
    Ok(QueryRows {
        partial: partial || rows.in_table.is_none(),
        rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::azure::audit::Range;

    #[test]
    fn checks_every_filter() {
        let ok = KeyringQuery::new(
            "kv-test",
            Range::Day,
            "db-password",
            "secret.reveal",
            "a@b.c",
        );
        assert!(ok.is_ok());
        assert_eq!(
            KeyringQuery::new("kv test", Range::Day, "", "", ""),
            Err(BadFilter("vault"))
        );
        assert_eq!(
            KeyringQuery::new("kv-test", Range::Day, "x\"|", "", ""),
            Err(BadFilter("item"))
        );
        assert_eq!(
            KeyringQuery::new("kv-test", Range::Day, "", "SecretGet", ""),
            Err(BadFilter("operation"))
        );
        assert_eq!(
            KeyringQuery::new("kv-test", Range::Day, "", "", "a\";"),
            Err(BadFilter("person"))
        );
    }

    #[test]
    fn values_are_only_literals_in_let_lines() {
        let q = KeyringQuery::new("kv-test", Range::Week, "db", "secret.reveal", "alex")
            .unwrap()
            .kql();
        assert!(q.starts_with("let vaultName = \"kv-test\";\nlet itemName = \"db\";\nlet act = \"secret.reveal\";\nlet who = \"alex\";\nlet events = KeyringAudit_CL\n"));
        assert!(q.contains("ago(7d)"));
        assert!(q.contains("| take 500;\nunion events, (KeyringAudit_CL | where"));
        // After the let lines, no value appears.
        let body = &q[q.find("KeyringAudit_CL").unwrap()..];
        for v in ["kv-test", "\"db\"", "secret.reveal", "alex"] {
            assert!(!body.contains(v), "{v} in the query body");
        }
    }

    #[test]
    fn reads_rows_by_column_name() {
        let r: QueryResult = serde_json::from_value(serde_json::json!({"tables": [{
            "columns": [{"name": "Reason"}, {"name": "TimeGenerated"}, {"name": "Action"}],
            "rows": [["<b>why</b>", "2026-11-17T01:02:03Z", "secret.reveal"], [null, "2026-11-16T01:02:03Z", "x"]]
        }]}))
        .unwrap();
        let e = parse(r).events;
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].reason, "<b>why</b>");
        assert_eq!(e[0].action, "secret.reveal");
        assert_eq!(e[1].reason, "");
        assert_eq!(e[1].outcome, "");
    }

    #[test]
    fn malformed_table_summary_never_becomes_a_blank_event_or_a_quiet_log() {
        for count in [
            serde_json::json!("0\n"),
            serde_json::json!(null),
            serde_json::json!(0),
        ] {
            let result = serde_json::from_value(serde_json::json!({"tables": [{
                "columns": [{"name": "TableEvents"}, {"name": "Action"}],
                "rows": [[count, null], [null, "secret.reveal"]]
            }]}))
            .unwrap();
            let read = parse(result);
            assert_eq!(read.in_table, None);
            assert_eq!(read.events.len(), 1);
            assert_eq!(read.events[0].action, "secret.reveal");
        }
    }

    #[test]
    fn notices_an_error_beside_the_rows() {
        let r: QueryResult = serde_json::from_value(serde_json::json!({
            "tables": [{"columns": [{"name": "Action"}], "rows": [["secret.reveal"]]}],
            "error": {"code": "PartialError", "message": "x"}
        }))
        .unwrap();
        assert!(r.error.is_some());
        let r: QueryResult = serde_json::from_value(serde_json::json!({"tables": []})).unwrap();
        assert!(r.error.is_none());
    }

    #[test]
    fn missing_keyring_table_matches_only_keyring_table_sem0100() {
        let mk =
            |code: Option<&str>, outer: Option<&str>, inner: Option<&str>| AzureError::Status {
                status: 400,
                code: code.map(str::to_owned),
                message: outer.map(str::to_owned),
                inner_message: inner.map(str::to_owned),
            };
        assert!(is_missing_keyring_table(&mk(
            Some("SEM0100"),
            Some("The request had some invalid properties"),
            Some(
                "'where' operator: Failed to resolve table or column expression named 'KeyringAudit_CL'"
            ),
        )));
        assert!(is_missing_keyring_table(&mk(
            Some("SemanticError"),
            Some("Table 'KeyringAudit_CL' could not be found"),
            None,
        )));
        // Unrelated SEM0100 (different table or bad column) must NOT be treated
        // as missing KeyringAudit_CL.
        assert!(!is_missing_keyring_table(&mk(
            Some("SEM0100"),
            Some("The request had some invalid properties"),
            Some(
                "'where' operator: Failed to resolve table or column expression named 'AZKVAuditLogs'"
            ),
        )));
        assert!(!is_missing_keyring_table(&mk(
            Some("SEM0100"),
            None,
            Some("Failed to resolve scalar expression named 'BadColumn'"),
        )));
        assert!(!is_missing_keyring_table(&mk(
            Some("BadArgumentError"),
            None,
            Some("Failed to resolve table or column expression named 'KeyringAudit_CL'"),
        )));
    }
}
