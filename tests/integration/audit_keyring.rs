//! Keyring activity on the audit page: Keyring's own events from
//! `KeyringAudit_CL`, read as the person, only when
//! `KEYRING_AUDIT_WORKSPACE_ID` is set.

use crate::support;

use axum::http::StatusCode;
use serde_json::{Value, json};

const WS: &str = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-sentinel";

async fn world() -> support::World {
    let w = support::world_with(&[("KEYRING_AUDIT_WORKSPACE_ID", WS)]).await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    w
}

fn event(vault: &str, action: &str, outcome: &str) -> Vec<(&'static str, Value)> {
    vec![
        ("TimeGenerated", json!("2026-11-17T01:02:03.456Z")),
        ("Vault", json!(vault)),
        ("Action", json!(action)),
        ("Outcome", json!(outcome)),
        ("ActorUpn", json!("alex@example.com")),
        (
            "ActorObjectId",
            json!("11111111-1111-1111-1111-111111111111"),
        ),
        ("ItemKind", json!("secret")),
        ("ItemName", json!("db-password")),
        ("ClientIp", json!("203.0.113.5")),
    ]
}

/// The events table's body, apart from the filter form.
fn rows_of(html: &str) -> &str {
    let at = html.find("id=\"keyring-caption\"").expect("events table");
    let body = &html[at..];
    &body[body.find("<tbody>").unwrap()..body.find("</tbody>").unwrap()]
}

/// The action's label is in a row of the events table, and its code is
/// an option of the Action filter: each checked where it lives, so one
/// can't stand in for the other.
fn assert_row_and_option(html: &str, a: keyring::audit::Action) {
    let rows = rows_of(html);
    assert!(
        rows.contains(&format!("<th scope=\"row\">{}<data", a.label())),
        "no {a} row"
    );
    let select = &html[html.find("<select id=\"action\"").unwrap()..];
    let select = &select[..select.find("</select>").unwrap()];
    assert!(
        select.contains(&format!("<option value=\"{}\">", a.as_str())),
        "no {a} option"
    );
}

#[tokio::test]
async fn shows_keyring_events_read_as_the_person() {
    let w = world().await;
    let mut refused = event("kv-test", "secret.purge", "refused");
    refused.push(("ReasonCode", json!("purge_disabled")));
    *w.arm.state.keyring_rows.lock().unwrap() = vec![
        event("kv-test", "secret.reveal", "success"),
        refused,
        event("kv-other", "secret.delete", "success"),
    ];
    let (status, html) = w.page("/v/kv-test/audit/keyring").await;
    assert_eq!(status, StatusCode::OK);
    assert_row_and_option(&html, keyring::audit::Action::SecretReveal);
    assert!(html.contains("Refused by Keyring"));
    assert!(html.contains("purge_disabled"));
    assert!(html.contains("alex@example.com"));
    assert!(html.contains("<time datetime=\"2026-11-17T01:02:03.456Z\">17 Nov 2026, 01:02</time>"));
    assert!(
        !rows_of(&html).contains(keyring::audit::Action::SecretDelete.label()),
        "another vault's row"
    );
    assert!(html.contains("aria-current=\"page\">Keyring activity"));

    // Against the configured workspace, with the person's Log Analytics
    // token, never the managed identity's.
    let paths = w.arm.state.audit_paths.lock().unwrap().clone();
    assert_eq!(paths, [format!("/v1{WS}/query")]);
    let bearers = w.arm.state.audit_bearers.lock().unwrap().clone();
    assert!(bearers[0].starts_with("Bearer obo:https://api.loganalytics.io/.default"));
    let q = w.arm.state.audit_queries.lock().unwrap()[0].clone();
    assert!(q.starts_with("let vaultName = \"kv-test\";"));
    assert!(q.contains("\nlet events = KeyringAudit_CL\n") && q.contains("| take 500;\n"));
}

/// Who saw a value is a question about one value: after a change of secret,
/// the version is what tells those who saw the old one from those who didn't.
#[tokio::test]
async fn a_reveal_says_which_version_was_seen() {
    let w = world().await;
    let version = "0123456789abcdef0123456789abcdef";
    let mut seen = event("kv-test", "secret.reveal", "success");
    seen.push(("ItemVersion", json!(version)));
    *w.arm.state.keyring_rows.lock().unwrap() = vec![seen];
    let (_, html) = w.page("/v/kv-test/audit/keyring").await;
    assert!(
        rows_of(&html).contains(&format!("title=\"{version}\">version 01234567")),
        "{html}"
    );
    let csv = support::body_text(w.get("/v/kv-test/audit/keyring.csv").await).await;
    let lines: Vec<&str> = csv.lines().collect();
    assert!(lines[0].ends_with(",Client IP,Version"), "{csv}");
    assert!(lines[1].ends_with(&format!(",{version}")), "{csv}");
}

/// The file has what the page shows, with the reason and the ticket in columns
/// of their own, and says what it covers.
#[tokio::test]
async fn the_csv_has_each_event_and_says_what_it_covers() {
    let w = world().await;
    let mut refused = event("kv-test", "secret.purge", "refused");
    refused.push(("ReasonCode", json!("purge_disabled")));
    let mut asked = event("kv-test", "role.activate", "success");
    asked.push(("ReasonCode", json!("PendingApproval")));
    asked.push(("Reason", json!("=HYPERLINK(\"x\"), for INC-4")));
    asked.push(("Ticket", json!("INC-4")));
    *w.arm.state.keyring_rows.lock().unwrap() = vec![refused, asked];
    let page = "/v/kv-test/audit/keyring?range=7d&person=alex&until=2026-11-30";
    let (_, html) = w.page(page).await;
    let link = html
        .split("/audit/keyring.csv?")
        .nth(1)
        .expect("a CSV link");
    let link = link.split('"').next().unwrap().replace("&#38;", "&");
    let res = w.get(&format!("/v/kv-test/audit/keyring.csv?{link}")).await;
    assert_eq!(res.status(), StatusCode::OK);
    let file = res.headers()["content-disposition"].to_str().unwrap();
    assert!(file.contains("keyring-activity-kv-test.csv"), "{file}");
    let csv = support::body_text(res).await;
    let lines: Vec<&str> = csv.lines().collect();
    let oid = "11111111-1111-1111-1111-111111111111";
    let start = format!("2026-11-17T01:02:03.456Z,alex@example.com,{oid}");
    assert_eq!(
        lines[1],
        format!(
            "{start},Purge secret,secret.purge,db-password,Refused by Keyring,purge_disabled,,,203.0.113.5,"
        )
    );
    // What a person typed can't be a formula.
    assert!(
        lines[2].starts_with(&format!("{start},Turn on role,role.activate,")),
        "{csv}"
    );
    assert!(
        lines[2].contains(",Needs approval,PendingApproval,\"'=HYPERLINK("),
        "{csv}"
    );
    assert!(lines[2].ends_with(",INC-4,203.0.113.5,"), "{csv}");
    assert_eq!(
        lines[3],
        "PERIOD,\"Keyring's own log of kv-test from 24 Nov 2026, 00:00 UTC to 1 Dec 2026, 00:00 UTC, person alex\",,,,,,,,,,"
    );
    // Each row has as many cells as the header.
    let cells = |l: &str| {
        let mut quoted = false;
        1 + l
            .chars()
            .filter(|c| {
                quoted ^= *c == '"';
                *c == ',' && !quoted
            })
            .count()
    };
    assert!(lines.iter().all(|l| cells(l) == cells(lines[0])), "{csv}");
    for (path, status) in [("until=x", 422), ("action=nothing", 422)] {
        let res = w.get(&format!("/v/kv-test/audit/keyring.csv?{path}")).await;
        assert_eq!(res.status().as_u16(), status, "{path}");
    }
    *w.arm.state.audit_forbidden.lock().unwrap() = true;
    let res = w.get("/v/kv-test/audit/keyring.csv").await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(
        support::body_text(res)
            .await
            .contains("Log Analytics Reader role")
    );
}

/// "Failed" is only for what certainly wasn't done. A change Azure gave no
/// clear answer to is recorded as failed with a reason code that says so.
/// "Done" isn't for what still waits for an approval.
#[tokio::test]
async fn the_result_says_what_the_reason_code_adds() {
    for (outcome, code, badge) in [
        ("failed", "outcome_unknown", "badge-warn\">Unknown"),
        ("failed", "cancelled", "badge-warn\">Unknown"),
        ("failed", "item_busy", "badge-muted\">Failed"),
        ("failed", "ForbiddenByRbac", "badge-muted\">Failed"),
        ("success", "PendingApproval", "badge-warn\">Needs approval"),
        ("success", "no_change", "badge-ok\">Done"),
    ] {
        let w = world().await;
        let mut e = event("kv-test", "secret.set", outcome);
        e.push(("ReasonCode", json!(code)));
        *w.arm.state.keyring_rows.lock().unwrap() = vec![e];
        let (_, html) = w.page("/v/kv-test/audit/keyring").await;
        let rows = rows_of(&html);
        assert!(
            rows.contains(badge) && rows.contains(code),
            "{code}: {rows}"
        );
        assert_eq!(rows.matches("class=\"badge").count(), 1, "{code}");
        // The file says it in the same words.
        let said = badge.split_once('>').unwrap().1;
        let csv = support::body_text(w.get("/v/kv-test/audit/keyring.csv").await).await;
        assert!(csv.contains(&format!(",{said},")), "{code}: {csv}");
    }
}

/// Only an event with nobody on it is Keyring's own. One with just an
/// object ID, or just a sign-in name, is a person's.
#[tokio::test]
async fn an_event_is_keyrings_own_only_when_nobody_is_on_it() {
    let oid = "11111111-1111-1111-1111-111111111111";
    for (upn, id, who, system) in [
        ("alex@example.com", oid, "alex@example.com", false),
        ("alex@example.com", "", "alex@example.com", false),
        ("", oid, oid, false),
        ("", "", "Keyring <span", true),
    ] {
        let w = world().await;
        let mut e = event("kv-test", "secret.reveal", "success");
        for (k, v) in &mut e {
            match *k {
                "ActorUpn" => *v = json!(upn),
                "ActorObjectId" => *v = json!(id),
                _ => {}
            }
        }
        *w.arm.state.keyring_rows.lock().unwrap() = vec![e];
        let (_, html) = w.page("/v/kv-test/audit/keyring").await;
        let rows = rows_of(&html);
        assert!(rows.contains(who), "{upn:?} {id:?}: {rows}");
        assert_eq!(rows.contains(">System<"), system, "{upn:?} {id:?}: {rows}");
    }
}

#[tokio::test]
async fn reason_and_ticket_are_shown_as_text() {
    let w = world().await;
    let mut e = event("kv-test", "secret.reveal", "success");
    e.push((
        "Reason",
        json!("<script>alert(1)</script> needed for <b>INC</b>"),
    ));
    e.push(("Ticket", json!("CHG-1\" onmouseover=\"x")));
    *w.arm.state.keyring_rows.lock().unwrap() = vec![e];
    let (_, html) = w.page("/v/kv-test/audit/keyring").await;
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(!html.contains("<b>INC</b>"));
    assert!(html.contains("&#60;script&#62;alert(1)&#60;/script&#62;"));
    assert!(!html.contains("\" onmouseover=\""));
    assert!(html.contains(">CHG-1&#34; onmouseover=&#34;x</td>"));
}

#[tokio::test]
async fn filters_go_in_as_literals_and_bad_input_is_refused() {
    let w = world().await;
    let (status, _) = w
        .page("/v/kv-test/audit/keyring?range=30d&item=db-password&action=secret.reveal&person=alex%40example.com")
        .await;
    assert_eq!(status, StatusCode::OK);
    let q = w.arm.state.audit_queries.lock().unwrap()[0].clone();
    assert!(q.contains("let itemName = \"db-password\";"));
    assert!(q.contains("let act = \"secret.reveal\";"));
    assert!(q.contains("let who = \"alex@example.com\";"));
    assert!(q.contains("ago(31d)"));

    for (bad, says) in [
        ("item=x%22%20%7C%20union%20*", "Item names use letters"),
        ("person=a%22%3B%20AzureActivity", "Search for a person by"),
        ("action=SecretGet", "Pick an action from the list."),
        ("action=secret.reveal%22%20or%201%3D%3D1", "Pick an action"),
    ] {
        let (status, html) = w.page(&format!("/v/kv-test/audit/keyring?{bad}")).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
        assert!(html.contains(says), "{bad}: {html}");
    }
    assert_eq!(
        w.arm.state.audit_queries.lock().unwrap().len(),
        1,
        "bad filters never reach Log Analytics"
    );
}

#[tokio::test]
async fn explains_when_the_workspace_cant_be_read() {
    let w = world().await;
    *w.arm.state.audit_forbidden.lock().unwrap() = true;
    let (status, html) = w.page("/v/kv-test/audit/keyring").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Log Analytics Reader role"));
    assert!(html.contains("KeyringAudit_CL"));
}

#[tokio::test]
async fn caps_at_500_rows() {
    let w = world().await;
    *w.arm.state.keyring_rows.lock().unwrap() = (0..600)
        .map(|n| {
            let mut e = event("kv-test", "secret.reveal", "success");
            let at = keyring::dates::rfc3339(1_790_000_000 - n);
            e.iter_mut().find(|(k, _)| *k == "TimeGenerated").unwrap().1 = at.into();
            e
        })
        .collect();
    let (_, html) = w.page("/v/kv-test/audit/keyring?person=alex").await;
    assert!(html.contains("Showing the 500 most recent events"));
    assert_eq!(html.matches("<th scope=\"row\">").count(), 500);
    let older = html.split("\">Older events</a>").next().unwrap();
    let older = older
        .rsplit("href=\"")
        .next()
        .unwrap()
        .replace("&#38;", "&");
    assert!(older.contains("person=alex"), "{older}");
    let (_, html) = w.page(&older).await;
    assert_eq!(html.matches("<th scope=\"row\">").count(), 101);
    // The other log keeps the filters that it has as well.
    let csv = support::body_text(w.get("/v/kv-test/audit/keyring.csv").await).await;
    assert_eq!(csv.lines().count(), 503, "{csv}");
    // How far back it goes is the time of the last one in it.
    let last = keyring::dates::rfc3339(1_790_000_000 - 499);
    assert!(csv.contains(&format!("\r\n{last},")), "{csv}");
    let said =
        format!("CUT OFF,\"Only the newest 500 events of this time are here, back to {last}.");
    assert!(csv.contains(&said), "{said}: {csv}");
    let (_, html) = w
        .page("/v/kv-test/audit/keyring?item=db&range=7d&until=2026-11-30&action=secret.reveal")
        .await;
    let vaults = "href=\"/v/kv-test/audit?range=7d&#38;item=db&#38;until=2026-11-30\"";
    assert!(html.contains(vaults), "{html}");
}

#[tokio::test]
async fn without_the_setting_there_is_no_view_and_no_link() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(true));
    let (status, _) = w.page("/v/kv-test/audit/keyring").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, html) = w.page("/v/kv-test/audit").await;
    assert_eq!(status, StatusCode::OK);
    assert!(!html.contains("Keyring activity"));
    assert!(!html.contains("/audit/keyring"));
    assert!(
        w.arm
            .state
            .audit_queries
            .lock()
            .unwrap()
            .iter()
            .all(|q| !q.contains("KeyringAudit_CL"))
    );
}

#[tokio::test]
async fn the_vault_audit_page_links_to_it_when_set() {
    let w = world().await;
    *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(true));
    let (_, html) = w.page("/v/kv-test/audit").await;
    assert!(html.contains("href=\"/v/kv-test/audit/keyring\">Keyring activity</a>"));
    assert!(
        html.contains("aria-current=\"page\">Key Vault&#39;s log")
            || html.contains("aria-current=\"page\">Key Vault's log")
    );
}

#[test]
fn the_query_reads_only_table_columns() {
    use keyring::audit::sink::COLUMNS;
    for c in keyring::azure::audit_keyring::COLUMNS_READ {
        assert!(
            COLUMNS.iter().any(|k| k.name == c),
            "{c} isn't a KeyringAudit_CL column"
        );
    }
    let q = keyring::azure::audit_keyring::KeyringQuery::new(
        "kv-test",
        keyring::azure::audit::Range::Day,
        "",
        "",
        "",
    )
    .unwrap()
    .kql();
    for c in ["Vault", "ItemName", "Action", "ActorUpn", "ActorObjectId"] {
        assert!(COLUMNS.iter().any(|k| k.name == c));
        assert!(q.contains(c));
    }
    // A batch whose answer was lost is sent again, with the same IDs. Each
    // event counts once, and before the row limit is applied.
    let once = q
        .find("| summarize take_any(*) by EventId, TimeGenerated")
        .unwrap();
    assert!(once < q.find("| take ").unwrap());
    assert!(COLUMNS.iter().any(|k| k.name == "EventId"));
}

#[tokio::test]
async fn says_when_log_analytics_returned_only_part() {
    let w = world().await;
    *w.arm.state.keyring_rows.lock().unwrap() = vec![event("kv-test", "secret.reveal", "success")];
    *w.arm.state.keyring_partial.lock().unwrap() = true;
    let (status, html) = w.page("/v/kv-test/audit/keyring").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("only part of the result"));
    assert_row_and_option(&html, keyring::audit::Action::SecretReveal);
    let file = "/v/kv-test/audit/keyring.csv";
    let csv = support::body_text(w.get(file).await).await;
    assert!(
        csv.contains("PARTIAL,\"Log Analytics returned only part"),
        "{csv}"
    );
    *w.arm.state.keyring_partial.lock().unwrap() = false;
    let (_, html) = w.page("/v/kv-test/audit/keyring").await;
    assert!(!html.contains("only part of the result"));
    let csv = support::body_text(w.get(file).await).await;
    assert!(!csv.contains("PARTIAL"), "{csv}");
}

/// Keyring may have been sending its events for less time than is asked about.
/// The page says since when, going by every vault's, and an empty log isn't
/// one in which nobody did anything.
#[tokio::test]
async fn it_says_where_the_log_starts() {
    let w = world().await;
    let at = |days: i64, vault: &str| {
        let mut e = event(vault, "secret.reveal", "success");
        e[0].1 = keyring::dates::rfc3339(support::now_unix() - days * 86_400).into();
        e
    };
    let month = "/v/kv-test/audit/keyring?range=31d";
    let none = "The log has no event at all in this time, of any vault.";
    let (_, html) = w.page(month).await;
    assert!(html.contains(none), "{html}");
    let csv = support::body_text(w.get("/v/kv-test/audit/keyring.csv?range=31d").await).await;
    assert!(csv.contains("NO EVENTS,"));
    assert!(!csv.contains("FIRST EVENT,"));
    // This vault's first is three days old, and another's is five.
    *w.arm.state.keyring_rows.lock().unwrap() = vec![at(3, "kv-test"), at(5, "kv-other")];
    let day = keyring::dates::format_date(support::now_unix() - 5 * 86_400);
    let (_, html) = w.page(month).await;
    assert!(
        html.contains(&format!("of any vault, is from {day}.")),
        "{html}"
    );
    assert!(!html.contains(none));
    assert_eq!(
        rows_of(&html).matches("<tr>").count(),
        1,
        "that row is no event"
    );
    let csv = support::body_text(w.get(&month.replace("keyring?", "keyring.csv?")).await).await;
    assert!(
        csv.contains("\r\nFIRST EVENT,\"The first event in Keyring's log"),
        "{csv}"
    );
    *w.arm.state.keyring_rows.lock().unwrap() = vec![at(3, "kv-test"), at(40, "kv-other")];
    let (_, html) = w.page(month).await;
    assert!(!html.contains("The first event in Keyring"), "{html}");
}

#[tokio::test]
async fn review_links_belong_only_to_successful_import_items_with_valid_versions() {
    let w = world().await;
    let version = "0123456789abcdef0123456789abcdef";
    let mut success = event("kv-test", "secret.import", "success");
    success.push(("ItemVersion", json!(version)));
    let mut events = vec![success.clone()];
    for (field, value) in [
        ("Action", "secret.reveal"),
        ("ItemName", ""),
        ("ItemName", "wrong name"),
        ("ItemVersion", "incomplete"),
        ("Outcome", "failed"),
    ] {
        let mut row = success.clone();
        row.iter_mut().find(|(k, _)| *k == field).unwrap().1 = json!(value);
        events.push(row);
    }
    *w.arm.state.keyring_rows.lock().unwrap() = events;
    let (_, html) = w
        .page("/v/kv-test/audit/keyring?action=secret.import")
        .await;
    assert_eq!(rows_of(&html).matches("/versions?review=").count(), 1);
    assert!(rows_of(&html).contains(&format!(
        "/v/kv-test/secrets/db-password/versions?review={version}"
    )));
    assert!(w.kv.state.value_reads().is_empty());
}

#[tokio::test]
async fn incomplete_log_never_claims_no_activity() {
    use support::fault::{Broken, Fault};
    let w = world().await;
    for missing_table in [false, true] {
        *w.arm.state.keyring_partial.lock().unwrap() = !missing_table;
        // Without the service error, "tables" is the only field.
        *w.arm.state.fault.lock().unwrap() =
            missing_table.then(|| Fault::at("/query", Broken::Odd(0)));
        let (status, html) = w.page("/v/kv-test/audit/keyring").await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("only part of the result"));
        assert!(html.contains("The available results contain no matching events."));
        assert!(!html.contains("No events match."));
        assert!(!html.contains("The log has no event"));
        let csv = support::body_text(w.get("/v/kv-test/audit/keyring.csv").await).await;
        assert!(csv.contains("PARTIAL,"));
        assert!(!csv.contains("FIRST EVENT,"));
    }
    // An explicit no-content response really is an empty workspace.
    *w.arm.state.fault.lock().unwrap() = Some(Fault::at("/query", Broken::NoContent));
    let (_, html) = w.page("/v/kv-test/audit/keyring").await;
    assert!(!html.contains("only part of the result"));
    assert!(html.contains("The log has no event at all"));
}

#[test]
fn inclusive_start_for_keyring_rows_and_summary() {
    use keyring::azure::audit::Range;
    let mut q =
        keyring::azure::audit_keyring::KeyringQuery::new("kv-test", Range::Month, "", "", "")
            .unwrap();
    q.period.end = keyring::dates::parse_iso_date("2026-11-01");
    let kql = q.kql();
    let window = "TimeGenerated >= datetime(2026-11-01T00:00:00Z) - 31d and TimeGenerated < datetime(2026-11-01T00:00:00Z)";
    assert_eq!(kql.matches(window).count(), 2);
}

#[tokio::test]
async fn busy_second_keyring_activity() {
    let w = world().await;
    let mut events = vec![event("kv-test", "secret.reveal", "success"); 501];
    let mut earlier = event("kv-test", "secret.delete", "success");
    earlier[0].1 = json!("2026-11-17T01:02:02Z");
    events.push(earlier);
    *w.arm.state.keyring_rows.lock().unwrap() = events;
    let path = "/v/kv-test/audit/keyring";
    let (_, html) = w.page(path).await;
    let csv = support::body_text(w.get(&format!("{path}.csv")).await).await;
    for text in [&html, &csv] {
        assert!(text.contains("More events may exist in this second"));
    }
    let older = html
        .split_once("\">Older events</a>")
        .unwrap()
        .0
        .rsplit("href=\"")
        .next()
        .unwrap();
    let (_, next) = w.page(&older.replace("&#38;", "&")).await;
    assert_eq!(rows_of(&next).matches("<tr>").count(), 1);
    assert!(next.contains("2026-11-17T01:02:02Z"));
}

#[tokio::test]
async fn keyring_activity_handles_missing_table_basic_plan_and_404_workspace() {
    let w = world().await;

    // 1. Missing KeyringAudit_CL table (SEM0100 naming KeyringAudit_CL) renders
    // a dedicated "table not found" state on HTML (never "no event at all") and
    // returns 404 on CSV instead of a misleading NO EVENTS download.
    *w.arm.state.audit_fail_workspace.lock().unwrap() =
        vec![("/workspaces/law-sentinel".into(), 400)];
    let (status, html) = w.page("/v/kv-test/audit/keyring").await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(
        html.contains("wasn&#39;t found in this workspace")
            || html.contains("wasn't found in this workspace"),
        "{html}"
    );
    assert!(!html.contains("The log has no event at all"), "{html}");
    assert!(
        html.contains("or at least 8 characters of an object ID."),
        "filter help must note 8-character OID prefix: {html}"
    );
    let csv_res = w.get("/v/kv-test/audit/keyring.csv").await;
    assert_eq!(csv_res.status(), StatusCode::NOT_FOUND);
    let csv_body = support::body_text(csv_res).await;
    assert!(!csv_body.contains("NO EVENTS"), "{csv_body}");

    // 2. Basic or Auxiliary table plan (UnsupportedApiQueryValidationError)
    // renders an actionable Analytics-plan notice on HTML and 404 on CSV.
    w.arm.state.audit_fail_workspace.lock().unwrap().clear();
    *w.arm.state.audit_other_plan.lock().unwrap() = Some("KeyringAudit_CL");
    let (status, html) = w.page("/v/kv-test/audit/keyring").await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(html.contains("Analytics plan"), "{html}");
    let csv_res = w.get("/v/kv-test/audit/keyring.csv").await;
    assert_eq!(csv_res.status(), StatusCode::NOT_FOUND);

    // 3. Deleted/missing workspace (404) renders an actionable workspace notice
    // on HTML and 404 on CSV.
    *w.arm.state.audit_other_plan.lock().unwrap() = None;
    *w.arm.state.audit_fail_workspace.lock().unwrap() =
        vec![("/workspaces/law-sentinel".into(), 404)];
    let (status, html) = w.page("/v/kv-test/audit/keyring").await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(
        html.contains("wasn&#39;t found") || html.contains("wasn't found"),
        "{html}"
    );
    let csv_res = w.get("/v/kv-test/audit/keyring.csv").await;
    assert_eq!(csv_res.status(), StatusCode::NOT_FOUND);
}
