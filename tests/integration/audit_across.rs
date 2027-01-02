//! Audit across vaults: the fixed reports at `/audit`.

use crate::support;

use axum::http::StatusCode;
use support::{RawEvent, body_text, settings_to, vault_row};

/// kv-a and kv-b log to `shared` (AZKVAuditLogs), kv-c to `own`
/// (AzureDiagnostics), kv-quiet logs nowhere.
fn setup(w: &support::World) {
    *w.arm.state.vaults.lock().unwrap() = ["kv-a", "kv-b", "kv-c", "kv-quiet"]
        .iter()
        .map(|n| vault_row(n, "sub-a", true))
        .collect();
    *w.arm.state.diagnostics.lock().unwrap() = Some(serde_json::json!({"value": []}));
    *w.arm.state.diagnostics_for.lock().unwrap() = vec![
        ("kv-a".into(), Some(settings_to("shared", true))),
        ("kv-b".into(), Some(settings_to("shared", true))),
        ("kv-c".into(), Some(settings_to("own", false))),
    ];
    let shared = vec![
        RawEvent::new(
            "kv-a",
            "2026-11-09T10:00:00Z",
            "alex@example.com",
            "SecretGet",
            "db-password",
            200,
        ),
        RawEvent::new(
            "kv-b",
            "2026-11-09T11:00:00Z",
            "sam@example.com",
            "SecretGet",
            "api-token",
            200,
        ),
        RawEvent::new(
            "kv-b",
            "2026-11-09T11:05:00Z",
            "sam@example.com",
            "SecretGet",
            "web-tls",
            200,
        ),
        RawEvent::new(
            "kv-b",
            "2026-11-09T11:04:00Z",
            "sam@example.com",
            "CertificateGet",
            "web-tls",
            200,
        ),
        RawEvent::new(
            "kv-a",
            "2026-11-09T12:00:00Z",
            "eve@example.com",
            "SecretGet",
            "db-password",
            403,
        ),
        RawEvent::new(
            "kv-a",
            "2026-11-09T12:01:00Z",
            "eve@example.com",
            "SecretList",
            "",
            403,
        ),
        RawEvent::new(
            "kv-a",
            "2026-11-09T09:00:00Z",
            "alex@example.com",
            "SecretPurge",
            "old",
            200,
        ),
        // A vault not in this person's list: never in a query, never shown.
        RawEvent::new(
            "kv-hidden",
            "2026-11-09T13:00:00Z",
            "alex@example.com",
            "SecretGet",
            "x",
            200,
        ),
    ];
    let own = vec![
        RawEvent::new(
            "kv-c",
            "2026-11-09T08:00:00Z",
            "alex@example.com",
            "KeyDelete",
            "app-key",
            200,
        ),
        RawEvent::new(
            "kv-c",
            "2026-11-09T08:30:00Z",
            "alex@example.com",
            "SecretGet",
            "=cmd",
            200,
        ),
    ];
    *w.arm.state.workspace_events.lock().unwrap() = vec![
        ("/workspaces/shared".into(), shared),
        ("/workspaces/own".into(), own),
    ];
}

#[tokio::test]
async fn vaults_sharing_a_workspace_are_one_query() {
    let w = support::world().await;
    setup(&w);
    let (status, html) = w.page("/audit?report=reads&range=7d").await;
    assert_eq!(status, StatusCode::OK, "{html}");
    let paths = w.arm.state.audit_paths.lock().unwrap().clone();
    assert_eq!(paths.len(), 2, "one query per workspace: {paths:?}");
    let queries = w.arm.state.audit_queries.lock().unwrap().clone();
    let shared = queries
        .iter()
        .find(|q| q.contains("AZKVAuditLogs"))
        .expect("shared workspace query");
    assert!(shared.contains("/vaults/kv-a\";"));
    assert!(shared.contains("/vaults/kv-b\";"));
    assert!(shared.contains("_ResourceId in~ (vault0, vault1)"));
    assert!(
        queries
            .iter()
            .all(|q| q.contains("TimeGenerated >= ago(7d)"))
    );
    let own = queries
        .iter()
        .find(|q| q.contains("AzureDiagnostics"))
        .expect("own workspace query");
    assert!(own.contains("/vaults/kv-c\";") && !own.contains("kv-a"));
    // Rows from both workspaces, newest first, each linking to its vault.
    assert!(html.contains("api-token") && html.contains("db-password"));
    assert!(html.find("api-token").unwrap() < html.find("db-password").unwrap());
    assert!(html.contains("href=\"/v/kv-a/audit?range=7d&#38;item=db-password&#38;from=secret\""));
    assert!(!html.contains("kv-hidden"));
    assert!(html.contains("4 vaults in scope, 3 complete, 0 partial, 1 not read. 2 Log Analytics workspaces in scope, 2 complete, 0 partial, 0 not read."));
    // Read as the person, with the Log Analytics and ARM OBO tokens.
    for b in w.arm.state.audit_bearers.lock().unwrap().iter() {
        assert!(
            b.starts_with("Bearer obo:https://api.loganalytics.io/.default"),
            "{b}"
        );
    }
    let diag = w.arm.state.diagnostics_paths.lock().unwrap().len();
    assert_eq!(diag, 4, "each vault's settings read once");
}

/// Two vaults can log to one workspace by its two kinds of table. It is asked
/// twice, and is one workspace, read or not.
#[tokio::test]
async fn a_workspace_with_two_kinds_of_table_is_one() {
    let w = support::world().await;
    setup(&w);
    w.arm.state.diagnostics_for.lock().unwrap()[1] =
        ("kv-b".into(), Some(settings_to("shared", false)));
    let (_, html) = w.page("/audit?report=reads").await;
    assert!(
        html.contains("4 vaults in scope, 3 complete, 0 partial, 1 not read. 2 Log Analytics workspaces in scope, 2 complete, 0 partial, 0 not read."),
        "{html}"
    );
    *w.arm.state.audit_fail_workspace.lock().unwrap() = vec![("/workspaces/shared".into(), 403)];
    let csv = body_text(w.get("/audit.csv?report=reads&range=7d").await).await;
    let unread: Vec<&str> = csv
        .lines()
        .filter(|l| l.contains("NOT READ") && l.contains("shared"))
        .collect();
    assert_eq!(unread.len(), 1, "{csv}");
    assert!(unread[0].contains("kv-a, kv-b"), "{csv}");
}

#[tokio::test]
async fn a_vault_with_no_diagnostics_is_listed() {
    let w = support::world().await;
    setup(&w);
    let (_, html) = w.page("/audit?report=reads").await;
    assert!(
        html.contains("1 vault doesn't send audit logs to Log Analytics"),
        "{html}"
    );
    assert!(html.contains("kv-quiet"));
    let csv = body_text(w.get("/audit.csv?report=reads&range=7d").await).await;
    assert!(
        csv.contains("kv-quiet,NOT READ,Doesn't send its audit logs to a Log Analytics workspace"),
        "{csv}"
    );
}

#[tokio::test]
async fn a_forbidden_workspace_is_listed_and_the_rest_still_show() {
    let w = support::world().await;
    setup(&w);
    *w.arm.state.audit_fail_workspace.lock().unwrap() = vec![("/workspaces/own".into(), 403)];
    let (status, html) = w.page("/audit?report=reads").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("api-token"), "shared workspace still read");
    assert!(
        html.contains("Some Log Analytics workspaces returned incomplete or unavailable results")
    );
    assert!(html.contains(
        "<span class=\"item-name\">own</span> (for <span class=\"item-name\">kv-c</span>): You don&#39;t have the Log Analytics Reader role on it."
    ), "{html}");
    let csv = body_text(w.get("/audit.csv?report=reads").await).await;
    assert!(
        csv.contains(
            "kv-c,NOT READ,Workspace own: You don't have the Log Analytics Reader role on it"
        ),
        "{csv}"
    );
    // Settings that can't be read are listed too.
    w.arm.state.diagnostics_for.lock().unwrap()[0].1 = None;
    let (_, html) = w.page("/audit?report=reads").await;
    assert!(html.contains("couldn't find where these vaults send their logs"));
    assert!(html.contains(
        "<span class=\"item-name\">kv-a</span>: You can&#39;t see where it sends its logs."
    ));
}

/// Two workspaces can have one name, each in its own resource group. They are
/// one line when the reason is the same, with the vaults of both, and two when
/// it isn't.
#[tokio::test]
async fn unread_workspaces_of_one_name_keep_every_vault() {
    let w = support::world().await;
    setup(&w);
    let line =
        |vaults: &str| format!("shared</span> (for <span class=\"item-name\">{vaults}</span>):");
    // kv-c logs to another resource group's.
    let text = settings_to("shared", false).to_string();
    let other = text.replace("/resourceGroups/", "/resourceGroups/other-");
    assert_ne!(text, other);
    w.arm.state.diagnostics_for.lock().unwrap()[2].1 = Some(serde_json::from_str(&other).unwrap());
    *w.arm.state.audit_fail_workspace.lock().unwrap() = vec![("/workspaces/shared".into(), 403)];
    let (_, html) = w.page("/audit?report=reads").await;
    assert!(html.contains(&line("kv-a, kv-b, kv-c")), "{html}");
    *w.arm.state.audit_fail_workspace.lock().unwrap() = vec![
        (
            "/resourceGroups/other-rg/providers/Microsoft.OperationalInsights/workspaces/shared"
                .into(),
            500,
        ),
        ("/workspaces/shared".into(), 403),
    ];
    let (_, html) = w.page("/audit?report=reads").await;
    assert!(html.contains(&line("kv-a, kv-b")), "{html}");
    assert!(html.contains(&line("kv-c")), "{html}");
}

#[tokio::test]
async fn each_report_returns_its_rows_on_both_tables() {
    for dedicated in [true, false] {
        let w = support::world().await;
        setup(&w);
        // Put kv-a and kv-b on the chosen table.
        for (_, s) in w
            .arm
            .state
            .diagnostics_for
            .lock()
            .unwrap()
            .iter_mut()
            .take(2)
        {
            *s = Some(settings_to("shared", dedicated));
        }
        let table = if dedicated {
            "AZKVAuditLogs"
        } else {
            "AzureDiagnostics"
        };

        let (_, html) = w.page("/audit?report=reads&range=7d").await;
        assert!(
            html.contains("api-token") && html.contains("web-tls"),
            "{table}"
        );
        assert!(
            !html.contains("Refused (403 Forbidden)"),
            "{table}: only allowed reads"
        );

        let (_, html) = w.page("/audit?report=private-keys&range=30d").await;
        assert!(html.contains("web-tls"), "{table}: {html}");
        assert!(!html.contains("api-token"), "{table}: not a certificate");

        let (_, html) = w.page("/audit?report=deletes&range=30d").await;
        assert!(html.contains("Permanently deleted secret"), "{table}");
        assert!(html.contains("Deleted key"), "{table}");
        assert!(!html.contains("api-token"), "{table}");

        let (_, html) = w.page("/audit?report=refused&range=7d").await;
        assert!(html.contains("eve@example.com"), "{table}");
        assert!(
            html.contains("<span class=\"badge badge-error\">2</span>"),
            "{table}: {html}"
        );
        assert!(html.contains("SecretGet, SecretList"), "{table}");
        assert!(html.contains("href=\"/v/kv-a/audit?range=7d&#38;person=eve%40example.com\""));

        let (_, html) = w
            .page("/audit?report=person&range=7d&person=sam%40example")
            .await;
        assert!(
            html.contains("api-token") && !html.contains("db-password"),
            "{table}"
        );
        // The Access pages show object IDs, so one finds a person too.
        let (_, html) = w
            .page("/audit?report=person&range=7d&person=oid-sam%40example.com")
            .await;
        assert!(
            html.contains("api-token") && !html.contains("db-password"),
            "{table}: {html}"
        );
        assert!(html.contains("sam@example.com"), "{table}: shown by name");

        let queries = w.arm.state.audit_queries.lock().unwrap().clone();
        assert!(
            queries
                .iter()
                .filter(|q| q.contains("/vaults/kv-a\";"))
                .all(|q| q.contains(table)),
            "{table}"
        );
    }
}

#[tokio::test]
async fn the_person_filter_is_checked_before_any_query() {
    let w = support::world().await;
    setup(&w);
    let (status, html) = w.page("/audit?report=person").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Enter part of a person"));
    for bad in [
        "/audit?report=person&person=a%22%3B%20AzureActivity",
        "/audit?report=person&person=x%22%20%7C%20union%20*",
    ] {
        let (status, html) = w.page(bad).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
        assert!(html.contains("<a href=\"#person\">"));
        let res = w.get(&bad.replace("/audit?", "/audit.csv?")).await;
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }
    assert!(
        w.arm.state.audit_queries.lock().unwrap().is_empty(),
        "bad filters never reach Log Analytics"
    );
    // A good one goes in as a let literal only.
    w.page("/audit?report=person&person=sam%40example.com")
        .await;
    let q = w.arm.state.audit_queries.lock().unwrap()[0].clone();
    assert!(q.contains("let who = \"sam@example.com\";"));
    assert_eq!(q.matches("sam@example.com").count(), 1);
}

#[tokio::test]
async fn csv_has_the_vault_and_guards_formulas() {
    let w = support::world().await;
    setup(&w);
    let res = w.get("/audit.csv?report=reads&range=7d").await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "text/csv; charset=utf-8");
    assert!(
        res.headers()["content-disposition"]
            .to_str()
            .unwrap()
            .contains("keyring-audit-reads.csv")
    );
    assert!(
        res.headers()["cache-control"]
            .to_str()
            .unwrap()
            .contains("no-store")
    );
    let csv = body_text(res).await;
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(
        lines[0],
        "Vault,Time (UTC),Who,Action,Operation,Item,Outcome,Result,Client IP"
    );
    assert!(lines.iter().any(|l| l.starts_with("kv-b,2026-11-09T11:00:00Z,sam@example.com,Viewed secret value,SecretGet,api-token,Allowed,200 OK")), "{csv}");
    assert!(csv.contains(",'=cmd,"), "formula guarded: {csv}");

    let csv = body_text(w.get("/audit.csv?report=refused").await).await;
    assert!(csv.starts_with("Vault,Who,Refused,Last refused (UTC),Operations\r\n"));
    assert!(
        csv.contains("kv-a,eve@example.com,2,2026-11-09T12:01:00Z,\"SecretGet, SecretList\""),
        "{csv}"
    );
    assert!(
        !csv.contains(", UTC,"),
        "empty timestamps must not render bare UTC: {csv}"
    );
}

#[tokio::test]
async fn the_page_lists_the_reports_as_fixed_links() {
    let w = support::world().await;
    setup(&w);
    let (status, html) = w.page("/audit").await;
    assert_eq!(status, StatusCode::OK);
    for (slug, range) in [
        ("reads", "7d"),
        ("private-keys", "31d"),
        ("deletes", "31d"),
        ("refused", "7d"),
        ("person", "7d"),
    ] {
        assert!(
            html.contains(&format!("href=\"/audit?report={slug}&#38;range={range}\"")),
            "{slug}"
        );
    }
    assert!(html.contains("Pick a report"));
    assert!(
        w.arm.state.audit_queries.lock().unwrap().is_empty(),
        "nothing is read until a report is picked"
    );
    // The side nav's Audit is current here.
    assert!(html.contains("aria-current=\"page\">Audit</a>"));
}

#[tokio::test]
async fn audit_csv_without_report_is_not_found() {
    let w = support::world().await;
    let res = w.get("/audit.csv").await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn too_many_rows_are_capped_with_a_note() {
    let w = support::world().await;
    setup(&w);
    let many: Vec<RawEvent> = (0..520)
        .map(|i| {
            RawEvent::new(
                "kv-a",
                &format!("2026-11-09T10:{:02}:{:02}Z", i / 60, i % 60),
                "alex@example.com",
                "SecretGet",
                "db-password",
                200,
            )
        })
        .collect();
    w.arm.state.workspace_events.lock().unwrap()[0].1 = many;
    let (_, html) = w.page("/audit?report=reads").await;
    assert!(html.contains("Showing the 500 most recent events."));
    assert_eq!(html.matches("<td class=\"cell-time\">").count(), 500);
    let older = html.split("\">Older events</a>").next().unwrap();
    let older = older
        .rsplit("href=\"")
        .next()
        .unwrap()
        .replace("&#38;", "&");
    assert!(
        older.starts_with("/audit?report=reads&range=7d&"),
        "{older}"
    );
    let (_, html) = w.page(&older).await;
    // The 21 that were left (one is of the other vault), and the oldest of the
    // page before once more.
    assert_eq!(html.matches("<td class=\"cell-time\">").count(), 22);
    assert!(html.contains("Newest events</a>") && !html.contains("Older events</a>"));
    let (_, html) = w.page("/audit?report=reads&until=2026-11-08").await;
    assert_eq!(
        html.matches("<td class=\"cell-time\">").count(),
        0,
        "{html}"
    );
    assert!(html.contains("name=\"until\" type=\"date\" value=\"2026-11-08\""));
    let csv = body_text(w.get("/audit.csv?report=reads").await).await;
    assert!(csv.contains("CUT OFF,\"Only the first 500 rows are included"));
}

/// A file says what it is of. The links of a page about an earlier time stay
/// in that time.
#[tokio::test]
async fn a_report_of_an_earlier_time_says_so_and_stays_there() {
    let w = support::world().await;
    setup(&w);
    let asked = "report=person&person=alex&range=7d&until=2026-11-12";
    let csv = body_text(w.get(&format!("/audit.csv?{asked}")).await).await;
    let last = csv.trim_end().lines().last().unwrap();
    assert!(
        last.starts_with(",PERIOD,\"") || last.starts_with("PERIOD,"),
        "{csv}"
    );
    for part in [
        "from 6 Nov 2026, 00:00 UTC to 13 Nov 2026, 00:00 UTC",
        ", person alex",
    ] {
        assert!(last.contains(part), "{part}: {csv}");
    }
    let (_, html) = w.page(&format!("/audit?{asked}")).await;
    let links: Vec<&str> = html
        .split("href=\"/audit")
        .skip(1)
        .map(|l| l.split('"').next().unwrap())
        .filter(|l| l.contains("report="))
        .collect();
    assert!(links.len() > 3, "{html}");
    assert!(
        links.iter().all(|l| l.contains("until=2026-11-12")),
        "{links:#?}"
    );
    // Another report keeps the length that was picked, and otherwise has its
    // own. A day that isn't one goes nowhere.
    let (_, html) = w
        .page("/audit?report=reads&range=7d&until=2026-11-12")
        .await;
    let to = |what: &str| format!("href=\"/audit?report=deletes&#38;{what}\"");
    assert!(
        html.contains(&to("range=31d&#38;until=2026-11-12")),
        "{html}"
    );
    let (_, html) = w.page("/audit?report=reads&range=24h").await;
    assert!(html.contains(&to("range=24h")), "{html}");
    let (_, html) = w.page("/audit?report=reads&until=soon").await;
    assert!(html.contains(&to("range=31d")), "{html}");
}

#[tokio::test]
async fn a_slow_workspace_is_listed_and_the_rest_still_show() {
    let w = support::world_within(keyring::azure::fanout::Limits {
        concurrency: 6,
        vault_timeout: std::time::Duration::from_millis(400),
        deadline: std::time::Duration::from_secs(4),
    })
    .await;
    setup(&w);
    *w.arm.state.workspace_delay.lock().unwrap() =
        vec![("/workspaces/own".into(), std::time::Duration::from_secs(5))];
    let started = std::time::Instant::now();
    let (status, html) = w.page("/audit?report=reads").await;
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "per-workspace limit"
    );
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("api-token"), "shared workspace still read");
    assert!(
        html.contains("<span class=\"item-name\">own</span> (for <span class=\"item-name\">kv-c</span>): Took too long to answer."),
        "{html}"
    );
}

/// Azure's SDKs start with a request that has no token. However many there
/// are, the people refused come first, and the page says what these are.
#[tokio::test]
async fn requests_with_no_caller_come_after_the_people_refused() {
    let w = support::world().await;
    setup(&w);
    let (_, html) = w.page("/audit?report=refused&range=7d").await;
    assert!(!html.contains("No caller given"));
    w.arm.state.workspace_events.lock().unwrap()[0]
        .1
        .extend((0..9).map(|i| {
            let t = format!("2026-11-09T14:0{i}:00Z");
            RawEvent::new("kv-a", &t, "", "SecretGet", "db", 401)
        }));
    let (_, html) = w.page("/audit?report=refused&range=7d").await;
    let at = |t: &str| html.find(t).unwrap_or_else(|| panic!("no {t}: {html}"));
    assert!(at("eve@example.com") < at("No caller given"));
    assert!(html.contains("send their first request without one and are refused (401)"));
    let csv = body_text(w.get("/audit.csv?report=refused&range=7d").await).await;
    assert!(csv.contains("\r\nkv-a,No caller given,9,"), "{csv}");
}

/// A 202 Accepted is allowed in every report, never counted as refused; a
/// 401 is refused; a 429 is a failure, not a refusal.
#[tokio::test]
async fn reports_use_the_same_outcome_rule() {
    let w = support::world().await;
    setup(&w);
    let extra = [
        ("2026-11-09T13:00:00Z", "SecretGet", "queued", 202),
        ("2026-11-09T13:01:00Z", "CertificateCreate", "queued", 202),
        ("2026-11-09T13:02:00Z", "SecretGet", "nope", 401),
        ("2026-11-09T13:03:00Z", "SecretGet", "busy", 429),
    ];
    w.arm.state.workspace_events.lock().unwrap()[0].1.extend(
        extra
            .iter()
            .map(|(t, op, item, s)| RawEvent::new("kv-a", t, "kim@example.com", op, item, *s)),
    );

    let (_, html) = w.page("/audit?report=person&person=kim&range=7d").await;
    assert!(
        html.contains("<span class=\"result-ok\">Accepted</span> <span class=\"muted small\">(202 Accepted)</span>"),
        "{html}"
    );
    assert!(html.contains("<span class=\"badge badge-error\">Refused (401 Unauthorized)</span>"));
    assert!(html.contains("<span class=\"badge badge-muted\">Failed (429 TooManyRequests)</span>"));
    assert!(!html.contains("Refused (202"));
    let csv = body_text(w.get("/audit.csv?report=person&person=kim&range=7d").await).await;
    assert!(
        csv.contains(",CertificateCreate,queued,Accepted,202 Accepted,"),
        "{csv}"
    );
    assert!(csv.contains(",nope,Refused,401 Unauthorized,"), "{csv}");
    assert!(csv.contains(",busy,Failed,429 TooManyRequests,"), "{csv}");

    let (_, html) = w.page("/audit?report=reads&range=7d").await;
    assert!(html.contains("queued"), "an accepted read is a read");
    assert!(!html.contains("busy") && !html.contains(">nope<"));

    let csv = body_text(w.get("/audit.csv?report=refused&range=7d").await).await;
    assert!(
        csv.contains("kv-a,kim@example.com,1,"),
        "only the 401: {csv}"
    );
    // The KQL the reports send counts by the shared rule.
    let q = w.arm.state.audit_queries.lock().unwrap().clone();
    assert!(
        q.iter().any(|k| k.contains("| where Outcome == 'refused'")
            && k.contains("ResultCode in (401, 403)")),
        "{q:?}"
    );
}

#[tokio::test]
async fn partial_workspace_keeps_events_and_marks_page_and_export() {
    let w = support::world().await;
    setup(&w);
    *w.arm.state.audit_partial.lock().unwrap() = true;
    for path in ["/audit?report=reads", "/audit.csv?report=reads"] {
        let (status, body) = w.page(path).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("4 vaults in scope, 0 complete, 3 partial, 1 not read."));
        assert!(
            body.contains(
                "2 Log Analytics workspaces in scope, 0 complete, 2 partial, 0 not read."
            )
        );
        assert!(
            body.contains("api-token") && body.contains("partial results"),
            "{body}"
        );
    }
}

/// Azure takes letters of any alphabet in a resource group's name.
#[tokio::test]
async fn a_vault_in_an_accented_resource_group_is_read() {
    let w = support::world().await;
    let mut row = support::vault_row("kv-test", "sub-a", true);
    row["id"] = serde_json::json!(
        "/subscriptions/sub-a/resourceGroups/rg-donn\u{e9}es/providers/Microsoft.KeyVault/vaults/kv-test"
    );
    *w.arm.state.vaults.lock().unwrap() = vec![row];
    *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(true));
    for path in [
        "/audit?report=reads",
        "/v/kv-test/audit",
        "/v/kv-test/access",
    ] {
        let (status, html) = w.page(path).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        for bad in ["couldn't", "doesn't use in a request", "understand"] {
            let bad = bad.replace('\'', "&#39;");
            assert!(!html.contains(&bad), "{path}: {html}");
        }
    }
    let asked = w.arm.state.diagnostics_paths.lock().unwrap().clone();
    assert!(
        asked.iter().all(|p| p.contains("rg-donn%C3%A9es")),
        "{asked:?}"
    );
}

/// A vault Keyring can't ask about is named, on the page and in the CSV.
#[tokio::test]
async fn a_vault_with_an_id_that_cant_be_asked_about_is_said_to_be_missing() {
    let w = support::world().await;
    let mut row = support::vault_row("kv-donnees", "sub-a", true);
    row["id"] = serde_json::json!(
        "/subscriptions/sub-a/resourceGroups/rg?x/providers/Microsoft.KeyVault/vaults/kv-donnees"
    );
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true), row];
    *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(true));
    let (_, html) = w.page("/audit?report=reads").await;
    assert!(
        html.contains("kv-donnees") && html.contains("use in a request"),
        "{html}"
    );
    let (_, csv) = w.page("/audit.csv?report=reads").await;
    assert!(
        csv.contains("NOT READ") && csv.contains("kv-donnees"),
        "{csv}"
    );
}

/// "No refused requests" is a claim about logs. With none read, or some
/// missing, the page doesn't make it for them.
#[tokio::test]
async fn an_empty_report_claims_no_more_than_was_read() {
    let w = support::world().await;
    setup(&w);
    // Each vault was used, for nothing that these reports are about.
    let used = |vault: &str| {
        let when = "2026-11-09T10:00:00Z";
        RawEvent::new(vault, when, "alex@example.com", "SecretList", "", 200)
    };
    *w.arm.state.workspace_events.lock().unwrap() = vec![
        (
            "/workspaces/shared".into(),
            vec![used("kv-a"), used("kv-b")],
        ),
        ("/workspaces/own".into(), vec![used("kv-c")]),
    ];
    let empty = |html: &str| {
        let at = html.find("class=\"empty-state\"").expect("an empty report");
        html[at..at + html[at..].find("</div>").unwrap()].to_owned()
    };
    let nothing = "No vault&#39;s audit log was read";
    let part = "The available results contain no matching events.";
    for (report, says) in [
        ("refused", "No refused requests in this time range"),
        ("deletes", "Nothing in this time range"),
        ("reads", "Nothing in this time range"),
    ] {
        let page = format!("/audit?report={report}");
        // kv-quiet sends its log nowhere.
        *w.arm.state.audit_fail_workspace.lock().unwrap() = Vec::new();
        let (_, html) = w.page(&page).await;
        assert!(
            empty(&html).contains(part) && !empty(&html).contains(says),
            "{report}: {html}"
        );
        // Every workspace refuses.
        *w.arm.state.audit_fail_workspace.lock().unwrap() = vec![
            ("/workspaces/shared".into(), 403),
            ("/workspaces/own".into(), 403),
        ];
        let (_, html) = w.page(&page).await;
        let said = empty(&html);
        assert!(
            said.contains(nothing) && !said.contains(says),
            "{report}: {said}"
        );
        assert!(
            html.contains("4 vaults in scope, 0 complete, 0 partial, 4 not read."),
            "{html}"
        );
    }
    // Everything read, and nothing there.
    *w.arm.state.audit_fail_workspace.lock().unwrap() = Vec::new();
    w.arm
        .state
        .vaults
        .lock()
        .unwrap()
        .retain(|v| v["name"] != "kv-quiet");
    // The list of vaults is kept for a minute, but this page asks for it.
    w.page("/vaults").await;
    let (_, html) = w.page("/audit?report=refused").await;
    let said = empty(&html);
    assert!(
        said.contains("No refused requests in this time range."),
        "{said}"
    );
}

/// A vault that sent nothing at all may have been idle, or its events may
/// never arrive. It is named, so an empty report isn't taken to say that
/// nobody read its secrets.
#[tokio::test]
async fn a_vault_whose_log_is_silent_is_named() {
    let w = support::world().await;
    setup(&w);
    let page = "/audit?report=reads";
    let note = "whose events don&#39;t arrive.";
    let (_, html) = w.page(page).await;
    assert!(
        !html.contains(note),
        "every vault has sent something: {html}"
    );
    // kv-b falls silent. What the others did still shows.
    w.arm.state.workspace_events.lock().unwrap()[0]
        .1
        .retain(|e| !e.vault_id.ends_with("/kv-b"));
    let (_, html) = w.page(page).await;
    assert!(html.contains("db-password") && !html.contains("api-token"));
    let at = html.find("no event of any kind from").expect("a note");
    let said = &html[at..at + html[at..].find("</p>").unwrap()];
    assert!(
        said.contains(">kv-b</span>") && said.contains(note),
        "{said}"
    );
    let csv = support::body_text(w.get("/audit.csv?report=reads").await).await;
    let line = csv.lines().find(|l| l.starts_with("kv-b,")).unwrap();
    assert!(line.starts_with("kv-b,NO EVENTS,"), "{line}");
    assert!(!csv.contains("kv-a,NO EVENTS") && !csv.contains("kv-c,NO EVENTS"));
    // A log that wasn't read whole says nothing about who is silent.
    *w.arm.state.audit_fail_workspace.lock().unwrap() = vec![("/workspaces/shared".into(), 403)];
    let (_, html) = w.page(page).await;
    assert!(!html.contains("no event of any kind"), "{html}");
    // Nor does one of two that a vault logs to, when the other wasn't.
    let both = serde_json::json!({"value": [
        settings_to("shared", true)["value"][0].clone(),
        settings_to("own", false)["value"][0].clone(),
    ]});
    w.arm.state.diagnostics_for.lock().unwrap()[1].1 = Some(both);
    for (fails, silent) in [(None, true), (Some(403), false), (Some(500), false)] {
        *w.arm.state.audit_fail_workspace.lock().unwrap() = fails
            .map(|f| ("/workspaces/own".into(), f))
            .into_iter()
            .collect();
        let (_, html) = w.page(page).await;
        if fails.is_some() {
            // kv-a was read, kv-b only through shared, kv-c and kv-quiet were not read.
            assert!(html.contains("4 vaults in scope, 1 complete, 1 partial, 2 not read."));
        }
        assert_eq!(
            html.contains("no event of any kind"),
            silent,
            "{fails:?}: {html}"
        );
    }
    w.arm.state.audit_fail_workspace.lock().unwrap().clear();
    *w.arm.state.audit_partial.lock().unwrap() = true;
    let (_, html) = w.page(page).await;
    assert!(html.contains("partial results"), "{html}");
    assert!(!html.contains("no event of any kind"), "{html}");
    *w.arm.state.audit_partial.lock().unwrap() = false;
    // All of them silent: there is nothing to report either way.
    w.arm.state.audit_fail_workspace.lock().unwrap().clear();
    w.arm.state.workspace_events.lock().unwrap().clear();
    for report in ["reads", "refused", "private-keys", "deletes"] {
        let (_, html) = w.page(&format!("/audit?report={report}")).await;
        assert!(
            html.contains("no event of any kind from any of these vaults"),
            "{report}: {html}"
        );
        assert!(!html.contains("Nothing in this time range"), "{report}");
        assert!(!html.contains("No refused requests"), "{report}");
    }
}

/// A log that starts inside the time asked for can't say what happened before
/// then. The vault is named, with the day, on the page and in the file.
#[tokio::test]
async fn a_vault_whose_log_starts_late_is_named_with_the_day() {
    let w = support::world().await;
    setup(&w);
    let since = support::now_unix() - 2 * 86_400;
    let day = keyring::dates::format_date(since);
    for e in &mut w.arm.state.workspace_events.lock().unwrap()[0].1 {
        if e.vault_id.ends_with("/kv-b") {
            e.time = keyring::dates::rfc3339(since);
        }
    }
    let (_, html) = w.page("/audit?report=private-keys&range=7d").await;
    let named = format!(
        "Their first are from later: <span class=\"item-name\">kv-b ({day})</span>. Nothing may have"
    );
    assert!(html.contains(&named), "{html}");
    let csv = support::body_text(w.get("/audit.csv?report=private-keys&range=7d").await).await;
    let line = format!("kv-b,FIRST EVENT,\"Its first event in this time range is from {day}.");
    assert!(csv.contains(&line), "{csv}");
    assert_eq!(csv.matches("FIRST EVENT").count(), 1, "{csv}");
    let (_, html) = w.page("/audit?report=private-keys&range=24h").await;
    assert!(!html.contains("Their first are from later"), "{html}");
}

/// A certificate that Key Vault didn't find, or didn't let anybody see, may not
/// be one. The upload page asks for it by name before each upload, whatever
/// else has that name, and Azure's SDKs ask without a token first.
#[tokio::test]
async fn a_plain_secret_is_no_private_key_for_having_been_asked_about() {
    let w = support::world().await;
    setup(&w);
    let read = |op, item, status| {
        RawEvent::new(
            "kv-a",
            "2026-11-09T10:00:00Z",
            "alex@example.com",
            op,
            item,
            status,
        )
    };
    w.arm.state.workspace_events.lock().unwrap()[0].1 = vec![
        read("SecretGet", "plain", 200),
        read("CertificateGet", "plain", 401),
        read("CertificateGet", "plain", 403),
        read("CertificateGet", "plain", 404),
        read("SecretGet", "web-tls", 200),
        read("CertificateGet", "web-tls", 200),
    ];
    let (_, html) = w.page("/audit?report=private-keys").await;
    assert!(
        html.contains("web-tls") && !html.contains(">plain<"),
        "{html}"
    );
}

/// More kinds of refused action than a row has room for.
#[tokio::test]
async fn a_cut_list_of_actions_says_so() {
    let w = support::world().await;
    setup(&w);
    let ops = keyring::azure::audit::OPERATIONS.iter().take(11);
    let refused = |(op, _): &(&str, &str)| {
        RawEvent::new(
            "kv-a",
            "2026-11-09T10:00:00Z",
            "eve@example.com",
            op,
            "x",
            403,
        )
    };
    let events: Vec<RawEvent> = ops.map(refused).collect();
    let tenth = events[9].operation.clone();
    w.arm.state.workspace_events.lock().unwrap()[0].1 = events;
    let (_, html) = w.page("/audit?report=refused").await;
    assert!(
        html.contains(&format!(", {tenth} and more</span>")),
        "{html}"
    );
}

#[tokio::test]
async fn busy_second_across_workspaces() {
    let w = support::world().await;
    setup(&w);
    let reads = |vault| {
        vec![
            RawEvent::new(
                vault,
                "2026-11-09T10:00:00Z",
                "alex@example.com",
                "SecretGet",
                "db",
                200
            );
            251
        ]
    };
    {
        let mut workspaces = w.arm.state.workspace_events.lock().unwrap();
        workspaces[0].1 = reads("kv-a");
        workspaces[1].1 = reads("kv-c");
        workspaces[1].1.push(RawEvent::new(
            "kv-c",
            "2026-11-09T09:59:59Z",
            "alex@example.com",
            "SecretGet",
            "earlier",
            200,
        ));
    }
    let (_, html) = w.page("/audit?report=reads").await;
    let csv = body_text(w.get("/audit.csv?report=reads").await).await;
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
    assert!(next.contains("earlier"));
    assert_eq!(next.matches("<td class=\"cell-time\">").count(), 1);
}

#[tokio::test]
async fn incomplete_log_does_not_imply_silent_vaults() {
    use support::fault::{Broken, Fault};
    let w = support::world().await;
    setup(&w);
    *w.arm.state.fault.lock().unwrap() = Some(Fault::at("/query", Broken::Odd(0)));
    let (_, html) = w.page("/audit?report=reads").await;
    assert!(html.contains("Azure returned partial results"));
    assert!(html.contains("The available results contain no matching events."));
    assert!(!html.contains("Nothing in this time range"));
    assert!(!html.contains("No vault&#39;s audit log was read"));
    let csv = body_text(w.get("/audit.csv?report=reads").await).await;
    assert!(csv.contains("PARTIAL"));
    assert!(!csv.contains("NO EVENTS"));
}

#[tokio::test]
async fn omitted_rows_are_partial_but_an_empty_array_is_a_quiet_workspace() {
    use support::fault::{Broken, Fault};
    let w = support::world().await;
    setup(&w);
    w.arm.state.workspace_events.lock().unwrap().clear();
    for (report, columns) in [("reads", 11), ("refused", 7)] {
        let path = format!("/audit.csv?report={report}");
        *w.arm.state.fault.lock().unwrap() = None;
        let csv = body_text(w.get(&path).await).await;
        assert_eq!(csv.matches(",NO EVENTS,").count(), 3);
        // Fault::odd visits tables, table 0, columns, each column and name,
        // the table name and then the rows array. Keep all the columns.
        let rows = 4 + 2 * columns;
        *w.arm.state.fault.lock().unwrap() = Some(Fault::at("/query", Broken::Odd(rows)));
        let csv = body_text(w.get(&path).await).await;
        assert!(!csv.contains("NO EVENTS"), "{csv}");
        assert_eq!(csv.matches(",PARTIAL,").count(), 2, "{csv}");
        let (_, html) = w.page(&format!("/audit?report={report}")).await;
        assert!(html.contains("0 complete, 3 partial, 1 not read"));
        assert!(!html.contains("Nothing in this time range"));
        assert!(!html.contains("No refused requests in this time range"));
    }
}

#[tokio::test]
async fn complete_idle_or_late_logs_do_not_imply_a_failed_query() {
    for silent in [true, false] {
        let w = support::world().await;
        setup(&w);
        w.arm.state.vaults.lock().unwrap().truncate(2);
        {
            let mut events = w.arm.state.workspace_events.lock().unwrap();
            events[0]
                .1
                .retain(|e| !silent || !e.vault_id.ends_with("/kv-b"));
            for event in &mut events[0].1 {
                let days = if event.vault_id.ends_with("/kv-b") {
                    2
                } else {
                    7
                };
                event.time = keyring::dates::rfc3339(support::now_unix() - days * 86400 + 300);
            }
        }
        let (_, html) = w.page("/audit?report=person&person=absent&range=7d").await;
        assert!(html.contains("2 vaults in scope, 2 complete, 0 partial, 0 not read."));
        assert!(html.contains(if silent {
            "no event of any kind from"
        } else {
            "Their first are from later"
        }));
        assert!(!html.contains("Some logs are incomplete or unavailable"));
        assert!(html.contains("No matching events in the logs read."));
    }
}
