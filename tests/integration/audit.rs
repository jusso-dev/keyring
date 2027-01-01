//! Audit view and per-item history.

use crate::support;

use axum::http::StatusCode;
use support::body_text;

fn row(time: &str, who: &str, op: &str, item: &str, result: &str) -> [String; 6] {
    [
        time.into(),
        who.into(),
        op.into(),
        item.into(),
        result.into(),
        "203.0.113.5".into(),
    ]
}

fn setup(w: &support::World) {
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(true));
}

#[tokio::test]
async fn shows_recent_events_in_plain_words() {
    let w = support::world().await;
    setup(&w);
    *w.arm.state.audit_rows.lock().unwrap() = vec![
        row(
            "2026-11-09T10:00:00.123Z",
            "alex@example.com",
            "SecretGet",
            "db-password",
            "OK",
        ),
        row(
            "2026-11-09T09:00:00Z",
            "",
            "KeyRotate",
            "app-key",
            "Forbidden",
        ),
    ];
    let (status, html) = w.page("/v/kv-test/audit").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Viewed secret value"));
    assert!(html.contains("Rotated key"));
    assert!(html.contains("alex@example.com"));
    assert!(html.contains("<time datetime=\"2026-11-09T10:00:00.123Z\">9 Nov 2026, 10:00</time>"));
    assert!(html.contains("Refused (Forbidden)"));
    assert!(html.contains("Unknown"));
    // Queried with the Log Analytics OBO token, against the resource-specific table.
    let bearers = w.arm.state.audit_bearers.lock().unwrap().clone();
    assert!(bearers[0].starts_with("Bearer obo:https://api.loganalytics.io/.default"));
    let q = w.arm.state.audit_queries.lock().unwrap()[0].clone();
    assert!(q.contains("AZKVAuditLogs") && q.contains("let vaultName = \"kv-test\";"));
}

#[tokio::test]
async fn filters_go_in_as_literals_and_bad_input_is_refused() {
    let w = support::world().await;
    setup(&w);
    let (status, _) = w
        .page("/v/kv-test/audit?range=7d&item=db-password&operation=SecretGet&person=alex%40example.com")
        .await;
    assert_eq!(status, StatusCode::OK);
    let q = w
        .arm
        .state
        .audit_queries
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    assert!(q.contains("let itemName = \"db-password\";"));
    assert!(q.contains("let op = \"SecretGet\";"));
    assert!(q.contains("let who = \"alex@example.com\";"));
    assert!(q.contains("ago(7d)"));

    // A secret and a key may share a name. A certificate is all three kinds.
    // Without an item there is nothing to tell apart.
    let asked = |w: &support::World| {
        w.arm
            .state
            .audit_queries
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .clone()
    };
    for (query, kind) in [
        ("item=app-key&from=secret", "secrets"),
        ("item=app-key&from=key", "keys"),
        ("item=app-key&from=certificate", ""),
        ("item=app-key", ""),
        ("from=secret", ""),
        // The form sends back whose kind it was. Another item is of any kind.
        ("item=app-key&from=secret&of=App-Key", "secrets"),
        ("item=other-key&from=secret&of=app-key", ""),
    ] {
        w.page(&format!("/v/kv-test/audit?{query}")).await;
        let line = format!("let itemKind = \"{kind}\";\n");
        assert!(asked(&w).contains(&line), "{query}: {}", asked(&w));
    }
    // What Entra allows in a sign-in name.
    for (typed, literal) in [
        ("o%27brien%40example.com", "o'brien@example.com"),
        ("sam_other.org%23EXT%23%40", "sam_other.org#EXT#@"),
    ] {
        let (status, _) = w.page(&format!("/v/kv-test/audit?person={typed}")).await;
        assert_eq!(status, StatusCode::OK, "{typed}");
        assert!(
            asked(&w).contains(&format!("let who = \"{literal}\";")),
            "{typed}"
        );
    }

    let before = w.arm.state.audit_queries.lock().unwrap().len();
    for bad in [
        "/v/kv-test/audit?item=x%22%20%7C%20union%20*",
        "/v/kv-test/audit?person=a%22%3B%20AzureActivity",
        "/v/kv-test/audit?operation=SecretGet%20%7C%20take%201",
    ] {
        let (status, _) = w.page(bad).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }
    assert_eq!(
        w.arm.state.audit_queries.lock().unwrap().len(),
        before,
        "bad filters never reach Log Analytics"
    );
}

#[tokio::test]
async fn explains_missing_logging_and_permissions() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    let (_, html) = w.page("/v/kv-test/audit").await;
    assert!(
        html.contains("isn&#39;t sending its audit logs")
            || html.contains("isn't sending its audit logs")
    );
    assert!(html.contains("diagnostic setting"));

    *w.arm.state.diagnostics.lock().unwrap() = None;
    let (_, html) = w.page("/v/kv-test/audit").await;
    assert!(
        html.contains("can&#39;t see where this vault sends its logs")
            || html.contains("can't see where this vault sends its logs")
    );

    *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(false));
    *w.arm.state.audit_forbidden.lock().unwrap() = true;
    let (_, html) = w.page("/v/kv-test/audit").await;
    assert!(html.contains("Log Analytics Reader role"));
}

#[tokio::test]
async fn uses_azure_diagnostics_table_when_not_dedicated() {
    let w = support::world().await;
    setup(&w);
    *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(false));
    w.page("/v/kv-test/audit").await;
    let q = w.arm.state.audit_queries.lock().unwrap()[0].clone();
    assert!(q.contains("AzureDiagnostics") && q.contains("Category == 'AuditEvent'"));
}

#[tokio::test]
async fn item_history_and_csv_match() {
    let w = support::world().await;
    setup(&w);
    w.kv.state.put("db-password", "TOPSECRET");
    *w.arm.state.audit_rows.lock().unwrap() = vec![
        row(
            "2026-11-09T10:00:00Z",
            "alex@example.com",
            "SecretGet",
            "db-password",
            "OK",
        ),
        row(
            "2026-11-09T09:00:00Z",
            "=cmd|' /C calc'!A0",
            "SecretSet",
            "db-password",
            "OK",
        ),
    ];
    let (_, detail) = w.page("/v/kv-test/secrets/db-password").await;
    assert!(
        detail.contains("href=\"/v/kv-test/audit?item=db-password&amp;range=31d&amp;from=secret\"")
    );
    let (_, html) = w.page("/v/kv-test/audit?item=db-password&range=30d").await;
    assert!(html.contains("Who used <span class=\"item-name\">db-password</span>"));
    let q = w
        .arm
        .state
        .audit_queries
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    assert!(q.contains("let itemName = \"db-password\";"));

    let res = w
        .get("/v/kv-test/audit.csv?item=db-password&range=30d")
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(
        res.headers()
            .get("cache-control")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("no-store")
    );
    let csv = body_text(res).await;
    let lines: Vec<_> = csv.lines().collect();
    assert_eq!(
        lines.len(),
        4,
        "header, the two visible rows and the period"
    );
    assert_eq!(
        lines[1],
        "2026-11-09T10:00:00Z,alex@example.com,Viewed secret value,SecretGet,db-password,Allowed,OK,203.0.113.5"
    );
    assert!(
        lines[2].contains(",'=cmd|"),
        "formula guarded: {}",
        lines[2]
    );
    assert!(!csv.contains("TOPSECRET"));
}

#[tokio::test]
async fn item_history_links_back_to_the_item() {
    let w = support::world().await;
    setup(&w);
    let (_, html) = w
        .page("/v/kv-test/audit?item=db-password&range=30d&from=secret")
        .await;
    // The breadcrumb leads back to the item.
    assert!(html.contains("<li><a href=\"/v/kv-test/secrets/db-password\">db-password</a></li>"));
    let (_, html) = w
        .page("/v/kv-test/audit?item=db-password&range=30d&from=bogus")
        .await;
    assert!(!html.contains("href=\"/v/kv-test/secrets/db-password\""));
}

/// More events than one page has: each page leads to the ones before it, until
/// every one has been shown, though several happened in the same second.
#[tokio::test]
async fn every_event_can_be_reached() {
    let w = support::world().await;
    setup(&w);
    let base = keyring::dates::parse_iso_date("2026-11-09").unwrap();
    *w.arm.state.audit_rows.lock().unwrap() = (0..1200i64)
        .map(|n| {
            let time = keyring::dates::rfc3339(base + n / 3);
            let (item, who) = (format!("s{n}-x"), "alex@example.com");
            [time.as_str(), who, "SecretGet", &item, "OK", "203.0.113.7"].map(str::to_owned)
        })
        .collect();
    let mut url = "/v/kv-test/audit?range=30d&person=alex&until=2026-11-30".to_owned();
    let mut seen = std::collections::BTreeSet::new();
    let mut pages = 0;
    loop {
        let (status, html) = w.page(&url).await;
        assert_eq!(status, StatusCode::OK, "{url}");
        pages += 1;
        seen.extend((0..1200).filter(|n| html.contains(&format!(">s{n}-x<"))));
        assert_eq!(html.contains("Newest events</a>"), pages > 1, "{url}");
        // The file is of the same events as the page.
        let csv_url = html.split("/audit.csv?").nth(1).unwrap();
        let csv_url = csv_url.split('"').next().unwrap().replace("&#38;", "&");
        let csv = body_text(w.get(&format!("/v/kv-test/audit.csv?{csv_url}")).await).await;
        let first = html
            .split(">s")
            .nth(1)
            .unwrap()
            .split("-x<")
            .next()
            .unwrap();
        assert!(
            csv.lines().nth(1).unwrap().contains(&format!("s{first}-x")),
            "{csv}"
        );
        let Some(older) = html
            .split("\">Older events</a>")
            .next()
            .filter(|h| *h != html)
        else {
            break;
        };
        let older = older.rsplit("href=\"").next().unwrap();
        url = older.replace("&#38;", "&");
        assert!(
            url.contains("person=alex") && url.contains("until=2026-11-30"),
            "{url}"
        );
    }
    assert_eq!((pages, seen.len()), (3, 1200));
}

/// A month that has gone by can be asked for, and the file says what it is of.
#[tokio::test]
async fn an_earlier_month_can_be_asked_for() {
    let w = support::world().await;
    setup(&w);
    let asked = |from: &str| {
        let all = w.arm.state.audit_queries.lock().unwrap().clone();
        assert!(all.iter().all(|q| q.contains(from)), "{from}: {all:#?}");
        w.arm.state.audit_queries.lock().unwrap().clear();
        !all.is_empty()
    };
    let csv = "/v/kv-test/audit.csv?item=db&range=30d&until=2026-11-30";
    let text = body_text(w.get(csv).await).await;
    assert!(
        text.contains("PERIOD,\"Key Vault's log of kv-test from 31 Oct 2026, 00:00 UTC to 1 Dec 2026, 00:00 UTC, item db\""),
        "{text}"
    );
    assert!(asked(
        "| where TimeGenerated >= datetime(2026-12-01T00:00:00Z) - 31d\n"
    ));
    // With nothing in it at all, the file says that too, and not only when.
    assert!(
        text.contains("NO EVENTS,\"The log has no event of any kind"),
        "{text}"
    );
    let (_, html) = w.page("/v/kv-test/audit?range=30d&until=2026-11-30").await;
    assert!(html.contains("The log has no event of any kind"), "{html}");
    w.arm.state.audit_queries.lock().unwrap().clear();
    // One day of then may be in the table from before a change of setting.
    w.page("/v/kv-test/audit?range=24h&until=2026-11-30").await;
    let tables = w.arm.state.audit_queries.lock().unwrap().clone();
    assert_eq!(tables.len(), 2, "{tables:#?}");
    w.arm.state.audit_queries.lock().unwrap().clear();
    w.page("/v/kv-test/audit?range=24h").await;
    assert_eq!(w.arm.state.audit_queries.lock().unwrap().len(), 1);
    w.arm.state.audit_queries.lock().unwrap().clear();
    // Up to a day that isn't over yet is up to now.
    w.page("/v/kv-test/audit?range=30d&until=2199-01-01").await;
    assert!(asked("| where TimeGenerated >= ago(31d)\n"));
    let (status, html) = w.page("/v/kv-test/audit?until=2026-13-01").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains("id=\"until-error\""), "{html}");
    assert!(!asked(""));
    // The two logs keep the filters that both have.
    let (_, html) = w
        .page("/v/kv-test/audit?item=db&range=7d&until=2026-11-30")
        .await;
    // Without Keyring's own table there is no other log to go to.
    assert!(!html.contains("audit/keyring"), "{html}");
}

/// A table on another plan isn't an Azure error that goes away.
#[tokio::test]
async fn a_table_on_the_basic_plan_is_said_to_be() {
    let w = support::world().await;
    setup(&w);
    w.kv.state.put("db-password", "x");
    *w.arm.state.audit_other_plan.lock().unwrap() = Some("");
    let (status, html) = w.page("/v/kv-test/audit").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("Its plan in Log Analytics is Basic or Auxiliary"),
        "{html}"
    );
    let (_, html) = w.page("/audit?report=reads").await;
    assert!(html.contains("on the Basic or Auxiliary plan"), "{html}");
    let (_, html) = w.page("/v/kv-test/secrets/db-password").await;
    assert!(html.contains("on the Basic or Auxiliary plan"), "{html}");
    assert!(!html.contains("Refresh the page to try again"), "{html}");
}

fn two_workspaces() -> serde_json::Value {
    let ws = |n: &str| {
        serde_json::json!({"properties": {
            "workspaceId": format!("/subscriptions/sub-a/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/{n}"),
            "logAnalyticsDestinationType": "Dedicated",
            "logs": [{"categoryGroup": "audit", "enabled": true}]
        }})
    };
    serde_json::json!({"value": [ws("logs-a"), ws("logs-b")]})
}

#[tokio::test]
async fn workspaces_that_cannot_be_read_are_reported() {
    let w = support::world().await;
    setup(&w);
    *w.arm.state.diagnostics.lock().unwrap() = Some(two_workspaces());
    *w.arm.state.audit_rows.lock().unwrap() = vec![row(
        "2026-11-09T10:00:00Z",
        "alex@example.com",
        "SecretGet",
        "db-password",
        "OK",
    )];
    // One of two workspaces refuses: the other's events still show, with a notice.
    *w.arm.state.audit_fail_workspace.lock().unwrap() = vec![("/workspaces/logs-b".into(), 403)];
    let (status, html) = w.page("/v/kv-test/audit").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Viewed secret value"));
    assert!(
        html.contains("1 of 2 Log Analytics workspaces this vault logs to couldn&#39;t be read"),
        "{html}"
    );
    let csv = body_text(w.get("/v/kv-test/audit.csv").await).await;
    let lines: Vec<_> = csv.lines().collect();
    assert_eq!(lines.len(), 4, "{csv}");
    assert!(
        lines[2].starts_with("NOT READ,\"1 of 2 Log Analytics workspaces"),
        "{}",
        lines[2]
    );

    // A server error on one no longer fails the page.
    *w.arm.state.audit_fail_workspace.lock().unwrap() = vec![("/workspaces/logs-b".into(), 503)];
    let (status, html) = w.page("/v/kv-test/audit").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Viewed secret value"));
    assert!(html.contains("returned an error"));

    // One that was deleted won't be back in a minute.
    *w.arm.state.audit_fail_workspace.lock().unwrap() = vec![("/workspaces/logs-b".into(), 404)];
    let (status, html) = w.page("/v/kv-test/audit").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("It may have been deleted"), "{html}");
    assert!(!html.contains("Try again in a minute"), "{html}");

    // With no other, the page says what is missing, and not the vault.
    *w.arm.state.audit_fail_workspace.lock().unwrap() = vec![
        ("/workspaces/logs-a".into(), 404),
        ("/workspaces/logs-b".into(), 404),
    ];
    let (_, html) = w.page("/v/kv-test/audit").await;
    assert!(html.contains("workspace that wasn't found"), "{html}");
    let res = w.get("/v/kv-test/audit.csv").await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    // One gone and one that a role would open: the role is what to ask for,
    // whichever answers first.
    for (a, b) in [(404, 403), (403, 404)] {
        *w.arm.state.audit_fail_workspace.lock().unwrap() = vec![
            ("/workspaces/logs-a".into(), a),
            ("/workspaces/logs-b".into(), b),
        ];
        let (_, html) = w.page("/v/kv-test/audit").await;
        assert!(html.contains("Log Analytics Reader"), "{a}, {b}: {html}");
        let res = w.get("/v/kv-test/audit.csv").await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{a}, {b}");
    }
    // One gone and one that is down: that one may be back in a minute.
    for (a, b) in [(404, 503), (503, 404)] {
        *w.arm.state.audit_fail_workspace.lock().unwrap() = vec![
            ("/workspaces/logs-a".into(), a),
            ("/workspaces/logs-b".into(), b),
        ];
        let (status, html) = w.page("/v/kv-test/audit").await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{a}, {b}: {html}");
    }

    // Every workspace failing is still an error page.
    *w.arm.state.audit_fail_workspace.lock().unwrap() = vec![
        ("/workspaces/logs-a".into(), 503),
        ("/workspaces/logs-b".into(), 503),
    ];
    let (status, _) = w.page("/v/kv-test/audit").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn csv_without_logs_is_not_an_empty_success() {
    let w = support::world().await;
    setup(&w);
    *w.arm.state.diagnostics.lock().unwrap() = Some(serde_json::json!({"value": []}));
    let res = w.get("/v/kv-test/audit.csv").await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let html = body_text(res).await;
    assert!(html.contains("sending its audit logs"));

    *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(true));
    *w.arm.state.audit_forbidden.lock().unwrap() = true;
    let res = w.get("/v/kv-test/audit.csv").await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(body_text(res).await.contains("Log Analytics Reader role"));
}

#[tokio::test]
async fn empty_result_reads_unknown_not_refused() {
    let w = support::world().await;
    setup(&w);
    *w.arm.state.audit_rows.lock().unwrap() = vec![row(
        "2026-11-09T10:00:00Z",
        "alex@example.com",
        "SecretGet",
        "db-password",
        "",
    )];
    let (_, html) = w.page("/v/kv-test/audit").await;
    assert!(!html.contains("Refused ()"));
    assert!(html.contains("<span class=\"muted\">Unknown</span>"));
}

#[tokio::test]
async fn filter_form_keeps_the_way_back() {
    let w = support::world().await;
    setup(&w);
    let (_, html) = w
        .page("/v/kv-test/audit?item=db-password&range=30d&from=secret")
        .await;
    assert!(html.contains("<input type=\"hidden\" name=\"from\" value=\"secret\">"));
    let (_, html) = w.page("/v/kv-test/audit").await;
    assert!(!html.contains("name=\"from\""));
}

/// The session keeps one vault's ARM ID. Opening another vault's audit page
/// must look up that vault, not reuse the first one's.
#[tokio::test]
async fn each_vaults_audit_page_reads_its_own_settings() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![
        support::vault_row("kv-a", "sub-a", true),
        support::vault_row("kv-b", "sub-a", true),
    ];
    *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(true));
    let (status, _) = w.page("/v/kv-a/audit").await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = w.page("/v/kv-b/audit").await;
    assert_eq!(status, StatusCode::OK);
    let paths = w.arm.state.diagnostics_paths.lock().unwrap().clone();
    assert_eq!(paths.len(), 2, "{paths:?}");
    assert!(paths[0].contains("/vaults/kv-a/"), "{paths:?}");
    assert!(paths[1].contains("/vaults/kv-b/"), "{paths:?}");
    let queries = w.arm.state.audit_queries.lock().unwrap().clone();
    assert!(
        queries[0].contains("let vaultName = \"kv-a\";"),
        "{queries:?}"
    );
    assert!(
        queries[1].contains("let vaultName = \"kv-b\";"),
        "{queries:?}"
    );
    // Going back to the first reads its settings again, not the second's.
    let (status, _) = w.page("/v/kv-a/audit").await;
    assert_eq!(status, StatusCode::OK);
    let paths = w.arm.state.diagnostics_paths.lock().unwrap().clone();
    assert!(paths[2].contains("/vaults/kv-a/"), "{paths:?}");
}

/// Key Vault's log rows for a certificate create, as each table holds them
/// (shape from a real tenant, identifiers replaced): ResultType Success,
/// ResultSignature Accepted, HTTP 202.
const AZKV_ACCEPTED: &str = include_str!("../fixtures/audit/azkv-certificate-create-accepted.json");
const DIAG_ACCEPTED: &str =
    include_str!("../fixtures/audit/azurediagnostics-certificate-create-accepted.json");

/// A copy of a fixture with another status, signature and result type.
fn variant(
    fixture: &str,
    status: Option<u16>,
    signature: &str,
    result_type: &str,
) -> serde_json::Value {
    let mut r: serde_json::Value = serde_json::from_str(fixture).unwrap();
    let column = if r["Type"] == "AZKVAuditLogs" {
        "HttpStatusCode"
    } else {
        "httpStatusCode_d"
    };
    match status {
        Some(s) => r[column] = serde_json::json!(s),
        None => {
            r.as_object_mut().unwrap().remove(column);
        }
    }
    r["ResultSignature"] = serde_json::json!(signature);
    r["ResultType"] = serde_json::json!(result_type);
    r
}

#[tokio::test]
async fn a_queued_certificate_create_is_accepted_not_refused() {
    for dedicated in [true, false] {
        let w = support::world().await;
        *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
        *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(dedicated));
        *w.arm.state.audit_raw.lock().unwrap() = vec![
            serde_json::from_str(AZKV_ACCEPTED).unwrap(),
            serde_json::from_str(DIAG_ACCEPTED).unwrap(),
        ];
        let (status, html) = w.page("/v/kv-test/audit").await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("Created certificate"), "{dedicated}: {html}");
        assert!(html.contains("web-tls"));
        assert!(
            html.contains("<span class=\"result-ok\">Accepted</span> <span class=\"muted small\">(202 Accepted)</span>"),
            "{dedicated}: {html}"
        );
        assert!(!html.contains("Refused"), "{dedicated}");
        assert_eq!(
            html.matches("<span class=\"result-ok\">Accepted</span>")
                .count(),
            1,
            "one row: only the vault's own table is read"
        );

        let csv = body_text(w.get("/v/kv-test/audit.csv").await).await;
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(
            lines[0],
            "Time (UTC),Who,Action,Operation,Item,Outcome,Result,Client IP"
        );
        assert_eq!(
            lines[1],
            "2026-11-17T03:12:45.1234567Z,alex@example.com,Created certificate,CertificateCreate,web-tls,Accepted,202 Accepted,203.0.113.5",
            "{dedicated}"
        );
        // The fixtures carry no tenant identifiers.
        assert!(!csv.contains("00000000-0000"));
    }
}

#[tokio::test]
async fn every_outcome_reads_the_same_on_the_page_and_in_the_csv() {
    let cases: &[(Option<u16>, &str, &str, &str, &str)] = &[
        (
            Some(200),
            "OK",
            "Success",
            "Allowed",
            "<span class=\"result-ok\">Allowed</span>",
        ),
        (
            Some(201),
            "Created",
            "Success",
            "Allowed",
            "<span class=\"result-ok\">Allowed</span>",
        ),
        (
            Some(202),
            "Accepted",
            "Success",
            "Accepted",
            "<span class=\"result-ok\">Accepted</span>",
        ),
        (
            Some(204),
            "NoContent",
            "Success",
            "Allowed",
            "<span class=\"result-ok\">Allowed</span>",
        ),
        (
            Some(401),
            "Unauthorized",
            "Failure",
            "Refused",
            "<span class=\"badge badge-error\">Refused (401 Unauthorized)</span>",
        ),
        (
            Some(403),
            "Forbidden",
            "Failure",
            "Refused",
            "<span class=\"badge badge-error\">Refused (403 Forbidden)</span>",
        ),
        (
            Some(429),
            "TooManyRequests",
            "Failure",
            "Failed",
            "<span class=\"badge badge-muted\">Failed (429 TooManyRequests)</span>",
        ),
        (
            Some(500),
            "InternalServerError",
            "Failure",
            "Failed",
            "<span class=\"badge badge-muted\">Failed (500 InternalServerError)</span>",
        ),
        // Conflicting: the numeric status wins.
        (
            Some(403),
            "OK",
            "Success",
            "Refused",
            "<span class=\"badge badge-error\">Refused (403 OK)</span>",
        ),
        // No status: the text decides, and unknown text stays unknown.
        (
            None,
            "Accepted",
            "Success",
            "Accepted",
            "<span class=\"result-ok\">Accepted</span>",
        ),
        (
            None,
            "",
            "Success",
            "Allowed",
            "<span class=\"result-ok\">Allowed</span>",
        ),
        (
            None,
            "SomethingNew",
            "",
            "Unknown",
            "<span class=\"muted\">Unknown</span> <span class=\"muted small\">(SomethingNew)</span>",
        ),
        (
            None,
            "",
            "",
            "Unknown",
            "<span class=\"muted\">Unknown</span>",
        ),
    ];
    for dedicated in [true, false] {
        let fixture = if dedicated {
            AZKV_ACCEPTED
        } else {
            DIAG_ACCEPTED
        };
        for (status, sig, rt, word, cell) in cases {
            let w = support::world().await;
            *w.arm.state.vaults.lock().unwrap() =
                vec![support::vault_row("kv-test", "sub-a", true)];
            *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(dedicated));
            *w.arm.state.audit_raw.lock().unwrap() = vec![variant(fixture, *status, sig, rt)];
            let (_, html) = w.page("/v/kv-test/audit").await;
            let what = format!("{dedicated} {status:?} {sig} {rt}");
            assert!(html.contains(cell), "{what}: {html}");
            if *word != "Refused" {
                assert!(!html.contains("Refused ("), "{what}");
            }
            let csv = body_text(w.get("/v/kv-test/audit.csv").await).await;
            let row = csv.lines().nth(1).unwrap();
            assert!(row.contains(&format!(",web-tls,{word},")), "{what}: {row}");
        }
    }
}

#[tokio::test]
async fn partial_success_keeps_events_and_marks_page_and_export() {
    let w = support::world().await;
    setup(&w);
    *w.arm.state.audit_partial.lock().unwrap() = true;
    *w.arm.state.audit_rows.lock().unwrap() = vec![row(
        "2026-11-09T10:00:00Z",
        "alex",
        "SecretGet",
        "visible-item",
        "OK",
    )];
    for path in ["/v/kv-test/audit", "/v/kv-test/audit.csv"] {
        let (status, body) = w.page(path).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            body.contains("visible-item") && body.contains("partial results"),
            "{body}"
        );
    }
}

#[tokio::test]
async fn mixed_partial_and_unread_workspaces_have_separate_export_rows() {
    let w = support::world().await;
    setup(&w);
    *w.arm.state.diagnostics.lock().unwrap() = Some(two_workspaces());
    *w.arm.state.audit_partial.lock().unwrap() = true;
    *w.arm.state.audit_fail_workspace.lock().unwrap() = vec![("/workspaces/logs-b".into(), 403)];
    let (status, html) = w.page("/v/kv-test/audit").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("1 of 2") && html.contains("partial results") && html.contains("logs-b"));
    assert!(html.contains("available results contain no matching events"));
    let csv = body_text(w.get("/v/kv-test/audit.csv").await).await;
    assert!(csv.lines().any(|l| l.starts_with("NOT READ,")
        && l.contains("1 of 2")
        && l.contains("logs-b")
        && !l.contains("logs-a")));
    assert!(
        csv.lines()
            .any(|l| l.starts_with("PARTIAL,") && l.contains("logs-a") && !l.contains("logs-b"))
    );
}

/// An event as each table keeps it.
fn raw(table: &str, days_ago: i64, who: &str) -> serde_json::Value {
    let time = support::RawEvent::days_ago(days_ago);
    let uri = "https://kv-test.vault.azure.net/secrets/db-password?api-version=7.6";
    let upn = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn";
    if table == "AZKVAuditLogs" {
        serde_json::json!({"Type": table, "TimeGenerated": time, "OperationName": "SecretGet",
            "RequestUri": uri, "Identity": {"claim": {upn: who}}, "HttpStatusCode": 200,
            "ResultSignature": "OK", "ResultType": "Success", "CallerIpAddress": "203.0.113.5"})
    } else {
        serde_json::json!({"Type": table, "TimeGenerated": time, "OperationName": "SecretGet",
            "requestUri_s": uri, "httpStatusCode_d": 200.0,
            "identity_claim_http_schemas_xmlsoap_org_ws_2005_05_identity_claims_upn_s": who,
            "ResultSignature": "OK", "ResultType": "Success", "CallerIPAddress": "203.0.113.5"})
    }
}

/// A workspace with nothing in it yet answers 204, with no body.
#[tokio::test]
async fn an_empty_workspace_is_an_empty_log() {
    use support::fault::{Broken, Fault};
    let w = support::world().await;
    setup(&w);
    w.kv.state.put("db-password", "x");
    *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(true));
    *w.arm.state.fault.lock().unwrap() = Some(Fault::at("/query", Broken::NoContent));
    let (status, html) = w.page("/v/kv-test/audit?range=30d").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("The log has no event of any kind from this vault"),
        "{html}"
    );
    assert!(!html.contains("understand"), "{html}");
    let (_, html) = w.page("/v/kv-test/secrets/db-password").await;
    assert!(
        html.contains("No audit events from this vault have arrived"),
        "{html}"
    );
}

/// Reading the vault itself goes through Azure Resource Manager, and its
/// address starts with the subscription. That isn't an item.
#[tokio::test]
async fn a_request_for_the_vault_itself_names_no_item() {
    for dedicated in [true, false] {
        let w = support::world().await;
        setup(&w);
        *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(dedicated));
        let table = if dedicated {
            "AZKVAuditLogs"
        } else {
            "AzureDiagnostics"
        };
        let mut vault = raw(table, 1, "sam@example.com");
        let uri = "https://management.azure.com/subscriptions/aaaa0a0a-bb1b-cc2c-dd3d-eeeeee4e4e4e/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv-test?api-version=2015-06-01";
        for column in ["RequestUri", "requestUri_s"] {
            if vault.get(column).is_some() {
                vault[column] = serde_json::json!(uri);
            }
        }
        vault["OperationName"] = serde_json::json!("VaultGet");
        *w.arm.state.audit_raw.lock().unwrap() = vec![vault, raw(table, 1, "kim@example.com")];
        let (_, html) = w.page("/v/kv-test/audit?range=30d").await;
        assert!(html.contains("sam@example.com"), "{html}");
        assert!(!html.contains("aaaa0a0a"), "{html}");
        let q = w
            .arm
            .state
            .audit_queries
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .clone();
        assert!(
            q.contains("(?:deleted)?(?:secrets|keys|certificates)/([^/]+)"),
            "{q}"
        );
    }
}

/// Changing the diagnostic setting's table leaves the events from before in
/// the other. They are on the page, and one in both is there once.
#[tokio::test]
async fn events_from_before_a_change_of_table_are_listed() {
    for (dedicated, new, old) in [
        (true, "AZKVAuditLogs", "AzureDiagnostics"),
        (false, "AzureDiagnostics", "AZKVAuditLogs"),
    ] {
        let w = support::world().await;
        setup(&w);
        *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(dedicated));
        *w.arm.state.audit_raw.lock().unwrap() = vec![
            raw(old, 30, "sam@example.com"),
            raw(old, 5, "alex@example.com"),
            raw(new, 5, "alex@example.com"),
            raw(new, 1, "kim@example.com"),
        ];
        let (status, html) = w.page("/v/kv-test/audit?range=30d").await;
        assert_eq!(status, StatusCode::OK);
        for who in ["sam@example.com", "alex@example.com", "kim@example.com"] {
            assert_eq!(
                html.matches(&format!(">{who}<")).count(),
                1,
                "{who}: {html}"
            );
        }
        assert!(html.contains("<strong>3 events</strong>"));
        assert!(!html.contains("The first event from this vault"));
        // The last day is all in the table the setting names.
        let before = w.arm.state.audit_queries.lock().unwrap().len();
        let _ = w.page("/v/kv-test/audit?range=24h").await;
        assert_eq!(w.arm.state.audit_queries.lock().unwrap().len(), before + 1);
    }
}

/// The setting was changed to a table that this API can't read. What the other
/// has from before is shown, and isn't taken for the whole of it.
#[tokio::test]
async fn a_new_table_on_the_basic_plan_leaves_part_of_the_log() {
    let w = support::world().await;
    setup(&w);
    let (new, old) = ("AZKVAuditLogs", "AzureDiagnostics");
    *w.arm.state.audit_raw.lock().unwrap() = vec![
        raw(old, 5, "sam@example.com"),
        raw(new, 1, "kim@example.com"),
    ];
    *w.arm.state.audit_other_plan.lock().unwrap() = Some(new);
    let part = "Some events may be missing";
    let (status, html) = w.page("/v/kv-test/audit?range=30d").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains(">sam@example.com<"), "{html}");
    assert!(!html.contains(">kim@example.com<"), "{html}");
    assert!(html.contains(part), "{html}");
    let csv = body_text(w.get("/v/kv-test/audit.csv?range=30d").await).await;
    assert!(
        csv.contains("sam@example.com") && csv.contains(part),
        "{csv}"
    );
}

#[tokio::test]
async fn a_log_that_starts_inside_the_range_says_since_when() {
    let w = support::world().await;
    setup(&w);
    *w.arm.state.audit_raw.lock().unwrap() = vec![raw("AZKVAuditLogs", 5, "alex@example.com")];
    let day = keyring::dates::format_date(support::now_unix() - 5 * 86_400);
    let why = format!(
        "The first event from this vault in this time is from {day}. Either nothing used it before then, or its log starts there."
    );
    let (_, html) = w.page("/v/kv-test/audit?range=30d").await;
    assert!(html.contains(&why), "{html}");
    let csv = body_text(w.get("/v/kv-test/audit.csv?range=30d").await).await;
    assert!(
        csv.contains(&format!("\r\nFIRST EVENT,\"{why}\",")),
        "{csv}"
    );
    let (_, html) = w.page("/v/kv-test/audit?range=24h").await;
    assert!(!html.contains("The first event from this vault"));
}

/// What a page says of a log depends on what was read, and of when it is.
#[tokio::test]
async fn notes_on_a_log_say_only_what_is_known() {
    let w = support::world().await;
    setup(&w);
    let silent = "The log has no event of any kind";
    let late = "its newest events haven&#39;t arrived yet";
    // Nothing at all, up to now and up to a day that has gone by.
    let (_, html) = w.page("/v/kv-test/audit?range=30d").await;
    assert!(html.contains(silent) && html.contains(late), "{html}");
    let (_, html) = w.page("/v/kv-test/audit?range=30d&until=2026-11-30").await;
    assert!(html.contains(silent) && !html.contains(late), "{html}");
    let csv = "/v/kv-test/audit.csv?range=30d";
    for (until, up_to_now) in [("", true), ("&until=2026-11-30", false)] {
        let text = body_text(w.get(&format!("{csv}{until}")).await).await;
        assert!(text.contains("\r\nNO EVENTS,"), "{text}");
        assert_eq!(
            text.contains("newest events haven't arrived"),
            up_to_now,
            "{text}"
        );
    }
    *w.arm.state.audit_raw.lock().unwrap() = vec![raw("AZKVAuditLogs", 5, "alex@example.com")];
    // Read in part, its first event is only the first that was read.
    let first = "The first event from this vault that Keyring could read in this time";
    let (_, html) = w.page("/v/kv-test/audit?range=30d").await;
    assert!(!html.contains(first), "{html}");
    *w.arm.state.audit_partial.lock().unwrap() = true;
    let (_, html) = w.page("/v/kv-test/audit?range=30d").await;
    assert!(html.contains(first), "{html}");
}

/// A file with as many events as it takes says how far back it goes.
#[tokio::test]
async fn a_file_with_every_event_it_takes_says_how_far_back_it_goes() {
    let w = support::world().await;
    setup(&w);
    let at = |n: i64| support::rfc3339_utc(support::now_unix() - 3_600 - n * 60);
    let times: Vec<_> = (0..520).map(at).collect();
    let row = |t: &String| {
        [
            t,
            "alex@example.com",
            "SecretGet",
            "db",
            "OK",
            "203.0.113.5",
        ]
        .map(str::to_owned)
    };
    *w.arm.state.audit_rows.lock().unwrap() = times.iter().map(row).collect();
    let csv = body_text(w.get("/v/kv-test/audit.csv?range=7d").await).await;
    let last = csv
        .lines()
        .rfind(|l| l.contains("alex@example.com"))
        .unwrap();
    let (day, time) = last.split_once(',').unwrap().0.split_once('T').unwrap();
    let back = format!("back to {day} {} UTC.", time.trim_end_matches('Z'));
    assert!(csv.contains(&back), "{back}: {csv}");
    assert!(csv.lines().any(|l| l.starts_with("CUT OFF,")));
    assert!(!csv.lines().any(|l| l.starts_with("NOT READ,")));
}

/// Until the first event arrives there is no table to read, and that isn't an
/// error: the setting may be minutes old.
#[tokio::test]
async fn a_table_that_isnt_there_yet_is_an_empty_log() {
    let w = support::world().await;
    setup(&w);
    *w.arm.state.audit_fail_workspace.lock().unwrap() = vec![("/workspaces/logs".into(), 400)];
    let (status, html) = w.page("/v/kv-test/audit").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("New events can take a few minutes to arrive."));
    assert!(!html.contains("notice-warn"), "{html}");
    // Among many vaults it says which one has nothing to show yet.
    let why = "No Key Vault event has reached it yet. New ones can take a few minutes to arrive";
    let (status, html) = w.page("/audit?report=reads").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains(&format!(
        "(for <span class=\"item-name\">kv-test</span>): {why}."
    )));
    let csv = body_text(w.get("/audit.csv?report=reads").await).await;
    assert!(
        csv.contains(&format!("kv-test,NOT READ,Workspace logs: {why}")),
        "{csv}"
    );
}

/// The setting names a table with nothing in it, and the other couldn't be
/// read: that is not an empty log.
#[tokio::test]
async fn an_empty_table_doesnt_speak_for_one_not_read() {
    let w = support::world().await;
    setup(&w);
    w.kv.state.put("db-password", "v");
    *w.arm.state.audit_raw.lock().unwrap() = vec![raw("AzureDiagnostics", 5, "sam@example.com")];
    *w.arm.state.audit_fail_table.lock().unwrap() = Some(("AzureDiagnostics", 500));
    let (status, html) = w.page("/v/kv-test/audit?range=30d").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(!html.contains("No events match"));
    let (_, html) = w.page("/v/kv-test/secrets/db-password").await;
    assert!(
        html.contains("so Keyring can&#39;t tell who used this")
            || html.contains("so Keyring can't tell who used this"),
        "{html}"
    );
    let (_, html) = w.page("/v/kv-test/access/review").await;
    assert!(!html.contains(">None found<"), "{html}");
}

/// A vault whose new table isn't there yet has its events in the other one.
#[tokio::test]
async fn a_report_reads_the_other_table_when_the_new_one_isnt_there() {
    let w = support::world().await;
    setup(&w);
    *w.arm.state.workspace_events.lock().unwrap() = vec![(
        "/workspaces/logs".into(),
        vec![
            support::RawEvent::new(
                "kv-test",
                &support::RawEvent::days_ago(2),
                "sam@example.com",
                "SecretGet",
                "db-password",
                200,
            )
            .in_table("AzureDiagnostics"),
        ],
    )];
    *w.arm.state.audit_fail_table.lock().unwrap() = Some(("AZKVAuditLogs", 400));
    let (_, html) = w.page("/audit?report=reads").await;
    assert!(
        html.contains("sam@example.com") && html.contains("1 vault in scope, 1 complete"),
        "{html}"
    );
}

#[tokio::test]
async fn busy_second_vault_log() {
    let w = support::world().await;
    setup(&w);
    let path = "/v/kv-test/audit";
    for n in [500, 501] {
        let mut events = vec![
            row(
                "2026-11-09T11:00:00.001Z",
                "alex",
                "SecretGet",
                "same",
                "OK"
            );
            n
        ];
        events[0][0] = "2026-11-09T11:00:00.999Z".into();
        events.push(row(
            "2026-11-09T10:59:59Z",
            "alex",
            "SecretGet",
            "earlier",
            "OK",
        ));
        *w.arm.state.audit_rows.lock().unwrap() = events;
        let (_, html) = w.page(path).await;
        let csv = body_text(w.get(&format!("{path}.csv")).await).await;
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
        assert!(next.contains(">earlier<"));
        assert!(!next.contains(">same<"));
    }
}

#[tokio::test]
async fn incomplete_log_does_not_imply_silent_vault() {
    use support::fault::{Broken, Fault};
    let w = support::world().await;
    setup(&w);
    // Drop the tables field following the mock's null error.
    *w.arm.state.fault.lock().unwrap() = Some(Fault::at("/query", Broken::Odd(1)));
    let (_, html) = w.page("/v/kv-test/audit").await;
    assert!(html.contains("Azure returned partial results"));
    assert!(html.contains("The available results contain no matching events."));
    let csv = body_text(w.get("/v/kv-test/audit.csv").await).await;
    assert!(csv.contains("PARTIAL,"));
    assert!(!csv.contains("NO EVENTS,"));
}

/// Each query has one caller row and one vault summary. Replace just the
/// count with null and check the same caller survives all the way to export.
#[tokio::test]
async fn malformed_counts_keep_the_caller_on_pages_and_in_files() {
    use support::{
        RawEvent,
        fault::{Broken, Fault},
    };
    let w = support::world().await;
    setup(&w);
    w.kv.state.put("db", "x");
    let event = |status| {
        RawEvent::new(
            "kv-test",
            &RawEvent::days_ago(1),
            "sam@example.com",
            "SecretGet",
            "db",
            status,
        )
    };
    *w.arm.state.workspace_events.lock().unwrap() = vec![(
        "/workspaces/logs".into(),
        vec![RawEvent::long_ago("kv-test"), event(200), event(403)],
    )];
    let null_count = |columns: u64, count_index: u64| {
        // Fault::odd enumerates every JSON pointer, then repeats with null.
        // Header through "rows", then two arrays of this width.
        let header = 5 + 2 * columns;
        let pointers = header + 2 * (columns + 1);
        let pick = pointers + header + 1 + count_index;
        *w.arm.state.fault.lock().unwrap() = Some(Fault::at("/query", Broken::Odd(pick)));
    };
    null_count(11, 3); // Reads
    let (_, html) = w.page("/v/kv-test/secrets/db").await;
    assert!(html.contains("sam@example.com") && html.contains("<td>Not known</td>"));
    assert!(html.contains("0 complete, 1 partial, 0 not read"));

    null_count(12, 5); // Uses
    for path in ["/v/kv-test/access/review", "/v/kv-test/access/review.csv"] {
        let (_, body) = w.page(path).await;
        assert!(
            body.contains("sam@example.com") && body.contains("use count not known"),
            "{path}"
        );
        assert!(body.contains("0 complete, 1 partial, 0 not read"));
    }

    null_count(7, 2); // Refused
    let (_, html) = w.page("/audit?report=refused").await;
    assert!(html.contains("sam@example.com") && html.contains(">Not known</span>"));
    let csv = body_text(w.get("/audit.csv?report=refused").await).await;
    assert!(csv.contains("kv-test,sam@example.com,Not known,"), "{csv}");
    assert!(csv.contains("kv-test,PARTIAL,"));
}
