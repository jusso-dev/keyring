//! Defender alerts page and its CSV, and the Defender pieces of Home, against
//! mock Resource Graph rows shaped like Defender for Cloud's
//! `securityresources` table.

use crate::support;

use axum::http::StatusCode;
use serde_json::json;
use support::body_text;

fn seed(w: &support::World) {
    *w.arm.state.vaults.lock().unwrap() = vec![
        support::vault_row("kv-prod", "sub-a", true),
        support::vault_row("kv-dev", "sub-b", true),
        support::vault_row("kv-lab", "sub-c", true),
    ];
    // Azure doesn't name the third.
    *w.arm.state.subscriptions.lock().unwrap() = vec![
        json!({"id": "/subscriptions/sub-a", "subscriptionId": "sub-a", "name": "Prod"}),
        json!({"id": "/subscriptions/sub-b", "subscriptionId": "sub-b", "name": "Dev"}),
    ];
    *w.arm.state.defender_plans.lock().unwrap() = vec![
        support::defender_plan("sub-a", "Standard"),
        support::defender_plan("sub-b", "Free"),
        support::defender_plan("sub-c", "Standard"),
    ];
    let mut evil = support::defender_alert("kv-prod", "sub-a", "Medium", "Active");
    evil["displayName"] = json!("<img src=x onerror=alert(1)> from 203.0.113.9");
    evil["compromisedEntity"] = json!("=HYPERLINK(\"http://evil\")");
    evil["alertUri"] = json!("javascript:alert(1)");
    evil["resourceIdentifiers"] = json!([]);
    *w.arm.state.defender_alerts.lock().unwrap() = vec![
        support::defender_alert("kv-prod", "sub-a", "High", "Active"),
        support::defender_alert("kv-prod", "sub-a", "Low", "Dismissed"),
        evil,
    ];
}

/// Defender can have more alerts than one page of Azure's answer. The page
/// and the file each say that some were left out.
#[tokio::test]
async fn more_alerts_than_are_read_are_said_to_be_missing() {
    let w = support::world().await;
    seed(&w);
    let alert = |status| support::defender_alert("kv-prod", "sub-a", "High", status);
    let most = keyring::defender::MAX_ALERTS;
    let mut all = vec![alert("Dismissed"); most];
    all[0] = alert("Active");
    *w.arm.state.defender_alerts.lock().unwrap() = all;
    let (_, html) = w.page("/defender").await;
    let says = format!("Only the first {most} alerts were read, open ones first");
    assert!(!html.contains(&says));
    let csv = body_text(w.get("/defender.csv").await).await;
    assert!(!csv.contains(",,CUT OFF,"));
    let csv = body_text(w.get("/defender.csv?status=all").await).await;
    assert!(csv.contains(",,CUT OFF,") && csv.contains(&says));
    let (_, html) = w.page("/defender?status=all&severity=low").await;
    assert!(html.contains("No matches among the alerts read."));
    assert!(html.contains("More closed alerts may match."));
    assert!(!html.contains("No alerts match."));
    let csv = body_text(w.get("/defender.csv?status=all&severity=low").await).await;
    assert!(csv.contains("More closed alerts may match."));
    // Open ones to the last: there may be more of those, so none are counted.
    *w.arm.state.defender_alerts.lock().unwrap() = vec![alert("Active"); most];
    let (_, html) = w.page("/defender").await;
    let says = format!("There are at least {most} open alerts");
    assert!(html.contains(&says) && !html.contains(&format!("{most} high")));
    let csv = body_text(w.get("/defender.csv").await).await;
    assert!(csv.contains(",,CUT OFF,") && csv.contains(&says));
}

#[tokio::test]
async fn invisible_vault_filter_keeps_history_and_a_coverage_note() {
    let w = support::world().await;
    seed(&w);
    // All current vaults have coverage, so no other note masks a header-only export.
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-prod", "sub-a", true)];
    let path = "/defender.csv?vault=kv-gone&status=all";
    let note = ",,NOT READ,Vault filter kv-gone is not in the list of vaults you can see";
    let csv = body_text(w.get(path).await).await;
    assert_eq!(csv.lines().count(), 2);
    assert!(csv.contains(note), "{csv}");
    w.arm
        .state
        .defender_alerts
        .lock()
        .unwrap()
        .push(support::defender_alert(
            "kv-gone",
            "sub-a",
            "Low",
            "Dismissed",
        ));
    let csv = body_text(w.get(path).await).await;
    assert!(csv.contains(note) && csv.contains(",Low,Dismissed,"));
    assert!(!csv.contains(",High,Active,"));
    let (_, html) = w.page("/defender?vault=kv-gone&status=all").await;
    assert!(html.contains("kv-gone</span> isn't one of the vaults you can see"));
    assert!(html.contains("value=\"kv-gone\" selected"));
    assert!(html.contains(">Dismissed</span>"));
    assert!(!html.contains("href=\"/v/kv-gone/"));
    let visible = body_text(w.get("/defender.csv?vault=KV-PROD").await).await;
    assert!(!visible.contains("NOT READ"));
}

#[tokio::test]
async fn page_shows_coverage_and_open_alerts_as_plain_text() {
    let w = support::world().await;
    seed(&w);
    let (status, html) = w.page("/defender").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("href=\"/defender\" aria-current=\"page\">Defender alerts</a>"));
    // Coverage: on for Prod and the one with no name, off for Dev.
    assert!(html.contains("Defender for Key Vault is off on 1 subscription."));
    for name in ["Prod", "Dev", "sub-c"] {
        let shown = html.matches(&format!(">{name}<")).count();
        assert!(shown > 0, "{name}: {html}");
    }
    assert!(!html.contains(">sub-a<"), "its name, not its ID");
    // Two open (the dismissed one is hidden by default), the high first.
    assert!(html.contains("2 open alerts: 1 high, 1 medium."));
    assert!(html.contains("<a href=\"/v/kv-prod/secrets\">kv-prod</a>"));
    assert!(html.contains("https://portal.azure.com/#blade/"));
    // Alert text is escaped, and only portal links are kept.
    assert!(!html.contains("<img src=x"));
    assert!(html.contains("&#60;img src=x onerror=alert(1)&#62;"));
    assert!(!html.contains("javascript:alert"));
    // The CSP-safe page has no inline styles.
    assert!(!html.contains(" style=\""));

    let (_, all) = w.page("/defender?status=all&severity=low").await;
    assert!(all.contains("Dismissed"));
    assert!(!all.contains(">High</span>"));

    // Every read went to Resource Graph as the person.
    let bearers = w.arm.state.bearers.lock().unwrap().clone();
    assert!(bearers.iter().all(|b| b.starts_with("Bearer obo:")));
}

#[tokio::test]
async fn without_security_reader_it_says_so_rather_than_none() {
    let w = support::world().await;
    seed(&w);
    *w.arm.state.defender_forbidden.lock().unwrap() = true;
    let (status, html) = w.page("/defender").await;
    let html = html.replace("&#39;", "'");
    assert_eq!(status, StatusCode::OK, "the vault list still loads");
    assert!(html.contains("Couldn't read Defender's alerts: You don't have Security Reader"));
    assert!(html.contains("This isn't the same as having none."));
    assert!(html.contains("Couldn't read the Defender plans"));

    let body = body_text(w.get("/defender.csv").await).await;
    assert!(
        body.contains(",,NOT READ,You don't have Security Reader"),
        "{body}"
    );
}

#[tokio::test]
async fn csv_guards_formulas_and_follows_the_filters() {
    let w = support::world().await;
    seed(&w);
    let res = w.get("/defender.csv").await;
    assert_eq!(res.status(), StatusCode::OK);
    let h = res.headers().clone();
    assert_eq!(h["content-type"], "text/csv; charset=utf-8");
    assert!(
        h["content-disposition"]
            .to_str()
            .unwrap()
            .contains("keyring-defender-alerts.csv")
    );
    assert!(h["cache-control"].to_str().unwrap().contains("no-store"));
    let body = body_text(res).await;
    let lines: Vec<&str> = body.lines().collect();
    assert!(lines[0].starts_with("Time (UTC),Severity,Status,Alert,"));
    assert_eq!(lines.len(), 4, "two open alerts, and a note: {body}");
    // An empty file for a subscription with no plan isn't good news.
    let off = ",,DEFENDER OFF,No alerts are raised for the vaults in Dev,";
    assert!(lines[3].starts_with(off), "{body}");
    assert!(body.contains(",High,Active,"));
    assert!(
        body.contains("\"'=HYPERLINK(\"\"http://evil\"\")\""),
        "{body}"
    );
    assert!(!body.contains("javascript:"));

    let body = body_text(w.get("/defender.csv?vault=kv-dev").await).await;
    assert_eq!(body.lines().count(), 2, "no alerts on kv-dev: {body}");
    assert!(body.contains("DEFENDER OFF"), "{body}");
}

#[tokio::test]
async fn home_shows_defender_alerts_and_unprotected_vaults() {
    let w = support::world().await;
    seed(&w);
    let (status, html) = w.page("/").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("<h2 id=\"defender-heading\">Defender alerts</h2>"));
    // The other open one names no vault, and is on the Defender page.
    let says = "<p>1 open: 1 high. One open alert is on no vault you can see now.</p>";
    assert!(html.contains(says), "{html}");
    let csv = body_text(w.get("/reports/executive/export?format=csv").await).await;
    assert!(
        csv.contains("1 more open on no vault that can be seen now"),
        "{csv}"
    );
    // One that leaves vaults out on purpose doesn't call them unseen.
    let prod = body_text(
        w.get("/reports/executive/export?format=csv&scope=prod")
            .await,
    )
    .await;
    assert!(!prod.contains("on no vault"), "{prod}");
    assert!(
        html.contains("<span>Defender for Key Vault</span> <span>2 of 3</span>"),
        "{html}"
    );
}

#[tokio::test]
async fn an_empty_alert_list_without_a_plan_row_is_unknown_not_zero() {
    let w = support::world().await;
    seed(&w);
    // sub-b's plan row is gone, as when the person lacks Security Reader there.
    *w.arm.state.defender_plans.lock().unwrap() = vec![
        support::defender_plan("sub-a", "Standard"),
        support::defender_plan("sub-c", "Standard"),
    ];
    let (_, html) = w.page("/").await;
    assert!(html.contains("read for some vaults only"), "{html}");
    let (_, html) = w.page("/defender").await;
    let html = html.replace("&#39;", "'");
    assert!(html.contains("Keyring couldn't read Defender's plan for 1 subscription"));
    let (_, html) = w.page("/vault-health").await;
    let html = html.replace("&#39;", "'");
    let found = html
        .split("<strong>Defender for Key Vault</strong> in ")
        .nth(1)
        .unwrap();
    let found = found.split("</li>").next().unwrap();
    assert!(found.contains("vault=kv-dev\""), "{found}");
    assert!(
        found.contains("couldn't tell whether Defender for Key Vault is on"),
        "{found}"
    );
}

#[tokio::test]
async fn no_alerts_and_no_plan_rows_is_never_a_plain_zero() {
    let w = support::world().await;
    seed(&w);
    *w.arm.state.defender_plans.lock().unwrap() = Vec::new();
    *w.arm.state.defender_alerts.lock().unwrap() = Vec::new();
    let (_, html) = w.page("/defender").await;
    assert!(html.contains("No alerts were read."), "{html}");
    assert!(
        !html.contains("open alerts,") && !html.contains("No open alerts"),
        "{html}"
    );
    let (_, report) = w.page("/reports/executive/export").await;
    let shown = |html: &str| {
        let after = html.split("<dt>Open Defender alerts</dt>").nth(1).unwrap();
        let figure = after.split("<strong>").nth(1).unwrap();
        figure.split('<').next().unwrap().to_owned()
    };
    assert_eq!(shown(&report), "Not read");
    assert!(
        !report.contains("open alert") && !report.contains("0 high"),
        "{report}"
    );
    let (_, home) = w.page("/").await;
    assert!(!home.contains("0 high"), "{home}");
    assert!(
        home.replace("&#39;", "'")
            .contains("<p>Keyring couldn't read Defender's alerts.</p>"),
        "{home}"
    );
    // One vault read, and none open there: at least that.
    *w.arm.state.defender_plans.lock().unwrap() = vec![support::defender_plan("sub-a", "Standard")];
    let (_, home) = w.page("/").await;
    assert!(
        home.contains("<p>No open alerts, where Keyring could read them.</p>"),
        "{home}"
    );
    let (_, html) = w.page("/defender").await;
    assert!(
        html.contains("No open alerts, on the subscriptions Keyring could read."),
        "{html}"
    );
    let (_, report) = w.page("/reports/executive/export").await;
    assert_eq!(shown(&report), "&ge;0");
    let res = w.get("/reports/executive/export?format=csv").await;
    let csv = support::body_text(res).await;
    let row = csv
        .lines()
        .find(|l| l.starts_with("Defender,"))
        .unwrap_or_else(|| panic!("{csv}"));
    assert!(row.contains(",OpenAlerts,>=0,"), "{row}");
    assert!(row.contains("PARTLY READ"), "{row}");

    *w.arm.state.defender_plans.lock().unwrap() = Vec::new();
    let (_, csv) = w.page("/reports/executive/export?format=csv").await;
    let row = csv.lines().find(|l| l.starts_with("Defender,")).unwrap();
    assert!(row.contains(",OpenAlerts,,"), "{row}");
    assert!(row.contains("NOT READ") && !row.contains(">=0"), "{row}");
}

/// An alert whose severity Keyring doesn't know is counted with the
/// informational ones, so that filter finds it. A vault or severity that
/// isn't there says so, or changes nothing.
#[tokio::test]
async fn the_filters_agree_with_the_count() {
    let w = support::world().await;
    seed(&w);
    for a in w.arm.state.defender_alerts.lock().unwrap().iter_mut() {
        if a["severity"] == "Medium" {
            a["severity"] = serde_json::json!("Weird");
        }
    }
    let rows = |html: &str| {
        html.matches("<th scope=\"row\" class=\"cell-fluid\">")
            .count()
    };
    let (_, html) = w.page("/defender").await;
    assert!(html.contains("1 informational"), "{html}");
    assert!(!html.contains("before the filters above"));
    let all = rows(&html);
    let (_, html) = w.page("/defender?severity=informational").await;
    assert_eq!(rows(&html), 1, "{html}");
    assert!(html.contains(", before the filters above."), "{html}");
    let (_, html) = w.page("/defender?severity=worst").await;
    assert_eq!(rows(&html), all);
    let (_, html) = w.page("/defender?vault=kv-gone").await;
    assert!(
        html.contains("kv-gone</span> isn't one of the vaults you can see"),
        "{html}"
    );
}
