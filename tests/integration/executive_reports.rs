//! Home screen org-wide charts & widgets, plus continuous white-label
//! executive client reports (HTML/PDF pack, CSV and JSON).

use crate::support;

use axum::http::StatusCode;
use serde_json::json;

fn tagged_vault(
    name: &str,
    env: &str,
    purge: bool,
    net_deny: bool,
    owned: bool,
) -> serde_json::Value {
    let mut row = support::vault_row(name, "sub-exec", true);
    let mut tags = serde_json::Map::new();
    tags.insert("app".into(), json!("payments"));
    tags.insert("env".into(), json!(env));
    if owned {
        tags.insert("keyring-owners".into(), json!("secops@contoso.com"));
    }
    row["tags"] = serde_json::Value::Object(tags);
    row["enablePurgeProtection"] = json!(purge);
    row["publicNetworkAccess"] = json!(if net_deny { "Disabled" } else { "Enabled" });
    row["networkDefaultAction"] = json!(if net_deny { "Deny" } else { "Allow" });
    row["privateEndpointConnections"] = if net_deny {
        json!([{"properties": {"privateLinkServiceConnectionState": {"status": "Approved"}}}])
    } else {
        json!([])
    };
    row
}

#[tokio::test]
async fn home_shows_org_wide_kpis_charts_and_never_leaks_secret_values() {
    let dev = std::sync::Arc::new(support::keyvault::KvState::default());
    let prod = std::sync::Arc::new(support::keyvault::KvState::default());
    let w = support::world_of_vaults_with(
        vec![
            ("kv-payments-dev", dev.clone()),
            ("kv-payments-prod", prod.clone()),
        ],
        &[],
    )
    .await;
    *w.arm.state.vaults.lock().unwrap() = vec![
        tagged_vault("kv-payments-dev", "dev", false, false, false),
        tagged_vault("kv-payments-prod", "prod", true, true, true),
    ];
    let now = keyring::azure::secrets::now_ts();
    let day = 86_400;
    prod.put_with("db-conn", "SUPER-SECRET-PROD-VAL", |v| {
        v.exp = Some(now - 2 * day);
    });
    dev.put_with("api-key", "SUPER-SECRET-DEV-VAL", |v| {
        v.exp = Some(now + 120 * day);
    });
    prod.add_cert("web-tls", true, "CERT");
    prod.add_key_with("signing-key", "RSA", |_| {});

    let (status, html) = w.page("/").await;
    assert_eq!(status, StatusCode::OK);
    for heading in [
        "Expiry",
        "Defender alerts",
        "Security posture",
        "Vaults to check first",
    ] {
        assert!(html.contains(&format!("\">{heading}</h2>")), "{html}");
    }
    assert!(html.contains("2 secrets, 1 certificate and 1 key in 2 vaults."));
    // What every row would say is said once, over the table.
    assert!(
        html.contains("<p>In every vault here: Defender for Key Vault off.</p>")
            || !html.contains("<td class=\"cell-wrap\">Defender for Key Vault off"),
        "{html}"
    );
    assert!(html.contains("href=\"/reports/executive\">Executive report</a>"));
    assert!(
        !html.contains(" style=\""),
        "CSP forbids inline style attrs"
    );
    // Secret values are NEVER read or rendered.
    assert!(!html.contains("SUPER-SECRET-PROD-VAL"));
    assert!(!html.contains("SUPER-SECRET-DEV-VAL"));
    assert!(prod.value_reads().is_empty());
    assert!(dev.value_reads().is_empty());
}

#[tokio::test]
async fn continuous_white_label_executive_reports_export_html_csv_and_json() {
    let dev = std::sync::Arc::new(support::keyvault::KvState::default());
    let prod = std::sync::Arc::new(support::keyvault::KvState::default());
    let w = support::world_of_vaults_with(
        vec![
            ("kv-payments-dev", dev.clone()),
            ("kv-payments-prod", prod.clone()),
        ],
        &[],
    )
    .await;
    *w.arm.state.vaults.lock().unwrap() = vec![
        tagged_vault("kv-payments-dev", "dev", false, false, false),
        tagged_vault("kv-payments-prod", "prod", true, true, true),
    ];
    prod.put("prod-secret", "NEVER-LEAK-IN-REPORT");

    let qs = "submitted=1&client=Contoso+Bank&title=Q4+Board+Security+Brief&prepared_by=Meridian+Advisory&period=Q4+2026&theme=emerald&scope=all&white_label=1&charts=1&vaults=1&envs=1&actions=1";

    // 1. Report builder & live preview page
    let (status, page_html) = w.page(&format!("/reports/executive?{qs}")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page_html.contains("Contoso Bank"));
    assert!(page_html.contains("Q4 Board Security Brief"));
    assert!(page_html.contains("Meridian Advisory"));
    assert!(page_html.contains("Address of this report"));
    assert!(!page_html.contains(" style=\""));
    assert!(!page_html.contains("NEVER-LEAK-IN-REPORT"));

    // 2. White-label HTML / printable PDF export hides Keyring brand & includes SVG charts
    let res = w
        .get(&format!("/reports/executive/export?{qs}&format=html"))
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
    let disp = res
        .headers()
        .get("content-disposition")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        disp.contains("contoso-bank-executive-report.html"),
        "{disp}"
    );
    let export_html = support::body_text(res).await;
    assert!(export_html.contains("Contoso Bank"));
    assert!(export_html.contains("Meridian Advisory"));
    assert!(export_html.contains("Q4 Board Security Brief"));
    assert!(export_html.contains("#0f764a"), "emerald theme applied");
    assert!(
        !export_html.contains("Keyring Privileged Access"),
        "white-label hides Keyring issuer"
    );
    assert!(!export_html.contains("NEVER-LEAK-IN-REPORT"));

    // 3. Executive CSV export
    let res = w
        .get(&format!("/reports/executive/export?{qs}&format=csv"))
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let csv = support::body_text(res).await;
    assert!(csv.contains("Contoso Bank"));
    assert!(csv.contains("kv-payments-prod"));
    assert!(!csv.contains("NEVER-LEAK-IN-REPORT"));

    // 4. Structured JSON snapshot for continuous BI automation
    let res = w
        .get(&format!("/reports/executive/export?{qs}&format=json"))
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let body = support::body_text(res).await;
    let parsed: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["branding"]["client_name"], "Contoso Bank");
    assert_eq!(parsed["branding"]["white_label"], true);
    assert_eq!(parsed["snapshot"]["total_vaults"], 2);
    assert!(!body.contains("NEVER-LEAK-IN-REPORT"));

    // 5. Production-only scope filters out dev vault
    let res = w
        .get("/reports/executive/export?scope=prod&format=json")
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let prod_json: serde_json::Value =
        serde_json::from_str(&support::body_text(res).await).expect("valid JSON");
    assert_eq!(prod_json["snapshot"]["total_vaults"], 1);
    assert_eq!(
        prod_json["snapshot"]["vault_rows"][0]["name"],
        "kv-payments-prod"
    );
}

/// A report of production vaults says when it leaves out ones nobody
/// labelled, as one of them may be production.
#[tokio::test]
async fn a_production_report_names_the_vaults_with_no_label() {
    let w = support::world().await;
    let mut shared = support::vault_row("kv-shared", "sub-a", true);
    shared["tags"] = serde_json::json!({});
    let mut prod = support::vault_row("kv-payments", "sub-a", true);
    prod["tags"] = serde_json::json!({"env": "Production AU"});
    *w.arm.state.vaults.lock().unwrap() = vec![shared, prod];
    let note = "1 vault has no environment label, so it isn";
    let (_, html) = w.page("/reports/executive?submitted=1&scope=prod").await;
    assert!(
        html.contains("1 prod, 0 non-prod, in 1 subscription"),
        "{html}"
    );
    assert!(html.contains(note), "{html}");
    let res = w
        .get("/reports/executive/export?scope=prod&format=csv")
        .await;
    assert!(support::body_text(res).await.contains(note));
    let (_, html) = w.page("/reports/executive?submitted=1").await;
    // The button beside the settings sends what is typed there.
    assert!(
        html.contains(
            "<button type=\"submit\" form=\"report-form\" formaction=\"/reports/executive/export\""
        ),
        "{html}"
    );
    assert!(html.contains("1 prod, 0 non-prod, 1 not labelled"));
    assert!(html.contains("so it is weighed as non-production here"));
    // One labelled as something else was left out on purpose.
    let mut dev = support::vault_row("kv-payments-dev", "sub-a", true);
    dev["tags"] = serde_json::json!({"env": "dev"});
    w.arm.state.vaults.lock().unwrap().push(dev);
    let (_, html) = w.page("/reports/executive?submitted=1&scope=prod").await;
    assert!(html.contains(note), "{html}");
}

/// A vault that couldn't be read is said to be, on the page and in the
/// download, and nothing found there isn't shown as all clear.
#[tokio::test]
async fn vaults_not_read_are_disclosed_and_never_green() {
    let locked = std::sync::Arc::new(support::keyvault::KvState::default());
    *locked.fail.lock().unwrap() = Some((403, "Forbidden"));
    let w = support::world_of_vaults_with(vec![("kv-locked", locked)], &[]).await;
    let (status, page) = w
        .page("/reports/executive?submitted=1&charts=1&actions=1")
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        page.contains("1 of 1 vault could not be read in full"),
        "{page}"
    );
    assert!(!page.contains("badge-ok"), "{page}");
    let res = w
        .get("/reports/executive/export?submitted=1&charts=1&format=html")
        .await;
    let html = support::body_text(res).await;
    assert!(html.contains("could not be read in full"), "{html}");
    assert!(!html.contains("in the list below"), "it was left out");
    // No chart of nothing.
    assert!(html.contains("No expiry dates could be read."), "{html}");
    let res = w
        .get("/reports/executive/export?submitted=1&vaults=1&format=html")
        .await;
    let html = support::body_text(res).await;
    assert!(html.contains("flagged in the list below"), "{html}");
    assert!(html.contains("<th scope=\"row\">kv-locked</th>"), "{html}");
}

#[tokio::test]
async fn one_of_each_is_one_secret_not_one_secrets() {
    let w = crate::hardening::seeded().await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    for (path, says) in [
        ("/", "1 secret, 1 certificate and 1 key in 1 vault."),
        ("/reports/executive", "1 secret, 1 certificate, 1 key<"),
        (
            "/reports/executive/export",
            "1 secret, 1 certificate, 1 key<",
        ),
        (
            "/reports/executive/export?format=csv",
            "; 1 secret, 1 cert, 1 key",
        ),
    ] {
        let (_, body) = w.page(path).await;
        assert!(body.contains(says), "{path}: {body}");
    }
}

/// The headline figures are what people quote, so each says "at least" when
/// a vault was left out, and none is given when nothing was read.
#[tokio::test]
async fn headline_figures_claim_no_more_than_was_read() {
    let pages = ["/reports/executive", "/reports/executive/export"];
    let figures = |html: &str| -> String {
        html.replace("<strong>", "")
            .split("<dd>")
            .skip(1)
            .map(|v| v.split('<').next().unwrap().to_owned() + "|")
            .collect()
    };
    for (what, refused, credentials, expired, on_home) in [
        (
            "read",
            None,
            "3|",
            "0|",
            "1 secret, 1 certificate and 1 key in 1 vault.",
        ),
        (
            "in part",
            Some("/keys"),
            "\u{2265}2|",
            "\u{2265}0|",
            "1 secret, 1 certificate and keys not read in 1 vault.",
        ),
        (
            "not at all",
            Some(""),
            "Not read|",
            "Not read|",
            "Keyring couldn't read what is in your 1 vault.",
        ),
    ] {
        let w = crate::hardening::seeded().await;
        *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
        if let Some(path) = refused {
            w.kv.state.fail_each.lock().unwrap().push((
                axum::http::Method::GET,
                path.into(),
                403,
                "ForbiddenByRbac",
            ));
        }
        let none = what == "not at all";
        let (_, home) = w.page("/").await;
        assert!(home.contains(on_home), "{what}: {home}");
        assert_eq!(home.contains("No expiry dates could be read."), none);
        assert_eq!(home.contains("<ul class=\"horizon\">"), !none);
        assert_eq!(home.contains("<td>None read</td>"), none, "{what}: {home}");
        for page in pages {
            let (_, html) = w.page(page).await;
            let shown = figures(&html);
            assert!(shown.contains(credentials), "{what} {page}: {shown}");
            assert!(shown.contains(expired), "{what} {page}: {shown}");
            assert_eq!(
                html.contains("No vault could be read"),
                none,
                "{what} {page}: {html}"
            );
            assert_eq!(html.contains("0 expired<"), !none, "{what} {page}: {html}");
            // The vault's own row.
            assert_eq!(html.contains("<td>None read</td>"), none, "{what} {page}");
        }
    }
}

/// The same rule in the charts, the workload groups and the CSV. With every
/// vault read, having nothing to check is an answer, not a gap.
#[tokio::test]
async fn charts_and_groups_say_what_wasnt_read() {
    let state = || std::sync::Arc::new(support::keyvault::KvState::default());
    let (dev, prod) = (state(), state());
    dev.put_with("off", "x", |v| v.enabled = false);
    let vaults = vec![("kv-pay-dev", dev.clone()), ("kv-pay-prod", prod.clone())];
    let w = support::world_of_vaults_with(vaults, &[]).await;
    let report = "/reports/executive/export?submitted=1&charts=1&envs=1";
    for page in ["/", report] {
        let (_, html) = w.page(page).await;
        assert!(html.contains("None to check"), "{page}: {html}");
        assert!(
            !html.contains("None read") && !html.contains("\u{2265}1"),
            "{page}"
        );
    }
    let (_, html) = w.page(report).await;
    assert!(html.contains("<span>1 secret</span>"), "{html}");
    assert!(html.contains("<td>1</td>"), "{html}");

    // The next session reads them again: one refuses altogether, one in part.
    let (dev, prod) = (state(), state());
    dev.put("one", "x");
    *dev.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    *dev.fail_path.lock().unwrap() = Some("/keys".into());
    *prod.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    let vaults = vec![("kv-pay-dev", dev), ("kv-pay-prod", prod)];
    let w = support::world_of_vaults_with(vaults, &[]).await;
    w.arm.state.vaults.lock().unwrap()[0]["tags"]["env"] = "dev".into();
    for page in ["/", report] {
        let (_, html) = w.page(page).await;
        assert!(html.contains("None read"), "{page}: {html}");
        assert!(!html.contains("None to check"), "{page}: {html}");
    }
    let (_, html) = w.page(report).await;
    assert!(html.contains("<span>\u{2265}1 secret</span>"), "{html}");
    assert!(html.contains("<td>\u{2265}1</td>"), "{html}");
    assert!(html.contains("<td>\u{2265}0</td>"), "expiring: {html}");
    let (_, csv) = w.page("/reports/executive/export?format=csv").await;
    let alerts = csv.lines().find(|l| l.starts_with("Defender,")).unwrap();
    assert!(
        alerts.contains(",OpenAlerts,,") && alerts.contains("NOT READ"),
        "{alerts}"
    );
    for (vault, says) in [
        ("kv-pay-dev", "vault read in part"),
        ("kv-pay-prod", "vault not read"),
    ] {
        let line = csv
            .lines()
            .find(|l| l.starts_with(&format!("Vault,{vault},")));
        assert!(line.is_some_and(|l| l.contains(says)), "{vault}: {csv}");
    }
}

/// Lists that answered successfully may all be empty. The missing list still
/// matters, even when there is no credential to prove that anything was read.
#[tokio::test]
async fn empty_partial_and_unread_vaults_have_distinct_coverage() {
    for (fail, status, value) in [
        (None, "empty", "0"),
        (Some("/keys"), "partial", ">=0"),
        (Some(""), "unread", ""),
    ] {
        let kv = std::sync::Arc::new(support::keyvault::KvState::default());
        if let Some(path) = fail {
            kv.fail_each.lock().unwrap().push((
                axum::http::Method::GET,
                path.into(),
                403,
                "ForbiddenByRbac",
            ));
        }
        let w = support::world_of_vaults_with(vec![("kv-empty", kv)], &[]).await;
        let (_, body) = w.page("/reports/executive/export?format=json").await;
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        let snap = &json["snapshot"];
        assert_eq!(json["schema_version"], 1);
        assert_eq!(snap["items_status"], status);
        assert_eq!(snap["vault_rows"][0]["items_status"], status);
        assert_eq!(snap["env_distribution"][0]["items_status"], status);
        assert_eq!(snap["partial_vaults"], usize::from(status == "partial"));
        assert_eq!(snap["unread_vaults"], usize::from(status == "unread"));
        assert_eq!(snap["defender"]["alerts_status"], "unread");
        let (_, csv) = w.page("/reports/executive/export?format=csv").await;
        for section in ["Summary,", "Vault,kv-empty,"] {
            let line = csv.lines().find(|l| l.starts_with(section)).unwrap();
            assert_eq!(line.split(',').nth(5), Some(value), "{line}");
            if status == "partial" {
                assert!(
                    line.contains("PARTLY READ") && line.contains("keys"),
                    "{line}"
                );
            }
        }
        if status == "partial" {
            assert_eq!(snap["vault_rows"][0]["missing_lists"], json!(["keys"]));
            assert_eq!(snap["missing_lists"]["keys"], 1);
            for page in ["/", "/reports/executive", "/reports/executive/export"] {
                let (_, html) = w.page(page).await;
                assert!(html.contains("keys not read"), "{html}");
                assert!(html.contains("<td>≥0</td>"), "{html}");
                assert!(!html.contains("No expiry dates could be read."), "{html}");
            }
        }
    }
}
