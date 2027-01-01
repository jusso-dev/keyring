//! Vault health page and its CSV, against mock Resource Graph, ARM and
//! Key Vault. Each check is driven to pass, warn and unknown.

use crate::support;

use axum::http::StatusCode;
use serde_json::json;
use support::body_text;

/// A vault row with every health setting on.
fn healthy(name: &str) -> serde_json::Value {
    let mut v = support::vault_row(name, "sub-a", true);
    v["tags"] = json!({"env": "prod", "keyring-owners": "ops@example.com, Platform team"});
    v["enablePurgeProtection"] = json!(true);
    v["publicNetworkAccess"] = json!("Disabled");
    v["networkDefaultAction"] = json!("Deny");
    v["privateEndpointConnections"] = json!([{
        "id": "/pe",
        "properties": {"privateLinkServiceConnectionState": {"status": "Approved"}}
    }]);
    v
}

/// The status of every check in one vault's row, in order. The two that
/// need a call per item have no column until one vault is picked.
fn row_statuses(html: &str, vault: &str) -> Vec<String> {
    // The name alone when one vault is picked, and a link to pick it if not.
    let th = "<th scope=\"row\" class=\"item-name\">";
    let link = format!("{th}<a href=\"/vault-health?vault={vault}\">");
    let start = html
        .find(&format!("{th}{vault}</th>"))
        .or_else(|| html.find(&link))
        .unwrap_or_else(|| panic!("no row for {vault}"));
    let row = &html[start..];
    let row = &row[..row.find("</tr>").unwrap()];
    let mut cells: Vec<String> = row
        .split("<td>")
        .skip(1)
        .map(|cell| {
            let after = cell.split("\">").nth(1).unwrap_or_default();
            after.split('<').next().unwrap_or_default().to_owned()
        })
        .collect();
    let columns: Vec<&str> = html.split("<th scope=\"col\">").skip(1).collect();
    for (at, check) in [(7, "Certificate renewal"), (8, "Key rotation")] {
        if !columns.iter().any(|c| c.starts_with(check)) {
            cells.insert(at, "Deferred".to_owned());
        }
    }
    cells
}

/// "What to look at", as text: each check and what it says, a line each.
fn issues(html: &str) -> String {
    let list = html
        .split("What to look at</h2>")
        .nth(1)
        .unwrap_or_default();
    let list = list.split("</section>").next().unwrap();
    let list = list.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::new();
    let mut tag = false;
    let ends = list
        .replace("</h3> <p>", ": ")
        .replace("</h3> <ul", ":\n<ul");
    for c in ends.replace("</p>", "\n").replace("</li>", "\n").chars() {
        match c {
            '<' => tag = true,
            '>' => tag = false,
            _ if !tag => out.push(c),
            _ => {}
        }
    }
    out
}

const CHECKS: usize = 13;

/// The page with apostrophes unescaped and nothing bold, so assertions read
/// as the text.
async fn page(w: &support::World, path: &str) -> (StatusCode, String) {
    let (status, html) = w.page(path).await;
    let html = html.replace("&#39;", "'");
    let html = html.replace("<strong>", "").replace("</strong>", "");
    (status, html)
}

fn seed_content(w: &support::World, healthy_content: bool) {
    let n = keyring::azure::secrets::now_ts();
    if healthy_content {
        // Outside the default 30-day warning window.
        w.kv.state
            .put_with("db-password", "VALUE-1", |v| v.exp = Some(n + 86_400 * 60));
        *w.arm.state.defender_plans.lock().unwrap() =
            vec![support::defender_plan("sub-a", "Standard")];
    } else {
        w.kv.state.put("db-password", "VALUE-1");
        // Expired, and unchanged for over a year.
        w.kv.state.put_with("old-token", "VALUE-2", |v| {
            v.created = n - 86_400 * 400;
            v.exp = Some(n - 86_400);
        });
        *w.arm.state.defender_plans.lock().unwrap() = vec![support::defender_plan("sub-a", "Free")];
    }
    let mut policy = support::certs::default_policy(false, false);
    if !healthy_content {
        policy["lifetime_actions"] = json!([{
            "trigger": {"days_before_expiry": 30}, "action": {"action_type": "EmailContacts"}
        }]);
    }
    w.kv.state.add_cert_version(
        "web-tls",
        support::pem_first_cert(support::TEST_CERT_PEM),
        policy,
        |_| {},
    );
    w.kv.state.add_key_with("signer", "RSA", |_| {});
    if healthy_content {
        w.kv.state
            .keys
            .lock()
            .unwrap()
            .get_mut("signer")
            .unwrap()
            .rotation = json!({
            "lifetimeActions": [{"trigger": {"timeAfterCreate": "P90D"}, "action": {"type": "Rotate"}}],
            "attributes": {"expiryTime": "P1Y"}
        });
    }
}

#[tokio::test]
async fn every_check_passes_on_a_well_set_vault() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![healthy("kv-test")];
    *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(true));
    seed_content(&w, true);
    let (status, html) = page(&w, "/vault-health?vault=kv-test").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(row_statuses(&html, "kv-test"), vec!["Pass"; CHECKS]);
    assert!(html.contains("0 warnings and 0 checks Keyring couldn't read"));
    assert!(!html.contains("What to look at"));
    assert!(!html.contains("VALUE-"), "never values");
    assert!(w.kv.state.value_reads().is_empty(), "no value reads");
    // The one-vault view made a call per certificate and per key.
    let log = w.kv.state.log.lock().unwrap().clone();
    assert!(
        log.iter()
            .any(|l| l == "GET /kv-test/certificates/web-tls/policy")
    );
    assert!(
        log.iter()
            .any(|l| l == "GET /kv-test/keys/signer/rotationpolicy")
    );
}

/// A policy that goes by the expiry date does nothing for a key without one,
/// which the page about the key says too.
#[tokio::test]
async fn a_key_nothing_will_rotate_isnt_a_pass() {
    for (trigger, expires, rotates) in [
        ("timeBeforeExpiry", false, false),
        ("timeBeforeExpiry", true, true),
        ("timeAfterCreate", false, true),
    ] {
        let w = support::world().await;
        *w.arm.state.vaults.lock().unwrap() = vec![healthy("kv-test")];
        *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(false));
        w.kv.state.add_key_with("signer", "RSA", |v| {
            v.exp = expires.then_some(4_000_000_000);
        });
        w.kv.state
            .keys
            .lock()
            .unwrap()
            .get_mut("signer")
            .unwrap()
            .rotation = json!({
            "lifetimeActions": [{"trigger": {trigger: "P30D"}, "action": {"type": "Rotate"}}],
            "attributes": {"expiryTime": "P1Y"}
        });
        // From the lists just read, and from the session's copy of them.
        for _ in 0..2 {
            let (_, html) = page(&w, "/vault-health?vault=kv-test").await;
            let got = row_statuses(&html, "kv-test")[8].clone();
            let want = if rotates { "Pass" } else { "Warn" };
            assert_eq!(got, want, "{trigger} {expires}: {html}");
            let _ = w.page("/expiry").await;
        }
        let (_, html) = w.page("/v/kv-test/keys/signer").await;
        let says = html.contains("Nothing will rotate this key yet.");
        assert_eq!(says, !rotates, "{trigger} {expires}: {html}");
    }
}

#[tokio::test]
async fn every_check_warns_on_a_badly_set_vault() {
    let w = support::world().await;
    let mut v = support::vault_row("kv-test", "sub-a", false);
    v["enableSoftDelete"] = json!(false);
    v["publicNetworkAccess"] = json!("Enabled");
    v["networkDefaultAction"] = json!("Allow");
    v["privateEndpointConnections"] = json!([]);
    *w.arm.state.vaults.lock().unwrap() = vec![v];
    seed_content(&w, false);
    let (status, html) = page(&w, "/vault-health?vault=kv-test").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(row_statuses(&html, "kv-test"), vec!["Warn"; CHECKS]);
    assert!(html.contains("13 warnings and 0 checks"));
    for (check, words, guide) in [
        (
            "Audit logs",
            "No diagnostic setting sends its audit logs anywhere",
            "general/logging",
        ),
        ("Azure RBAC", "It uses access policies", "rbac-migration"),
        ("Soft delete", "can't be recovered", "soft-delete-overview"),
        (
            "Purge protection",
            "turn purge protection on",
            "#purge-protection",
        ),
        (
            "Network access",
            "Anyone on the internet can reach it",
            "network-security",
        ),
        (
            "Private endpoint",
            "It has no private endpoint",
            "private-link-service",
        ),
        (
            "Secret expiry",
            "1 enabled secret has no expiry date",
            "secrets-best-practices",
        ),
        (
            "Certificate renewal",
            "1 certificate doesn't renew automatically",
            "overview-renew-certificate",
        ),
        (
            "Key rotation",
            "1 key has no rotation policy",
            "how-to-configure-key-rotation",
        ),
        (
            "Owners",
            "It has no keyring-owners tag",
            "management/tag-resources",
        ),
        ("Expiring soon", "1 item has expired", "event-grid-overview"),
        (
            "Old values",
            "1 item hasn't had a new value in over a year",
            "tutorial-rotation",
        ),
        (
            "Defender for Key Vault",
            "Defender for Key Vault is off",
            "defender-for-key-vault-introduction",
        ),
    ] {
        let section = html
            .split("<h3>")
            .find(|s| s.starts_with(&format!("{check}</h3>")))
            .unwrap_or_else(|| panic!("{check} missing"));
        assert!(section.contains(words), "{check}: {section}");
        assert!(
            section.contains("https://learn.microsoft.com/azure/") && section.contains(guide),
            "{check}: {section}"
        );
    }
}

#[tokio::test]
async fn checks_that_cant_be_read_are_unknown_with_the_reason() {
    let w = support::world().await;
    let mut v = healthy("kv-test");
    v["enableSoftDelete"] = json!(null);
    v["publicNetworkAccess"] = json!("SomethingNew");
    v["networkDefaultAction"] = json!(null);
    *w.arm.state.vaults.lock().unwrap() = vec![v];
    // No Reader on the diagnostic settings, and no Key Vault role.
    *w.arm.state.diagnostics.lock().unwrap() = None;
    *w.kv.state.fail.lock().unwrap() = Some((403, "Forbidden"));
    let (status, html) = page(&w, "/vault-health?vault=kv-test").await;
    assert_eq!(status, StatusCode::OK);
    let got = row_statuses(&html, "kv-test");
    assert_eq!(
        got,
        [
            "Unknown", "Pass", "Unknown", "Pass", "Unknown", "Pass", "Unknown", "Unknown",
            "Unknown", "Pass", "Unknown", "Unknown", "Unknown"
        ]
    );
    for words in [
        "Audit logs: couldn't read its diagnostic settings: you don't have Reader on it",
        "Soft delete: Azure didn't say whether soft delete is on",
        "Network access: its network setting (SomethingNew) isn't one Keyring knows",
        "Secret expiry: couldn't list its secrets: you don't have a Key Vault role or access policy for them",
        "Certificate renewal: couldn't list its certificates",
        "Key rotation: couldn't list its keys",
        "Expiring soon, Old values: couldn't list what's in it: you don't have a Key Vault role or access policy on it",
        "Defender for Key Vault: couldn't tell whether Defender for Key Vault is on: Resource Graph returned no Defender plan",
    ] {
        assert!(issues(&html).contains(words), "{words}: {}", issues(&html));
    }
    assert!(!html.contains("mock Key Vault error"), "never Azure's text");
}

#[tokio::test]
async fn a_policy_that_cant_be_read_is_unknown_not_a_pass() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![healthy("kv-test")];
    *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(true));
    seed_content(&w, true);
    *w.kv.state.fail_path.lock().unwrap() = Some("/rotationpolicy".into());
    *w.kv.state.fail.lock().unwrap() = Some((403, "Forbidden"));
    let (_, html) = page(&w, "/vault-health?vault=kv-test").await;
    assert_eq!(row_statuses(&html, "kv-test")[8], "Unknown");
    let reason =
        "1 key couldn't be checked: you don't have a Key Vault role or access policy for them";
    assert!(issues(&html).contains(reason));
    assert!(issues(&html).contains("0 of 1 checked"));
    assert!(!html.contains("The rest pass"));
    let csv = body_text(w.get("/vault-health.csv?vault=kv-test").await).await;
    let row = csv
        .lines()
        .find(|l| l.contains(",Key rotation,Unknown,"))
        .unwrap();
    assert!(row.contains(reason) && row.contains("0 of 1 checked"));
    assert!(!row.contains("The rest pass"));
}

#[tokio::test]
async fn a_rotation_warning_keeps_the_other_keys_read_failure() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![healthy("kv-test")];
    seed_content(&w, false);
    w.kv.state.add_key_with("second", "RSA", |_| {});
    *w.kv.state.fail_path.lock().unwrap() = Some("/second/rotationpolicy".into());
    *w.kv.state.fail.lock().unwrap() = Some((403, "Forbidden"));
    let (_, html) = page(&w, "/vault-health?vault=kv-test").await;
    assert_eq!(row_statuses(&html, "kv-test")[8], "Warn");
    assert!(html.contains("1 with incomplete coverage"));
    let detail = "1 of 2 checked, 1 key couldn't be checked";
    assert!(issues(&html).contains(detail));
    let csv = body_text(w.get("/vault-health.csv?vault=kv-test").await).await;
    let row = csv
        .lines()
        .find(|l| l.contains(",Key rotation,Warn,"))
        .unwrap();
    assert!(row.contains("PARTLY READ. 1 key") && row.contains(detail));
}

#[tokio::test]
async fn all_vaults_leave_per_item_checks_for_the_one_vault_view() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![healthy("kv-a"), healthy("kv-b")];
    *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(false));
    seed_content(&w, false);
    let (status, html) = page(&w, "/vault-health").await;
    assert_eq!(status, StatusCode::OK);
    for vault in ["kv-a", "kv-b"] {
        let got = row_statuses(&html, vault);
        assert_eq!(got[6], "Warn", "secrets are counted from the list");
        assert_eq!(&got[7..9], ["Deferred", "Deferred"]);
        assert_eq!(got[9], "Pass", "owners come from Resource Graph");
    }
    assert!(
        html.contains("one vault adds renewal and rotation"),
        "{html}"
    );
    // Advice is given once, with the vaults it is for.
    let list = issues(&html);
    assert!(list.contains("Secret expiry (all 2 vaults): "), "{list}");
    assert_eq!(list.matches("so set an expiry").count(), 1, "{list}");
    assert!(!list.contains("kv-a"), "{list}");
    let log = w.kv.state.log.lock().unwrap().clone();
    assert!(
        !log.iter()
            .any(|l| l.ends_with("/policy") || l.ends_with("/rotationpolicy")),
        "no per-item calls across all vaults: {log:?}"
    );
    // Diagnostic settings read once per vault, as the person.
    let paths = w.arm.state.diagnostics_paths.lock().unwrap().clone();
    assert_eq!(paths.len(), 2);
    let bearers = w.arm.state.bearers.lock().unwrap().clone();
    assert!(
        bearers
            .iter()
            .all(|b| b.starts_with("Bearer obo:https://management.azure.com/.default"))
    );
    let kv_bearers = w.kv.state.bearers.lock().unwrap().clone();
    assert!(kv_bearers.iter().all(|b| b.starts_with("Bearer obo:")));
    // And what only one has names it.
    w.arm.state.vaults.lock().unwrap()[0]["tags"] = json!({});
    let (_, html) = page(&w, "/vault-health").await;
    let list = issues(&html);
    let owners = list.split("Owners (1 vault): ").nth(1).unwrap();
    assert!(owners.contains("In kv-a: check it on its own."), "{list}");
    assert!(!list.contains("kv-b"), "{list}");
}

#[tokio::test]
async fn audit_logs_sent_elsewhere_still_pass() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![healthy("kv-test")];
    *w.arm.state.diagnostics.lock().unwrap() = Some(support::storage_audit_settings());
    let (_, html) = page(&w, "/vault-health").await;
    assert_eq!(row_statuses(&html, "kv-test")[0], "Pass");
}

#[tokio::test]
async fn csv_lists_every_check_and_says_what_it_leaves_out() {
    let w = support::world().await;
    let mut evil = healthy("kv-test");
    evil["resourceGroup"] = json!("=HYPERLINK(\"x\")");
    evil["enableRbacAuthorization"] = json!(false);
    *w.arm.state.vaults.lock().unwrap() = vec![evil];
    *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(true));
    let res = w.get("/vault-health.csv").await;
    assert_eq!(res.status(), StatusCode::OK);
    let h = res.headers().clone();
    assert_eq!(h["content-type"], "text/csv; charset=utf-8");
    assert!(
        h["content-disposition"]
            .to_str()
            .unwrap()
            .contains("keyring-vault-health.csv")
    );
    assert!(h["cache-control"].to_str().unwrap().contains("no-store"));
    let body = body_text(res).await;
    let lines: Vec<&str> = body.lines().collect();
    assert_eq!(
        lines[0],
        "Vault,Subscription,Resource group,Owners,Check,Result,Detail,Guide"
    );
    assert_eq!(lines.len(), 1 + CHECKS);
    assert!(
        lines[1].starts_with(
            "kv-test,sub-a,\"'=HYPERLINK(\"\"x\"\")\",ops@example.com; Platform team,Audit logs,Pass,"
        ),
        "{}",
        lines[1]
    );
    let rbac = lines.iter().find(|l| l.contains(",Azure RBAC,")).unwrap();
    assert!(rbac.contains(",Warn,") && rbac.ends_with("rbac-migration"));
    let cert = lines
        .iter()
        .find(|l| l.contains(",Certificate renewal,"))
        .unwrap();
    assert!(cert.contains(",Unknown,") && cert.contains("pick this vault on its own"));

    let body = body_text(w.get("/vault-health.csv?vault=kv-gone").await).await;
    assert!(body.contains("kv-gone,,,,,NOT READ,Not in the list of vaults you can see"));
}

#[tokio::test]
async fn vault_list_badges_vaults_without_audit_logs() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![
        healthy("kv-logged"),
        healthy("kv-silent"),
        healthy("kv-locked"),
        healthy("kv-storage"),
    ];
    {
        let mut by = w.arm.state.diagnostics_by_vault.lock().unwrap();
        by.insert("kv-logged".into(), Some(support::audit_settings(true)));
        by.insert("kv-silent".into(), Some(json!({"value": []})));
        by.insert("kv-locked".into(), None);
        by.insert("kv-storage".into(), Some(support::storage_audit_settings()));
    }
    let (status, html) = page(&w, "/vaults").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("<th scope=\"col\">Audit logs</th>"));
    let cell = |vault: &str| {
        let at = html
            .find(&format!(
                "class=\"item-name nowrap\"><a href=\"/v/{vault}/secrets\">{vault}"
            ))
            .unwrap_or_else(|| panic!("{vault}"));
        let row = &html[at..at + html[at..].find("</tr>").unwrap()];
        // The ninth cell, whatever class the cells before it carry.
        let td = row.split("<td").nth(9).unwrap();
        td[td.find('>').unwrap() + 1..].to_owned()
    };
    assert!(cell("kv-logged").starts_with("On</td>"));
    assert!(cell("kv-silent").starts_with("<span class=\"badge badge-warn\">Off</span>"));
    assert!(cell("kv-locked").contains("Unknown: You don't have Reader on it"));
    assert!(cell("kv-storage").starts_with("On, not in Log Analytics"));
    let notice = "With audit logs off, nothing records";
    assert!(html.contains(notice));
    // With nothing to say it about, it isn't said.
    let on = |v: &str| (v.to_owned(), Some(support::audit_settings(true)));
    *w.arm.state.diagnostics_by_vault.lock().unwrap() =
        ["kv-logged", "kv-silent", "kv-locked", "kv-storage"]
            .map(on)
            .into();
    let (_, html) = page(&w, "/vaults").await;
    assert!(!html.contains(notice), "{html}");
}

#[tokio::test]
async fn nav_links_to_vault_health() {
    let w = support::world().await;
    let (_, html) = page(&w, "/vault-health").await;
    assert!(html.contains("href=\"/vault-health\" aria-current=\"page\">Vault health</a>"));
    assert!(html.contains("You can't see any vaults yet"));
}

#[tokio::test]
async fn vault_owners_are_shown_and_a_missing_tag_warns() {
    let w = support::world().await;
    let mut bare = healthy("kv-bare");
    bare["tags"] = json!({"env": "prod"});
    let mut empty = healthy("kv-empty");
    empty["tags"] = json!({"keyring-owners": " "});
    let mut odd = healthy("kv-odd");
    odd["tags"] = json!({"Keyring-Owners": "<script>x</script>; ops@example.com"});
    *w.arm.state.vaults.lock().unwrap() = vec![healthy("kv-ok"), bare, empty, odd];
    *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(true));
    let (status, html) = page(&w, "/vault-health").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(row_statuses(&html, "kv-ok")[9], "Pass");
    assert_eq!(row_statuses(&html, "kv-bare")[9], "Warn");
    assert_eq!(row_statuses(&html, "kv-empty")[9], "Warn");
    assert_eq!(row_statuses(&html, "kv-odd")[9], "Pass");
    // Two things wrong with one thing to do about them.
    let list = issues(&html);
    assert_eq!(
        list.matches("et the keyring-owners tag to").count(),
        1,
        "{list}"
    );
    for says in [
        "kv-bare: check it on its own: it has no keyring-owners tag",
        "kv-empty: check it on its own: its keyring-owners tag is empty",
    ] {
        assert!(list.contains(says), "{says}: {list}");
    }
    // A parsed address is a mailto link; anything else is escaped text.
    assert!(html.contains("<a href=\"mailto:ops@example.com\">ops@example.com</a>"));
    assert!(html.contains("<span class=\"mono\">Platform team</span>"));
    assert!(html.contains("&#60;script&#62;x&#60;/script&#62;"));
    assert!(!html.contains("<script>x"));
    assert!(!html.contains("mailto:&#60;"));
    // Where to set it, since Keyring never writes vault tags.
    assert!(html.contains("Tags blade") && html.contains("az tag update"));
    // No more calls than before: the tag comes with the Resource Graph rows.
    let queries = w.arm.state.requests.lock().unwrap().len();
    assert_eq!(
        queries, 4,
        "the vault, subscription and two Defender queries only"
    );

    // The vault list shows them too.
    let (status, html) = w.page("/vaults").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("<th scope=\"col\">Owners</th>"));
    assert!(html.contains("<a href=\"mailto:ops@example.com\">ops@example.com</a>"));
    assert!(html.contains("&#60;script&#62;x&#60;/script&#62;"));
    assert!(html.contains("az tag update"));
}

#[tokio::test]
async fn defender_alerts_warn_on_the_vault_they_name() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![healthy("kv-a"), healthy("kv-b")];
    *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(true));
    *w.arm.state.defender_plans.lock().unwrap() = vec![support::defender_plan("sub-a", "Standard")];
    *w.arm.state.defender_alerts.lock().unwrap() = vec![
        support::defender_alert("kv-a", "sub-a", "High", "Active"),
        support::defender_alert("kv-a", "sub-a", "Low", "Resolved"),
    ];
    let (_, html) = page(&w, "/vault-health").await;
    assert_eq!(row_statuses(&html, "kv-a")[12], "Warn");
    assert_eq!(row_statuses(&html, "kv-b")[12], "Pass");
    let list = issues(&html);
    let says = "Defender for Key Vault (1 vault): Defender has 1 open alert on it (1 high)";
    assert!(list.contains(says), "{list}");
    assert!(list.contains("In kv-a: check it on its own."), "{list}");
}

#[tokio::test]
async fn expiry_warning_window_follows_the_setting() {
    let w = support::world_with(&[("KEYRING_EXPIRY_WARN_DAYS", "90")]).await;
    *w.arm.state.vaults.lock().unwrap() = vec![healthy("kv-test")];
    *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(true));
    seed_content(&w, true);
    let (_, html) = page(&w, "/vault-health?vault=kv-test").await;
    // The healthy secret expires in 60 days: inside a 90-day window.
    assert_eq!(row_statuses(&html, "kv-test")[10], "Warn");
    assert!(issues(&html).contains("Expiring soon: 1 item expires within 90 days"));
    assert!(html.contains("within 90 days. Old values"));
}

/// The page works from the lists Expiry has just read, or reads them itself.
/// Both must come to the same findings, whatever is in the vault.
#[tokio::test]
async fn kept_lists_and_fresh_ones_come_to_the_same_findings() {
    let seeded = async || {
        let w = support::world().await;
        *w.arm.state.vaults.lock().unwrap() = vec![healthy("kv-test")];
        let n = keyring::azure::secrets::now_ts();
        let s = &w.kv.state;
        s.put("no-expiry", "x");
        s.put_with("no-expiry-off", "x", |v| v.enabled = false);
        s.put_with("soon", "x", |v| v.exp = Some(n + 3 * 86_400));
        s.put_with("old", "x", |v| v.created = n - 900 * 86_400);
        s.add_cert("web-tls", true, "UEZY");
        s.add_cert("off-tls", true, "UEZY");
        for v in &mut s.certs.lock().unwrap().get_mut("off-tls").unwrap().versions {
            v.enabled = false;
        }
        s.add_key_with("app-key", "RSA", |_| {});
        s.add_key_with("off-key", "RSA", |v| v.enabled = false);
        s.add_key_with("cert-key", "RSA", |_| {});
        s.keys.lock().unwrap().get_mut("cert-key").unwrap().managed = true;
        w
    };
    let findings = |html: &str| {
        let main = &html[html.find("<main").unwrap()..html.find("</main>").unwrap()];
        main.lines()
            .map(str::trim)
            .filter(|l| {
                !l.is_empty() && !l.contains("name=\"csrf\"") && !l.contains("came from cache")
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let fresh = seeded().await;
    let (_, read_now) = page(&fresh, "/vault-health?vault=kv-test").await;
    let kept = seeded().await;
    page(&kept, "/expiry").await;
    let lists = |w: &support::World| {
        let log = w.kv.state.log.lock().unwrap();
        log.iter().filter(|l| l.ends_with("/secrets")).count()
    };
    let before = lists(&kept);
    let (_, from_kept) = page(&kept, "/vault-health?vault=kv-test").await;
    assert_eq!(lists(&kept), before, "it worked from what was kept");
    assert!(
        from_kept.contains("came from cache") && !read_now.contains("came from cache"),
        "cached load should show the cache notice and fresh load should not"
    );
    assert_eq!(findings(&from_kept), findings(&read_now));
    // And they are what's there: one enabled secret with no expiry besides
    // the old one, and one key of its own to rotate.
    assert!(
        read_now.contains("2 enabled secrets have no expiry date"),
        "{read_now}"
    );
}

/// Fixing a secret in the Azure portal won't drop Keyring's 60-second item list
/// cache automatically, so Vault health offers a Refresh link (`?fresh=1`) that
/// bypasses the cache and reads live from Key Vault right away.
#[tokio::test]
async fn refresh_bypasses_cached_item_list_after_portal_fix() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![healthy("kv-test")];
    w.kv.state.put("no-expiry", "x");
    let (status, first) = page(&w, "/vault-health").await;
    assert_eq!(status, StatusCode::OK);
    assert!(first.contains("no expiry date"), "{first}");
    assert!(
        first.contains("href=\"/vault-health?fresh=1\""),
        "Vault health should offer a Refresh link: {first}"
    );
    // Simulate an Azure portal fix setting an expiry date without going through Keyring.
    let future = keyring::azure::secrets::now_ts() + 180 * 86_400;
    w.kv.state
        .put_with("no-expiry", "x", |v| v.exp = Some(future));
    // A plain reload within 60 seconds still sees the cached list and says so plainly.
    let (_, cached_reload) = page(&w, "/vault-health").await;
    assert!(cached_reload.contains("no expiry date"), "{cached_reload}");
    assert!(
        cached_reload.contains("came from cache")
            && cached_reload.contains("kept for up to 1 minute"),
        "cached load should show a visible cache-age notice: {cached_reload}"
    );
    // Refresh bypasses the 60-second item cache, updates it, and immediately reflects the fix.
    let (status, refreshed) = page(&w, "/vault-health?fresh=1").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !refreshed.contains("no expiry date"),
        "Refresh should re-read Key Vault live instead of showing stale cache: {refreshed}"
    );
    assert!(
        !refreshed.contains("came from cache"),
        "fresh load must not claim item lists came from cache: {refreshed}"
    );
    // Subsequent CSV download uses the refreshed cache.
    let (csv_status, csv_body) = page(&w, "/vault-health.csv").await;
    assert_eq!(csv_status, StatusCode::OK);
    assert!(!csv_body.contains("no expiry date"), "{csv_body}");
    // Single-vault page includes a vault-scoped Refresh link.
    let (_, single) = page(&w, "/vault-health?vault=kv-test").await;
    assert!(
        single.contains("href=\"/vault-health?vault=kv-test&#38;fresh=1\"")
            || single.contains("href=\"/vault-health?vault=kv-test&amp;fresh=1\""),
        "{single}"
    );
    // If access is revoked before Refresh, `?fresh=1` drops the old cache so
    // a subsequent CSV doesn't report stale pre-refresh Pass rows.
    *w.kv.state.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    let (_, after_revoke) = page(&w, "/vault-health?fresh=1").await;
    assert!(after_revoke.contains("Unknown"), "{after_revoke}");
    let (_, csv_after_revoke) = page(&w, "/vault-health.csv").await;
    assert!(
        !csv_after_revoke.contains("Secret expiry,Pass"),
        "failed refresh must not leave stale Pass cache behind: {csv_after_revoke}"
    );
    // Rapid consecutive `?fresh=1` beyond the per-session burst cap (2 per 10s)
    // is refused with 429 + Retry-After before hitting Key Vault again.
    let burst = w.get("/vault-health?fresh=1").await;
    assert_eq!(burst.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(burst.headers().contains_key("retry-after"));
    let burst_html = body_text(burst).await;
    assert!(
        burst_html.contains("Wait a moment before refreshing again")
            && burst_html.contains("Wait up to")
            && burst_html.contains("second")
            && burst_html.contains("cached item lists"),
        "{burst_html}"
    );
    assert!(
        burst_html.contains("href=\"/vault-health\""),
        "429 page should link back to the normal Vault health URL: {burst_html}"
    );
}

/// Concurrent `?fresh=1` requests from the same session are limited to one live
/// refresh at a time so one user hammering Refresh cannot flood Key Vault, and
/// a Key Vault 429 always renders Unknown, never Pass.
#[tokio::test]
async fn refresh_limits_concurrent_bursts_and_throttled_vault_shows_unknown() {
    let slow = std::sync::Arc::new(support::keyvault::KvState::default());
    slow.put("db-password", "x");
    *slow.delay.lock().unwrap() = std::time::Duration::from_millis(250);
    let w = support::world_of_vaults(
        vec![("kv-slow", slow.clone())],
        keyring::azure::fanout::Limits::STANDARD,
    )
    .await;
    *w.arm.state.vaults.lock().unwrap() = vec![healthy("kv-slow")];
    *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(true));

    let (r1, r2, r3) = tokio::join!(
        w.get("/vault-health?vault=kv-slow&fresh=1"),
        w.get("/vault-health?vault=kv-slow&fresh=1"),
        w.get("/vault-health?vault=kv-slow&fresh=1"),
    );
    let statuses = [r1.status(), r2.status(), r3.status()];
    assert_eq!(
        statuses.iter().filter(|&&s| s == StatusCode::OK).count(),
        1,
        "only one concurrent live refresh may run per session: {statuses:?}"
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|&&s| s == StatusCode::TOO_MANY_REQUESTS)
            .count(),
        2,
        "excess concurrent refreshes must fail fast with 429: {statuses:?}"
    );

    // When Key Vault returns 429, every Key Vault check renders Unknown, never Pass.
    *slow.delay.lock().unwrap() = std::time::Duration::ZERO;
    *slow.fail.lock().unwrap() = Some((429, "Throttled"));
    let (status, html) = page(&w, "/vault-health?vault=kv-slow&fresh=1").await;
    assert_eq!(status, StatusCode::OK);
    let row = row_statuses(&html, "kv-slow");
    for idx in [6, 7, 8, 10, 11] {
        assert_eq!(
            row[idx], "Unknown",
            "throttled Key Vault check {idx} must be Unknown, never Pass: {row:?}"
        );
    }
    assert!(html.contains("Azure was throttling requests"), "{html}");
}

/// A vault whose lists take too long still has an answer about its audit logs,
/// which comes from somewhere else. The lists go on being read, so that the
/// next page has them however long they took.
#[tokio::test]
async fn a_slow_vault_keeps_the_answers_that_came() {
    let slow = std::sync::Arc::new(support::keyvault::KvState::default());
    slow.put("db-password", "x");
    let took = std::time::Duration::from_millis;
    let limits = keyring::azure::fanout::Limits {
        concurrency: 6,
        vault_timeout: took(1000),
        deadline: took(5000),
    };
    let w = support::world_of_vaults(vec![("kv-slow", slow.clone())], limits).await;
    *w.arm.state.vaults.lock().unwrap() = vec![healthy("kv-slow")];
    *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(false));
    *slow.delay.lock().unwrap() = took(1300);
    let (_, html) = page(&w, "/vault-health").await;
    let said = issues(&html);
    assert!(said.contains("Secret expiry"), "{said}");
    assert!(!said.contains("Audit logs"), "that answer came: {said}");
    // The two that wait for the vault's own page were never tried.
    for later in ["Certificate renewal", "Key rotation"] {
        assert!(!said.contains(later), "{said}");
    }
    let mut said = String::new();
    for _ in 0..40 {
        tokio::time::sleep(took(100)).await;
        said = issues(&page(&w, "/vault-health").await.1);
        if said.contains("1 enabled secret has no expiry date") {
            return;
        }
    }
    panic!("never read: {said}");
}
