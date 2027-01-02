//! Access review: a page and a CSV per vault, with a row per secret,
//! certificate and key, against mock Key Vault, ARM and Log Analytics.

use crate::support;

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::json;
use support::{CRYPTO_USER, OWNER_ROLE, RawEvent, SECRETS_USER, settings_to, vault_row};

const VAULT: &str =
    "/subscriptions/sub-a/resourceGroups/rg-kv-test/providers/Microsoft.KeyVault/vaults/kv-test";
const ALICE: &str = "aaaaaaaa-0000-0000-0000-000000000001";
const BOB: &str = "dddddddd-0000-0000-0000-000000000004";
const CAROL: &str = "eeeeeeee-0000-0000-0000-000000000005";
const MI_APP: &str = "11111111-aaaa-4aaa-8aaa-111111111111";
const MI_OID: &str = "22222222-bbbb-4bbb-8bbb-222222222222";

fn a(scope: &str, role: &str, who: &str, kind: &str) -> (String, String, String, String) {
    (scope.into(), role.into(), who.into(), kind.into())
}

/// Words that would tell a reviewer an item is unused or safe to change.
const ASSURANCES: [&str; 8] = [
    "is unused",
    "isn't used",
    "not in use",
    "no one uses",
    "nobody uses",
    "nobody has access",
    "no one has access",
    "safe to",
];

fn no_assurance(text: &str) {
    let lower = text.to_ascii_lowercase().replace("&#39;", "'");
    for w in ASSURANCES {
        assert!(!lower.contains(w), "says {w:?}");
    }
}

/// kv-test with a secret, a certificate, a key, an untagged secret and a
/// disabled one; one workspace; access at the vault and on one item.
async fn world(dedicated: bool) -> support::World {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![vault_row("kv-test", "sub-a", true)];
    *w.arm.state.diagnostics.lock().unwrap() = Some(settings_to("logs", dedicated));
    let s = &w.kv.state;
    s.put_with("db-password", "Sup3r-S3cret", |v| {
        v.tags.insert("owner".into(), "alex@example.com".into());
        v.tags.insert(
            "notify".into(),
            "ops@example.com,=sum(1)@example.com".into(),
        );
        v.tags
            .insert("description".into(), "=HYPERLINK(\"x\") main db".into());
        v.tags.insert("rotation".into(), "rotator\u{202E}fn".into());
        v.tags.insert("rotation-last".into(), "2026-11-02".into());
        v.tags.insert("rotation-status".into(), "failed".into());
        v.exp = Some(1_900_000_000);
    });
    s.put("quiet", "x");
    s.put_with("off", "x", |v| {
        v.enabled = false;
        v.tags.insert("rotation".into(), "quarterly".into());
    });
    s.add_cert("web-tls", true, "UEZY");
    s.add_key_with("app-key", "RSA", |_| {});
    *w.arm.state.workspace_events.lock().unwrap() = vec![(
        "/workspaces/logs".into(),
        vec![
            RawEvent::long_ago("kv-test"),
            RawEvent::new(
                "kv-test",
                "2026-11-10T10:00:00Z",
                "alex@example.com",
                "SecretGet",
                "db-password",
                200,
            ),
            RawEvent::new(
                "kv-test",
                "2026-11-11T10:00:00Z",
                "",
                "SecretGet",
                "db-password",
                200,
            )
            .by_app(MI_APP, MI_OID, true),
            // Refused: not a use.
            RawEvent::new(
                "kv-test",
                "2026-11-12T10:00:00Z",
                "eve@example.com",
                "SecretGet",
                "db-password",
                403,
            ),
            // The certificate's private key, through its backing secret.
            RawEvent::new(
                "kv-test",
                "2026-11-09T10:00:00Z",
                "sam@example.com",
                "SecretGet",
                "web-tls",
                200,
            ),
            RawEvent::new(
                "kv-test",
                "2026-11-08T10:00:00Z",
                "kim@example.com",
                "KeySign",
                "app-key",
                200,
            ),
            // Another vault.
            RawEvent::new(
                "kv-other",
                "2026-11-12T10:00:00Z",
                "lee@example.com",
                "SecretGet",
                "quiet",
                200,
            ),
        ],
    )];
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.assignments = vec![
            a("/subscriptions/sub-a", OWNER_ROLE, ALICE, "User"),
            a(VAULT, SECRETS_USER, CAROL, "Group"),
            a(
                &format!("{VAULT}/secrets/db-password"),
                SECRETS_USER,
                BOB,
                "User",
            ),
        ];
    }
    w
}

async fn page(w: &support::World) -> String {
    let (status, html) = w.page("/v/kv-test/access/review").await;
    assert_eq!(status, StatusCode::OK);
    html.replace("&#39;", "'").replace("&#34;", "\"")
}

async fn get_csv(w: &support::World) -> (axum::http::HeaderMap, String) {
    let res = w.get("/v/kv-test/access/review.csv").await;
    assert_eq!(res.status(), StatusCode::OK);
    let h = res.headers().clone();
    (h, support::body_text(res).await)
}

/// The table row for one item.
fn row<'a>(html: &'a str, name: &str) -> &'a str {
    let start = html
        .find(&format!(">{name}</a>"))
        .unwrap_or_else(|| panic!("no row for {name}"));
    let rest = &html[start..];
    &rest[..rest.find("</tr>").unwrap()]
}

/// The CSV line for one item, split on the commas outside quotes.
fn line(csv: &str, name: &str) -> Vec<String> {
    let l = csv
        .lines()
        .find(|l| l.split(',').nth(2) == Some(name))
        .unwrap_or_else(|| panic!("no line for {name}"));
    cells(l)
}

fn cells(l: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut quoted = false;
    for c in l.chars() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(String::new()),
            c => out.last_mut().unwrap().push(c),
        }
    }
    out
}

fn notes(csv: &str) -> Vec<&str> {
    csv.lines()
        .filter(|l| {
            matches!(
                l.split(',').nth(1),
                Some("NOT READ" | "PARTIAL" | "NO EVENTS" | "FIRST EVENT" | "CUT OFF")
            ) || l.contains(",NOTE,Used by:")
                || l.contains(",NOTE,\"Used by:")
        })
        .collect()
}

#[tokio::test]
async fn page_and_csv_agree_row_for_row() {
    for dedicated in [true, false] {
        let w = world(dedicated).await;
        let html = page(&w).await;
        let (headers, csv) = get_csv(&w).await;
        assert!(html.contains("aria-current=\"page\">Access review</a>"));
        assert!(
            html.contains("aria-current=\"page\">Access</a>"),
            "Access in the nav"
        );

        // Headers: CSV, not cached, named by vault and date.
        assert_eq!(headers["content-type"], "text/csv; charset=utf-8");
        assert!(
            headers["cache-control"]
                .to_str()
                .unwrap()
                .contains("no-store")
        );
        let cd = headers["content-disposition"].to_str().unwrap();
        assert!(cd.starts_with("attachment; filename=\"keyring-access-review-kv-test-20"));
        assert!(cd.ends_with(".csv\""));
        assert!(csv.contains("\r\n"));
        assert!(csv.starts_with("Vault,Type,Name,Enabled,Expires (UTC),Owner,Notify,Description,Value changed (UTC),Days since,Band,Used by (last 90 days),Access on this item,Who has access,Rotation status,Rotated by,Last rotation\r\n"));

        // The same items, in the same order, on both.
        let names = ["db-password", "off", "quiet", "web-tls", "app-key"];
        let csv_names: Vec<String> = csv
            .lines()
            .skip(1)
            .filter(|l| {
                !l.contains(",NOT READ,") && !l.contains(",LOOKED AT,") && !l.contains(",NOTE,")
            })
            .map(|l| l.split(',').nth(2).unwrap().to_owned())
            .collect();
        let mut sorted = csv_names.clone();
        sorted.sort();
        let mut want: Vec<String> = names.iter().map(|s| s.to_string()).collect();
        want.sort();
        assert_eq!(sorted, want, "every item once, no backing secret or key");
        let mut last = 0;
        for n in &csv_names {
            let at = html.find(&format!(">{n}</a>")).unwrap();
            assert!(at > last, "{n} in the same order");
            last = at;
        }

        // db-password: owner, notify, description, expiry, users, access,
        // rotation, on both.
        let r = row(&html, "db-password");
        assert!(r.contains("mailto:alex@example.com"));
        assert!(r.contains("main db"));
        assert!(r.contains("alex@example.com <span class=\"muted\">(Person, 1,"));
        assert!(r.contains(&format!(
            "{MI_APP} <span class=\"muted\">(Managed identity, 1,"
        )));
        assert!(!r.contains("eve@example.com"), "refused reads don't count");
        assert!(r.contains(BOB) && r.contains("As the vault, and:"));
        assert!(
            !r.contains(CAROL) && !r.contains(ALICE),
            "vault-wide access is once, above"
        );
        assert!(r.contains("badge badge-error\">Failed"));
        assert!(!r.contains('\u{202E}'), "rotation tags are cleaned");
        // A `rotation` tag on its own may be a note: it names no rotator and
        // no result.
        let note = row(&html, "off");
        assert!(note.contains(">quarterly</span>"));
        assert!(!note.contains("By <span") && !note.contains("Unknown"));
        assert!(line(&csv, "off").ends_with(&[
            "No result".to_owned(),
            "quarterly".to_owned(),
            String::new()
        ]));
        let l = line(&csv, "db-password");
        assert_eq!(l[0], "kv-test");
        assert_eq!(l[1], "Secret");
        assert_eq!(l[3], "Yes");
        assert_eq!(l[4], "2030-03-17");
        assert_eq!(l[5], "alex@example.com");
        assert_eq!(l[6], "ops@example.com,=sum(1)@example.com");
        assert!(
            csv.contains(",\"'=HYPERLINK(\"\"x\"\") main db\","),
            "formula guarded and quoted"
        );
        assert!(l[11].contains("alex@example.com (Person"));
        assert!(l[11].contains(&format!("{MI_APP} (Managed identity, object ID {MI_OID}")));
        assert!(!l[11].contains("eve@example.com"));
        assert!(l[12].starts_with(&format!("{BOB} (User): Key Vault Secrets User")));
        // The complete column has the vault's and the item's.
        for who in [ALICE, CAROL, BOB] {
            assert!(l[13].contains(who), "{who} in Who has access");
        }
        assert!(l[13].contains("at Subscription /subscriptions/sub-a"));
        assert_eq!(l[14], "Failed");
        assert_eq!(l[15], "rotatorfn");
        assert_eq!(l[16], "2 Nov 2026");

        // A certificate counts reads of its backing secret; a key its
        // operations.
        assert!(row(&html, "web-tls").contains("sam@example.com"));
        assert!(line(&csv, "web-tls")[11].contains("sam@example.com"));
        assert!(row(&html, "app-key").contains("kim@example.com"));
        assert!(line(&csv, "app-key")[11].contains("kim@example.com"));

        // An item with no uses in a complete answer: neutral words.
        assert!(row(&html, "quiet").contains("None found"));
        assert!(row(&html, "quiet").contains("As the vault"));
        assert!(
            !row(&html, "quiet").contains("lee@example.com"),
            "another vault"
        );
        let q = line(&csv, "quiet");
        assert_eq!(q[11], "None found in the available logs");
        assert_eq!(q[12], "As the vault");
        assert_eq!(q[14], "Not tagged");
        assert_eq!(line(&csv, "off")[3], "No");
        assert!(row(&html, "off").contains("Disabled"));

        // Vault-wide access once, above the table.
        let above = &html[..html.find("review-caption").unwrap()];
        assert!(above.contains(ALICE) && above.contains(CAROL));
        assert!(!above.contains(BOB), "item-scoped access is on its row");

        // Nothing was missed. What was looked at comes last, with what a
        // log can't show, and isn't taken for something not read.
        assert_eq!(notes(&csv), Vec::<&str>::new());
        let last = csv.lines().last().unwrap();
        assert!(last.starts_with(
            "kv-test,LOOKED AT,\"Used by: the last 90 days in 1 of 1 Log Analytics workspace"
        ));
        assert!(last.contains("past the workspace's retention, is there"));
        assert!(html.contains("Looked at: the last 90 days in 1 of 1 Log Analytics workspace"));

        // One query, as the person, and no value read.
        let queries = w.arm.state.audit_queries.lock().unwrap().clone();
        assert_eq!(
            queries.len(),
            2,
            "one per workspace, for the page and the CSV"
        );
        assert!(queries[0].starts_with("let vaultName = \"kv-test\";\n"));
        assert!(queries[0].contains("ago(90d)"));
        for b in w.arm.state.audit_bearers.lock().unwrap().iter() {
            assert!(b.starts_with("Bearer obo:https://api.loganalytics.io/.default"));
        }
        for b in w.arm.state.authz.lock().unwrap().bearers.iter() {
            assert!(b.starts_with("Bearer obo:"), "{b}");
        }
        assert!(w.kv.state.value_reads().is_empty());
        assert!(!html.contains("Sup3r-S3cret") && !csv.contains("Sup3r-S3cret"));
        assert!(!html.contains("UEZY") && !csv.contains("UEZY"));
        no_assurance(&html);
        no_assurance(&csv);
    }
}

#[tokio::test]
async fn one_query_per_workspace_however_many_items() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![vault_row("kv-test", "sub-a", true)];
    *w.arm.state.diagnostics.lock().unwrap() = Some(json!({"value": [
        settings_to("logs", true)["value"][0].clone(),
        settings_to("logs-b", false)["value"][0].clone(),
    ]}));
    for i in 0..60 {
        w.kv.state.put(&format!("s-{i:02}"), "x");
    }
    let events = vec![
        RawEvent::long_ago("kv-test"),
        RawEvent::new(
            "kv-test",
            "2026-11-10T10:00:00Z",
            "alex@example.com",
            "SecretGet",
            "s-07",
            200,
        ),
    ];
    *w.arm.state.workspace_events.lock().unwrap() = vec![
        ("/workspaces/logs".into(), events.clone()),
        ("/workspaces/logs-b".into(), events),
    ];
    let html = page(&w).await;
    let queries = w.arm.state.audit_queries.lock().unwrap().clone();
    assert_eq!(queries.len(), 2, "one per workspace, not one per item");
    assert!(queries.iter().any(|q| q.contains("AZKVAuditLogs")));
    assert!(queries.iter().any(|q| q.contains("AzureDiagnostics")));
    for q in &queries {
        assert!(!q.contains("s-07") && !q.contains("itemName"));
    }
    assert!(html.contains("in 2 of 2 Log Analytics workspaces"));
    // Each workspace has a full copy of the log: one read, not two.
    assert!(row(&html, "s-07").contains("(Person, 1,"));
}

/// A vault that logs to two workspaces has a copy in each. One that has nothing
/// from it can't vouch for what the other doesn't have.
#[tokio::test]
async fn a_workspace_with_nothing_from_the_vault_is_named() {
    let quiet = "1 of 2 Log Analytics workspaces this vault logs to had no events";
    for both in [true, false] {
        let w = support::world().await;
        *w.arm.state.vaults.lock().unwrap() = vec![vault_row("kv-test", "sub-a", true)];
        *w.arm.state.diagnostics.lock().unwrap() = Some(json!({"value": [
            settings_to("logs", true)["value"][0].clone(),
            settings_to("logs-b", false)["value"][0].clone(),
        ]}));
        w.kv.state.put("db", "x");
        let read = RawEvent::days_ago(1);
        let events = vec![
            RawEvent::long_ago("kv-test"),
            used(read, "alex@example.com", "db"),
        ];
        let mut all = vec![("/workspaces/logs".to_owned(), events.clone())];
        if both {
            all.push(("/workspaces/logs-b".to_owned(), events));
        }
        *w.arm.state.workspace_events.lock().unwrap() = all;
        let html = page(&w).await;
        assert!(row(&html, "db").contains("alex@example.com"));
        assert_eq!(html.contains(quiet), !both, "{html}");
        *w.arm.state.used_by_partial.lock().unwrap() = true;
        let html = page(&w).await;
        let (_, csv) = get_csv(&w).await;
        for output in [&html, &csv] {
            assert!(output.contains("alex@example.com"));
            assert!(output.contains("only part of the answer"));
            assert!(!output.contains(quiet));
        }
    }
}

#[tokio::test]
async fn caps_are_said_on_the_page_and_in_the_csv() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![vault_row("kv-test", "sub-a", true)];
    *w.arm.state.diagnostics.lock().unwrap() = Some(settings_to("logs", true));
    w.kv.state.put("busy", "x");
    w.kv.state.put("other", "x");
    let mut events: Vec<RawEvent> = (0..25)
        .map(|i| {
            RawEvent::new(
                "kv-test",
                &format!("2026-11-{:02}T10:00:00Z", i + 1),
                &format!("p{i:02}@example.com"),
                "SecretGet",
                "busy",
                200,
            )
        })
        .collect();
    // Enough item and caller pairs to pass the overall cap: one use each
    // of many items the vault no longer has, sorting after "busy".
    let max = keyring::azure::access_review::MAX_ROWS;
    for i in 0..max {
        events.push(RawEvent::new(
            "kv-test",
            "2026-11-01T10:00:00Z",
            "",
            "SecretGet",
            &format!("zz-{i:04}"),
            200,
        ));
    }
    w.kv.state.put("zz-9999", "x");
    *w.arm.state.workspace_events.lock().unwrap() = vec![("/workspaces/logs".into(), events)];
    let html = page(&w).await;
    let busy = row(&html, "busy");
    assert_eq!(busy.matches("(Person,").count(), 20, "the 20 most recent");
    assert!(busy.contains("p24@example.com") && !busy.contains("p04@example.com"));
    assert!(busy.contains("More not listed"));
    assert!(html.contains(&format!("more than {max} item and caller pairs")));
    let (_, csv) = get_csv(&w).await;
    let b = line(&csv, "busy");
    assert!(
        csv.lines()
            .any(|l| l.starts_with("kv-test,CUT OFF,") && l.contains("item and caller pairs"))
    );
    assert!(
        !csv.lines()
            .any(|l| l.starts_with("kv-test,NOT READ,") && l.contains("item and caller pairs"))
    );
    assert!(b[11].contains("and more: only the 20 most recent are listed"));
    assert!(
        notes(&csv)
            .iter()
            .any(|n| n.contains(&format!("more than {max} item and caller pairs")))
    );
    // Past where the answer was cut: not known, never "none found".
    assert_eq!(
        line(&csv, "zz-9999")[11],
        "NOT KNOWN: see the notes at the end"
    );
    // "other" wasn't used: with a gap in the log, it's not known rather
    // than none.
    assert_eq!(
        line(&csv, "other")[11],
        "NOT KNOWN: see the notes at the end"
    );
    assert!(row(&html, "other").contains("Not known"));
}

fn used(time: String, who: &str, item: &str) -> RawEvent {
    RawEvent::new("kv-test", &time, who, "SecretGet", item, 200)
}

/// A setting turned on, or a retention, of less than the 90 days: what was
/// read back then isn't there, so no cell and no file may speak for it.
#[tokio::test]
async fn a_log_that_starts_late_says_since_when() {
    let w = world(true).await;
    *w.arm.state.workspace_events.lock().unwrap() = vec![(
        "/workspaces/logs".into(),
        vec![
            used(RawEvent::days_ago(20), "sam@example.com", "db-password"),
            used(RawEvent::days_ago(3), "alex@example.com", "db-password"),
        ],
    )];
    let day = keyring::dates::format_date(support::now_unix() - 20 * 86_400);
    let html = page(&w).await;
    assert!(row(&html, "quiet").contains(&format!(">None found since {day}<")));
    let why = format!(
        "The first event from this vault in the last 90 days is from {day}. If its log starts there, the report can't tell who used anything before then."
    );
    assert!(html.contains(&why), "{html}");
    assert!(row(&html, "db-password").contains("sam@example.com"));
    let (_, csv) = get_csv(&w).await;
    assert_eq!(
        line(&csv, "quiet")[11],
        format!(
            "None found in the available logs, whose first event is from {}",
            support::iso_date_in_days(-20)
        )
    );
    assert!(notes(&csv).iter().any(|n| n.contains(&why)), "{csv}");
    no_assurance(&html);
    no_assurance(&csv);
}

/// A diagnostic setting changed from one table to the other leaves what was
/// logged before in the first. Both count, and nothing twice.
#[tokio::test]
async fn reads_from_before_a_change_of_table_are_found() {
    for (dedicated, old, new) in [
        (true, "AzureDiagnostics", "AZKVAuditLogs"),
        (false, "AZKVAuditLogs", "AzureDiagnostics"),
    ] {
        for moved in [true, false] {
            let w = world(dedicated).await;
            let mut events = vec![
                RawEvent::long_ago("kv-test").in_table(old),
                used(RawEvent::days_ago(60), "sam@example.com", "quiet").in_table(old),
                used(RawEvent::days_ago(50), "alex@example.com", "db-password").in_table(old),
                // Both were on for a day.
                used(RawEvent::days_ago(9), "alex@example.com", "db-password").in_table(old),
            ];
            if moved {
                events.extend([
                    used(RawEvent::days_ago(10), "alex@example.com", "db-password").in_table(new),
                    used(RawEvent::days_ago(9), "alex@example.com", "db-password").in_table(new),
                ]);
            }
            *w.arm.state.workspace_events.lock().unwrap() =
                vec![("/workspaces/logs".into(), events)];
            let html = page(&w).await;
            assert!(row(&html, "quiet").contains("sam@example.com"), "{old}");
            let n = if moved { 3 } else { 2 };
            assert!(
                row(&html, "db-password").contains(&format!("(Person, {n},")),
                "{old}: {}",
                row(&html, "db-password")
            );
            assert!(row(&html, "web-tls").contains(">None found<"), "{old}");
            let queries = w.arm.state.audit_queries.lock().unwrap().clone();
            assert_eq!(queries.len(), 2, "one for each table");
        }
    }
}

/// Each "used by" gap: said once at the top, every empty cell "Not known"
/// on the page and in the CSV, never "None found".
async fn check_usage_gap(w: &support::World, top: &str) {
    let html = page(w).await;
    assert!(html.contains(top), "page says {top:?}");
    assert!(row(&html, "quiet").contains("Not known"));
    assert!(!html.contains(">None found<"));
    let (_, csv) = get_csv(w).await;
    assert!(
        notes(&csv).iter().any(|n| n.contains(top)),
        "csv says {top:?}: {csv}"
    );
    assert_eq!(
        line(&csv, "quiet")[11],
        "NOT KNOWN: see the notes at the end"
    );
    assert!(!csv.contains("None found"));
    no_assurance(&html);
    no_assurance(&csv);
}

#[tokio::test]
async fn no_diagnostic_setting() {
    let w = world(true).await;
    *w.arm.state.diagnostics.lock().unwrap() = Some(json!({"value": []}));
    check_usage_gap(
        &w,
        "This vault doesn't send its audit log to a Log Analytics workspace",
    )
    .await;
    assert!(w.arm.state.audit_queries.lock().unwrap().is_empty());
}

#[tokio::test]
async fn diagnostic_settings_not_readable() {
    let w = world(true).await;
    *w.arm.state.diagnostics.lock().unwrap() = None;
    check_usage_gap(&w, "You can't read this vault's diagnostic settings").await;
}

#[tokio::test]
async fn a_workspace_the_person_cant_read() {
    let w = world(true).await;
    *w.arm.state.audit_fail_workspace.lock().unwrap() = vec![("/workspaces/logs".into(), 403)];
    check_usage_gap(
        &w,
        "You don't have access to the Log Analytics workspace this vault logs to",
    )
    .await;
}

#[tokio::test]
async fn no_events_from_the_vault_yet() {
    let w = world(true).await;
    *w.arm.state.workspace_events.lock().unwrap() = vec![("/workspaces/logs".into(), vec![])];
    check_usage_gap(&w, "No audit events from this vault have arrived").await;
}

#[tokio::test]
async fn a_missing_table_is_no_events_yet() {
    let w = world(true).await;
    *w.arm.state.audit_fail_workspace.lock().unwrap() = vec![("/workspaces/logs".into(), 400)];
    check_usage_gap(&w, "No audit events from this vault have arrived").await;
}

#[tokio::test]
async fn a_partial_answer() {
    let w = world(true).await;
    *w.arm.state.used_by_partial.lock().unwrap() = true;
    check_usage_gap(&w, "Log Analytics returned only part of the answer").await;
    let (_, csv) = get_csv(&w).await;
    assert!(csv.contains("kv-test,PARTIAL,Used by: Log Analytics"));
    assert!(!csv.contains("kv-test,NOT READ,"));
    assert!(csv.contains("0 complete, 1 partial, 0 not read"));
    assert!(csv.lines().all(|l| cells(l).len() == 17));
    // What was found still shows, with a warning that there may be more.
    let l = line(&csv, "db-password");
    assert!(l[11].contains("alex@example.com") && l[11].contains("there may be others"));
}

#[tokio::test]
async fn one_of_two_workspaces_failing() {
    let w = world(true).await;
    *w.arm.state.diagnostics.lock().unwrap() = Some(json!({"value": [
        settings_to("logs", true)["value"][0].clone(),
        settings_to("logs-b", false)["value"][0].clone(),
    ]}));
    *w.arm.state.audit_fail_workspace.lock().unwrap() = vec![("/workspaces/logs-b".into(), 500)];
    check_usage_gap(
        &w,
        "1 of 2 Log Analytics workspaces this vault logs to couldn't be read",
    )
    .await;
    let html = page(&w).await;
    assert!(html.contains("in 1 of 2 Log Analytics workspaces"));
}

#[tokio::test]
async fn two_workspaces_failing_in_their_own_ways() {
    let w = world(true).await;
    *w.arm.state.diagnostics.lock().unwrap() = Some(json!({"value": [
        settings_to("logs-a", true)["value"][0].clone(),
        settings_to("logs-b", false)["value"][0].clone(),
    ]}));
    let access = "You don't have access to the Log Analytics workspace";
    let gone = "wasn't found";
    for (a, b, denied, missing) in [
        (403, 404, true, false),
        (404, 403, true, false),
        (404, 404, false, true),
        (404, 500, false, false),
        (500, 404, false, false),
        (403, 500, false, false),
    ] {
        *w.arm.state.audit_fail_workspace.lock().unwrap() = vec![
            ("/workspaces/logs-a".into(), a),
            ("/workspaces/logs-b".into(), b),
        ];
        let html = page(&w).await;
        assert_eq!(html.contains(access), denied, "{a}, {b}: {html}");
        assert_eq!(html.contains(gone), missing, "{a}, {b}: {html}");
    }
}

#[tokio::test]
async fn a_slow_workspace_still_returns_the_page() {
    let w = support::world_within(keyring::azure::fanout::Limits {
        concurrency: 2,
        vault_timeout: Duration::from_millis(300),
        deadline: Duration::from_secs(2),
    })
    .await;
    *w.arm.state.vaults.lock().unwrap() = vec![vault_row("kv-test", "sub-a", true)];
    *w.arm.state.diagnostics.lock().unwrap() = Some(settings_to("logs", true));
    w.kv.state.put("quiet", "x");
    *w.arm.state.workspace_delay.lock().unwrap() =
        vec![("/workspaces/logs".into(), Duration::from_secs(5))];
    let start = std::time::Instant::now();
    check_usage_gap(&w, "so Keyring can't tell who used these items").await;
    assert!(start.elapsed() < Duration::from_secs(10));
    // Beside one that is gone, the slow one is what a refresh can mend.
    *w.arm.state.diagnostics.lock().unwrap() = Some(json!({"value": [
        settings_to("logs-a", true)["value"][0].clone(),
        settings_to("logs-b", false)["value"][0].clone(),
    ]}));
    *w.arm.state.workspace_delay.lock().unwrap() =
        vec![("/workspaces/logs-a".into(), Duration::from_secs(5))];
    *w.arm.state.audit_fail_workspace.lock().unwrap() = vec![("/workspaces/logs-b".into(), 404)];
    check_usage_gap(&w, "didn't answer in time").await;
}

/// Each access gap: said at the top, the column "Not known", never an
/// empty "nobody".
#[tokio::test]
async fn access_that_cant_be_read() {
    // Role assignments refused.
    let w = world(true).await;
    w.arm.state.authz.lock().unwrap().assignments_forbidden = true;
    let html = page(&w).await;
    assert!(html.contains("You can't read the role assignments here"));
    assert!(row(&html, "db-password").contains("Not known"));
    assert!(!row(&html, "quiet").contains("As the vault"));
    let (_, csv) = get_csv(&w).await;
    let l = line(&csv, "quiet");
    assert_eq!(l[12], "NOT KNOWN: see the notes at the end");
    assert!(l[13].starts_with("NOT KNOWN: role assignments couldn't be read"));
    assert!(
        notes(&csv)
            .iter()
            .any(|n| n.contains("Access: You can't read the role assignments here"))
    );
    no_assurance(&html);

    // The vault resource refused.
    let w = world(true).await;
    w.arm.state.authz.lock().unwrap().vault_forbidden = true;
    let html = page(&w).await;
    assert!(html.contains("You can't read this vault's settings in Azure"));
    let (_, csv) = get_csv(&w).await;
    assert_eq!(
        line(&csv, "quiet")[13],
        "NOT KNOWN: see the notes at the end"
    );
    assert!(
        notes(&csv)
            .iter()
            .any(|n| n.contains("Access: You can't read this vault's settings"))
    );

    // Role definitions and eligibility not read: said, and the roles
    // marked.
    let w = world(true).await;
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.definitions_status = Some(500);
        m.eligible_status = Some(403);
    }
    let html = page(&w).await;
    assert!(html.contains("Role not read"));
    assert!(html.contains("Eligible (PIM) assignments aren't listed"));
    let (_, csv) = get_csv(&w).await;
    assert!(line(&csv, "quiet")[13].contains("Role not read"));
    assert!(
        notes(&csv)
            .iter()
            .any(|n| n.contains("Eligible (PIM) assignments aren't listed"))
    );
    assert!(notes(&csv).iter().any(|n| n.contains("couldn't look up")));
}

/// Somebody who can turn a role on for one item is on that item's row, as on
/// the item's own page, and a role for keys isn't on a secret's.
#[tokio::test]
async fn each_row_has_who_can_reach_that_item() {
    let w = world(true).await;
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.assignments = vec![
            a(VAULT, CRYPTO_USER, CAROL, "Group"),
            // Given on the certificate's secret, where it opens nothing.
            a(
                &format!("{VAULT}/secrets/web-tls"),
                CRYPTO_USER,
                MI_OID,
                "User",
            ),
        ];
        m.eligible = vec![
            a(&format!("{VAULT}/secrets/quiet"), SECRETS_USER, BOB, "User"),
            a(VAULT, SECRETS_USER, ALICE, "User"),
        ];
    }
    let html = page(&w).await;
    let quiet = row(&html, "quiet");
    assert!(quiet.contains(BOB) && quiet.contains("Eligible"), "{quiet}");
    assert!(!row(&html, "db-password").contains(BOB));
    assert_eq!(
        html.matches(ALICE).count(),
        2,
        "once above the table, with its link"
    );
    assert!(!html.contains(MI_OID));
    let (_, csv) = get_csv(&w).await;
    let q = line(&csv, "quiet");
    assert!(q[12].contains(&format!(
        "{BOB} (User): Key Vault Secrets User, eligible at This item"
    )));
    assert!(q[13].contains(BOB) && q[13].contains(ALICE));
    for (name, keys_role) in [("quiet", false), ("app-key", true), ("web-tls", true)] {
        let l = line(&csv, name);
        assert_eq!(l[13].contains(CAROL), keys_role, "{name}: {}", l[13]);
        assert_eq!(
            l[13].contains(ALICE),
            name != "app-key",
            "{name}: {}",
            l[13]
        );
        assert!(!l[12].contains(MI_OID) && !l[13].contains(MI_OID));
    }
    assert_eq!(notes(&csv), Vec::<&str>::new());
    assert!(csv.contains("kv-test,NOTE,\"Access: Keyring doesn't read deny assignments"));

    // Roles on what has no row, for having been deleted or not listed, are
    // counted, and the file of everybody's access has them.
    assert!(!html.contains("on no row here"), "{html}");
    let gone = a(
        &format!("{VAULT}/secrets/gone"),
        SECRETS_USER,
        CAROL,
        "User",
    );
    let reach_nothing = a(&format!("{VAULT}/keys/gone"), SECRETS_USER, CAROL, "User");
    let before = w.arm.state.authz.lock().unwrap().assignments.clone();
    w.arm
        .state
        .authz
        .lock()
        .unwrap()
        .assignments
        .extend([gone, reach_nothing]);
    let says = "1 role on a single item is on no row here, because the item couldn't be listed or was deleted.";
    let html = page(&w).await;
    assert!(html.contains(says), "{html}");
    let (_, noted) = get_csv(&w).await;
    assert_eq!(notes(&noted).len(), 1, "{noted}");
    let all = support::body_text(w.get("/v/kv-test/access.csv").await).await;
    assert!(all.contains("/secrets/gone,"), "{all}");
    w.arm.state.authz.lock().unwrap().assignments = before;

    // Azure refuses the list of what is below the vault: said, and the rest
    // still shows.
    w.arm.state.authz.lock().unwrap().eligible_below_status = Some(400);
    let html = page(&w).await;
    let why = "Eligible (PIM) roles given on a single item aren't listed: Azure returned an error. The item's own page has them.";
    assert!(html.contains(why));
    assert!(html.contains(ALICE) && !html.contains(BOB));
    let (_, csv) = get_csv(&w).await;
    assert!(notes(&csv).iter().any(|n| n.contains(why)), "{csv}");
}

/// A secret, a certificate and a key can have one name. A role on one of them
/// is on its row and no other's, but a certificate's secret and key are its
/// own.
#[tokio::test]
async fn a_role_is_on_the_row_of_the_item_it_was_given_on() {
    const DAVE: &str = "ffffffff-0000-0000-0000-000000000006";
    let w = world(true).await;
    w.kv.state.put("app-key", "x");
    w.arm.state.authz.lock().unwrap().assignments = vec![
        a(
            &format!("{VAULT}/secrets/app-key"),
            SECRETS_USER,
            BOB,
            "User",
        ),
        a(&format!("{VAULT}/keys/app-key"), CRYPTO_USER, CAROL, "User"),
        a(
            &format!("{VAULT}/secrets/web-tls"),
            SECRETS_USER,
            DAVE,
            "User",
        ),
    ];
    let (_, csv) = get_csv(&w).await;
    let on = |kind: &str, name: &str| {
        let start = format!("kv-test,{kind},{name},");
        csv.lines()
            .find(|l| l.starts_with(&start))
            .unwrap_or_else(|| panic!("no {kind} {name}: {csv}"))
    };
    for (kind, name, who) in [
        ("Secret", "app-key", BOB),
        ("Key", "app-key", CAROL),
        ("Certificate", "web-tls", DAVE),
    ] {
        let line = on(kind, name);
        for person in [BOB, CAROL, DAVE] {
            assert_eq!(line.contains(person), person == who, "{line}");
        }
    }
}

/// A condition narrows what a role allows, so a role with one is never shown
/// as if it had none.
#[tokio::test]
async fn a_role_with_a_condition_says_so() {
    let w = world(true).await;
    w.arm.state.authz.lock().unwrap().conditional = vec![BOB.into()];
    let with = |html: &str, who: &str| {
        let at = html.find(who).expect(who);
        let end = html[at..].find("</tr>").unwrap();
        html[at..at + end].contains("(with a condition)")
    };
    let html = page(&w).await;
    assert!(with(&html, BOB) && !with(&html, CAROL), "{html}");
    let (_, csv) = get_csv(&w).await;
    let bob = &line(&csv, "db-password")[12];
    assert!(
        bob.contains("Key Vault Secrets User, with a condition"),
        "{bob}"
    );
    let (_, html) = w.page("/v/kv-test/secrets/db-password").await;
    assert!(with(&html, BOB) && !with(&html, CAROL), "{html}");
    let csv = support::body_text(w.get("/v/kv-test/access.csv").await).await;
    let row = csv.lines().find(|l| l.starts_with(CAROL)).unwrap();
    assert!(row.ends_with(",No,secrets only"), "{row}");
}

#[tokio::test]
async fn an_access_policy_vault() {
    let w = world(true).await;
    *w.arm.state.vaults.lock().unwrap() = vec![vault_row("kv-test", "sub-a", false)];
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.policies.insert(
            "kv-test".into(),
            json!([
                {"tenantId": support::TENANT, "objectId": ALICE, "permissions": {"secrets": ["Get", "List"], "keys": [], "certificates": []}},
                {"tenantId": support::TENANT, "objectId": BOB, "permissions": {"keys": ["sign"]}}
            ]),
        );
        m.assignments = vec![a("/subscriptions/sub-a", OWNER_ROLE, CAROL, "User")];
    }
    let html = page(&w).await;
    assert!(html.contains("uses <strong>access policies</strong>"));
    assert!(html.contains("Reads secret values"));
    let (_, csv) = get_csv(&w).await;
    let s = line(&csv, "quiet");
    assert!(s[13].contains(&format!("{ALICE}: access policy, read values, list")));
    assert!(
        !s[13].contains(BOB),
        "a keys-only policy doesn't reach a secret"
    );
    assert!(s[13].contains(&format!("{CAROL} (User): Owner, can grant itself access")));
    // A certificate's private key is read through its secret and used
    // through its key, so policies on those reach it.
    let c = line(&csv, "web-tls");
    assert!(
        c[13].contains(&format!(
            "{ALICE}: access policy, read values, list (on its secret, which holds the private key)"
        )),
        "{}",
        c[13]
    );
    assert!(c[13].contains(&format!("{BOB}: access policy, sign (on its key)")));
    let k = line(&csv, "app-key");
    assert!(k[13].contains(&format!("{BOB}: access policy, sign")));
    assert!(!k[13].contains(ALICE));
}

#[tokio::test]
async fn a_vault_with_no_items() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![vault_row("kv-test", "sub-a", true)];
    *w.arm.state.diagnostics.lock().unwrap() = Some(settings_to("logs", true));
    let html = page(&w).await;
    assert!(html.contains("This vault has no secrets, certificates or keys you can list."));
    assert!(!html.contains("review-caption\">"));
    let (_, csv) = get_csv(&w).await;
    let about = |l: &&str| {
        [",NOT READ,", ",LOOKED AT,", ",NOTE,", ",NO EVENTS,"]
            .iter()
            .any(|n| l.contains(n))
    };
    assert_eq!(csv.lines().filter(|l| !about(l)).count(), 1);
}

#[tokio::test]
async fn lists_that_cant_be_read_are_said() {
    let w = world(true).await;
    *w.kv.state.fail.lock().unwrap() = Some((403, "Forbidden"));
    let html = page(&w).await;
    assert!(
        html.contains("couldn't be listed: You don't have a Key Vault role or access policy on it")
    );
    assert!(html.contains("Keyring couldn't list this vault's secrets"));
    assert!(html.contains("Items <span class=\"muted\">(not read)</span>"));
    assert!(!html.contains("Items <span class=\"muted\">(0)"));
    let (_, csv) = get_csv(&w).await;
    assert!(
        notes(&csv)
            .iter()
            .any(|n| n.contains("Items not read aren't in this file"))
    );
}

#[tokio::test]
async fn many_item_assignments_are_capped_in_the_csv_cell() {
    let w = world(true).await;
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        for i in 0..55 {
            m.assignments.push(a(
                VAULT,
                SECRETS_USER,
                &format!("ffffffff-0000-0000-0000-{i:012}"),
                "User",
            ));
        }
    }
    let (_, csv) = get_csv(&w).await;
    let l = line(&csv, "quiet");
    assert!(
        l[13].ends_with("more: see the vault's Access CSV for the full list"),
        "{}",
        l[13]
    );
}

/// The page shows a hundred items at a time, and the CSV has them all.
#[tokio::test]
async fn a_long_review_is_paged() {
    let w = support::world().await;
    for i in 0..130 {
        w.kv.state.put(&format!("s{i:03}"), "x");
    }
    let rows = |html: &str| {
        html.matches("<th scope=\"row\" class=\"item-name\">")
            .count()
    };
    let html = page(&w).await;
    assert_eq!(rows(&html), 100);
    assert!(html.contains("Items <span class=\"muted\">(130)</span>"));
    assert!(html.contains("Page 1 of 2, items 1 to 100"), "{html}");
    let next = "/v/kv-test/access/review?page=2#review-items-heading";
    assert!(html.contains(&format!("<a href=\"{next}\">Next</a>")));
    let (_, html) = w.page("/v/kv-test/access/review?page=2").await;
    assert_eq!(rows(&html), 30);
    assert!(html.contains(">s129</a>") && !html.contains(">s099</a>"));
    let (_, csv) = get_csv(&w).await;
    assert_eq!(csv.matches("kv-test,Secret,s").count(), 130);
}

#[tokio::test]
async fn reached_from_the_access_page() {
    let w = world(true).await;
    let (_, html) = w.page("/v/kv-test/access").await;
    assert!(html.contains("href=\"/v/kv-test/access/review\">Access review</a>"));
    let res = w.get("/v/bad%20name/access/review").await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn incomplete_usage_without_rows_is_unknown() {
    let w = world(true).await;
    w.arm.state.workspace_events.lock().unwrap().clear();
    *w.arm.state.used_by_partial.lock().unwrap() = true;
    check_usage_gap(&w, "The audit log could not be read completely").await;
    let (_, csv) = get_csv(&w).await;
    for output in [page(&w).await, csv] {
        assert!(!output.contains("No audit events from this vault have arrived"));
        assert!(!output.contains("check its diagnostic setting"));
        assert!(output.contains("Retry the query"));
        assert!(!output.contains("Log Analytics Reader"));
    }
}

#[tokio::test]
async fn denied_and_quiet_workspaces_offer_the_reader_role() {
    let w = world(true).await;
    w.arm.state.workspace_events.lock().unwrap().clear();
    *w.arm.state.diagnostics.lock().unwrap() = Some(json!({"value": [
        settings_to("logs", true)["value"][0].clone(),
        settings_to("logs-b", false)["value"][0].clone(),
    ]}));
    *w.arm.state.audit_fail_workspace.lock().unwrap() = vec![("/workspaces/logs-b".into(), 403)];
    check_usage_gap(&w, "Log Analytics Reader").await;
    let (_, csv) = get_csv(&w).await;
    for output in [page(&w).await, csv] {
        assert!(output.contains("The audit log could not be read completely"));
        assert!(!output.contains("Retry the query"));
        assert!(!output.contains("No audit events from this vault have arrived"));
    }
}

#[tokio::test]
async fn a_partial_inventory_names_the_missing_list_even_when_the_others_are_empty() {
    use support::fault::{Broken, Fault};
    for populated in [true, false] {
        let w = support::world().await;
        *w.arm.state.vaults.lock().unwrap() = vec![vault_row("kv-test", "sub-a", true)];
        if populated {
            w.kv.state.put("visible", "x");
        }
        *w.kv.state.fault.lock().unwrap() = Some(Fault::at("/keys", Broken::Status(403)));
        let html = page(&w).await;
        let listed = usize::from(populated);
        assert!(
            html.contains(&format!("({listed} listed, missing keys)")),
            "{html}"
        );
        assert!(!html.contains("This vault has no secrets"));
        assert_eq!(html.contains(">visible</a>"), populated);
        let (_, csv) = get_csv(&w).await;
        assert!(
            csv.lines()
                .any(|l| l.starts_with("kv-test,PARTIAL,") && l.contains("Missing lists: keys")),
            "{csv}"
        );
        assert!(csv.lines().all(|l| cells(l).len() == 17));
    }
}

#[tokio::test]
async fn sign_off_marks_unread_eligibility_beside_each_item() {
    for active in [false, true] {
        for below_only in [false, true] {
            let w = world(true).await;
            {
                let mut m = w.arm.state.authz.lock().unwrap();
                if !active {
                    m.assignments.clear();
                }
                m.eligible = vec![a(
                    &format!("{VAULT}/secrets/quiet"),
                    SECRETS_USER,
                    BOB,
                    "User",
                )];
                if below_only {
                    m.eligible_below_status = Some(403);
                } else {
                    m.eligible_status = Some(403);
                }
            }
            let (_, csv) = get_csv(&w).await;
            for item in ["quiet", "db-password"] {
                let cell = &line(&csv, item)[13];
                assert!(
                    cell.contains("eligible assignments couldn't be read"),
                    "{cell}"
                );
                assert!(!cell.contains("No role assignment"));
                assert_eq!(cell.contains(ALICE), active);
            }
        }
    }
}

#[tokio::test]
async fn access_review_csv_includes_vault_access_rows_when_no_matching_items() {
    // 1. Empty vault with a vault-wide role assignment.
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![vault_row("kv-test", "sub-a", true)];
    *w.arm.state.diagnostics.lock().unwrap() = Some(settings_to("logs", true));
    w.arm.state.authz.lock().unwrap().assignments = vec![a(VAULT, SECRETS_USER, ALICE, "User")];
    let (_, csv) = get_csv(&w).await;
    assert!(
        csv.lines()
            .any(|l| l.starts_with("kv-test,VAULT ACCESS,") && l.contains(ALICE)),
        "empty vault must still report vault-wide access in CSV: {csv}"
    );
    assert!(csv.lines().all(|l| cells(l).len() == 17));

    // 2. Reader-only auditor (items return 403) with a vault-wide role assignment.
    let w = world(true).await;
    *w.kv.state.fail.lock().unwrap() = Some((403, "Forbidden"));
    let (_, csv) = get_csv(&w).await;
    assert!(
        csv.lines()
            .any(|l| l.starts_with("kv-test,VAULT ACCESS,") && l.contains(ALICE)),
        "Reader-only CSV must still report vault-wide access: {csv}"
    );
    assert!(csv.lines().all(|l| cells(l).len() == 17));

    // 3. Vault containing only secrets, while a principal holds a keys-only vault role.
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![vault_row("kv-test", "sub-a", true)];
    *w.arm.state.diagnostics.lock().unwrap() = Some(settings_to("logs", true));
    w.kv.state.put("only-secret", "v");
    w.arm.state.authz.lock().unwrap().assignments = vec![
        a(VAULT, SECRETS_USER, ALICE, "User"),
        a(VAULT, CRYPTO_USER, CAROL, "Group"),
    ];
    let (_, csv) = get_csv(&w).await;
    assert!(
        csv.lines().any(|l| l.starts_with("kv-test,VAULT ACCESS,")
            && l.contains(CAROL)
            && l.contains("keys only")
            && !l.contains("only only")),
        "uncovered keys-only vault role must appear cleanly without doubled 'only': {csv}"
    );
    assert!(
        !csv.lines()
            .any(|l| l.starts_with("kv-test,VAULT ACCESS,") && l.contains(ALICE)),
        "already-covered secrets role need not be duplicated as VAULT ACCESS: {csv}"
    );
    assert!(csv.lines().all(|l| cells(l).len() == 17));

    // 4. Empty access-policy vault with Secrets: All (no certificates or keys)
    // emits ONE VAULT ACCESS row naming Secrets: everything (not bare
    // "everything", and no phantom second row for certificates).
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![vault_row("kv-test", "sub-a", false)];
    *w.arm.state.diagnostics.lock().unwrap() = Some(settings_to("logs", true));
    w.arm.state.authz.lock().unwrap().policies.insert(
        "kv-test".into(),
        json!([
            {"tenantId": support::TENANT, "objectId": ALICE, "permissions": {"secrets": ["All"], "keys": [], "certificates": []}},
            {"tenantId": support::TENANT, "objectId": BOB, "permissions": {"secrets": ["Get", "List"], "keys": ["sign"], "certificates": []}}
        ]),
    );
    let (_, csv) = get_csv(&w).await;
    let va_rows: Vec<&str> = csv
        .lines()
        .filter(|l| l.starts_with("kv-test,VAULT ACCESS,"))
        .collect();
    assert_eq!(va_rows.len(), 2, "one VAULT ACCESS row per policy: {csv}");
    assert!(
        va_rows
            .iter()
            .any(|l| l.contains(&format!("{ALICE}: access policy, Secrets: everything"))),
        "must name Secrets: everything explicitly: {csv}"
    );
    assert!(
        va_rows.iter().any(|l| l.contains(&format!(
            "{BOB}: access policy, Secrets: read values, list; Keys: sign"
        ))),
        "must combine uncovered kinds in one row per policy: {csv}"
    );
    assert!(csv.lines().all(|l| cells(l).len() == 17));
}
