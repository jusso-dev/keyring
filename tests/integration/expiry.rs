//! Expiry dashboard across vaults.

use crate::support;

use axum::http::StatusCode;
use support::body_text;

const DAY: i64 = 86_400;

fn now() -> i64 {
    keyring::azure::secrets::now_ts()
}

fn seed_vaults(w: &support::World, names: &[&str]) {
    *w.arm.state.vaults.lock().unwrap() = names
        .iter()
        .map(|n| support::vault_row(n, "sub-a", true))
        .collect();
}

#[tokio::test]
async fn groups_across_vaults_and_types() {
    let w = support::world().await;
    seed_vaults(&w, &["kv-test"]);
    let n = now();
    w.kv.state
        .put_with("gone", "VALUE-1", |v| v.exp = Some(n - DAY));
    w.kv.state
        .put_with("week", "VALUE-2", |v| v.exp = Some(n + 3 * DAY));
    w.kv.state
        .put_with("month", "VALUE-3", |v| v.exp = Some(n + 20 * DAY));
    w.kv.state.put("forever", "VALUE-4");
    w.kv.state.add_cert_version(
        "tls",
        support::pem_first_cert(support::TEST_CERT_PEM),
        support::certs::default_policy(false, false),
        |v| v.exp = Some(n + 60 * DAY),
    );
    w.kv.state
        .add_key_with("signer", "RSA", |v| v.exp = Some(n + 200 * DAY));
    let (status, html) = w.page("/expiry").await;
    assert_eq!(status, StatusCode::OK);
    for (label, count) in [
        ("Expired", 1),
        ("Next 7 days", 1),
        ("8 to 30 days", 1),
        ("31 to 90 days", 1),
        ("More than 90 days", 1),
        ("No expiry set", 1),
    ] {
        assert!(
            html.contains(&format!("{label} <span class=\"muted\">({count})</span>")),
            "{label}"
        );
    }
    assert!(html.contains(">Certificate<") && html.contains(">Key<"));
    assert!(!html.contains("VALUE-"), "never values");
    assert!(w.kv.state.value_reads().is_empty());
}

/// Home and the reports count what is in use, so the lists they lead to say
/// how many of theirs aren't.
#[tokio::test]
async fn a_group_says_how_many_are_disabled() {
    let w = support::world().await;
    seed_vaults(&w, &["kv-test"]);
    w.kv.state.put("used", "x");
    w.kv.state.put_with("off", "x", |v| v.enabled = false);
    for path in ["/expiry?group=none", "/expiry/age"] {
        let (_, html) = w.page(path).await;
        let says = " <span class=\"muted\">(2, 1 disabled)</span></h2>";
        assert!(html.contains(says), "{path}: {html}");
    }
}

#[tokio::test]
async fn several_vaults_and_skipped_ones() {
    let w = support::world().await;
    seed_vaults(&w, &["kv-a", "kv-b", "kv-test"]);
    w.kv.state.put("shared-name", "x");
    let (_, html) = w.page("/expiry").await;
    // The mock serves the same data under every vault path.
    assert_eq!(html.matches(">shared-name<").count(), 3);
    assert!(html.contains(">kv-a<") && html.contains(">kv-b<"));

    // A fresh session: the first one keeps each vault's list for a minute.
    let w = support::world().await;
    seed_vaults(&w, &["kv-a", "kv-b", "kv-test"]);
    *w.kv.state.fail.lock().unwrap() = Some((403, "Forbidden"));
    let (status, html) = w.page("/expiry").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "partial failures don't fail the page"
    );
    assert!(html.contains("couldn't be read"));
    assert_eq!(
        html.matches("You don&#39;t have a Key Vault role or access policy on it")
            .count(),
        3
    );
    assert!(html.contains("You don&#39;t have a Key Vault role or access policy on it"));
}

#[tokio::test]
async fn throttling_is_retried() {
    let w = support::world().await;
    seed_vaults(&w, &["kv-test"]);
    w.kv.state.put("a", "x");
    *w.kv.state.throttle_next.lock().unwrap() = 2;
    let (status, html) = w.page("/expiry").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains(">a<"),
        "throttled calls retried and succeeded"
    );
    assert!(!html.contains("couldn't be read"));
}

/// A busy vault says how long to leave it, and asking again sooner makes it
/// busier.
#[tokio::test]
async fn a_busy_vault_is_left_for_as_long_as_it_asks() {
    let w = support::world().await;
    w.kv.state.put("a", "x");
    *w.kv.state.throttle_secs.lock().unwrap() = 1;
    *w.kv.state.throttle_next.lock().unwrap() = 1;
    let start = std::time::Instant::now();
    let (status, _) = w.page("/v/kv-test/secrets/a").await;
    assert_eq!(status, StatusCode::OK);
    let took = start.elapsed();
    assert!(took >= std::time::Duration::from_secs(1), "{took:?}");
}

#[tokio::test]
async fn a_read_briefly_unavailable_is_retried() {
    let w = support::world().await;
    seed_vaults(&w, &["kv-test"]);
    w.kv.state.put("a", "x");
    *w.kv.state.unavailable_next.lock().unwrap() = 2;
    let (status, html) = w.page("/expiry").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains(">a<"), "503 on a read retried and succeeded");
    assert!(!html.contains("couldn't be read"));
}

#[tokio::test]
async fn filters_by_vault_type_tag_and_group() {
    let w = support::world().await;
    seed_vaults(&w, &["kv-a", "kv-test"]);
    let n = now();
    w.kv.state.put_with("tagged", "x", |v| {
        v.exp = Some(n + DAY);
        v.tags.insert("env".into(), "prod".into());
    });
    w.kv.state.add_key_with("k1", "RSA", |_| {});
    let (_, html) = w.page("/expiry?vault=kv-a").await;
    assert_eq!(html.matches(">tagged<").count(), 1);
    // Azure doesn't tell vault names apart by case, so nor does an address.
    for path in ["/expiry", "/expiry/age", "/vault-health"] {
        let (_, html) = w.page(&format!("{path}?vault=KV-A")).await;
        assert!(!html.contains("one of the vaults you can see"), "{path}");
        assert!(
            html.contains("<option value=\"kv-a\" selected>"),
            "{path}: {html}"
        );
    }
    let (_, html) = w.page("/expiry?type=key").await;
    assert!(html.contains(">k1<") && !html.contains(">tagged<"));
    let (_, html) = w.page("/expiry?tag=env%3Dprod").await;
    assert!(html.contains(">tagged<") && !html.contains(">k1<"));
}

#[tokio::test]
async fn csv_matches_view_without_values() {
    let w = support::world().await;
    seed_vaults(&w, &["kv-test"]);
    let n = now();
    w.kv.state
        .put_with("db-password", "TOPSECRET", |v| v.exp = Some(n + 2 * DAY));
    w.kv.state.add_key_with("k1", "RSA", |_| {});
    let (_, html) = w.page("/expiry?type=secret").await;
    assert!(html.contains("href=\"/expiry.csv?vault=&#38;type=secret"));
    let res = w.get("/expiry.csv?type=secret").await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers().get("content-type").unwrap(),
        "text/csv; charset=utf-8"
    );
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
    assert_eq!(lines.len(), 2, "{csv}");
    assert!(lines[1].starts_with("kv-test,Secret,db-password,Yes,"));
    assert!(lines[1].contains("Next 7 days"));
    assert!(!csv.contains("TOPSECRET"));
}

#[tokio::test]
async fn no_vaults() {
    let w = support::world().await;
    let (status, html) = w.page("/expiry").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("You can't see any vaults yet"));
}

#[tokio::test]
async fn points_to_the_app_credentials_doc() {
    let w = support::world().await;
    let (status, html) = w.page("/expiry").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains(
        "This covers Key Vault only, not secrets and certificates on app registrations."
    ));
    assert!(html.contains(
        "href=\"https://github.com/jusso-dev/keyring/blob/main/docs/app-credentials.md\""
    ));
}

#[tokio::test]
async fn partly_readable_vaults_say_what_is_missing() {
    let w = support::world().await;
    seed_vaults(&w, &["kv-test"]);
    w.kv.state.put("a-secret", "x");
    w.kv.state.add_key_with("a-key", "RSA", |_| {});
    // Keys are forbidden, secrets and certificates work.
    *w.kv.state.fail.lock().unwrap() = Some((403, "Forbidden"));
    *w.kv.state.fail_path.lock().unwrap() = Some("/keys".into());
    let (_, html) = w.page("/expiry").await;
    assert!(html.contains(">a-secret<"), "what could be read is shown");
    assert!(!html.contains(">a-key<"));
    assert!(
        html.contains(
            "Its keys couldn&#39;t be read (you don&#39;t have a Key Vault role or access policy for them)"
        ),
        "{}",
        &html[html.find("notice-warn").unwrap_or(0)..][..300]
    );
}

#[tokio::test]
async fn open_is_a_plain_link_to_the_item_in_its_vault() {
    let w = support::world().await;
    seed_vaults(&w, &["kv-other"]);
    w.kv.state
        .put_with("db-password", "x", |v| v.exp = Some(now() + DAY));
    let (_, html) = w.page("/expiry").await;
    assert!(html.contains("href=\"/v/kv-other/secrets/db-password?from=%2Fexpiry\""));
    assert!(
        !html.contains("name=\"return_to\""),
        "no form to switch vault"
    );
    // A bare return_to from the vault list still lands in the chosen vault.
    let res = w
        .post(
            "/vaults/select",
            &[("name", "kv-other"), ("return_to", "/secrets/db-password")],
        )
        .await;
    assert_eq!(support::location(&res), "/v/kv-other/secrets/db-password");
    // An outside address is never followed.
    let res = w
        .post(
            "/vaults/select",
            &[("name", "kv-other"), ("return_to", "https://evil.example")],
        )
        .await;
    assert_eq!(support::location(&res), "/");
}

#[tokio::test]
async fn csv_lists_vaults_it_could_not_read() {
    let w = support::world().await;
    seed_vaults(&w, &["kv-a", "kv-test"]);
    w.kv.state.put("a", "x");
    *w.kv.state.fail.lock().unwrap() = Some((403, "Forbidden"));
    let csv = body_text(w.get("/expiry.csv").await).await;
    let lines: Vec<_> = csv.lines().collect();
    assert_eq!(lines.len(), 3, "{csv}");
    assert_eq!(
        lines[1],
        "kv-a,NOT READ,You don't have a Key Vault role or access policy on it,,,,,,,"
    );
    assert!(lines[2].starts_with("kv-test,NOT READ,"));
}

#[tokio::test]
async fn csv_says_when_vaults_were_cut_off() {
    let w = support::world().await;
    // One more than the dashboard's limit of 100, plus two.
    let names: Vec<String> = (0..103).map(|i| format!("kv{i:04}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    seed_vaults(&w, &refs);
    let csv = body_text(w.get("/expiry.csv").await).await;
    let (_, page) = w.page("/expiry").await;
    assert!(page.contains("from what could be read"));
    let (_, page) = w.page("/search?q=missing").await;
    assert!(page.contains("Nothing matches in what could be read."));
    let last = csv.lines().last().unwrap();
    assert!(
        last.starts_with(",CUT OFF,Only the first 100 of 103 vaults by name were selected"),
        "{last}"
    );
}

#[tokio::test]
async fn unknown_vault_filter_is_explained() {
    let w = support::world().await;
    seed_vaults(&w, &["kv-test"]);
    w.kv.state.put("a", "x");
    let (status, html) = w.page("/expiry?vault=kv-gone").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("isn't one of the vaults you can see"));
    assert!(!html.contains("Nothing to show"));
    let csv = body_text(w.get("/expiry.csv?vault=kv-gone").await).await;
    assert!(csv.contains("kv-gone,NOT READ,Not in the list of vaults you can see"));
}

#[tokio::test]
async fn empty_groups_are_not_links_and_the_form_is_a_search() {
    let w = support::world().await;
    seed_vaults(&w, &["kv-test"]);
    w.kv.state.put("forever", "x");
    let (_, html) = w.page("/expiry").await;
    assert!(html.contains("action=\"/expiry\" role=\"search\""));
    assert!(html.contains("href=\"#group-none\""));
    assert!(!html.contains("href=\"#group-expired\""));
    assert!(html.contains("<span class=\"badge badge-muted\">0</span> Expired"));
}

/// Thousands of items are pages to turn, not one page of them all: each
/// group shows its first hundred and links to the rest. The CSV has all.
#[tokio::test]
async fn a_long_group_is_cut_short_then_paged_on_its_own() {
    let w = support::world().await;
    seed_vaults(&w, &["kv-test"]);
    let n = now();
    for i in 0..230 {
        w.kv.state
            .put_with(&format!("s{i:03}"), "x", |v| v.exp = Some(n + 20 * DAY + i));
    }
    w.kv.state.put("forever", "x");
    let rows = |html: &str| html.matches("<a class=\"clip clip-lg\"").count();
    let (_, html) = w.page("/expiry?type=secret").await;
    assert_eq!(rows(&html), 101, "a hundred, and the one in its own group");
    assert!(html.contains("The first 100 of 230."), "{html}");
    let one = "/expiry?vault=&#38;type=secret&#38;tag=&#38;group=30";
    assert!(
        html.contains(&format!("href=\"{one}\">Show all<")),
        "{html}"
    );
    assert!(!html.contains("Show every group"));

    let (_, html) = w.page("/expiry?type=secret&group=30").await;
    assert_eq!(rows(&html), 100);
    assert!(html.contains("Page 1 of 3, items 1 to 100"), "{html}");
    assert!(html.contains(&format!("href=\"{one}&#38;page=2\">Next</a>")));
    assert!(html.contains(
        "href=\"/expiry?vault=&#38;type=secret&#38;tag=&#38;group=\">Show every group</a>"
    ));
    let (_, html) = w.page("/expiry?type=secret&group=30&page=3").await;
    assert_eq!(rows(&html), 30);
    assert!(html.contains(">s229<") && !html.contains(">s199<"));
    // The filter and the CSV links start again from the whole list.
    assert!(!html.contains(".csv?vault=&#38;type=secret&#38;tag=&#38;group=30&#38;page"));
    let csv = body_text(w.get("/expiry.csv?type=secret&group=30").await).await;
    assert_eq!(csv.lines().count(), 231, "a heading and every one");
}

/// A page for one group still says how many the others have, and links there.
#[tokio::test]
async fn one_group_keeps_the_other_counts() {
    let w = support::world().await;
    seed_vaults(&w, &["kv-test"]);
    let n = now();
    for (name, days) in [("week", 3), ("month", 20)] {
        w.kv.state
            .put_with(name, "x", |v| v.exp = Some(n + days * DAY));
    }
    let (_, html) = w.page("/expiry?group=30&tag=").await;
    assert!(html.contains(">month<") && !html.contains(">week<"));
    assert!(html.contains("href=\"#group-30\""), "{html}");
    assert!(html.contains("group=7\""), "{html}");
}

/// Opening an item from `/expiry` or `/expiry/age` carries the dashboard URL
/// through the item page and save forms so saving returns straight to that
/// filtered view, while non-expiry `from` values are ignored.
#[tokio::test]
async fn saving_an_item_opened_from_expiry_returns_to_expiry_with_filters() {
    let w = support::world().await;
    seed_vaults(&w, &["kv-test"]);
    let n = now();
    w.kv.state
        .put_with("soon-secret", "old-val", |v| v.exp = Some(n + 5 * DAY));
    w.kv.state.add_cert_version(
        "soon-cert",
        support::pem_first_cert(support::TEST_CERT_PEM),
        support::certs::default_policy(false, false),
        |v| v.exp = Some(n + 5 * DAY),
    );
    w.kv.state
        .add_key_with("soon-key", "RSA", |v| v.exp = Some(n + 5 * DAY));

    let filtered = "/expiry?vault=kv-test&type=secret&tag=&group=7";
    let (_, html) = w.page(filtered).await;
    let encoded_from = keyring::auth::return_to::encode(filtered);
    let item_link = format!("/v/kv-test/secrets/soon-secret?from={encoded_from}");
    assert!(html.contains(&item_link), "{html}");

    // Detail page offers Back to expiry and threads `from` into Set a new value and Edit details.
    let (_, detail) = w.page(&item_link).await;
    assert!(detail.contains(">Back to expiry</a>"), "{detail}");
    let value_link = format!("/v/kv-test/secrets/soon-secret/value?from={encoded_from}");
    let edit_link = format!("/v/kv-test/secrets/soon-secret/edit?from={encoded_from}");
    assert!(detail.contains(&value_link), "{detail}");
    assert!(detail.contains(&edit_link), "{detail}");

    // Set a new value returns straight to the filtered expiry view.
    let (_, form_html) = w.page(&value_link).await;
    assert_eq!(
        support::hidden_value(&form_html, "from").as_deref(),
        Some(filtered.replace('&', "&#38;").as_str())
    );
    let ver = support::hidden_value(&form_html, "version").unwrap();
    let upd = support::hidden_value(&form_html, "updated").unwrap();
    let res = w
        .post(
            "/v/kv-test/secrets/soon-secret/value",
            &[
                ("value", "rotated-val"),
                ("expires", "2099-01-01"),
                ("enabled", "on"),
                ("version", &ver),
                ("updated", &upd),
                ("from", filtered),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(support::location(&res), filtered);

    // Certificate upload from `/expiry/age` returns to `/expiry/age`.
    let age_url = "/expiry/age?vault=kv-test&type=certificate&tag=&band=";
    let age_enc = keyring::auth::return_to::encode(age_url);
    let (_, cert_detail) = w
        .page(&format!("/v/kv-test/certificates/soon-cert?from={age_enc}"))
        .await;
    assert!(cert_detail.contains(">Back to expiry</a>"), "{cert_detail}");
    let upload_url = format!("/v/kv-test/certificates/-/upload?name=soon-cert&from={age_enc}");
    assert!(
        cert_detail.contains(&upload_url.replace('&', "&#38;")),
        "{cert_detail}"
    );
    let (_, up_form) = w.page(&upload_url).await;
    assert_eq!(
        support::hidden_value(&up_form, "from").as_deref(),
        Some(age_url.replace('&', "&#38;").as_str())
    );
    let preview = w
        .post_multipart(
            "/v/kv-test/certificates/-/upload",
            &[
                support::Part::Text("name", "soon-cert"),
                support::Part::Text("from", age_url),
                support::Part::File(
                    "file",
                    "cert.pfx",
                    include_bytes!("../fixtures/test-plain.pfx"),
                ),
                support::Part::Text("enabled", "on"),
                support::Part::Text("exportable", "on"),
            ],
        )
        .await;
    assert_eq!(preview.status(), StatusCode::OK);
    let preview_html = body_text(preview).await;
    let upload_id = support::hidden_value(&preview_html, "upload_id").unwrap();
    let res = w
        .post(
            "/v/kv-test/certificates/-/upload/confirm",
            &[("upload_id", &upload_id)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(support::location(&res), age_url);

    // Key rotate from `/expiry` returns to `/expiry`.
    let (_, rot_html) = w
        .page("/v/kv-test/keys/soon-key/rotate?from=%2Fexpiry")
        .await;
    let seen = support::hidden_value(&rot_html, "seen").unwrap();
    let res = w
        .post(
            "/v/kv-test/keys/soon-key/rotate",
            &[("seen", &seen), ("from", "/expiry")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(support::location(&res), "/expiry");

    // Disable flow from `/expiry` threads `from` through the confirm page and returns to `/expiry`.
    let (_, dis_html) = w
        .page("/v/kv-test/secrets/soon-secret/disable?from=%2Fexpiry")
        .await;
    assert_eq!(
        support::hidden_value(&dis_html, "from").as_deref(),
        Some("/expiry")
    );
    let dis_ver = support::hidden_value(&dis_html, "version").unwrap();
    let res = w
        .post(
            "/v/kv-test/secrets/soon-secret/enabled",
            &[("state", "off"), ("version", &dis_ver), ("from", "/expiry")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(support::location(&res), "/expiry");

    // Hostile or non-expiry `from` values are ignored and fall back to the item page.
    for bad in [
        "https://evil.example/expiry",
        "//evil.example/expiry",
        "/vaults",
        "/expiry/../auth/sign-out",
    ] {
        let (_, form_html) = w.page("/v/kv-test/secrets/soon-secret/edit").await;
        let ver = support::hidden_value(&form_html, "version").unwrap();
        let upd = support::hidden_value(&form_html, "updated").unwrap();
        let res = w
            .post(
                "/v/kv-test/secrets/soon-secret/edit",
                &[
                    ("description", "updated"),
                    ("expires", "2099-01-01"),
                    ("enabled", "on"),
                    ("version", &ver),
                    ("updated", &upd),
                    ("from", bad),
                ],
            )
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            support::location(&res),
            "/v/kv-test/secrets/soon-secret",
            "rejected hostile from={bad}"
        );
    }
}

#[tokio::test]
async fn expiry_distinguishes_owner_tags_from_verified_contacts() {
    let w = support::world().await;
    seed_vaults(&w, &["kv-test"]);
    let n = now();
    for (name, days) in [("handover", 60), ("later", 61)] {
        w.kv.state.put_with(name, "demo", |v| {
            v.exp = Some(n + days * DAY);
            if days == 60 {
                v.tags.insert("owner".into(), "former@example.com".into());
            }
        });
    }
    let (_, html) = w.page("/expiry").await;
    assert!(html.contains("former@example.com") && html.contains(">Owner tag</th>"));
    assert!(html.contains("does not check whether these people still have accounts"));
    let csv = body_text(w.get("/expiry.csv").await).await;
    for (name, days) in [("handover", 60), ("later", 61)] {
        let row = csv.lines().find(|l| l.contains(name)).unwrap();
        assert!(row.contains(&keyring::dates::iso_date(n + days * DAY)));
        assert_eq!(row.contains("former@example.com"), days == 60);
    }
}

#[tokio::test]
async fn inventory_coverage_follows_the_requested_lists_even_without_items() {
    let w = support::world().await;
    seed_vaults(&w, &["kv-test"]);
    *w.kv.state.fail.lock().unwrap() = Some((403, "Forbidden"));
    *w.kv.state.fail_path.lock().unwrap() = Some("/keys".into());
    for page in ["/expiry", "/expiry/age"] {
        let (_, partial) = w.page(page).await;
        assert!(partial.contains("≥0</span>"));
        assert!(partial.contains("from what could be read"));
        let csv = body_text(w.get(&format!("{page}.csv")).await).await;
        assert!(csv.contains("kv-test,PARTLY READ,Its keys"), "{csv}");
        let (_, keys) = w.page(&format!("{page}?type=key")).await;
        assert!(keys.contains("No item lists could be read"));
        assert!(!keys.contains("≥0</span>"));
        let csv = body_text(w.get(&format!("{page}.csv?type=key")).await).await;
        assert!(csv.contains("kv-test,NOT READ,Its keys"), "{csv}");
        let (_, secrets) = w.page(&format!("{page}?type=secret")).await;
        assert!(secrets.contains("Nothing to show."));
        assert!(!secrets.contains("≥0</span>"));
        let csv = body_text(w.get(&format!("{page}.csv?type=secret")).await).await;
        assert_eq!(csv.lines().count(), 1);
    }
    let (_, partial) = w.page("/search?q=missing").await;
    assert!(partial.contains("Nothing matches in what could be read."));
    *w.kv.state.fail_path.lock().unwrap() = None;
    for page in ["/expiry", "/expiry/age", "/search?q=missing"] {
        let (_, html) = w.page(page).await;
        assert!(html.contains("No item lists could be read"), "{page}");
        assert!(!html.contains("≥0</span>"));
    }
}
