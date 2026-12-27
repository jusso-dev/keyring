//! Secrets list and detail against a mock Key Vault.

use crate::support;

use axum::http::StatusCode;

const DAY: i64 = 86_400;

fn now() -> i64 {
    keyring::azure::secrets::now_ts()
}

#[tokio::test]
async fn lists_properties_without_reading_values() {
    let w = support::world().await;
    w.kv.state.put_with("db-password", "s3cret-db", |v| {
        v.content_type = Some("text/plain".into());
        v.tags.insert("env".into(), "prod".into());
    });
    w.kv.state.put("api-key", "s3cret-api");
    let (status, html) = w.page("/v/kv-test/secrets").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains(">api-key<") && html.contains(">db-password<"));
    assert!(html.contains("text/plain"));
    assert!(html.contains("env=prod"));
    assert!(
        !html.contains("s3cret"),
        "values must not be on the list page"
    );
    assert!(
        w.kv.state.value_reads().is_empty(),
        "{:?}",
        w.kv.state.value_reads()
    );
    // Called as the user, with the Key Vault OBO token.
    let bearers = w.kv.state.bearers.lock().unwrap().clone();
    assert!(
        bearers
            .iter()
            .all(|b| b.starts_with("Bearer obo:https://vault.azure.net/.default"))
    );
}

#[tokio::test]
async fn marks_expired_expiring_disabled_and_not_yet_active() {
    let w = support::world().await;
    let n = now();
    w.kv.state
        .put_with("expired-one", "x", |v| v.exp = Some(n - DAY));
    w.kv.state
        .put_with("soon-one", "x", |v| v.exp = Some(n + 3 * DAY));
    w.kv.state
        .put_with("later-one", "x", |v| v.exp = Some(n + 300 * DAY));
    w.kv.state.put_with("off-one", "x", |v| v.enabled = false);
    w.kv.state
        .put_with("future-one", "x", |v| v.nbf = Some(n + 5 * DAY));
    let (_, html) = w.page("/v/kv-test/secrets").await;
    assert!(html.contains("1 expired"));
    assert!(html.contains("1 expiring within 30 days"));
    assert!(html.contains("1 disabled"));
    assert!(html.contains("badge-error\">Expired"));
    // Red under 30 days, the same as certificates and keys.
    assert!(html.contains("badge-error\">Expires within 30 days"));
    assert!(html.contains(">Disabled<"));
    assert!(html.contains("Not active yet"));
    assert!(!html.contains("in 3 days"), "the badge says it is soon");
}

#[tokio::test]
async fn search_and_filters() {
    let w = support::world().await;
    let n = now();
    w.kv.state.put_with("db-password", "x", |v| {
        v.tags.insert("team".into(), "data".into());
    });
    w.kv.state
        .put_with("api-key", "x", |v| v.exp = Some(n + DAY));
    w.kv.state.put_with("old-token", "x", |v| v.enabled = false);
    let (_, html) = w.page("/v/kv-test/secrets?q=DB").await;
    assert!(html.contains(">db-password<") && !html.contains(">api-key<"));
    let (_, html) = w.page("/v/kv-test/secrets?tag=team%3Ddata").await;
    assert!(html.contains(">db-password<") && !html.contains(">old-token<"));
    let (_, html) = w.page("/v/kv-test/secrets?show=expiring").await;
    assert!(html.contains(">api-key<") && !html.contains(">db-password<"));
    // The search box matches tags on the server too, as the label says.
    let (_, html) = w.page("/v/kv-test/secrets?q=data").await;
    assert!(html.contains(">db-password<") && !html.contains(">api-key<"));
    let (_, html) = w.page("/v/kv-test/secrets?show=disabled").await;
    assert!(html.contains(">old-token<") && !html.contains(">api-key<"));
    // Live filtering text includes tags.
    assert!(html.contains("data-live-filter=\"secret-table\""));
    let (_, html) = w.page("/v/kv-test/secrets").await;
    assert!(html.contains("data-filter-text=\"db-password\nteam=data\""));
}

#[tokio::test]
async fn pages_through_many_secrets() {
    let w = support::world().await;
    for i in 0..260 {
        w.kv.state.put(&format!("s{i:04}"), "x");
    }
    let (_, html) = w.page("/v/kv-test/secrets").await;
    assert!(html.contains("100 secrets on this page"));
    // Four pages of 25 cover the first visible page.
    let lists =
        w.kv.state
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.as_str() == "GET /kv-test/secrets")
            .count();
    assert_eq!(lists, 4);
    assert!(html.contains("Page 1</span>"));
    assert!(html.contains(">s0000<") && !html.contains(">s0100<"));
    let (_, html) = w.page("/v/kv-test/secrets?page=2").await;
    assert!(html.contains(">s0100<") && !html.contains(">s0099<"));
    let (_, html) = w.page("/v/kv-test/secrets?page=3").await;
    assert!(html.contains(">s0259<"));
    let calls =
        w.kv.state
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.as_str() == "GET /kv-test/secrets")
            .count();
    assert_eq!(
        calls, 11,
        "each upstream page was fetched once across three views"
    );
    let (_, html) = w.page("/v/kv-test/secrets?q=s0259").await;
    assert!(html.contains(">s0259<") && !html.contains(">s0000<"));
}

#[tokio::test]
async fn empty_vault_and_errors() {
    let w = support::world().await;
    let (_, html) = w.page("/v/kv-test/secrets").await;
    assert!(html.contains("This vault has no secrets yet"));

    *w.kv.state.fail.lock().unwrap() = Some((403, "Forbidden"));
    let (status, html) = w.page("/v/kv-test/secrets").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(html.contains("Key Vault Secrets User role on this vault"));
    assert!(!html.contains("private detail"));
}

#[tokio::test]
async fn detail_shows_current_version_without_value() {
    let w = support::world().await;
    let n = now();
    w.kv.state.put("db-password", "first-value");
    let v2 = w.kv.state.put_with("db-password", "second-value", |v| {
        v.content_type = Some("text/plain".into());
        v.exp = Some(n + 100 * DAY);
        v.tags.insert("env".into(), "prod".into());
    });
    let (status, html) = w.page("/v/kv-test/secrets/db-password").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains(&v2), "shows the newest version");
    assert!(html.contains("text/plain") && html.contains("env=prod"));
    assert!(html.contains("only when you ask"));
    assert!(!html.contains("first-value") && !html.contains("second-value"));
    assert!(w.kv.state.value_reads().is_empty());
}

#[tokio::test]
async fn detail_handles_missing_and_bad_names() {
    let w = support::world().await;
    let (status, html) = w.page("/v/kv-test/secrets/nope").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(html.contains("It may have been deleted"));
    let (status, _) = w.page("/v/kv-test/secrets/bad_name").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Nothing odd reached Key Vault.
    assert!(
        w.kv.state
            .log
            .lock()
            .unwrap()
            .iter()
            .all(|l| !l.contains("bad_name"))
    );
}

#[tokio::test]
async fn unreachable_vault_explains_private_networks() {
    // Point Key Vault at a closed port, as if the vault were private.
    let w = support::world_with(&[("KEYRING_TEST_KEYVAULT_URL", "http://127.0.0.1:9")]).await;
    let (status, html) = w.page("/v/kv-test/secrets").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(html.contains("Can&#39;t reach this vault"));
    assert!(html.contains("private network"));
}

#[tokio::test]
async fn firewall_blocks_use_key_vaults_inner_code() {
    let w = support::world().await;
    *w.kv.state.fail.lock().unwrap() = Some((403, "ForbiddenByFirewall"));
    let (status, html) = w.page("/v/kv-test/secrets").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        html.contains("This vault is blocked from here"),
        "outer code is Forbidden, inner is ForbiddenByFirewall"
    );
}

#[tokio::test]
async fn expiring_count_and_link_agree() {
    let w = support::world().await;
    let n = now();
    w.kv.state.put_with("soon", "x", |v| v.exp = Some(n + DAY));
    for name in ["gone-1", "gone-2"] {
        w.kv.state.put_with(name, "x", |v| v.exp = Some(n - DAY));
    }
    let (_, html) = w.page("/v/kv-test/secrets").await;
    assert!(html.contains("1 expiring within 30 days"));
    assert!(html.contains("2 expired"));
    let (_, html) = w.page("/v/kv-test/secrets?show=expiring").await;
    assert!(html.contains(">soon<"));
    assert!(!html.contains(">gone-1<") && !html.contains(">gone-2<"));
    assert!(html.contains(">Expiring within 30 days</option>"));
}

#[tokio::test]
async fn a_bad_query_string_gets_the_error_page() {
    let w = support::world().await;
    let (status, html) = w.page("/v/kv-test/secrets?page=not-a-number").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(html.contains("Keyring couldn&#39;t read that"), "{html}");
    assert!(html.contains("<nav"), "the normal page layout");
    assert!(!html.contains("not-a-number"), "the query isn't echoed");
}

#[tokio::test]
async fn fixed_pages_answer_beside_a_secret_called_new() {
    // A secret called "new" opens at `/secrets/new`. The fixed pages sit
    // under `/-/`, so they still answer and don't read the secret's value.
    let w = support::world().await;
    w.kv.state.put("new", "x");
    let (status, html) = w.page("/v/kv-test/secrets/-/new").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Create a secret"));
    assert!(w.kv.state.value_reads().is_empty());
    let (status, html) = w.page("/v/kv-test/secrets/-/deleted").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Deleted secrets"));
}

#[tokio::test]
async fn missing_checkpoint_redirects_to_a_repeatable_page() {
    let mut w = support::world().await;
    for i in 0..600 {
        w.kv.state.put(&format!("s{i:04}"), "fixture");
    }
    let res = w.get("/v/kv-test/secrets?page=50").await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let url = support::location(&res);
    assert!(url.ends_with("page=2"));
    let flash = res
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|h| h.to_str().ok()?.split(';').next())
        .find(|s| s.starts_with("keyring_flash="))
        .unwrap();
    let session_cookie = w.cookie.clone();
    w.cookie = format!("{session_cookie}; {flash}");
    for first_visit in [true, false] {
        let (status, html) = w.page(&url).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(html.contains("Continue from page 2."), first_visit);
        w.cookie.clone_from(&session_cookie);
        assert!(html.contains(">s0100<") && !html.contains(">s0200<"));
    }
}

/// A filter reads the whole list, which takes a while in a large vault. One
/// typed over it meanwhile doesn't wait for the first to end.
#[tokio::test]
async fn a_new_filter_doesnt_wait_for_the_last_one() {
    use support::fault::{Broken, Fault};
    let w = support::world().await;
    w.kv.state.put("api-key", "x");
    w.kv.state.put("db-password", "x");
    *w.kv.state.fault.lock().unwrap() = Some(Fault::every_request(Broken::Hang));
    let first = w.get("/v/kv-test/secrets?q=api");
    tokio::pin!(first);
    let slow = tokio::time::timeout(std::time::Duration::from_millis(300), &mut first).await;
    assert!(slow.is_err(), "the first one is still being read");
    *w.kv.state.fault.lock().unwrap() = None;
    let second = w.page("/v/kv-test/secrets?q=db");
    let (status, html) = tokio::time::timeout(std::time::Duration::from_secs(5), second)
        .await
        .expect("the second one has its answer");
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains(">db-password<"), "{html}");
}
