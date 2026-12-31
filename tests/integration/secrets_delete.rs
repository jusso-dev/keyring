//! Soft delete, recover, and purge behind its flag.

use crate::support;

use axum::http::StatusCode;
use support::{body_text, location};

#[tokio::test]
async fn delete_needs_the_name_typed() {
    let w = support::world().await;
    w.kv.state.put("db-password", "x");
    let (status, html) = w.page("/v/kv-test/secrets/db-password/delete").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Type <strong class=\"item-name\">db-password</strong> to confirm"));

    for typed in ["", "db-passwor", "DB-PASSWORD"] {
        let res = w
            .post(
                "/v/kv-test/secrets/db-password/delete",
                &[("confirm_name", typed)],
            )
            .await;
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY, "{typed:?}");
        assert!(body_text(res).await.contains("Nothing was deleted"));
    }
    // A post with no confirm field at all, as if the form were bypassed.
    let res = w.post("/v/kv-test/secrets/db-password/delete", &[]).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(w.kv.state.current("db-password").is_some());
    assert!(
        w.kv.state
            .log
            .lock()
            .unwrap()
            .iter()
            .all(|l| !l.starts_with("DELETE"))
    );

    let res = w
        .post(
            "/v/kv-test/secrets/db-password/delete",
            &[("confirm_name", "db-password")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&res), "/v/kv-test/secrets");
    assert!(w.kv.state.current("db-password").is_none());
    assert!(
        w.kv.state
            .deleted
            .lock()
            .unwrap()
            .contains_key("db-password")
    );
}

#[tokio::test]
async fn delete_with_forged_token_is_refused() {
    let mut w = support::world().await;
    w.kv.state.put("db-password", "x");
    w.csrf = "forged".into();
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/delete",
            &[("confirm_name", "db-password")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(w.kv.state.current("db-password").is_some());
}

#[tokio::test]
async fn deleted_list_shows_purge_dates_and_recover_restores() {
    let w = support::world().await;
    w.kv.state.put("db-password", "keep-this");
    w.kv.state.put("db-password", "and-this");
    w.kv.state.soft_delete("db-password");
    let (status, html) = w.page("/v/kv-test/secrets/-/deleted").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains(">db-password<"));
    assert!(html.contains("Permanently deleted on"));
    let purge = w.kv.state.deleted.lock().unwrap()["db-password"].purge;
    assert!(html.contains(&keyring::dates::format_date(purge)));

    let res = w
        .post("/v/kv-test/secrets/-/deleted/db-password/recover", &[])
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    // Not the detail page, which may not be readable for a few seconds.
    assert_eq!(location(&res), "/v/kv-test/secrets/-/deleted");
    let (_, html) = w.page("/v/kv-test/secrets/-/deleted").await;
    assert!(html.contains("No deleted secrets"));
    // Like Key Vault, the mock answers 404 for a moment after a recover.
    let (status, _) = w.page("/v/kv-test/secrets/db-password").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = w.page("/v/kv-test/secrets/db-password").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        w.kv.state.version_count("db-password"),
        2,
        "history comes back"
    );
    assert_eq!(w.kv.state.current("db-password").unwrap().value, "and-this");
}

#[tokio::test]
async fn recover_flash_says_it_can_take_a_few_seconds() {
    let mut w = support::world().await;
    w.kv.state.put("db-password", "x");
    w.kv.state.soft_delete("db-password");
    let res = w
        .post("/v/kv-test/secrets/-/deleted/db-password/recover", &[])
        .await;
    let flash = support::flash_cookie(&res).unwrap();
    w.cookie = format!("{}; {flash}", w.cookie);
    let (_, html) = w.page("/v/kv-test/secrets/-/deleted").await;
    assert!(html.contains("Recovering db-password"), "{html}");
    assert!(html.contains("can take a few seconds"));
}

#[tokio::test]
async fn delete_warning_uses_the_vaults_retention() {
    let w = support::world().await;
    *w.kv.state.retention.lock().unwrap() = Some(("CustomizedRecoverable+Purgeable", 7));
    w.kv.state.put("db-password", "x");
    let (status, html) = w.page("/v/kv-test/secrets/db-password/delete").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("You can recover it for 7 days after it&#39;s deleted"),
        "{html}"
    );
    assert!(!html.contains("usually 90"));
    let (_, html) = w.page("/v/kv-test/secrets/db-password").await;
    assert!(html.contains("Deleted secrets in this vault can be recovered for 7 days."));
    assert!(
        !html.contains("CustomizedRecoverable"),
        "raw level not shown"
    );
}

#[tokio::test]
async fn delete_form_for_a_missing_secret_is_not_found() {
    let w = support::world().await;
    let (status, html) = w.page("/v/kv-test/secrets/no-such-thing/delete").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!html.contains("to confirm"));
}

#[tokio::test]
async fn purge_is_not_offered_on_a_purge_protected_vault() {
    let w = support::world_with(&[("KEYRING_ALLOW_PURGE", "true")]).await;
    *w.kv.state.retention.lock().unwrap() = Some(("Recoverable", 90));
    w.kv.state.put("db-password", "x");
    w.kv.state.soft_delete("db-password");
    let (_, html) = w.page("/v/kv-test/secrets/-/deleted/db-password").await;
    assert!(!html.contains("/purge\""), "no purge link");
    assert!(html.contains("purge protection"));

    let (status, html) = w
        .page("/v/kv-test/secrets/-/deleted/db-password/purge")
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(html.contains("This vault has purge protection"));
    let res = w
        .post(
            "/v/kv-test/secrets/-/deleted/db-password/purge",
            &[("confirm_name", "db-password")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let html = body_text(res).await;
    assert!(html.contains("This vault has purge protection"));
    assert!(!html.contains("Secrets Officer"), "not blamed on a role");
    assert!(
        w.kv.state
            .log
            .lock()
            .unwrap()
            .iter()
            .all(|l| !l.starts_with("DELETE /kv-test/deletedsecrets")),
        "Key Vault isn't asked"
    );
}

#[tokio::test]
async fn purge_is_off_by_default_everywhere() {
    let w = support::world().await;
    w.kv.state.put("db-password", "x");
    w.kv.state.soft_delete("db-password");
    let (_, html) = w.page("/v/kv-test/secrets/-/deleted/db-password").await;
    assert!(!html.contains("/purge\""), "no purge button");
    assert!(html.contains("Recover db-password"));

    let (status, _) = w
        .page("/v/kv-test/secrets/-/deleted/db-password/purge")
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Even a correct, well-formed post is refused on the server.
    let res = w
        .post(
            "/v/kv-test/secrets/-/deleted/db-password/purge",
            &[("confirm_name", "db-password")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(body_text(res).await.contains("KEYRING_ALLOW_PURGE"));
    assert!(
        w.kv.state
            .deleted
            .lock()
            .unwrap()
            .contains_key("db-password")
    );
    assert!(
        w.kv.state
            .log
            .lock()
            .unwrap()
            .iter()
            .all(|l| !l.starts_with("DELETE /kv-test/deletedsecrets"))
    );
}

#[tokio::test]
async fn purge_when_enabled_needs_typed_name_and_warns_twice() {
    let w = support::world_with(&[("KEYRING_ALLOW_PURGE", "true")]).await;
    w.kv.state.put("db-password", "x");
    w.kv.state.soft_delete("db-password");
    let (_, html) = w.page("/v/kv-test/secrets/-/deleted/db-password").await;
    assert!(html.contains("href=\"/v/kv-test/secrets/-/deleted/db-password/purge\""));
    let (status, html) = w
        .page("/v/kv-test/secrets/-/deleted/db-password/purge")
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("permanently deletes"));
    assert!(html.contains("notice-error"), "second warning");

    let res = w
        .post(
            "/v/kv-test/secrets/-/deleted/db-password/purge",
            &[("confirm_name", "db")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        w.kv.state
            .deleted
            .lock()
            .unwrap()
            .contains_key("db-password")
    );

    let res = w
        .post(
            "/v/kv-test/secrets/-/deleted/db-password/purge",
            &[("confirm_name", "db-password")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert!(
        !w.kv
            .state
            .deleted
            .lock()
            .unwrap()
            .contains_key("db-password")
    );
}

/// The page is about one deleted secret. Another may have its name by the time
/// the button is pressed, and a purge can't be undone.
#[tokio::test]
async fn a_purge_is_of_the_one_that_the_page_showed() {
    let w = support::world_with(&[("KEYRING_ALLOW_PURGE", "true")]).await;
    let there = |w: &support::World| w.kv.state.deleted.lock().unwrap().contains_key("db");
    w.kv.state.put("db", "old");
    w.kv.state.soft_delete("db");
    w.kv.state
        .deleted
        .lock()
        .unwrap()
        .get_mut("db")
        .unwrap()
        .deleted -= 60;
    let purge = "/v/kv-test/secrets/-/deleted/db/purge";
    let (_, html) = w.page(purge).await;
    let seen = support::hidden_value(&html, "seen").expect("which one it is about");
    // A colleague recovers it, gives it a new value and deletes it again.
    w.kv.state.deleted.lock().unwrap().clear();
    w.kv.state.put("db", "new");
    w.kv.state.soft_delete("db");
    let form = [("confirm_name", "db"), ("seen", seen.as_str())];
    let res = w.post(purge, &form).await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let html = body_text(res).await;
    assert!(
        html.contains("It was deleted again since you opened this"),
        "{html}"
    );
    assert!(there(&w), "still there to recover");
    // From its own page it goes, a mistyped name first.
    let (_, html) = w.page(purge).await;
    let seen = support::hidden_value(&html, "seen").unwrap();
    let res = w
        .post(purge, &[("confirm_name", "d"), ("seen", &seen)])
        .await;
    let again = support::hidden_value(&body_text(res).await, "seen").unwrap();
    assert_eq!(again, seen);
    let res = w
        .post(purge, &[("confirm_name", "db"), ("seen", &again)])
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert!(!there(&w));
}

#[tokio::test]
async fn delete_without_rights_explains() {
    let w = support::world().await;
    w.kv.state.put("db-password", "x");
    *w.kv.state.fail.lock().unwrap() = Some((403, "Forbidden"));
    *w.kv.state.fail_method.lock().unwrap() = Some(axum::http::Method::DELETE);
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/delete",
            &[("confirm_name", "db-password")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(body_text(res).await.contains("Key Vault Secrets Officer"));
}

#[tokio::test]
async fn deleted_list_pages() {
    let w = support::world().await;
    for i in 0..101 {
        let name = format!("old-{i:03}");
        w.kv.state.put(&name, "x");
        w.kv.state.soft_delete(&name);
    }
    let (_, html) = w.page("/v/kv-test/secrets/-/deleted").await;
    assert_eq!(html.matches("<th scope=\"row\"").count(), 100);
    assert!(html.contains("Page 1 of 2, deleted secrets 1 to 100"));
    let (_, html) = w.page("/v/kv-test/secrets/-/deleted?page=2").await;
    assert_eq!(html.matches("<th scope=\"row\"").count(), 1);
    assert!(html.contains(">old-100<"));
}

#[tokio::test]
async fn deleted_secret_page_keeps_its_content_type_and_retention() {
    let w = support::world().await;
    *w.kv.state.retention.lock().unwrap() = Some(("CustomizedRecoverable+Purgeable", 7));
    w.kv.state.put_with("db-password", "x", |v| {
        v.content_type = Some("text/plain".into());
    });
    w.kv.state.soft_delete("db-password");
    let (status, html) = w.page("/v/kv-test/secrets/-/deleted/db-password").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("<dt>Content type</dt><dd>text/plain</dd>"),
        "{html}"
    );
    assert!(html.contains("with every version and its value"));
    assert!(html.contains("(in 7 days)</dd>"), "{html}");
    assert!(!html.contains("can be recovered for"), "{html}");
    let (_, html) = w.page("/v/kv-test/secrets/-/deleted").await;
    assert!(html.contains("Deleted secrets <span class=\"muted\">in"));
    assert!(html.contains("action=\"/v/kv-test/secrets/-/deleted/db-password/recover\""));
}

#[tokio::test]
async fn deleted_detail_warns_when_purge_protection_off_and_links_to_audit() {
    let w = support::world().await;
    *w.kv.state.retention.lock().unwrap() = Some(("Recoverable+Purgeable", 90));
    w.kv.state.put("db-password", "x");
    let (_, del_form) = w.page("/v/kv-test/secrets/db-password/delete").await;
    assert!(
        del_form.contains("Purge protection is off"),
        "delete confirmation should warn when purge protection is off: {del_form}"
    );
    w.kv.state.soft_delete("db-password");
    let (status, html) = w.page("/v/kv-test/secrets/-/deleted/db-password").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("Purge protection is off"),
        "deleted detail should warn when purge protection is off: {html}"
    );
    assert!(
        html.contains("href=\"/v/kv-test/audit?item=db-password&#38;range=31d\"")
            || html.contains("href=\"/v/kv-test/audit?item=db-password&amp;range=31d\""),
        "deleted detail should link to the 31-day vault audit log for this item: {html}"
    );
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(true));
    let (audit_status, audit_html) = w.page("/v/kv-test/audit?item=db-password&range=31d").await;
    assert_eq!(audit_status, StatusCode::OK);
    assert!(audit_html.contains("Who used"), "{audit_html}");
    assert!(
        audit_html.contains("value=\"31d\" selected"),
        "deleted item audit link should default to 31 days: {audit_html}"
    );
    assert!(
        !audit_html.contains("/v/kv-test/secrets/db-password/versions"),
        "deleted item audit page must not render broken live-item tabs: {audit_html}"
    );
}

#[tokio::test]
async fn unknown_and_missing_recovery_levels_do_not_claim_purge_protection() {
    let w = support::world().await;
    for level in [
        Some(("SomeUnknownFutureLevel", 30)),
        Some(("NotPurgeable", 30)),
        Some(("", 0)),
    ] {
        *w.kv.state.retention.lock().unwrap() = level;
        w.kv.state.put("db-password", "x");
        let (_, detail) = w.page("/v/kv-test/secrets/db-password").await;
        assert!(
            !detail.contains("The vault has purge protection")
                && !detail.contains("Purge protection is off"),
            "detail page must not misclassify {level:?}: {detail}"
        );
        assert!(
            detail.contains("couldn&#39;t confirm whether this vault has purge protection")
                || detail.contains("couldn't confirm whether this vault has purge protection"),
            "detail page should state purge protection is unknown for {level:?}: {detail}"
        );
        let (_, del_form) = w.page("/v/kv-test/secrets/db-password/delete").await;
        assert!(
            !del_form.contains("The vault has purge protection"),
            "must never claim purge protection for {level:?}: {del_form}"
        );
        assert!(
            del_form.contains("couldn&#39;t confirm whether this vault has purge protection")
                || del_form.contains("couldn't confirm whether this vault has purge protection"),
            "delete form should state purge protection is unknown for {level:?}: {del_form}"
        );
        w.kv.state.soft_delete("db-password");
        let (status, html) = w.page("/v/kv-test/secrets/-/deleted/db-password").await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            !html.contains("The vault has purge protection"),
            "deleted detail must never claim purge protection for {level:?}: {html}"
        );
        assert!(
            html.contains("couldn&#39;t confirm whether this vault has purge protection")
                || html.contains("couldn't confirm whether this vault has purge protection"),
            "deleted detail should state purge protection is unknown for {level:?}: {html}"
        );
        w.kv.state.deleted.lock().unwrap().clear();
    }
}
