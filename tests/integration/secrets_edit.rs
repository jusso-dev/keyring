//! Create, new value, edit properties, enable and disable.

use crate::support;

use axum::http::{Method, StatusCode};
use support::{body_text, hidden_value, location};

/// The hidden fields the edit form carries: the version it was opened on
/// and that version's `updated` time.
async fn edit_stamp(w: &support::World, name: &str) -> (String, String) {
    let (_, html) = w.page(&format!("/v/kv-test/secrets/{name}/edit")).await;
    (
        hidden_value(&html, "version").expect("version field"),
        hidden_value(&html, "updated").expect("updated field"),
    )
}

#[tokio::test]
async fn create_adds_a_secret_with_its_properties() {
    let w = support::world().await;
    let (status, html) = w.page("/v/kv-test/secrets/-/new").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Letters, numbers and hyphens, up to 127 characters."));
    assert!(html.contains("Generate a value"), "generator hook is there");

    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[
                ("name", "db-password"),
                ("value", "  hunter2 "),
                ("content_type", "text/plain"),
                ("expires", "2099-01-31"),
                ("tag-name-1", "env"),
                ("tag-value-1", "prod"),
                ("tag-name-2", "team"),
                ("tag-value-2", "data"),
                ("enabled", "on"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&res), "/v/kv-test/secrets/db-password");
    let v = w.kv.state.current("db-password").unwrap();
    assert_eq!(v.value, "  hunter2 ");
    assert_eq!(v.content_type.as_deref(), Some("text/plain"));
    assert_eq!(v.tags.get("team").map(String::as_str), Some("data"));
    assert!(v.enabled);
    assert_eq!(keyring::dates::iso_date(v.exp.unwrap()), "2099-01-31");
    // Shown in the list.
    let (_, html) = w.page("/v/kv-test/secrets").await;
    assert!(html.contains(">db-password<"));
}

#[tokio::test]
async fn a_write_that_gets_a_503_is_not_sent_twice() {
    // The first PUT may have been done, so Keyring reports the failure
    // rather than repeat it; only reads are retried.
    let w = support::world().await;
    w.kv.state.fail_each.lock().unwrap().push((
        axum::http::Method::PUT,
        "/secrets/db-password".into(),
        503,
        "ServiceUnavailable",
    ));
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[("name", "db-password"), ("value", "x"), ("enabled", "on")],
        )
        .await;
    assert_ne!(res.status(), StatusCode::SEE_OTHER);
    let puts =
        w.kv.state
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.starts_with("PUT "))
            .count();
    assert_eq!(puts, 1, "the PUT was sent once");
}

#[tokio::test]
async fn create_explains_bad_names_and_keeps_other_fields() {
    let w = support::world().await;
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[
                ("name", "db_password"),
                ("value", "x"),
                ("tag-name-1", "env"),
                ("tag-value-1", "prod"),
                ("enabled", "on"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(html.contains("Names can only use letters, numbers and hyphens. Remove &#34;_&#34;."));
    assert!(
        html.contains("name=\"tag-value-1\" type=\"text\" value=\"prod\""),
        "tags kept"
    );
    assert!(
        !html.contains(">x</textarea>"),
        "the value isn't echoed back"
    );
    assert!(
        w.kv.state
            .log
            .lock()
            .unwrap()
            .iter()
            .all(|l| !l.starts_with("PUT"))
    );
}

#[tokio::test]
async fn create_does_not_overwrite_an_existing_secret() {
    let w = support::world().await;
    w.kv.state.put("db-password", "original");
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[("name", "db-password"), ("value", "new"), ("enabled", "on")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        body_text(res)
            .await
            .contains("There&#39;s already a secret called db-password")
    );
    assert_eq!(w.kv.state.version_count("db-password"), 1);
}

/// A name that isn't free is said beside it, on the form as it was filled in.
/// The value has to be entered again: it is never sent back.
#[tokio::test]
async fn a_name_that_isnt_free_keeps_the_form() {
    let w = support::world().await;
    for (code, says) in [
        ("ObjectIsBeingRecovered", "is being recovered"),
        ("ObjectIsBeingDeleted", "is being deleted"),
        ("Conflict", "Key Vault is busy with a secret called db"),
        ("ObjectIsDeletedButRecoverable", "is still being kept"),
    ] {
        let fault = (Method::PUT, "/secrets/db$".to_owned(), 409, code);
        *w.kv.state.fail_each.lock().unwrap() = vec![fault];
        let form = [
            ("name", "db"),
            ("value", "typed-Value-1"),
            ("content_type", "text/typed"),
            ("enabled", "on"),
        ];
        let res = w.post("/v/kv-test/secrets/-/new", &form).await;
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY, "{code}");
        let html = body_text(res).await;
        assert!(html.contains(says), "{code}: {html}");
        let named = html.contains("id=\"name-error\"");
        let deleted = code == "ObjectIsDeletedButRecoverable";
        assert_eq!(named, !deleted, "{code}: a deleted one has a notice");
        assert_eq!(html.contains("Review and recover db"), deleted, "{code}");
        assert!(html.contains("value=\"text/typed\""), "{code}: {html}");
        assert!(!html.contains("typed-Value-1"), "{code}");
        assert!(!html.contains("private detail"), "{code}");
    }
    // Key Vault says no more than "Conflict", and it is a deleted one.
    w.kv.state.put("db", "x");
    w.kv.state.soft_delete("db");
    let fault = (Method::PUT, "/secrets/db$".to_owned(), 409, "Conflict");
    *w.kv.state.fail_each.lock().unwrap() = vec![fault];
    let form = [("name", "db"), ("value", "x"), ("enabled", "on")];
    let html = body_text(w.post("/v/kv-test/secrets/-/new", &form).await).await;
    assert!(html.contains("Review and recover db"), "{html}");
    assert!(!html.contains("id=\"name-error\""), "{html}");
}

#[tokio::test]
async fn create_offers_recovery_when_name_is_soft_deleted() {
    let w = support::world().await;
    w.kv.state.put("old-key", "x");
    w.kv.state.soft_delete("old-key");
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[("name", "old-key"), ("value", "x"), ("enabled", "on")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(html.contains("A deleted secret called old-key is still being kept"));
    assert!(html.contains("href=\"/v/kv-test/secrets/-/deleted/old-key\""));
}

#[tokio::test]
async fn new_value_makes_a_new_version() {
    let w = support::world().await;
    w.kv.state.put_with("db-password", "v1", |v| {
        v.tags.insert("env".into(), "prod".into());
    });
    let (_, html) = w.page("/v/kv-test/secrets/db-password/value").await;
    assert!(html.contains("Saving makes a new version"));
    assert!(
        html.contains("name=\"tag-value-1\" type=\"text\" value=\"prod\""),
        "properties carried over"
    );
    assert!(!html.contains(">v1<"), "old value not shown");
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/value",
            &[
                ("value", "v2"),
                ("tag-name-1", "env"),
                ("tag-value-1", "prod"),
                ("enabled", "on"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(w.kv.state.version_count("db-password"), 2);
    assert_eq!(w.kv.state.current("db-password").unwrap().value, "v2");
}

#[tokio::test]
async fn editing_properties_does_not_make_a_new_version() {
    let w = support::world().await;
    let ver = w.kv.state.put("db-password", "keep-me");
    let (_, html) = w.page("/v/kv-test/secrets/db-password/edit").await;
    assert!(html.contains("no new version is made"));
    assert!(!html.contains("name=\"value\""), "no value field");
    let (version, updated) = edit_stamp(&w, "db-password").await;
    assert_eq!(version, ver);
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/edit",
            &[
                ("version", &version),
                ("updated", &updated),
                ("content_type", "text/plain"),
                ("tag-name-1", "rota"),
                ("tag-value-1", "ops"),
                ("expires", "2099-06-01"),
                ("enabled", "on"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(w.kv.state.version_count("db-password"), 1);
    let v = w.kv.state.current("db-password").unwrap();
    assert_eq!(v.version, ver);
    assert_eq!(v.value, "keep-me");
    assert_eq!(v.content_type.as_deref(), Some("text/plain"));
    assert_eq!(v.tags.get("rota").map(String::as_str), Some("ops"));
    let log = w.kv.state.log.lock().unwrap().clone();
    assert!(
        log.iter()
            .any(|l| l == &format!("PATCH /kv-test/secrets/db-password/{ver}"))
    );
    assert!(!log.iter().any(|l| l.starts_with("PUT")));
}

#[tokio::test]
async fn enable_and_disable() {
    let w = support::world().await;
    let ver = w.kv.state.put_with("db-password", "x", |v| {
        v.tags.insert("env".into(), "prod".into());
    });
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/enabled",
            &[("state", "off")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let v = w.kv.state.current("db-password").unwrap();
    assert!(!v.enabled);
    assert_eq!(v.version, ver);
    assert_eq!(
        v.tags.get("env").map(String::as_str),
        Some("prod"),
        "other properties kept"
    );
    let (_, html) = w.page("/v/kv-test/secrets").await;
    assert!(html.contains(">Disabled<"));
    let (_, html) = w.page("/v/kv-test/secrets/db-password").await;
    assert!(html.contains("value=\"on\""), "offers Enable");

    w.post("/v/kv-test/secrets/db-password/enabled", &[("state", "on")])
        .await;
    assert!(w.kv.state.current("db-password").unwrap().enabled);
}

#[tokio::test]
async fn forms_need_the_token() {
    let mut w = support::world().await;
    w.kv.state.put("db-password", "x");
    w.csrf = "forged".into();
    for (path, fields) in [
        (
            "/v/kv-test/secrets/-/new",
            vec![("name", "a"), ("value", "b")],
        ),
        ("/v/kv-test/secrets/db-password/value", vec![("value", "b")]),
        ("/v/kv-test/secrets/db-password/edit", vec![]),
        (
            "/v/kv-test/secrets/db-password/enabled",
            vec![("state", "off")],
        ),
    ] {
        let res = w.post(path, &fields).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{path}");
    }
    assert_eq!(w.kv.state.version_count("db-password"), 1);
    assert!(w.kv.state.current("db-password").unwrap().enabled);
}

#[tokio::test]
async fn forbidden_writes_name_the_officer_role() {
    let w = support::world().await;
    w.kv.state.put("db-password", "x");
    *w.kv.state.fail.lock().unwrap() = Some((403, "Forbidden"));
    *w.kv.state.fail_method.lock().unwrap() = Some(axum::http::Method::PUT);
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/value",
            &[("value", "y"), ("enabled", "on")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let html = body_text(res).await;
    assert!(html.contains("Key Vault Secrets Officer role on this vault"));
}

#[tokio::test]
async fn success_flash_is_shown() {
    let w = support::world().await;
    w.kv.state.put("db-password", "x");
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/value",
            &[("value", "y"), ("enabled", "on")],
        )
        .await;
    let flash = res
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
        .find(|c| c.starts_with("keyring_flash="))
        .unwrap();
    let mut w = w;
    w.cookie = format!("{}; {flash}", w.cookie);
    let (_, html) = w.page("/v/kv-test/secrets/db-password").await;
    assert!(html.contains("Saved a new version of db-password"));
}

#[tokio::test]
async fn editing_tags_keeps_the_exact_expiry_and_removing_it_is_explained() {
    let w = support::world().await;
    // Expires at 10:00 UTC, 100 days out.
    let day = 86_400;
    let n = keyring::azure::secrets::now_ts();
    let exp = (n / day + 100) * day + 10 * 3600;
    w.kv.state
        .put_with("db-password", "x", |v| v.exp = Some(exp));
    let shown = keyring::dates::iso_date(exp);
    let (version, updated) = edit_stamp(&w, "db-password").await;
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/edit",
            &[
                ("version", &version),
                ("updated", &updated),
                ("expires", &shown),
                ("tag-name-1", "env"),
                ("tag-value-1", "prod"),
                ("enabled", "on"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let v = w.kv.state.current("db-password").unwrap();
    assert_eq!(v.exp, Some(exp), "expiry time unchanged by a tag edit");
    assert_eq!(v.tags.get("env").map(String::as_str), Some("prod"));

    let (version, updated) = edit_stamp(&w, "db-password").await;
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/edit",
            &[
                ("version", &version),
                ("updated", &updated),
                ("expires", ""),
                ("tag-name-1", "env"),
                ("tag-value-1", "prod"),
                ("enabled", "on"),
            ],
        )
        .await;
    // Key Vault keeps a version's expiry even when sent null, so the form
    // says so instead of reporting a change that didn't happen.
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(
        html.contains("can&#39;t remove the expiry date from a version"),
        "{html}"
    );
    assert_eq!(w.kv.state.current("db-password").unwrap().exp, Some(exp));

    // A new value with Expires blank makes a version with no expiry.
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/value",
            &[
                ("value", "y"),
                ("expires", ""),
                ("tag-name-1", "env"),
                ("tag-value-1", "prod"),
                ("enabled", "on"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(w.kv.state.current("db-password").unwrap().exp, None);
}

#[tokio::test]
async fn create_checks_for_a_name_that_is_taken_by_its_versions() {
    let w = support::world().await;
    // Key Vault answers an unknown name with 200 and an empty list.
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[("name", "fresh"), ("value", "x"), ("enabled", "on")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER, "empty list is free");
    assert!(
        w.kv.state
            .log
            .lock()
            .unwrap()
            .iter()
            .any(|l| l == "GET /kv-test/secrets/fresh/versions")
    );
    // A 404 also means free.
    *w.kv.state.fail.lock().unwrap() = Some((404, "SecretNotFound"));
    *w.kv.state.fail_path.lock().unwrap() = Some("/other/versions".into());
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[("name", "other"), ("value", "x"), ("enabled", "on")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER, "404 is free");
    assert_eq!(w.kv.state.version_count("other"), 1);
}

#[tokio::test]
async fn names_that_were_fixed_pages_can_be_created_and_opened() {
    let w = support::world().await;
    for name in ["new", "deleted"] {
        let res = w
            .post(
                "/v/kv-test/secrets/-/new",
                &[("name", name), ("value", "x"), ("enabled", "on")],
            )
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{name}");
        assert_eq!(
            support::location(&res),
            format!("/v/kv-test/secrets/{name}")
        );
        let (status, html) = w.page(&format!("/v/kv-test/secrets/{name}")).await;
        assert_eq!(status, StatusCode::OK, "{name}");
        assert!(
            html.contains(&format!("data-pin-name=\"{name}\">{name}</h1>")),
            "{name}"
        );
    }
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[("name", "-"), ("value", "x"), ("enabled", "on")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body_text(res).await.contains("start with a hyphen"));
}

#[tokio::test]
async fn line_breaks_are_saved_as_lf_and_shown_as_saved() {
    let w = support::world().await;
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[("name", "pem"), ("value", "\r\na\r\nb"), ("enabled", "on")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(w.kv.state.current("pem").unwrap().value, "\na\nb");
    let res = w
        .post(
            "/v/kv-test/secrets/pem/value",
            &[("value", "c\r\nd\r\n"), ("enabled", "on")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(w.kv.state.current("pem").unwrap().value, "c\nd\n");

    // On reveal, the one line break the HTML parser drops after
    // <textarea> is Keyring's, so a leading line break in the value stays.
    w.kv.state.put("lead", "\nkey");
    let res = w.post("/v/kv-test/secrets/lead/reveal", &[]).await;
    let html = body_text(res).await;
    assert!(
        html.contains("data-secret-value>\n\nkey</textarea>"),
        "{html}"
    );
}

#[tokio::test]
async fn a_full_size_non_ascii_value_gets_the_form_not_a_413() {
    let w = support::world().await;
    // Key Vault counts characters (UTF-16 code units), so 25,600 three-byte
    // characters fit: 75 KB of UTF-8, and 225 KB once each byte is %XX.
    let value = "\u{20ac}".repeat(25 * 1024);
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[("name", "euro"), ("value", &value), ("enabled", "on")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(w.kv.state.current("euro").unwrap().value, value);
    // Just over the value limit: the form's own message.
    let value = "\u{20ac}".repeat(25 * 1024 + 1);
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[("name", "euro-2"), ("value", &value), ("enabled", "on")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        body_text(res)
            .await
            .contains("Values can be up to 25,600 characters")
    );
}

#[tokio::test]
async fn a_full_size_value_of_line_breaks_gets_the_form_not_a_413() {
    let w = support::world().await;
    // The browser sends each line break as CRLF, URL-encoded as %0D%0A:
    // six bytes on the wire for each byte stored.
    let value = "\r\n".repeat(25 * 1024);
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[("name", "breaks"), ("value", &value), ("enabled", "on")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        w.kv.state.current("breaks").unwrap().value,
        "\n".repeat(25 * 1024)
    );
}

#[tokio::test]
async fn an_oversized_body_gets_the_error_page() {
    let w = support::world().await;
    let big = "\u{20ac}".repeat(64 * 1024);
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[("name", "x"), ("value", &big)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let html = body_text(res).await;
    assert!(html.contains("That was too much to send"), "{html}");
    assert!(html.contains("up to 25,600 characters"));
}

#[tokio::test]
async fn editing_refuses_a_form_opened_on_an_older_state() {
    let w = support::world().await;
    w.kv.state.put("db-password", "x");
    let (version, updated) = edit_stamp(&w, "db-password").await;
    // Someone else disables it after the form was opened.
    w.post(
        "/v/kv-test/secrets/db-password/enabled",
        &[("state", "off")],
    )
    .await;
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/edit",
            &[
                ("version", &version),
                ("updated", &updated),
                ("content_type", "text/plain"),
                ("description", "Used by <billing>"),
                ("tag-rows", "1"),
                ("tag-name-1", "team"),
                ("tag-value-1", "pay"),
                ("enabled", "on"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let html = body_text(res).await;
    assert!(html.contains("This secret changed since you opened it"));
    // The form as it is now, and what was typed beside it.
    let (_, now) = edit_stamp(&w, "db-password").await;
    assert_ne!(now, updated);
    assert_eq!(hidden_value(&html, "updated"), Some(now));
    assert!(!html.contains("name=\"enabled\" type=\"checkbox\" checked"));
    for (what, had) in [
        ("Description", "Used by &#60;billing&#62;"),
        ("Tag team", "pay"),
        ("Content type", "text/plain"),
        ("Enabled", "Yes"),
    ] {
        let line = format!("<dt>{what}</dt><dd class=\"note\">{had}</dd>");
        assert!(html.contains(&line), "{what}: {html}");
    }
    assert_eq!(html.matches("<dd class=\"note\">").count(), 4, "{html}");
    crate::accessibility::page_basics(&html, "an outdated form");
    let v = w.kv.state.current("db-password").unwrap();
    assert!(!v.enabled, "not turned back on");
    assert_eq!(v.content_type, None);

    // And a newer version saved since.
    let (version, updated) = edit_stamp(&w, "db-password").await;
    w.kv.state.put("db-password", "y");
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/edit",
            &[
                ("version", &version),
                ("updated", &updated),
                ("enabled", "on"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    // A form without the fields, as from an old page, is refused too.
    let res = w
        .post("/v/kv-test/secrets/db-password/edit", &[("enabled", "on")])
        .await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn tags_the_form_cant_show_are_listed_and_kept() {
    let w = support::world().await;
    w.kv.state.put_with("db-password", "x", |v| {
        v.tags.insert("a=b".into(), " padded ".into());
        v.tags.insert("note".into(), "two\nlines".into());
        v.tags.insert("env".into(), "prod".into());
    });
    let (_, html) = w.page("/v/kv-test/secrets/db-password/edit").await;
    assert!(html.contains("because they have a line break in them"));
    assert!(html.contains("<li class=\"mono\">note: two\nlines</li>"));
    // Spaces and an = fit a row exactly.
    assert!(html.contains("name=\"tag-name-1\" type=\"text\" value=\"a=b\""));
    assert!(html.contains("name=\"tag-value-1\" type=\"text\" value=\" padded \""));
    let (version, updated) = edit_stamp(&w, "db-password").await;
    // Post back what the form shows, and remove env.
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/edit",
            &[
                ("version", &version),
                ("updated", &updated),
                ("content_type", "text/plain"),
                ("tag-rows", "1"),
                ("tag-name-1", "a=b"),
                ("tag-value-1", " padded "),
                ("tag-name-2", ""),
                ("tag-value-2", ""),
                ("enabled", "on"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let v = w.kv.state.current("db-password").unwrap();
    assert_eq!(v.content_type.as_deref(), Some("text/plain"));
    assert_eq!(v.tags.get("a=b").map(String::as_str), Some(" padded "));
    assert_eq!(v.tags.get("note").map(String::as_str), Some("two\nlines"));
    assert_eq!(v.tags.get("env"), None, "a cleared row removes its tag");

    // A new value keeps them too.
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/value",
            &[("value", "y"), ("enabled", "on")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let v = w.kv.state.current("db-password").unwrap();
    assert_eq!(v.tags.get("a=b").map(String::as_str), Some(" padded "));
}

#[tokio::test]
async fn repeated_tag_names_are_reported() {
    let w = support::world().await;
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[
                ("name", "dup"),
                ("value", "x"),
                ("tag-name-1", "env"),
                ("tag-value-1", "prod"),
                ("tag-name-2", "env"),
                ("tag-value-2", "test"),
                ("enabled", "on"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(html.contains("The tag name env is used more than once"));
    // Beside the second row, and linked from the summary.
    assert!(html.contains("<p class=\"field-error\" id=\"tag-name-2-error\">"));
    assert!(html.contains("href=\"#tag-name-2\""));
}

#[tokio::test]
async fn a_new_value_keeps_the_exact_expiry_and_start_times() {
    let w = support::world().await;
    let day = 86_400;
    let n = keyring::azure::secrets::now_ts();
    let exp = (n / day + 100) * day + 10 * 3600;
    let nbf = (n / day - 3) * day + 9 * 3600;
    w.kv.state.put_with("db-password", "x", |v| {
        v.exp = Some(exp);
        v.nbf = Some(nbf);
    });
    let (_, html) = w.page("/v/kv-test/secrets/db-password/value").await;
    let shown_exp = keyring::dates::iso_date(exp);
    let shown_nbf = keyring::dates::iso_date(nbf);
    assert!(html.contains(&shown_exp) && html.contains(&shown_nbf));
    // The form says so, and still does when it comes back with a mistake.
    let kept = format!(
        "it keeps the time that it has: {}.",
        keyring::dates::format_datetime(exp)
    );
    assert!(html.contains(&kept));
    let (version, updated) = edit_stamp(&w, "db-password").await;
    for (path, fields) in [
        ("value", vec![("value", ""), ("expires", &*shown_exp)]),
        (
            "edit",
            vec![
                ("version", &*version),
                ("updated", &updated),
                ("expires", ""),
            ],
        ),
    ] {
        let path = format!("/v/kv-test/secrets/db-password/{path}");
        let res = w.post(&path, &fields).await;
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY, "{path}");
        assert!(body_text(res).await.contains(&kept), "{path}");
    }
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/value",
            &[
                ("value", "y"),
                ("expires", &shown_exp),
                ("not_before", &shown_nbf),
                ("enabled", "on"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let v = w.kv.state.current("db-password").unwrap();
    assert_eq!(v.value, "y");
    assert_eq!(v.exp, Some(exp), "10:00 kept, not moved to 23:59:59");
    assert_eq!(v.nbf, Some(nbf), "09:00 kept, not moved to midnight");
}

/// One that expired this morning, given a new value with today's date, lasts
/// for the rest of today, and the form doesn't promise the old time.
#[tokio::test]
async fn a_new_value_for_today_outlives_an_expiry_that_passed_today() {
    let w = support::world().await;
    let n = keyring::azure::secrets::now_ts();
    let midnight = n.div_euclid(86_400) * 86_400;
    w.kv.state
        .put_with("db-password", "x", |v| v.exp = Some(midnight));
    let (_, html) = w.page("/v/kv-test/secrets/db-password/value").await;
    assert!(!html.contains("it keeps the time that it has"));
    // It isn't filled in: nobody would notice that it ends the new value too.
    let said = format!(
        "The value it has now expired on {}. Pick a date",
        keyring::dates::format_datetime(midnight)
    );
    assert!(html.contains(&said), "{html}");
    let field = html.split("id=\"expires\"").nth(1).unwrap();
    let field = field.split('>').next().unwrap();
    assert!(field.contains("value=\"\""), "{field}");
    // On Edit details it is what the version has.
    let (_, html) = w.page("/v/kv-test/secrets/db-password/edit").await;
    let field = html.split("id=\"expires\"").nth(1).unwrap();
    assert!(!field.split('>').next().unwrap().contains("value=\"\""));
    let today = keyring::dates::iso_date(n);
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/value",
            &[("value", "y"), ("expires", &today), ("enabled", "on")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let v = w.kv.state.current("db-password").unwrap();
    assert_eq!((&*v.value, v.exp), ("y", Some(midnight + 86_399)));
}

#[tokio::test]
async fn a_bad_token_is_refused_before_azure_is_asked() {
    let mut w = support::world().await;
    w.csrf = "forged".into();
    // A name that doesn't exist: if Azure were asked first, this would be
    // a 404, not the uniform 403.
    for (path, fields) in [
        ("/v/kv-test/secrets/no-such/value", vec![("value", "b")]),
        ("/v/kv-test/secrets/no-such/edit", vec![]),
        ("/v/kv-test/secrets/no-such/enabled", vec![("state", "off")]),
        (
            "/v/kv-test/secrets/no-such/rollback",
            vec![("version", "0123456789abcdef0123456789abcdef")],
        ),
        ("/v/kv-test/secrets/no-such/reveal", vec![]),
        (
            "/v/kv-test/secrets/no-such/delete",
            vec![("confirm_name", "no-such")],
        ),
    ] {
        let res = w.post(path, &fields).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{path}");
    }
    assert!(
        w.kv.state.log.lock().unwrap().is_empty(),
        "Key Vault never called: {:?}",
        w.kv.state.log.lock().unwrap()
    );
}

#[tokio::test]
async fn same_second_metadata_change_invalidates_the_open_form() {
    let w = support::world().await;
    w.kv.state.put("db-password", "test");
    let (version, updated) = edit_stamp(&w, "db-password").await;
    w.kv.state
        .secrets
        .lock()
        .unwrap()
        .get_mut("db-password")
        .unwrap()
        .versions
        .last_mut()
        .unwrap()
        .tags
        .insert("keyring-reveal".into(), "none".into());
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/edit",
            &[("version", &version), ("updated", &updated), ("reveal", "")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    assert_eq!(
        w.kv.state.current("db-password").unwrap().tags["keyring-reveal"],
        "none"
    );
}

#[tokio::test]
async fn stale_value_form_cannot_weaken_a_new_policy() {
    let w = support::world().await;
    w.kv.state.put("db-password", "fixture");
    let path = "/v/kv-test/secrets/db-password/value";
    let (_, html) = w.page(path).await;
    let version = hidden_value(&html, "version").unwrap();
    let stamp = hidden_value(&html, "updated").unwrap();
    w.kv.state
        .secrets
        .lock()
        .unwrap()
        .get_mut("db-password")
        .unwrap()
        .versions
        .last_mut()
        .unwrap()
        .tags
        .insert("keyring-reveal".into(), "none".into());
    for (version, stamp) in [(version.as_str(), stamp.as_str()), ("", "")] {
        let res = w
            .post(
                path,
                &[
                    ("version", version),
                    ("updated", stamp),
                    ("value", "replacement"),
                    ("enabled", "on"),
                    ("reveal", ""),
                ],
            )
            .await;
        assert_eq!(res.status(), StatusCode::CONFLICT);
    }
    assert_eq!(w.kv.state.version_count("db-password"), 1);
}

/// Strix finding (keyring_f0c5 vuln-0002): a client that hung up while Key
/// Vault was answering left the item's write claim held for good, so every
/// later change to it got a 503. The write now finishes without the client
/// and releases its claim.
#[tokio::test]
async fn a_client_hanging_up_mid_write_does_not_lock_the_item() {
    use std::sync::Arc;
    use tokio::io::AsyncWriteExt;

    let w = support::world().await;
    w.kv.state.put("db-password", "v1");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = w.app.clone();
    tokio::spawn(async move {
        keyring::serve::serve(listener, app, std::future::pending())
            .await
            .unwrap();
    });

    let started = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    *w.kv.state.pause_patch.lock().unwrap() = Some((started.clone(), resume.clone()));
    let (version, updated) = edit_stamp(&w, "db-password").await;
    let body: String = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("csrf", w.csrf.as_str()),
            ("version", &version),
            ("updated", &updated),
            ("tag-name-1", "team"),
            ("tag-value-1", "ops"),
            ("enabled", "on"),
        ])
        .finish();
    let request = format!(
        "POST /v/kv-test/secrets/db-password/edit HTTP/1.1\r\nHost: localhost:3000\r\n\
         Origin: http://localhost:3000\r\nCookie: {}\r\n\
         Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
        w.cookie,
        body.len()
    );
    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client.write_all(request.as_bytes()).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), started.notified())
        .await
        .expect("the PATCH reached Key Vault");
    drop(client);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    resume.notify_one();

    // The write finished without the client, and the item can be changed.
    let mut changed = false;
    for _ in 0..50 {
        if w.kv
            .state
            .current("db-password")
            .unwrap()
            .tags
            .get("team")
            .map(String::as_str)
            == Some("ops")
        {
            changed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(changed, "the abandoned write still completed");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let (version, updated) = edit_stamp(&w, "db-password").await;
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/edit",
            &[
                ("version", &version),
                ("updated", &updated),
                ("tag-name-1", "team"),
                ("tag-value-1", "web"),
                ("enabled", "on"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/delete",
            &[("confirm_name", "db-password")],
        )
        .await;
    assert_ne!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
}

/// Every single write that Key Vault answers with a server error says it
/// may have worked, and links to where that shows, never back to the form.
#[tokio::test]
async fn a_write_in_doubt_says_so_and_links_to_the_item() {
    use axum::http::Method;
    let w = support::world().await;
    let s = &w.kv.state;
    s.put("db-password", "old");
    s.put("other", "old");
    s.put("doomed", "old");
    s.put("gone", "old");
    s.soft_delete("gone");
    s.add_key_with("app-key", "RSA", |_| {});
    s.add_cert("web-tls", true, "UEZY");
    let fail = |m: Method, path: &str| {
        s.fail_each
            .lock()
            .unwrap()
            .push((m, path.into(), 500, "InternalServerError"));
    };
    fail(Method::PUT, "/secrets/");
    fail(Method::PATCH, "/secrets/");
    fail(Method::DELETE, "/secrets/");
    fail(Method::POST, "/recover");
    fail(Method::POST, "/keys/");
    fail(Method::PATCH, "/certificates/");
    let (version, updated) = edit_stamp(&w, "db-password").await;
    type Case<'a> = (&'a str, Vec<(&'a str, &'a str)>, &'a str);
    let cases: Vec<Case<'_>> = vec![
        (
            "/v/kv-test/secrets/-/new",
            vec![("name", "fresh"), ("value", "x"), ("enabled", "on")],
            "/v/kv-test/secrets/fresh",
        ),
        (
            "/v/kv-test/secrets/db-password/value",
            vec![
                ("value", "new"),
                ("enabled", "on"),
                ("version", &version),
                ("updated", &updated),
            ],
            "/v/kv-test/secrets/db-password/versions",
        ),
        (
            "/v/kv-test/secrets/other/enabled",
            vec![("state", "off")],
            "/v/kv-test/secrets/other",
        ),
        (
            "/v/kv-test/secrets/doomed/delete",
            vec![("confirm_name", "doomed")],
            "/v/kv-test/secrets",
        ),
        (
            "/v/kv-test/secrets/-/deleted/gone/recover",
            vec![],
            "/v/kv-test/secrets/-/deleted",
        ),
        (
            "/v/kv-test/keys/app-key/rotate",
            vec![],
            "/v/kv-test/keys/app-key",
        ),
        (
            "/v/kv-test/certificates/web-tls/enabled",
            vec![("state", "off")],
            "/v/kv-test/certificates/web-tls",
        ),
    ];
    for (path, fields, check) in cases {
        let res = w.post_seen(path, &fields).await;
        assert_eq!(res.status(), StatusCode::BAD_GATEWAY, "{path}");
        let html = body_text(res).await;
        assert!(
            html.contains("may or may not have been made"),
            "{path}: {html}"
        );
        assert!(
            html.contains(&format!("href=\"{check}\">Check it now</a>")),
            "{path}: {html}"
        );
        assert!(!html.contains("Try again<"), "{path}: {html}");
        assert!(!html.contains("private detail"), "{path}");
    }
}

/// Key Vault keeps a start date once a version has one, so taking it off the
/// form is refused with what to do instead, and nothing is sent.
#[tokio::test]
async fn a_start_date_cant_be_taken_off_a_version() {
    let w = support::world().await;
    w.kv.state
        .put_with("db-password", "x", |v| v.nbf = Some(1_700_000_000));
    let (version, updated) = edit_stamp(&w, "db-password").await;
    let form = [
        ("version", version.as_str()),
        ("updated", updated.as_str()),
        ("not_before", ""),
        ("enabled", "1"),
    ];
    let res = w.post("/v/kv-test/secrets/db-password/edit", &form).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await.replace("&#39;", "'");
    assert!(
        html.contains("Key Vault can't remove the start date from a version."),
        "{html}"
    );
    let now = w.kv.state.current("db-password").unwrap();
    assert_eq!(now.nbf, Some(1_700_000_000));
}

/// Each version is on or off by itself. Somebody who read of a leaked value
/// and pressed Disable doesn't turn off the new one that a colleague has set
/// meanwhile, and think that the leaked one is off.
#[tokio::test]
async fn a_disable_is_of_the_version_that_was_on_the_page() {
    let w = support::world().await;
    let kv = &w.kv.state;
    kv.put("db-password", "leaked");
    let (_, page) = w.page("/v/kv-test/secrets/db-password/disable").await;
    assert!(page.contains("Older versions stay as they are"), "{page}");
    let seen = support::hidden_value(&page, "version").expect("the version");
    assert_eq!(seen, kv.current("db-password").unwrap().version);
    kv.put("db-password", "new");
    let path = "/v/kv-test/secrets/db-password/enabled";
    let off = [("state", "off"), ("version", seen.as_str())];
    let res = w.post(path, &off).await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let said = body_text(res).await;
    assert!(
        said.contains("This secret changed since you opened it"),
        "{said}"
    );
    assert!(kv.current("db-password").unwrap().enabled);
    // The page as it is now turns off the one it shows.
    let (_, page) = w.page("/v/kv-test/secrets/db-password/disable").await;
    let seen = support::hidden_value(&page, "version").unwrap();
    let off = [("state", "off"), ("version", seen.as_str())];
    assert_eq!(w.post(path, &off).await.status(), StatusCode::SEE_OTHER);
    assert!(!kv.current("db-password").unwrap().enabled);
}

/// Out of date, the form for a new value has everything but the value, which
/// it says to type again.
#[tokio::test]
async fn an_outdated_new_value_is_typed_again() {
    let w = support::world().await;
    w.kv.state.put("db-password", "x");
    let path = "/v/kv-test/secrets/db-password/value";
    let (_, html) = w.page(path).await;
    let version = hidden_value(&html, "version").unwrap();
    let updated = hidden_value(&html, "updated").unwrap();
    w.kv.state.put("db-password", "theirs");
    let res = w
        .post(
            path,
            &[
                ("version", &version),
                ("updated", &updated),
                ("value", "HUNTER2-VALUE"),
                ("enabled", "on"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let html = body_text(res).await;
    assert!(html.contains("This secret changed since you opened it"));
    assert!(html.contains("For safety, type it again."), "{html}");
    assert!(!html.contains("HUNTER2"), "{html}");
    assert!(!html.contains("Yours was different"), "{html}");
    let now = w.kv.state.current("db-password").unwrap();
    assert_eq!(hidden_value(&html, "version"), Some(now.version.clone()));
}

/// Another change to the item is still going through. What was typed stays in
/// the form, bar a value, and the form is of what it was opened on, so a save a
/// moment later still finds out what changed.
#[tokio::test]
async fn an_edit_that_has_to_wait_keeps_what_was_typed() {
    use support::fault::{Broken, Fault};
    let w = crate::hardening::seeded().await;
    for (path, item) in [
        ("secrets/db-password/edit", "secrets/db-password"),
        ("secrets/db-password/value", "secrets/db-password"),
        ("certificates/web-tls/details", "certificates/web-tls"),
        ("keys/app-key/details", "keys/app-key"),
    ] {
        let path = format!("/v/kv-test/{path}");
        let (_, html) = w.page(&path).await;
        let of = |html: &str, f: &str| hidden_value(html, f).unwrap();
        let (version, updated) = (of(&html, "version"), of(&html, "updated"));
        // One with no clear answer, which holds it. The first one here holds it
        // for the next as well.
        *w.kv.state.fault.lock().unwrap() = Some(Fault::writes(Broken::CutShort));
        w.post(&format!("/v/kv-test/{item}/enabled"), &[("state", "off")])
            .await;
        *w.kv.state.fault.lock().unwrap() = None;
        let fields = [
            ("version", version.as_str()),
            ("updated", &updated),
            ("description", "What I typed"),
            ("value", "HUNTER2-VALUE"),
            ("enabled", "on"),
        ];
        let res = w.post(&path, &fields).await;
        assert_eq!(res.status(), StatusCode::CONFLICT, "{path}");
        let html = body_text(res).await;
        for says in [
            "A change to this is still going through",
            "The form below still has what you typed, but for a value or a reason.",
            ">What I typed</textarea>",
            &format!("href=\"/v/kv-test/{item}\">Check it now</a>"),
        ] {
            assert!(html.contains(says), "{path}: {says}: {html}");
        }
        assert!(!html.contains("HUNTER2"), "{html}");
        assert_eq!(
            (of(&html, "version"), of(&html, "updated")),
            (version, updated)
        );
        crate::accessibility::page_basics(&html, &path);
    }
}

/// The same for the settings of a key and of a certificate.
#[tokio::test]
async fn a_setting_that_has_to_wait_keeps_what_was_picked() {
    use support::fault::{Broken, Fault};
    let w = crate::hardening::seeded().await;
    for (item, page, fields, kept) in [
        (
            "keys/app-key",
            "rotation",
            &[
                ("rotate_when", "expiry"),
                ("rotate_days", "45"),
                ("expiry", "365"),
            ][..],
            &["value=\"expiry\" checked", "value=\"45\"", "value=\"365\""][..],
        ),
        (
            "certificates/web-tls",
            "renewal",
            &[("renewal", "email"), ("renew_days", "17")],
            &["value=\"email\" checked", "value=\"17\""],
        ),
    ] {
        let path = format!("/v/kv-test/{item}/{page}");
        let (_, html) = w.page(&path).await;
        let seen = hidden_value(&html, "seen").unwrap();
        *w.kv.state.fault.lock().unwrap() = Some(Fault::writes(Broken::CutShort));
        let off = [("state", "off")];
        w.post(&format!("/v/kv-test/{item}/enabled"), &off).await;
        *w.kv.state.fault.lock().unwrap() = None;
        let fields: Vec<_> = [("seen", seen.as_str())]
            .iter()
            .chain(fields)
            .copied()
            .collect();
        let res = w.post(&path, &fields).await;
        assert_eq!(res.status(), StatusCode::CONFLICT, "{path}");
        let html = body_text(res).await;
        assert!(
            html.contains("A change to this is still going through"),
            "{html}"
        );
        for part in kept {
            assert!(html.contains(part), "{path}: {part}: {html}");
        }
        assert_eq!(hidden_value(&html, "seen"), Some(seen), "{path}");
        crate::accessibility::page_basics(&html, &path);
    }
}

/// Pasting a secret with a stray leading/trailing space or trailing newline
/// saves the exact bytes (never silently altering the secret) and warns the
/// person both after saving and on the reveal page (unless copy-only).
#[tokio::test]
async fn edge_whitespace_is_flagged_on_save_and_reveal_without_stripping() {
    let w = support::world().await;

    // 1. Clean secret on Create: no whitespace warning.
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[
                ("name", "clean-secret"),
                ("value", "exact-val"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let detail = w.landed(res).await;
    assert!(detail.contains("Created clean-secret."));
    assert!(!detail.contains("starts or ends with a space or line break"));

    // 2. Create with stray trailing space: saved byte-for-byte, warned in flash & reveal.
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[
                ("name", "padded-secret"),
                ("value", " pasted-val \n"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        w.kv.state.current("padded-secret").unwrap().value,
        " pasted-val \n"
    );
    let detail = w.landed(res).await;
    assert!(detail.contains("Note: this value starts or ends with a space or line break."));
    assert!(!detail.contains("pasted-val"));

    let rev = w.post("/v/kv-test/secrets/padded-secret/reveal", &[]).await;
    assert_eq!(rev.status(), StatusCode::OK);
    let rev_html = body_text(rev).await;
    assert!(rev_html.contains("This value starts or ends with a space or line break."));

    // 3. Set a new value with stray trailing newline: warned in flash.
    let (ver, upd) = edit_stamp(&w, "clean-secret").await;
    let res = w
        .post(
            "/v/kv-test/secrets/clean-secret/value",
            &[
                ("version", &ver),
                ("updated", &upd),
                ("value", "rotated-val\n"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        w.kv.state.current("clean-secret").unwrap().value,
        "rotated-val\n"
    );
    let detail = w.landed(res).await;
    assert!(detail.contains("Note: this value starts or ends with a space or line break."));

    // 4. Copy-only secret: never shows the whitespace notice on screen.
    w.kv.state.put_with("copy-only-ws", " hidden-ws ", |v| {
        v.tags.insert("keyring-reveal".into(), "copy-only".into());
    });
    let rev = w.post("/v/kv-test/secrets/copy-only-ws/reveal", &[]).await;
    assert_eq!(rev.status(), StatusCode::OK);
    let rev_html = body_text(rev).await;
    assert!(!rev_html.contains("This value starts or ends with a space or line break."));

    // 5. SSH private key with normal trailing newline does NOT false-alarm.
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[
                ("name", "deploy-ssh-key"),
                ("secret_type", "ssh-key"),
                ("host", "git.example"),
                ("username", "deploy"),
                (
                    "private_key",
                    "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n",
                ),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let detail = w.landed(res).await;
    assert!(!detail.contains("starts or ends with a space or line break"));

    // 6. Plain multi-line PEM with a single trailing newline does NOT false-alarm
    // on save or reveal, while a leading space or trailing blank line DOES warn.
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[
                ("name", "plain-pem"),
                ("content_type", "application/x-pem-file"),
                (
                    "value",
                    "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n",
                ),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let detail = w.landed(res).await;
    assert!(!detail.contains("starts or ends with a space or line break"));
    let rev = w.post("/v/kv-test/secrets/plain-pem/reveal", &[]).await;
    assert_eq!(rev.status(), StatusCode::OK);
    assert!(
        !body_text(rev)
            .await
            .contains("This value starts or ends with a space or line break.")
    );

    for (name, val) in [
        ("multiline-leading-space", " line1\nline2\n"),
        ("multiline-blank-tail", "line1\nline2\n\n"),
    ] {
        let res = w
            .post(
                "/v/kv-test/secrets/-/new",
                &[("name", name), ("value", val), ("enabled", "1")],
            )
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{name}");
        let detail = w.landed(res).await;
        assert!(
            detail.contains("Note: this value starts or ends with a space or line break."),
            "{name}: {detail}"
        );
    }
}

/// The form fills in the date there is, so replacing a secret that is about to
/// run out would leave the new value to run out too, with nothing said.
#[tokio::test]
async fn a_new_value_that_takes_a_near_expiry_says_so() {
    let w = support::world().await;
    let day = 86_400;
    let n = keyring::azure::secrets::now_ts();
    let exp = (n / day + 2) * day + day - 1;
    w.kv.state
        .put_with("db-password", "x", |v| v.exp = Some(exp));
    let shown = keyring::dates::iso_date(exp);
    let said = format!(
        "The value it has now expires on {}. The new one gets the same date",
        keyring::dates::format_datetime(exp)
    );
    let (_, html) = w.page("/v/kv-test/secrets/db-password/value").await;
    assert!(html.contains(&said), "{html}");
    let (_, html) = w.page("/v/kv-test/secrets/db-password/edit").await;
    assert!(!html.contains("The new one gets the same date"));
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/value",
            &[("value", "y"), ("expires", &shown), ("enabled", "on")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let html = w.landed(res).await;
    let warned = format!(
        "It expires in 2 days, on {}.",
        keyring::dates::format_date(exp)
    );
    assert!(html.contains(&warned), "{html}");
    // Far enough off, neither says anything.
    let far = keyring::dates::iso_date(n + 200 * day);
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/value",
            &[("value", "z"), ("expires", &far), ("enabled", "on")],
        )
        .await;
    let html = w.landed(res).await;
    assert!(!html.contains("It expires in"), "{html}");
}
