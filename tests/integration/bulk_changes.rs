//! Changing tags, expiry or enabled on many items at once (#216): the
//! "With selected" form on each list, the review page, and the results.

use crate::support;

use axum::http::{Method, StatusCode};
use support::body_text;

const VALUE: &str = "Bulk-S3cret-Value";

fn items<'a>(names: &[&'a str]) -> Vec<(&'static str, &'a str)> {
    names.iter().map(|n| ("item", *n)).collect()
}

async fn post(w: &support::World, path: &str, fields: &[(&str, &str)]) -> (StatusCode, String) {
    let res = w.post(path, fields).await;
    let status = res.status();
    (status, body_text(res).await)
}

/// The review page's hidden `item` fields.
fn review_items(html: &str) -> Vec<String> {
    html.split("name=\"item\" value=\"")
        .skip(1)
        .map(|c| c[..c.find('"').unwrap()].to_owned())
        .collect()
}

fn patches(w: &support::World) -> usize {
    w.kv.state
        .log
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.starts_with("PATCH"))
        .count()
}

#[tokio::test]
async fn list_has_a_with_selected_form_outside_the_filter_form() {
    let w = support::world().await;
    w.kv.state.put("db-password", VALUE);
    for (path, expiry) in [
        ("/v/kv-test/secrets", true),
        ("/v/kv-test/keys", true),
        ("/v/kv-test/certificates", false),
    ] {
        match path {
            "/v/kv-test/keys" => {
                w.kv.state.add_key_with("app-key", "RSA", |_| {});
            }
            "/v/kv-test/certificates" => {
                w.kv.state.add_cert("web-tls", true, "UEZY");
            }
            _ => {}
        }
        let (status, html) = w.page(path).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("id=\"bulk-form\""), "{path}");
        assert!(html.contains("form=\"bulk-form\""), "{path}: checkboxes");
        assert_eq!(html.contains("value=\"expiry\""), expiry, "{path}");
        assert!(!html.contains("value=\"delete\""), "{path}: never delete");
        // The filter form ends before the bulk form starts: not nested.
        let filter_end = html.find("</form>").unwrap();
        assert!(
            filter_end < html.find("id=\"bulk-form\"").unwrap(),
            "{path}"
        );
    }
}

#[tokio::test]
async fn add_a_tag_to_secrets_end_to_end() {
    let w = support::world().await;
    let s = &w.kv.state;
    s.put("db-password", VALUE);
    s.put("api-key", VALUE);
    s.secrets
        .lock()
        .unwrap()
        .get_mut("api-key")
        .unwrap()
        .versions[0]
        .tags
        .insert("env".into(), "prod".into());
    s.add_cert("web-tls", true, "UEZY");
    let _guard = s.no_value_reads();
    // Warm the list cache, so a stale list would show.
    let _ = w.page("/v/kv-test/secrets").await;

    let mut f = items(&["db-password", "api-key", "web-tls"]);
    f.extend([
        ("op", "tag_set"),
        ("tag_name", "rota"),
        ("tag_value", "ops"),
    ]);
    let (status, html) = post(&w, "/v/kv-test/secrets/-/bulk", &f).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(
        html.contains("Set the tag rota=ops on 2 secrets in kv-test?"),
        "{html}"
    );
    assert!(html.contains("Adds rota=ops."));
    assert!(html.contains("This secret belongs to the certificate web-tls"));
    assert_eq!(review_items(&html), ["db-password", "api-key"]);
    assert_eq!(patches(&w), 0, "the review changes nothing");
    assert!(!html.contains(VALUE));

    let picked = review_items(&html);
    let mut f: Vec<(&str, &str)> = picked.iter().map(|n| ("item", n.as_str())).collect();
    f.extend([
        ("op", "tag_set"),
        ("tag_name", "rota"),
        ("tag_value", "ops"),
    ]);
    let (status, html) = post(&w, "/v/kv-test/secrets/-/bulk/apply", &f).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(html.contains("Changed 2 secrets"), "{html}");
    assert!(!html.contains(VALUE));
    let tags = s.current("api-key").unwrap().tags;
    assert_eq!(tags.get("rota").map(String::as_str), Some("ops"));
    assert_eq!(tags.get("env").map(String::as_str), Some("prod"), "kept");
    assert_eq!(s.version_count("api-key"), 1, "no new version");
    assert_eq!(patches(&w), 2);

    // The list shows it straight away.
    let (_, html) = w.page("/v/kv-test/secrets?tag=rota%3Dops").await;
    assert!(
        html.contains(">db-password<") && html.contains(">api-key<"),
        "{html}"
    );
}

#[tokio::test]
async fn mixed_results_refused_deleted_and_managed() {
    let w = support::world().await;
    let s = &w.kv.state;
    for n in ["one", "two", "three", "four"] {
        s.put(n, VALUE);
    }
    s.add_cert("web-tls", true, "UEZY");
    let _guard = s.no_value_reads();
    // `two` refused by Azure; `three` deleted between review and apply;
    // `web-tls` is a certificate's backing secret.
    s.fail_each.lock().unwrap().push((
        Method::PATCH,
        "/secrets/two/".into(),
        403,
        "ForbiddenByRbac",
    ));
    s.soft_delete("three");
    let mut f = items(&["one", "two", "three", "four", "web-tls"]);
    f.push(("op", "disable"));
    f.push(("confirm_count", "5"));
    let (status, html) = post(&w, "/v/kv-test/secrets/-/bulk/apply", &f).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(html.contains("Changed 2 secrets"), "{html}");
    assert!(html.contains("3 secrets weren't changed"));
    assert!(html.contains("Refused by Azure"));
    assert!(html.contains("Key Vault Secrets Officer"), "names the role");
    assert!(html.contains(">Not found<"));
    assert!(html.contains("belongs to the certificate web-tls"));
    assert!(!html.contains("private detail"), "never Azure's message");
    assert!(!s.current("one").unwrap().enabled);
    assert!(!s.current("four").unwrap().enabled);
    assert!(s.current("two").unwrap().enabled);
    assert!(s.current("web-tls").unwrap().enabled, "managed left alone");
    // What is left to do comes first.
    let at = |name: &str| html.find(&format!(">{name}<")).expect("its row");
    let last = ["one", "four"].map(at);
    let first = ["two", "three", "web-tls"].map(at);
    assert!(first.iter().max() < last.iter().min(), "{html}");
}

/// The review says what will happen to each item. One that somebody changed
/// before the button was pressed is left as they made it.
#[tokio::test]
async fn an_item_that_changed_after_the_review_is_left_alone() {
    let w = support::world().await;
    let s = &w.kv.state;
    let fields_of = |html: &str| -> Vec<(String, String)> {
        let mut out = Vec::new();
        for hidden in html.split("<input type=\"hidden\" name=\"").skip(1) {
            let (name, rest) = hidden.split_once("\" value=\"").unwrap();
            let value = rest.split('"').next().unwrap();
            if name != "csrf" {
                out.push((name.to_owned(), value.to_owned()));
            }
        }
        out
    };
    let tag = |name: &str, k: &str, v: &str| {
        let mut all = s.secrets.lock().unwrap();
        let now = all.get_mut(name).unwrap().versions.last_mut().unwrap();
        now.tags.insert(k.into(), v.into());
    };
    type Change<'a> = &'a dyn Fn(&str);
    let owner: Change = &|n| tag(n, "owner", "kim@example.com");
    let other: Change = &|n| tag(n, "rota", "ops");
    let value: Change = &|n| drop(s.put(n, "newer"));
    let expiry: Change = &|n| {
        let mut all = s.secrets.lock().unwrap();
        all.get_mut(n).unwrap().versions[0].exp = Some(4_000_000_000);
    };
    let set_owner = [("op", "owner_set"), ("owner", "alex@example.com")];
    let set_env = [("op", "tag_set"), ("tag_name", "rota"), ("tag_value", "me")];
    let set_expiry = [("op", "expiry"), ("expires", "2090-01-01")];
    for (n, (op, change, left_alone)) in [
        (&set_owner[..], owner, true),
        (&set_owner, other, false),
        // The owner goes on whichever version is current.
        (&set_owner, value, false),
        (&set_env, other, true),
        (&set_env, owner, false),
        (&set_expiry, expiry, true),
        (&set_expiry, value, true),
        (&set_expiry, owner, false),
        (&[("op", "disable")], value, true),
        (&[("op", "disable")], owner, false),
    ]
    .into_iter()
    .enumerate()
    {
        let (a, b) = (format!("a{n}"), format!("b{n}"));
        s.put(&a, VALUE);
        s.put(&b, VALUE);
        let mut f = items(&[&a, &b]);
        f.extend_from_slice(op);
        let (_, html) = post(&w, "/v/kv-test/secrets/-/bulk", &f).await;
        let mut posted = fields_of(&html);
        if op[0].1 == "disable" {
            // A slip in the count doesn't lose what the review showed.
            posted.push(("confirm_count".into(), "9".into()));
            let f: Vec<_> = posted.iter().map(|(k, v)| (&**k, &**v)).collect();
            let (_, html) = post(&w, "/v/kv-test/secrets/-/bulk/apply", &f).await;
            posted = fields_of(&html);
            posted.push(("confirm_count".into(), "2".into()));
        }
        change(&a);
        let before = s.current(&a).unwrap();
        let f: Vec<_> = posted.iter().map(|(k, v)| (&**k, &**v)).collect();
        let (status, html) = post(&w, "/v/kv-test/secrets/-/bulk/apply", &f).await;
        assert_eq!(status, StatusCode::OK, "{n}: {html}");
        let said = html.contains("Somebody changed it after the review");
        assert_eq!(said, left_alone, "{n}: {html}");
        let now = s.current(&a).unwrap();
        assert_eq!(now.updated == before.updated, left_alone, "{n}");
        // The other one is changed either way.
        let done = s.current(&b).unwrap();
        assert!(done.updated > done.created, "{n}: {html}");
    }
}

#[tokio::test]
async fn disable_needs_the_count_typed() {
    let w = support::world().await;
    w.kv.state.put("one", VALUE);
    w.kv.state.put("two", VALUE);
    let mut f = items(&["one", "two"]);
    f.push(("op", "disable"));
    let (_, html) = post(&w, "/v/kv-test/secrets/-/bulk", &f).await;
    assert!(html.contains("id=\"confirm_count\""), "{html}");
    for typed in ["", "1", "3", "two"] {
        let mut g = f.clone();
        g.push(("confirm_count", typed));
        let (status, html) = post(&w, "/v/kv-test/secrets/-/bulk/apply", &g).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{typed:?}");
        assert!(html.contains("type 2 exactly"), "{html}");
        // The review again, still about both, and not an error to start from.
        for n in ["one", "two"] {
            let ticked = format!("name=\"item\" value=\"{n}\"");
            assert!(html.contains(&ticked), "{html}");
        }
        assert!(html.contains("aria-invalid=\"true\""), "{html}");
    }
    assert_eq!(patches(&w), 0);
    f.push(("confirm_count", " 2 "));
    let (status, _) = post(&w, "/v/kv-test/secrets/-/bulk/apply", &f).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!w.kv.state.current("two").unwrap().enabled);
}

#[tokio::test]
async fn bad_selections_are_refused_before_key_vault() {
    let w = support::world().await;
    w.kv.state.put("one", VALUE);
    let before = w.kv.state.log.lock().unwrap().len();
    let many: Vec<String> = (0..101).map(|i| format!("s{i}")).collect();
    let mut over: Vec<(&str, &str)> = many.iter().map(|n| ("item", n.as_str())).collect();
    over.push(("op", "enable"));
    let cases: Vec<(Vec<(&str, &str)>, &str)> = vec![
        (over, "up to 100 secrets at a time"),
        (
            vec![("item", "one"), ("item", "../x"), ("op", "enable")],
            "a name that isn",
        ),
        (vec![("op", "enable")], "Tick at least one"),
        (vec![("item", "one"), ("op", "delete")], "Choose one of"),
        (
            vec![("item", "one"), ("op", "expiry"), ("expires", "2001-01-01")],
            "already passed",
        ),
        (
            vec![("item", "one"), ("op", "expiry"), ("expires", "")],
            "Key Vault can",
        ),
    ];
    for path in [
        "/v/kv-test/secrets/-/bulk",
        "/v/kv-test/secrets/-/bulk/apply",
    ] {
        for (fields, says) in &cases {
            let (status, html) = post(&w, path, fields).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{path} {says}");
            assert!(html.contains(says), "{path}: {says}: {html}");
        }
    }
    // Certificates: no bulk expiry.
    let (status, _) = post(
        &w,
        "/v/kv-test/certificates/-/bulk",
        &[("item", "x"), ("op", "expiry"), ("expires", "2099-01-01")],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(w.kv.state.log.lock().unwrap().len(), before, "nothing sent");
}

#[tokio::test]
async fn a_tag_past_the_limit_is_refused_per_item() {
    let w = support::world().await;
    let s = &w.kv.state;
    s.put("full", VALUE);
    s.put("roomy", VALUE);
    {
        let mut secrets = s.secrets.lock().unwrap();
        let tags = &mut secrets.get_mut("full").unwrap().versions[0].tags;
        for i in 0..15 {
            tags.insert(format!("t{i}"), "x".into());
        }
    }
    let mut f = items(&["full", "roomy"]);
    f.extend([("op", "tag_set"), ("tag_name", "rota"), ("tag_value", "a")]);
    let (_, html) = post(&w, "/v/kv-test/secrets/-/bulk", &f).await;
    assert!(html.contains("Already has 15 tags"), "{html}");
    let (_, html) = post(&w, "/v/kv-test/secrets/-/bulk/apply", &f).await;
    assert!(html.contains("Changed 1 secret"), "{html}");
    assert!(html.contains("Refused by Keyring"));
    assert_eq!(s.current("full").unwrap().tags.len(), 15, "nothing dropped");
    assert!(s.current("roomy").unwrap().tags.contains_key("rota"));
    // Removing a tag writes back the others.
    let mut f = items(&["full"]);
    f.extend([("op", "tag_remove"), ("tag_name", "t3")]);
    let (_, html) = post(&w, "/v/kv-test/secrets/-/bulk/apply", &f).await;
    assert!(html.contains("Changed 1 secret"), "{html}");
    let tags = s.current("full").unwrap().tags;
    assert_eq!(tags.len(), 14);
    assert!(!tags.contains_key("t3"));
}

#[tokio::test]
async fn expiry_on_secrets_and_keys() {
    let w = support::world().await;
    let s = &w.kv.state;
    s.put("db", VALUE);
    s.add_key_with("app-key", "RSA", |_| {});
    s.add_managed_key("cert-key", "0123456789abcdef0123456789abcdef");
    let f = [("item", "db"), ("op", "expiry"), ("expires", "2099-03-01")];
    let (_, html) = post(&w, "/v/kv-test/secrets/-/bulk/apply", &f).await;
    assert!(html.contains("Changed 1 secret"), "{html}");
    let exp = s.current("db").unwrap().exp.unwrap();
    assert_eq!(exp % 86_400, 86_399, "end of the day");

    let f = [
        ("item", "app-key"),
        ("item", "cert-key"),
        ("op", "expiry"),
        ("expires", "2099-03-01"),
    ];
    let (_, html) = post(&w, "/v/kv-test/keys/-/bulk/apply", &f).await;
    assert!(html.contains("Changed 1 key"), "{html}");
    assert!(
        html.contains("belongs to the certificate cert-key"),
        "{html}"
    );
    let keys = s.keys.lock().unwrap();
    assert_eq!(keys["app-key"].versions[0].exp, Some(exp));
}

#[tokio::test]
async fn certificates_take_tags_and_enabled() {
    let w = support::world().await;
    let s = &w.kv.state;
    s.add_cert("web-tls", true, "UEZY");
    s.add_cert("api-tls", true, "UEZY");
    let f = [
        ("item", "web-tls"),
        ("item", "api-tls"),
        ("op", "tag_set"),
        ("tag_name", "team"),
        ("tag_value", "web"),
    ];
    let (_, html) = post(&w, "/v/kv-test/certificates/-/bulk/apply", &f).await;
    assert!(html.contains("Changed 2 certificates"), "{html}");
    let team = s.certs.lock().unwrap()["web-tls"].versions[0].tags["team"].clone();
    assert_eq!(team, "web");
    let f = [("item", "web-tls"), ("op", "enable")];
    let (_, html) = post(&w, "/v/kv-test/certificates/-/bulk/apply", &f).await;
    assert!(html.contains("No change needed"), "{html}");
    assert!(html.contains("Changed 0 certificates"), "{html}");
}

#[tokio::test]
async fn readers_see_the_button_disabled_with_the_role() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    w.arm.state.authz.lock().unwrap().permissions =
        Some(vec![support::role_data_actions("Key Vault Reader")]);
    w.kv.state.put("db", VALUE);
    let (_, html) = w.page("/v/kv-test/secrets").await;
    let at = html.find(">Review changes<").unwrap();
    let tag = &html[html[..at].rfind("<button").unwrap()..at];
    assert!(tag.contains(" disabled"), "{tag}");
    assert!(html.contains(
        "id=\"bulk-needs\">Needs <a href=\"/v/kv-test/my-access\">Key Vault Secrets Officer<"
    ));
}

#[tokio::test]
async fn interactive_edit_and_bulk_patch_share_the_same_item_claim() {
    let w = support::world().await;
    w.kv.state.put("db-password", VALUE);
    let edit = "/v/kv-test/secrets/db-password/edit";
    let (_, html) = w.page(edit).await;
    let version = support::hidden_value(&html, "version").unwrap();
    let updated = support::hidden_value(&html, "updated").unwrap();
    let started = std::sync::Arc::new(tokio::sync::Notify::new());
    let resume = std::sync::Arc::new(tokio::sync::Notify::new());
    *w.kv.state.pause_patch.lock().unwrap() = Some((started.clone(), resume.clone()));
    let fields = [
        ("item", "db-password"),
        ("op", "tag_set"),
        ("tag_name", "team"),
        ("tag_value", "ops"),
    ];
    let bulk = post(&w, "/v/kv-test/secrets/-/bulk/apply", &fields);
    let edit_attempt = async {
        tokio::time::timeout(std::time::Duration::from_secs(5), started.notified())
            .await
            .unwrap();
        let (status, _) = post(
            &w,
            edit,
            &[
                ("version", &version),
                ("updated", &updated),
                ("reveal", "none"),
            ],
        )
        .await;
        resume.notify_one();
        assert_eq!(status, StatusCode::CONFLICT);
    };
    let ((status, _), ()) = tokio::join!(bulk, edit_attempt);
    assert_eq!(status, StatusCode::OK);
    assert_eq!(patches(&w), 1);
    assert_eq!(
        w.kv.state.current("db-password").unwrap().tags["team"],
        "ops"
    );
}

/// A certificate Keyring has just created holds its claim until someone
/// sees that it finished. A bulk change looks, as every other change does.
#[tokio::test]
async fn a_certificate_just_created_can_be_changed_in_bulk() {
    let w = support::world().await;
    let hold = |on: bool| *w.kv.state.cert_extra.hold_self_signed.lock().unwrap() = on;
    hold(true);
    let res = w
        .post(
            "/v/kv-test/certificates/-/new",
            &[
                ("name", "web-tls"),
                ("common_name", "keyring.test"),
                ("issuer", "Self"),
                ("validity_months", "12"),
                ("key", "RSA-2048"),
                ("exportable", "on"),
                ("format", "pfx"),
                ("renewal", "auto"),
                ("renew_days", "30"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    w.page("/v/kv-test/certificates/web-tls").await;
    hold(false);
    let f = [
        ("item", "web-tls"),
        ("op", "tag_set"),
        ("tag_name", "team"),
        ("tag_value", "web"),
    ];
    let (_, html) = post(&w, "/v/kv-test/certificates/-/bulk/apply", &f).await;
    assert!(html.contains("Changed 1 certificate"), "{html}");
}

/// A change Key Vault gave no clear answer to isn't counted as not made.
#[tokio::test]
async fn a_change_with_no_clear_answer_is_unknown_not_failed() {
    let w = support::world().await;
    w.kv.state.put("unsure", VALUE);
    w.kv.state.put("good", VALUE);
    w.kv.state.fail_each.lock().unwrap().push((
        Method::PATCH,
        "/secrets/unsure/".into(),
        500,
        "InternalServerError",
    ));
    let mut f = items(&["unsure", "good"]);
    f.extend([("op", "tag_set"), ("tag_name", "env"), ("tag_value", "x")]);
    let (status, html) = post(&w, "/v/kv-test/secrets/-/bulk/apply", &f).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(html.contains("Changed 1 secret "), "{html}");
    assert!(
        html.contains("Keyring can't tell whether 1 secret was changed"),
        "{html}"
    );
    assert!(!html.contains("wasn't changed"), "{html}");
    assert!(!html.contains("Every secret was changed"), "{html}");
    assert!(html.contains(">Unknown<"), "{html}");
}

/// With every change in doubt, the audit event doesn't claim none was made.
#[tokio::test]
async fn the_audit_event_never_calls_a_change_in_doubt_none() {
    let ingest = support::ingestion::start().await;
    let identity = support::start_identity().await;
    let leak = |s: String| -> &'static str { s.leak() };
    let w = support::world_with(&[
        (
            "KEYRING_MANAGED_IDENTITY_CLIENT_ID",
            support::IDENTITY_CLIENT_ID,
        ),
        ("IDENTITY_ENDPOINT", leak(identity.endpoint())),
        ("IDENTITY_HEADER", support::IDENTITY_HEADER),
        (
            "KEYRING_AUDIT_INGESTION_ENDPOINT",
            "https://keyring-x1.australiaeast-1.ingest.monitor.azure.com",
        ),
        ("KEYRING_AUDIT_DCR_ID", support::ingestion::DCR_ID),
        ("KEYRING_AUDIT_STREAM", support::ingestion::STREAM),
        ("KEYRING_TEST_AUDIT_INGESTION_URL", leak(ingest.url())),
    ])
    .await;
    for (name, status, code) in [
        ("unsure", 500, "InternalServerError"),
        ("refused", 400, "BadParameter"),
    ] {
        w.kv.state.put(name, VALUE);
        w.kv.state.fail_each.lock().unwrap().push((
            Method::PATCH,
            format!("/secrets/{name}/"),
            status,
            code,
        ));
        let mut f = items(&[name]);
        f.extend([("op", "tag_set"), ("tag_name", "env"), ("tag_value", "x")]);
        let (status, _) = post(&w, "/v/kv-test/secrets/-/bulk/apply", &f).await;
        assert_eq!(status, StatusCode::OK);
    }
    w.state.audit_sink.as_ref().unwrap().shutdown().await;
    let codes: Vec<String> = ingest
        .state
        .rows()
        .iter()
        .filter(|r| r["ItemName"].is_null())
        .map(|r| r["ReasonCode"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(codes, ["partly_changed", "none_changed"]);
}

/// The page says "up to 100", so a hundred is fine and one more isn't.
#[tokio::test]
async fn a_hundred_items_and_no_more() {
    let w = support::world().await;
    let names: Vec<String> = (0..101).map(|i| format!("s{i:03}")).collect();
    for n in &names {
        w.kv.state.put(n, "v");
    }
    for (take, status) in [
        (100, StatusCode::OK),
        (101, StatusCode::UNPROCESSABLE_ENTITY),
    ] {
        let mut form: Vec<(&str, &str)> = names
            .iter()
            .take(take)
            .map(|n| ("item", n.as_str()))
            .collect();
        form.extend([("op", "tag_set"), ("tag_name", "rota"), ("tag_value", "x")]);
        let res = w.post("/v/kv-test/secrets/-/bulk", &form).await;
        assert_eq!(res.status(), status, "{take}");
    }
}

/// Review the normalised value that would be written, including line breaks.
#[tokio::test]
async fn review_shows_the_checked_value_once_before_the_table() {
    let w = support::world().await;
    let s = &w.kv.state;
    s.put("db-password", VALUE);
    s.add_key_with("app-key", "RSA", |_| {});
    s.add_cert("web-tls", true, "UEZY");
    let _guard = s.no_value_reads();
    for (kind, name) in [
        ("secrets", "db-password"),
        ("keys", "app-key"),
        ("certificates", "web-tls"),
    ] {
        let path = format!("/v/kv-test/{kind}/-/bulk");
        for (field, raw, label, expected) in [
            ("owner", " Ops@Example.COM ", "New owner", "Ops@example.com"),
            (
                "notify",
                "a@example.com,B@Example.com,a@example.com",
                "New notify list",
                "a@example.com, B@example.com",
            ),
            (
                "description",
                " Pay <weekly>\r\nonly ",
                "New description",
                "Pay &#60;weekly&#62;\nonly",
            ),
        ] {
            let op = format!("{field}_set");
            let fields = [("item", name), ("op", op.as_str()), (field, raw)];
            let (status, html) = post(&w, &path, &fields).await;
            assert_eq!(status, StatusCode::OK);
            let (heading, rest) = html.split_once("</h1>").unwrap();
            let (intro, table) = rest.split_once("<table").unwrap();
            assert!(!heading.contains(expected));
            assert!(intro.contains(label), "{kind} {field}: {intro}");
            assert_eq!(intro.matches(expected).count(), 1, "{kind} {field}");
            assert!(!table.split_once("</table>").unwrap().0.contains(expected));
            assert!(!html.contains(VALUE));
        }
    }
    assert_eq!(patches(&w), 0);
}

/// The question, its button and the page when nothing would change.
#[tokio::test]
async fn the_review_asks_in_plain_words() {
    let w = support::world().await;
    for name in ["one", "two"] {
        w.kv.state.put_with(name, "x", |v| {
            v.tags.insert("owner".into(), "ann@example.com".into());
            v.tags.insert("env".into(), "dev".into());
        });
    }
    for (fields, says) in [
        (vec![("op", "disable")], Some("Disable 2 secrets")),
        (
            vec![("op", "owner_remove")],
            Some("Remove the owner from 2 secrets"),
        ),
        (
            vec![("op", "tag_remove"), ("tag_name", "env")],
            Some("Remove the tag env from 2 secrets"),
        ),
        (
            vec![
                ("op", "tag_set"),
                ("tag_name", "env"),
                ("tag_value", "prod"),
            ],
            Some("Set the tag env=prod on 2 secrets"),
        ),
        (vec![("op", "enable")], None),
        (vec![("op", "description_remove")], None),
    ] {
        let mut form = fields.clone();
        form.extend([("item", "one"), ("item", "two")]);
        let res = w.post("/v/kv-test/secrets/-/bulk", &form).await;
        assert_eq!(res.status(), StatusCode::OK, "{fields:?}");
        let html = body_text(res).await;
        match says {
            Some(says) => {
                assert!(
                    html.contains(&format!("<h1>{says} in kv-test?</h1>")),
                    "{html}"
                );
                assert!(html.contains(&format!(">{says}</button>")), "{html}");
            }
            None => {
                assert!(
                    html.contains("<h1>None of these secrets would change</h1>"),
                    "{html}"
                );
                assert!(!html.contains("/bulk/apply"), "{fields:?}");
                assert!(html.contains(">Back to the secrets</a>"), "{html}");
            }
        }
    }
}

/// A certificate asked for elsewhere, since the review was opened or before,
/// is off only because it isn't issued. Nothing is turned on or off, and the
/// results say why.
#[tokio::test]
async fn a_certificate_not_issued_yet_is_neither_turned_on_nor_off() {
    let w = support::world().await;
    let policy = support::certs::default_policy(true, false);
    w.kv.state.add_cert_version("soon-tls", None, policy, |v| {
        v.enabled = false;
        v.exp = None;
    });
    for op in ["enable", "disable"] {
        let form = [("item", "soon-tls"), ("op", op), ("confirm_count", "1")];
        let res = w.post("/v/kv-test/certificates/-/bulk/apply", &form).await;
        assert_eq!(res.status(), StatusCode::OK, "{op}");
        let html = body_text(res).await;
        assert!(
            html.contains("No certificate has been issued"),
            "{op}: {html}"
        );
        assert!(!w.kv.state.certs.lock().unwrap()["soon-tls"].versions[0].enabled);
    }
}

/// A slip in what was typed is asked for again with every tick kept, and the
/// answer goes on to the review.
#[tokio::test]
async fn a_mistake_in_the_change_keeps_what_was_ticked() {
    let w = support::world().await;
    w.kv.state.put("one", VALUE);
    w.kv.state.put("two", VALUE);
    for (op, field, wrong, right) in [
        ("tag_set", "tag_name", "", "env"),
        ("tag_remove", "tag_name", "", "env"),
        ("description_set", "description", "", "A note"),
        ("owner_set", "owner", "not an address", "sam@example.com"),
        ("notify_set", "notify", "nope", "sam@example.com"),
        ("expiry", "expires", "2001-01-01", "2099-01-01"),
    ] {
        let mut f = items(&["one", "two"]);
        f.extend([("op", op), ("tag_value", "prod")]);
        let mut first = f.clone();
        first.push((field, wrong));
        let (status, html) = post(&w, "/v/kv-test/secrets/-/bulk", &first).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{op}");
        crate::accessibility::page_basics(&html, op);
        for n in ["one", "two"] {
            let ticked = format!("name=\"item\" value=\"{n}\"");
            assert!(html.contains(&ticked), "{op}: {html}");
        }
        assert!(
            html.contains(&format!("name=\"op\" value=\"{op}\"")),
            "{op}"
        );
        assert!(html.contains(&format!("href=\"#{field}\"")), "{op}: {html}");
        assert!(html.contains(&format!("id=\"{field}\"")), "{op}: {html}");
        if !wrong.is_empty() {
            assert!(html.contains(&format!("value=\"{wrong}\"")), "{op}: {html}");
        }
        assert_eq!(html.contains("value=\"prod\""), op == "tag_set", "{op}");
        f.push((field, right));
        let (status, html) = post(&w, "/v/kv-test/secrets/-/bulk", &f).await;
        assert_eq!(status, StatusCode::OK, "{op}");
        assert!(
            html.contains("What will happen to each secret"),
            "{op}: {html}"
        );
    }
    assert_eq!(patches(&w), 0);
    // The change that the message names is there to choose, ticks and all.
    for (op, field, typed, instead) in [
        ("description_set", "description", "", "description_remove"),
        ("owner_set", "owner", "", "owner_remove"),
        ("notify_set", "notify", "", "notify_remove"),
        ("tag_set", "tag_name", "description", "description_set"),
        ("tag_set", "tag_name", "owner", "owner_set"),
        ("tag_remove", "tag_name", "notify", "notify_remove"),
    ] {
        let mut f = items(&["one", "two"]);
        f.extend([("op", op), (field, typed)]);
        let (_, html) = post(&w, "/v/kv-test/secrets/-/bulk", &f).await;
        let button = format!("<button type=\"submit\" name=\"op\" value=\"{instead}\"");
        assert!(html.contains(&button), "{op} {typed}: {html}");
        // As a browser sends it: the button's own field after the form's.
        f.push(("op", instead));
        let (status, html) = post(&w, "/v/kv-test/secrets/-/bulk", &f).await;
        let asks = instead.ends_with("_set");
        assert_eq!(status.is_client_error(), asks, "{instead}: {html}");
        // Neither has one to remove, which the review says of each.
        let two = "<th scope=\"row\" class=\"item-name\">two</th>";
        assert!(html.contains(two) || asks, "{instead}: {html}");
    }
    // Certificates too, but not their expiry, which their policy sets.
    w.kv.state.add_cert("web-tls", true, "UEZY");
    for (op, field, asked_again) in [("tag_set", "tag_name", true), ("expiry", "expires", false)] {
        let mut f = items(&["web-tls"]);
        f.extend([("op", op), (field, "")]);
        let (_, html) = post(&w, "/v/kv-test/certificates/-/bulk", &f).await;
        let ticked = html.contains("name=\"item\" value=\"web-tls\"");
        assert_eq!(ticked, asked_again, "{op}: {html}");
    }
}

/// Twenty at a time from a filtered list: each round leads back to it, from
/// the review, a mistake on the way and the results.
#[tokio::test]
async fn a_bulk_change_leads_back_to_the_filtered_list() {
    let w = support::world().await;
    let s = &w.kv.state;
    s.put("db-one", VALUE);
    s.put("db-two", VALUE);
    s.put_with("api-key", VALUE, |v| {
        v.tags.insert("owner".into(), "kim@example.com".into());
    });
    s.add_cert("web-tls", true, "UEZY");
    let list = "/v/kv-test/secrets?q=&tag=&show=ownerless";
    let link = |html: &str, words: &str| {
        let shown = list.replace('&', "&#38;");
        assert!(
            html.contains(&format!("href=\"{shown}\">{words}</a>")),
            "{words}: {html}"
        );
    };
    let (_, html) = w.page(list).await;
    for (name, there) in [
        ("db-one", true),
        ("db-two", true),
        ("api-key", false),
        ("web-tls", false),
    ] {
        assert_eq!(
            html.contains(&format!(">{name}</a>")),
            there,
            "{name}: {html}"
        );
    }
    assert!(
        html.contains("<option value=\"ownerless\" selected>No owner</option>"),
        "{html}"
    );
    // A certificate's key is the certificate's owner's as well.
    w.kv.state.add_key_with("signing", "RSA", |_| {});
    let (_, keys) = w.page("/v/kv-test/keys?show=ownerless").await;
    assert!(keys.contains(">signing</a>"), "{keys}");
    assert!(!keys.contains(">web-tls</a>"), "{keys}");
    let review = "/v/kv-test/secrets/-/bulk";
    let form = support::browser::untouched_form(&html, review);
    let back = &form.iter().find(|(k, _)| k == "back").unwrap().1;
    assert_eq!(back, list);
    let mut f = items(&["db-one"]);
    f.extend([
        ("op", "owner_set"),
        ("owner", "not an address"),
        ("back", back),
    ]);
    let (_, html) = post(&w, review, &f).await;
    link(&html, "Cancel");
    f[2].1 = "ops@example.com";
    let (_, html) = post(&w, review, &f).await;
    link(&html, "Cancel");
    let (_, html) = post(&w, "/v/kv-test/secrets/-/bulk/apply", &f).await;
    link(&html, "Back to the secrets");
    let (_, html) = w.page(list).await;
    assert!(
        !html.contains(">db-one</a>") && html.contains(">db-two</a>"),
        "{html}"
    );
    // A page of the whole list can't be found again after a change.
    for (at, to) in [
        ("/v/kv-test/secrets?page=4", "/v/kv-test/secrets"),
        (
            "/v/kv-test/secrets?q=&tag=&show=&page=4",
            "/v/kv-test/secrets",
        ),
        (
            "/v/kv-test/secrets?q=db&page=2",
            "/v/kv-test/secrets?q=db&#38;page=2",
        ),
    ] {
        f[3].1 = at;
        let (_, html) = post(&w, review, &f).await;
        assert!(
            html.contains(&format!("href=\"{to}\">Back to the secrets</a>")),
            "{at}: {html}"
        );
    }
    // Nowhere but this list.
    for odd in [
        "https://evil.example/",
        "//evil.example",
        "/v/kv-test/secrets/db-two",
        "/v/kv-test/secretsx?a",
        "/v/other/secrets?q=a",
    ] {
        f[3].1 = odd;
        let (_, html) = post(&w, review, &f).await;
        assert!(
            html.contains("href=\"/v/kv-test/secrets\">"),
            "{odd}: {html}"
        );
        assert!(
            !html.contains("evil") && !html.contains("/v/other"),
            "{odd}: {html}"
        );
    }
}

/// Many items at once are what goes over Key Vault's limit, so each waits
/// longer for it than a single change does.
#[tokio::test]
async fn an_item_of_many_waits_longer_when_key_vault_is_busy() {
    let w = support::world().await;
    w.kv.state.put("one", VALUE);
    *w.kv.state.throttle_secs.lock().unwrap() = 0;
    let busy = |times| *w.kv.state.throttle_next.lock().unwrap() = times;
    let mut f = items(&["one"]);
    f.extend([
        ("op", "tag_set"),
        ("tag_name", "env"),
        ("tag_value", "test"),
    ]);
    busy(5);
    let (_, html) = post(&w, "/v/kv-test/secrets/-/bulk/apply", &f).await;
    assert!(html.contains("Every secret was changed."), "{html}");
    // It gives up in the end.
    f[3].1 = "prod";
    busy(100);
    let (_, html) = post(&w, "/v/kv-test/secrets/-/bulk/apply", &f).await;
    assert!(html.contains("Key Vault was too busy."), "{html}");
    let left = std::mem::take(&mut *w.kv.state.throttle_next.lock().unwrap());
    assert!(left > 80, "{left}");
}

/// The CSV inside a page's "download" link.
fn kept(html: &str) -> Option<String> {
    let at = html.split("href=\"data:text/csv;charset=utf-8,").nth(1)?;
    let encoded = &at[..at.find('"').unwrap()];
    let form = format!("v={}", encoded.replace('+', "%2B"));
    let mut pairs = url::form_urlencoded::parse(form.as_bytes());
    Some(pairs.next()?.1.into_owned())
}

#[tokio::test]
async fn markings_on_bulk_downloads_preserve_the_guarded_original() {
    let w = support::world_with(&[("KEYRING_PROTECTIVE_MARKING", "PROTECTED")]).await;
    w.kv.state.put_with("one", VALUE, |v| {
        v.tags.insert("owner".into(), "=sam@example.com".into());
    });
    let mut f = items(&["one"]);
    f.extend([("op", "owner_set"), ("owner", "kim@example.com")]);
    for path in [
        "/v/kv-test/secrets/-/bulk",
        "/v/kv-test/secrets/-/bulk/apply",
    ] {
        let (status, html) = post(&w, path, &f).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            kept(&html).as_deref(),
            Some(
                "Protective marking,PROTECTED\r\nname,field,was\r\none,owner,'=sam@example.com\r\n"
            )
        );
    }
}

/// Key Vault keeps no earlier tags, so what a bulk change replaces is named
/// before it is confirmed and after, and is there to download: a mistake can
/// be put right. So it is for one whose answer never came, which may have
/// been changed.
#[tokio::test]
async fn what_a_bulk_change_replaces_is_named_and_kept() {
    let w = support::world().await;
    let s = &w.kv.state;
    for (n, owner) in [("one", "alex@example.com"), ("two", "=sam@example.com")] {
        s.put_with(n, VALUE, |v| {
            v.tags.insert("owner".into(), owner.into());
        });
    }
    s.put("three", VALUE);
    let mut f = items(&["one", "two", "three"]);
    f.push(("op", "owner_set"));
    f.push(("owner", "kim@example.com"));
    let (status, review) = post(&w, "/v/kv-test/secrets/-/bulk", &f).await;
    assert_eq!(status, StatusCode::OK, "{review}");
    assert!(
        review.contains("Replaces its owner, alex@example.com."),
        "{review}"
    );
    let file = "name,field,was\r\none,owner,alex@example.com\r\ntwo,owner,'=sam@example.com\r\nthree,owner,\r\n";
    assert_eq!(kept(&review).as_deref(), Some(file), "{review}");

    s.fail_each.lock().unwrap().push((
        Method::PATCH,
        "/secrets/two/".into(),
        500,
        "InternalServerError",
    ));
    s.fail_each.lock().unwrap().push((
        Method::PATCH,
        "/secrets/three/".into(),
        403,
        "ForbiddenByRbac",
    ));
    let (status, html) = post(&w, "/v/kv-test/secrets/-/bulk/apply", &f).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(
        html.contains("Replaces its owner, alex@example.com."),
        "{html}"
    );
    assert!(html.contains(">Unknown</span>"), "{html}");
    // The one that Azure refused wasn't changed, so isn't in the file.
    assert_eq!(
        kept(&html).as_deref(),
        Some("name,field,was\r\none,owner,alex@example.com\r\ntwo,owner,'=sam@example.com\r\n"),
        "{html}"
    );
}

/// Every change that takes something away says what, in the words and the file.
#[tokio::test]
async fn each_kind_of_change_keeps_what_was_there() {
    let w = support::world().await;
    w.kv.state.put_with("one", VALUE, |v| {
        v.tags
            .insert("description".into(), "Used by <billing>,\nnightly".into());
        v.tags
            .insert("notify".into(), "a@example.com,b@example.com".into());
        v.tags.insert("team".into(), "pay".into());
        v.exp = Some(1_900_000_000);
    });
    for (op, extra, said, row) in [
        (
            "description_set",
            vec![("description", "new")],
            "which was “Used by &#60;billing&#62;,\nnightly”.",
            "one,description,\"Used by <billing>,\nnightly\"\r\n",
        ),
        (
            "description_remove",
            vec![],
            "Removes its description, “Used by",
            "one,description,\"Used by <billing>,\nnightly\"\r\n",
        ),
        (
            "notify_remove",
            vec![],
            "Removes its notify list, a@example.com,b@example.com.",
            "one,notify,\"a@example.com,b@example.com\"\r\n",
        ),
        (
            "tag_set",
            vec![("tag_name", "team"), ("tag_value", "ops")],
            "Changes team from pay to ops.",
            "one,tag team,pay\r\n",
        ),
        (
            "expiry",
            vec![("expires", "2090-01-01")],
            "Changes expiry from 17 Mar 2030",
            "one,expires,\"17 Mar 2030, 17:46 UTC\"\r\n",
        ),
        ("disable", vec![], "Disables it.", "one,enabled,yes\r\n"),
    ] {
        let mut f = items(&["one"]);
        f.push(("op", op));
        f.extend(extra);
        let (status, html) = post(&w, "/v/kv-test/secrets/-/bulk", &f).await;
        assert_eq!(status, StatusCode::OK, "{op}: {html}");
        assert!(html.contains(said), "{op}: {html}");
        let file = kept(&html).unwrap_or_default();
        assert_eq!(file, format!("name,field,was\r\n{row}"), "{op}");
    }
    assert_eq!(patches(&w), 0);
}
