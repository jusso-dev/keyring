//! Copy a secret to another vault without showing its value (#215).
//! Against a mock Key Vault serving two vaults, `kv-test` (the source)
//! and `kv-prod` (the target), and mock Resource Graph listing both.

use crate::support;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use support::keyvault::KvState;
use support::{World, body_text, location};
use tower::ServiceExt;

const VALUE: &str = "C0py-Me-Secret-<&>\"'";
const COPY: &str = "/v/kv-test/secrets/db-password/copy";

struct Two {
    w: World,
    source: Arc<KvState>,
    target: Arc<KvState>,
}

impl Two {
    /// Key Vault calls other than the source's versions list, which the
    /// reveal limit check reads (properties only) before step-up and the
    /// reason.
    fn kv_calls(&self) -> usize {
        let not_list = |l: &&String| !(l.starts_with("GET ") && l.ends_with("/versions"));
        self.source
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(not_list)
            .count()
            + self.target.log.lock().unwrap().len()
    }

    fn value_reads(&self) -> usize {
        self.source
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.starts_with("GET ") && l.ends_with("/secrets/db-password"))
            .count()
    }

    fn writes(&self) -> usize {
        self.target
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.starts_with("PUT "))
            .count()
    }
}

async fn two(extra: &[(&'static str, &'static str)]) -> Two {
    let source = Arc::new(KvState::default());
    let target = Arc::new(KvState::default());
    let w = support::world_of_vaults_with(
        vec![("kv-test", source.clone()), ("kv-prod", target.clone())],
        extra,
    )
    .await;
    source.put_with("db-password", VALUE, |v| {
        v.content_type = Some("text/plain".into());
        v.tags = [("env".to_owned(), "test".to_owned())].into();
        v.nbf = Some(1_700_000_000);
        v.exp = Some(4_000_000_000);
    });
    source.add_cert("web-tls", true, "UEZY");
    Two { w, source, target }
}

fn all_fields(name: &str) -> Vec<(&'static str, String)> {
    vec![
        ("to_vault", "kv-prod".into()),
        ("to_name", name.into()),
        ("content_type", "on".into()),
        ("tags", "on".into()),
        ("dates", "on".into()),
        ("enabled", "on".into()),
    ]
}

async fn post(t: &Two, path: &str, fields: &[(&'static str, String)]) -> (StatusCode, String) {
    let f: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let res = t.w.post(path, &f).await;
    let status = res.status();
    assert_eq!(
        res.headers()
            .get("cache-control")
            .map(|v| v.to_str().unwrap()),
        Some("no-store, max-age=0"),
        "{path}: every answer in the flow is no-store"
    );
    (status, body_text(res).await)
}

#[tokio::test]
async fn the_form_lists_the_vaults_you_can_see() {
    let t = two(&[]).await;
    let res = t.w.get(COPY).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers().get("cache-control").unwrap(),
        "no-store, max-age=0"
    );
    let html = body_text(res).await;
    assert!(html.contains("<option value=\"kv-prod\">kv-prod</option>"));
    assert!(
        html.contains("value=\"db-password\""),
        "same name by default"
    );
    assert!(html.contains("name=\"tags\" type=\"checkbox\" value=\"on\" checked"));
    assert!(!html.contains("C0py-Me"));
    assert_eq!(t.value_reads(), 0);
    // The secret's page links to it.
    let (_, html) = t.w.page("/v/kv-test/secrets/db-password").await;
    assert!(
        html.contains("href=\"/v/kv-test/secrets/db-password/copy\">Copy to another vault</a>")
    );
}

/// The name in the address fills in the form only when it could be one.
#[tokio::test]
async fn a_name_that_cant_be_is_refused_and_never_filled_in() {
    let t = two(&[]).await;
    for (asked, filled) in [
        ("other", "other"),
        ("a%20b", "db-password"),
        ("", "db-password"),
    ] {
        let html = body_text(t.w.get(&format!("{COPY}?to_name={asked}")).await).await;
        let field = format!("name=\"to_name\" type=\"text\" value=\"{filled}\"");
        assert!(html.contains(&field), "{asked}: {html}");
    }
    let review = format!("{COPY}/review?to_vault=kv-prod&to_name=a%20b");
    let res = t.w.get(&review).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(html.contains("id=\"to_name-error\""), "{html}");
    let (status, _) = post(&t, COPY, &all_fields("a b")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!((t.value_reads(), t.writes()), (0, 0));
}

#[tokio::test]
async fn copy_to_a_new_name() {
    let t = two(&[]).await;
    // The review names both vaults and reads no value.
    let res = t
        .w
        .get(&format!(
            "{COPY}/review?to_vault=kv-prod&to_name=db-copy&content_type=on&tags=on&dates=on&enabled=on"
        ))
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers().get("cache-control").unwrap(),
        "no-store, max-age=0"
    );
    let html = body_text(res).await;
    assert!(html.contains(
        "There's no secret called <span class=\"item-name\">db-copy</span> in kv-prod yet."
    ));
    assert!(html.contains("The value isn't shown"));
    assert!(html.contains("<dd><span class=\"item-name\">db-password</span> in kv-test</dd>"));
    assert!(!html.contains("C0py-Me"));
    assert_eq!(t.value_reads(), 0, "the review reads no value");

    let (status, _) = {
        let f = all_fields("db-copy");
        let fv: Vec<(&str, &str)> = f.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let res = t.w.post(COPY, &fv).await;
        assert_eq!(location(&res), "/v/kv-test/secrets/db-password");
        assert!(!location(&res).contains("C0py"));
        (res.status(), body_text(res).await)
    };
    assert_eq!(status, StatusCode::SEE_OTHER);
    let copied = t.target.current("db-copy").unwrap();
    assert_eq!(copied.value, VALUE);
    assert_eq!(copied.content_type.as_deref(), Some("text/plain"));
    assert_eq!(copied.tags.get("env").map(String::as_str), Some("test"));
    assert_eq!(
        (copied.nbf, copied.exp),
        (Some(1_700_000_000), Some(4_000_000_000))
    );
    assert!(copied.enabled);
    // The source is untouched, and the next page doesn't show the value.
    assert_eq!(t.source.version_count("db-password"), 1);
    let (_, html) = t.w.page("/v/kv-test/secrets/db-password").await;
    assert!(!html.contains("C0py-Me"));
    // Every call went as the person (their on-behalf-of token).
    for b in t.target.bearers.lock().unwrap().iter() {
        assert!(b.starts_with("Bearer obo:"), "as the person");
    }
}

#[tokio::test]
async fn bring_only_the_value() {
    let t = two(&[]).await;
    let (status, _) = post(
        &t,
        COPY,
        &[("to_vault", "kv-prod".into()), ("to_name", "bare".into())],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let copied = t.target.current("bare").unwrap();
    assert_eq!(copied.value, VALUE);
    assert_eq!(copied.content_type, None);
    assert!(copied.tags.is_empty());
    assert_eq!((copied.nbf, copied.exp), (None, None));
    assert!(!copied.enabled, "unticked enabled makes the copy disabled");
}

#[tokio::test]
async fn copy_onto_an_existing_name_adds_a_version() {
    let t = two(&[]).await;
    t.target.put("db-password", "old-target-value");
    let (status, html) = {
        let res =
            t.w.get(&format!(
                "{COPY}/review?to_vault=kv-prod&to_name=db-password"
            ))
            .await;
        (res.status(), body_text(res).await)
    };
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("<strong>new version</strong>"), "{html}");
    assert!(!html.contains("old-target-value"));
    let (status, _) = confirm_reviewed(&t, &html).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(t.target.version_count("db-password"), 2);
    assert_eq!(t.target.current("db-password").unwrap().value, VALUE);
}

/// Keyring's own time limit can end a copy whose write Key Vault never
/// answers. It may have been written, so the page doesn't say to try again.
#[tokio::test]
async fn a_copy_cut_off_by_the_time_limit_is_in_doubt() {
    use support::fault::{Broken, Fault};
    let mut t = two(&[]).await;
    t.w.state.request_limit = std::time::Duration::from_millis(1500);
    t.w.app = keyring::app(t.w.state.clone());
    let form = all_fields("db-copy");
    let fields: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
    for (fault, says) in [
        (Fault::every_request(Broken::Hang), "That took too long"),
        (Fault::writes(Broken::Hang), "may or may not have been made"),
    ] {
        *t.target.fault.lock().unwrap() = Some(fault);
        let res = t.w.post(COPY, &fields).await;
        assert_eq!(res.status(), StatusCode::GATEWAY_TIMEOUT);
        let html = body_text(res).await;
        assert!(html.contains(says), "{html}");
    }
}

#[tokio::test]
async fn copy_onto_a_deleted_name_is_refused() {
    let t = two(&[]).await;
    t.target.put("gone", "x");
    t.target.soft_delete("gone");
    let res =
        t.w.get(&format!("{COPY}/review?to_vault=kv-prod&to_name=gone"))
            .await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let html = body_text(res).await;
    assert!(html.contains(
        "A deleted secret called <span class=\"item-name\">gone</span> is still kept in kv-prod"
    ));
    assert!(!html.contains("Copy to kv-prod</button>"), "no copy button");
    // A post anyway stops before the value is read.
    let (status, html) = post(&t, COPY, &all_fields("gone")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(html.contains("Recover it first"), "{html}");
    assert_eq!(t.value_reads(), 0);
    assert_eq!(t.writes(), 0);
}

#[tokio::test]
async fn a_source_read_refused_writes_nothing() {
    let t = two(&[]).await;
    t.source.fail_each.lock().unwrap().push((
        Method::GET,
        "/secrets/db-password$".into(),
        403,
        "ForbiddenByRbac",
    ));
    let (status, html) = post(&t, COPY, &all_fields("db-copy")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(html.contains("Key Vault Secrets User"), "{html}");
    assert!(!html.contains("private detail"));
    assert_eq!(t.writes(), 0, "nothing written");
    assert!(t.target.current("db-copy").is_none());
}

#[tokio::test]
async fn a_target_write_refused_says_not_copied() {
    let t = two(&[]).await;
    t.target.fail_each.lock().unwrap().push((
        Method::PUT,
        "/secrets/db-copy$".into(),
        403,
        "ForbiddenByRbac",
    ));
    let (status, html) = post(&t, COPY, &all_fields("db-copy")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(html.contains("Not copied"), "{html}");
    assert!(
        html.contains("db-password wasn&#39;t copied to kv-prod")
            || html.contains("db-password wasn't copied to kv-prod"),
        "{html}"
    );
    assert!(html.contains("Key Vault Secrets Officer"), "{html}");
    assert!(!html.contains("C0py-Me"));
    assert!(!html.contains("private detail"), "never Azure's message");
    assert!(t.target.current("db-copy").is_none());
    assert_eq!(t.source.version_count("db-password"), 1);

    // Another failure: the status and code, never the message.
    t.target.fail_each.lock().unwrap().clear();
    t.target.fail_each.lock().unwrap().push((
        Method::PUT,
        "/secrets/db-copy$".into(),
        400,
        "BadParameter",
    ));
    let (status, html) = post(&t, COPY, &all_fields("db-copy")).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(html.contains("400 BadParameter"), "{html}");
    assert!(!html.contains("private detail"));
}

#[tokio::test]
async fn a_certificate_backing_secret_is_refused() {
    let t = two(&[]).await;
    let (status, _) = t.w.page("/v/kv-test/secrets/web-tls/copy").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, html) = post(
        &t,
        "/v/kv-test/secrets/web-tls/copy",
        &[
            ("to_vault", "kv-prod".into()),
            ("to_name", "web-tls".into()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(html.contains("This secret belongs to a certificate"));
    assert_eq!(t.writes(), 0);
    // Nor written over one in the target.
    t.target.add_cert("prod-tls", true, "UEZY");
    let (status, html) = post(&t, COPY, &all_fields("prod-tls")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(html.contains("belongs to a certificate"), "{html}");
    assert_eq!(t.value_reads(), 0);
    assert_eq!(t.writes(), 0);
}

#[tokio::test]
async fn targets_that_are_not_allowed_are_refused_before_any_call() {
    let t = two(&[]).await;
    let cases: Vec<(&str, &str)> = vec![
        // Valid-looking, but not a vault the person can see.
        ("kv-other", "db-copy"),
        // Hostile vault names.
        ("evil.example.com", "db-copy"),
        ("kv-prod/../kv-test", "db-copy"),
        ("kv-prod%2f..", "db-copy"),
        ("", "db-copy"),
        ("kv-prod.vault.azure.net", "db-copy"),
        // Hostile names.
        ("kv-prod", "../db"),
        ("kv-prod", "a/b"),
        ("kv-prod", "-x"),
        ("kv-prod", ""),
        ("kv-prod", "db?x=1"),
        // The source itself.
        ("kv-test", "db-password"),
        ("KV-TEST", "DB-PASSWORD"),
    ];
    for (vault, name) in cases {
        let before = t.kv_calls();
        let (status, html) = post(
            &t,
            COPY,
            &[("to_vault", vault.into()), ("to_name", name.into())],
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{vault} {name}");
        assert!(html.contains("Nothing was copied"), "{vault} {name}");
        assert_eq!(t.value_reads(), 0, "{vault} {name}");
        assert_eq!(t.writes(), 0, "{vault} {name}");
        assert!(
            t.kv_calls() - before <= 1,
            "{vault} {name}: only the source's properties"
        );
        // The review says so on the form instead.
        let q = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([("to_vault", vault), ("to_name", name)])
            .finish();
        let res = t.w.get(&format!("{COPY}/review?{q}")).await;
        assert_eq!(
            res.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{vault} {name}"
        );
    }
    // A copy within the same vault under another name is fine.
    let (status, _) = post(
        &t,
        COPY,
        &[
            ("to_vault", "kv-test".into()),
            ("to_name", "db-other".into()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(t.source.current("db-other").unwrap().value, VALUE);
}

/// POST with a given token and origin.
async fn raw_post(t: &Two, path: &str, csrf: &str, origin: &str) -> StatusCode {
    let body = format!("csrf={csrf}&to_vault=kv-prod&to_name=db-copy");
    let req = Request::post(path)
        .header("origin", origin)
        .header("cookie", &t.w.cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap();
    t.w.app.clone().oneshot(req).await.unwrap().status()
}

#[tokio::test]
async fn form_token_and_cross_site_posts_are_refused() {
    let t = two(&[]).await;
    let before = t.kv_calls();
    assert_eq!(
        raw_post(&t, COPY, "forged", "http://localhost:3000").await,
        StatusCode::FORBIDDEN
    );
    // A token for the target vault isn't one for the source.
    let id = t.w.cookie.split('=').nth(1).unwrap();
    let prod_token =
        t.w.state
            .sessions
            .get(id)
            .unwrap()
            .csrf_for(Some("kv-prod"));
    assert_eq!(
        raw_post(&t, COPY, &prod_token, "http://localhost:3000").await,
        StatusCode::FORBIDDEN
    );
    // A good token from another site.
    assert_eq!(
        raw_post(&t, COPY, &t.w.csrf, "https://evil.example").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(t.kv_calls(), before, "nothing reached Key Vault");
    assert!(t.target.current("db-copy").is_none());
}

#[tokio::test]
async fn step_up_is_needed_as_for_a_reveal() {
    let t = two(&[("KEYRING_STEP_UP_AUTH_CONTEXT", "c1")]).await;
    let before = t.kv_calls();
    let (status, html) = post(&t, COPY, &all_fields("db-copy")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(html.contains("Confirm it"), "{html}");
    assert!(
        html.contains("return_to=%2Fv%2Fkv-test%2Fsecrets%2Fdb-password%2Fcopy"),
        "{html}"
    );
    assert_eq!(t.kv_calls(), before, "nothing reached Key Vault");
    // The review asks too.
    let res =
        t.w.get(&format!("{COPY}/review?to_vault=kv-prod&to_name=db-copy"))
            .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    // So does the form, before anything is picked on it.
    let res = t.w.get(COPY).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    // The target that was picked comes back too, when it could be one.
    let back = "return_to=%2Fv%2Fkv-test%2Fsecrets%2Fdb-password%2Fcopy";
    for (query, kept) in [
        (
            "to_vault=kv-prod&to_name=db",
            "%3Fto_vault%3Dkv-prod%26to_name%3Ddb&",
        ),
        ("to_vault=kv-prod&to_name=a%20b", "%3Fto_vault%3Dkv-prod&"),
        ("to_vault=%2F%2Fevil&to_name=db", "&"),
    ] {
        let html = body_text(t.w.get(&format!("{COPY}?{query}")).await).await;
        let want = format!("{back}{kept}").replace('&', "&#38;");
        assert!(html.contains(&want), "{query}: {html}");
    }
    // Met: the copy goes ahead.
    let id = t.w.cookie.split('=').nth(1).unwrap();
    t.w.state
        .sessions
        .get(id)
        .unwrap()
        .set_sign_in_facts(keyring::auth::step_up::SignInFacts {
            acrs: vec!["c1".into()],
            auth_time: Some(keyring::auth::step_up::unix(std::time::SystemTime::now())),
        });
    let (status, _) = post(&t, COPY, &all_fields("db-copy")).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn a_reason_is_needed_as_for_a_reveal() {
    let t = two(&[("KEYRING_REQUIRE_REASON", "reveal")]).await;
    // The confirmation asks for it.
    let res =
        t.w.get(&format!("{COPY}/review?to_vault=kv-prod&to_name=db-copy"))
            .await;
    let html = body_text(res).await;
    assert!(html.contains("name=\"reason\""), "{html}");
    let before = t.kv_calls();
    let (status, html) = post(&t, COPY, &all_fields("db-copy")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(html.contains("Why are you copying this value?"), "{html}");
    // The reason page carries the target, never a value.
    assert!(html.contains("value=\"kv-prod\""), "{html}");
    assert!(!html.contains("C0py-Me"));
    assert_eq!(t.kv_calls(), before, "nothing reached Key Vault");
    // An encoded vault in the address is asked the same.
    let (status, html) = post(
        &t,
        "/v/%6bv-test/secrets/%64b-password/copy",
        &all_fields("db-copy"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(html.contains("name=\"reason\""), "{html}");
    assert_eq!(t.kv_calls(), before, "nothing reached Key Vault");
    // With one, it goes ahead, from the encoded address too.
    let mut f = all_fields("db-copy");
    f.push(("reason", "Promoting to production".into()));
    let (status, _) = post(&t, "/v/%6bv-test/secrets/db-password/copy", &f).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(t.target.current("db-copy").unwrap().value, VALUE);
}

#[tokio::test]
async fn the_button_is_disabled_without_read_access() {
    let t = two(&[]).await;
    t.w.arm.state.authz.lock().unwrap().permissions =
        Some(vec![support::role_data_actions("Key Vault Reader")]);
    let (_, html) = t.w.page("/v/kv-test/secrets/db-password").await;
    assert!(
        html.contains("disabled aria-describedby=\"copy-needs\">Copy to another vault</button>"),
        "{html}"
    );
    assert!(html.contains(
        "<span class=\"needs-role\" id=\"copy-needs\">Needs <a href=\"/v/kv-test/my-access?back=%2Fv%2Fkv-test%2Fsecrets%2Fdb-password\">Key Vault Secrets User<"
    ));
}

#[test]
fn copy_actions_need_step_up_and_count_as_reveals() {
    use keyring::audit::Action;
    assert_eq!(Action::SecretCopyRead.as_str(), "secret.copy.read");
    assert_eq!(Action::SecretCopyWrite.as_str(), "secret.copy.write");
    assert!(keyring::reason::is_reveal(Action::SecretCopyRead));
    assert_eq!(Action::SecretCopyRead.item_kind(), Some("secret"));
    assert_eq!(Action::SecretCopyWrite.item_kind(), Some("secret"));
}

const REVIEW: &str = "/v/kv-test/secrets/db-password/copy/review?to_vault=kv-prod&to_name=db-password&content_type=on&tags=on&dates=on&enabled=on";

/// The review's form, posted as a browser would.
async fn confirm_reviewed(t: &Two, html: &str) -> (StatusCode, String) {
    let mut f = all_fields("db-password");
    f.push((
        "seen",
        support::hidden_value(html, "seen").unwrap_or_default(),
    ));
    post(t, COPY, &f).await
}

/// The copy goes ahead only onto what its review page described.
#[tokio::test]
async fn a_target_changed_since_the_review_is_not_written_over() {
    let t = two(&[]).await;
    let html = body_text(t.w.get(REVIEW).await).await;
    assert!(html.contains("The copy makes it"), "{html}");
    t.target.put("db-password", "a colleague's value");
    let (status, page) = confirm_reviewed(&t, &html).await;
    assert_eq!(status, StatusCode::CONFLICT, "{page}");
    assert_eq!(t.writes(), 0);
    assert_eq!(t.value_reads(), 0, "refused before the value is read");
    // Reviewed again, it goes through.
    let html = body_text(t.w.get(REVIEW).await).await;
    let (status, _) = confirm_reviewed(&t, &html).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
}

/// What isn't brought is kept when the target already exists.
#[tokio::test]
async fn copying_only_the_value_keeps_the_targets_details() {
    let t = two(&[]).await;
    t.target.put_with("db-password", "old", |v| {
        v.content_type = Some("text/x-target".into());
        v.exp = Some(4_000_000_000);
        v.tags.insert("owner".into(), "sam@example.com".into());
    });
    let review = format!("{COPY}/review?to_vault=kv-prod&to_name=db-password&enabled=on");
    let html = body_text(t.w.get(&review).await).await;
    let (status, _) = post(
        &t,
        COPY,
        &[
            ("to_vault", "kv-prod".into()),
            ("to_name", "db-password".into()),
            ("enabled", "on".into()),
            ("seen", support::hidden_value(&html, "seen").unwrap()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let v = t.target.current("db-password").unwrap();
    assert_eq!(v.value, VALUE);
    assert_eq!(v.content_type.as_deref(), Some("text/x-target"));
    assert_eq!(v.exp, Some(4_000_000_000));
    assert_eq!(v.tags["owner"], "sam@example.com");
}

/// The review names the limit the copy will have: the stricter of the two,
/// whichever side it's on.
#[tokio::test]
async fn the_review_names_the_stricter_reveal_limit() {
    let named = |html: &str| {
        html.split_once("The copy keeps the reveal limit <strong>")
            .map(|(_, r)| r[..r.find('<').unwrap()].to_owned())
    };
    for (source, target, want, written) in [
        (None, None, None, None),
        (
            Some("copy-only"),
            None,
            Some("copy only"),
            Some("copy-only"),
        ),
        (
            None,
            Some("copy-only"),
            Some("copy only"),
            Some("copy-only"),
        ),
        (
            Some("copy-only"),
            Some("none"),
            Some("no reveal"),
            Some("none"),
        ),
    ] {
        let t = two(&[]).await;
        if let Some(l) = source {
            t.source.put_with("db-password", VALUE, |v| {
                v.tags.insert("keyring-reveal".into(), l.into());
            });
        }
        t.target.put_with("db-password", "old", |v| {
            if let Some(l) = target {
                v.tags.insert("keyring-reveal".into(), l.into());
            }
        });
        let html = body_text(t.w.get(REVIEW).await).await;
        assert_eq!(named(&html).as_deref(), want, "{source:?} onto {target:?}");
        let (status, _) = confirm_reviewed(&t, &html).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let v = t.target.current("db-password").unwrap();
        assert_eq!(v.tags.get("keyring-reveal").map(String::as_str), written);
    }
}

/// The reveal limit is a tag in Key Vault but not one of the tags a person
/// sees, so a source with nothing else has none to put in the target's place.
/// The copy took the target's owner and every other tag off it.
#[tokio::test]
async fn a_reveal_limit_alone_doesnt_replace_the_targets_tags() {
    let t = two(&[]).await;
    t.source.put_with("db-password", VALUE, |v| {
        v.tags.insert("keyring-reveal".into(), "copy-only".into());
    });
    let theirs = [("env", "prod"), ("owner", "ann@example.com")];
    let theirs = theirs.map(|(k, v)| (k.to_owned(), v.to_owned()));
    t.target
        .put_with("db-password", "old", |v| v.tags = theirs.clone().into());
    let html = body_text(t.w.get(REVIEW).await).await;
    assert!(html.contains("The copy brings the value."), "{html}");
    assert!(!html.contains("The tags you bring"), "{html}");
    assert!(html.contains("reveal limit <strong>copy only"), "{html}");
    let (status, _) = confirm_reviewed(&t, &html).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let mut want = std::collections::BTreeMap::from(theirs);
    want.insert("keyring-reveal".into(), "copy-only".into());
    assert_eq!(t.target.current("db-password").unwrap().tags, want);
}

/// The limit is one tag more than a full target can take. Unticking Tags is
/// no help when the source has none of its own.
#[tokio::test]
async fn a_full_target_says_which_side_has_the_tag_too_many() {
    for (own, advice) in [
        (false, "Remove a tag from it there first."),
        (true, "Untick Tags or remove a tag first."),
    ] {
        let t = two(&[]).await;
        let many = |n: usize| (0..n).map(|i| (format!("t{i}"), "x".to_owned()));
        t.source.put_with("db-password", VALUE, |v| {
            v.tags = many(if own { 15 } else { 0 }).collect();
            if !own {
                v.tags.insert("keyring-reveal".into(), "copy-only".into());
            }
        });
        t.target.put_with("db-password", "old", |v| {
            v.tags = many(if own { 1 } else { 15 }).collect();
            if own {
                v.tags.insert("keyring-reveal".into(), "copy-only".into());
            }
        });
        let (status, html) = t.w.page(REVIEW).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(html.contains(advice), "{own}: {html}");
        assert!(!html.contains("<button type=\"submit\">Copy"), "{html}");
        // One tag was put on the source after the review.
        let (tag, value) = t
            .source
            .current("db-password")
            .unwrap()
            .tags
            .pop_last()
            .unwrap();
        let on_source = |f: &dyn Fn(&mut std::collections::BTreeMap<String, String>)| {
            let mut all = t.source.secrets.lock().unwrap();
            f(&mut all
                .get_mut("db-password")
                .unwrap()
                .versions
                .last_mut()
                .unwrap()
                .tags);
        };
        on_source(&|tags| drop(tags.remove(&tag)));
        let html = t.w.page(REVIEW).await.1;
        on_source(&|tags| drop(tags.insert(tag.clone(), value.clone())));
        let (status, html) = confirm_reviewed(&t, &html).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(html.contains(advice), "{own}: {html}");
        assert_eq!(t.target.version_count("db-password"), 1);
        assert_eq!(t.value_reads(), 0, "refused before the value is read");
    }
}

/// When the review can't look at the target there is nothing to agree to,
/// and a post without a stamp never lands on an existing secret.
#[tokio::test]
async fn an_unchecked_target_is_never_written_over() {
    let t = two(&[]).await;
    t.target.put("db-password", "theirs");
    t.target.fail_each.lock().unwrap().push((
        Method::GET,
        "/secrets/db-password/versions".into(),
        500,
        "InternalError",
    ));
    let res = t.w.get(REVIEW).await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let html = body_text(res).await;
    assert!(!html.contains(">Copy to kv-prod<"), "{html}");
    t.target.fail_each.lock().unwrap().clear();
    let (status, _) = post(&t, COPY, &all_fields("db-password")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(t.writes(), 0);
}

/// Onto an existing secret, a ticked box with nothing behind it brings
/// nothing, so what's there stays, as the review says.
#[tokio::test]
async fn a_ticked_box_with_nothing_to_bring_keeps_the_targets_details() {
    let t = two(&[]).await;
    t.source.put_with("db-password", VALUE, |v| {
        // Its expiry has passed, which is never brought either.
        v.exp = Some(1_700_000_000);
    });
    t.target.put_with("db-password", "old", |v| {
        v.content_type = Some("text/x-target".into());
        v.nbf = Some(1_600_000_000);
        v.exp = Some(4_000_000_000);
        v.tags.insert("owner".into(), "sam@example.com".into());
    });
    let html = body_text(t.w.get(REVIEW).await).await;
    assert!(
        html.contains("Whatever you don't bring stays as it is there"),
        "{html}"
    );
    assert!(!html.contains("<strong>replace</strong>"), "{html}");
    let (status, page) = confirm_reviewed(&t, &html).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{page}");
    let v = t.target.current("db-password").unwrap();
    assert_eq!(v.value, VALUE);
    assert_eq!(v.content_type.as_deref(), Some("text/x-target"));
    assert_eq!((v.nbf, v.exp), (Some(1_600_000_000), Some(4_000_000_000)));
    assert_eq!(v.tags["owner"], "sam@example.com");
}

/// A start date that would land on or after the expiry the target keeps is
/// refused on the review and on the post, not written or quietly dropped.
#[tokio::test]
async fn a_date_that_does_not_fit_the_targets_is_refused() {
    let t = two(&[]).await;
    t.source
        .put_with("db-password", VALUE, |v| v.nbf = Some(4_000_000_000));
    t.target
        .put_with("db-password", "old", |v| v.exp = Some(3_900_000_000));
    let res = t.w.get(REVIEW).await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let html = body_text(res).await;
    assert!(html.contains("start date would be on or after"), "{html}");
    assert!(!html.contains(">Copy to kv-prod<"), "{html}");
    // Posted anyway, with the stamp another review would have given.
    let bare = format!("{COPY}/review?to_vault=kv-prod&to_name=db-password&enabled=on");
    let html = body_text(t.w.get(&bare).await).await;
    let (status, page) = confirm_reviewed(&t, &html).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{page}");
    assert!(page.contains("Nothing was copied"), "{page}");
    assert_eq!(t.writes(), 0);
    assert_eq!(t.target.current("db-password").unwrap().value, "old");
}

/// A server error on the write leaves it in doubt: never "nothing was
/// written", and the button goes to where the answer is.
/// The name was free when Keyring looked, and wasn't by the time of the
/// write. Each conflict is said as what it is.
#[tokio::test]
async fn a_name_taken_since_the_check_is_said_as_what_it_is() {
    let t = two(&[]).await;
    for (code, says) in [
        ("ObjectIsDeletedButRecoverable", "is still being kept"),
        ("ObjectIsBeingRecovered", "is being recovered"),
        ("ObjectIsBeingDeleted", "is being deleted"),
        ("Conflict", "Key Vault is busy with a secret"),
    ] {
        let fault = (Method::PUT, "/secrets/db-copy$".into(), 409, code);
        *t.target.fail_each.lock().unwrap() = vec![fault];
        let (status, html) = post(&t, COPY, &all_fields("db-copy")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{code}");
        assert!(html.contains("copied to kv-prod. Nothing was written there"));
        assert!(html.contains(says), "{code}: {html}");
        assert!(!html.contains("private detail"), "{code}");
        assert!(t.target.current("db-copy").is_none());
    }
}

#[tokio::test]
async fn a_target_write_with_no_clear_answer_is_not_called_a_failure() {
    let t = two(&[]).await;
    t.target.fail_each.lock().unwrap().push((
        Method::PUT,
        "/secrets/db-copy$".into(),
        500,
        "InternalServerError",
    ));
    let (status, html) = post(&t, COPY, &all_fields("db-copy")).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(html.contains("may or may not have been copied"), "{html}");
    assert!(!html.contains("Nothing was written there"), "{html}");
    assert!(
        html.contains("href=\"/v/kv-prod/secrets/db-copy/versions\">Check it now</a>"),
        "{html}"
    );
    assert!(!html.contains("C0py-Me") && !html.contains("private detail"));
}

/// The review says what the copy will have, no more and no less.
#[tokio::test]
async fn the_review_says_what_the_copy_brings() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    let now = keyring::azure::secrets::now_ts();
    let day = 86_400;
    let all = "tags=on&content_type=on&dates=on";
    for (what, nbf, exp, tag, kind, ask, says, passed) in [
        ("bare", None, None, false, None, all, "the value", false),
        (
            "start",
            Some(now),
            None,
            false,
            None,
            all,
            "the value and the start date",
            false,
        ),
        (
            "both",
            Some(now),
            Some(now + day),
            true,
            Some("text/plain"),
            all,
            "the value, the content type text/plain, 1 tag and the start and expiry dates",
            false,
        ),
        (
            "late",
            None,
            Some(now - day),
            true,
            None,
            all,
            "the value and 1 tag",
            true,
        ),
        (
            "late2",
            Some(now - 2 * day),
            Some(now - day),
            false,
            None,
            all,
            "the value and the start date",
            true,
        ),
        (
            "unticked",
            Some(now),
            Some(now - day),
            true,
            Some("text/plain"),
            "",
            "the value",
            false,
        ),
    ] {
        w.kv.state.put_with(what, "x", |v| {
            v.nbf = nbf;
            v.exp = exp;
            v.content_type = kind.map(str::to_owned);
            if tag {
                v.tags.insert("env".into(), "prod".into());
            }
        });
        let (status, html) = w
            .page(&format!(
                "/v/kv-test/secrets/{what}/copy/review?to_vault=kv-test&to_name=copied&{ask}"
            ))
            .await;
        assert_eq!(status, StatusCode::OK, "{what}: {html}");
        assert!(
            html.contains(&format!("The copy brings {says}.")),
            "{what}: {html}"
        );
        let note = "It doesn't bring the expiry date, which has passed.";
        assert_eq!(html.contains(note), passed, "{what}: {html}");
    }
}

/// Something disabled there is off for a reason, so turning it back on is
/// never a surprise.
#[tokio::test]
async fn the_review_says_when_the_copy_turns_a_secret_back_on() {
    let t = two(&[]).await;
    t.target.put("db-password", "old");
    let says = "is disabled now, and this copy turns it back on.";
    let review = async || t.w.page(REVIEW).await.1;
    assert!(!review().await.contains(says));
    t.target
        .put_with("db-password", "old", |v| v.enabled = false);
    let html = review().await;
    assert!(html.contains(says), "{html}");
    let (_, html) = t.w.page(&REVIEW.replace("&enabled=on", "")).await;
    assert!(!html.contains(says), "{html}");
}

/// And when it turns off one that is in use, instead of saying that whatever
/// reads it gets the new value.
#[tokio::test]
async fn the_review_says_when_the_copy_turns_a_live_secret_off() {
    let t = two(&[]).await;
    let off = "is enabled now, and this copy turns it off.";
    let gets_it = "anything that reads it gets the new value";
    let unticked = REVIEW.replace("&enabled=on", "");
    let (_, html) = t.w.page(&unticked).await;
    assert!(!html.contains(off), "a new secret: {html}");
    t.target.put("db-password", "old");
    let (_, html) = t.w.page(&unticked).await;
    assert!(html.contains(off) && !html.contains(gets_it), "{html}");
    let (_, html) = t.w.page(REVIEW).await;
    assert!(!html.contains(off) && html.contains(gets_it), "{html}");
}

/// Back from the review, the form is as it was filled in.
#[tokio::test]
async fn the_form_comes_back_as_it_was() {
    let t = two(&[]).await;
    let ticked = |html: &str| -> Vec<String> {
        let boxes = html
            .split("type=\"checkbox\" value=\"on\"")
            .collect::<Vec<_>>();
        boxes
            .windows(2)
            .filter(|w| w[1].starts_with(" checked"))
            .map(|w| {
                let name = w[0].rsplit("name=\"").next().unwrap();
                name.split('"').next().unwrap().to_owned()
            })
            .collect()
    };
    for picked in [
        &["content_type", "tags", "dates", "enabled"][..],
        &["tags", "enabled"],
        &["dates"],
        &[],
    ] {
        let boxes: String = picked.iter().map(|b| format!("&{b}=on")).collect();
        let (_, review) =
            t.w.page(&format!(
                "{COPY}/review?to_vault=kv-prod&to_name=db-2{boxes}"
            ))
            .await;
        let link = review.split("\">Back to the form</a>").next().unwrap();
        let link = link.rsplit("href=\"").next().unwrap().replace("&#38;", "&");
        let (status, form) = t.w.page(&link).await;
        assert_eq!(status, StatusCode::OK, "{link}");
        assert_eq!(ticked(&form), picked, "{link}");
        assert!(
            form.contains("value=\"kv-prod\" selected"),
            "{link}: {form}"
        );
        assert!(form.contains("name=\"to_name\" type=\"text\" value=\"db-2\""));
    }
}

/// What to do about a missing owner is something that can be done.
#[tokio::test]
async fn a_copy_with_no_owner_says_whose_it_lacks() {
    let t = two(&[("KEYRING_REQUIRE_OWNER", "true")]).await;
    let untagged = REVIEW.replace("&tags=on", "");
    let (_, html) = t.w.page(REVIEW).await;
    assert!(
        html.contains("has no owner. Give it one with Edit details first. Nothing"),
        "{html}"
    );
    let (_, html) = t.w.page(&untagged).await;
    assert!(
        html.contains("first, then tick Tags to bring it. Nothing"),
        "{html}"
    );
    t.source.put_with("db-password", VALUE, |v| {
        v.tags.insert("owner".into(), "ops@example.com".into());
    });
    let (_, html) = t.w.page(&untagged).await;
    assert!(
        html.contains("tick Tags to bring the owner with the copy. Nothing"),
        "{html}"
    );
    let (status, _) = t.w.page(REVIEW).await;
    assert_eq!(status, StatusCode::OK);
}

/// Search and Expiry keep what they read of a vault. A copy changes a vault
/// that isn't the one in the address.
#[tokio::test]
async fn a_copy_shows_in_search_at_once() {
    let t = two(&[]).await;
    let found = async || {
        let html = body_text(t.w.get("/search?q=db-copy").await).await;
        html.contains("/v/kv-prod/secrets/db-copy")
    };
    assert!(!found().await);
    let (status, html) = post(&t, COPY, &all_fields("db-copy")).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{html}");
    assert!(found().await);
}
