//! A reason (and optionally a ticket) before a value is shown or anything
//! is changed: `KEYRING_REQUIRE_REASON` and `KEYRING_REASON_TICKET_PATTERN`.
//!
//! The audit events and log escaping are in `tests/reason_log.rs`.

use crate::bug_history_props::Rng;
use crate::support;

use axum::http::StatusCode;
use keyring::auth::step_up::{SignInFacts, unix};
use support::{World, body_text};

const REVEAL: (&str, &str) = ("KEYRING_REQUIRE_REASON", "reveal");
const ALL: (&str, &str) = ("KEYRING_REQUIRE_REASON", "all");
const PATTERN: (&str, &str) = ("KEYRING_REASON_TICKET_PATTERN", "(INC|CHG)[0-9]{7}");
const SECRET: &str = "Very-Secret-Value-123";

async fn seeded(extra: &[(&'static str, &'static str)]) -> World {
    let mut env = vec![("KEYRING_ALLOW_PURGE", "true")];
    env.extend_from_slice(extra);
    let w = support::world_with(&env).await;
    w.kv.state.put("db-password", "first-value");
    w.kv.state.put("db-password", SECRET);
    w.kv.state.add_cert("web-tls", true, "UEZY");
    w.kv.state.put("old-secret", "x");
    w.kv.state.soft_delete("old-secret");
    w
}

/// Changes sent to Key Vault so far.
fn kv_writes(w: &support::World) -> usize {
    let log = w.kv.state.log.lock().unwrap();
    log.iter().filter(|l| !l.starts_with("GET ")).count()
}

/// Key Vault calls that read a value or change something. The reveal
/// limit check before the reason reads properties only (the versions list,
/// or the certificate), which aren't counted.
fn kv_calls(w: &World) -> usize {
    w.kv.state
        .log
        .lock()
        .unwrap()
        .iter()
        .filter(|l| {
            !(l.starts_with("GET ")
                && (l.ends_with("/versions")
                    || (l.contains("/certificates/") && !l.contains("/secrets/"))))
        })
        .count()
}

#[tokio::test]
async fn off_changes_nothing() {
    let w = seeded(&[]).await;
    let (_, html) = w.page("/v/kv-test/secrets/db-password").await;
    assert!(!html.contains("name=\"reason\""), "no reason field");
    let res = w.post("/v/kv-test/secrets/db-password/reveal", &[]).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(body_text(res).await.contains(SECRET));
    let res = w
        .post(
            "/v/kv-test/certificates/web-tls/download-key",
            &[("confirm_name", "web-tls")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/delete",
            &[("confirm_name", "db-password")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn reveal_is_refused_without_a_reason() {
    let w = seeded(&[REVEAL]).await;
    // The page asks for one, and tells people what not to type.
    let (_, html) = w.page("/v/kv-test/secrets/db-password").await;
    assert!(html.contains("name=\"reason\""), "{html}");
    assert!(html.contains("minlength=\"5\" maxlength=\"200\""));
    assert!(html.contains("Don't type secrets, passwords or personal details here."));
    assert!(!html.contains("name=\"ticket\""), "no pattern, no ticket");

    let before = kv_calls(&w);
    let res = w.post("/v/kv-test/secrets/db-password/reveal", &[]).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        res.headers().get("cache-control").unwrap(),
        "no-store, max-age=0"
    );
    let html = body_text(res).await;
    assert!(
        html.contains("Why do you need to see this value?"),
        "{html}"
    );
    assert!(!html.contains(SECRET));
    assert!(
        !html.contains("Please fix"),
        "the first ask isn't an error: {html}"
    );
    assert_eq!(kv_calls(&w), before, "nothing reached Key Vault");

    // Too short, then only spaces and control characters.
    for bad in ["abcd", " \n\t\u{1b} ", ""] {
        let res = w
            .post("/v/kv-test/secrets/db-password/reveal", &[("reason", bad)])
            .await;
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY, "{bad:?}");
        let html = body_text(res).await;
        assert!(
            html.contains("Give a reason of 5 to 200 characters."),
            "{html}"
        );
        assert!(html.contains("aria-invalid=\"true\""));
        assert!(!html.contains(SECRET));
    }
    // Too long: 201 characters, even though 200 two-byte ones pass.
    let long = "é".repeat(201);
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/reveal",
            &[("reason", &long)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(kv_calls(&w), before, "nothing reached Key Vault");
    let ok = "é".repeat(200);
    let res = w
        .post("/v/kv-test/secrets/db-password/reveal", &[("reason", &ok)])
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(body_text(res).await.contains(SECRET));
}

#[tokio::test]
async fn the_reason_page_posts_the_same_form_again() {
    let w = seeded(&[REVEAL]).await;
    let old = w.kv.state.put("db-password", "older-value-here");
    w.kv.state.put("db-password", "newest-value-here");
    // The versions page's button has no reason field: the page asks, and
    // carries the version.
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/reveal",
            &[("version", &old)],
        )
        .await;
    let html = body_text(res).await;
    assert!(html.contains("action=\"/v/kv-test/secrets/db-password/reveal\""));
    assert!(
        html.contains(&format!("name=\"version\" value=\"{old}\"")),
        "{html}"
    );
    assert!(
        html.contains("href=\"/v/kv-test/secrets/db-password\""),
        "cancel"
    );
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/reveal",
            &[("version", &old), ("reason", "Checking the old value")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(body_text(res).await.contains("older-value-here"));
}

#[tokio::test]
async fn private_key_download_needs_a_reason() {
    let w = seeded(&[REVEAL]).await;
    let (_, html) = w.page("/v/kv-test/certificates/web-tls/download-key").await;
    assert!(html.contains("name=\"reason\""), "{html}");
    let before = kv_calls(&w);
    let res = w
        .post(
            "/v/kv-test/certificates/web-tls/download-key",
            &[("confirm_name", "web-tls")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let html = body_text(res).await;
    assert!(html.contains("Why do you need the private key?"));
    assert!(html.contains("name=\"confirm_name\" value=\"web-tls\""));
    assert_eq!(kv_calls(&w), before, "nothing reached Key Vault");
    let res = w
        .post(
            "/v/kv-test/certificates/web-tls/download-key",
            &[
                ("confirm_name", "web-tls"),
                ("reason", "Moving to new host"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(
        res.headers()
            .get("content-disposition")
            .is_some_and(|v| v.to_str().unwrap().contains("web-tls"))
    );
    // With `reveal`, a change needs no reason.
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/delete",
            &[("confirm_name", "db-password")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

/// People pass over what is under "Advanced", and a reason has to be given.
#[tokio::test]
async fn a_reason_is_not_among_the_advanced_fields() {
    let w = support::world_with(&[("KEYRING_REQUIRE_REASON", "all")]).await;
    for path in [
        "/v/kv-test/secrets/-/new",
        "/v/kv-test/certificates/-/new",
        "/v/kv-test/keys/-/new",
        "/environments/set?vaults=kv-test",
    ] {
        *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
        let (_, html) = w.page(path).await;
        let field = html.find("name=\"reason\"").expect(path);
        let heading = html[..field].rfind("class=\"form-heading\">").expect(path);
        assert!(
            html[heading..].starts_with("class=\"form-heading\">For the audit log<"),
            "{path}"
        );
    }
}

#[tokio::test]
async fn ticket_pattern_is_enforced() {
    let w = seeded(&[REVEAL, PATTERN]).await;
    let (_, html) = w.page("/v/kv-test/secrets/db-password").await;
    assert!(html.contains("name=\"ticket\""));
    assert!(html.contains("(INC|CHG)[0-9]{7}"));
    let before = kv_calls(&w);
    for bad in ["", "INC123", "INC00123456", "xCHG0000001", "CHG0000001\nx"] {
        let res = w
            .post(
                "/v/kv-test/secrets/db-password/reveal",
                &[("reason", "Investigating an outage"), ("ticket", bad)],
            )
            .await;
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY, "{bad:?}");
        let html = body_text(res).await;
        assert!(
            html.contains("Give a ticket reference that matches (INC|CHG)[0-9]{7}."),
            "{html}"
        );
        // The good reason is kept, so only the ticket needs fixing.
        assert!(html.contains("value=\"Investigating an outage\""));
    }
    assert_eq!(kv_calls(&w), before);
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/reveal",
            &[
                ("reason", "Investigating an outage"),
                ("ticket", "INC0012345"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn all_covers_changes() {
    let w = seeded(&[ALL]).await;
    // Confirmation pages and change forms ask.
    for page in [
        "/v/kv-test/secrets/db-password/delete",
        "/v/kv-test/secrets/db-password/edit",
        "/v/kv-test/secrets/db-password/disable",
        "/v/kv-test/secrets/-/deleted/old-secret/purge",
        "/v/kv-test/secrets/-/new",
        "/v/kv-test/keys/-/new",
    ] {
        let (status, html) = w.page(page).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert!(html.contains("name=\"reason\""), "{page}");
    }
    let before = kv_calls(&w);
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/delete",
            &[("confirm_name", "db-password")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let html = body_text(res).await;
    assert!(html.contains("Why are you making this change?"), "{html}");
    // Which one, as the page may be looked at a while later.
    let asked = |what: &str, item: &str| {
        format!(
            "<strong>{what}</strong> <span class=\"item-name\">{item}</span> <span class=\"muted\">in kv-test</span>"
        )
    };
    assert!(
        html.contains(&asked("Delete secret", "db-password")),
        "{html}"
    );
    for (state, what) in [("on", "Enable"), ("off", "Disable")] {
        let path = "/v/kv-test/secrets/db-password/enabled";
        let html = body_text(w.post(path, &[("state", state)]).await).await;
        assert!(html.contains(&asked(what, "db-password")), "{html}");
    }
    let res = w
        .post("/v/kv-test/secrets/-/deleted/old-secret/recover", &[])
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(kv_calls(&w), before, "nothing reached Key Vault");
    assert!(w.kv.state.current("db-password").is_some(), "not deleted");
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/delete",
            &[
                ("confirm_name", "db-password"),
                ("reason", "No longer used"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn a_secret_value_is_never_written_back_into_the_reason_page() {
    let w = seeded(&[ALL]).await;
    let before = kv_writes(&w);
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/value",
            &[
                ("value", "Brand-New-Value-999"),
                ("description", "The one for reports"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(!html.contains("Brand-New-Value-999"), "{html}");
    assert!(
        html.contains("value=\"The one for reports\"") || html.contains(">The one for reports<"),
        "{html}"
    );
    assert_eq!(kv_writes(&w), before, "nothing was saved");
    // The form itself has the field, so it can be filled in first time.
    let (_, html) = w.page("/v/kv-test/secrets/db-password/value").await;
    assert!(html.contains("name=\"reason\""));
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/value",
            &[
                ("value", "Brand-New-Value-999"),
                ("reason", "Rotating after a leak"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        w.kv.state.current("db-password").unwrap().value,
        "Brand-New-Value-999"
    );
}

/// A form that holds a value is shown again with everything else that was
/// typed, the short reason included, and says what is wrong with it. The value
/// is not in it, and nothing is saved.
#[tokio::test]
async fn a_form_with_a_value_is_shown_again_with_what_was_typed() {
    let w = seeded(&[ALL, PATTERN]).await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    let before = kv_writes(&w);
    let typed = [
        ("description", "The one for reports"),
        ("owner", "sam@example.com"),
        ("tag_name_1", "team"),
        ("tag_value_1", "payments"),
        ("expires", "2099-01-01"),
        ("reason", "Rotating after a leak"),
        ("ticket", "nope"),
    ];
    let across: &[(&str, &str)] = &[
        ("vaults", "kv-test,\"><script>,x"),
        ("name", "db-password"),
        ("env-vault-1", "kv-test"),
        ("env-val-1", "Brand-New-Value-999"),
    ];
    let new: &[(&str, &str)] = &[("name", "fresh"), ("value", "Brand-New-Value-999")];
    for (path, fields, name) in [
        ("/v/kv-test/secrets/-/new", new, "fresh"),
        ("/v/kv-test/secrets/db-password/value", new, "db-password"),
        ("/environments/set", across, "db-password"),
    ] {
        let res = w.post(path, &[fields, &typed].concat()).await;
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY, "{path}");
        assert!(
            res.headers()["cache-control"]
                .to_str()
                .unwrap()
                .contains("no-store"),
            "{path}"
        );
        let html = body_text(res).await;
        crate::accessibility::page_basics(&html, path);
        assert!(!html.contains("Brand-New-Value-999"), "{path}");
        assert!(!html.contains("<script>,x"), "{path}");
        // Its own address, which for the last has the vaults and the name.
        let action = match name {
            "db-password" if path.starts_with("/env") => {
                format!("action=\"{path}?vaults=kv-test&#38;name={name}\"")
            }
            _ => format!("action=\"{path}\""),
        };
        assert!(html.contains(&action), "{path}: {html}");
        assert!(
            html.contains("href=\"#ticket\">Give a ticket reference"),
            "{path}: {html}"
        );
        assert!(
            !html.contains("href=\"#reason\""),
            "{path}: the reason is fine"
        );
        assert!(html.contains(name), "{path}");
        for kept in [
            "The one for reports",
            "sam@example.com",
            "2099-01-01",
            "Rotating after a leak",
        ] {
            assert!(html.contains(kept), "{path} lost {kept}: {html}");
        }
    }
    assert_eq!(kv_writes(&w), before, "nothing was saved");
    assert!(w.kv.state.current("fresh").is_none());
}

/// What else is wrong is said at the same time, not one after the other.
#[tokio::test]
async fn a_missing_reason_is_said_with_everything_else() {
    let w = seeded(&[ALL]).await;
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[
                ("name", "not a name"),
                ("value", ""),
                ("expires", "2001-01-01"),
            ],
        )
        .await;
    let html = body_text(res).await;
    for field in ["name", "value", "expires", "reason"] {
        assert!(
            html.contains(&format!("href=\"#{field}\"")),
            "{field}: {html}"
        );
    }
}

/// Nor in one that comes back because somebody else saved first.
#[tokio::test]
async fn an_outdated_form_says_the_reason_is_gone() {
    let w = seeded(&[ALL]).await;
    for path in [
        "/v/kv-test/secrets/db-password/edit",
        "/v/kv-test/certificates/web-tls/details",
    ] {
        let (_, html) = w.page(path).await;
        assert!(!html.contains("Type it again"), "{path}");
        let version = support::hidden_value(&html, "version").unwrap();
        let fields = [
            ("version", version.as_str()),
            ("updated", "of-before"),
            ("reason", "Rotating after a leak"),
        ];
        let res = w.post(path, &fields).await;
        assert_eq!(res.status(), StatusCode::CONFLICT, "{path}");
        assert!(body_text(res).await.contains("Type it again"), "{path}");
    }
}

/// A reason isn't put back in a form shown again for something else, and the
/// form says so, so that it isn't found out by losing the value once more.
#[tokio::test]
async fn a_form_shown_again_says_the_reason_is_gone() {
    let w = seeded(&[ALL, PATTERN]).await;
    let (_, first) = w.page("/v/kv-test/secrets/-/new").await;
    assert!(!first.contains("Type it again"), "{first}");
    let good = [
        ("reason", "Rotating after a leak"),
        ("ticket", "INC1234567"),
        ("expires", "2001-01-01"),
        ("value", "Brand-New-Value-999"),
    ];
    for path in [
        "/v/kv-test/secrets/-/new",
        "/v/kv-test/secrets/db-password/value",
        "/v/kv-test/keys/-/new",
    ] {
        let res = w
            .post(path, &[&[("name", "fresh")], &good[..]].concat())
            .await;
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY, "{path}");
        let html = body_text(res).await;
        assert!(!html.contains("Rotating after a leak"), "{path}");
        assert_eq!(
            html.matches("<strong>Type it again").count(),
            2,
            "{path}: {html}"
        );
    }
}

/// What can't be saved whatever is typed next is said before the value is
/// typed once more: a name in use, and a secret changed since.
#[tokio::test]
async fn a_missing_reason_doesnt_hide_a_form_that_cant_be_saved() {
    let w = seeded(&[ALL]).await;
    let value = ("value", "Brand-New-Value-999");
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[("name", "db-password"), value],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(
        html.contains("There&#39;s already a secret called db-password"),
        "{html}"
    );
    assert!(html.contains("href=\"#reason\""), "{html}");
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/value",
            &[
                value,
                ("version", "0123456789abcdef0123456789abcdef"),
                ("updated", "1"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let html = body_text(res).await;
    assert!(html.contains("changed since you opened it"), "{html}");
    // And across environments, that there is nothing to save.
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    let res = w
        .post(
            "/environments/set",
            &[("vaults", "kv-test"), ("name", "api")],
        )
        .await;
    let html = body_text(res).await;
    assert!(
        html.contains("Enter a value for at least one environment."),
        "{html}"
    );
}

#[tokio::test]
async fn order_is_csrf_then_step_up_then_reason() {
    let w = seeded(&[REVEAL, ("KEYRING_STEP_UP_AUTH_CONTEXT", "c1")]).await;
    // A forged token is refused as a forged token, reason or not.
    let before = kv_calls(&w);
    let body = format!("csrf=forged&reason={}", "Looking%20into%20it");
    let res = support_post_raw(&w, "/v/kv-test/secrets/db-password/reveal", &body).await;
    assert_eq!(res, StatusCode::FORBIDDEN);
    // Step-up is asked for before the reason, and its return path has no
    // reason in it.
    let res = w.post("/v/kv-test/secrets/db-password/reveal", &[]).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let html = body_text(res).await;
    assert!(html.contains("Confirm it&#39;s you"), "{html}");
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/reveal",
            &[("reason", "Secret-Reason-Text")],
        )
        .await;
    let html = body_text(res).await;
    assert!(html.contains("Confirm it&#39;s you"));
    assert!(
        !html.contains("Secret-Reason-Text"),
        "the reason isn't carried through step-up: {html}"
    );
    assert_eq!(kv_calls(&w), before, "nothing reached Key Vault");
    // Once step-up is met, the reason is asked for.
    let id = w.cookie.split('=').nth(1).unwrap();
    w.state
        .sessions
        .get(id)
        .unwrap()
        .set_sign_in_facts(SignInFacts {
            acrs: vec!["c1".into()],
            auth_time: Some(unix(std::time::SystemTime::now())),
        });
    let res = w.post("/v/kv-test/secrets/db-password/reveal", &[]).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(
        body_text(res)
            .await
            .contains("Why do you need to see this value?")
    );
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/reveal",
            &[("reason", "Looking into it")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
}

/// POST a raw form body with the session cookie and same-site origin.
async fn support_post_raw(w: &World, path: &str, body: &str) -> StatusCode {
    use tower::ServiceExt;
    let req = axum::http::Request::post(path)
        .header("origin", "http://localhost:3000")
        .header("cookie", &w.cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(axum::body::Body::from(body.to_owned()))
        .unwrap();
    w.app.clone().oneshot(req).await.unwrap().status()
}

#[test]
fn bad_settings_stop_keyring_at_start() {
    let base = |k: &str| -> Option<String> {
        match k {
            "ENTRA_TENANT_ID" => Some("00000000-0000-0000-0000-000000000000".into()),
            "ENTRA_CLIENT_ID" => Some("11111111-1111-1111-1111-111111111111".into()),
            "ENTRA_CLIENT_SECRET" => Some("x".into()),
            "APP_BASE_URL" => Some("http://localhost:3000".into()),
            "SESSION_SECRET" => Some("0123456789abcdef0123456789abcdef0123456789abcdef".into()),
            _ => None,
        }
    };
    let with = |extra: &'static [(&'static str, &'static str)]| {
        keyring::config::Config::from_lookup(move |k| {
            extra
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| (*v).to_owned())
                .or_else(|| base(k))
        })
    };
    assert!(with(&[]).is_ok());
    let err = with(&[("KEYRING_REQUIRE_REASON", "yes")]).unwrap_err();
    assert!(err.to_string().contains("KEYRING_REQUIRE_REASON"), "{err}");
    let err = with(&[
        ("KEYRING_REQUIRE_REASON", "reveal"),
        ("KEYRING_REASON_TICKET_PATTERN", "(INC"),
    ])
    .unwrap_err();
    assert!(
        err.to_string().contains("KEYRING_REASON_TICKET_PATTERN"),
        "{err}"
    );
}

#[tokio::test]
async fn a_bulk_change_asks_for_the_reason_on_its_review_page() {
    let w = seeded(&[ALL]).await;
    w.kv.state.put("api-key", "v");
    let res = w
        .post(
            "/v/kv-test/secrets/-/bulk",
            &[
                ("item", "db-password"),
                ("item", "api-key"),
                ("op", "tag_set"),
                ("tag_name", "rota"),
                ("tag_value", "payments"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = body_text(res).await;
    assert!(html.contains("name=\"reason\""), "{html}");
    let patches = |w: &World| {
        w.kv.state
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.starts_with("PATCH"))
            .count()
    };
    let fields = [
        ("item", "db-password"),
        ("item", "api-key"),
        ("op", "tag_set"),
        ("tag_name", "rota"),
        ("tag_value", "payments"),
    ];
    // The most that can be ticked, and a reason too short: it is asked for
    // again with all of it still there.
    let names: Vec<String> = (0..100).map(|n| format!("many-{n}")).collect();
    let mut many: Vec<(&str, &str)> = Vec::new();
    for n in &names {
        w.kv.state.put(n, "x");
        many.push(("item", n));
    }
    many.extend_from_slice(&fields[2..]);
    let review = support::body_text(w.post("/v/kv-test/secrets/-/bulk", &many).await).await;
    let apply = "/v/kv-test/secrets/-/bulk/apply";
    let mut form = support::browser::untouched_form(&review, apply);
    form.retain(|(k, _)| k != "csrf" && k != "reason" && k != "ticket");
    form.push(("reason".into(), "no".into()));
    let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (&**k, &**v)).collect();
    let res = w.post(apply, &form).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let asked = support::body_text(res).await;
    let back = support::browser::untouched_form(&asked, apply);
    let count = |name: &str| back.iter().filter(|(k, _)| k == name).count();
    assert_eq!((count("item"), count("seen")), (100, 100), "{asked}");
    assert_eq!(patches(&w), 0);
    // Without a reason nothing is changed.
    let res = w.post("/v/kv-test/secrets/-/bulk/apply", &fields).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(patches(&w), 0);
    let mut with_reason = fields.to_vec();
    with_reason.push(("reason", "Tagging the payments secrets"));
    let res = w
        .post("/v/kv-test/secrets/-/bulk/apply", &with_reason)
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(patches(&w), 2);
}

/// The gate reads the same decoded vault and item the handler does, so a
/// percent-encoded segment can't get a value shown without a reason.
#[tokio::test]
async fn an_encoded_path_segment_still_needs_a_reason() {
    let w = seeded(&[ALL]).await;
    // A third version, so there is an older one to roll back to.
    let old = w.kv.state.put("db-password", "first-value");
    w.kv.state.put("db-password", SECRET);
    let before = kv_calls(&w);
    // `%6b` is `k`, `%64` is `d`, `%77` is `w`: the handler sees kv-test,
    // db-password and web-tls.
    for (path, fields) in [
        ("/v/%6bv-test/secrets/db-password/reveal", vec![]),
        ("/v/kv-test/secrets/%64b-password/reveal", vec![]),
        ("/v/%6Bv-test/secrets/%64b-password/reveal", vec![]),
        (
            "/v/%6bv-test/certificates/web-tls/download-key",
            vec![("confirm_name", "web-tls")],
        ),
        (
            "/v/kv-test/certificates/%77eb-tls/download-key",
            vec![("confirm_name", "web-tls")],
        ),
        (
            "/v/%6bv-test/secrets/db-password/rollback",
            vec![("version", old.as_str())],
        ),
        (
            "/v/kv-test/secrets/%64b-password/rollback",
            vec![("version", old.as_str())],
        ),
    ] {
        let res = w.post(path, &fields).await;
        // Asked for the reason, as for the plain address.
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{path}");
        let html = body_text(res).await;
        assert!(html.contains("name=\"reason\""), "{path}: {html}");
        assert!(!html.contains(SECRET), "{path}");
        assert!(!html.contains("first-value"), "{path}");
    }
    assert_eq!(kv_calls(&w), before, "nothing reached Key Vault");
    assert_eq!(w.kv.state.version_count("db-password"), 4);

    // With the reason, the encoded address works like the plain one.
    let res = w
        .post(
            "/v/%6bv-test/secrets/db-password/reveal",
            &[("reason", "Checking the encoded path")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(body_text(res).await.contains(SECRET));
}

/// A request the gate can't place is refused, never handed on.
#[tokio::test]
async fn a_path_the_gate_cannot_place_is_refused() {
    let w = seeded(&[REVEAL]).await;
    let before = kv_calls(&w);
    for path in [
        // Not vault names, encoded or not.
        "/v/%2e%2e/secrets/db-password/reveal",
        "/v/kv%20test/secrets/db-password/reveal",
        "/v/x/secrets/db-password/reveal",
        "/v/kv-test%2fsecrets/secrets/db-password/reveal",
        "/v/%00/secrets/db-password/reveal",
    ] {
        for fields in [vec![], vec![("reason", "A perfectly good reason")]] {
            let res = w.post(path, &fields).await;
            assert!(res.status().is_client_error(), "{path}: {}", res.status());
            let html = body_text(res).await;
            assert!(!html.contains(SECRET), "{path}");
        }
    }
    assert_eq!(kv_calls(&w), before, "nothing reached Key Vault");
}

/// The reason page carries the largest selection a bulk change allows.
#[tokio::test]
async fn the_reason_page_keeps_a_full_bulk_selection() {
    let w = seeded(&[ALL]).await;
    let names: Vec<String> = (0..100).map(|i| format!("s-{i}")).collect();
    let mut fields: Vec<(&str, &str)> = names.iter().map(|n| ("item", n.as_str())).collect();
    fields.extend([
        ("op", "tag_set"),
        ("tag_name", "rota"),
        ("tag_value", "payments"),
    ]);
    let res = w.post("/v/kv-test/secrets/-/bulk/apply", &fields).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let html = body_text(res).await;
    assert_eq!(html.matches("name=\"item\"").count(), 100, "{html}");
    for (k, v) in &fields {
        let field = format!("name=\"{k}\" value=\"{v}\"");
        assert!(html.contains(&field), "{field} in {html}");
    }
}

/// With reasons asked for before a reveal only, a page that confirms
/// something else doesn't ask for one.
#[tokio::test]
async fn only_a_page_that_reveals_asks_when_reveals_need_a_reason() {
    let w = seeded(&[REVEAL]).await;
    for (path, asks) in [
        ("/v/kv-test/certificates/web-tls/download-key", true),
        ("/v/kv-test/secrets/db-password/delete", false),
        ("/v/kv-test/secrets/-/deleted/old-secret/purge", false),
        ("/v/kv-test/secrets/db-password/disable", false),
        ("/v/kv-test/secrets/db-password/edit", false),
    ] {
        let (status, html) = w.page(path).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        // The edit form has one for loosening a limit, and says so.
        let general = html.contains("name=\"reason\"")
            && !html.contains("Only if you loosen the reveal limit");
        assert_eq!(general, asks, "{path}");
    }
}

/// With a reason needed for everything, no way of sending a form gets a
/// change made without one: on every route that changes an item, and on
/// Environments. The gate and the handler must read the same form, so one
/// with a field twice, which no browser sends, is refused by the gate.
#[tokio::test]
async fn no_way_of_sending_a_form_gets_past_the_reason() {
    use crate::hardening;
    let mut changed = Vec::new();
    let other = |k: &str| !matches!(k, "csrf" | "reason" | "ticket");
    for (pattern, _, post) in crate::route_sweep::routes() {
        if !post || !pattern.starts_with("/v/") {
            continue;
        }
        let path = crate::route_sweep::fill(&mut Rng::from_env(1), &pattern, true);
        let w = hardening::seeded_strict().await;
        let mut form = hardening::form_that_works(&w, &path, true).await;
        if path.ends_with("/-/bulk/apply") {
            // Only the item of this kind, as its own page lists it.
            let own = match path.split('/').nth(3) {
                Some("secrets") => "db-password",
                Some("keys") => "app-key",
                _ => "web-tls",
            };
            form.retain(|(k, v)| *k != "item" || v == own);
        }
        let given = |k: &str| -> Vec<(&str, &str)> {
            let one = form.iter().filter(|(n, _)| *n == k);
            one.map(|(k, v)| (*k, v.as_str())).collect()
        };
        let rest: Vec<(&str, &str)> = form
            .iter()
            .filter(|(k, _)| other(k))
            .map(|(k, v)| (*k, v.as_str()))
            .collect();
        let good = [("csrf", w.csrf.as_str())];
        let bad = [("csrf", "x")];
        let (reason, ticket) = (given("reason"), given("ticket"));
        let empty = [("reason", ""), ("ticket", "")];
        let in_address = format!("{path}?reason=Checking&ticket=INC0012345");
        for (how, to, body) in [
            ("no reason", &path, [&good[..], &rest].concat()),
            (
                "a reason in the address",
                &in_address,
                [&good[..], &rest].concat(),
            ),
            (
                "a bad token first",
                &path,
                [&bad[..], &good, &rest].concat(),
            ),
            ("a bad token last", &path, [&good[..], &rest, &bad].concat()),
            (
                "a good token twice",
                &path,
                [&good[..], &rest, &good].concat(),
            ),
            (
                "an empty reason first",
                &path,
                [&good[..], &empty, &reason, &ticket, &rest].concat(),
            ),
            (
                "an empty reason last",
                &path,
                [&good[..], &reason, &ticket, &rest, &empty].concat(),
            ),
            (
                "a reason and no ticket",
                &path,
                [&good[..], &reason, &rest].concat(),
            ),
        ] {
            let before = hardening::kv_snapshot(&w);
            let body: String = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(&body)
                .finish();
            let status = support_post_raw(&w, to, &body).await;
            let what = format!("{pattern} with {how}: {status}");
            assert_eq!(hardening::kv_snapshot(&w), before, "{what}");
        }
        // The same form with a reason does change something, on the routes
        // where one post is enough.
        let before = hardening::kv_snapshot(&w);
        let fields: Vec<_> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        w.post(&path, &fields).await;
        if hardening::kv_snapshot(&w) != before {
            changed.push(pattern);
        }
    }
    // Those that read their form by hand among them.
    for by_hand in [
        "/secrets/-/bulk/apply",
        "/certificates/-/bulk/apply",
        "/keys/-/bulk/apply",
        "/keys/-/new",
    ] {
        assert!(changed.iter().any(|p| p.ends_with(by_hand)), "{changed:#?}");
    }
    assert!(changed.len() >= 26, "{changed:#?}");
}

#[tokio::test]
async fn setting_across_environments_cant_skip_the_reason() {
    let kv = || std::sync::Arc::new(support::keyvault::KvState::default());
    let (one, two) = (kv(), kv());
    let vaults = vec![("kv-one", one.clone()), ("kv-two", two.clone())];
    let w = support::world_of_vaults_with(vaults, &[ALL]).await;
    let rest = "vaults=kv-one,kv-two&name=db&env-vault-1=kv-one&env-val-1=a&env-vault-2=kv-two&env-val-2=b&enabled=1";
    let good = format!("csrf={}", w.csrf);
    let written = || (one.version_count("db"), two.version_count("db"));
    for body in [
        format!("{good}&{rest}"),
        format!("csrf=x&{good}&{rest}"),
        format!("{good}&{rest}&csrf=x"),
        format!("{good}&reason=&{rest}&reason=Checking"),
    ] {
        let status = support_post_raw(&w, "/environments/set", &body).await;
        assert!(status.is_client_error(), "{status}: {body}");
        assert_eq!(written(), (0, 0), "{body}");
    }
    let body = format!("{good}&{rest}&reason=Checking+it");
    support_post_raw(&w, "/environments/set", &body).await;
    assert_eq!(written(), (1, 1));
}
