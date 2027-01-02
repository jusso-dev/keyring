//! Keys: list, view, create, rotate, rotation policy, delete and recover.

use crate::support;

use axum::http::StatusCode;
use support::{body_text, location};

const RSA_PEM: &str = include_str!("../fixtures/test-rsa-pub.pem");
const EC_PEM: &str = include_str!("../fixtures/test-ec-pub.pem");

/// Every key request path the app made must be a public or management one.
fn assert_no_private_material(w: &support::World) {
    for line in w.kv.state.log.lock().unwrap().iter() {
        for bad in [
            "/export",
            "/backup",
            "/release",
            "/decrypt",
            "/unwrapkey",
            "/sign",
        ] {
            assert!(
                !line.to_lowercase().ends_with(bad),
                "unexpected request {line}"
            );
        }
    }
}

#[tokio::test]
async fn list_and_empty_and_forbidden() {
    let w = support::world().await;
    let (_, html) = w.page("/v/kv-test/keys").await;
    assert!(html.contains("This vault has no keys yet"));
    assert!(html.contains("Only public key material is shown here"));
    w.kv.state.add_key_with("app-key", "RSA", |v| {
        v.tags.insert("env".into(), "prod".into());
    });
    w.kv.state
        .add_key_with("old-key", "EC", |v| v.enabled = false);
    let (status, html) = w.page("/v/kv-test/keys").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains(">app-key<") && html.contains(">old-key<"));
    assert!(html.contains("env=prod") && html.contains(">Disabled<"));
    *w.kv.state.fail.lock().unwrap() = Some((403, "Forbidden"));
    let (status, html) = w.page("/v/kv-test/keys").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(html.contains("Key Vault Reader role on this vault"));
}

#[tokio::test]
async fn detail_shows_public_key_as_pem_and_jwk() {
    let w = support::world().await;
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    let (status, html) = w.page("/v/kv-test/keys/app-key").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("RSA 2048"));
    assert!(html.contains("Encrypt, Decrypt, Sign, Verify signatures"));
    // Askama escapes, so compare the PEM's base64 body.
    let body_line = RSA_PEM.lines().nth(1).unwrap();
    assert!(html.contains(body_line), "PEM shown");
    assert!(html.contains("&#34;kty&#34;: &#34;RSA&#34;"), "JWK shown");
    assert!(html.contains("data-copy-plain=\"public-pem\""));
    assert!(
        html.contains("Versions") && html.matches("<span class=\"mono version-id\">").count() == 2
    );
    assert_no_private_material(&w);

    w.kv.state
        .add_key_with("signer", "EC", |v| v.crv = Some("P-256".into()));
    let (_, html) = w.page("/v/kv-test/keys/signer").await;
    assert!(html.contains("EC P-256"));
    assert!(html.contains(EC_PEM.lines().nth(1).unwrap()));
}

/// A start date is set in the portal or the CLI. Until it comes Key Vault
/// won't sign, encrypt or wrap with the key, so "Active" would be wrong.
#[tokio::test]
async fn a_key_that_hasnt_started_isnt_active() {
    let w = support::world().await;
    let now = keyring::azure::secrets::now_ts();
    // Noon, so that it is ten days away at any hour of today.
    let starts = (now / 86_400 + 10) * 86_400 + 43_200;
    w.kv.state
        .add_key_with("next-key", "RSA", |v| v.nbf = Some(starts));
    w.kv.state
        .add_key_with("this-key", "RSA", |v| v.nbf = Some(now - 60));
    let date = keyring::dates::format_datetime(starts);
    for (key, waits) in [("next-key", true), ("this-key", false)] {
        let (_, html) = w.page(&format!("/v/kv-test/keys/{key}")).await;
        assert_eq!(html.contains(">Not active yet<"), waits, "{key}: {html}");
        assert_eq!(html.contains(">Active<"), !waits, "{key}: {html}");
        let says = format!(
            "<dt>Active from</dt><dd>{date} (in 10 days). Until then it only decrypts, unwraps and verifies.</dd>"
        );
        assert_eq!(html.contains(&says), waits, "{key}: {html}");
        assert_eq!(html.contains("Active from"), waits, "{key}");
    }
}

#[tokio::test]
async fn create_with_defaults_in_one_step() {
    let w = support::world().await;
    let (_, html) = w.page("/v/kv-test/keys/-/new").await;
    // What has to be decided comes first, and the rest has a default.
    let at = |id: &str| html.find(&format!(" id=\"{id}\"")).unwrap();
    assert!(at("name") < at("key_type") && at("key_type") < at("expires"));
    assert!(at("expires") < at("description") && at("tags") < at("ops"));
    let res = w
        .post("/v/kv-test/keys/-/new", &[("name", "app-key")])
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&res), "/v/kv-test/keys/app-key");
    let body = w.kv.state.key_creates.lock().unwrap()[0].clone();
    assert_eq!(body["kty"], "RSA");
    assert_eq!(body["key_size"], 3072);
    assert_eq!(body["key_ops"].as_array().unwrap().len(), 6);
    // It works until the last second of the day that is picked.
    let day = [("name", "to-2099"), ("expires", "2099-01-02")];
    let res = w.post("/v/kv-test/keys/-/new", &day).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let body = w.kv.state.key_creates.lock().unwrap()[1].clone();
    assert_eq!(body["attributes"]["exp"], 4_071_081_599_i64, "{body}");
    // Not one of the boxes on the form.
    let odd = [("name", "odd"), ("ops", "sign"), ("ops", "import")];
    let res = w.post("/v/kv-test/keys/-/new", &odd).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        body_text(res)
            .await
            .contains("Pick operations from the list.")
    );
    assert_eq!(w.kv.state.key_creates.lock().unwrap().len(), 2);
}

/// Every key type on the form makes the key that it names, in software and
/// in an HSM.
#[tokio::test]
async fn every_key_type_offered_makes_that_key() {
    let w = support::world().await;
    *w.kv.state.premium.lock().unwrap() = true;
    let new = "/v/kv-test/keys/-/new";
    let (_, html) = w.page(new).await;
    let offered = support::browser::options(&html, "key_type");
    assert_eq!(offered.len(), 7);
    for (n, (value, words)) in offered.iter().enumerate() {
        for hsm in [false, true] {
            let name = format!("k{n}-{hsm}");
            let mut form = vec![("name", name.as_str()), ("key_type", value)];
            form.extend(hsm.then_some(("hsm", "on")));
            let res = w.post(new, &form).await;
            assert_eq!(res.status(), StatusCode::SEE_OTHER, "{value} {hsm}");
            let made = w.kv.state.key_creates.lock().unwrap().pop().unwrap();
            let (family, which) = value.split_once('-').unwrap();
            let kty = format!("{family}{}", if hsm { "-HSM" } else { "" });
            assert_eq!(made["kty"], kty, "{value}");
            let (size, crv) = (&made["key_size"], &made["crv"]);
            if family == "RSA" {
                assert_eq!(size.to_string(), which);
                assert!(crv.is_null() && words.contains(which), "{words}");
            } else {
                assert_eq!(crv, which);
                assert!(size.is_null() && words.contains(which), "{words}");
            }
        }
    }
}

#[tokio::test]
async fn create_options_and_errors() {
    let w = support::world().await;
    let res = w
        .post(
            "/v/kv-test/keys/-/new",
            &[("name", "sig"), ("key_type", "EC-P-384")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let body = w.kv.state.key_creates.lock().unwrap()[0].clone();
    assert_eq!(body["crv"], "P-384");
    assert_eq!(body["key_ops"], serde_json::json!(["sign", "verify"]));

    let res = w
        .post(
            "/v/kv-test/keys/-/new",
            &[
                ("name", "bad name"),
                ("key_type", "EC-P-256"),
                ("ops", "encrypt"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(html.contains("spaces") && html.contains("EC keys can only sign"));

    let res = w
        .post(
            "/v/kv-test/keys/-/new",
            &[("name", "hsm-key"), ("hsm", "on")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body_text(res).await.contains("needs the Premium tier"));

    w.kv.state.add_key_with("taken", "RSA", |_| {});
    let res = w.post("/v/kv-test/keys/-/new", &[("name", "taken")]).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body_text(res).await.contains("already a key called taken"));
}

#[tokio::test]
async fn rotate_now_makes_a_new_version() {
    let w = support::world().await;
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    let (_, html) = w.page("/v/kv-test/keys/app-key/rotate").await;
    assert!(html.contains("<strong>new version</strong>"));
    assert_eq!(
        w.kv.state.key_versions("app-key"),
        1,
        "confirm page changes nothing"
    );
    let seen = support::hidden_value(&html, "seen").expect("the version it is for");
    let res = w
        .post("/v/kv-test/keys/app-key/rotate", &[("seen", &seen)])
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(w.kv.state.key_versions("app-key"), 2);
    // The same page again, from a colleague's tab or a resend, or a post
    // with no version: it was rotated already.
    for seen in [seen.as_str(), ""] {
        let res = w
            .post("/v/kv-test/keys/app-key/rotate", &[("seen", seen)])
            .await;
        assert_eq!(res.status(), StatusCode::CONFLICT);
        assert!(
            body_text(res)
                .await
                .contains("This key changed since you opened it")
        );
    }
    assert_eq!(w.kv.state.key_versions("app-key"), 2);
}

/// A new version has the dates that the rotation policy gives it, and no
/// others. An expiry date that went is said, before and after.
#[tokio::test]
async fn rotating_says_when_the_expiry_date_goes() {
    let w = support::world().await;
    let exp = support::now_unix() + 90 * 86_400;
    w.kv.state
        .add_key_with("dated", "RSA", |v| v.exp = Some(exp));
    w.kv.state.add_key_with("plain", "RSA", |_| {});
    let day = keyring::dates::format_date(exp);
    for (key, dated) in [("dated", true), ("plain", false)] {
        let path = format!("/v/kv-test/keys/{key}/rotate");
        let (_, html) = w.page(&path).await;
        let warns = html.contains(&format!("The version you have expires on {day}."));
        assert_eq!(warns, dated, "{html}");
        let seen = support::hidden_value(&html, "seen").unwrap();
        let res = w.post(&path, &[("seen", &seen)]).await;
        let html = w.landed(res).await;
        assert_eq!(html.contains("It has no expiry date"), dated, "{html}");
    }
}

/// The version that a disabled key has stays disabled, whatever Key Vault
/// makes of the new one.
#[tokio::test]
async fn rotating_a_disabled_key_says_what_stays_off() {
    let w = support::world().await;
    let kv = &w.kv.state;
    kv.add_key_with("on", "RSA", |_| {});
    kv.add_key_with("off", "RSA", |k| k.enabled = false);
    let can = "can still be decrypted or verified";
    for (name, off) in [("on", false), ("off", true)] {
        let path = format!("/v/kv-test/keys/{name}/rotate");
        let (_, html) = w.page(&path).await;
        assert_eq!(html.contains(can), !off, "{html}");
        assert_eq!(html.contains("This key is disabled now."), off, "{html}");
        let seen = support::hidden_value(&html, "seen").unwrap();
        let res = w.post(&path, &[("seen", &seen)]).await;
        let html = w.landed(res).await;
        assert!(html.contains("is now current"), "{html}");
        let said = html.contains("The version before it is still disabled.");
        assert_eq!(said, off, "{html}");
        let works = html.contains("Older versions still work for decrypting");
        assert_eq!(works, !off, "{html}");
    }
}

/// A certificate's key and secret aren't anybody's to rotate or set, so
/// nothing says to.
#[tokio::test]
async fn what_a_certificate_holds_gets_advice_that_fits() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", true, "UEZY");
    let (_, html) = w.page("/v/kv-test/keys/web-tls").await;
    assert!(
        html.contains("This key belongs to the certificate"),
        "{html}"
    );
    assert!(!html.contains("Rotation policy"), "{html}");
    assert!(html.contains("Copying the public key does not include the private key"));
    assert!(!html.contains("when someone rotates it"), "{html}");
    let (_, html) = w.page("/v/kv-test/keys/web-tls/rotate").await;
    let link = "href=\"/v/kv-test/certificates/web-tls\">Open the certificate</a>";
    assert!(html.contains(link), "{html}");
    for (path, fields) in [
        (
            "keys/-/new",
            vec![
                ("name", "web-tls"),
                ("kty", "RSA"),
                ("key_size", "2048"),
                ("op-sign", "on"),
                ("enabled", "on"),
            ],
        ),
        (
            "secrets/-/new",
            vec![("name", "web-tls"), ("value", "x"), ("enabled", "on")],
        ),
    ] {
        let res = w.post(&format!("/v/kv-test/{path}"), &fields).await;
        let html = body_text(res).await;
        assert!(html.contains("The certificate web-tls "), "{path}: {html}");
        assert!(!html.contains("or open it"), "{path}: {html}");
    }
}

#[tokio::test]
async fn rotation_policy_read_and_save() {
    let w = support::world().await;
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    let (_, html) = w.page("/v/kv-test/keys/app-key").await;
    assert!(html.contains("No rotation policy"));
    let res = w
        .post_seen(
            "/v/kv-test/keys/app-key/rotation",
            &[
                ("rotate_when", "create"),
                ("rotate_days", "90"),
                ("expiry", "365"),
                ("notify_before", "30"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let saved = w.kv.state.keys.lock().unwrap()["app-key"].rotation.clone();
    assert_eq!(
        saved["lifetimeActions"][0]["trigger"]["timeAfterCreate"],
        "P90D"
    );
    assert_eq!(saved["attributes"]["expiryTime"], "P365D");
    let (_, html) = w.page("/v/kv-test/keys/app-key").await;
    assert!(html.contains("90 days after each version is made"));
    assert!(html.contains("30 days before expiry"));
    let (_, html) = w.page("/v/kv-test/keys/app-key/rotation").await;
    assert!(html.contains("value=\"90\"") && html.contains("value=\"365\""));

    let res = w
        .post_seen(
            "/v/kv-test/keys/app-key/rotation",
            &[("rotate_days", "400"), ("expiry", "365")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        body_text(res)
            .await
            .contains("Rotate the key at least 7 days before it expires")
    );
}

#[tokio::test]
async fn delete_recover_and_purge_flag() {
    let w = support::world().await;
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    let (_, html) = w.page("/v/kv-test/keys/app-key/delete").await;
    assert!(html.contains("Type <strong class=\"item-name\">app-key</strong> to confirm"));
    assert!(html.contains("stop working straight away"));
    let res = w
        .post("/v/kv-test/keys/app-key/delete", &[("confirm_name", "app")])
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let res = w
        .post(
            "/v/kv-test/keys/app-key/delete",
            &[("confirm_name", "app-key")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let (_, html) = w.page("/v/kv-test/keys/-/deleted").await;
    assert!(html.contains(">app-key<"));
    let (_, html) = w.page("/v/kv-test/keys/-/deleted/app-key").await;
    assert!(!html.contains("/purge\""), "no purge link");
    // The date is on the page: a count of days from the delete isn't one.
    assert!(html.contains("(in 80 days)</dd>"), "{html}");
    assert!(!html.contains("can be recovered for"), "{html}");
    let res = w
        .post(
            "/v/kv-test/keys/-/deleted/app-key/purge",
            &[("confirm_name", "app-key")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let res = w
        .post("/v/kv-test/keys/-/deleted/app-key/recover", &[])
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(support::location(&res), "/v/kv-test/keys/-/deleted");
    assert_eq!(w.kv.state.key_versions("app-key"), 1);
}

#[tokio::test]
async fn purge_when_enabled() {
    let w = support::world_with(&[("KEYRING_ALLOW_PURGE", "true")]).await;
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    w.post(
        "/v/kv-test/keys/app-key/delete",
        &[("confirm_name", "app-key")],
    )
    .await;
    let (_, html) = w.page("/v/kv-test/keys/-/deleted/app-key/purge").await;
    assert!(html.contains("can never be decrypted again"));
    let res = w
        .post(
            "/v/kv-test/keys/-/deleted/app-key/purge",
            &[("confirm_name", "app-key")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert!(w.kv.state.deleted_keys.lock().unwrap().is_empty());
}

#[tokio::test]
async fn forged_tokens_refused() {
    let mut w = support::world().await;
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    w.csrf = "forged".into();
    for (path, fields) in [
        ("/v/kv-test/keys/-/new", vec![("name", "x")]),
        ("/v/kv-test/keys/app-key/rotate", vec![]),
        (
            "/v/kv-test/keys/app-key/rotation",
            vec![("rotate_days", "90")],
        ),
        ("/v/kv-test/keys/app-key/enabled", vec![("state", "off")]),
        (
            "/v/kv-test/keys/app-key/delete",
            vec![("confirm_name", "app-key")],
        ),
    ] {
        assert_eq!(
            w.post(path, &fields).await.status(),
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    assert_eq!(w.kv.state.key_versions("app-key"), 1);
}

#[test]
fn no_route_can_reach_private_key_operations() {
    // Static check over the source: the keys client has no export, backup,
    // release, decrypt, unwrap or sign calls.
    let src = include_str!("../../src/azure/keys.rs");
    for bad in [
        "/export",
        "/backup",
        "/release",
        "/decrypt",
        "/unwrapkey",
        "/sign\"",
    ] {
        assert!(
            !src.to_lowercase().contains(bad),
            "keys client mentions {bad}"
        );
    }
}

#[tokio::test]
async fn managed_keys_are_refused_on_the_server() {
    let w = support::world().await;
    // Every certificate has a key of the same name that Key Vault manages.
    w.kv.state.add_cert("web-tls", true, "x");
    let (_, html) = w.page("/v/kv-test/keys/web-tls").await;
    assert!(html.contains("Managed by a certificate"));
    assert!(!html.contains("/v/kv-test/keys/web-tls/delete"));
    assert!(!html.contains("/v/kv-test/keys/web-tls/rotate\""));
    assert!(!html.contains("action=\"/v/kv-test/keys/web-tls/enabled\""));
    for path in [
        "/v/kv-test/keys/web-tls/delete",
        "/v/kv-test/keys/web-tls/rotate",
        "/v/kv-test/keys/web-tls/rotation",
    ] {
        let (status, html) = w.page(path).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "GET {path}");
        assert!(html.contains("Change it from the certificate"), "{path}");
    }
    for (path, fields) in [
        (
            "/v/kv-test/keys/web-tls/delete",
            vec![("confirm_name", "web-tls")],
        ),
        ("/v/kv-test/keys/web-tls/rotate", vec![]),
        (
            "/v/kv-test/keys/web-tls/rotation",
            vec![("rotate_days", "90"), ("expiry", "365")],
        ),
        ("/v/kv-test/keys/web-tls/enabled", vec![("state", "off")]),
    ] {
        let res = w.post(path, &fields).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "POST {path}");
        assert!(body_text(res).await.contains("belongs to the certificate"));
    }
    assert_eq!(w.kv.state.key_versions("web-tls"), 1);
    assert!(w.kv.state.keys.lock().unwrap().contains_key("web-tls"));
}

#[tokio::test]
async fn forms_for_missing_keys_are_not_found() {
    let w = support::world().await;
    for path in [
        "/v/kv-test/keys/nope/delete",
        "/v/kv-test/keys/nope/rotate",
        "/v/kv-test/keys/nope/rotation",
    ] {
        let (status, html) = w.page(path).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert!(!html.contains("to confirm"), "{path}");
    }
}

#[tokio::test]
async fn key_vault_default_policy_shows_as_none_and_saves_untouched() {
    let w = support::world().await;
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    // The mock returns Key Vault's default: Notify P30D, no expiry.
    let (_, html) = w.page("/v/kv-test/keys/app-key").await;
    assert!(html.contains("No rotation policy"), "{html}");
    let (_, html) = w.page("/v/kv-test/keys/app-key/rotation").await;
    assert!(
        html.contains("name=\"notify_before\" type=\"number\" min=\"7\" max=\"36500\" value=\"\"")
    );
    // Pressing Save on the untouched form works.
    let res = w
        .post_seen(
            "/v/kv-test/keys/app-key/rotation",
            &[
                ("rotate_when", "create"),
                ("rotate_days", ""),
                ("expiry", ""),
                ("notify_before", ""),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn before_expiry_policy_survives_a_notify_change() {
    let w = support::world().await;
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    w.kv.state
        .keys
        .lock()
        .unwrap()
        .get_mut("app-key")
        .unwrap()
        .rotation = serde_json::json!({
        "lifetimeActions": [
            {"trigger": {"timeBeforeExpiry": "P30D"}, "action": {"type": "Rotate"}},
            {"trigger": {"timeBeforeExpiry": "P10D"}, "action": {"type": "Notify"}}
        ],
        "attributes": {"expiryTime": "P18M"}
    });
    let (_, html) = w.page("/v/kv-test/keys/app-key/rotation").await;
    assert!(html.contains("value=\"expiry\" checked"), "{html}");
    assert!(
        html.contains("name=\"rotate_days\" type=\"number\" min=\"7\" max=\"36500\" value=\"30\"")
    );
    assert!(html.contains("value=\"548\""));
    assert!(html.contains("It's 18 months now, about 548 days. Leave 548 here to keep that."));
    assert_eq!(html.matches("here to keep that").count(), 1, "{html}");
    let res = w
        .post_seen(
            "/v/kv-test/keys/app-key/rotation",
            &[
                ("rotate_when", "expiry"),
                ("rotate_days", "30"),
                ("expiry", "548"),
                ("notify_before", "14"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let saved = w.kv.state.keys.lock().unwrap()["app-key"].rotation.clone();
    assert_eq!(
        saved["lifetimeActions"][0]["trigger"]["timeBeforeExpiry"],
        "P30D"
    );
    assert_eq!(saved["lifetimeActions"][0]["action"]["type"], "Rotate");
    assert_eq!(
        saved["attributes"]["expiryTime"], "P18M",
        "unchanged, so kept"
    );
    assert_eq!(
        saved["lifetimeActions"][1]["trigger"]["timeBeforeExpiry"],
        "P14D"
    );
}

/// The key's page has each time in the policy's own words. One it can't put
/// in words is still there, and not "Not automatically".
#[tokio::test]
async fn the_page_has_the_policy_in_its_own_words() {
    let w = support::world().await;
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    for (after, before, expiry, says) in [
        (
            "P1Y",
            "P1M",
            "P18M",
            [
                "1 year after each version is made",
                "18 months",
                "1 month before expiry",
            ],
        ),
        (
            "PT240H",
            "P10D",
            "P1Y10D",
            [
                "PT240H after each version is made",
                "1 year and 10 days",
                "10 days before expiry",
            ],
        ),
    ] {
        w.kv.state
            .keys
            .lock()
            .unwrap()
            .get_mut("app-key")
            .unwrap()
            .rotation = serde_json::json!({
            "lifetimeActions": [
                {"trigger": {"timeAfterCreate": after}, "action": {"type": "Rotate"}},
                {"trigger": {"timeBeforeExpiry": before}, "action": {"type": "Notify"}}
            ],
            "attributes": {"expiryTime": expiry}
        });
        let (_, html) = w.page("/v/kv-test/keys/app-key").await;
        for s in says {
            assert!(html.contains(&format!("<dd>{s}</dd>")), "{s}: {html}");
        }
    }
}

#[tokio::test]
async fn policy_with_a_time_part_needs_replace() {
    let w = support::world().await;
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    w.kv.state
        .keys
        .lock()
        .unwrap()
        .get_mut("app-key")
        .unwrap()
        .rotation = serde_json::json!({
        "lifetimeActions": [{"trigger": {"timeAfterCreate": "PT48H"}, "action": {"type": "Rotate"}}]
    });
    let (_, html) = w.page("/v/kv-test/keys/app-key/rotation").await;
    assert!(html.contains("parts this form can't show"), "{html}");
    assert!(html.contains("PT48H"));
    let fields = [("rotate_days", "90"), ("expiry", "365")];
    let res = w
        .post_seen("/v/kv-test/keys/app-key/rotation", &fields)
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body_text(res).await.contains("Tick the box to replace"));
    let mut with_replace = fields.to_vec();
    with_replace.push(("replace", "on"));
    let res = w
        .post_seen("/v/kv-test/keys/app-key/rotation", &with_replace)
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn rotation_policy_400_keeps_the_form() {
    let w = support::world().await;
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    *w.kv.state.fail_path.lock().unwrap() = Some("/rotationpolicy".into());
    *w.kv.state.fail_method.lock().unwrap() = Some(axum::http::Method::PUT);
    *w.kv.state.fail.lock().unwrap() = Some((400, "BadParameter"));
    let res = w
        .post_seen(
            "/v/kv-test/keys/app-key/rotation",
            &[
                ("rotate_days", "90"),
                ("expiry", "365"),
                ("notify_before", "30"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(html.contains("Key Vault said:"));
    assert!(html.contains("value=\"90\"") && html.contains("value=\"365\""));
}

#[tokio::test]
async fn create_400s_are_not_all_blamed_on_hsm() {
    let w = support::world().await;
    *w.kv.state.fail_path.lock().unwrap() = Some("/create".into());
    *w.kv.state.fail.lock().unwrap() = Some((400, "BadParameter"));
    let res = w
        .post(
            "/v/kv-test/keys/-/new",
            &[("name", "hsm-key"), ("hsm", "on")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(!html.contains("needs the Premium tier"), "{html}");
    assert!(html.contains("Key Vault said:"));
    assert!(html.contains("value=\"hsm-key\""));
}

#[tokio::test]
async fn existing_key_check_reads_an_empty_list_as_free() {
    // Key Vault answers versions of an unknown name with an empty list.
    let w = support::world().await;
    let res = w.post("/v/kv-test/keys/-/new", &[("name", "fresh")]).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let res = w.post("/v/kv-test/keys/-/new", &[("name", "new")]).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(support::location(&res), "/v/kv-test/keys/new");
    let (status, _) = w.page("/v/kv-test/keys/new").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn detail_says_when_a_section_couldnt_load() {
    let w = support::world().await;
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    *w.kv.state.fail_path.lock().unwrap() = Some("/rotationpolicy".into());
    *w.kv.state.fail.lock().unwrap() = Some((500, "InternalError"));
    let (status, html) = w.page("/v/kv-test/keys/app-key").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("Couldn&#39;t load the rotation policy just now"),
        "{html}"
    );
    assert!(!html.contains("No rotation policy"));
    *w.kv.state.fail.lock().unwrap() = Some((403, "Forbidden"));
    let (_, html) = w.page("/v/kv-test/keys/app-key").await;
    assert!(
        html.contains(
            "You can&#39;t see the rotation policy. That needs the Key Vault Reader role."
        )
    );
    *w.kv.state.fail_path.lock().unwrap() = Some("/versions".into());
    *w.kv.state.fail.lock().unwrap() = Some((500, "InternalError"));
    let (_, html) = w.page("/v/kv-test/keys/app-key").await;
    assert!(html.contains("Couldn&#39;t load this key&#39;s versions just now"));
}

#[tokio::test]
async fn enable_and_disable() {
    let w = support::world().await;
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    let (_, html) = w.page("/v/kv-test/keys/app-key").await;
    // Disable goes through a confirmation page that posts here.
    assert!(html.contains("href=\"/v/kv-test/keys/app-key/disable\">Disable<"));
    let (_, html) = w.page("/v/kv-test/keys/app-key/disable").await;
    assert!(html.contains("action=\"/v/kv-test/keys/app-key/enabled\""));
    let res = w
        .post("/v/kv-test/keys/app-key/enabled", &[("state", "off")])
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert!(!w.kv.state.keys.lock().unwrap()["app-key"].versions[0].enabled);
    let res = w
        .post("/v/kv-test/keys/app-key/enabled", &[("state", "on")])
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert!(w.kv.state.keys.lock().unwrap()["app-key"].versions[0].enabled);
}

/// Rows in the body of the keys table, whatever their cells' classes.
fn key_rows(html: &str) -> usize {
    let table = &html[html.find("<table id=\"key-table\"").expect("key table")..];
    let body = &table[table.find("<tbody>").unwrap()..table.find("</tbody>").unwrap()];
    body.matches("<tr").count()
}

#[tokio::test]
async fn list_pages_like_secrets() {
    let w = support::world().await;
    for i in 0..105 {
        w.kv.state
            .add_key_with(&format!("key-{i:03}"), "RSA", |_| {});
    }
    let (_, html) = w.page("/v/kv-test/keys").await;
    assert_eq!(key_rows(&html), 100);
    assert!(html.contains("Page 1 of 2, keys 1 to 100"));
    assert!(html.contains(">Next</a>"), "{html}");
    let (_, html) = w.page("/v/kv-test/keys?page=2").await;
    assert_eq!(key_rows(&html), 5);
    assert!(html.contains(">key-104<"));
}

#[tokio::test]
async fn deleted_list_pages_too() {
    let w = support::world().await;
    for i in 0..105 {
        let name = format!("gone-{i:03}");
        w.kv.state.add_key_with(&name, "RSA", |_| {});
        let key = w.kv.state.keys.lock().unwrap().remove(&name).unwrap();
        w.kv.state.deleted_keys.lock().unwrap().insert(
            name,
            support::keys::DeletedKey {
                key,
                deleted: 1_790_000_000,
                purge: 1_790_000_000 + 90 * 86_400,
            },
        );
    }
    let (_, html) = w.page("/v/kv-test/keys/-/deleted").await;
    assert_eq!(html.matches("<th scope=\"row\"").count(), 100);
    assert!(
        html.contains("Page 1 of 2, deleted keys 1 to 100"),
        "{html}"
    );
    assert!(
        html.contains("href=\"/v/kv-test/keys/-/deleted?page=2\""),
        "{html}"
    );
    let (_, html) = w.page("/v/kv-test/keys/-/deleted?page=2").await;
    assert_eq!(html.matches("<th scope=\"row\"").count(), 5);
    assert!(html.contains(">gone-104<"));
}

/// One person's open form can't undo what someone else saved since.
#[tokio::test]
async fn a_rotation_policy_changed_since_the_form_opened_is_not_overwritten() {
    let w = support::world().await;
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    let path = "/v/kv-test/keys/app-key/rotation";
    let (_, mine) = w.page(path).await;
    let seen = support::hidden_value(&mine, "seen").unwrap();
    let theirs = [
        ("rotate_when", "create"),
        ("rotate_days", "30"),
        ("expiry", "90"),
    ];
    assert_eq!(
        w.post_seen(path, &theirs).await.status(),
        StatusCode::SEE_OTHER
    );
    let saved = || w.kv.state.keys.lock().unwrap()["app-key"].rotation.clone();
    let after_theirs = saved();
    for stale in [seen.as_str(), ""] {
        let mine = [
            ("seen", stale),
            ("rotate_when", "create"),
            ("rotate_days", "180"),
            ("expiry", "365"),
        ];
        let res = w.post(path, &mine).await;
        assert_eq!(res.status(), StatusCode::CONFLICT, "{stale:?}");
        let html = body_text(res).await;
        assert!(html.contains("changed since you opened it"), "{html}");
        // The form as it is now, and what was typed beside it.
        assert!(html.contains("id=\"rotate_days\" name=\"rotate_days\""));
        assert_eq!(support::hidden_value(&html, "seen"), {
            let (_, now) = w.page(path).await;
            support::hidden_value(&now, "seen")
        });
        for (what, had) in [
            ("Rotate", "180 days after each version is made"),
            ("Each version expires after", "365"),
        ] {
            let line = format!("<dt>{what}</dt><dd class=\"note\">{had}</dd>");
            assert!(html.contains(&line), "{what}: {html}");
        }
        assert_eq!(html.matches("<dd class=\"note\">").count(), 2, "{html}");
        crate::accessibility::page_basics(&html, "an outdated policy");
        assert_eq!(saved(), after_theirs);
    }
}

/// Any part of a rotation policy someone set is one, and what every key
/// starts with isn't.
#[tokio::test]
async fn a_policy_with_any_part_set_is_shown() {
    use serde_json::json;
    let rotate = json!([{"trigger": {"timeAfterCreate": "P90D"}, "action": {"type": "Rotate"}}]);
    let starts_with =
        json!([{"trigger": {"timeBeforeExpiry": "P30D"}, "action": {"type": "Notify"}}]);
    for (policy, shown) in [
        (
            json!({"lifetimeActions": starts_with, "attributes": {}}),
            false,
        ),
        (json!({"lifetimeActions": [], "attributes": {}}), false),
        (json!({"lifetimeActions": rotate, "attributes": {}}), true),
        (
            json!({"lifetimeActions": [], "attributes": {"expiryTime": "P1Y"}}),
            true,
        ),
        (
            json!({"lifetimeActions": rotate, "attributes": {"expiryTime": "P1Y"}}),
            true,
        ),
    ] {
        let w = support::world().await;
        w.kv.state.add_key_with("app-key", "RSA", |_| {});
        w.kv.state
            .keys
            .lock()
            .unwrap()
            .get_mut("app-key")
            .unwrap()
            .rotation = policy.clone();
        let (_, html) = w.page("/v/kv-test/keys/app-key").await;
        assert_eq!(html.contains("<dt>Rotates</dt>"), shown, "{policy}");
        assert_eq!(html.contains("No rotation policy"), !shown, "{policy}");
    }
}

#[tokio::test]
async fn key_edit_details_reports_long_tag_name_alongside_other_errors() {
    let w = support::world().await;
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    let edit_path = "/v/kv-test/keys/app-key/details";
    let (status, edit_html) = w.page(edit_path).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        edit_html.contains("Up to 15 in all, with the description, owner and notify."),
        "{edit_html}"
    );
    let version = support::hidden_value(&edit_html, "version").unwrap_or_default();
    let updated = support::hidden_value(&edit_html, "updated").unwrap_or_default();
    let long_name = "k".repeat(300);
    let res = w
        .post(
            edit_path,
            &[
                ("version", version.as_str()),
                ("updated", updated.as_str()),
                ("owner", "not-an-email"),
                ("tag-name-1", &long_name),
                ("tag-value-1", "v"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(html.contains("one plain email address"), "{html}");
    assert!(
        html.contains("up to 256 characters"),
        "long key tag name error must not be discarded: {html}"
    );
}
