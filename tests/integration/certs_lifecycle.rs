//! Create, delete, recover and purge certificates.

use crate::support;

use axum::http::StatusCode;
use support::{body_text, location};

fn create_fields<'a>(name: &'a str, issuer: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("name", name),
        ("common_name", "app.example.com"),
        ("dns_names", "www.example.com"),
        ("validity_months", "12"),
        ("issuer", issuer),
        ("key", "RSA-2048"),
        ("exportable", "on"),
        ("format", "pfx"),
        ("renewal", "auto"),
        ("renew_days", "30"),
    ]
}

#[tokio::test]
async fn create_form_has_plain_help_and_defaults() {
    let w = support::world().await;
    let (status, html) = w.page("/v/kv-test/certificates/-/new").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("RSA 2048 works with almost everything"));
    // The first kind of key, and only that one, is chosen to begin with.
    let keys = html.split("name=\"key\"").nth(1).unwrap();
    let keys = keys.split("</select>").next().unwrap();
    let chosen: Vec<&str> = keys
        .split("<option ")
        .filter(|o| o.contains(" selected"))
        .collect();
    assert_eq!(chosen.len(), 1, "{keys}");
    assert!(chosen[0].contains("value=\"RSA-2048\""), "{keys}");
    assert!(html.contains("Self for self-signed"));
    assert!(html.contains("value=\"12\""));
    assert!(
        html.contains("<details class=\"advanced\">"),
        "advanced options tucked away"
    );
}

#[tokio::test]
async fn self_signed_creates_and_shows_in_list() {
    let w = support::world().await;
    let res = w
        .post(
            "/v/kv-test/certificates/-/new",
            &create_fields("web-tls", "Self"),
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&res), "/v/kv-test/certificates/web-tls");
    let body = w.kv.state.creates.lock().unwrap()[0].body.clone();
    // Each renewal has a key of its own.
    assert_eq!(body["policy"]["key_props"]["reuse_key"], false, "{body}");
    assert_eq!(body["policy"]["issuer"]["name"], "Self");
    assert_eq!(
        body["policy"]["x509_props"]["subject"],
        "CN=app.example.com"
    );
    let sans = body["policy"]["x509_props"]["sans"]["dns_names"]
        .as_array()
        .unwrap()
        .clone();
    assert!(sans.contains(&"app.example.com".into()) && sans.contains(&"www.example.com".into()));
    let (_, html) = w.page("/v/kv-test/certificates").await;
    assert!(html.contains(">web-tls<"));
}

#[tokio::test]
async fn ca_issued_shows_pending_status() {
    let w = support::world().await;
    w.kv.state
        .cert_extra
        .issuers
        .lock()
        .unwrap()
        .push("DigiCert-OV".into());
    let res = w
        .post(
            "/v/kv-test/certificates/-/new",
            &create_fields("public-tls", "DigiCert-OV"),
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let (status, html) = w.page("/v/kv-test/certificates/public-tls").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("Certificate request: Waiting for the issuer"),
        "{html}"
    );
    assert!(html.contains("Waiting for the CA to approve the request."));
    assert!(html.contains("no issued certificate in this version yet"));
    // Nothing to download yet, so it isn't offered, and an old link says so.
    assert!(!html.contains("Download .cer"), "{html}");
    let (status, html) = w.page("/v/kv-test/certificates/public-tls/cer").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(html.contains("No certificate yet"), "{html}");
}

/// Every key type on the form makes a certificate with the key that it
/// names, and the certificate's page says so.
#[tokio::test]
async fn every_key_type_offered_makes_that_certificate() {
    let w = support::world().await;
    let new = "/v/kv-test/certificates/-/new";
    let (_, html) = w.page(new).await;
    let offered = support::browser::options(&html, "key");
    assert_eq!(offered.len(), 5);
    for (value, words) in &offered {
        let name = format!("tls-{value}");
        let mut form = create_fields(&name, "Self");
        form.retain(|(k, _)| *k != "key");
        form.push(("key", value));
        let res = w.post(new, &form).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{value}");
        let made = w.kv.state.creates.lock().unwrap().pop().unwrap();
        let key = &made.body["policy"]["key_props"];
        let (family, which) = value.split_once('-').unwrap();
        let which = which.trim_start_matches("EC-");
        assert_eq!(key["kty"], family);
        let (field, other) = match family {
            "RSA" => ("key_size", "crv"),
            _ => ("crv", "key_size"),
        };
        let given = key[field].to_string();
        assert_eq!(given.trim_matches('"'), which, "{value}");
        assert!(key[other].is_null() && words.contains(which), "{words}");
        let (_, html) = w.page(&format!("/v/kv-test/certificates/{name}")).await;
        assert!(
            html.contains(&format!("{family} {which}")),
            "{value}: {html}"
        );
    }
}

#[tokio::test]
async fn create_validation_and_existing_names() {
    let w = support::world().await;
    let mut f = create_fields("web tls", "Self");
    f[1] = ("common_name", "");
    let res = w.post("/v/kv-test/certificates/-/new", &f).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(html.contains("spaces"));
    assert!(html.contains("Enter the main name"));
    assert!(w.kv.state.creates.lock().unwrap().is_empty());

    w.kv.state.add_cert("taken", false, "x");
    let res = w
        .post(
            "/v/kv-test/certificates/-/new",
            &create_fields("taken", "Self"),
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        body_text(res)
            .await
            .contains("already a certificate called taken")
    );
}

#[tokio::test]
async fn delete_needs_typed_name_then_recover() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", false, "x");
    let (_, html) = w.page("/v/kv-test/certificates/web-tls/delete").await;
    assert!(html.contains("Type <strong class=\"item-name\">web-tls</strong> to confirm"));
    let res = w
        .post(
            "/v/kv-test/certificates/web-tls/delete",
            &[("confirm_name", "web")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(w.kv.state.certs.lock().unwrap().contains_key("web-tls"));

    let res = w
        .post(
            "/v/kv-test/certificates/web-tls/delete",
            &[("confirm_name", "web-tls")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert!(!w.kv.state.certs.lock().unwrap().contains_key("web-tls"));
    let (_, html) = w.page("/v/kv-test/certificates/-/deleted").await;
    assert!(html.contains(">web-tls<") && html.contains("Permanently deleted on"));

    let res = w
        .post("/v/kv-test/certificates/-/deleted/web-tls/recover", &[])
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(support::location(&res), "/v/kv-test/certificates/-/deleted");
    assert!(w.kv.state.certs.lock().unwrap().contains_key("web-tls"));
}

#[tokio::test]
async fn purge_off_by_default() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", false, "x");
    w.post(
        "/v/kv-test/certificates/web-tls/delete",
        &[("confirm_name", "web-tls")],
    )
    .await;
    let (_, html) = w.page("/v/kv-test/certificates/-/deleted/web-tls").await;
    assert!(!html.contains("/purge\""), "no purge link");
    assert!(html.contains("(in 80 days)</dd>"), "{html}");
    assert!(!html.contains("can be recovered for"), "{html}");
    assert!(
        !html.contains("its value"),
        "only secrets bring back a value"
    );
    let (status, _) = w
        .page("/v/kv-test/certificates/-/deleted/web-tls/purge")
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let res = w
        .post(
            "/v/kv-test/certificates/-/deleted/web-tls/purge",
            &[("confirm_name", "web-tls")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(
        w.kv.state
            .deleted_certs
            .lock()
            .unwrap()
            .contains_key("web-tls")
    );
}

#[tokio::test]
async fn purge_when_enabled() {
    let w = support::world_with(&[("KEYRING_ALLOW_PURGE", "true")]).await;
    w.kv.state.add_cert("web-tls", false, "x");
    w.post(
        "/v/kv-test/certificates/web-tls/delete",
        &[("confirm_name", "web-tls")],
    )
    .await;
    let (_, html) = w.page("/v/kv-test/certificates/-/deleted/web-tls").await;
    assert!(html.contains("Permanently delete"));
    let res = w
        .post(
            "/v/kv-test/certificates/-/deleted/web-tls/purge",
            &[("confirm_name", "web-tls")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert!(
        !w.kv
            .state
            .deleted_certs
            .lock()
            .unwrap()
            .contains_key("web-tls")
    );
}

/// Deleting a certificate deletes the secret and key behind it, and Key Vault
/// lists those as deleted too. They can't be recovered or destroyed on their
/// own, so their pages lead to the certificate.
#[tokio::test]
async fn a_deleted_certificates_secret_and_key_lead_to_it() {
    let w = support::world_with(&[("KEYRING_ALLOW_PURGE", "true")]).await;
    let kv = &w.kv.state;
    kv.add_cert("web-tls", false, "x");
    kv.put("plain", "v");
    kv.soft_delete("plain");
    kv.add_key_with("signer", "RSA", |_| {});
    for (kind, name) in [("keys", "signer"), ("certificates", "web-tls")] {
        let at = format!("/v/kv-test/{kind}/{name}/delete");
        let res = w.post(&at, &[("confirm_name", name)]).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{at}");
    }
    let certificate = "/v/kv-test/certificates/-/deleted/web-tls";
    for (kind, noun, other) in [("secrets", "secret", "plain"), ("keys", "key", "signer")] {
        let list = format!("/v/kv-test/{kind}/-/deleted");
        let (status, html) = w.page(&list).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(html.matches("Managed by a certificate").count(), 1);
        assert!(html.contains(&format!("action=\"{list}/{other}/recover\"")));
        assert!(!html.contains(&format!("{list}/web-tls/recover")));

        let (status, html) = w.page(&format!("{list}/web-tls")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains(&format!("This {noun} belongs to the certificate")));
        assert!(html.contains(&format!("href=\"{certificate}\"")));
        assert!(!html.contains("<button type=\"submit\">Recover"));
        assert!(!html.contains("/web-tls/purge"));

        let (status, html) = w.page(&format!("{list}/web-tls/purge")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(html.contains(&format!("href=\"{certificate}\"")));
        for change in ["recover", "purge"] {
            let at = format!("{list}/web-tls/{change}");
            let res = w.post(&at, &[("confirm_name", "web-tls")]).await;
            assert_eq!(res.status(), StatusCode::FORBIDDEN, "{at}");
            let html = support::body_text(res).await;
            assert!(html.contains(&format!("This {noun} belongs to a certificate")));
            assert!(html.contains("Open the deleted certificate"));
        }
    }
    let asked = kv.log.lock().unwrap().clone();
    for kind in ["secrets", "keys"] {
        let item = format!("/kv-test/deleted{kind}/web-tls");
        assert!(!asked.contains(&format!("DELETE {item}")));
        assert!(!asked.contains(&format!("POST {item}/recover")));
    }

    let res = w.post(&format!("{certificate}/recover"), &[]).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    for kind in ["certificates", "secrets", "keys"] {
        let (status, _) = w.page(&format!("/v/kv-test/{kind}/web-tls")).await;
        assert_eq!(status, StatusCode::OK, "{kind}");
    }
}

/// Someone who may recover but not look still can: Key Vault decides.
#[tokio::test]
async fn a_recover_goes_ahead_when_the_deleted_item_cant_be_read() {
    let w = support::world().await;
    w.kv.state.put("plain", "v");
    w.kv.state.soft_delete("plain");
    w.kv.state.fail_each.lock().unwrap().push((
        axum::http::Method::GET,
        "/deletedsecrets/plain$".into(),
        403,
        "Forbidden",
    ));
    let res = w
        .post("/v/kv-test/secrets/-/deleted/plain/recover", &[])
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn forged_tokens_refused() {
    let mut w = support::world().await;
    w.kv.state.add_cert("web-tls", false, "x");
    w.csrf = "forged".into();
    let res = w
        .post(
            "/v/kv-test/certificates/-/new",
            &create_fields("new-one", "Self"),
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let res = w
        .post(
            "/v/kv-test/certificates/web-tls/delete",
            &[("confirm_name", "web-tls")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(w.kv.state.certs.lock().unwrap().contains_key("web-tls"));
}

#[tokio::test]
async fn self_signed_is_created_in_progress_then_completes() {
    let w = support::world().await;
    *w.kv.state.cert_extra.hold_self_signed.lock().unwrap() = true;
    let res = w
        .post(
            "/v/kv-test/certificates/-/new",
            &create_fields("web-tls", "Self"),
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let flash = res
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect::<Vec<_>>()
        .join(";");
    assert!(!flash.is_empty());
    // Key Vault is still making it: the page says so, not "waiting for the issuer".
    let (status, html) = w.page("/v/kv-test/certificates/web-tls").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("Certificate request: Being created"),
        "{html}"
    );
    assert!(html.contains("usually takes a few seconds"));
    assert!(html.contains("Check again"));
    assert!(!html.contains("Waiting for the issuer"));
    // A few seconds later it's done.
    *w.kv.state.cert_extra.hold_self_signed.lock().unwrap() = false;
    let (_, html) = w.page("/v/kv-test/certificates/web-tls").await;
    assert!(!html.contains("Certificate request:"), "{html}");
    assert!(html.contains("CN=keyring.test"));
}

#[tokio::test]
async fn issuer_is_a_list_from_the_vault() {
    let w = support::world().await;
    w.kv.state
        .cert_extra
        .issuers
        .lock()
        .unwrap()
        // The two names that mean something else to Key Vault aren't choices.
        .extend(["DigiCert-OV", "Unknown", "self", "GlobalSign"].map(String::from));
    let (_, html) = w.page("/v/kv-test/certificates/-/new").await;
    assert!(html.contains("<select id=\"issuer\" name=\"issuer\""));
    assert!(html.contains("<option value=\"GlobalSign\">GlobalSign</option>"));
    assert!(!html.contains("value=\"Unknown\"") && !html.contains("value=\"self\""));
    assert!(html.contains("<option value=\"Self\" selected>"));
    assert!(html.contains("<option value=\"DigiCert-OV\">DigiCert-OV</option>"));
    // Unknown, or a name not on the vault, is refused before Key Vault.
    for issuer in ["Unknown", "Typo-CA"] {
        let res = w
            .post(
                "/v/kv-test/certificates/-/new",
                &create_fields("pub-tls", issuer),
            )
            .await;
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY, "{issuer}");
        let html = body_text(res).await;
        assert!(html.contains("Pick an issuer from the list"), "{issuer}");
    }
    assert!(w.kv.state.creates.lock().unwrap().is_empty());
    // Any of the vault's own is taken.
    let form = create_fields("pub-tls", "GlobalSign");
    let res = w.post("/v/kv-test/certificates/-/new", &form).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let made = w.kv.state.creates.lock().unwrap();
    assert_eq!(made.len(), 1);
}

#[tokio::test]
async fn issuer_list_refused_offers_self_only() {
    let w = support::world().await;
    *w.kv.state.fail_path.lock().unwrap() = Some("/certificates/issuers".into());
    *w.kv.state.fail.lock().unwrap() = Some((403, "Forbidden"));
    let (status, html) = w.page("/v/kv-test/certificates/-/new").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("<option value=\"Self\" selected>"));
    assert!(
        html.contains("can&#39;t see this vault&#39;s issuers"),
        "{html}"
    );
    let res = w
        .post(
            "/v/kv-test/certificates/-/new",
            &create_fields("web-tls", "Self"),
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

/// While Key Vault makes a certificate, nothing else may change it. Once it
/// is made anyone can, although nobody has opened its page in between to
/// see that it was: each change looks for itself.
#[tokio::test]
async fn a_certificate_can_be_changed_as_soon_as_it_is_made() {
    for form in ["delete", "details", "enabled", "renewal"] {
        let w = support::world().await;
        let extra = &w.kv.state.cert_extra;
        *extra.hold_self_signed.lock().unwrap() = true;
        let made = w
            .post(
                "/v/kv-test/certificates/-/new",
                &create_fields("web", "Self"),
            )
            .await;
        assert_eq!(made.status(), StatusCode::SEE_OTHER);
        let path = format!("/v/kv-test/certificates/web/{form}");
        let fields = crate::hardening::form_that_works(&w, &path, false).await;
        let fields: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let res = w.post(&path, &fields).await;
        assert_eq!(res.status(), StatusCode::CONFLICT, "{form}");

        *extra.hold_self_signed.lock().unwrap() = false;
        // The certificate it is made into has a version of its own, so a
        // form that carries one is opened again. That page doesn't let go of
        // the claim: only the certificate's own page looks at the request.
        let fields = crate::hardening::form_that_works(&w, &path, false).await;
        let fields: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let res = w.post(&path, &fields).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{form}");
    }
}

/// Press the button that cancels a request, on the page as it was read.
async fn cancel(w: &support::World, page: &str) -> axum::response::Response {
    let id = support::hidden_value(page, "request").expect("the request's ID");
    w.post(
        "/v/kv-test/certificates/pub-tls/pending/cancel",
        &[("request", &id)],
    )
    .await
}

/// `pub-tls`, with a request that waits for DigiCert.
async fn requested() -> support::World {
    let w = support::world().await;
    let issuers = &w.kv.state.cert_extra.issuers;
    issuers.lock().unwrap().push("DigiCert-OV".into());
    let res = w
        .post(
            "/v/kv-test/certificates/-/new",
            &create_fields("pub-tls", "DigiCert-OV"),
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    w
}

/// A certificate has one request at a time. By the time somebody presses the
/// button, the one they were reading about may have ended, and another person
/// may have made the next.
#[tokio::test]
async fn a_request_made_since_the_page_was_read_is_left_alone() {
    let w = requested().await;
    let (_, seen) = w.page("/v/kv-test/certificates/pub-tls").await;
    let newer = serde_json::json!({
        "status": "inProgress", "request_id": "b".repeat(32), "issuer": {"name": "DigiCert-OV"},
    });
    let state = &w.kv.state;
    state
        .certs
        .lock()
        .unwrap()
        .get_mut("pub-tls")
        .unwrap()
        .pending = Some(newer.clone());
    let res = cancel(&w, &seen).await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let said = body_text(res).await;
    assert!(said.contains("That request has ended"), "{said}");
    assert!(said.contains("Keyring cancelled nothing"), "{said}");
    assert_eq!(state.certs.lock().unwrap()["pub-tls"].pending, Some(newer));
    let log = state.log.lock().unwrap().clone();
    let wrote = |l: &&String| l.contains("/pending") && !l.starts_with("GET");
    assert_eq!(log.iter().find(wrote), None, "{log:?}");
    // The page as it is now cancels the new one.
    let (_, seen) = w.page("/v/kv-test/certificates/pub-tls").await;
    assert_eq!(cancel(&w, &seen).await.status(), StatusCode::SEE_OTHER);
    assert_eq!(state.certs.lock().unwrap()["pub-tls"].pending, None);
}

/// Key Vault leaves a certificate that was never issued out of its list
/// unless asked for it. Without it here, nobody could find the request to
/// cancel, or see why the name is taken.
#[tokio::test]
async fn a_certificate_not_issued_yet_is_in_the_list() {
    let w = requested().await;
    w.kv.state.add_cert("off", true, "UEZY");
    {
        let mut certs = w.kv.state.certs.lock().unwrap();
        let v = &mut certs.get_mut("off").unwrap().versions[0];
        v.enabled = false;
        assert!(v.der.is_some());
    }
    let (_, html) = w.page("/v/kv-test/certificates").await;
    let row = |html: &str, name: &str| {
        let at = html.find(&format!("/certificates/{name}\">")).expect(name);
        html[at..].split("</tr>").next().unwrap().to_owned()
    };
    let pending = row(&html, "pub-tls");
    assert!(pending.contains("Not issued yet"), "{pending}");
    assert!(!pending.contains("Disabled"), "{pending}");
    assert!(row(&html, "off").contains("Disabled"));
    // Nobody disabled it.
    let (_, html) = w.page("/v/kv-test/certificates?show=disabled").await;
    assert!(!html.contains("/certificates/pub-tls\""), "{html}");
    assert!(html.contains("/certificates/off\""), "{html}");
    let (_, html) = w.page("/v/kv-test/certificates/pub-tls").await;
    assert!(html.contains("Not issued yet"), "{html}");
    // There is nothing to turn on, from here or from an older page, once the
    // request has ended too. One turned on elsewhere isn't issued for that.
    assert!(!html.contains(">Enable</button>"), "{html}");
    w.kv.state.add_cert("ended", true, "UEZY");
    let ended = |on: bool| {
        let mut certs = w.kv.state.certs.lock().unwrap();
        let v = &mut certs.get_mut("ended").unwrap().versions[0];
        (v.der, v.exp, v.enabled) = (None, None, on);
    };
    ended(false);
    let on = "/v/kv-test/certificates/ended/enabled";
    let res = w.post(on, &[("state", "on")]).await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let said = body_text(res).await;
    let why = "No certificate has been issued for ended";
    assert!(said.contains(why), "{said}");
    ended(true);
    let (_, html) = w.page("/v/kv-test/certificates/ended").await;
    assert!(html.contains("Not issued yet"), "{html}");
    // It has no expiry to look after.
    let (_, html) = w.page("/v/kv-test/expiry").await;
    assert!(!html.contains("pub-tls"), "{html}");
}

/// While a request is under way, a change to the certificate is told so, and
/// not that somebody else's change is going through.
#[tokio::test]
async fn a_change_during_a_request_says_what_it_waits_for() {
    let w = requested().await;
    let delete = "/v/kv-test/certificates/pub-tls/delete";
    let res = w.post(delete, &[("confirm_name", "pub-tls")]).await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let said = body_text(res).await;
    let why = "A certificate request with this name hasn&#39;t finished";
    assert!(said.contains(why), "{said}");
    assert!(
        said.contains("href=\"/v/kv-test/certificates/pub-tls\""),
        "{said}"
    );
    assert!(!said.contains("5 minutes"), "{said}");
    // So is a secret wanted under its name, and where to look.
    let new = [("name", "pub-tls"), ("value", "x")];
    let res = w.post("/v/kv-test/secrets/-/new", &new).await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let said = body_text(res).await;
    assert!(said.contains(why), "{said}");
    assert!(
        said.contains("href=\"/v/kv-test/certificates/pub-tls\""),
        "{said}"
    );
    // Ticked on the list, it is there to change, and says the same.
    let all = "/v/kv-test/certificates/-/bulk";
    let fields = [
        ("item", "pub-tls"),
        ("op", "tag_set"),
        ("tag_name", "a"),
        ("tag_value", "b"),
    ];
    let res = w.post(all, &fields).await;
    let review = body_text(res).await;
    assert!(
        !review.contains("no certificate with this name"),
        "{review}"
    );
    let set = |status: &str| {
        let mut certs = w.kv.state.certs.lock().unwrap();
        certs.get_mut("pub-tls").unwrap().pending.as_mut().unwrap()["status"] = status.into();
    };
    // It is off only because it isn't issued, which isn't a choice to make.
    for op in ["disable", "enable"] {
        let res = w.post(all, &[("item", "pub-tls"), ("op", op)]).await;
        let review = body_text(res).await;
        assert!(
            review.contains("No certificate has been issued"),
            "{op}: {review}"
        );
        assert!(!review.contains("Already disabled"), "{op}: {review}");
    }
    set("failed");
    let res = w.post(delete, &[("confirm_name", "pub-tls")]).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

/// Key Vault sends a request with the issuer "Unknown" to nobody. The page
/// doesn't leave people waiting for an issuer, or warn them of its bill.
#[tokio::test]
async fn a_request_to_be_signed_by_hand_says_so() {
    let w = requested().await;
    let set = |issuer: &str| {
        let mut certs = w.kv.state.certs.lock().unwrap();
        certs.get_mut("pub-tls").unwrap().pending.as_mut().unwrap()["issuer"]["name"] =
            issuer.into();
    };
    set("Unknown");
    let (_, html) = w.page("/v/kv-test/certificates/pub-tls").await;
    assert!(html.contains("Waiting to be signed"), "{html}");
    assert!(html.contains("merges the signed certificate"), "{html}");
    assert!(!html.contains("once the issuer signs it"), "{html}");
    // Over, it waits for nobody.
    let status = |s: &str| {
        let mut certs = w.kv.state.certs.lock().unwrap();
        certs.get_mut("pub-tls").unwrap().pending.as_mut().unwrap()["status"] = s.into();
    };
    status("cancelled");
    let (_, html) = w.page("/v/kv-test/certificates/pub-tls").await;
    assert!(!html.contains("merges the signed certificate"), "{html}");
    status("inProgress");
    let (_, html) = w.page("/v/kv-test/certificates/pub-tls").await;
    let res = cancel(&w, &html).await;
    let said = w.landed(res).await;
    assert!(
        said.contains("Cancelled the request for pub-tls."),
        "{said}"
    );
    assert!(!said.contains("The issuer may still"), "{said}");
}

#[tokio::test]
async fn pending_request_can_be_cancelled() {
    let w = support::world().await;
    w.kv.state
        .cert_extra
        .issuers
        .lock()
        .unwrap()
        .push("DigiCert-OV".into());
    w.post(
        "/v/kv-test/certificates/-/new",
        &create_fields("pub-tls", "DigiCert-OV"),
    )
    .await;
    let (_, html) = w.page("/v/kv-test/certificates/pub-tls").await;
    assert!(html.contains("action=\"/v/kv-test/certificates/pub-tls/pending/cancel\""));
    let id = support::hidden_value(&html, "request").unwrap();
    let res = cancel(&w, &html).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    // Key Vault is told which: another may take its place at any moment.
    let which = w.kv.state.cert_extra.cancels.lock().unwrap().clone();
    assert_eq!(which, vec![Some(id); 2]);
    let log = w.kv.state.log.lock().unwrap().clone();
    let patch = log
        .iter()
        .position(|l| l == "PATCH /kv-test/certificates/pub-tls/pending")
        .expect("cancellation requested");
    let delete = log
        .iter()
        .position(|l| l == "DELETE /kv-test/certificates/pub-tls/pending")
        .expect("operation deleted");
    assert!(patch < delete);
    assert!(
        w.kv.state.certs.lock().unwrap()["pub-tls"]
            .pending
            .is_none()
    );
    let (_, html) = w.page("/v/kv-test/certificates/pub-tls").await;
    assert!(!html.contains("Certificate request:"));
    // The name is free again: nothing was ever issued under it.
    let res = w
        .post(
            "/v/kv-test/certificates/-/new",
            &create_fields("pub-tls", "DigiCert-OV"),
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

/// Key Vault only takes a request to cancel for one still in progress. One
/// that failed can be cleared away, and one that was issued meanwhile, or
/// has gone, isn't said to be cancelled.
#[tokio::test]
async fn cancelling_a_request_that_has_ended_says_what_became_of_it() {
    for (became, status, says, cleared) in [
        (
            Some("inProgress"),
            303,
            "Cancelled the request for pub-tls",
            true,
        ),
        (Some("failed"), 303, "Removed the request for pub-tls", true),
        (
            Some("cancelled"),
            303,
            "Removed the request for pub-tls",
            true,
        ),
        (Some("completed"), 409, "Nothing to cancel", false),
        (None, 409, "Nothing to cancel", true),
    ] {
        let w = support::world().await;
        let extra = &w.kv.state.cert_extra;
        extra.issuers.lock().unwrap().push("DigiCert-OV".into());
        w.post(
            "/v/kv-test/certificates/-/new",
            &create_fields("pub-tls", "DigiCert-OV"),
        )
        .await;
        let (_, seen) = w.page("/v/kv-test/certificates/pub-tls").await;
        {
            let mut certs = w.kv.state.certs.lock().unwrap();
            let cert = certs.get_mut("pub-tls").unwrap();
            match became {
                Some(b) => cert.pending.as_mut().unwrap()["status"] = b.into(),
                None => cert.pending = None,
            }
        }
        if let Some(b) = became.filter(|b| *b != "completed") {
            let (_, html) = w.page("/v/kv-test/certificates/pub-tls").await;
            let ended = b != "inProgress";
            assert_eq!(html.contains(">Remove this request<"), ended, "{b}");
            assert_eq!(html.contains(">Cancel this request<"), !ended, "{b}");
        }
        let res = cancel(&w, &seen).await;
        assert_eq!(res.status().as_u16(), status, "{became:?}");
        let said = w.landed(res).await;
        assert!(said.contains(says), "{became:?}: {said}");
        // Key Vault can't take back what it asked the issuer for.
        assert_eq!(
            said.contains("The issuer may still issue it"),
            became == Some("inProgress"),
            "{became:?}"
        );
        assert_eq!(
            w.kv.state.certs.lock().unwrap()["pub-tls"]
                .pending
                .is_none(),
            cleared,
            "{became:?}"
        );
    }
}

/// Two calls make a cancel, and either can go wrong after the other.
#[tokio::test]
async fn a_cancel_that_goes_wrong_half_way_says_what_is_known() {
    use axum::http::Method;
    let pending = "/certificates/pub-tls/pending";
    let cancel = "/v/kv-test/certificates/pub-tls/pending/cancel";
    for (fails, status, says) in [
        // No telling which request is there: nothing was asked for.
        (
            vec![(Method::GET, 500, "InternalError")],
            502,
            "Azure had a problem",
        ),
        // Refused, though the request is still under way.
        (
            vec![(Method::PATCH, 400, "BadParameter")],
            502,
            "That didn&#39;t work",
        ),
        // Cancelled, and gone before it could be removed.
        (
            vec![(Method::DELETE, 404, "PendingCertificateNotFound")],
            303,
            "Cancelled the request for pub-tls",
        ),
        // Cancelled, and no answer to removing it.
        (
            vec![(Method::DELETE, 500, "InternalError")],
            502,
            "Keyring can&#39;t tell if that worked",
        ),
    ] {
        let w = support::world().await;
        w.kv.state.add_cert("pub-tls", true, "x");
        w.kv.state
            .certs
            .lock()
            .unwrap()
            .get_mut("pub-tls")
            .unwrap()
            .pending =
            Some(serde_json::json!({"status": "inProgress", "issuer": {"name": "DigiCert-OV"}}));
        *w.kv.state.fail_each.lock().unwrap() = fails
            .iter()
            .map(|(m, st, code)| (m.clone(), pending.to_owned(), *st, *code))
            .collect();
        let res = w.post(cancel, &[]).await;
        assert_eq!(res.status().as_u16(), status, "{fails:?}");
        let said = w.landed(res).await;
        assert!(said.contains(says), "{fails:?}: {said}");
        assert!(!said.contains("Nothing to cancel"), "{fails:?}: {said}");
    }
}

/// A request Keyring made holds the certificate until it ends. One that was
/// gone when Keyring came to remove it may have been replaced by another, so
/// the hold stays while a request is under way there.
#[tokio::test]
async fn a_cancelled_request_that_was_replaced_keeps_its_hold() {
    use axum::http::Method;
    for (gone, held) in [(false, false), (true, true)] {
        let w = support::world().await;
        let s = &w.kv.state;
        s.cert_extra
            .issuers
            .lock()
            .unwrap()
            .push("DigiCert-OV".into());
        w.post(
            "/v/kv-test/certificates/-/new",
            &create_fields("pub-tls", "DigiCert-OV"),
        )
        .await;
        if gone {
            s.fail_each.lock().unwrap().push((
                Method::DELETE,
                "/certificates/pub-tls/pending".into(),
                404,
                "PendingCertificateNotFound",
            ));
        }
        let (_, seen) = w.page("/v/kv-test/certificates/pub-tls").await;
        assert_eq!(cancel(&w, &seen).await.status(), StatusCode::SEE_OTHER);
        s.fail_each.lock().unwrap().clear();
        s.certs.lock().unwrap().get_mut("pub-tls").unwrap().pending =
            Some(serde_json::json!({"status": "inProgress", "issuer": {"name": "DigiCert-OV"}}));
        let res = w
            .post(
                "/v/kv-test/certificates/pub-tls/delete",
                &[("confirm_name", "pub-tls")],
            )
            .await;
        assert_eq!(res.status() == StatusCode::CONFLICT, held, "{gone}");
    }
}

#[tokio::test]
async fn existing_name_check_reads_both_key_vault_replies() {
    // Real Key Vault: 200 with an empty list for an unknown name.
    let w = support::world().await;
    let res = w
        .post(
            "/v/kv-test/certificates/-/new",
            &create_fields("fresh", "Self"),
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    // Some replies are 404. Both mean the name is free.
    let w = support::world().await;
    *w.kv.state.cert_extra.versions_404.lock().unwrap() = true;
    let res = w
        .post(
            "/v/kv-test/certificates/-/new",
            &create_fields("fresh", "Self"),
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn names_that_were_fixed_pages_can_be_created_and_opened() {
    let w = support::world().await;
    for name in ["new", "deleted", "upload"] {
        let res = w
            .post(
                "/v/kv-test/certificates/-/new",
                &create_fields(name, "Self"),
            )
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{name}");
        assert_eq!(location(&res), format!("/v/kv-test/certificates/{name}"));
        let (status, html) = w.page(&format!("/v/kv-test/certificates/{name}")).await;
        assert_eq!(status, StatusCode::OK, "{name}");
        assert!(
            html.contains(&format!("data-pin-name=\"{name}\">{name}</h1>")),
            "{name}"
        );
    }
}

#[tokio::test]
async fn key_vault_400_keeps_the_form_and_shows_its_reason() {
    let w = support::world().await;
    *w.kv.state.fail_path.lock().unwrap() = Some("/create".into());
    *w.kv.state.fail.lock().unwrap() = Some((400, "BadParameter"));
    let res = w
        .post(
            "/v/kv-test/certificates/-/new",
            &create_fields("web-tls", "Self"),
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(html.contains("Key Vault said:"));
    assert!(html.contains("mock Key Vault error with private detail"));
    assert!(html.contains("value=\"web-tls\""), "form kept");
    assert!(html.contains("value=\"app.example.com\""));
}

#[tokio::test]
async fn one_month_certificate_with_blank_renewal_is_accepted() {
    let w = support::world().await;
    let mut f = create_fields("short", "Self");
    f[3] = ("validity_months", "1");
    f[9] = ("renew_days", "");
    let res = w.post("/v/kv-test/certificates/-/new", &f).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let body = w.kv.state.creates.lock().unwrap()[0].body.clone();
    assert_eq!(
        body["policy"]["lifetime_actions"][0]["trigger"]["days_before_expiry"],
        27
    );
}

#[tokio::test]
async fn delete_form_needs_the_certificate_to_exist() {
    let w = support::world().await;
    let (status, html) = w.page("/v/kv-test/certificates/no-such-thing/delete").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!html.contains("to confirm"));
}

#[tokio::test]
async fn enable_and_disable() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", false, "x");
    let (_, html) = w.page("/v/kv-test/certificates/web-tls").await;
    // Disable goes through a confirmation page that posts here.
    assert!(html.contains("href=\"/v/kv-test/certificates/web-tls/disable\">Disable<"));
    let (_, html) = w.page("/v/kv-test/certificates/web-tls/disable").await;
    assert!(html.contains("action=\"/v/kv-test/certificates/web-tls/enabled\""));
    let res = w
        .post(
            "/v/kv-test/certificates/web-tls/enabled",
            &[("state", "off")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert!(!w.kv.state.certs.lock().unwrap()["web-tls"].versions[0].enabled);
    let (_, html) = w.page("/v/kv-test/certificates/web-tls").await;
    assert!(html.contains(">Enable<"));
    let res = w
        .post(
            "/v/kv-test/certificates/web-tls/enabled",
            &[("state", "on")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert!(w.kv.state.certs.lock().unwrap()["web-tls"].versions[0].enabled);
    let res = w
        .post(
            "/v/kv-test/certificates/web-tls/enabled",
            &[("state", "maybe")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

/// Put a lifetime action list and issuer on a certificate the mock holds.
fn set_policy(w: &support::World, name: &str, actions: serde_json::Value, issuer: &str) {
    let mut certs = w.kv.state.certs.lock().unwrap();
    let p = &mut certs.get_mut(name).unwrap().policy;
    p["lifetime_actions"] = actions;
    p["issuer"] = serde_json::json!({ "name": issuer });
}

fn auto_30() -> serde_json::Value {
    serde_json::json!([{"trigger": {"days_before_expiry": 30}, "action": {"action_type": "AutoRenew"}}])
}

fn policy_of(w: &support::World, name: &str) -> serde_json::Value {
    w.kv.state.certs.lock().unwrap()[name].policy.clone()
}

fn patches(w: &support::World) -> usize {
    w.kv.state.cert_extra.policy_patches.lock().unwrap().len()
}

#[tokio::test]
async fn renewal_form_is_prefilled_from_the_policy() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", false, "x");
    set_policy(&w, "web-tls", auto_30(), "Self");
    let (_, html) = w.page("/v/kv-test/certificates/web-tls").await;
    assert!(
        html.contains("href=\"/v/kv-test/certificates/web-tls/renewal\">Change<"),
        "{html}"
    );
    let (status, html) = w.page("/v/kv-test/certificates/web-tls/renewal").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("action=\"/v/kv-test/certificates/web-tls/renewal\""));
    assert!(
        html.contains("id=\"renew-auto\" name=\"renewal\" type=\"radio\" value=\"auto\" checked")
    );
    assert!(
        html.contains("name=\"renew_days\" type=\"number\" min=\"1\" max=\"324\" value=\"30\"")
    );
    assert!(
        !html.contains("can't show"),
        "no warning for a plain policy"
    );
    // A percentage trigger is shown with a warning that saving replaces it.
    set_policy(
        &w,
        "web-tls",
        serde_json::json!([{"trigger": {"lifetime_percentage": 80}, "action": {"action_type": "AutoRenew"}}]),
        "Self",
    );
    let (_, html) = w.page("/v/kv-test/certificates/web-tls/renewal").await;
    assert!(html.contains("80% of the certificate"), "{html}");
    assert!(html.contains("Saving replaces it"));
}

/// Somebody else changed it first: the form comes back as the setting is now,
/// with what was picked beside it.
#[tokio::test]
async fn an_outdated_renewal_keeps_what_was_picked() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", false, "x");
    set_policy(&w, "web-tls", auto_30(), "Self");
    let path = "/v/kv-test/certificates/web-tls/renewal";
    let (_, html) = w.page(path).await;
    let seen = support::hidden_value(&html, "seen").unwrap();
    let theirs = [("renewal", "email"), ("renew_days", "14")];
    let res = w.post_seen(path, &theirs).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let mine = [("seen", &*seen), ("renewal", "auto"), ("renew_days", "60")];
    let res = w.post(path, &mine).await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let html = body_text(res).await;
    assert!(
        html.contains("This setting changed since you opened it"),
        "{html}"
    );
    for (what, had) in [
        ("Near expiry", "Renew automatically"),
        ("Days before expiry", "60"),
    ] {
        let line = format!("<dt>{what}</dt><dd class=\"note\">{had}</dd>");
        assert!(html.contains(&line), "{what}: {html}");
    }
    assert!(html.contains("value=\"email\" checked"), "{html}");
    crate::accessibility::page_basics(&html, "an outdated renewal");
}

#[tokio::test]
async fn renewal_can_be_changed_to_email() {
    let mut w = support::world().await;
    w.kv.state.add_cert("web-tls", false, "x");
    set_policy(&w, "web-tls", auto_30(), "Self");
    let before = policy_of(&w, "web-tls");
    let res = w
        .post_seen(
            "/v/kv-test/certificates/web-tls/renewal",
            &[("renewal", "email"), ("renew_days", "14")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&res), "/v/kv-test/certificates/web-tls");
    let flash = support::flash_cookie(&res).unwrap();
    let after = policy_of(&w, "web-tls");
    assert_eq!(
        after["lifetime_actions"][0]["action"]["action_type"],
        "EmailContacts"
    );
    assert_eq!(
        after["lifetime_actions"][0]["trigger"]["days_before_expiry"],
        14
    );
    assert_eq!(after["lifetime_actions"].as_array().unwrap().len(), 1);
    // Only the lifetime actions were sent, and nothing else changed.
    let sent = w.kv.state.cert_extra.policy_patches.lock().unwrap()[0].clone();
    assert_eq!(sent.as_object().unwrap().len(), 1, "{sent}");
    let mut expected = before;
    expected["lifetime_actions"] = after["lifetime_actions"].clone();
    assert_eq!(after, expected);
    w.cookie = format!("{}; {flash}", w.cookie);
    let (_, html) = w.page("/v/kv-test/certificates/web-tls").await;
    assert!(
        html.contains("Saved what happens near expiry for web-tls."),
        "{html}"
    );
    assert!(
        html.contains("Emails the vault&#39;s contacts 14 days before it expires"),
        "{html}"
    );
}

#[tokio::test]
async fn renewal_cannot_be_turned_off_once_set() {
    // Key Vault answers 200 to an empty action list but keeps the old action
    // (real run, 13-11-2026), so Keyring refuses "Do nothing" itself.
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", false, "x");
    set_policy(&w, "web-tls", auto_30(), "Self");
    let (_, html) = w.page("/v/kv-test/certificates/web-tls/renewal").await;
    assert!(
        html.contains("id=\"renew-none\" name=\"renewal\" type=\"radio\" value=\"none\" disabled"),
        "{html}"
    );
    assert!(html.contains("won't remove an action once set"), "{html}");
    let res = w
        .post_seen(
            "/v/kv-test/certificates/web-tls/renewal",
            &[("renewal", "none"), ("renew_days", "")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(html.contains("id=\"renewal-error\""), "{html}");
    assert!(html.contains("won&#39;t remove the action"), "{html}");
    assert_eq!(patches(&w), 0, "nothing reached Key Vault");
    assert_eq!(policy_of(&w, "web-tls")["lifetime_actions"], auto_30());
}

#[tokio::test]
async fn renewal_with_no_action_stays_as_do_nothing() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", false, "x");
    set_policy(&w, "web-tls", serde_json::json!([]), "Self");
    let (_, html) = w.page("/v/kv-test/certificates/web-tls/renewal").await;
    assert!(
        html.contains("id=\"renew-none\" name=\"renewal\" type=\"radio\" value=\"none\" checked>"),
        "{html}"
    );
    let res = w
        .post_seen(
            "/v/kv-test/certificates/web-tls/renewal",
            &[("renewal", "none"), ("renew_days", "")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        policy_of(&w, "web-tls")["lifetime_actions"],
        serde_json::json!([])
    );
}

#[tokio::test]
async fn renewal_kept_by_key_vault_is_not_reported_as_saved() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", false, "x");
    set_policy(&w, "web-tls", auto_30(), "Self");
    *w.kv.state.cert_extra.keep_lifetime_actions.lock().unwrap() = true;
    let res = w
        .post_seen(
            "/v/kv-test/certificates/web-tls/renewal",
            &[("renewal", "email"), ("renew_days", "14")],
        )
        .await;
    // Key Vault answered 200 but kept the old action: no redirect, no
    // "Saved" message, and the form says nothing changed.
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(support::flash_cookie(&res).is_none());
    let html = String::from_utf8(
        http_body_util::BodyExt::collect(res.into_body())
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        html.contains("kept the old setting, so nothing changed"),
        "{html}"
    );
    assert_eq!(patches(&w), 1);
    assert_eq!(policy_of(&w, "web-tls")["lifetime_actions"], auto_30());
}

#[tokio::test]
async fn renewal_days_above_the_limit_are_refused_before_key_vault() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", false, "x");
    set_policy(&w, "web-tls", auto_30(), "Self");
    // The mock policy is valid for 12 months: 12 x 27 = 324.
    for days in ["325", "0", "-1", "abc"] {
        let res = w
            .post_seen(
                "/v/kv-test/certificates/web-tls/renewal",
                &[("renewal", "auto"), ("renew_days", days)],
            )
            .await;
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY, "{days}");
        let html = body_text(res).await;
        assert!(
            html.contains("Pick a number of days from 1 to 324"),
            "{days}"
        );
        assert!(html.contains("id=\"renew_days-error\""), "{days}");
    }
    assert_eq!(patches(&w), 0, "nothing reached Key Vault");
    assert_eq!(policy_of(&w, "web-tls")["lifetime_actions"], auto_30());
    let res = w
        .post_seen(
            "/v/kv-test/certificates/web-tls/renewal",
            &[("renewal", "auto"), ("renew_days", "324")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn imported_certificates_cannot_be_set_to_renew() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", false, "x");
    set_policy(&w, "web-tls", auto_30(), "Unknown");
    let (_, html) = w.page("/v/kv-test/certificates/web-tls/renewal").await;
    assert!(html.contains("signed outside Key Vault"), "{html}");
    assert!(
        html.contains("id=\"renew-auto\" name=\"renewal\" type=\"radio\" value=\"auto\" disabled")
    );
    assert!(
        html.contains("id=\"renew-email\" name=\"renewal\" type=\"radio\" value=\"email\" checked")
    );
    // The server refuses it too, whatever the form says.
    let res = w
        .post_seen(
            "/v/kv-test/certificates/web-tls/renewal",
            &[("renewal", "auto"), ("renew_days", "30")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(html.contains("id=\"renewal-error\""), "{html}");
    assert_eq!(patches(&w), 0);
    let res = w
        .post_seen(
            "/v/kv-test/certificates/web-tls/renewal",
            &[("renewal", "email"), ("renew_days", "30")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn renewal_needs_a_good_token_and_a_real_choice() {
    let mut w = support::world().await;
    w.kv.state.add_cert("web-tls", false, "x");
    set_policy(&w, "web-tls", auto_30(), "Self");
    w.csrf = "forged".into();
    let res = w
        .post_seen(
            "/v/kv-test/certificates/web-tls/renewal",
            &[("renewal", "none")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    w.csrf = String::new();
    let res = w
        .post_seen(
            "/v/kv-test/certificates/web-tls/renewal",
            &[("renewal", "none")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(patches(&w), 0);
    assert_eq!(policy_of(&w, "web-tls")["lifetime_actions"], auto_30());
    // With a good token, an unknown choice is a field error.
    let w2 = support::world().await;
    w2.kv.state.add_cert("web-tls", false, "x");
    let res = w2
        .post_seen(
            "/v/kv-test/certificates/web-tls/renewal",
            &[("renewal", "sometimes")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(patches(&w2), 0);
}

#[tokio::test]
async fn renewal_key_vault_400_shows_its_reason() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", false, "x");
    set_policy(&w, "web-tls", auto_30(), "Self");
    *w.kv.state.fail_path.lock().unwrap() = Some("/policy".into());
    *w.kv.state.fail_method.lock().unwrap() = Some(axum::http::Method::PATCH);
    *w.kv.state.fail.lock().unwrap() = Some((400, "BadParameter"));
    let res = w
        .post_seen(
            "/v/kv-test/certificates/web-tls/renewal",
            &[("renewal", "email"), ("renew_days", "14")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(html.contains("Key Vault said:"), "{html}");
    assert!(html.contains("mock Key Vault error with private detail"));
    assert!(
        html.contains("id=\"renew-email\" name=\"renewal\" type=\"radio\" value=\"email\" checked")
    );
    assert!(html.contains("value=\"14\""), "form kept");
    assert_eq!(policy_of(&w, "web-tls")["lifetime_actions"], auto_30());
}

#[tokio::test]
async fn renewal_for_a_missing_certificate_is_not_found() {
    let w = support::world().await;
    let (status, _) = w.page("/v/kv-test/certificates/nope/renewal").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let res = w
        .post_seen(
            "/v/kv-test/certificates/nope/renewal",
            &[("renewal", "none")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

/// One person's open form can't undo what someone else saved since.
#[tokio::test]
async fn a_renewal_setting_changed_since_the_form_opened_is_not_overwritten() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", true, "UEZY");
    let path = "/v/kv-test/certificates/web-tls/renewal";
    let (_, mine) = w.page(path).await;
    let seen = support::hidden_value(&mine, "seen").unwrap();
    let theirs = [("renewal", "email"), ("renew_days", "20")];
    assert_eq!(
        w.post_seen(path, &theirs).await.status(),
        StatusCode::SEE_OTHER
    );
    let patches = || w.kv.state.cert_extra.policy_patches.lock().unwrap().len();
    let before = patches();
    let stale = [
        ("seen", seen.as_str()),
        ("renewal", "auto"),
        ("renew_days", "30"),
    ];
    let res = w.post(path, &stale).await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    assert_eq!(patches(), before, "nothing sent");
}
