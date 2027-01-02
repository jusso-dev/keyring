//! Certificate list, detail and downloads.

use crate::support;

use axum::http::StatusCode;
use support::body_text;

const DAY: i64 = 86_400;

fn now() -> i64 {
    keyring::azure::secrets::now_ts()
}

#[tokio::test]
async fn list_shows_expiry_bands_and_thumbprints() {
    let w = support::world().await;
    let n = now();
    let der = support::pem_first_cert(support::TEST_CERT_PEM);
    let p = support::certs::default_policy(false, false);
    w.kv.state
        .add_cert_version("expired", der.clone(), p.clone(), |v| v.exp = Some(n - DAY));
    w.kv.state
        .add_cert_version("soon", der.clone(), p.clone(), |v| {
            v.exp = Some(n + 10 * DAY)
        });
    w.kv.state
        .add_cert_version("quarter", der.clone(), p.clone(), |v| {
            v.exp = Some(n + 60 * DAY)
        });
    w.kv.state
        .add_cert_version("fine", der.clone(), p.clone(), |v| {
            v.exp = Some(n + 300 * DAY)
        });
    w.kv.state.add_cert_version("off", der.clone(), p, |v| {
        v.enabled = false;
        v.tags.insert("env".into(), "prod".into());
    });
    let (status, html) = w.page("/v/kv-test/certificates").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("5 certificates"));
    // Each says what its own filter lists, below.
    assert!(
        html.contains(">1 expired<")
            && html.contains(">2 expired or expiring within 30 days<")
            && html.contains(">3 expired or expiring within 90 days<")
    );
    assert!(html.contains("badge-error\">Expired"));
    assert!(html.contains("Expires within 30 days"));
    assert!(html.contains("Expires within 90 days"));
    assert!(html.contains(">Disabled<"));
    assert!(html.contains("env=prod"));
    let thumb =
        keyring::azure::certs::thumbprint_hex(Some(&support::certs::thumb(der.as_ref().unwrap())));
    assert!(html.contains(&thumb));
    for (show, listed) in [
        ("", &["expired", "soon", "quarter", "fine", "off"][..]),
        ("expired", &["expired"]),
        ("30", &["expired", "soon"]),
        ("90", &["expired", "soon", "quarter"]),
        ("disabled", &["off"]),
    ] {
        let (_, html) = w
            .page(&format!("/v/kv-test/certificates?show={show}"))
            .await;
        for name in ["expired", "soon", "quarter", "fine", "off"] {
            let there = html.contains(&format!("/certificates/{name}\">"));
            assert_eq!(there, listed.contains(&name), "{name} with show={show}");
        }
    }
    let bearers = w.kv.state.bearers.lock().unwrap().clone();
    assert!(
        bearers
            .iter()
            .all(|b| b.starts_with("Bearer obo:https://vault.azure.net/.default"))
    );
}

#[tokio::test]
async fn empty_and_forbidden() {
    let w = support::world().await;
    let (_, html) = w.page("/v/kv-test/certificates").await;
    assert!(html.contains("This vault has no certificates yet"));
    *w.kv.state.fail.lock().unwrap() = Some((403, "Forbidden"));
    let (status, html) = w.page("/v/kv-test/certificates").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(html.contains("Key Vault Reader role on this vault"));
}

/// A count is only there with something of its own in it: one expired and
/// nothing on its way isn't also "1 expired or expiring within 30 days".
#[tokio::test]
async fn a_count_with_nothing_of_its_own_is_left_out() {
    let w = support::world().await;
    let der = support::pem_first_cert(support::TEST_CERT_PEM);
    for (name, days) in [("gone", -1), ("later", 300)] {
        let p = support::certs::default_policy(false, false);
        w.kv.state.add_cert_version(name, der.clone(), p, |v| {
            v.exp = Some(now() + days * DAY);
        });
    }
    let (_, html) = w.page("/v/kv-test/certificates").await;
    assert!(html.contains(">1 expired</a>"), "{html}");
    assert!(!html.contains("days</a>"), "{html}");
}

#[tokio::test]
async fn detail_shows_subject_policy_and_versions() {
    let w = support::world().await;
    let v1 = w.kv.state.add_cert("web-tls", false, "pfx");
    let v2 = w.kv.state.add_cert("web-tls", false, "pfx");
    let (status, html) = w.page("/v/kv-test/certificates/web-tls").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("CN=keyring.test"));
    assert!(html.contains("www.keyring.test"));
    assert!(html.contains("self-signed"));
    // The count beside the date is that date's, not Key Vault's own expiry
    // attribute's, which the mock sets elsewhere.
    let left = keyring::dates::relative_days(2_082_758_400, now());
    assert!(
        html.contains(&format!(
            "1 Jan 2036, 00:00 UTC <span class=\"muted\">({left})</span>"
        )),
        "{html}"
    );
    assert!(html.contains("Renews automatically at 80% of its lifetime"));
    assert!(html.contains("No, it stays in Key Vault"));
    assert!(html.contains(&v1[..8]) && html.contains(&v2[..8]));
    assert!(
        !html.contains("Download with private key"),
        "not exportable"
    );
    // Nothing read the backing secret.
    assert!(w.kv.state.value_reads().is_empty());
}

#[tokio::test]
async fn cer_downloads_der_and_pem() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", false, "pfx");
    let res = w.get("/v/kv-test/certificates/web-tls/cer").await;
    assert_eq!(res.status(), StatusCode::OK);
    let h = res.headers().clone();
    assert_eq!(h.get("content-type").unwrap(), "application/pkix-cert");
    assert_eq!(
        h.get("content-disposition").unwrap(),
        "attachment; filename=\"web-tls.cer\""
    );
    assert!(
        h.get("cache-control")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("no-store")
    );
    let bytes = http_body_util::BodyExt::collect(res.into_body())
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(
        Some(bytes.to_vec()),
        support::pem_first_cert(support::TEST_CERT_PEM)
    );

    let res = w
        .get("/v/kv-test/certificates/web-tls/cer?format=pem")
        .await;
    let pem = body_text(res).await;
    assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(!pem.contains("PRIVATE KEY"));
    assert!(w.kv.state.value_reads().is_empty());
}

#[tokio::test]
async fn pfx_only_when_exportable() {
    let w = support::world().await;
    w.kv.state.add_cert("locked", false, "c2VjcmV0");
    let (status, html) = w.page("/v/kv-test/certificates/locked/download-key").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(html.contains("can&#39;t be downloaded"));
    let res = w
        .post(
            "/v/kv-test/certificates/locked/download-key",
            &[("confirm_name", "locked")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(w.kv.state.value_reads().is_empty());
}

#[tokio::test]
async fn pfx_needs_warning_and_typed_name() {
    let w = support::world().await;
    // base64 of "PFXBYTES"
    w.kv.state.add_cert("web-tls", true, "UEZYQllURVM=");
    let (_, html) = w.page("/v/kv-test/certificates/web-tls").await;
    assert!(html.contains("Download with private key"));
    let (status, html) = w.page("/v/kv-test/certificates/web-tls/download-key").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("private key"));
    assert!(
        html.contains("<p class=\"notice notice-error\">Anyone with the file can pretend"),
        "the red one is what can go wrong: {html}"
    );
    assert!(
        w.kv.state.value_reads().is_empty(),
        "the warning page reads nothing"
    );

    let res = w
        .post(
            "/v/kv-test/certificates/web-tls/download-key",
            &[("confirm_name", "web")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body_text(res).await.contains("Nothing was downloaded"));
    assert!(w.kv.state.value_reads().is_empty());

    let res = w
        .post(
            "/v/kv-test/certificates/web-tls/download-key",
            &[("confirm_name", "web-tls")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let h = res.headers().clone();
    assert_eq!(h.get("content-type").unwrap(), "application/x-pkcs12");
    assert!(
        h.get("cache-control")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("no-store")
    );
    assert_eq!(
        h.get("content-disposition").unwrap(),
        "attachment; filename=\"web-tls.pfx\""
    );
    let bytes = http_body_util::BodyExt::collect(res.into_body())
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(&bytes[..], b"PFXBYTES");
}

#[tokio::test]
async fn pfx_forged_token_refused() {
    let mut w = support::world().await;
    w.kv.state.add_cert("web-tls", true, "UEZYQllURVM=");
    w.csrf = "forged".into();
    let res = w
        .post(
            "/v/kv-test/certificates/web-tls/download-key",
            &[("confirm_name", "web-tls")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(w.kv.state.value_reads().is_empty());
}

#[tokio::test]
async fn bad_names_and_versions() {
    let w = support::world().await;
    let (status, _) = w.page("/v/kv-test/certificates/bad_name").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    w.kv.state.add_cert("web-tls", false, "x");
    w.kv.state.put("db", "x");
    w.kv.state.log.lock().unwrap().clear();
    // What isn't a version never becomes part of an address in Key Vault.
    for bad in ["..%2F..", "..", "a%20b", "zz", "0123?api-version=1"] {
        for page in ["certificates/web-tls/cer", "secrets/db/rollback"] {
            let (status, _) = w.page(&format!("/v/kv-test/{page}?version={bad}")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{page} {bad}");
        }
        let decoded = bad.replace("%2F", "/").replace("%20", " ");
        let form = [("version", decoded.as_str())];
        let res = w.post("/v/kv-test/secrets/db/reveal", &form).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "reveal {bad}");
    }
    // The rollback page lists the versions, to find the one asked for.
    for line in w.kv.state.log.lock().unwrap().iter() {
        assert!(line.ends_with("/secrets/db/versions"), "{line}");
    }
    let (status, _) = w.page("/v/kv-test/certificates/nope").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn backing_secret_cannot_bypass_private_key_download() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", true, "UEZYQllURVM=");
    // Mark the backing secret as managed, as Key Vault does.
    w.kv.state
        .secrets
        .lock()
        .unwrap()
        .get_mut("web-tls")
        .unwrap()
        .managed = true;
    let (_, html) = w.page("/v/kv-test/secrets/web-tls").await;
    assert!(html.contains("belongs to the certificate"));
    assert!(
        !html.contains("action=\"/v/kv-test/secrets/web-tls/reveal\""),
        "no Show value button"
    );
    assert!(!html.contains("/v/kv-test/secrets/web-tls/delete"));
    for (path, fields) in [
        ("/v/kv-test/secrets/web-tls/reveal", vec![]),
        (
            "/v/kv-test/secrets/web-tls/value",
            vec![("value", "x"), ("enabled", "on")],
        ),
        ("/v/kv-test/secrets/web-tls/edit", vec![("enabled", "on")]),
        ("/v/kv-test/secrets/web-tls/enabled", vec![("state", "off")]),
        (
            "/v/kv-test/secrets/web-tls/delete",
            vec![("confirm_name", "web-tls")],
        ),
    ] {
        let res = w.post(path, &fields).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{path}");
        let html = body_text(res).await;
        assert!(html.contains("belongs to a certificate"), "{path}");
        // The button names where it goes, not "Try again".
        assert!(
            html.contains("href=\"/v/kv-test/certificates/web-tls\">Open the certificate</a>"),
            "{path}"
        );
    }
    let (_, html) = w.page("/v/kv-test/secrets/web-tls/versions").await;
    assert!(!html.contains("action=\"/v/kv-test/secrets/web-tls/reveal\""));
    assert!(
        w.kv.state.value_reads().is_empty(),
        "no value read through the secrets pages"
    );
}

#[tokio::test]
async fn detail_says_when_a_section_couldnt_load() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", false, "x");
    *w.kv.state.fail_path.lock().unwrap() = Some("/versions".into());
    *w.kv.state.fail.lock().unwrap() = Some((500, "InternalError"));
    let (status, html) = w.page("/v/kv-test/certificates/web-tls").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("Couldn&#39;t load this certificate&#39;s versions just now"),
        "{html}"
    );
    assert!(!html.contains("No versions listed"));
    *w.kv.state.fail_path.lock().unwrap() = Some("/pending".into());
    let (_, html) = w.page("/v/kv-test/certificates/web-tls").await;
    assert!(html.contains("Couldn&#39;t load whether a request is pending just now"));
}

#[tokio::test]
async fn status_cell_is_never_empty() {
    let w = support::world().await;
    w.kv.state.add_cert_version(
        "no-expiry",
        support::pem_first_cert(support::TEST_CERT_PEM),
        support::certs::default_policy(false, false),
        |v| v.exp = None,
    );
    let (_, html) = w.page("/v/kv-test/certificates").await;
    let row = html.split(">no-expiry<").nth(1).unwrap();
    let cell = row
        .split("<td class=\"cell-wrap\">")
        .nth(1)
        .unwrap()
        .split("</td>")
        .next()
        .unwrap();
    assert!(cell.contains("Active"), "{cell}");
}

#[tokio::test]
async fn private_key_download_checks_the_token_before_key_vault() {
    let mut w = support::world().await;
    w.csrf = "forged".into();
    // A name that doesn't exist: still a 403, and Key Vault isn't asked.
    let res = w
        .post(
            "/v/kv-test/certificates/no-such-cert/download-key",
            &[("confirm_name", "no-such-cert")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(w.kv.state.log.lock().unwrap().is_empty());
}

/// A PEM certificate comes down as the PEM Key Vault holds, key and all.
#[tokio::test]
async fn a_pem_certificate_downloads_as_pem() {
    let w = support::world().await;
    let pem = "-----BEGIN PRIVATE KEY-----\nS0VZ\n-----END PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\nQ0VSVA==\n-----END CERTIFICATE-----\n";
    w.kv.state.add_cert("web-tls", true, pem);
    {
        let mut certs = w.kv.state.certs.lock().unwrap();
        certs.get_mut("web-tls").unwrap().policy["secret_props"]["contentType"] =
            "application/x-pem-file".into();
        let mut secrets = w.kv.state.secrets.lock().unwrap();
        for v in &mut secrets.get_mut("web-tls").unwrap().versions {
            v.content_type = Some("application/x-pem-file".into());
        }
    }
    let (_, html) = w.page("/v/kv-test/certificates/web-tls").await;
    assert!(html.contains("<dt>Stored as</dt><dd>PEM</dd>"), "{html}");
    let path = "/v/kv-test/certificates/web-tls/download-key";
    let (_, html) = w.page(path).await;
    assert!(html.contains("a PEM file"));
    // The page still says which file after a mistyped name.
    let res = w.post(path, &[("confirm_name", "web")]).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(html.contains("a PEM file") && !html.contains("a .pfx file"));
    let res = w.post(path, &[("confirm_name", "web-tls")]).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "application/x-pem-file");
    assert_eq!(
        res.headers()["content-disposition"],
        "attachment; filename=\"web-tls.pem\""
    );
    assert_eq!(body_text(res).await, pem);
}

/// The policy allows the key to leave now, and didn't when this version was
/// made. Its file has no key, and a file without one isn't a private key
/// download, whatever its name.
#[tokio::test]
async fn a_version_made_before_the_key_could_leave_has_no_key_to_give() {
    use base64::Engine;
    let pfx = base64::engine::general_purpose::STANDARD
        .encode(include_bytes!("../fixtures/test-nokey.pfx"));
    let pem = include_str!("../fixtures/test-cert.pem");
    for (value, content_type) in [
        (pfx.as_str(), "application/x-pkcs12"),
        (pem, "application/x-pem-file"),
    ] {
        let w = support::world().await;
        w.kv.state.add_cert("web-tls", true, value);
        for v in &mut w
            .kv
            .state
            .secrets
            .lock()
            .unwrap()
            .get_mut("web-tls")
            .unwrap()
            .versions
        {
            v.content_type = Some(content_type.into());
        }
        let res = w
            .post(
                "/v/kv-test/certificates/web-tls/download-key",
                &[("confirm_name", "web-tls")],
            )
            .await;
        assert_eq!(res.status(), StatusCode::CONFLICT, "{content_type}");
        let html = body_text(res).await;
        assert!(html.contains("no private key in this version"), "{html}");
    }
}

/// Key Vault's stored file isn't base64: said, not sent on as a file.
#[tokio::test]
async fn an_unreadable_pfx_is_an_error_page() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", true, "not base64!");
    let res = w
        .post(
            "/v/kv-test/certificates/web-tls/download-key",
            &[("confirm_name", "web-tls")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
    let html = body_text(res).await;
    assert!(html.contains("unreadable file"), "{html}");
    assert!(!html.contains("not base64!"), "never the value");
}

/// Until it is issued there is nothing to download, and Key Vault won't read
/// the private key of a disabled one.
#[tokio::test]
async fn downloads_are_offered_when_there_is_something_to_download() {
    let w = support::world().await;
    let s = &w.kv.state;
    s.cert_extra
        .issuers
        .lock()
        .unwrap()
        .push("DigiCert-OV".into());
    w.post(
        "/v/kv-test/certificates/-/new",
        &[
            ("name", "waiting"),
            ("common_name", "waiting.example.com"),
            ("validity_months", "12"),
            ("issuer", "DigiCert-OV"),
            ("key", "RSA-2048"),
            ("exportable", "on"),
            ("format", "pfx"),
            ("renewal", "auto"),
            ("renew_days", "30"),
        ],
    )
    .await;
    s.add_cert("web-tls", true, "UEZY");
    let (status, html) = w.page("/v/kv-test/certificates/waiting").await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(!html.contains("/certificates/waiting/cer"), "{html}");
    assert!(!html.contains("/download-key"), "{html}");
    let (_, html) = w.page("/v/kv-test/certificates/web-tls").await;
    assert!(html.contains("/certificates/web-tls/cer\""));
    assert!(html.contains("/download-key"));
}

/// "Renews automatically 30 days before it expires" reads as all being well.
/// With fewer days left than that, it didn't, and the page says so.
#[tokio::test]
async fn a_certificate_that_should_have_renewed_says_that_it_hasnt() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", true, "UEZY");
    let day = 86_400;
    for (left, missed) in [(60, false), (11, true)] {
        let ends = support::now_unix() + left * day;
        {
            let mut certs = w.kv.state.certs.lock().unwrap();
            let c = certs.get_mut("web-tls").unwrap();
            c.policy["lifetime_actions"] = serde_json::json!([{
                "trigger": {"days_before_expiry": 30},
                "action": {"action_type": "AutoRenew"},
            }]);
            c.versions[0].exp = Some(ends);
        }
        let (_, html) = w.page("/v/kv-test/certificates/web-tls").await;
        assert!(html.contains("Renews automatically 30 days before it expires"));
        let due = keyring::dates::format_date(ends - 30 * day);
        let says = format!("That was {due}, and this version is still the current one.");
        assert_eq!(html.contains(&says), missed, "{left}: {html}");
    }
}

#[tokio::test]
async fn unissued_exportable_certificate_download_key_returns_409_not_403() {
    let w = support::world().await;
    let s = &w.kv.state;
    s.cert_extra
        .issuers
        .lock()
        .unwrap()
        .push("DigiCert-OV".into());
    w.post(
        "/v/kv-test/certificates/-/new",
        &[
            ("name", "waiting"),
            ("common_name", "waiting.example.com"),
            ("validity_months", "12"),
            ("issuer", "DigiCert-OV"),
            ("key", "RSA-2048"),
            ("exportable", "on"),
            ("format", "pfx"),
            ("renewal", "auto"),
            ("renew_days", "30"),
        ],
    )
    .await;
    let res = w.get("/v/kv-test/certificates/waiting/download-key").await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let html = body_text(res).await;
    assert!(html.contains("No certificate yet"), "{html}");
    assert!(
        !html.contains("This certificate&#39;s private key can&#39;t be downloaded"),
        "{html}"
    );

    // Certificate Edit details help includes reveal limit in the 15-tag count.
    s.add_cert("web-tls", true, "UEZY");
    let (status, edit_html) = w.page("/v/kv-test/certificates/web-tls/details").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        edit_html
            .contains("Up to 15 in all, with the description, owner, notify and reveal limit."),
        "{edit_html}"
    );
}
