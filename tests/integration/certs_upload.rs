//! Certificate upload: check, preview, import.

use crate::support;

use axum::http::StatusCode;
use base64::Engine;
use support::{Part, body_text, hidden_value, location};

const PLAIN: &[u8] = include_bytes!("../fixtures/test-plain.pfx");
const NO_KEY: &[u8] = include_bytes!("../fixtures/test-nokey.pfx");
const ENCRYPTED: &[u8] = include_bytes!("../fixtures/test-encrypted.pfx");
const BUNDLE: &str = include_str!("../fixtures/test-bundle.pem");
const CERT: &str = include_str!("../fixtures/test-cert.pem");

async fn preview(
    w: &support::World,
    file: &[u8],
    file_name: &str,
    extra: &[Part<'_>],
) -> (StatusCode, String) {
    let mut parts = vec![
        Part::File("file", file_name, file),
        Part::Text("name", "web-tls"),
        Part::Text("enabled", "on"),
        Part::Text("exportable", "on"),
    ];
    for p in extra {
        parts.push(match p {
            Part::Text(a, b) => Part::Text(a, b),
            Part::File(a, b, c) => Part::File(a, b, c),
        });
    }
    let res = w
        .post_multipart("/v/kv-test/certificates/-/upload", &parts)
        .await;
    let status = res.status();
    (status, body_text(res).await)
}

/// The preview says when a certificate can't be used now, whichever end of
/// its dates that is.
#[tokio::test]
async fn the_preview_says_when_a_certificate_isnt_valid_now() {
    const DAY: i64 = 86_400;
    let now = support::now_unix();
    let expired = "This certificate has already expired.";
    let early = "This certificate isn't valid yet.";
    for (from, to, says) in [
        (now - 20 * DAY, now - DAY, Some(expired)),
        (now + 9 * DAY, now + 90 * DAY, Some(early)),
        (now - DAY, now + 90 * DAY, None),
    ] {
        let der = support::dated_cert(BUNDLE, from, to).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let key = &BUNDLE[BUNDLE.find("-----BEGIN PRIVATE KEY").unwrap()..];
        let pem = format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n{key}");
        let w = support::world().await;
        let (status, html) = preview(&w, pem.as_bytes(), "web.pem", &[]).await;
        assert_eq!(status, StatusCode::OK, "{html}");
        assert!(html.contains("CN=keyring.test"), "{html}");
        for notice in [expired, early] {
            assert_eq!(html.contains(notice), says == Some(notice), "{html}");
        }
        let starts = format!("before {} may", keyring::dates::format_datetime(from));
        assert_eq!(html.contains(&starts), says == Some(early), "{html}");
    }
}

#[tokio::test]
async fn pfx_with_password_previews_then_imports() {
    let w = support::world().await;
    let (status, html) = preview(
        &w,
        PLAIN,
        "web.pfx",
        &[
            Part::Text("password", "test-password"),
            Part::Text("tag-name-1", "env"),
            Part::Text("tag-value-1", "prod"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(
        html.contains("CN=keyring.test"),
        "subject shown before confirming"
    );
    assert!(html.contains("<dt>Expires</dt>"));
    assert!(html.contains("Nothing has been saved yet"));
    assert!(w.kv.state.imports.lock().unwrap().is_empty());
    // The file and password never come back to the browser.
    assert!(!html.contains("test-password"));
    assert!(!html.contains(&base64::engine::general_purpose::STANDARD.encode(PLAIN)[..40]));

    let id = hidden_value(&html, "upload_id").unwrap();
    let res = w
        .post(
            "/v/kv-test/certificates/-/upload/confirm",
            &[("upload_id", &id)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&res), "/v/kv-test/certificates/web-tls");
    let imports = w.kv.state.imports.lock().unwrap().clone();
    assert_eq!(imports.len(), 1);
    let body = &imports[0].body;
    assert_eq!(body["pwd"], "test-password");
    assert_eq!(
        body["value"],
        base64::engine::general_purpose::STANDARD.encode(PLAIN)
    );
    assert_eq!(
        body["policy"]["secret_props"]["contentType"],
        "application/x-pkcs12"
    );
    assert_eq!(body["policy"]["key_props"]["exportable"], true);
    assert_eq!(body["tags"]["env"], "prod");
    // The same upload can't be imported twice.
    let res = w
        .post(
            "/v/kv-test/certificates/-/upload/confirm",
            &[("upload_id", &id)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    assert_eq!(w.kv.state.imports.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn pfx_without_readable_certs_still_imports() {
    let w = support::world().await;
    let (status, html) = preview(
        &w,
        ENCRYPTED,
        "web.p12",
        &[Part::Text("password", "test-password")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("protected by its password"));
    let id = hidden_value(&html, "upload_id").unwrap();
    let res = w
        .post(
            "/v/kv-test/certificates/-/upload/confirm",
            &[("upload_id", &id)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

/// The button pressed twice: the second time isn't told to upload the file
/// again, which would add another version.
#[tokio::test]
async fn an_upload_confirmed_twice_says_it_was_sent() {
    let w = support::world().await;
    let (_, html) = preview(&w, PLAIN, "web.pfx", &[]).await;
    let id = hidden_value(&html, "upload_id").unwrap();
    let confirm = "/v/kv-test/certificates/-/upload/confirm";
    let res = w.post(confirm, &[("upload_id", &id)]).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let res = w.post(confirm, &[("upload_id", &id)]).await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let html = body_text(res).await;
    assert!(html.contains("This form was sent already"), "{html}");
    assert!(html.contains("href=\"/v/kv-test/certificates\""), "{html}");
    assert_eq!(w.kv.state.imports.lock().unwrap().len(), 1);
    // One that Keyring never held, or holds no longer, has to come again.
    let res = w.post(confirm, &[("upload_id", "another")]).await;
    assert_eq!(res.status(), StatusCode::GONE);
}

#[tokio::test]
async fn pfx_without_password_omits_it() {
    let w = support::world().await;
    let (_, html) = preview(&w, PLAIN, "web.pfx", &[]).await;
    let id = hidden_value(&html, "upload_id").unwrap();
    w.post(
        "/v/kv-test/certificates/-/upload/confirm",
        &[("upload_id", &id)],
    )
    .await;
    let body = w.kv.state.imports.lock().unwrap()[0].body.clone();
    assert!(body.get("pwd").is_none());
}

#[tokio::test]
async fn pem_with_cert_and_key_imports() {
    imports_as_the_bundle(BUNDLE).await;
}

/// A PEM upload drops any autofilled password and strips damaged certificate
/// blocks so Key Vault receives only validated PEM blocks.
#[tokio::test]
async fn pem_drops_autofilled_password_and_strips_damaged_cert_blocks() {
    let w = support::world().await;
    let damaged = format!(
        "-----BEGIN CERTIFICATE-----\nnot-valid-base64!\n-----END CERTIFICATE-----\n{BUNDLE}"
    );
    let (status, html) = preview(
        &w,
        damaged.as_bytes(),
        "web.pem",
        &[Part::Text("password", "autofilled-password")],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{html}");
    let id = hidden_value(&html, "upload_id").unwrap();
    let res = w
        .post(
            "/v/kv-test/certificates/-/upload/confirm",
            &[("upload_id", &id)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let body = w.kv.state.imports.lock().unwrap()[0].body.clone();
    assert!(body.get("pwd").is_none(), "PEM upload must not send pwd");
    assert_eq!(body["value"], BUNDLE);
}

/// Key Vault refuses Windows line ends, and the lines OpenSSL writes above
/// each block, so neither is sent.
#[tokio::test]
async fn a_pem_from_windows_or_openssl_imports() {
    let from_openssl = format!("Bag Attributes\n    localKeyID: 01 00 00 00\n{BUNDLE}\n");
    imports_as_the_bundle(&from_openssl).await;
    imports_as_the_bundle(&from_openssl.replace('\n', "\r\n")).await;
}

async fn imports_as_the_bundle(pem: &str) {
    let w = support::world().await;
    let (status, html) = preview(&w, pem.as_bytes(), "web.pem", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("CN=keyring.test"));
    assert!(!html.contains("PRIVATE KEY"));
    let id = hidden_value(&html, "upload_id").unwrap();
    let res = w
        .post(
            "/v/kv-test/certificates/-/upload/confirm",
            &[("upload_id", &id)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let body = w.kv.state.imports.lock().unwrap()[0].body.clone();
    assert_eq!(
        body["policy"]["secret_props"]["contentType"],
        "application/x-pem-file"
    );
    assert_eq!(body["value"], BUNDLE);
    // It shows up in the list.
    let (_, html) = w.page("/v/kv-test/certificates").await;
    assert!(html.contains(">web-tls<"));
}

#[tokio::test]
async fn bad_files_get_plain_errors() {
    let w = support::world().await;
    for (bytes, file_name, expect) in [
        (CERT.as_bytes(), "only.pem", "no private key"),
        (
            b"just some text".as_slice(),
            "x.pfx",
            "can&#39;t read this file",
        ),
        (NO_KEY, "public.pfx", "has no private key in it"),
        (b"".as_slice(), "empty.pfx", "That file is empty"),
        // What a browser sends when no file was picked.
        (b"".as_slice(), "", "Choose a file"),
    ] {
        let (status, html) = preview(&w, bytes, file_name, &[]).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{file_name}");
        assert!(html.contains(expect), "{file_name}: {expect}");
    }
    let big = vec![0u8; 300 * 1024];
    let (status, html) = preview(&w, &big, "big.pfx", &[]).await;
    assert!(
        status == StatusCode::UNPROCESSABLE_ENTITY || status == StatusCode::PAYLOAD_TOO_LARGE,
        "{status}"
    );
    if status == StatusCode::UNPROCESSABLE_ENTITY {
        assert!(html.contains("KB"));
    }
    assert!(w.kv.state.imports.lock().unwrap().is_empty());
}

/// Which of two files was meant can't be told, so neither is kept.
#[tokio::test]
async fn a_second_file_is_refused() {
    let w = support::world().await;
    let second = [Part::File("file", "b.pfx", PLAIN)];
    let (status, html) = preview(&w, PLAIN, "a.pfx", &second).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        html.contains("The upload didn&#39;t come through"),
        "{html}"
    );
    assert!(hidden_value(&html, "upload_id").is_none(), "nothing kept");
}

#[tokio::test]
async fn bad_name_keeps_other_fields_not_the_password() {
    let w = support::world().await;
    let res = w
        .post_multipart(
            "/v/kv-test/certificates/-/upload",
            &[
                Part::File("file", "web.pfx", PLAIN),
                Part::Text("name", "web tls"),
                Part::Text("password", "test-password"),
                Part::Text("tag-name-1", "team"),
                Part::Text("tag-value-1", "web"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(html.contains("spaces"));
    assert!(html.contains("name=\"tag-name-1\" type=\"text\" value=\"team\""));
    assert!(html.contains("name=\"tag-value-1\" type=\"text\" value=\"web\""));
    assert!(!html.contains("test-password"));
}

#[tokio::test]
async fn wrong_password_is_explained() {
    let w = support::world().await;
    *w.kv.state.cert_extra.pfx_password.lock().unwrap() = Some("test-password".into());
    let (_, html) = preview(
        &w,
        PLAIN,
        "web.pfx",
        &[Part::Text("password", "N0t-The-Passw0rd")],
    )
    .await;
    let id = hidden_value(&html, "upload_id").unwrap();
    // The mock answers a wrong PFX password with Key Vault's 400.
    let res = w
        .post(
            "/v/kv-test/certificates/-/upload/confirm",
            &[("upload_id", &id)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(html.contains("The password is probably wrong"));
    // The form comes back with its values, and Key Vault's reason.
    assert!(html.contains("value=\"web-tls\""));
    assert!(html.contains("Key Vault said:"));
    assert!(html.contains("can not be read"));
    assert!(
        !html.contains("N0t-The-Passw0rd"),
        "the password is not echoed"
    );
    assert!(w.kv.state.imports.lock().unwrap().is_empty());
}

#[tokio::test]
async fn upload_needs_the_form_token() {
    let mut w = support::world().await;
    w.csrf = "forged".into();
    let (status, _) = preview(&w, PLAIN, "web.pfx", &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let res = w
        .post(
            "/v/kv-test/certificates/-/upload/confirm",
            &[("upload_id", "x")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn unknown_upload_id_is_refused() {
    let w = support::world().await;
    let (_, html) = preview(&w, PLAIN, "web.pfx", &[]).await;
    let _real = hidden_value(&html, "upload_id").unwrap();
    let res = w
        .post(
            "/v/kv-test/certificates/-/upload/confirm",
            &[("upload_id", "guessed")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::GONE);
    assert!(w.kv.state.imports.lock().unwrap().is_empty());
}

const CHAIN: &str = include_str!("../fixtures/test-chain.pem");

#[tokio::test]
async fn oversized_file_says_so_and_keeps_the_form() {
    let w = support::world().await;
    // Just over the file limit but under the body limit: the rest of the
    // fields after the file are still read.
    let big = vec![0u8; 260 * 1024];
    let (status, html) = preview(
        &w,
        &big,
        "big.pfx",
        &[
            Part::Text("tag-name-1", "team"),
            Part::Text("tag-value-1", "web"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{html}");
    assert!(html.contains("id=\"file-error\""), "{html}");
    assert!(html.contains("That file is over 256 KB"));
    assert!(html.contains("value=\"web-tls\""));
    assert!(
        html.contains("name=\"tag-value-1\" type=\"text\" value=\"web\""),
        "fields after the file are kept"
    );
    assert!(html.contains("id=\"enabled\" name=\"enabled\" type=\"checkbox\" checked"));

    // Over the whole request limit: the body is cut off, but the size
    // message still shows and the tick boxes are as the form first opened.
    let huge = vec![0u8; 300 * 1024];
    let (status, html) = preview(&w, &huge, "huge.pfx", &[]).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains("id=\"file-error\""));
    assert!(html.contains("That file is over 256 KB"));
    assert!(html.contains("id=\"enabled\" name=\"enabled\" type=\"checkbox\" checked"));
    assert!(html.contains("id=\"exportable\" name=\"exportable\" type=\"checkbox\" checked"));
    assert!(w.kv.state.imports.lock().unwrap().is_empty());
}

#[tokio::test]
async fn oversized_upload_with_a_forged_token_reaches_nothing() {
    let mut w = support::world().await;
    w.csrf = "forged".into();
    // Under the body limit the token arrives and is refused.
    let big = vec![0u8; 260 * 1024];
    let (status, _) = preview(&w, &big, "big.pfx", &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Over it the body may stop before the token; the size message shows,
    // and Key Vault isn't asked anything.
    let huge = vec![0u8; 300 * 1024];
    let (status, html) = preview(&w, &huge, "huge.pfx", &[]).await;
    assert_ne!(status, StatusCode::OK);
    assert!(!html.contains("upload_id"));
    assert!(w.kv.state.log.lock().unwrap().is_empty());
}

/// A certificate needs a secret and a key of its own name, so it can't take
/// the name of one that is there, or that is deleted and still kept.
#[tokio::test]
async fn a_name_a_plain_secret_or_key_has_isnt_free_for_a_certificate() {
    let w = support::world().await;
    let kv = &w.kv.state;
    kv.put("a-secret", "v");
    kv.put("old-secret", "v");
    kv.soft_delete("old-secret");
    kv.add_key_with("a-key", "RSA", |_| {});
    for name in ["a-secret", "old-secret", "a-key"] {
        let why = "one of those may have it already";
        let (status, html) = preview(&w, PLAIN, "web.pfx", &[Part::Text("name", name)]).await;
        assert_eq!(status, StatusCode::OK, "{name}");
        let id = hidden_value(&html, "upload_id").unwrap();
        let confirm = "/v/kv-test/certificates/-/upload/confirm";
        let res = w.post(confirm, &[("upload_id", &id)]).await;
        assert_eq!(res.status(), StatusCode::CONFLICT, "{name}");
        let html = support::body_text(res).await;
        assert!(html.contains("Nothing was uploaded"), "{name}");
        assert!(html.contains(why), "{name}");

        let fields = [
            ("name", name),
            ("common_name", "app.example.com"),
            ("validity_months", "12"),
            ("issuer", "Self"),
            ("key", "RSA-2048"),
            ("format", "pfx"),
            ("renewal", "auto"),
            ("renew_days", "30"),
        ];
        let res = w.post("/v/kv-test/certificates/-/new", &fields).await;
        assert_ne!(res.status(), StatusCode::SEE_OTHER, "{name}");
        assert!(support::body_text(res).await.contains(why), "{name}");
    }
    assert!(kv.certs.lock().unwrap().is_empty());
}

#[tokio::test]
async fn uploading_onto_an_existing_name_says_so() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", true, "x");
    let (status, html) = preview(&w, PLAIN, "web.pfx", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("There's already a certificate called web-tls"),
        "{html}"
    );
    assert!(html.contains("Current thumbprint"));
    assert!(html.contains("Upload as a new version"));
    assert!(html.contains("specific version"));
    // A free name gets the usual button.
    let (_, html) = preview(&w, PLAIN, "web.pfx", &[Part::Text("name", "other-tls")]).await;
    assert!(!html.contains("already a certificate"));
    let id = hidden_value(&html, "upload_id").unwrap();
    w.post(
        "/v/kv-test/certificates/-/upload/confirm",
        &[("upload_id", &id)],
    )
    .await;
}

#[tokio::test]
async fn pem_keys_key_vault_refuses_are_caught_at_preview() {
    let w = support::world().await;
    let pkcs1 =
        format!("{CERT}-----BEGIN RSA PRIVATE KEY-----\nAA==\n-----END RSA PRIVATE KEY-----\n");
    let (status, html) = preview(&w, pkcs1.as_bytes(), "web.pem", &[]).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains("openssl pkcs8 -topk8 -nocrypt"), "{html}");
    let sec1 =
        format!("{CERT}-----BEGIN EC PRIVATE KEY-----\nAA==\n-----END EC PRIVATE KEY-----\n");
    let (status, html) = preview(&w, sec1.as_bytes(), "web.pem", &[]).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains("PKCS #8"));
    assert!(w.kv.state.imports.lock().unwrap().is_empty());
}

#[tokio::test]
async fn pem_refused_by_key_vault_gets_pem_advice() {
    let w = support::world().await;
    let (_, html) = preview(&w, BUNDLE.as_bytes(), "web.pem", &[]).await;
    let id = hidden_value(&html, "upload_id").unwrap();
    *w.kv.state.fail_path.lock().unwrap() = Some("/import".into());
    *w.kv.state.fail.lock().unwrap() = Some((400, "BadParameter"));
    let res = w
        .post(
            "/v/kv-test/certificates/-/upload/confirm",
            &[("upload_id", &id)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(html.contains("unencrypted PKCS #8"), "{html}");
    assert!(!html.contains("password is probably wrong"));
    assert!(html.contains("Key Vault said:"));
}

#[tokio::test]
async fn the_mock_refuses_a_pkcs1_pem_import_like_key_vault() {
    // Straight to the mock over plain HTTP: Key Vault answers 400 for a
    // PKCS #1 key in a PEM import.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let w = support::world().await;
    let body = serde_json::json!({
        "value": format!("{CERT}-----BEGIN RSA PRIVATE KEY-----\nAA==\n-----END RSA PRIVATE KEY-----\n"),
        "policy": {"secret_props": {"contentType": "application/x-pem-file"}}
    })
    .to_string();
    let addr = w.kv.url().trim_start_matches("http://").to_owned();
    let mut conn = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let req = format!(
        "POST /kv-test/certificates/x/import?api-version=7.5 HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    conn.write_all(req.as_bytes()).await.unwrap();
    let mut reply = String::new();
    conn.read_to_string(&mut reply).await.unwrap();
    assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
    assert!(w.kv.state.imports.lock().unwrap().is_empty());
}

#[tokio::test]
async fn opening_the_form_or_starting_again_forgets_the_file() {
    let w = support::world().await;
    let (_, html) = preview(&w, PLAIN, "web.pfx", &[]).await;
    let id = hidden_value(&html, "upload_id").unwrap();
    assert!(html.contains("action=\"/v/kv-test/certificates/-/upload/cancel\""));
    let (status, _) = w.page("/v/kv-test/certificates/-/upload").await;
    assert_eq!(status, StatusCode::OK);
    let res = w
        .post(
            "/v/kv-test/certificates/-/upload/confirm",
            &[("upload_id", &id)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::GONE, "GET dropped the file");
    let gone = body_text(res).await;
    assert!(gone.contains("another tab"), "{gone}");
    assert!(
        gone.contains("signing out, or restarting Keyring clears the previous file without changing Azure Key Vault"),
        "{gone}"
    );

    let (_, html) = preview(&w, PLAIN, "web.pfx", &[]).await;
    let id = hidden_value(&html, "upload_id").unwrap();
    let res = w.post("/v/kv-test/certificates/-/upload/cancel", &[]).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&res), "/v/kv-test/certificates/-/upload");
    let res = w
        .post(
            "/v/kv-test/certificates/-/upload/confirm",
            &[("upload_id", &id)],
        )
        .await;
    assert_eq!(
        res.status(),
        StatusCode::GONE,
        "Start again dropped the file"
    );
    assert!(w.kv.state.imports.lock().unwrap().is_empty());
}

/// "Start again", on a check page that was left open, says that nothing was
/// uploaded only when nothing was.
#[tokio::test]
async fn starting_again_after_an_upload_does_not_deny_it() {
    let w = support::world().await;
    let start_again = async || {
        let res = w.post("/v/kv-test/certificates/-/upload/cancel", &[]).await;
        w.landed(res).await
    };
    let (_, html) = preview(&w, PLAIN, "web.pfx", &[]).await;
    let said = start_again().await;
    assert!(said.contains("Nothing was uploaded."), "{said}");

    let (_, html2) = preview(&w, PLAIN, "web.pfx", &[]).await;
    assert_ne!(html, html2);
    let id = hidden_value(&html2, "upload_id").unwrap();
    w.post(
        "/v/kv-test/certificates/-/upload/confirm",
        &[("upload_id", &id)],
    )
    .await;
    assert_eq!(w.kv.state.imports.lock().unwrap().len(), 1);
    let said = start_again().await;
    assert!(!said.contains("Nothing was uploaded."), "{said}");
    assert!(
        said.contains("look for the certificate in the list"),
        "{said}"
    );
}

#[tokio::test]
async fn stale_start_again_preserves_the_newer_upload() {
    let w = support::world().await;
    let (_, first) = preview(&w, PLAIN, "web.pfx", &[]).await;
    let id = hidden_value(&first, "upload_id").unwrap();
    let confirm = "/v/kv-test/certificates/-/upload/confirm";
    assert_eq!(
        w.post(confirm, &[("upload_id", &id)]).await.status(),
        StatusCode::SEE_OTHER
    );
    let (_, next) = preview(&w, PLAIN, "web.pfx", &[Part::Text("name", "other-tls")]).await;
    let res = w
        .post(
            "/v/kv-test/certificates/-/upload/cancel",
            &[("cancel_id", &id)],
        )
        .await;
    let page = w.landed(res).await;
    assert!(!page.contains("Nothing was uploaded."));
    let next_id = hidden_value(&next, "upload_id").unwrap();
    assert_eq!(
        w.post(confirm, &[("upload_id", &next_id)]).await.status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(w.kv.state.imports.lock().unwrap().len(), 2);
    assert_eq!(hidden_value(&first, "cancel_id"), Some(id));
}

/// What a certificate from a file takes away from the one it follows: Key
/// Vault can't renew it, and its key may be readable where it wasn't, or not
/// where it was.
#[tokio::test]
async fn the_check_page_says_what_the_upload_ends() {
    let w = support::world().await;
    w.kv.state.add_cert("web", true, "UEZY");
    let policy = |issuer: &str, action: &str, exportable: bool| {
        let mut certs = w.kv.state.certs.lock().unwrap();
        let p = &mut certs.get_mut("web").unwrap().policy;
        p["issuer"]["name"] = issuer.into();
        p["key_props"]["exportable"] = exportable.into();
        p["lifetime_actions"] = serde_json::json!([{
            "trigger": {"days_before_expiry": 30}, "action": {"action_type": action},
        }]);
    };
    for (issuer, action, was, now, ends_renewal) in [
        ("DigiCert-OV", "AutoRenew", true, true, true),
        ("Self", "AutoRenew", false, false, true),
        ("DigiCert-OV", "EmailContacts", false, true, false),
        ("Unknown", "EmailContacts", true, false, false),
    ] {
        policy(issuer, action, was);
        let mut parts = vec![
            Part::File("file", "web.pfx", PLAIN),
            Part::Text("name", "web"),
            Part::Text("enabled", "on"),
        ];
        if now {
            parts.push(Part::Text("exportable", "on"));
        }
        let res = w
            .post_multipart("/v/kv-test/certificates/-/upload", &parts)
            .await;
        assert_eq!(res.status(), StatusCode::OK);
        let html = body_text(res).await;
        let case = format!("{issuer} {action} {was} {now}");
        for (says, want) in [
            (
                "renews automatically now, and this upload ends that",
                ends_renewal,
            ),
            (
                "can't leave Key Vault now, and after this upload it can",
                !was && now,
            ),
            ("now, and after this upload they can't", was && !now),
        ] {
            assert_eq!(html.contains(says), want, "{case}: {says}\n{html}");
        }
    }
}

#[tokio::test]
async fn a_forged_confirm_leaves_the_file_waiting() {
    let mut w = support::world().await;
    let (_, html) = preview(&w, PLAIN, "web.pfx", &[]).await;
    let id = hidden_value(&html, "upload_id").unwrap();
    let real = std::mem::replace(&mut w.csrf, "forged".into());
    let res = w
        .post(
            "/v/kv-test/certificates/-/upload/confirm",
            &[("upload_id", &id)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let res = w.post("/v/kv-test/certificates/-/upload/cancel", &[]).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    w.csrf = real;
    let res = w
        .post(
            "/v/kv-test/certificates/-/upload/confirm",
            &[("upload_id", &id)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn names_that_were_fixed_pages_can_be_uploaded() {
    let w = support::world().await;
    for name in ["upload", "new", "deleted"] {
        let (status, html) = preview(&w, PLAIN, "web.pfx", &[Part::Text("name", name)]).await;
        // The helper sends `web-tls` first; the later field wins.
        assert_eq!(status, StatusCode::OK, "{name}");
        assert!(!html.contains("own pages"), "{name}");
    }
}

#[tokio::test]
async fn preview_describes_the_leaf_not_the_ca() {
    let w = support::world().await;
    let key = BUNDLE.split("-----BEGIN PRIVATE KEY-----").nth(1).unwrap();
    let pem = format!("{CHAIN}-----BEGIN PRIVATE KEY-----{key}");
    let (status, html) = preview(&w, pem.as_bytes(), "chain.pem", &[]).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    let subject = html.find("CN=leaf.keyring.test").unwrap();
    let also = html.find("Also in the file").unwrap();
    let ca = html.rfind("CN=Keyring Test CA").unwrap();
    assert!(subject < also && also < ca, "leaf first, CA listed after");
    assert!(!html.contains("couldn't tell which certificate"));
}

#[tokio::test]
async fn password_notice_only_when_a_password_was_given() {
    let w = support::world().await;
    let (_, html) = preview(&w, ENCRYPTED, "web.p12", &[]).await;
    assert!(!html.contains("protected by its password"));
    assert!(html.contains("If the file has a password, start again"));
}

#[tokio::test]
async fn ber_encoded_pfx_can_still_be_uploaded() {
    let w = support::world().await;
    // Re-write the outer SEQUENCE with an indefinite length.
    let len_bytes = (PLAIN[1] & 0x7f) as usize;
    let mut ber = vec![0x30, 0x80];
    ber.extend_from_slice(&PLAIN[2 + len_bytes..]);
    ber.extend_from_slice(&[0, 0]);
    let (status, html) = preview(&w, &ber, "old.pfx", &[]).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(
        html.contains("Keyring can't show what's in this file, but Key Vault may still accept it"),
        "{html}"
    );
    let id = hidden_value(&html, "upload_id").unwrap();
    let res = w
        .post(
            "/v/kv-test/certificates/-/upload/confirm",
            &[("upload_id", &id)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn import_409_names_the_deleted_certificate() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", false, "x");
    w.post(
        "/v/kv-test/certificates/web-tls/delete",
        &[("confirm_name", "web-tls")],
    )
    .await;
    let (_, html) = preview(&w, PLAIN, "web.pfx", &[]).await;
    let id = hidden_value(&html, "upload_id").unwrap();
    let res = w
        .post(
            "/v/kv-test/certificates/-/upload/confirm",
            &[("upload_id", &id)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let html = body_text(res).await;
    assert!(html.contains("A deleted certificate called web-tls is still being kept"));
}

/// Someone asked an issuer for the certificate in the portal, got it another
/// way and uploads it. Key Vault refuses until the request has ended, which
/// has nothing to do with deleted certificates.
#[tokio::test]
async fn import_409_for_a_request_in_progress_leads_to_it() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", true, "x");
    let ask = |status: &str| {
        w.kv.state
            .certs
            .lock()
            .unwrap()
            .get_mut("web-tls")
            .unwrap()
            .pending =
            Some(serde_json::json!({"status": status, "issuer": {"name": "DigiCert-OV"}}));
    };
    ask("inProgress");
    let (_, html) = preview(&w, PLAIN, "web.pfx", &[]).await;
    assert!(html.contains("Key Vault takes no upload while a request is under way"));
    assert!(html.contains("href=\"/v/kv-test/certificates/web-tls\">Check the request</a>"));
    assert!(html.contains("Current thumbprint"));
    assert!(!html.contains("only a request so far"));
    let id = hidden_value(&html, "upload_id").unwrap();
    let confirm = "/v/kv-test/certificates/-/upload/confirm";
    let res = w.post(confirm, &[("upload_id", &id)]).await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let html = body_text(res).await;
    assert!(html.contains("Nothing was uploaded"), "{html}");
    assert!(
        html.contains("A request for web-tls hasn&#39;t finished"),
        "{html}"
    );
    assert!(!html.contains("deleted"), "{html}");
    assert!(
        html.contains("href=\"/v/kv-test/certificates/web-tls\">See the certificate</a>"),
        "{html}"
    );
    // A 409 with no request behind it isn't put down to one.
    ask("cancelled");
    w.kv.state.fail_each.lock().unwrap().push((
        axum::http::Method::POST,
        "/import".into(),
        409,
        "Conflict",
    ));
    let (_, html) = preview(&w, PLAIN, "web.pfx", &[]).await;
    assert!(!html.contains("Check the request"));
    let id = hidden_value(&html, "upload_id").unwrap();
    let res = w.post(confirm, &[("upload_id", &id)]).await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let html = body_text(res).await;
    assert!(
        html.contains("Key Vault won&#39;t take the name web-tls now"),
        "{html}"
    );
    assert!(!html.contains("hasn&#39;t finished"), "{html}");
    w.kv.state.fail_each.lock().unwrap().clear();
    // Once it has ended the upload goes through.
    let (_, html) = preview(&w, PLAIN, "web.pfx", &[]).await;
    let id = hidden_value(&html, "upload_id").unwrap();
    let res = w.post(confirm, &[("upload_id", &id)]).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn upload_preview_does_not_guess_when_the_request_cannot_be_read() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", true, "x");
    *w.kv.state.fail_path.lock().unwrap() = Some("/pending".into());
    *w.kv.state.fail.lock().unwrap() = Some((403, "Forbidden"));
    let (status, html) = preview(&w, PLAIN, "web.pfx", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Keyring couldn't check for a pending request"));
    assert!(html.contains("Current thumbprint"));
    assert!(!html.contains("only a request so far"));
}

#[tokio::test]
async fn busy_certificate_keeps_upload_until_issuance_finishes() {
    let w = support::world().await;
    *w.kv.state.cert_extra.hold_self_signed.lock().unwrap() = true;
    let res = w
        .post(
            "/v/kv-test/certificates/-/new",
            &[
                ("name", "web-tls"),
                ("common_name", "app.example.com"),
                ("validity_months", "12"),
                ("issuer", "Self"),
                ("key", "RSA-2048"),
                ("format", "pfx"),
                ("renewal", "auto"),
                ("renew_days", "30"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let (_, html) = preview(&w, PLAIN, "web.pfx", &[]).await;
    let id = hidden_value(&html, "upload_id").unwrap();
    let confirm = "/v/kv-test/certificates/-/upload/confirm";
    let fields = [("upload_id", id.as_str())];
    w.page("/v/kv-test/certificates/web-tls").await;
    assert_eq!(
        w.post(confirm, &fields).await.status(),
        StatusCode::CONFLICT
    );
    assert!(w.kv.state.imports.lock().unwrap().is_empty());
    *w.kv.state.cert_extra.hold_self_signed.lock().unwrap() = false;
    w.page("/v/kv-test/certificates/web-tls").await;
    assert_eq!(
        w.post(confirm, &fields).await.status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        w.post(confirm, &fields).await.status(),
        StatusCode::CONFLICT
    );
    assert_eq!(w.kv.state.imports.lock().unwrap().len(), 1);
}

/// The upload goes ahead only onto what its check page described.
#[tokio::test]
async fn a_certificate_made_since_the_check_page_is_not_replaced() {
    let w = support::world().await;
    let (_, html) = preview(&w, PLAIN, "web.pfx", &[]).await;
    assert!(!html.contains("already a certificate"));
    w.kv.state.add_cert("web-tls", true, "x");
    let id = hidden_value(&html, "upload_id").unwrap();
    let res = w
        .post(
            "/v/kv-test/certificates/-/upload/confirm",
            &[("upload_id", &id)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    assert!(w.kv.state.imports.lock().unwrap().is_empty());
}

/// Tags the form leaves out are kept on a certificate that already exists.
#[tokio::test]
async fn uploading_a_new_version_keeps_the_other_tags() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", true, "x");
    {
        let mut certs = w.kv.state.certs.lock().unwrap();
        let tags = &mut certs.get_mut("web-tls").unwrap().versions[0].tags;
        tags.insert("owner".into(), "sam@example.com".into());
        tags.insert("env".into(), "prod".into());
    }
    let extra = [
        Part::Text("tag-name-1", "env"),
        Part::Text("tag-value-1", "test"),
    ];
    let (_, html) = preview(&w, PLAIN, "web.pfx", &extra).await;
    assert!(html.contains("keeps what it has now"), "{html}");
    // What goes is named, with what it was. What stays isn't.
    assert!(
        html.contains("<dt>Replaces tag env</dt><dd class=\"note\">prod</dd>"),
        "{html}"
    );
    assert!(!html.contains("Replaces owner"), "{html}");
    let id = hidden_value(&html, "upload_id").unwrap();
    w.post(
        "/v/kv-test/certificates/-/upload/confirm",
        &[("upload_id", &id)],
    )
    .await;
    let imports = w.kv.state.imports.lock().unwrap();
    let tags = &imports.last().expect("imported").body["tags"];
    assert_eq!(tags["owner"], "sam@example.com");
    assert_eq!(tags["env"], "test");
}

/// With no room for the tags it has and the new ones, nothing is uploaded
/// and none are dropped without a word. The check page would only be a detour.
#[tokio::test]
async fn a_new_version_with_too_many_tags_to_keep_is_refused() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", true, "x");
    let tags = (0..15).map(|i| (format!("t{i}"), "v".to_owned())).collect();
    w.kv.state
        .certs
        .lock()
        .unwrap()
        .get_mut("web-tls")
        .unwrap()
        .versions[0]
        .tags = tags;
    let extra = [
        Part::Text("tag-name-1", "one-more"),
        Part::Text("tag-value-1", "v"),
    ];
    let (status, html) = preview(&w, PLAIN, "web.pfx", &extra).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        html.contains("With the tags that web-tls has already, that makes 16."),
        "{html}"
    );
    // The page that couldn't tell finds out when it is confirmed.
    w.kv.state.fail_each.lock().unwrap().push((
        axum::http::Method::GET,
        "/certificates/web-tls".into(),
        500,
        "InternalServerError",
    ));
    let (_, html) = preview(&w, PLAIN, "web.pfx", &extra).await;
    w.kv.state.fail_each.lock().unwrap().clear();
    let id = hidden_value(&html, "upload_id").unwrap();
    let form = [("upload_id", id.as_str())];
    let res = w
        .post("/v/kv-test/certificates/-/upload/confirm", &form)
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(
        html.contains("would pass Key Vault&#39;s 15 tags"),
        "{html}"
    );
    assert!(w.kv.state.imports.lock().unwrap().is_empty());
}

/// Disabling doesn't make a new version, but it is still a change.
#[tokio::test]
async fn a_disable_since_the_check_page_is_not_undone() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", true, "x");
    let enable = |on: bool| {
        let mut certs = w.kv.state.certs.lock().unwrap();
        certs.get_mut("web-tls").unwrap().versions[0].enabled = on;
    };
    let confirm = "/v/kv-test/certificates/-/upload/confirm";
    let (_, html) = preview(&w, PLAIN, "web.pfx", &[]).await;
    assert!(!html.contains("turns it back on"));
    enable(false);
    let id = hidden_value(&html, "upload_id").unwrap();
    let res = w.post(confirm, &[("upload_id", &id)]).await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    assert!(w.kv.state.imports.lock().unwrap().is_empty());
    // Checked again, the page says what it would do.
    let (_, html) = preview(&w, PLAIN, "web.pfx", &[]).await;
    assert!(html.contains("turns it back on"), "{html}");
}

/// A certificate with no key is the commonest wrong file. It is named for
/// what it is, by its ending or by what's in it.
#[tokio::test]
async fn a_public_certificate_is_called_one() {
    let w = support::world().await;
    let der = support::pem_first_cert(CERT).unwrap();
    for (file, name, public) in [
        (&der[..], "web.cer", true),
        (&der[..], "web.crt", true),
        (&der[..], "web.pfx", true),
        (&b"\x30\x03junk"[..], "web.cer", true),
        (&b"\x30\x03junk"[..], "web.pfx", false),
    ] {
        let (status, html) = preview(&w, file, name, &[]).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{name}");
        assert_eq!(
            html.contains("This is a public certificate only."),
            public,
            "{name} {}",
            file.len()
        );
    }
}

/// Whether the name is taken is known, or said not to be. Never both.
#[tokio::test]
async fn an_unknown_name_is_said_only_when_it_couldnt_be_checked() {
    let says = "check whether there's already a certificate called";
    for (there, fails, unknown) in [
        (false, false, false),
        (true, false, false),
        (true, true, true),
    ] {
        let w = support::world().await;
        if there {
            w.kv.state.add_cert("web-tls", true, "UEZY");
        }
        if fails {
            *w.kv.state.fail_path.lock().unwrap() = Some("/certificates/web-tls".into());
            *w.kv.state.fail.lock().unwrap() = Some((500, "InternalError"));
        }
        let (status, html) = preview(&w, PLAIN, "web.pfx", &[]).await;
        assert_eq!(status, StatusCode::OK, "{html}");
        assert_eq!(html.contains(says), unknown, "{there} {fails}: {html}");
    }
}

/// A request that isn't issued has nothing to replace, renew or turn on, and
/// Key Vault takes no upload over one that is under way.
#[tokio::test]
async fn uploading_onto_a_request_says_what_it_is() {
    let w = support::world().await;
    w.kv.state
        .cert_extra
        .issuers
        .lock()
        .unwrap()
        .push("CA".into());
    let res = w
        .post(
            "/v/kv-test/certificates/-/new",
            &[
                ("name", "web-tls"),
                ("common_name", "app.example.com"),
                ("validity_months", "12"),
                ("issuer", "CA"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let (_, html) = preview(&w, PLAIN, "web.pfx", &[]).await;
    assert!(html.contains("web-tls is only a request so far"), "{html}");
    for untrue in [
        "already a certificate called",
        "turns it back on",
        "renews automatically now",
    ] {
        assert!(!html.contains(untrue), "{untrue}: {html}");
    }
    // Once the request has ended, the upload is what the name gets.
    let ended = |op: Option<serde_json::Value>| {
        w.kv.state
            .certs
            .lock()
            .unwrap()
            .get_mut("web-tls")
            .unwrap()
            .pending = op;
    };
    for op in [
        None,
        Some(serde_json::json!({"status": "failed", "issuer": {"name": "CA"}})),
    ] {
        ended(op);
        let (_, html) = preview(&w, PLAIN, "web.pfx", &[]).await;
        assert!(
            html.contains("No certificate was ever issued for web-tls."),
            "{html}"
        );
        for untrue in [
            "only a request so far",
            "private key of web-tls",
            "already a certificate called",
        ] {
            assert!(!html.contains(untrue), "{untrue}: {html}");
        }
    }
}

/// The certificate that the key belongs to is cut short, and the one that
/// signed it is whole. That isn't a wrong key.
#[tokio::test]
async fn a_damaged_certificate_beside_a_whole_one_is_called_damaged() {
    let w = support::world().await;
    let (cert, key) = BUNDLE.split_at(BUNDLE.find("-----BEGIN PRIVATE KEY").unwrap());
    let cut = cert.replacen("\nMII", "\nAAA", 1);
    assert_ne!(cut, cert);
    let ca = include_str!("../fixtures/demo-cert.pem");
    let (status, html) = preview(&w, format!("{cut}{ca}{key}").as_bytes(), "web.pem", &[]).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        html.contains("can&#39;t read the certificate in this PEM file"),
        "{html}"
    );
    let (_, html) = preview(&w, format!("{ca}{key}").as_bytes(), "web.pem", &[]).await;
    assert!(
        html.contains("doesn&#39;t belong to its certificate"),
        "{html}"
    );
}

/// A certificate's page leads to the upload of its next version with the name
/// already filled in: typed again, a slip would make another certificate.
#[tokio::test]
async fn a_certificate_leads_to_the_upload_of_its_next_version() {
    let w = support::world().await;
    w.kv.state.add_cert("web-tls", true, "UEZY");
    let (_, html) = w.page("/v/kv-test/certificates/web-tls").await;
    let link = "href=\"/v/kv-test/certificates/-/upload?name=web-tls\"";
    assert!(html.contains(link), "{html}");
    let name = |html: &str| {
        let at = html.find("id=\"name\"").expect("the name field");
        let tag = &html[at..at + html[at..].find('>').unwrap()];
        tag.split("value=\"")
            .nth(1)
            .map(|v| v.split('"').next().unwrap().to_owned())
    };
    let form = "/v/kv-test/certificates/-/upload";
    let (_, html) = w.page(&format!("{form}?name=web-tls")).await;
    assert_eq!(name(&html).as_deref(), Some("web-tls"), "{html}");
    for bad in ["%3Cscript%3E", "a%2Fb", "-x", ""] {
        let (status, html) = w.page(&format!("{form}?name={bad}")).await;
        assert_eq!(status, StatusCode::OK, "{bad}");
        assert_eq!(name(&html).as_deref(), Some(""), "{bad}: {html}");
    }
}

/// Opened from a certificate, the form starts as that certificate is: replacing
/// it doesn't let out a private key that can't leave, or turn it on.
#[tokio::test]
async fn the_next_version_starts_as_the_certificate_is() {
    let w = support::world().await;
    let ticked = |html: &str, id: &str| {
        let at = html.find(&format!("id=\"{id}\"")).expect("the box");
        html[at..at + html[at..].find('>').unwrap()].contains("checked")
    };
    let form = "/v/kv-test/certificates/-/upload?name=web-tls";
    for (exportable, enabled) in [(true, true), (false, true), (true, false), (false, false)] {
        w.kv.state.certs.lock().unwrap().clear();
        let policy = support::certs::default_policy(exportable, false);
        let der = support::pem_first_cert(support::TEST_CERT_PEM);
        w.kv.state
            .add_cert_version("web-tls", der, policy, |v| v.enabled = enabled);
        let (_, html) = w.page(form).await;
        assert_eq!(ticked(&html, "exportable"), exportable, "{html}");
        assert_eq!(ticked(&html, "enabled"), enabled, "{html}");
    }
    // Both ways of starting over keep the name, and the settings with it. A
    // file that is too big arrives before the boxes do.
    let (_, html) = preview(&w, PLAIN, "web.pfx", &[]).await;
    assert!(html.contains("name=\"name\" value=\"web-tls\""), "{html}");
    let res = w
        .post(
            "/v/kv-test/certificates/-/upload/cancel",
            &[("name", "web-tls")],
        )
        .await;
    assert_eq!(support::location(&res), form);
    // In the order that the form has them, and so a browser sends them.
    let (_, html) = w.page(form).await;
    assert!(
        html.find("id=\"name\"") < html.find("id=\"file\""),
        "{html}"
    );
    let big = vec![0u8; 300 * 1024];
    let parts = [
        Part::Text("name", "web-tls"),
        Part::File("file", "big.pfx", &big),
        Part::Text("enabled", "on"),
    ];
    let res = w
        .post_multipart_slowly("/v/kv-test/certificates/-/upload", &parts)
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(html.contains("value=\"web-tls\""), "{html}");
    assert!(
        !ticked(&html, "exportable") && !ticked(&html, "enabled"),
        "{html}"
    );
    // One that can't be read doesn't stop an upload.
    *w.kv.state.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    let (status, html) = w.page(form).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        ticked(&html, "exportable") && ticked(&html, "enabled"),
        "{html}"
    );
}

/// Uploading a PEM file with the CA before the leaf still sends the leaf
/// certificate first to Key Vault (followed by its issuer chain).
#[tokio::test]
async fn reversed_pem_chain_is_uploaded_leaf_first() {
    let w = support::world().await;
    let key_pem = keyring::x509::to_pem(
        "PRIVATE KEY",
        &keyring::x509::pem_blocks(BUNDLE, "PRIVATE KEY")[0],
    );
    // CHAIN has Keyring Test CA first, leaf.keyring.test second.
    let pem = format!("{CHAIN}{key_pem}");
    let (status, html) = preview(&w, pem.as_bytes(), "reversed.pem", &[]).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    let id = hidden_value(&html, "upload_id").unwrap();
    let res = w
        .post(
            "/v/kv-test/certificates/-/upload/confirm",
            &[("upload_id", &id)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let sent =
        w.kv.state
            .imports
            .lock()
            .unwrap()
            .last()
            .expect("imported")
            .body["value"]
            .as_str()
            .unwrap()
            .to_owned();
    let blocks = keyring::x509::pem_blocks(&sent, "CERTIFICATE");
    assert_eq!(blocks.len(), 2);
    let first = keyring::x509::summarise(&blocks[0]).unwrap();
    let second = keyring::x509::summarise(&blocks[1]).unwrap();
    assert_eq!(first.subject, "CN=leaf.keyring.test");
    assert_eq!(second.subject, "CN=Keyring Test CA");
}

/// Repeated identical certificates in a PEM upload are deduplicated so the
/// intermediate is not shown twice or uploaded twice, while an unrelated extra
/// certificate is flagged on the preview page.
#[tokio::test]
async fn duplicate_pem_certs_deduplicated_and_unrelated_cert_flagged() {
    let w = support::world().await;
    let key_pem = keyring::x509::to_pem(
        "PRIVATE KEY",
        &keyring::x509::pem_blocks(BUNDLE, "PRIVATE KEY")[0],
    );
    let ca_blocks = keyring::x509::pem_blocks(CHAIN, "CERTIFICATE");
    // CHAIN[0] = Keyring Test CA, CHAIN[1] = leaf.keyring.test
    let ca_pem = keyring::x509::to_pem("CERTIFICATE", &ca_blocks[0]);
    let leaf_pem = keyring::x509::to_pem("CERTIFICATE", &ca_blocks[1]);
    // Duplicate CA + unrelated self-signed cert (TEST_CERT_PEM, CN=keyring.test)
    let pem = format!(
        "{ca_pem}{ca_pem}{}{leaf_pem}{key_pem}",
        support::TEST_CERT_PEM
    );
    let (status, html) = preview(&w, pem.as_bytes(), "messy.pem", &[]).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(
        html.contains("duplicate certificate"),
        "preview should mention removed duplicate copy: {html}"
    );
    assert!(
        html.contains("not part of this certificate") && html.contains("CN=keyring.test"),
        "preview should flag unrelated extra certificate: {html}"
    );
    let id = hidden_value(&html, "upload_id").unwrap();
    let res = w
        .post(
            "/v/kv-test/certificates/-/upload/confirm",
            &[("upload_id", &id)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let sent =
        w.kv.state
            .imports
            .lock()
            .unwrap()
            .last()
            .expect("imported")
            .body["value"]
            .as_str()
            .unwrap()
            .to_owned();
    let blocks = keyring::x509::pem_blocks(&sent, "CERTIFICATE");
    assert_eq!(
        blocks.len(),
        3,
        "duplicate CA should be removed (leaf + CA + extra)"
    );
    assert_eq!(
        keyring::x509::summarise(&blocks[0]).unwrap().subject,
        "CN=leaf.keyring.test"
    );
    assert_eq!(
        keyring::x509::summarise(&blocks[1]).unwrap().subject,
        "CN=Keyring Test CA"
    );
    assert_eq!(
        keyring::x509::summarise(&blocks[2]).unwrap().subject,
        "CN=keyring.test"
    );

    // Two duplicate copies of a valid cert with a mismatched private key must
    // report a key mismatch (not "can't read the certificate").
    let wrong_key_pem = format!("{ca_pem}{ca_pem}{key_pem}");
    let (bad_status, bad_html) = preview(&w, wrong_key_pem.as_bytes(), "mismatch.pem", &[]).await;
    assert_eq!(bad_status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        bad_html.contains("doesn&#39;t belong") || bad_html.contains("doesn't belong"),
        "{bad_html}"
    );
    assert!(!bad_html.contains("may be damaged"), "{bad_html}");
}

/// An expired (or not-yet-valid) intermediate or cross-signed CA certificate in
/// the uploaded chain is flagged on the preview page so operators don't upload
/// an expired chain silently.
#[tokio::test]
async fn expired_chain_certificate_is_warned_on_preview() {
    const DAY: i64 = 86_400;
    let now = support::now_unix();
    let w = support::world().await;
    let key_pem = keyring::x509::to_pem(
        "PRIVATE KEY",
        &keyring::x509::pem_blocks(BUNDLE, "PRIVATE KEY")[0],
    );
    let ca_blocks = keyring::x509::pem_blocks(CHAIN, "CERTIFICATE");
    let ca_pem = keyring::x509::to_pem("CERTIFICATE", &ca_blocks[0]);
    let leaf_pem = keyring::x509::to_pem("CERTIFICATE", &ca_blocks[1]);
    let expired_ca_der = support::dated_cert(&ca_pem, now - 30 * DAY, now - DAY).unwrap();
    let expired_ca_pem = keyring::x509::to_pem("CERTIFICATE", &expired_ca_der);
    let pem = format!("{leaf_pem}{expired_ca_pem}{key_pem}");
    let (status, html) = preview(&w, pem.as_bytes(), "expired-ca.pem", &[]).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(
        html.contains("badge badge-error\">Expired</span>"),
        "expired chain cert should show Expired badge: {html}"
    );
    assert!(
        html.contains("in the chain") && html.contains("expired"),
        "preview should warn when a chain cert has expired: {html}"
    );
}
