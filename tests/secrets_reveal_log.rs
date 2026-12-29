//! The reveal and rollback audit events say which version was read or
//! restored.
//!
//! Its own test binary, like `no_secrets_in_logs`: `tracing` caches whether
//! a line is wanted, and tests running alongside without a subscriber can
//! switch lines off for this one.

mod support;

use axum::http::StatusCode;

use support::LogCapture as Capture;

#[tokio::test]
async fn reveal_and_rollback_log_the_version() {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(capture.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let w = support::world().await;
    let old = w.kv.state.put("db-password", "Old-Value-Here");
    let cur = w.kv.state.put("db-password", "New-Value-Here");
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/reveal",
            &[("version", &old)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let res = w.post("/v/kv-test/secrets/db-password/reveal", &[]).await;
    assert_eq!(res.status(), StatusCode::OK);
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/rollback",
            &[("version", &old)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let new = w.kv.state.current("db-password").unwrap().version;

    let logs = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    let reveals: Vec<&str> = logs
        .lines()
        .filter(|l| l.contains("action=secret.reveal"))
        .collect();
    assert_eq!(reveals.len(), 2, "{logs}");
    assert!(
        reveals[0].contains(&format!("item_version={old}")),
        "{logs}"
    );
    assert!(
        reveals[1].contains(&format!("item_version={cur}")),
        "{logs}"
    );
    let rollback = logs
        .lines()
        .find(|l| l.contains("action=secret.rollback"))
        .unwrap();
    assert!(rollback.contains("outcome=success"), "{rollback}");
    // The version restored from. The new one is in Key Vault's log.
    assert!(
        rollback.contains(&format!("item_version={old}")),
        "{rollback}"
    );
    assert_ne!(old, new);
    assert!(!logs.contains("-Value-Here"), "values never logged");
}

#[tokio::test]
async fn writes_create_set_import_rotate_and_upload_log_the_version() {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(capture.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let w = support::world().await;

    // 1. Secret create
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[
                ("name", "created-secret"),
                ("value", "Create-Secret-Value-1"),
                ("enabled", "on"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let secret_v1 = w.kv.state.current("created-secret").unwrap().version;

    // 2. Secret set new value
    let (_, form_html) = w.page("/v/kv-test/secrets/created-secret/value").await;
    let ver = support::hidden_value(&form_html, "version").unwrap();
    let upd = support::hidden_value(&form_html, "updated").unwrap();
    let res = w
        .post(
            "/v/kv-test/secrets/created-secret/value",
            &[
                ("value", "Set-Secret-Value-2"),
                ("enabled", "on"),
                ("version", &ver),
                ("updated", &upd),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let secret_v2 = w.kv.state.current("created-secret").unwrap().version;
    assert_ne!(secret_v1, secret_v2);

    // 3. Secret import
    let preview = w
        .post_multipart(
            "/v/kv-test/secrets/-/import",
            &[support::Part::File(
                "file",
                "secrets.env",
                b"imported-secret=Import-Secret-Value-3\n",
            )],
        )
        .await;
    assert_eq!(preview.status(), StatusCode::OK);
    let preview_html = support::body_text(preview).await;
    let import_id = support::hidden_value(&preview_html, "import_id").unwrap();
    let res = w
        .post(
            "/v/kv-test/secrets/-/import/confirm",
            &[("import_id", &import_id)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let import_v1 = w.kv.state.current("imported-secret").unwrap().version;

    // 4. Key create
    let res = w
        .post(
            "/v/kv-test/keys/-/new",
            &[("name", "created-key"), ("key_type", "RSA-3072")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let key_v1 =
        w.kv.state
            .keys
            .lock()
            .unwrap()
            .get("created-key")
            .unwrap()
            .versions
            .last()
            .unwrap()
            .version
            .clone();

    // 5. Key rotate
    let (_, rot_html) = w.page("/v/kv-test/keys/created-key/rotate").await;
    let seen = support::hidden_value(&rot_html, "seen").unwrap();
    let res = w
        .post("/v/kv-test/keys/created-key/rotate", &[("seen", &seen)])
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let key_v2 =
        w.kv.state
            .keys
            .lock()
            .unwrap()
            .get("created-key")
            .unwrap()
            .versions
            .last()
            .unwrap()
            .version
            .clone();
    assert_ne!(key_v1, key_v2);

    // 6. Certificate upload
    let bundle = include_bytes!("fixtures/test-plain.pfx");
    let preview = w
        .post_multipart(
            "/v/kv-test/certificates/-/upload",
            &[
                support::Part::Text("name", "uploaded-cert"),
                support::Part::File("file", "cert.pfx", bundle),
                support::Part::Text("enabled", "on"),
                support::Part::Text("exportable", "on"),
            ],
        )
        .await;
    assert_eq!(preview.status(), StatusCode::OK);
    let preview_html = support::body_text(preview).await;
    let upload_id = support::hidden_value(&preview_html, "upload_id").unwrap();
    let res = w
        .post(
            "/v/kv-test/certificates/-/upload/confirm",
            &[("upload_id", &upload_id)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let cert_v1 =
        w.kv.state
            .certs
            .lock()
            .unwrap()
            .get("uploaded-cert")
            .unwrap()
            .versions
            .last()
            .unwrap()
            .version
            .clone();

    // 7. Bulk tag update on a secret
    let res = w
        .post(
            "/v/kv-test/secrets/-/bulk/apply",
            &[
                ("item", "created-secret"),
                ("op", "tag_set"),
                ("tag_name", "rota"),
                ("tag_value", "ops"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);

    let logs = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    for (action, item, version) in [
        ("secret.create", "created-secret", &secret_v1),
        ("secret.set", "created-secret", &secret_v2),
        ("secret.import", "imported-secret", &import_v1),
        ("secret.bulk_update", "created-secret", &secret_v2),
        ("key.create", "created-key", &key_v1),
        ("key.rotate", "created-key", &key_v2),
        ("certificate.upload", "uploaded-cert", &cert_v1),
    ] {
        let found = logs.lines().any(|l| {
            l.contains(&format!("action={action}"))
                && l.contains("outcome=success")
                && l.contains(&format!("item_name={item}"))
                && l.contains(&format!("item_version={version}"))
        });
        assert!(
            found,
            "expected {action} for {item} to log item_version={version}\n{logs}"
        );
    }
    for leaked in [
        "Create-Secret-Value-1",
        "Set-Secret-Value-2",
        "Import-Secret-Value-3",
    ] {
        assert!(!logs.contains(leaked), "value leaked: {leaked}");
    }
}
