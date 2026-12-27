//! Deep security and state-machine hardening tests covering:
//! 1. Key Vault write admission, audit logging durability/ordering, and failure-mode rollback.
//! 2. Secret rotation, version pinning, soft-delete/purge edge cases, and bounded listing
//!    pagination under adversarial inputs.
//! 3. Concurrent client disconnects, request cancellation, and RBAC boundary enforcement.

mod support;

use std::collections::HashMap;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::Query;
use axum::http::{Method, StatusCode};
use axum::routing::get;
use keyring::audit::sink::{AuditSink, Tuning};
use keyring::audit::{Action, AuditEvent, Outcome};
use keyring::auth::assertion::ManagedIdentityTokens;
use keyring::azure::authz::{PermissionSet, Permissions, RoleDefinition, applies_at};
use keyring::azure::secrets::SecretsApi;
use keyring::secret::Secret;
use serde_json::json;
use support::ingestion::{self, DCR_ID, STREAM};
use support::{IDENTITY_CLIENT_ID, IDENTITY_HEADER, body_text, json_response};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn edit_stamp(w: &support::World, name: &str) -> (String, String) {
    let (status, html) = w.page(&format!("/v/kv-test/secrets/{name}/edit")).await;
    assert_eq!(status, StatusCode::OK);
    let field = |n: &str| {
        let needle = format!("name=\"{n}\" value=\"");
        let after = html
            .split_once(&needle)
            .unwrap_or_else(|| panic!("missing {n} in form"))
            .1;
        after.split_once('"').unwrap().0.to_owned()
    };
    (field("version"), field("updated"))
}

// ===========================================================================
// 1. Key Vault write admission, audit logging durability/ordering & rollback
// ===========================================================================

#[tokio::test]
async fn write_guard_retains_claim_on_ambiguous_5xx_and_releases_on_4xx() {
    let w = support::world().await;
    w.kv.state.put("db-password", "v1");
    let (version, updated) = edit_stamp(&w, "db-password").await;

    // A deterministic 403 releases the write claim so a later write succeeds.
    *w.kv.state.fail_method.lock().unwrap() = Some(Method::PATCH);
    *w.kv.state.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/edit",
            &[
                ("version", &version),
                ("updated", &updated),
                ("tag-name-1", "team"),
                ("tag-value-1", "sec"),
                ("enabled", "on"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // Clear 403; next edit must NOT get 409 (claim was released).
    *w.kv.state.fail.lock().unwrap() = None;
    *w.kv.state.fail_method.lock().unwrap() = None;
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/edit",
            &[
                ("version", &version),
                ("updated", &updated),
                ("tag-name-1", "team"),
                ("tag-value-1", "sec"),
                ("enabled", "on"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);

    // Now simulate an ambiguous 500 during PATCH: the write outcome is unknown,
    // so the write claim MUST remain held until reconciliation.
    let (version, updated) = edit_stamp(&w, "db-password").await;
    *w.kv.state.fail_method.lock().unwrap() = Some(Method::PATCH);
    *w.kv.state.fail.lock().unwrap() = Some((500, "InternalError"));
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/edit",
            &[
                ("version", &version),
                ("updated", &updated),
                ("tag-name-1", "team"),
                ("tag-value-1", "ops"),
                ("enabled", "on"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);

    // Clear Key Vault error: subsequent writes to the same item must be refused
    // with 409 (WriteInProgress), while another item still writes.
    *w.kv.state.fail.lock().unwrap() = None;
    *w.kv.state.fail_method.lock().unwrap() = None;
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/delete",
            &[("confirm_name", "db-password")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::CONFLICT);

    w.kv.state.put("other-secret", "v1");
    let res = w
        .post(
            "/v/kv-test/secrets/other-secret/delete",
            &[("confirm_name", "other-secret")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn write_guard_serializes_key_rotation_policy_and_cert_renewal_saves() {
    let w = support::world().await;
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    w.kv.state.add_cert("web-tls", false, "x");

    // Hold a claim on `app-key` by triggering an ambiguous 500 on rotate, then
    // prove `save_rotation` respects the write guard (returns 409 instead of
    // racing a policy update onto a claimed key).
    *w.kv.state.fail_method.lock().unwrap() = Some(Method::POST);
    *w.kv.state.fail.lock().unwrap() = Some((500, "InternalError"));
    let res = w.post_seen("/v/kv-test/keys/app-key/rotate", &[]).await;
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
    *w.kv.state.fail.lock().unwrap() = None;
    *w.kv.state.fail_method.lock().unwrap() = None;

    let res = w
        .post(
            "/v/kv-test/keys/app-key/rotation",
            &[
                ("rotate_when", "create"),
                ("rotate_days", "30"),
                ("expiry", "90"),
            ],
        )
        .await;
    assert_eq!(
        res.status(),
        StatusCode::CONFLICT,
        "key rotation policy save must respect write_guard"
    );

    // Same for certificate renewal policy save: an ambiguous 500 on toggle
    // locks `web-tls`, and `renewal::save` must refuse with 409 rather than
    // mutating policy concurrently.
    *w.kv.state.fail_method.lock().unwrap() = Some(Method::PATCH);
    *w.kv.state.fail.lock().unwrap() = Some((500, "InternalError"));
    let res = w
        .post(
            "/v/kv-test/certificates/web-tls/enabled",
            &[("state", "off")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
    *w.kv.state.fail.lock().unwrap() = None;
    *w.kv.state.fail_method.lock().unwrap() = None;

    let res = w
        .post(
            "/v/kv-test/certificates/web-tls/renewal",
            &[("renewal", "email"), ("renew_days", "14")],
        )
        .await;
    assert_eq!(
        res.status(),
        StatusCode::CONFLICT,
        "certificate renewal policy save must respect write_guard"
    );
}

#[tokio::test]
async fn audit_sink_shutdown_preserves_fifo_order_and_honors_retry_after() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let tokens = Arc::new(ManagedIdentityTokens::new(
        identity.endpoint(),
        Secret::new(IDENTITY_HEADER),
        IDENTITY_CLIENT_ID.into(),
        keyring::http::local_client().unwrap(),
    ));
    let url = format!(
        "{}/dataCollectionRules/{DCR_ID}/streams/{STREAM}?api-version=2023-01-01",
        ingest.url()
    );
    let sink = AuditSink::start(
        url,
        Tuning {
            queue_capacity: 100,
            batch_max: 1,
            flush_every: Duration::from_secs(60),
            max_body_bytes: 1_000_000,
            degraded_after: Duration::from_secs(60),
            shutdown_grace: Duration::from_millis(300),
            backoff_first: Duration::from_millis(20),
            backoff_max: Duration::from_millis(100),
        },
        tokens.clone(),
        keyring::http::client(false).unwrap(),
    );

    // Case 1: Shutdown interrupts an active 5s Retry-After backoff (300ms grace).
    // Script ONLY ONE 429; any early retry inside the 5s window would hit 200 and fail!
    ingest
        .state
        .script
        .lock()
        .unwrap()
        .push_back((429, Some(5)));

    let make_ev = |name: &str| {
        let mut ev = AuditEvent::new(Action::SecretReveal, Outcome::Success);
        ev.session_ref = Some("sess-1".into());
        ev.item_name = Some(name.into());
        ev
    };
    sink.enqueue(&make_ev("first"));
    let start = Instant::now();
    while *ingest.state.attempts.lock().unwrap() < 1 {
        assert!(start.elapsed() < Duration::from_secs(5));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    sink.enqueue(&make_ev("second"));
    sink.enqueue(&make_ev("third"));

    sink.shutdown().await;

    assert_eq!(
        *ingest.state.attempts.lock().unwrap(),
        1,
        "shutdown must not retry inside an active Retry-After window"
    );
    assert!(
        ingest.state.rows().is_empty(),
        "no rows may be delivered inside an active Retry-After window: {:?}",
        ingest.state.rows()
    );
    let h = sink.health();
    assert_eq!(h.sent, 0);
    assert_eq!(h.dropped_at_shutdown, 3);
    assert_eq!(h.queued, 0);

    // Case 2: First 429 Retry-After: 5s happens *during* shutdown flush with 2
    // batches queued; batch 2 must never be sent out of FIFO order.
    let ingest2 = ingestion::start().await;
    let url2 = format!(
        "{}/dataCollectionRules/{DCR_ID}/streams/{STREAM}?api-version=2023-01-01",
        ingest2.url()
    );
    let sink2 = AuditSink::start(
        url2,
        Tuning {
            queue_capacity: 100,
            batch_max: 2,
            flush_every: Duration::from_secs(3600),
            max_body_bytes: 1_000_000,
            degraded_after: Duration::from_secs(60),
            shutdown_grace: Duration::from_millis(300),
            backoff_first: Duration::from_millis(20),
            backoff_max: Duration::from_millis(100),
        },
        tokens,
        keyring::http::client(false).unwrap(),
    );
    ingest2
        .state
        .script
        .lock()
        .unwrap()
        .push_back((429, Some(5)));
    // Enqueue 3 events -> 2 batches during shutdown (first 2, then 1). Only the
    // first batch is attempted and gets 429 Retry-After: 5s.
    sink2.enqueue(&make_ev("b1-a"));
    sink2.enqueue(&make_ev("b1-b"));
    sink2.enqueue(&make_ev("b2-a"));
    sink2.shutdown().await;
    assert_eq!(*ingest2.state.attempts.lock().unwrap(), 1);
    assert!(ingest2.state.rows().is_empty());
    assert_eq!(sink2.health().dropped_at_shutdown, 3);
}

#[tokio::test]
async fn audit_required_refuses_when_sink_full_and_releases_reservation_on_refusal() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let settings = vec![
        (
            "KEYRING_AUDIT_INGESTION_ENDPOINT",
            "https://keyring-audit.australiaeast-1.ingest.monitor.azure.com".to_owned(),
        ),
        ("KEYRING_TEST_AUDIT_INGESTION_URL", ingest.url()),
        ("KEYRING_AUDIT_DCR_ID", DCR_ID.to_owned()),
        ("KEYRING_AUDIT_STREAM", STREAM.to_owned()),
        ("KEYRING_AUDIT_REQUIRED", "true".to_owned()),
        ("IDENTITY_ENDPOINT", identity.endpoint().to_owned()),
        ("IDENTITY_HEADER", IDENTITY_HEADER.to_owned()),
        (
            "KEYRING_MANAGED_IDENTITY_CLIENT_ID",
            IDENTITY_CLIENT_ID.to_owned(),
        ),
    ];
    let w = support::world_configured(settings, |c| {
        c.audit_sink.as_mut().unwrap().tuning = Tuning {
            queue_capacity: 2,
            batch_max: 100,
            flush_every: Duration::from_secs(3600),
            max_body_bytes: 1_000_000,
            degraded_after: Duration::from_secs(60),
            shutdown_grace: Duration::from_secs(2),
            backoff_first: Duration::from_millis(20),
            backoff_max: Duration::from_millis(100),
        };
    })
    .await;
    let sink = w.state.audit_sink.clone().unwrap();

    // Fill 1 slot with a signed-in event.
    let mut ev = AuditEvent::new(Action::SecretUpdate, Outcome::Success);
    ev.session_ref = Some("sess-1".into());
    ev.item_name = Some("ordinary".into());
    sink.enqueue(&ev);
    w.kv.state.put("db-password", "super-secret-value");

    // First reveal succeeds and commits its reserved row into slot 2.
    let res = w.post("/v/kv-test/secrets/db-password/reveal", &[]).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(sink.health().queued, 2);

    // Queue is now full (2/2): another reveal MUST be refused with 503 and MUST
    // NOT read the secret from Key Vault.
    let reads_before =
        w.kv.state
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.starts_with("GET /kv-test/secrets/db-password"))
            .count();
    let res = w.post("/v/kv-test/secrets/db-password/reveal", &[]).await;
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(body_text(res).await.contains("Auditing is unavailable"));
    let reads_after =
        w.kv.state
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.starts_with("GET /kv-test/secrets/db-password"))
            .count();
    assert_eq!(
        reads_before, reads_after,
        "nothing may be read when audit reservation fails"
    );

    // Shutdown flushes the protected reveal (`success`) followed by the
    // refused second reveal (`refused`) in exact FIFO order; the unprotected
    // `ordinary` row was evicted rather than the protected reveal.
    sink.shutdown().await;
    let pairs: Vec<(String, String)> = ingest
        .state
        .rows()
        .iter()
        .filter_map(|r| {
            Some((
                r.get("ItemName")?.as_str()?.to_owned(),
                r.get("Outcome")?.as_str()?.to_owned(),
            ))
        })
        .collect();
    assert_eq!(
        pairs,
        vec![
            ("db-password".to_owned(), "success".to_owned()),
            ("db-password".to_owned(), "refused".to_owned()),
        ]
    );
}

// ===========================================================================
// 2. Rotation, version pinning, soft-delete/purge, and adversarial pagination
// ===========================================================================

#[tokio::test]
async fn rollback_refuses_managed_secret_in_confirm_and_post_and_pins_version_safely() {
    let w = support::world().await;
    // Managed (certificate-backing) secret with two versions:
    w.kv.state.put("web-tls", "pfx-v1");
    w.kv.state.put("web-tls", "pfx-v2");
    w.kv.state
        .secrets
        .lock()
        .unwrap()
        .get_mut("web-tls")
        .unwrap()
        .managed = true;
    let old_ver = w.kv.state.secrets.lock().unwrap()["web-tls"].versions[0]
        .version
        .clone();

    // GET rollback confirmation must refuse a managed secret.
    let (status, html) = w
        .page(&format!(
            "/v/kv-test/secrets/web-tls/rollback?version={old_ver}"
        ))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(html.contains("belongs to a certificate"));

    // POST rollback must also refuse a managed secret without writing a version.
    let res = w
        .post(
            "/v/kv-test/secrets/web-tls/rollback",
            &[("version", old_ver.as_str())],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(w.kv.state.version_count("web-tls"), 2);

    // Unmanaged secret with same-second tied heads where the non-first tied head
    // has a stricter reveal limit (`none`), current expiry has passed, and older
    // version is enabled.
    w.kv.state.put("api-token", "old-val");
    w.kv.state.put("api-token", "head-a");
    w.kv.state.put("api-token", "head-b");
    let (v1, v2) = {
        let mut secrets = w.kv.state.secrets.lock().unwrap();
        let s = secrets.get_mut("api-token").unwrap();
        s.versions[0].created = 1_790_000_000;
        // Tie v2 and v3 at the same newest second: v2 is sorted first (`items[0]`)
        // with an expired `exp`, while v3 carries `keyring-reveal=none`.
        s.versions[1].created = 1_790_000_100;
        s.versions[1].exp = Some(1); // already expired
        s.versions[2].created = 1_790_000_100;
        s.versions[2]
            .tags
            .insert("keyring-reveal".into(), "none".into());
        (s.versions[0].version.clone(), s.versions[1].version.clone())
    };

    // Rolling back to current version (`items[0]`) is refused with 400.
    let res = w
        .post(
            "/v/kv-test/secrets/api-token/rollback",
            &[("version", v2.as_str())],
        )
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    // Rolling back to v1 succeeds, restores v1's value, drops expired `exp`,
    // and preserves `keyring-reveal=none` from the tied head `v3`!
    let res = w
        .post(
            "/v/kv-test/secrets/api-token/rollback",
            &[("version", v1.as_str())],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let cur = w.kv.state.current("api-token").unwrap();
    assert_eq!(cur.value, "old-val");
    assert_eq!(cur.exp, None, "passed expiry must not be carried");
    assert_eq!(
        cur.tags.get("keyring-reveal").map(String::as_str),
        Some("none"),
        "strictest reveal limit across tied heads must survive rollback"
    );

    // Rolling back when current has 15 non-reveal tags and target has `keyring-reveal`
    // must fail closed with 422 before writing a 16-tag secret to Key Vault.
    w.kv.state.put("tag-cap", "v1-val");
    w.kv.state.put("tag-cap", "v2-val");
    let cap_v1 = {
        let mut secrets = w.kv.state.secrets.lock().unwrap();
        let s = secrets.get_mut("tag-cap").unwrap();
        s.versions[0].created = 1_790_000_000;
        s.versions[0]
            .tags
            .insert("keyring-reveal".into(), "none".into());
        s.versions[1].created = 1_790_000_100;
        for i in 0..15 {
            s.versions[1].tags.insert(format!("k{i}"), "v".into());
        }
        s.versions[0].version.clone()
    };
    let res = w
        .post(
            "/v/kv-test/secrets/tag-cap/rollback",
            &[("version", cap_v1.as_str())],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(w.kv.state.version_count("tag-cap"), 2);
}

#[tokio::test]
async fn purge_protection_blocks_keys_and_certificates_before_calling_key_vault() {
    let w = support::world_with(&[("KEYRING_ALLOW_PURGE", "true")]).await;
    *w.kv.state.retention.lock().unwrap() = Some(("Recoverable", 90));
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    w.kv.state.add_cert("web-tls", false, "x");

    assert_eq!(
        w.post(
            "/v/kv-test/keys/app-key/delete",
            &[("confirm_name", "app-key")]
        )
        .await
        .status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        w.post(
            "/v/kv-test/certificates/web-tls/delete",
            &[("confirm_name", "web-tls")]
        )
        .await
        .status(),
        StatusCode::SEE_OTHER
    );

    for (kind_path, name, deleted_prefix) in [
        ("keys", "app-key", "DELETE /kv-test/deletedkeys"),
        (
            "certificates",
            "web-tls",
            "DELETE /kv-test/deletedcertificates",
        ),
    ] {
        let (status, html) = w
            .page(&format!("/v/kv-test/{kind_path}/-/deleted/{name}/purge"))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{kind_path} GET purge");
        assert!(html.contains("This vault has purge protection"), "{html}");

        let res = w
            .post(
                &format!("/v/kv-test/{kind_path}/-/deleted/{name}/purge"),
                &[("confirm_name", name)],
            )
            .await;
        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "{kind_path} POST purge"
        );
        let html = body_text(res).await;
        assert!(html.contains("This vault has purge protection"), "{html}");
        assert!(
            !html.contains("Officer"),
            "purge protection must not blame a missing RBAC role: {html}"
        );
        assert!(
            w.kv.state
                .log
                .lock()
                .unwrap()
                .iter()
                .all(|l| !l.starts_with(deleted_prefix)),
            "Key Vault purge must not be called when deleted item shows purge protection"
        );
    }
}

#[tokio::test]
async fn copy_carries_tied_reveal_limit_and_refuses_tag_overflow() {
    let dst = Arc::new(support::keyvault::KvState::default());
    let w = support::world_of_vaults_with(
        vec![
            ("kv-test", Arc::new(support::keyvault::KvState::default())),
            ("kv-dst", dst.clone()),
        ],
        &[],
    )
    .await;

    // Source has 3 versions tied at the same newest second: ONLY the middle
    // version carries `keyring-reveal=copy-only`, so neither the first metadata
    // row (v1) nor the last current-value read (v3) supplies it. Copy must scan
    // all tied heads and preserve `copy-only`.
    w.kv.state.put("tied-secret", "v1-val");
    w.kv.state.put("tied-secret", "v2-val");
    w.kv.state.put("tied-secret", "v3-val");
    {
        let mut secrets = w.kv.state.secrets.lock().unwrap();
        let s = secrets.get_mut("tied-secret").unwrap();
        s.versions[0].created = 1_790_000_500;
        s.versions[1].created = 1_790_000_500;
        s.versions[1]
            .tags
            .insert("keyring-reveal".into(), "copy-only".into());
        s.versions[2].created = 1_790_000_500;
    }

    let res = w
        .post(
            "/v/kv-test/secrets/tied-secret/copy",
            &[
                ("to_vault", "kv-dst"),
                ("to_name", "tied-secret"),
                ("enabled", "on"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let copied = dst.current("tied-secret").unwrap();
    assert_eq!(
        copied.tags.get("keyring-reveal").map(String::as_str),
        Some("copy-only"),
        "copy must preserve strictest reveal limit across same-second tied heads"
    );

    // Source has 15 ordinary tags; target already has `keyring-reveal=copy-only`.
    // Copying with `tags=on` would create 16 tags -> must refuse with 422 before writing!
    // The last of them comes after the review, which would refuse it itself.
    let tag_source = |from: usize, to: usize| {
        let mut secrets = w.kv.state.secrets.lock().unwrap();
        let tags = &mut secrets.get_mut("full-tags").unwrap().versions[0].tags;
        for i in from..to {
            tags.insert(format!("t{i}"), "x".into());
        }
    };
    w.kv.state.put("full-tags", "val");
    tag_source(0, 14);
    dst.put("full-tags", "existing");
    dst.secrets
        .lock()
        .unwrap()
        .get_mut("full-tags")
        .unwrap()
        .versions[0]
        .tags
        .insert("keyring-reveal".into(), "copy-only".into());

    let (_, html) = w
        .page("/v/kv-test/secrets/full-tags/copy/review?to_vault=kv-dst&to_name=full-tags&tags=on&enabled=on")
        .await;
    let seen = support::hidden_value(&html, "seen").unwrap();
    tag_source(14, 15);
    let res = w
        .post(
            "/v/kv-test/secrets/full-tags/copy",
            &[
                ("to_vault", "kv-dst"),
                ("to_name", "full-tags"),
                ("tags", "on"),
                ("enabled", "on"),
                ("seen", &seen),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body_text(res).await.contains("15 tags"));
    assert_eq!(
        dst.version_count("full-tags"),
        1,
        "target must not be written when tag limit would be exceeded"
    );
}

#[tokio::test]
async fn import_refuses_row_when_carried_reveal_limit_exceeds_max_tags() {
    let w = support::world().await;
    w.kv.state.put("db-secret", "old");
    w.kv.state
        .secrets
        .lock()
        .unwrap()
        .get_mut("db-secret")
        .unwrap()
        .versions[0]
        .tags
        .insert("keyring-reveal".into(), "copy-only".into());

    // Build a CSV row with 15 ordinary tags (allowed on its own), targeting
    // `db-secret` which carries `keyring-reveal=copy-only` -> 16 tags total.
    let tags_col: String = (0..15)
        .map(|i| format!("k{i}=v"))
        .collect::<Vec<_>>()
        .join(";");
    let csv = format!("name,value,tags\ndb-secret,new-value,\"{tags_col}\"\n");
    let res = w
        .post_multipart(
            "/v/kv-test/secrets/-/import",
            &[support::Part::File("file", "secrets.csv", csv.as_bytes())],
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = body_text(res).await;
    let import_id = html
        .split_once("name=\"import_id\" value=\"")
        .unwrap()
        .1
        .split_once('"')
        .unwrap()
        .0
        .to_owned();

    let res = w
        .post(
            "/v/kv-test/secrets/-/import/confirm",
            &[("import_id", import_id.as_str())],
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = body_text(res).await;
    assert!(
        html.contains("15 tags"),
        "expected tag-limit refusal in results: {html}"
    );
    assert_eq!(
        w.kv.state.version_count("db-secret"),
        1,
        "secret must not be overwritten with 16 tags"
    );
}

#[tokio::test]
async fn adversarial_pagination_cycles_and_stale_bookmarks_are_bounded() {
    let calls = Arc::new(AtomicUsize::new(0));
    let shrink = Arc::new(Mutex::new(false));
    let c_clone = calls.clone();
    let s_clone = shrink.clone();

    // Custom mock Key Vault that can serve:
    // - `/cycle`: a 2-page cycle page1 -> page2 -> page1
    // - `/shrink`: initially 2 pages of 100 items, then shrinks to 1 page of 1 item
    let app = Router::new()
        .route(
            "/cycle/secrets",
            get(
                move |Query(q): Query<HashMap<String, String>>,
                      headers: axum::http::HeaderMap| {
                    let calls = c_clone.clone();
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        let host = headers["host"].to_str().unwrap();
                        let step = q.get("step").map(String::as_str).unwrap_or("1");
                        let next_step = if step == "1" { "2" } else { "1" };
                        json_response(
                            StatusCode::OK,
                            json!({
                                "value": [{"id": format!("http://{host}/cycle/secrets/s-{step}")}],
                                "nextLink": format!("http://{host}/cycle/secrets?api-version=7.5&step={next_step}")
                            }),
                        )
                    }
                },
            ),
        )
        .route(
            "/shrink/secrets",
            get(
                move |Query(q): Query<HashMap<String, String>>,
                      headers: axum::http::HeaderMap| {
                    let shrink = s_clone.clone();
                    async move {
                        let host = headers["host"].to_str().unwrap();
                        let shrunk = *shrink.lock().unwrap();
                        let page: usize = q.get("p").and_then(|s| s.parse().ok()).unwrap_or(1);
                        if shrunk {
                            if page > 1 {
                                // Should never be hit after page 1 prunes stale bookmarks!
                                return json_response(
                                    StatusCode::OK,
                                    json!({
                                        "value": [{"id": format!("http://{host}/shrink/secrets/stale-ghost")}],
                                        "nextLink": null
                                    }),
                                );
                            }
                            return json_response(
                                StatusCode::OK,
                                json!({
                                    "value": [{"id": format!("http://{host}/shrink/secrets/only-one")}],
                                    "nextLink": null
                                }),
                            );
                        }
                        // PER_PAGE = 100 = 4 upstream pages of 25, so 5 upstream
                        // pages yields Keyring page 1 (more=true) + Keyring page 2.
                        let next = (page < 5).then(|| {
                            format!("http://{host}/shrink/secrets?api-version=7.5&p={}", page + 1)
                        });
                        json_response(
                            StatusCode::OK,
                            json!({
                                "value": [{"id": format!("http://{host}/shrink/secrets/s-{page}")}],
                                "nextLink": next
                            }),
                        )
                    }
                },
            ),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let w = support::world_configured(
        vec![("KEYRING_TEST_KEYVAULT_URL", format!("http://{addr}"))],
        |_| {},
    )
    .await;
    let id = w.cookie.split('=').nth(1).unwrap();
    let session = w.state.sessions.get(id).unwrap();

    // 1. 2-page cycle on `collect` (`list`) must fail after <= 3 requests
    //    (init -> step2 -> step1 -> repeat!), NOT MAX_PAGES=1000 requests!
    let cycle_api = SecretsApi {
        azure: &w.state.azure,
        session: &session,
        vault_url: format!("http://{addr}/cycle"),
    };
    let err = cycle_api.list().await.unwrap_err();
    assert!(matches!(err, keyring::azure::AzureError::Unreadable));
    let n_calls = calls.load(Ordering::SeqCst);
    assert!(
        n_calls <= 3,
        "2-page cycle should abort immediately, but made {n_calls} calls"
    );

    // 2. 2-page cycle through the real `/v/cycle/secrets` browse route must also
    //    fail immediately (502 Bad Gateway) without looping or returning duplicates.
    calls.store(0, Ordering::SeqCst);
    let (status, _) = w.page("/v/cycle/secrets").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(calls.load(Ordering::SeqCst) <= 3);

    // 3. Stale bookmark pruning through `/v/shrink/secrets`:
    //    Visit page 1 (bookmarks page 2 at upstream p=5), shrink vault to 1 page,
    //    revisit page 1 -> bookmark for page 2 must be pruned!
    let (status, html) = w.page("/v/shrink/secrets").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("page=2"),
        "page 1 should link to page 2: {html}"
    );
    *shrink.lock().unwrap() = true;
    let (status, html) = w.page("/v/shrink/secrets").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("only-one"));
    assert!(!html.contains("page=2"), "shrunk vault has only 1 page");
    // Requesting `?page=2` now must redirect back to page 1 rather than
    // replaying the stale `p=5` bookmark (`stale-ghost`).
    let res = w.get("/v/shrink/secrets?page=2").await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        support::location(&res),
        "/v/shrink/secrets?q=&tag=&show=&older=&page=1"
    );
    // Adversarial huge `?page=999999` also bounds cleanly and redirects to page 1.
    let res = w.get("/v/shrink/secrets?page=999999").await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        support::location(&res),
        "/v/shrink/secrets?q=&tag=&show=&older=&page=1"
    );

    server.abort();
}

// ===========================================================================
// 3. Concurrent client disconnects, cancellation & RBAC boundary enforcement
// ===========================================================================

#[tokio::test]
async fn disconnected_client_holds_slot_until_write_finishes_and_shutdown_waits() {
    let w = support::world().await;
    w.kv.state.put("db-password", "v1");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = w.app.clone();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        keyring::serve::serve_with(
            listener,
            app,
            async {
                let _ = stop_rx.await;
            },
            keyring::serve::Limits {
                max_connections: 1,
                ..Default::default()
            },
        )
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
            ("tag-value-1", "detached"),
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
    let mut client1 = TcpStream::connect(addr).await.unwrap();
    client1.write_all(request.as_bytes()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), started.notified())
        .await
        .expect("PATCH reached Key Vault");

    // Client 1 disconnects mid-PATCH!
    drop(client1);
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Because max_connections == 1 and the detached write task still holds its
    // Arc<OwnedSemaphorePermit>, a second client CANNOT bypass the connection cap.
    let mut client2 = TcpStream::connect(addr).await.unwrap();
    client2
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let blocked = tokio::time::timeout(Duration::from_millis(200), client2.read(&mut buf)).await;
    assert!(
        blocked.is_err(),
        "detached write must keep holding its connection slot until completion"
    );
    drop(client2);

    // Trigger graceful shutdown while the detached write is still in flight.
    stop_tx.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !server.is_finished(),
        "graceful shutdown must wait for the detached mid-write task"
    );

    // Resume Key Vault: the detached write completes, releases its lock & slot,
    // and the server shuts down cleanly.
    resume.notify_one();
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("server exited cleanly after detached write finished")
        .unwrap();
    assert_eq!(
        w.kv.state
            .current("db-password")
            .unwrap()
            .tags
            .get("team")
            .map(String::as_str),
        Some("detached")
    );
    // Write claim was released cleanly.
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/delete",
            &[("confirm_name", "db-password")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn arm_rbac_pagination_blocks_cycles_and_malicious_next_links() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mode = Arc::new(Mutex::new("cycle"));
    let c_clone = calls.clone();
    let m_clone = mode.clone();

    let app = Router::new().route(
        "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv/providers/Microsoft.Authorization/roleAssignments",
        get(
            move |Query(q): Query<HashMap<String, String>>, headers: axum::http::HeaderMap| {
                let calls = c_clone.clone();
                let mode = m_clone.clone();
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let host = headers["host"].to_str().unwrap();
                    let m = *mode.lock().unwrap();
                    let next = match m {
                        "cycle" => {
                            let step = q.get("step").map(String::as_str);
                            let next_step = match step {
                                None | Some("1") => "2",
                                _ => "1",
                            };
                            Some(format!(
                                "http://{host}/subscriptions/s1/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&step={next_step}"
                            ))
                        }
                        "traversal" => Some(format!(
                            "http://{host}/subscriptions/s1/../evil/roleAssignments"
                        )),
                        "no_slashes_traversal" => Some(format!(
                            "http:{host}/subscriptions/s1/../evil/roleAssignments"
                        )),
                        "backslash" => Some(format!(
                            "http://{host}/subscriptions/s1\\evil"
                        )),
                        "empty" => Some(String::new()),
                        _ => None,
                    };
                    json_response(
                        StatusCode::OK,
                        json!({
                            "value": [{
                                "properties": {
                                    "scope": "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv",
                                    "roleDefinitionId": "/subscriptions/s1/providers/Microsoft.Authorization/roleDefinitions/4633458b-17de-408a-b874-0445c86b69e6",
                                    "principalId": "p1",
                                    "principalType": "User"
                                }
                            }],
                            "nextLink": next
                        }),
                    )
                }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let w = support::world().await;
    let id = w.cookie.split('=').nth(1).unwrap();
    let session = w.state.sessions.get(id).unwrap();
    let mgmt = format!("http://{addr}");
    let scope = "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv";

    // Cycle mode follows initial -> step=2 -> step=1 (3 requests), then rejects
    // the repeated step=2 link with AzureError::Unreadable instead of truncating.
    let err = keyring::azure::authz::role_assignments(&w.state.azure, &session, &mgmt, scope)
        .await
        .unwrap_err();
    assert!(
        matches!(err, keyring::azure::AzureError::Unreadable),
        "expected Unreadable on cycle, got {err:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    // Dot-segment traversal (with or without `://`) and backslashes are rejected
    // with AzureError::Unreadable after 1 request.
    for m in ["traversal", "no_slashes_traversal", "backslash"] {
        calls.store(0, Ordering::SeqCst);
        *mode.lock().unwrap() = m;
        let err = keyring::azure::authz::role_assignments(&w.state.azure, &session, &mgmt, scope)
            .await
            .unwrap_err();
        assert!(
            matches!(err, keyring::azure::AzureError::Unreadable),
            "expected Unreadable for {m}, got {err:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1, "must not follow {m}");
    }

    // Empty nextLink is treated as normal completion.
    calls.store(0, Ordering::SeqCst);
    *mode.lock().unwrap() = "empty";
    let rows = keyring::azure::authz::role_assignments(&w.state.azure, &session, &mgmt, scope)
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(rows.len(), 1);

    server.abort();
}

#[test]
fn rbac_boundaries_and_wildcard_data_actions() {
    let vault =
        "/subscriptions/s1/resourceGroups/rg-app/providers/Microsoft.KeyVault/vaults/kv-prod";
    // Empty target or malformed root-like slashes never match.
    assert!(!applies_at("/", ""));
    assert!(!applies_at("/", "relative/path"));
    assert!(!applies_at("///", vault));
    assert!(!applies_at("", vault));
    assert!(!applies_at(
        "/providers/Microsoft.Management/managementGroups/root",
        ""
    ));
    assert!(!applies_at(
        "/providers/Microsoft.Management/managementGroups/root",
        "/"
    ));
    assert!(!applies_at(
        "/providers/Microsoft.Management/managementGroups/",
        vault
    ));
    assert!(applies_at("/", vault));
    assert!(applies_at(
        "/providers/Microsoft.Management/managementGroups/root",
        vault
    ));

    // Wildcard custom roles covering Key Vault data actions must be detected.
    let def = |actions: &[&str], not_actions: &[&str]| RoleDefinition {
        name: "11111111-1111-1111-1111-111111111111".into(),
        role_name: "Custom".into(),
        sets: vec![PermissionSet {
            data_actions: actions.iter().map(|s| (*s).to_owned()).collect(),
            not_data_actions: not_actions.iter().map(|s| (*s).to_owned()).collect(),
            ..PermissionSet::default()
        }],
    };
    for wildcard in [
        "*",
        "*/*",
        "Microsoft.KeyVault*",
        "Microsoft.KeyVault/vaults/secrets/*",
        "*/vaults/secrets/getSecret/action",
        "*/vaults/keys/read",
        "*/vaults/keys/sign/action",
    ] {
        assert!(
            def(&[wildcard], &[]).has_key_vault_data_actions(),
            "wildcard {wildcard:?} grants Key Vault data access"
        );
    }
    for unrelated in [
        "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read",
        "*/storageAccounts/blobServices/containers/blobs/read",
        "Microsoft.Sql/servers/databases/*",
        "",
    ] {
        assert!(
            !def(&[unrelated], &[]).has_key_vault_data_actions(),
            "unrelated {unrelated:?} must not match Key Vault"
        );
    }
    // One of many is enough, wherever it is in the list.
    let storage = "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read";
    let read = "Microsoft.KeyVault/vaults/secrets/getSecret/action";
    for both in [[storage, read], [read, storage]] {
        assert!(def(&both, &[]).has_key_vault_data_actions(), "{both:?}");
        assert!(
            !def(&both, &[read]).has_key_vault_data_actions(),
            "{both:?}"
        );
    }
    // Wildcard role whose Key Vault access is completely excluded by notDataActions
    // must NOT be classified as having Key Vault data actions.
    assert!(
        !def(
            &["*/vaults/keys/read"],
            &["Microsoft.KeyVault/vaults/keys/read"]
        )
        .has_key_vault_data_actions()
    );
    // Partial exclusion still leaves remaining Key Vault actions active.
    assert!(
        def(
            &["Microsoft.KeyVault/vaults/secrets/*"],
            &["Microsoft.KeyVault/vaults/secrets/getSecret/action"]
        )
        .has_key_vault_data_actions()
    );

    // notDataActions narrows only its own role set, never another role set.
    let get = "Microsoft.KeyVault/vaults/secrets/getSecret/action";
    let restricted = PermissionSet {
        data_actions: vec!["Microsoft.KeyVault/vaults/secrets/*".into()],
        not_data_actions: vec!["Microsoft.KeyVault/vaults/secrets/getSecret/*".into()],
        ..Default::default()
    };
    let explicit = PermissionSet {
        data_actions: vec![get.into()],
        ..Default::default()
    };
    assert!(!restricted.allows_data_action(get));
    assert!(
        Permissions {
            sets: vec![restricted, explicit]
        }
        .allows_data_action(get)
    );
}

#[tokio::test]
async fn cert_upload_refuses_when_carried_reveal_limit_exceeds_max_tags() {
    const PLAIN: &[u8] = include_bytes!("fixtures/test-plain.pfx");
    let w = support::world().await;
    // Existing certificate carries `keyring-reveal=none`.
    w.kv.state.add_cert("web-tls", false, "x");
    w.kv.state
        .certs
        .lock()
        .unwrap()
        .get_mut("web-tls")
        .unwrap()
        .versions
        .last_mut()
        .unwrap()
        .tags
        .insert("keyring-reveal".into(), "none".into());

    // Upload a new version with 15 unrelated tags; carrying `keyring-reveal=none`
    // would produce 16 tags, which must fail closed with 422 before importing.
    let names: Vec<String> = (1..=15).map(|i| format!("tag-name-{i}")).collect();
    let vals: Vec<String> = (1..=15).map(|i| format!("tag-value-{i}")).collect();
    let keys: Vec<String> = (1..=15).map(|i| format!("k{i}")).collect();
    let mut parts: Vec<support::Part<'_>> = vec![
        support::Part::File("file", "web.pfx", PLAIN),
        support::Part::Text("name", "web-tls"),
        support::Part::Text("enabled", "on"),
        support::Part::Text("exportable", "on"),
        support::Part::Text("password", "test-password"),
    ];
    for i in 0..15 {
        parts.push(support::Part::Text(&names[i], &keys[i]));
        parts.push(support::Part::Text(&vals[i], "v"));
    }
    // The check page says so, and the confirmation does when that page couldn't
    // see what the certificate has.
    let upload = "/v/kv-test/certificates/-/upload";
    let res = w.post_multipart(upload, &parts).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let unseen = (
        axum::http::Method::GET,
        "/certificates/web-tls".to_owned(),
        500,
        "InternalServerError",
    );
    w.kv.state.fail_each.lock().unwrap().push(unseen);
    let res = w.post_multipart(upload, &parts).await;
    w.kv.state.fail_each.lock().unwrap().clear();
    assert_eq!(res.status(), StatusCode::OK);
    let html = body_text(res).await;
    let id = support::hidden_value(&html, "upload_id").unwrap();

    let res = w
        .post(
            "/v/kv-test/certificates/-/upload/confirm",
            &[("upload_id", id.as_str())],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        w.kv.state.imports.lock().unwrap().is_empty(),
        "certificate import must not be called when carried reveal limit exceeds MAX_TAGS"
    );
}

#[tokio::test]
async fn cert_mutation_reconciles_completed_pending_claim_without_revisiting_detail() {
    let w = support::world().await;
    *w.kv.state.cert_extra.hold_self_signed.lock().unwrap() = true;
    let res = w
        .post(
            "/v/kv-test/certificates/-/new",
            &[
                ("name", "live-tls"),
                ("common_name", "live.example.com"),
                ("validity_months", "12"),
                ("issuer", "Self"),
                ("key", "RSA-2048"),
                ("format", "pfx"),
                ("exportable", "on"),
                ("renewal", "auto"),
                ("renew_days", "30"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);

    // While issuance is still inProgress, saving renewal MUST fail closed with 409.
    let res = w
        .post_seen(
            "/v/kv-test/certificates/live-tls/renewal",
            &[("renewal", "auto"), ("renew_days", "21")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::CONFLICT);

    // Once Key Vault finishes issuance, mutating directly WITHOUT revisiting
    // GET /certificates/live-tls reconciles the pending claim and succeeds.
    *w.kv.state.cert_extra.hold_self_signed.lock().unwrap() = false;
    let res = w
        .post_seen(
            "/v/kv-test/certificates/live-tls/renewal",
            &[("renewal", "auto"), ("renew_days", "21")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}
