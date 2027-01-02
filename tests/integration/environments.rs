//! Multi-environment collaboration: environment grouping, parity matrix, CSV
//! export, sibling links on secret detail pages, and writing distinct values
//! across multiple environments in one audited workflow.

use crate::support;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use serde_json::json;
use support::keyvault::KvState;
use tower::ServiceExt;

const DAY: i64 = 86_400;

struct MultiEnvWorld {
    app: axum::Router,
    cookie: String,
    csrf: String,
    state: keyring::AppState,
    dev: Arc<KvState>,
    test: Arc<KvState>,
    prod: Arc<KvState>,
    arm: support::MockArm,
}

async fn multi_world(extra: &[(&'static str, &'static str)]) -> MultiEnvWorld {
    let idp = support::start_idp().await;
    let arm = support::start_arm().await;

    let dev = Arc::new(KvState::default());
    let test = Arc::new(KvState::default());
    let prod = Arc::new(KvState::default());

    let kv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kv_url = format!("http://{}", kv_listener.local_addr().unwrap());
    let kv_app = support::keyvault::several_vaults(vec![
        ("kv-payments-dev", dev.clone()),
        ("kv-payments-test", test.clone()),
        ("kv-payments-prod", prod.clone()),
    ]);
    tokio::spawn(async move { axum::serve(kv_listener, kv_app).await.unwrap() });

    let mut row_prod = support::vault_row("kv-payments-prod", "sub-prod", true);
    row_prod["tags"] = json!({"app": "payments", "env": "prod"});
    let mut row_test = support::vault_row("kv-payments-test", "sub-nonprod", true);
    row_test["tags"] = json!({"app": "payments", "env": "test"});
    let mut row_dev = support::vault_row("kv-payments-dev", "sub-nonprod", true);
    row_dev["tags"] = json!({"app": "payments", "env": "dev"});
    // Deliberately unsorted so promotion ordering (dev -> test -> prod) is verified.
    *arm.state.vaults.lock().unwrap() = vec![row_prod, row_test, row_dev];
    *arm.state.subscriptions.lock().unwrap() = vec![
        json!({"id": "/subscriptions/sub-prod", "subscriptionId": "sub-prod", "name": "Prod"}),
        json!({"id": "/subscriptions/sub-nonprod", "subscriptionId": "sub-nonprod", "name": "NonProd"}),
    ];

    let mut env = std::collections::HashMap::from([
        ("ENTRA_TENANT_ID", support::TENANT.to_owned()),
        ("ENTRA_CLIENT_ID", support::CLIENT_ID.to_owned()),
        ("ENTRA_CLIENT_SECRET", support::CLIENT_SECRET.to_owned()),
        ("ENTRA_AUTHORITY_HOST", idp.authority()),
        ("KEYRING_TEST_MANAGEMENT_URL", arm.url()),
        ("KEYRING_TEST_KEYVAULT_URL", kv_url),
        ("KEYRING_TEST_LOGANALYTICS_URL", arm.url()),
        ("APP_BASE_URL", "http://localhost:3000".to_owned()),
        (
            "SESSION_SECRET",
            "0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
        ),
    ]);
    for (k, v) in extra {
        env.insert(k, (*v).to_owned());
    }
    let config = keyring::config::Config::from_lookup(|k| {
        env.get(k).cloned().or_else(|| support::nowhere(k))
    })
    .unwrap();
    let state = keyring::AppState::new(config);
    let session_id = state.sessions.create(
        keyring::auth::session::User {
            name: "Alex Taylor".into(),
            username: Some("alex@example.com".into()),
            subject: keyring::auth::session::UserId {
                sub: "sub-alex".into(),
                oid: Some(support::USER_OID.into()),
                tid: Some(support::TENANT.into()),
            },
        },
        keyring::auth::session::UserTokens {
            access_token: keyring::secret::Secret::new("user-token"),
            expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(3600),
            refresh_token: None,
        },
    );
    let csrf = state.sessions.get(&session_id).unwrap().csrf_token();
    let app = keyring::app(state.clone());
    MultiEnvWorld {
        app,
        state,
        cookie: format!("keyring_session={session_id}"),
        csrf,
        dev,
        test,
        prod,
        arm,
    }
}

impl MultiEnvWorld {
    async fn get(&self, path: &str) -> (StatusCode, String) {
        let res = self
            .app
            .clone()
            .oneshot(
                Request::get(path)
                    .header("cookie", &self.cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = res.status();
        let text = support::body_text(res).await;
        (status, text)
    }

    async fn post(&self, path: &str, pairs: &[(&str, &str)]) -> (StatusCode, String) {
        let mut form: Vec<(&str, &str)> = vec![("csrf", &self.csrf)];
        form.extend_from_slice(pairs);
        let body = form
            .into_iter()
            .map(|(k, v)| {
                format!(
                    "{}={}",
                    keyring::auth::return_to::encode(k),
                    keyring::auth::return_to::encode(v)
                )
            })
            .collect::<Vec<_>>()
            .join("&");
        let res = self
            .app
            .clone()
            .oneshot(
                Request::post(path)
                    .header("cookie", &self.cookie)
                    .header("origin", "http://localhost:3000")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = res.status();
        let text = support::body_text(res).await;
        (status, text)
    }
}

#[tokio::test]
async fn matrix_discovers_groups_spots_missing_and_drift_and_never_reads_values() {
    let w = multi_world(&[]).await;
    let now = keyring::azure::secrets::now_ts();

    // Missing in prod
    w.dev
        .put_with("new-feature-key", "dev-secret-never-shown", |v| {
            v.tags.insert("owner".into(), "alex@example.com".into());
        });
    w.test
        .put_with("new-feature-key", "test-secret-never-shown", |v| {
            v.tags.insert("owner".into(), "alex@example.com".into());
        });

    // In sync across all three
    for (kv, val) in [
        (&w.dev, "dev-db-val"),
        (&w.test, "test-db-val"),
        (&w.prod, "prod-db-val"),
    ] {
        kv.put_with("db-password", val, |v| {
            v.created = now - 5 * DAY;
            v.exp = Some(now + 90 * DAY);
            v.tags.insert("owner".into(), "team@example.com".into());
        });
    }

    // Owner drift between dev/test and prod
    w.dev.put_with("stripe-key", "dev-stripe", |v| {
        v.tags.insert("owner".into(), "dev-team@example.com".into());
    });
    w.test.put_with("stripe-key", "test-stripe", |v| {
        v.tags.insert("owner".into(), "dev-team@example.com".into());
    });
    w.prod.put_with("stripe-key", "prod-stripe", |v| {
        v.tags
            .insert("owner".into(), "prod-team@example.com".into());
    });

    let (status, html) = w.get("/environments").await;
    assert_eq!(status, StatusCode::OK);
    // Promotion order: dev before test before prod.
    let p_dev = html.find("kv-payments-dev").unwrap();
    let p_test = html.find("kv-payments-test").unwrap();
    let p_prod = html.find("kv-payments-prod").unwrap();
    assert!(
        p_dev < p_test && p_test < p_prod,
        "dev -> test -> prod order"
    );
    assert!(html.contains("Missing in an environment"));
    assert!(html.contains("Metadata differs"));
    assert!(html.contains("Owner differs"));
    assert!(html.contains("In sync"));
    // Direct create & copy links for missing secret in prod.
    assert!(
        html.contains("/v/kv-payments-prod/secrets/-/new?name=new-feature-key"),
        "create link pre-fills secret name"
    );
    assert!(
        html.contains("/v/kv-payments-dev/secrets/new-feature-key/copy?to_vault=kv-payments-prod"),
        "copy link pre-fills target vault"
    );

    // No secret values were read or rendered!
    for sentinel in [
        "dev-secret-never-shown",
        "test-secret-never-shown",
        "dev-db-val",
        "prod-db-val",
    ] {
        assert!(
            !html.contains(sentinel),
            "matrix must never render a secret value"
        );
    }
    for (label, kv) in [("dev", &w.dev), ("test", &w.test), ("prod", &w.prod)] {
        let log = kv.log.lock().unwrap();
        assert!(
            log.iter().all(|req| !req.contains("/secrets/db-password")),
            "{label} should only list properties, never read values: {log:?}"
        );
    }

    // CSV export works and includes parity and drift notes, never values.
    let (status, csv) = w.get("/environments.csv").await;
    assert_eq!(status, StatusCode::OK);
    assert!(csv.contains("new-feature-key,Missing in an environment"));
    assert!(csv.contains("stripe-key,Metadata differs,Owner differs"));
    assert!(!csv.contains("prod-db-val"));

    // Filter by parity=missing shows only new-feature-key.
    let (status, filtered) = w
        .get(
            "/environments?vaults=kv-payments-dev,kv-payments-test,kv-payments-prod&parity=missing",
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(filtered.contains("new-feature-key"));
    assert!(!filtered.contains(">db-password<"));

    // Filter by Owned by me (alex@example.com) shows only new-feature-key.
    let (status, mine) = w
        .get("/environments?vaults=kv-payments-dev,kv-payments-test,kv-payments-prod&mine=1")
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(mine.contains("new-feature-key"));
    assert!(!mine.contains(">db-password<"));
}

#[tokio::test]
async fn empty_comparisons_distinguish_empty_partial_and_unread_lists() {
    let w = multi_world(&[]).await;
    let (_, html) = w.get("/environments").await;
    assert!(html.contains("Total secrets"));
    assert!(html.contains("No secrets found in the selected vaults."));
    assert!(html.contains("to add a secret"));

    *w.prod.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    let (_, html) = w.get("/environments").await;
    assert!(html.contains("2 of 3 vaults read"));
    assert!(html.contains("Secrets seen"));
    assert!(html.contains("No secrets found in the vaults read."));
    assert!(!html.contains("Total secrets") && !html.contains("to add a secret"));
    let (_, csv) = w.get("/environments.csv").await;
    assert!(csv.contains("Coverage,PARTLY READ,2 of 3 vaults read"));
    assert!(csv.contains("kv-payments-prod,NOT READ,"));

    for vault in [&w.dev, &w.test] {
        *vault.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    }
    let (_, html) = w.get("/environments").await;
    assert!(html.contains("0 of 3 vaults read"));
    assert!(html.contains("Secret count unknown"));
    assert!(!html.contains("tile-n") && !html.contains("No secrets found"));
    assert!(!html.contains("to add a secret"));
    let (_, csv) = w.get("/environments.csv").await;
    assert!(csv.contains("Coverage,NOT READ,0 of 3 vaults read"));
    for name in ["dev", "test", "prod"] {
        assert!(csv.contains(&format!("kv-payments-{name},NOT READ,")));
    }
}

#[tokio::test]
async fn unreadable_vault_shows_not_read_instead_of_missing() {
    let w = multi_world(&[]).await;
    w.dev.put("api-token", "dev-val");
    *w.prod.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));

    let (status, html) = w.get("/environments").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Couldn&#x27;t read") || html.contains("Couldn't read"));
    assert!(html.contains(">Not read<"));
    let (_, csv) = w.get("/environments.csv").await;
    assert!(csv.contains("kv-payments-prod,NOT READ,"));
    // However Azure spells its name.
    let w = multi_world(&[]).await;
    w.arm.state.vaults.lock().unwrap()[0]["name"] = json!("KV-Payments-Prod");
    w.dev.put("api-token", "dev-val");
    *w.prod.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    let (_, html) = w.get("/environments").await;
    assert!(html.contains(">Not read<"), "{html}");
    let (_, csv) = w.get("/environments.csv").await;
    assert!(csv.contains("KV-Payments-Prod,NOT READ,"), "{csv}");

    // The same in the other two, and nobody knows about production, so it
    // is no more than in sync where it was read.
    let w = multi_world(&[]).await;
    w.dev.put("api-token", "dev-val");
    w.test.put("api-token", "test-val");
    *w.prod.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    let (_, html) = w.get("/environments").await;
    assert!(
        html.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .contains("env-parity\"> In sync where read"),
        "{html}"
    );
    assert!(
        html.contains("tile-label\">In sync where read</span>"),
        "{html}"
    );
    assert!(!html.contains("badge-ok\">In sync"), "{html}");
    let (_, csv) = w.get("/environments.csv").await;
    assert!(csv.contains("api-token,In sync where read,"), "{csv}");
}

#[tokio::test]
async fn secret_detail_shows_sibling_environments_and_prefill_links_work() {
    let w = multi_world(&[]).await;
    w.dev.put("shared-api-key", "dev-v1");
    w.test.put("shared-api-key", "test-v1");

    let (status, html) = w.get("/v/kv-payments-dev/secrets/shared-api-key").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Across environments"));
    assert!(html.contains("kv-payments-test"));
    assert!(html.contains("kv-payments-prod"));
    assert!(html.contains(">Missing<"));
    assert!(html.contains("/v/kv-payments-prod/secrets/-/new?name=shared-api-key"));
    assert!(
        html.contains("/v/kv-payments-dev/secrets/shared-api-key/copy?to_vault=kv-payments-prod")
    );

    // The link says where the copy goes, not "this vault".
    for (env, vault) in [("test", "kv-payments-test"), ("prod", "kv-payments-prod")] {
        let link = format!(">Copy to {env}<span class=\"visually-hidden\">: {vault}</span></a>");
        assert!(html.contains(&link), "{html}");
    }

    // Following the pre-filled Create link populates #name.
    let (status, new_html) = w
        .get("/v/kv-payments-prod/secrets/-/new?name=shared-api-key")
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(new_html.contains("value=\"shared-api-key\""));

    // Following the pre-filled Copy link pre-selects kv-payments-prod.
    let (status, copy_html) = w
        .get("/v/kv-payments-dev/secrets/shared-api-key/copy?to_vault=kv-payments-prod&to_name=shared-api-key")
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(copy_html.contains("value=\"kv-payments-prod\" selected"));
}

/// Two vaults are a group already.
#[tokio::test]
async fn a_pair_of_vaults_has_the_panel() {
    let w = multi_world(&[]).await;
    w.arm
        .state
        .vaults
        .lock()
        .unwrap()
        .retain(|v| v["name"] != "kv-payments-test");
    w.dev.put("api-key", "x");
    let (_, html) = w.get("/v/kv-payments-dev/secrets/api-key").await;
    assert!(html.contains("id=\"env-siblings-caption\""), "{html}");
    assert!(html.contains(">Copy to prod<"), "{html}");
    // One isn't.
    w.arm
        .state
        .vaults
        .lock()
        .unwrap()
        .retain(|v| v["name"] == "kv-payments-dev");
    let (_, html) = w.get("/v/kv-payments-prod/secrets/api-key").await;
    assert!(!html.contains("id=\"env-siblings-caption\""), "{html}");
}

/// A secret's page and the Set form ask the other vaults for one name each,
/// however much is in them, and a vault that doesn't answer holds neither up.
#[tokio::test]
async fn other_environments_are_asked_for_the_one_name() {
    let mut w = multi_world(&[]).await;
    for kv in [&w.dev, &w.test, &w.prod] {
        kv.put("api-key", "x");
        kv.put("other", "x");
    }
    w.test.put_with("api-key", "x", |v| v.enabled = false);
    let page = "/v/kv-payments-dev/secrets/api-key";
    let form = "/environments/set?vaults=kv-payments-dev,kv-payments-test&name=api-key";
    for (path, vaults) in [(page, &[&w.test, &w.prod][..]), (form, &[&w.dev, &w.test])] {
        for kv in [&w.dev, &w.test, &w.prod] {
            kv.log.lock().unwrap().clear();
        }
        let (status, html) = w.get(path).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("Disabled") || html.contains("will add a new version"));
        for kv in vaults {
            let log = kv.log.lock().unwrap();
            assert_eq!(log.len(), 1, "{path}: {log:?}");
            assert!(log[0].ends_with("/secrets/api-key/versions"), "{log:?}");
        }
    }

    w.state.fanout = keyring::azure::fanout::Limits {
        concurrency: 8,
        vault_timeout: std::time::Duration::from_millis(300),
        deadline: std::time::Duration::from_millis(400),
    };
    w.app = keyring::app(w.state.clone());
    *w.prod.delay.lock().unwrap() = std::time::Duration::from_secs(60);
    let (status, html) = w.get(page).await;
    assert_eq!(status, StatusCode::OK);
    let unread = html.matches(">Not read<").count();
    assert_eq!(unread, 4, "one vault's four cells: {html}");
    assert!(html.contains("Disabled"), "the others still show");
}

/// What the results page makes of each answer that a vault can give, and
/// where it leads. The other vault is written all the same.
#[tokio::test]
async fn each_answer_of_a_vault_is_said_as_what_it_is() {
    let get = Method::GET;
    let put = Method::PUT;
    let versions = "/secrets/api-key/versions";
    let here = "/v/kv-payments-prod";
    for (method, path, status, code, outcome, says, leads) in [
        (
            &put,
            "$",
            403,
            "ForbiddenByRbac",
            "Refused",
            "Needs Key Vault Secrets Officer",
            "/my-access",
        ),
        (
            &get,
            versions,
            403,
            "ForbiddenByRbac",
            "Refused",
            "Needs Key Vault Secrets Officer",
            "/my-access",
        ),
        (
            &get,
            versions,
            500,
            "InternalError",
            "Failed",
            "wasn&#39;t written",
            "",
        ),
        (
            &put,
            "$",
            409,
            "ObjectIsDeletedButRecoverable",
            "Deleted",
            "A deleted secret called api-key",
            "/secrets/-/deleted",
        ),
        (
            &put,
            "$",
            409,
            "ObjectIsBeingRecovered",
            "Failed",
            "is being recovered",
            "",
        ),
        (
            &put,
            "$",
            409,
            "ObjectIsBeingDeleted",
            "Failed",
            "is being deleted",
            "",
        ),
        (
            &put,
            "$",
            409,
            "Conflict",
            "Failed",
            "Key Vault is busy with a secret",
            "",
        ),
        (
            &put,
            "$",
            400,
            "BadParameter",
            "Failed",
            "Key Vault refused it (BadParameter)",
            "",
        ),
        (
            &put,
            "$",
            500,
            "InternalError",
            "Unknown",
            "",
            "/secrets/api-key",
        ),
    ] {
        let w = multi_world(&[]).await;
        let part = if path == "$" {
            "/secrets/api-key$"
        } else {
            path
        };
        let fault = (method.clone(), part.to_owned(), status, code);
        w.prod.fail_each.lock().unwrap().push(fault);
        let (got, html) = w
            .post(
                "/environments/set",
                &[
                    ("vaults", "kv-payments-dev,kv-payments-prod"),
                    ("name", "api-key"),
                    ("env-vault-1", "kv-payments-dev"),
                    ("env-val-1", "for-dev"),
                    ("env-vault-2", "kv-payments-prod"),
                    ("env-val-2", "for-prod"),
                    ("enabled", "1"),
                ],
            )
            .await;
        let said = format!("{method} {path} {status} {code}");
        assert_eq!(got, StatusCode::OK, "{said}");
        assert_eq!(w.dev.version_count("api-key"), 1, "{said}");
        let row = html.split("item-name\">kv-payments-prod<").nth(1).unwrap();
        let row = row.split("</tr>").next().unwrap();
        assert!(row.contains(&format!(">{outcome}</span>")), "{said}: {row}");
        assert!(row.contains(says), "{said}: {row}");
        let link = format!("href=\"{here}{leads}\"");
        assert_eq!(row.contains("href="), !leads.is_empty(), "{said}: {row}");
        assert!(leads.is_empty() || row.contains(&link), "{said}: {row}");
        // This form is spent, so what failed has a new one, for it alone.
        let again = "href=\"/environments/set?vaults=kv-payments-prod&#38;name=api-key\"";
        assert_eq!(html.contains(again), outcome == "Failed", "{said}: {html}");
        assert!(
            !html.contains("private detail"),
            "{said}: Azure's own words"
        );
    }
}

/// Beside a secret, each other environment has what is known of it there. A
/// vault that couldn't be read isn't said to have no expiry and no owner, nor
/// is a certificate's own secret.
#[tokio::test]
async fn an_environment_that_wasnt_read_isnt_said_to_have_none() {
    let w = multi_world(&[]).await;
    w.dev.put("api-key", "x");
    w.test.add_cert("api-key", true, "UEZY");
    let refused = (Method::GET, "/versions".to_owned(), 403, "ForbiddenByRbac");
    w.prod.fail_each.lock().unwrap().push(refused);
    let list = (Method::GET, "/secrets$".to_owned(), 403, "ForbiddenByRbac");
    w.prod.fail_each.lock().unwrap().push(list);
    let (status, html) = w.get("/v/kv-payments-dev/secrets/api-key").await;
    assert_eq!(status, StatusCode::OK);
    let row = |vault: &str| -> String {
        let table = html.split("id=\"env-siblings-caption\"").nth(1).unwrap();
        let row = table.split("<tr>").find(|r| r.contains(vault)).unwrap();
        row.split("</tr>").next().unwrap().to_owned()
    };
    let prod = row("kv-payments-prod");
    assert_eq!(prod.matches(">Not read<").count(), 4, "{prod}");
    let test = row("kv-payments-test");
    assert!(test.contains(">Belongs to a certificate<"), "{test}");
    assert_eq!(test.matches(">On the certificate<").count(), 3, "{test}");
    assert!(!prod.contains(">None<") && !test.contains(">None<"));
    // One that was read, and has none, does say so.
    assert!(row("kv-payments-dev").contains(">None<"));
}

/// What the form was checked against may be a minute old, so each vault's
/// secret is looked at again just before it is written. One that would end up
/// with too many tags, or with no owner where one is needed, is left as it
/// is, and the other vault is written.
#[tokio::test]
async fn a_vault_that_changed_since_the_form_is_checked_again() {
    let owned = |v: &mut support::keyvault::Version| {
        v.tags.insert("owner".into(), "ops@example.com".into());
    };
    for (what, says) in [
        ("tags", "would pass Key Vault&#39;s 15 tags"),
        ("owner", "It has no owner to keep"),
    ] {
        let w = multi_world(&[("KEYRING_REQUIRE_OWNER", "true")]).await;
        w.dev.put_with("api-key", "old", owned);
        w.prod.put_with("api-key", "old", owned);
        // Both are read, and kept, as they are now.
        let (_, html) = w.get("/search?q=api-key").await;
        assert!(html.contains("api-key"), "{html}");
        {
            let mut secrets = w.prod.secrets.lock().unwrap();
            let v = secrets.get_mut("api-key").unwrap();
            let tags = &mut v.versions.last_mut().unwrap().tags;
            match what {
                "tags" => (0..14).for_each(|n| {
                    tags.insert(format!("t{n}"), "x".into());
                }),
                _ => tags.clear(),
            }
        }
        let (status, html) = w
            .post(
                "/environments/set",
                &[
                    ("vaults", "kv-payments-dev,kv-payments-prod"),
                    ("name", "api-key"),
                    ("env-vault-1", "kv-payments-dev"),
                    ("env-val-1", "for-dev"),
                    ("env-vault-2", "kv-payments-prod"),
                    ("env-val-2", "for-prod"),
                    ("description", "One more tag"),
                    ("enabled", "1"),
                ],
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{what}: {html}");
        assert!(html.contains(says), "{what}: {html}");
        let now = |v: &support::keyvault::KvState| v.current("api-key").unwrap().value;
        assert_eq!(
            (now(&w.dev), now(&w.prod)),
            ("for-dev".into(), "old".into())
        );
    }
}

/// What can't be right in any vault is said on the form, by the field it is
/// about, and nothing is written.
#[tokio::test]
async fn what_no_vault_would_take_is_said_on_the_form() {
    let w = multi_world(&[]).await;
    let tags: Vec<(String, String)> = (1..=15)
        .flat_map(|n| {
            let name = (format!("tag-name-{n}"), format!("t{n}"));
            [name, (format!("tag-value-{n}"), "x".to_owned())]
        })
        .collect();
    let too_many: Vec<(&str, &str)> = tags.iter().map(|(k, v)| (&**k, &**v)).collect();
    let too_many = [
        &too_many[..],
        &[("tag-rows", "15"), ("description", "A note")],
    ]
    .concat();
    for (field, more, says) in [
        (
            "expires",
            vec![("not_before", "2099-02-01"), ("expires", "2099-01-31")],
            "The expiry date must be after the active from date.",
        ),
        (
            "tags",
            too_many,
            "Key Vault allows at most 15 tags on a secret",
        ),
    ] {
        let mut fields = vec![
            ("vaults", "kv-payments-dev,kv-payments-prod"),
            ("name", "api-key"),
            ("env-vault-1", "kv-payments-dev"),
            ("env-val-1", "for-dev"),
            ("enabled", "1"),
        ];
        fields.extend(more);
        let (status, html) = w.post("/environments/set", &fields).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{field}");
        let link = format!("<a href=\"#{field}\">{says}");
        assert!(html.contains(&link), "{field}: {html}");
        assert!(html.contains(&format!("id=\"{field}\"")), "{field}: {html}");
        assert!(html.contains(&format!("id=\"{field}-error\"")), "{field}");
        assert!(w.dev.current("api-key").is_none());
    }
}

/// The form says what each vault has. A value set, or a secret made, by
/// somebody else since then isn't replaced by one that was meant for that.
#[tokio::test]
async fn a_value_set_since_the_form_was_opened_is_kept() {
    let vaults = "kv-payments-dev,kv-payments-prod";
    let open = format!("/environments/set?vaults={vaults}&name=api-key");
    let fields = |html: &str| -> Vec<(String, String)> {
        let kept = ["vaults", "saw_name", "env-saw-1", "env-saw-2"].map(|f| {
            let value = support::hidden_value(html, f).unwrap_or_else(|| panic!("{f}: {html}"));
            (f.to_owned(), value)
        });
        let typed = [
            ("name", "api-key"),
            ("env-vault-1", "kv-payments-dev"),
            ("env-val-1", "for-dev"),
            ("env-vault-2", "kv-payments-prod"),
            ("env-val-2", "for-prod"),
            ("enabled", "1"),
        ];
        let typed = typed.map(|(k, v)| (k.to_owned(), v.to_owned()));
        kept.into_iter().chain(typed).collect()
    };
    for there in [false, true] {
        let w = multi_world(&[]).await;
        if there {
            w.prod.put("api-key", "old");
        }
        let (_, html) = w.get(&open).await;
        let first = fields(&html);
        let saw = &first.iter().find(|(k, _)| k == "env-saw-2").unwrap().1;
        assert_eq!(saw == "none", !there, "{saw}");
        w.prod.put("api-key", "a colleague's");
        let f: Vec<_> = first.iter().map(|(k, v)| (&**k, &**v)).collect();
        let (_, html) = w.post("/environments/set", &f).await;
        let now = |v: &support::keyvault::KvState| v.current("api-key").unwrap().value;
        assert_eq!(now(&w.dev), "for-dev", "{html}");
        assert_eq!(now(&w.prod), "a colleague's", "{html}");
        assert!(html.contains(">Changed since<"), "{html}");
        let why = if there {
            "set a new value"
        } else {
            "created it"
        };
        assert!(html.contains(&format!("Somebody {why} here")), "{html}");
        // The form again, for that vault, shows it as it is and may replace it.
        let again = "/environments/set?vaults=kv-payments-prod&#38;name=api-key";
        assert!(html.contains(again), "{html}");
        let (_, html) = w
            .get("/environments/set?vaults=kv-payments-prod&name=api-key")
            .await;
        assert!(html.contains("Exists, last changed"), "{html}");
        let saw = support::hidden_value(&html, "env-saw-1").unwrap();
        let f = [
            ("vaults", "kv-payments-prod"),
            ("saw_name", "api-key"),
            ("name", "api-key"),
            ("env-saw-1", saw.as_str()),
            ("env-vault-1", "kv-payments-prod"),
            ("env-val-1", "mine-after-all"),
            ("enabled", "1"),
        ];
        let (_, html) = w.post("/environments/set", &f).await;
        assert_eq!(now(&w.prod), "mine-after-all", "{html}");
    }
    // Details that changed are kept or merged, as the form says. And what the
    // form showed says nothing of another name, typed over that one.
    let w = multi_world(&[]).await;
    w.prod.put("api-key", "old");
    let (_, html) = w.get(&open).await;
    {
        let mut secrets = w.prod.secrets.lock().unwrap();
        let v = secrets.get_mut("api-key").unwrap().versions.last_mut();
        let v = v.unwrap();
        v.tags.insert("team".into(), "ops".into());
        v.updated += 5;
    }
    let f = fields(&html);
    let f: Vec<_> = f.iter().map(|(k, v)| (&**k, &**v)).collect();
    let (_, said) = w.post("/environments/set", &f).await;
    let now = w.prod.current("api-key").unwrap();
    assert_eq!((&*now.value, &*now.tags["team"]), ("for-prod", "ops"));
    assert!(!said.contains("Changed since"), "{said}");
    w.prod.put("other-key", "old");
    let mut f = fields(&html);
    f.iter_mut().find(|(k, _)| k == "name").unwrap().1 = "other-key".into();
    let f: Vec<_> = f.iter().map(|(k, v)| (&**k, &**v)).collect();
    let (_, said) = w.post("/environments/set", &f).await;
    assert_eq!(
        w.prod.current("other-key").unwrap().value,
        "for-prod",
        "{said}"
    );
}

#[tokio::test]
async fn same_second_change_only_stops_the_changed_environment() {
    let w = multi_world(&[]).await;
    let vaults = "kv-payments-dev,kv-payments-test,kv-payments-prod";
    w.test.put("api-key", "original");
    let created = w.test.current("api-key").unwrap().created;
    let (_, html) = w
        .get(&format!("/environments/set?vaults={vaults}&name=api-key"))
        .await;
    let saw = support::hidden_value(&html, "env-saw-2").unwrap();
    w.test
        .put_with("api-key", "colleague", |v| v.created = created);
    let (status, result) = w
        .post(
            "/environments/set",
            &[
                ("vaults", vaults),
                ("saw_name", "api-key"),
                ("name", "api-key"),
                ("env-vault-1", "kv-payments-dev"),
                ("env-val-1", "for-dev"),
                ("env-saw-1", "none"),
                ("env-vault-2", "kv-payments-test"),
                ("env-val-2", "for-test"),
                ("env-saw-2", &saw),
                ("env-vault-3", "kv-payments-prod"),
                ("env-val-3", "for-prod"),
                ("env-saw-3", "none"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(w.dev.current("api-key").unwrap().value, "for-dev");
    assert_eq!(w.test.current("api-key").unwrap().value, "colleague");
    assert_eq!(w.prod.current("api-key").unwrap().value, "for-prod");
    assert!(result.contains(">Changed since<"));
    assert!(result.contains("/environments/set?vaults=kv-payments-test&#38;name=api-key"));
    assert!(w.test.value_reads().is_empty());
}

#[tokio::test]
async fn named_form_distinguishes_unread_missing_and_reordered_versions() {
    let w = multi_world(&[]).await;
    w.dev.put_with("api-key", "first", |v| v.created = 123);
    w.dev.put_with("api-key", "second", |v| v.created = 123);
    w.test.fail_each.lock().unwrap().push((
        Method::GET,
        "/secrets/api-key/versions".into(),
        403,
        "Forbidden",
    ));
    let url =
        "/environments/set?vaults=kv-payments-dev,kv-payments-test,kv-payments-prod&name=api-key";
    let (_, first) = w.get(url).await;
    let stamp = support::hidden_value(&first, "env-saw-1").unwrap();
    assert!(!stamp.is_empty() && stamp != "none");
    assert_eq!(support::hidden_value(&first, "env-saw-2").unwrap(), "");
    assert_eq!(support::hidden_value(&first, "env-saw-3").unwrap(), "none");
    assert!(first.contains("check current state"));
    w.dev
        .secrets
        .lock()
        .unwrap()
        .get_mut("api-key")
        .unwrap()
        .versions
        .reverse();
    let (_, second) = w.get(url).await;
    assert_eq!(support::hidden_value(&second, "env-saw-1").unwrap(), stamp);

    // Omit /value/0/attributes/created. A readable version without a
    // creation time still has an identity, distinct from an unread vault.
    w.prod.put("api-key", "undated");
    *w.prod.fault.lock().unwrap() = Some(support::fault::Fault::at(
        "/secrets/api-key/versions",
        support::fault::Broken::Odd(4),
    ));
    let (_, undated) = w.get(url).await;
    assert!(undated.contains("Exists (will add a new version)"));
    let stamp = support::hidden_value(&undated, "env-saw-3").unwrap();
    assert!(!stamp.is_empty() && stamp != "none");
    *w.prod.fault.lock().unwrap() = None;
    let (_, dated) = w.get(url).await;
    assert_eq!(support::hidden_value(&dated, "env-saw-3").unwrap(), stamp);
}

/// Where Azure refuses, My access is told which secret, if there is one: what
/// is turned on or asked for there leads back to it.
#[tokio::test]
async fn a_refused_vault_leads_to_my_access_for_a_secret_that_is_there() {
    for there in [true, false] {
        let w = multi_world(&[]).await;
        if there {
            w.prod.put("api-key", "old");
        }
        *w.prod.fault.lock().unwrap() = Some(support::fault::Fault::writes(
            support::fault::Broken::Status(403),
        ));
        let fields = [
            ("vaults", "kv-payments-prod"),
            ("name", "api-key"),
            ("env-vault-1", "kv-payments-prod"),
            ("env-val-1", "for-prod"),
            ("enabled", "1"),
        ];
        let (_, html) = w.post("/environments/set", &fields).await;
        assert!(html.contains(">Refused<"), "{html}");
        let item = "/my-access?back=%2Fv%2Fkv-payments-prod%2Fsecrets%2Fapi-key\"";
        assert_eq!(html.contains(item), there, "{html}");
        assert_eq!(html.contains("/my-access\""), !there, "{html}");
    }
}

/// What the form says is read then, and not from a list that another page
/// kept: the write is held to it.
#[tokio::test]
async fn the_forms_notes_are_never_from_a_kept_list() {
    let w = multi_world(&[]).await;
    w.dev.put("api-key", "old");
    // Search keeps each vault's lists for a minute.
    let (_, html) = w.get("/search?q=api-key").await;
    assert!(html.contains("api-key"), "{html}");
    w.prod.put("api-key", "a colleague's");
    let vaults = "kv-payments-dev,kv-payments-prod";
    let (_, html) = w
        .get(&format!("/environments/set?vaults={vaults}&name=api-key"))
        .await;
    assert_eq!(html.matches("Exists, last changed").count(), 2, "{html}");
    assert!(!html.contains("Not in this vault yet"), "{html}");
}

/// Shown again after a mistake, the form is at an address that has its vaults,
/// so that a sign-in in between doesn't lead to another application's.
#[tokio::test]
async fn the_set_form_keeps_its_vaults_in_its_address() {
    let w = multi_world(&[]).await;
    let open = "/environments/set?vaults=kv-payments-prod&name=api-key";
    let action = "action=\"/environments/set?vaults=kv-payments-prod&#38;name=api-key\"";
    let (_, html) = w.get(open).await;
    assert!(html.contains(action), "{html}");
    let fields = [
        ("vaults", "kv-payments-prod"),
        ("name", "api-key"),
        ("env-vault-1", "kv-payments-prod"),
        ("env-val-1", ""),
    ];
    let (status, html) = w.post(open, &fields).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains(action), "{html}");
}

/// Each mistake is named beside its field, and nothing is written.
#[tokio::test]
async fn each_mistake_on_the_set_form_is_named_beside_its_field() {
    let w = multi_world(&[]).await;
    let good = [
        ("vaults", "kv-payments-dev,kv-payments-prod"),
        ("name", "api-key"),
        ("env-vault-1", "kv-payments-dev"),
        ("env-val-1", "for-dev"),
        ("env-vault-2", "kv-payments-prod"),
        ("env-val-2", "for-prod"),
        ("enabled", "1"),
    ];
    let long = "x".repeat(300);
    let huge = "x".repeat(26_000);
    for (field, value, beside, says) in [
        ("name", "not a name", "name", "letters, numbers and hyphens"),
        ("content_type", &long, "content_type", "at most 255"),
        (
            "content_type",
            "application/vnd.keyring.login+json;v=1",
            "content_type",
            "structured content types can&#39;t be set here",
        ),
        (
            "not_before",
            "2027-02-30",
            "not_before",
            "Enter a real date",
        ),
        ("expires", "2027-02-30", "expires", "real date"),
        ("expires", "2020-01-01", "expires", "already passed"),
        ("description", &long, "description", "up to 256 characters"),
        ("owner", "nobody", "owner", "one plain email address"),
        ("notify", "nobody", "notify", "plain email address"),
        ("reveal", "sometimes", "reveal", "Pick a reveal limit"),
        ("env-val-2", &huge, "env-val-2", "Key Vault&#39;s limit"),
        ("env-vault-2", "", "env-val-1", "incomplete"),
        (
            "env-vault-2",
            "kv-elsewhere",
            "env-val-1",
            "no longer available",
        ),
        (
            "env-vault-2",
            "kv-payments-dev",
            "env-val-1",
            "More than one value",
        ),
        ("env-val-2", "for-dev", "allow_duplicate", "the same value"),
    ] {
        let mut form = good.to_vec();
        form.retain(|(k, _)| *k != field);
        form.push((field, value));
        let (status, html) = w.post("/environments/set", &form).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{field}={value:.20}"
        );
        let error = html.split(&format!("id=\"{beside}-error\"")).nth(1);
        let error = error.unwrap_or_else(|| panic!("{field}={value:.20}: no error at {beside}"));
        let error = error.split("</p>").next().unwrap().to_lowercase();
        assert!(
            error.contains(&says.to_lowercase()),
            "{field}={value:.20}: {error}"
        );
        assert!(!html.contains("for-prod"), "a value isn't sent back");
    }
    assert_eq!(
        (
            w.dev.version_count("api-key"),
            w.prod.version_count("api-key")
        ),
        (0, 0)
    );
}

/// The page of results came from the form, so to reload it, or go Back to it,
/// is to send the form again. What somebody has set since stays.
#[tokio::test]
async fn the_set_form_sent_again_writes_nothing() {
    use support::browser::untouched_form;
    let w = multi_world(&[]).await;
    let set = "/environments/set";
    let page = format!("{set}?vaults=kv-payments-dev,kv-payments-prod&name=api-key");
    let filled = |html: &str| {
        let mut form = untouched_form(html, set);
        form.retain(|(k, _)| k != "csrf");
        for (id, v) in [("env-val-1", "for-dev"), ("env-val-2", "for-prod")] {
            form.iter_mut().find(|(k, _)| k == id).unwrap().1 = v.into();
        }
        form
    };
    let form = filled(&w.get(&page).await.1);
    let send = async |form: &[(String, String)]| {
        let fields: Vec<_> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        w.post(set, &fields).await
    };
    let (status, html) = send(&form).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    w.prod.put("api-key", "set by a colleague");

    let (status, html) = send(&form).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(html.contains("This form was sent already"), "{html}");
    assert!(html.contains("/environments?vaults="), "{html}");
    assert_eq!(
        w.prod.current("api-key").unwrap().value,
        "set by a colleague"
    );
    assert_eq!(
        (
            w.dev.version_count("api-key"),
            w.prod.version_count("api-key")
        ),
        (1, 2)
    );

    // Refused by every vault, it wrote nothing, so it can be sent again.
    let form = filled(&w.get(&page).await.1);
    for kv in [&w.dev, &w.prod] {
        *kv.fail_method.lock().unwrap() = Some(Method::PUT);
        *kv.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    }
    let (status, html) = send(&form).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    for kv in [&w.dev, &w.prod] {
        *kv.fail.lock().unwrap() = None;
    }
    let (status, html) = send(&form).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert_eq!(w.dev.version_count("api-key"), 2);

    // One with a mistake in it wrote nothing either.
    let mut wrong = filled(&w.get(&page).await.1);
    wrong.iter_mut().find(|(k, _)| k == "name").unwrap().1 = "not a name".into();
    let (status, _) = send(&wrong).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    wrong.iter_mut().find(|(k, _)| k == "name").unwrap().1 = "api-key".into();
    let (status, html) = send(&wrong).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert_eq!(w.prod.version_count("api-key"), 4);
}

#[tokio::test]
async fn set_across_environments_writes_distinct_values_and_guards_duplicates() {
    let w = multi_world(&[]).await;
    let vaults = "kv-payments-dev,kv-payments-test,kv-payments-prod";

    // Form renders with three labelled environment inputs.
    let (status, form_html) = w
        .get(&format!(
            "/environments/set?vaults={vaults}&name=webhook-secret"
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(form_html.contains("id=\"env-val-1\""));
    assert!(form_html.contains("id=\"env-val-2\""));
    assert!(form_html.contains("id=\"env-val-3\""));
    assert!(form_html.contains("value=\"webhook-secret\""));

    // 1. Accidental reuse of the same value in dev and prod is refused!
    let (status, err_html) = w
        .post(
            "/environments/set",
            &[
                ("vaults", vaults),
                ("name", "webhook-secret"),
                ("env-vault-1", "kv-payments-dev"),
                ("env-val-1", "AccidentallyReused!99"),
                ("env-vault-2", "kv-payments-test"),
                ("env-val-2", "UniqueTestSecret!88"),
                ("env-vault-3", "kv-payments-prod"),
                ("env-val-3", "AccidentallyReused!99"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(err_html.contains("includes a production environment"));
    assert!(err_html.contains("allow_duplicate"));
    // Values are never echoed back into the form!
    assert!(!err_html.contains("AccidentallyReused!99"));
    assert!(!err_html.contains("UniqueTestSecret!88"));
    assert!(w.dev.current("webhook-secret").is_none());
    assert!(w.prod.current("webhook-secret").is_none());

    // 2. Distinct values per environment succeed (leaving test blank skips test).
    let (status, res_html) = w
        .post(
            "/environments/set",
            &[
                ("vaults", vaults),
                ("name", "webhook-secret"),
                ("env-vault-1", "kv-payments-dev"),
                ("env-val-1", "DevOnlySecretValue!11"),
                ("env-vault-2", "kv-payments-test"),
                ("env-val-2", ""),
                ("env-vault-3", "kv-payments-prod"),
                ("env-val-3", "ProdOnlySecretValue!33"),
                ("description", "Webhook HMAC secret"),
                ("owner", "alex@example.com"),
                ("reveal", "copy-only"),
                ("enabled", "1"),
                ("tag-rows", "1"),
                ("tag-name-1", "service"),
                ("tag-value-1", "payments"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{res_html}");
    assert!(
        res_html.contains("notice-ok\">2 environments written.</p>"),
        "{res_html}"
    );
    assert!(res_html.contains(">Created<"));
    assert!(res_html.contains(">Skipped<"));
    assert!(!res_html.contains("DevOnlySecretValue!11"));
    assert!(!res_html.contains("ProdOnlySecretValue!33"));

    let dev_cur = w.dev.current("webhook-secret").expect("written in dev");
    assert_eq!(dev_cur.value, "DevOnlySecretValue!11");
    assert_eq!(
        dev_cur.tags.get("owner").map(String::as_str),
        Some("alex@example.com")
    );
    assert_eq!(
        dev_cur.tags.get("keyring-reveal").map(String::as_str),
        Some("copy-only")
    );
    assert_eq!(
        dev_cur.tags.get("service").map(String::as_str),
        Some("payments")
    );
    assert!(w.test.current("webhook-secret").is_none(), "blank skipped");
    let prod_cur = w.prod.current("webhook-secret").expect("written in prod");
    assert_eq!(prod_cur.value, "ProdOnlySecretValue!33");
}

#[tokio::test]
async fn set_across_environments_enforces_password_policy_owner_reveal_carry_and_partial_rbac() {
    let w = multi_world(&[
        ("KEYRING_PASSWORD_POLICY", "min=12,upper,digit"),
        ("KEYRING_REQUIRE_OWNER", "true"),
        ("KEYRING_REQUIRE_REASON", "all"),
    ])
    .await;
    let vaults = "kv-payments-dev,kv-payments-test,kv-payments-prod";

    // Pre-seed dev with a stricter reveal limit (`none`) to verify carry-forward.
    w.dev.put_with("db-pass", "OldDevPass1234", |v| {
        v.tags.insert("keyring-reveal".into(), "none".into());
    });
    // Deny writes on prod (simulate dev having Secrets Officer in dev/test only).
    w.prod.fail_each.lock().unwrap().push((
        Method::PUT,
        "/secrets/db-pass".into(),
        403,
        "ForbiddenByRbac",
    ));

    // Missing reason is stopped by the reason gate without echoing values.
    let (status, reason_html) = w
        .post(
            "/environments/set",
            &[
                ("vaults", vaults),
                ("name", "db-pass"),
                ("env-vault-1", "kv-payments-dev"),
                ("env-val-1", "StrongDevPass1234"),
                ("owner", "alex@example.com"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(reason_html.contains("href=\"#reason\">Give a reason of 5 to 200 characters."));
    assert!(!reason_html.contains("StrongDevPass1234"));
    assert!(reason_html.contains("alex@example.com"), "the rest is kept");
    let now = w.dev.current("db-pass").map(|v| v.value);
    assert_ne!(now.as_deref(), Some("StrongDevPass1234"), "nothing saved");

    // Weak password + missing owner refused with reason supplied.
    let (status, err_html) = w
        .post(
            "/environments/set",
            &[
                ("vaults", vaults),
                ("name", "db-pass"),
                ("env-vault-1", "kv-payments-dev"),
                ("env-val-1", "weak"),
                ("reason", "Quarterly database password rotation"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(err_html.contains("at least 12 characters"));
    assert!(err_html.contains("Give an owner email address"));

    // Valid values with partial RBAC failure on prod: dev & test succeed, prod
    // reports Refused with a link to My access, and dev keeps `keyring-reveal=none`.
    let (status, res_html) = w
        .post(
            "/environments/set",
            &[
                ("vaults", vaults),
                ("name", "db-pass"),
                ("env-vault-1", "kv-payments-dev"),
                ("env-val-1", "StrongDevPass1234"),
                ("env-vault-2", "kv-payments-test"),
                ("env-val-2", "StrongTestPass5678"),
                ("env-vault-3", "kv-payments-prod"),
                ("env-val-3", "StrongProdPass9012"),
                ("owner", "alex@example.com"),
                ("reveal", ""), // attempting to leave blank must NOT loosen dev's `none`!
                ("reason", "Quarterly database password rotation"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{res_html}");
    assert!(
        res_html.contains("notice-warn\">2 environments written, 1 not written. Each row"),
        "{res_html}"
    );
    assert!(res_html.contains(">New version<"));
    assert!(res_html.contains(">Created<"));
    assert!(res_html.contains(">Refused<"));
    assert!(res_html.contains("/v/kv-payments-prod/my-access"));

    let dev_cur = w.dev.current("db-pass").unwrap();
    assert_eq!(dev_cur.value, "StrongDevPass1234");
    assert_eq!(
        dev_cur.tags.get("keyring-reveal").map(String::as_str),
        Some("none"),
        "stricter reveal limit on existing secret must be carried forward"
    );
    assert_eq!(
        w.test.current("db-pass").unwrap().value,
        "StrongTestPass5678"
    );
    assert!(w.prod.current("db-pass").is_none());
}

/// Two vaults with the same secrets but for one thing each. What differs is
/// said, by itself, on the page and in the CSV, and what may differ without
/// mattering isn't.
#[tokio::test]
async fn each_thing_that_differs_is_named_by_itself() {
    type Edit = fn(&mut support::keyvault::Version);
    let w = multi_world(&[]).await;
    let now = support::now_unix();
    let usual: Edit = |v| {
        v.content_type = Some("text/plain".into());
        v.tags.insert("owner".into(), "ann@example.com".into());
        v.exp = Some(support::now_unix() + 200 * DAY);
    };
    let cases: [(&str, Edit, &str, &str, &str); 12] = [
        ("same", |_| {}, "In sync", "", "Active"),
        (
            "type",
            |v| v.content_type = Some("json".into()),
            "Metadata differs",
            "Content type differs",
            "Active",
        ),
        (
            "type-case",
            |v| v.content_type = Some("TEXT/Plain".into()),
            "In sync",
            "",
            "Active",
        ),
        (
            "owner",
            |v| {
                v.tags.insert("owner".into(), "bo@example.com".into());
            },
            "Metadata differs",
            "Owner differs",
            "Active",
        ),
        (
            "owner-case",
            |v| {
                v.tags.insert("owner".into(), "Ann@Example.com".into());
            },
            "In sync",
            "",
            "Active",
        ),
        (
            "limit",
            |v| {
                v.tags.insert("keyring-reveal".into(), "none".into());
            },
            "Metadata differs",
            "Reveal limit differs",
            "Active",
        ),
        (
            "off",
            |v| v.enabled = false,
            "Needs attention",
            "Enabled state differs",
            "Disabled",
        ),
        (
            "expired",
            |v| v.exp = Some(support::now_unix() - DAY),
            "Needs attention",
            "",
            "Expired",
        ),
        (
            "soon",
            |v| v.exp = Some(support::now_unix() + 5 * DAY),
            "Needs attention",
            "",
            "Expires within 30 days",
        ),
        (
            "later",
            |v| v.nbf = Some(support::now_unix() + 5 * DAY),
            "In sync",
            "",
            "Not active yet",
        ),
        (
            "old",
            |v| v.created = support::now_unix() - 400 * DAY,
            "Needs attention",
            "",
            "Stale",
        ),
        (
            "tags",
            |v| {
                v.tags.insert("env".into(), "x".into());
                v.exp = Some(support::now_unix() + 300 * DAY);
            },
            "In sync",
            "",
            "Active",
        ),
    ];
    for (name, edit, ..) in &cases {
        for (vault, change) in [(&w.dev, None), (&w.test, Some(edit))] {
            vault.put_with(name, "x", |v| {
                (v.created, v.updated) = (now - DAY, now - DAY);
                usual(v);
                if let Some(change) = change {
                    change(v);
                }
            });
        }
    }
    let both = "vaults=kv-payments-dev,kv-payments-test";
    let (_, html) = w.get(&format!("/environments?{both}")).await;
    let (_, csv) = w.get(&format!("/environments.csv?{both}")).await;
    for (name, _, parity, note, status) in &cases {
        let line = csv.lines().find(|l| l.starts_with(&format!("{name},")));
        let line: Vec<&str> = line.expect(name).split(',').collect();
        assert_eq!(&line[1..4], [*parity, *note, "Active"], "{name}");
        assert_eq!(&line[7], status, "{name}");
        let at = html.find(&format!("<th scope=\"row\" class=\"item-name\">{name}<"));
        let row = &html[at.expect(name)..];
        let row = &row[..row.find("</tr>").unwrap()];
        assert!(row.contains(parity), "{name}: {row}");
        for other in cases.iter().map(|c| c.3).filter(|n| !n.is_empty()) {
            assert_eq!(row.contains(other), other == *note, "{name}: {row}");
        }
    }
    // The CSV is of the rows that the page is showing.
    for filter in [
        "q=owner-case",
        "tag=owner%3Dbo@example.com",
        "parity=drift",
        "parity=attention",
    ] {
        let (_, html) = w.get(&format!("/environments?{both}&{filter}")).await;
        let (_, csv) = w.get(&format!("/environments.csv?{both}&{filter}")).await;
        for (name, ..) in &cases {
            let on = html.contains(&format!("class=\"item-name\">{name}<"));
            let listed = csv.lines().any(|l| l.starts_with(&format!("{name},")));
            assert_eq!(on, listed, "{filter}: {name}");
        }
        let rows = csv.lines().count() - 1;
        assert!((1..cases.len()).contains(&rows), "{filter} left {rows}");
    }
}

/// The password policy holds for each environment's own value. One that
/// doesn't meet it is marked as that environment's, and none are written.
#[tokio::test]
async fn a_weak_value_for_one_environment_stops_them_all() {
    let w = multi_world(&[("KEYRING_PASSWORD_POLICY", "min=12,upper,digit")]).await;
    let post = async |test_value: &str| {
        let fields = [
            ("vaults", "kv-payments-dev,kv-payments-test"),
            ("name", "db-pass"),
            ("env-vault-1", "kv-payments-dev"),
            ("env-val-1", "StrongDevPass1234"),
            ("env-vault-2", "kv-payments-test"),
            ("env-val-2", test_value),
            ("owner", "alex@example.com"),
            ("notify", "ops@example.com"),
            ("enabled", "1"),
        ];
        w.post("/environments/set", &fields).await
    };
    let (status, html) = post("Short1").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{html}");
    assert!(html.contains("id=\"env-val-2-error\""), "{html}");
    assert!(!html.contains("id=\"env-val-1-error\""), "{html}");
    assert!(!html.contains("Short1") && !html.contains("StrongDevPass1234"));
    assert!(w.dev.current("db-pass").is_none() && w.test.current("db-pass").is_none());

    let (status, html) = post("StrongTestPass5678").await;
    assert_eq!(status, StatusCode::OK, "{html}");
    for (vault, value) in [
        (&w.dev, "StrongDevPass1234"),
        (&w.test, "StrongTestPass5678"),
    ] {
        let now = vault.current("db-pass").unwrap();
        assert_eq!(now.value, value);
        assert_eq!(now.tags["owner"], "alex@example.com");
        assert_eq!(now.tags["notify"], "ops@example.com");
    }
}

#[tokio::test]
async fn matrix_ignores_unrelated_key_list_failures() {
    let w = multi_world(&[]).await;
    w.dev.put("api-token", "dev-val");
    w.test.put("api-token", "test-val");
    w.prod.put("api-token", "prod-val");
    // Denying `/keys` on prod must not hide prod's readable secrets on `/environments`.
    w.prod
        .fail_each
        .lock()
        .unwrap()
        .push((Method::GET, "/keys".into(), 403, "ForbiddenByRbac"));

    let (status, html) = w.get("/environments").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("api-token"));
    assert!(!html.contains("badge-muted\">Not read<"));
    assert!(html.contains("In sync"));
    let (_, csv) = w.get("/environments.csv").await;
    assert!(!csv.contains("NOT READ"));
    assert!(csv.contains("kv-payments-prod (prod) status"));
    assert!(csv.contains("api-token,In sync,"));
}

#[tokio::test]
async fn set_binds_values_by_vault_name_and_never_shifts_on_missing_vault() {
    let w = multi_world(&[]).await;
    let vaults = "kv-payments-dev,kv-payments-test,kv-payments-prod";

    // Simulate `kv-payments-test` disappearing from the user's visible vaults
    // between GET and POST: `env-val-2` (intended for test) MUST be rejected,
    // never shifted into `kv-payments-prod`!
    w.arm
        .state
        .vaults
        .lock()
        .unwrap()
        .retain(|row| row["name"] != "kv-payments-test");

    let (status, err_html) = w
        .post(
            "/environments/set",
            &[
                ("vaults", vaults),
                ("name", "shift-guard"),
                ("env-vault-1", "kv-payments-dev"),
                ("env-val-1", "DevSentinel!11"),
                ("env-vault-2", "kv-payments-test"),
                ("env-val-2", "TestSentinel!22"),
                ("env-vault-3", "kv-payments-prod"),
                ("env-val-3", "ProdSentinel!33"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(err_html.contains("kv-payments-test is no longer available"));
    assert!(w.dev.current("shift-guard").is_none());
    assert!(w.prod.current("shift-guard").is_none());
}

#[tokio::test]
async fn set_fails_closed_when_versions_check_errors_and_blocks_structured_secrets() {
    let w = multi_world(&[]).await;
    let vaults = "kv-payments-dev,kv-payments-test,kv-payments-prod";

    // 1. `dev`: plain secret (allowed)
    w.dev.put("app-cred", "old-dev");
    // 2. `test`: existing secret with `keyring-reveal=none` whose versions check fails -> MUST fail closed!
    w.test.put_with("app-cred", "old-test", |v| {
        v.tags.insert("keyring-reveal".into(), "none".into());
    });
    w.test.fail_each.lock().unwrap().push((
        Method::GET,
        "/secrets/app-cred/versions".into(),
        500,
        "InternalError",
    ));
    // 3. `prod`: structured Keyring Login secret -> MUST refuse plain overwrite and link to typed form!
    w.prod.put_with(
        "app-cred",
        "{\"username\":\"svc\",\"password\":\"pw\"}",
        |v| {
            v.content_type = Some("application/vnd.keyring.login+json;v=1".into());
        },
    );

    let (status, res_html) = w
        .post(
            "/environments/set",
            &[
                ("vaults", vaults),
                ("name", "app-cred"),
                ("env-vault-1", "kv-payments-dev"),
                ("env-val-1", "NewDevVal!11"),
                ("env-vault-2", "kv-payments-test"),
                ("env-val-2", "NewTestVal!22"),
                ("env-vault-3", "kv-payments-prod"),
                ("env-val-3", "PlainOverwrite!33"),
                ("reveal", ""),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{res_html}");
    assert!(res_html.contains("1 environment written, 2 not written"));
    assert!(res_html.contains(">Typed secret<"));
    assert!(res_html.contains("/v/kv-payments-prod/secrets/app-cred/value"));
    assert!(res_html.contains("verify existing secret metadata"));

    // Verify `dev` updated, while `test` kept `none` and `prod` kept its structured JSON!
    assert_eq!(w.dev.current("app-cred").unwrap().value, "NewDevVal!11");
    let test_cur = w.test.current("app-cred").unwrap();
    assert_eq!(test_cur.value, "old-test");
    assert_eq!(
        test_cur.tags.get("keyring-reveal").map(String::as_str),
        Some("none")
    );
    let prod_cur = w.prod.current("app-cred").unwrap();
    assert_eq!(
        prod_cur.content_type.as_deref(),
        Some("application/vnd.keyring.login+json;v=1")
    );
    assert!(prod_cur.value.contains("\"username\":\"svc\""));
}

/// Anything left blank on the form keeps what each vault has now, as Set a
/// new value does, so rotating a value never loses its owner or expiry.
#[tokio::test]
async fn setting_an_existing_secret_keeps_what_was_left_blank() {
    let w = multi_world(&[]).await;
    let later = keyring::azure::secrets::now_ts() + 90 * DAY;
    w.prod.put_with("db-pass", "old-prod", |v| {
        v.content_type = Some("text/plain".into());
        v.enabled = false;
        v.nbf = Some(1_700_000_000);
        v.exp = Some(later);
        for (k, t) in [
            ("owner", "sam@example.com"),
            ("description", "Settlement login"),
            ("rotation", "quarterly"),
        ] {
            v.tags.insert(k.into(), t.into());
        }
    });
    // A date that has passed isn't brought: the new version couldn't be read.
    w.dev.put_with("db-pass", "old-dev", |v| {
        v.exp = Some(1_700_000_000);
        v.tags.insert("team".into(), "dev".into());
    });
    let fields = [
        ("vaults", "kv-payments-dev,kv-payments-prod"),
        ("name", "db-pass"),
        ("env-vault-1", "kv-payments-dev"),
        ("env-val-1", "NewDev!11"),
        ("env-vault-2", "kv-payments-prod"),
        ("env-val-2", "NewProd!22"),
        ("description", "Shared note"),
        ("enabled", "1"),
    ];
    let (status, html) = w.post("/environments/set", &fields).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(html.contains("2 environments written"), "{html}");

    let prod = w.prod.current("db-pass").unwrap();
    assert_eq!(prod.value, "NewProd!22");
    assert_eq!(prod.content_type.as_deref(), Some("text/plain"));
    assert_eq!((prod.nbf, prod.exp), (Some(1_700_000_000), Some(later)));
    assert!(!prod.enabled, "a disabled secret isn't turned back on");
    assert_eq!(prod.tags["owner"], "sam@example.com");
    assert_eq!(prod.tags["rotation"], "quarterly");
    assert_eq!(
        prod.tags["description"], "Shared note",
        "what was typed wins"
    );

    let dev = w.dev.current("db-pass").unwrap();
    assert_eq!(dev.exp, None);
    assert!(dev.enabled);
    assert_eq!(dev.tags["team"], "dev");
}

/// The form says what blank means, and keeps saying what each vault has
/// after a mistake.
#[tokio::test]
async fn the_set_form_says_what_blank_keeps_even_after_an_error() {
    let w = multi_world(&[]).await;
    w.prod.put("db-pass", "old-prod");
    let (_, html) = w
        .get("/environments/set?vaults=kv-payments-dev,kv-payments-prod&name=db-pass")
        .await;
    assert!(
        html.contains("what you leave blank below stays as it is"),
        "{html}"
    );
    assert!(html.contains("will add a new version"));
    let (status, html) = w
        .post(
            "/environments/set",
            &[
                ("vaults", "kv-payments-dev,kv-payments-prod"),
                ("name", "db-pass"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains("will add a new version"), "{html}");
}

async fn with_sink(
    ingest: &support::ingestion::MockIngestion,
    identity: &support::MockIdentity,
) -> MultiEnvWorld {
    let leak = |s: String| -> &'static str { s.leak() };
    multi_world(&[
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
    .await
}

/// The request has an event of its own, beside each vault's: what came of it
/// as a whole. Denied is only for one that Azure refused in every vault, and
/// one that may have been written isn't "none".
#[tokio::test]
async fn the_events_own_ending_is_of_all_its_vaults() {
    let refused = Some((403, "ForbiddenByRbac"));
    let firewall = Some((403, "ForbiddenByFirewall"));
    let bad = Some((400, "BadParameter"));
    let unclear = Some((500, "InternalError"));
    for (dev, test, outcome, code) in [
        (None, None, "success", ""),
        (refused, None, "failed", "partly_written"),
        (refused, refused, "denied", "none_written"),
        (bad, bad, "failed", "none_written"),
        (refused, bad, "failed", "none_written"),
        (refused, firewall, "failed", "none_written"),
        (refused, unclear, "failed", "partly_written"),
    ] {
        let ingest = support::ingestion::start().await;
        let identity = support::start_identity().await;
        let w = with_sink(&ingest, &identity).await;
        for (vault, fails) in [(&w.dev, dev), (&w.test, test)] {
            if let Some((status, code)) = fails {
                let refusal = (Method::PUT, "/secrets/db-pass".into(), status, code);
                vault.fail_each.lock().unwrap().push(refusal);
            }
        }
        let fields = [
            ("vaults", "kv-payments-dev,kv-payments-test"),
            ("name", "db-pass"),
            ("env-vault-1", "kv-payments-dev"),
            ("env-val-1", "NewDev!11"),
            ("env-vault-2", "kv-payments-test"),
            ("env-val-2", "NewTest!22"),
            ("enabled", "1"),
        ];
        let (status, html) = w.post("/environments/set", &fields).await;
        assert_eq!(status, StatusCode::OK, "{html}");
        w.state.audit_sink.as_ref().unwrap().shutdown().await;
        let rows = ingest.state.rows();
        let own: Vec<_> = (rows.iter())
            .filter(|r| r["Action"] == "secret.multi_env_set")
            .collect();
        assert_eq!(own.len(), 1, "{rows:?}");
        let f = |k: &str| own[0][k].as_str().unwrap_or_default();
        let ended = (f("Outcome"), f("ReasonCode"));
        assert_eq!(ended, (outcome, code), "{dev:?} {test:?}");
    }
}

/// Each vault gets one event that says who stopped it: Azure (`denied`) or
/// Keyring (`refused`).
#[tokio::test]
async fn each_vaults_event_says_whether_azure_or_keyring_refused() {
    let ingest = support::ingestion::start().await;
    let identity = support::start_identity().await;
    let w = with_sink(&ingest, &identity).await;
    w.dev.fail_each.lock().unwrap().push((
        Method::GET,
        "/secrets/db-pass/versions".into(),
        403,
        "ForbiddenByRbac",
    ));
    w.test.put("db-pass", "old");
    w.prod.add_cert("db-pass", true, "UEZY");
    let fields = [
        (
            "vaults",
            "kv-payments-dev,kv-payments-test,kv-payments-prod",
        ),
        ("name", "db-pass"),
        ("env-vault-1", "kv-payments-dev"),
        ("env-val-1", "NewDev!11"),
        ("env-vault-2", "kv-payments-test"),
        ("env-val-2", "NewTest!22"),
        ("env-vault-3", "kv-payments-prod"),
        ("env-val-3", "NewProd!33"),
        ("enabled", "1"),
    ];
    let (status, html) = w.post("/environments/set", &fields).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    w.state.audit_sink.as_ref().unwrap().shutdown().await;
    let mut seen: Vec<String> = ingest
        .state
        .rows()
        .iter()
        .filter(|r| r["Action"] == "secret.set")
        .map(|r| {
            let f = |k: &str| r[k].as_str().unwrap_or_default().to_owned();
            format!("{} {} {}", f("Vault"), f("Outcome"), f("ReasonCode"))
        })
        .collect();
    seen.sort();
    assert_eq!(
        seen,
        [
            "kv-payments-dev denied ForbiddenByRbac",
            "kv-payments-prod refused managed_item",
            "kv-payments-test success ",
        ]
    );
}

/// A vault that is closed to Keyring's network isn't one that needs a role.
#[tokio::test]
async fn a_firewall_is_not_called_a_missing_role() {
    for method in [Method::GET, Method::PUT] {
        let w = multi_world(&[]).await;
        let path = "/secrets/db-pass".into();
        let refusal = (method.clone(), path, 403, "ForbiddenByFirewall");
        w.dev.fail_each.lock().unwrap().push(refusal);
        let fields = [
            ("vaults", "kv-payments-dev,kv-payments-test"),
            ("name", "db-pass"),
            ("env-vault-1", "kv-payments-dev"),
            ("env-val-1", "NewDev!11"),
            ("env-vault-2", "kv-payments-test"),
            ("env-val-2", "NewTest!22"),
            ("enabled", "1"),
        ];
        let (status, html) = w.post("/environments/set", &fields).await;
        assert_eq!(status, StatusCode::OK, "{html}");
        let html = html.replace("&#39;", "'");
        assert!(
            html.contains("firewall doesn't let Keyring in"),
            "{method}: {html}"
        );
        assert!(
            !html.contains("Needs Key Vault Secrets Officer"),
            "{method}: {html}"
        );
    }
}

/// A bookmark of a group can outlive it: a group needs two vaults. An empty
/// file, or page, would say that there are no secrets in it.
#[tokio::test]
async fn a_group_that_is_gone_is_said_to_be() {
    let w = multi_world(&[]).await;
    let (status, html) = w.get("/environments?group=billing").await;
    assert_eq!(status, StatusCode::OK);
    let html = html.replace("&#39;", "'");
    assert!(html.contains("There's no group called"), "{html}");
    let (_, csv) = w.get("/environments.csv?group=billing").await;
    assert!(csv.contains("NOT READ") && csv.contains("billing"), "{csv}");
    let (_, csv) = w.get("/environments.csv?group=payments").await;
    assert!(!csv.contains("No group"), "{csv}");
}

/// A typed expiry is checked against the start date the secret keeps.
#[tokio::test]
async fn an_expiry_before_the_kept_start_date_is_refused() {
    let w = multi_world(&[]).await;
    let start = keyring::azure::secrets::now_ts() + 60 * DAY;
    w.prod.put_with("db-pass", "old", |v| v.nbf = Some(start));
    let expires = support::iso_date_in_days(30);
    let fields = [
        ("vaults", "kv-payments-prod"),
        ("name", "db-pass"),
        ("env-vault-1", "kv-payments-prod"),
        ("env-val-1", "NewProd!22"),
        ("expires", expires.as_str()),
        ("enabled", "1"),
    ];
    let (_, html) = w.post("/environments/set", &fields).await;
    assert!(html.contains("start date would be on or after"), "{html}");
    assert_eq!(w.prod.current("db-pass").unwrap().value, "old");
}

/// Key Vault's own limits, to the last tag and character: what fits is
/// written, and one more is refused before anything is.
#[tokio::test]
async fn the_most_tags_and_the_longest_value_fit() {
    // The description, owner, notify and reveal limit count as tags too.
    let names: Vec<String> = (1..=15).map(|i| format!("tag-name-{i}")).collect();
    let values: Vec<String> = (1..=15).map(|i| format!("tag-value-{i}")).collect();
    let tags: Vec<String> = (1..=15).map(|i| format!("t{i}")).collect();
    let most = "v".repeat(25_600);
    let over = "v".repeat(25_601);
    for (rows, limit, value, fits, says) in [
        (15, "", most.as_str(), true, ""),
        (14, "copy-only", "x1", true, ""),
        (15, "copy-only", "x1", false, "This has 16."),
        (0, "", over.as_str(), false, "is over 25600 characters"),
    ] {
        let w = multi_world(&[]).await;
        let mut fields = vec![
            ("vaults", "kv-payments-dev"),
            ("name", "full"),
            ("env-vault-1", "kv-payments-dev"),
            ("env-val-1", value),
            ("reveal", limit),
            ("enabled", "1"),
        ];
        for i in 0..rows {
            fields.push((names[i].as_str(), tags[i].as_str()));
            fields.push((values[i].as_str(), "x"));
        }
        let (status, html) = w.post("/environments/set", &fields).await;
        let written = w.dev.current("full");
        if fits {
            assert_eq!(status, StatusCode::OK, "{rows} tags");
            let v = written.expect("written");
            assert_eq!(v.value, value);
            assert_eq!(v.tags.len(), rows + usize::from(!limit.is_empty()));
        } else {
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
            assert!(html.contains(says), "{rows} tags");
            assert!(written.is_none());
        }
    }
}

/// A long comparison is paged like the other lists. The tiles and the CSV
/// still count every secret, and a page keeps the filters.
#[tokio::test]
async fn a_long_comparison_is_paged() {
    let w = multi_world(&[]).await;
    for i in 0..130 {
        w.dev.put(&format!("s{i:03}"), "x");
    }
    let vaults = "kv-payments-dev,kv-payments-prod";
    let rows = |html: &str| html.matches("data-filter-text=").count();
    let (_, html) = w
        .get(&format!("/environments?vaults={vaults}&parity=missing"))
        .await;
    assert_eq!(rows(&html), 100);
    assert!(
        html.contains("<span class=\"tile-n\">130</span><span class=\"tile-label\">Total secrets")
    );
    assert!(html.contains("Page 1 of 2, secrets 1 to 100"), "{html}");
    let next = "/environments?vaults=kv-payments-dev%2Ckv-payments-prod&#38;q=&#38;tag=&#38;parity=missing&#38;page=2";
    assert!(
        html.contains(&format!("<a href=\"{next}\">Next</a>")),
        "{html}"
    );
    let (_, html) = w.get(&next.replace("&#38;", "&")).await;
    assert_eq!(rows(&html), 30);
    let (_, csv) = w.get(&format!("/environments.csv?vaults={vaults}")).await;
    assert!(csv.contains("s000") && csv.contains("s129"));
}

/// The comparison's own links stay with the vaults picked.
#[tokio::test]
async fn the_comparison_links_keep_its_vaults() {
    let w = multi_world(&[]).await;
    let (_, html) = w
        .get("/environments?vaults=kv-payments-dev,kv-payments-prod&q=nothing-like-this")
        .await;
    for path in ["/environments/set", "/environments"] {
        assert!(
            html.contains(&format!(
                "href=\"{path}?vaults=kv-payments-dev%2Ckv-payments-prod\""
            )),
            "{path}"
        );
    }
}

/// A vault whose write got no clear answer is its own outcome, neither
/// written nor "not written", with a link to check.
#[tokio::test]
async fn a_vault_with_no_clear_answer_is_unknown() {
    let w = multi_world(&[]).await;
    w.dev.fail_each.lock().unwrap().push((
        Method::PUT,
        "/secrets/db-pass".into(),
        500,
        "InternalServerError",
    ));
    let fields = [
        ("vaults", "kv-payments-dev,kv-payments-test"),
        ("name", "db-pass"),
        ("env-vault-1", "kv-payments-dev"),
        ("env-val-1", "NewDev!11"),
        ("env-vault-2", "kv-payments-test"),
        ("env-val-2", "NewTest!22"),
        ("enabled", "1"),
    ];
    let (status, html) = w.post("/environments/set", &fields).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(
        html.contains("notice-warn\">1 environment written, 1 unknown. Open each one"),
        "{html}"
    );
    assert!(html.contains(">Unknown<"), "{html}");
    assert!(
        html.contains("<a href=\"/v/kv-payments-dev/secrets/db-pass\">Open in kv-payments-dev</a>"),
        "{html}"
    );
}

/// The form never promises a write the save will refuse, and a name a
/// certificate holds isn't "missing".
#[tokio::test]
async fn names_that_cannot_be_set_here_say_so_before_the_save() {
    let w = multi_world(&[]).await;
    w.dev.put("web-tls", "plain");
    w.test.put_with("web-tls", "{}", |v| {
        v.content_type = Some("application/vnd.keyring.login+json;v=1".into());
    });
    w.prod.add_cert("web-tls", true, "UEZY");
    let vaults = "kv-payments-dev,kv-payments-test,kv-payments-prod";
    let (_, html) = w
        .get(&format!("/environments/set?vaults={vaults}&name=web-tls"))
        .await;
    assert_eq!(html.matches("will add a new version").count(), 1, "{html}");
    assert!(!html.contains("will create"), "{html}");
    assert!(html.contains("Exists as a Login secret"), "{html}");
    assert!(
        html.contains("Belongs to a certificate, so it can"),
        "{html}"
    );

    let (_, html) = w.get(&format!("/environments?vaults={vaults}")).await;
    assert!(
        html.contains("href=\"/v/kv-payments-prod/certificates/web-tls\""),
        "{html}"
    );
    assert!(!html.contains(">Missing</span></div>"), "{html}");
    let (_, csv) = w.get(&format!("/environments.csv?vaults={vaults}")).await;
    assert!(csv.contains("Belongs to a certificate"), "{csv}");
    assert!(!csv.contains("Missing"), "{csv}");
    // Held by certificates everywhere: still not "will create".
    let (_, html) = w
        .get("/environments/set?vaults=kv-payments-prod&name=WEB-TLS")
        .await;
    assert!(
        html.contains("Belongs to a certificate, so it can"),
        "{html}"
    );
}

/// With an owner required, a blank Owner keeps each vault's own. It is only
/// refused where there is none to keep.
#[tokio::test]
async fn a_required_owner_can_be_the_one_each_vault_has() {
    let w = multi_world(&[("KEYRING_REQUIRE_OWNER", "true")]).await;
    for (kv, owner) in [(&w.dev, "dev@example.com"), (&w.prod, "ops@example.com")] {
        kv.put_with("db-pass", "old", |v| {
            v.tags.insert("owner".into(), owner.into());
        });
    }
    w.test.put("db-pass", "old");
    let fields = |names: &'static [&'static str]| {
        let mut f = vec![
            (
                "vaults",
                "kv-payments-dev,kv-payments-test,kv-payments-prod",
            ),
            ("name", "db-pass"),
            ("enabled", "1"),
        ];
        let ids = [
            ("env-vault-1", "env-val-1", "New!1"),
            ("env-vault-2", "env-val-2", "New!2"),
            ("env-vault-3", "env-val-3", "New!3"),
        ];
        for (name, (vault, val, value)) in names.iter().zip(ids) {
            f.push((vault, *name));
            f.push((val, value));
        }
        f
    };
    // One of the three has none to keep: nothing is written anywhere.
    let (status, html) = w
        .post(
            "/environments/set",
            &fields(&["kv-payments-dev", "kv-payments-test", "kv-payments-prod"]),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        html.contains("db-pass has none to keep in kv-payments-test."),
        "{html}"
    );
    assert_eq!(w.dev.version_count("db-pass"), 1);
    // The other two keep their own.
    let (status, html) = w
        .post(
            "/environments/set",
            &fields(&["kv-payments-dev", "kv-payments-prod"]),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(html.contains("2 environments written"), "{html}");
    let owner = |kv: &KvState| kv.current("db-pass").unwrap().tags["owner"].clone();
    assert_eq!(owner(&w.dev), "dev@example.com");
    assert_eq!(owner(&w.prod), "ops@example.com");
}

/// The masked box is one line, so a browser joins a pasted PEM key's lines.
/// That is refused rather than stored broken.
#[tokio::test]
async fn a_pem_key_that_lost_its_line_breaks_is_refused() {
    let w = multi_world(&[]).await;
    let set = async |value: &str| {
        let fields = [
            ("vaults", "kv-payments-dev"),
            ("name", "signing"),
            ("env-vault-1", "kv-payments-dev"),
            ("env-val-1", value),
            ("enabled", "1"),
        ];
        w.post("/environments/set", &fields).await
    };
    let (status, html) = set("-----BEGIN PRIVATE KEY----- MIIEabc -----END PRIVATE KEY-----").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains("lost its line breaks"), "{html}");
    assert!(!html.contains("MIIEabc"), "never the value");
    assert!(w.dev.current("signing").is_none());
    // A whole one, from something other than a browser's box, is fine.
    let whole = "-----BEGIN PRIVATE KEY-----\nMIIEabc\n-----END PRIVATE KEY-----\n";
    let (status, _) = set(whole).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(w.dev.current("signing").unwrap().value, whole);
    // On one line on purpose, with its breaks written out, as in a service
    // account's JSON.
    let json =
        r#"{"private_key": "-----BEGIN PRIVATE KEY-----\nMIIEabc\n-----END PRIVATE KEY-----\n"}"#;
    let (status, _) = set(json).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(w.dev.current("signing").unwrap().value, json);
}

/// A saved comparison says which of its vaults it left out, on the page and
/// in the file, so it never looks whole without them.
#[tokio::test]
async fn vaults_left_out_of_a_comparison_are_named() {
    let w = multi_world(&[]).await;
    w.dev.put("db-pass", "x");
    let vaults = "kv-payments-dev,KV-GONE,kv-gone,kv-payments-dev,not%20a%20name";
    let (status, html) = w.get(&format!("/environments?vaults={vaults}")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("Not compared, because it isn't one"),
        "{html}"
    );
    assert_eq!(
        html.matches("<span class=\"item-name\">KV-GONE</span>")
            .count(),
        1
    );
    let (_, csv) = w.get(&format!("/environments.csv?vaults={vaults}")).await;
    let last = csv.trim_end().lines().last().unwrap();
    assert!(
        last.starts_with("KV-GONE,NOT READ,Not one of the vaults you can see"),
        "{csv}"
    );
    assert_eq!(csv.matches("NOT READ").count(), 1, "{csv}");
    // A parity that no tile has isn't a filter.
    let (_, all) = w
        .get(&format!("/environments?vaults={vaults}&parity=perfect"))
        .await;
    assert!(all.contains(">db-pass<"), "{all}");
    // One vault, and one that couldn't be compared with it: nothing to sync.
    assert!(
        html.contains("tile-label\">Nothing to compare with</span>"),
        "{html}"
    );
    assert!(csv.contains("db-pass,Nothing to compare with,"), "{csv}");

    // Two of three compared.
    let two = "kv-payments-dev,kv-payments-test,kv-gone";
    w.test.put("db-pass", "y");
    let (_, partly) = w.get(&format!("/environments?vaults={two}")).await;
    assert!(partly.contains("2 of 3 vaults read"));
    assert!(partly.contains("1 not visible"));
    assert!(partly.contains("Counts and comparisons cover only those vaults"));
    assert!(!partly.contains("Total secrets") && !partly.contains("At least"));
    assert!(
        partly.contains("tile-label\">In sync where read</span>"),
        "{partly}"
    );
    let (_, partly) = w.get(&format!("/environments.csv?vaults={two}")).await;
    assert!(partly.contains("db-pass,In sync where read,"), "{partly}");

    // The page's own links ask for the same vaults, so the file it offers
    // and the page a filter leads to still name what is left out.
    let link = |html: &str, start: &str| {
        let at = html.find(&format!("href=\"{start}")).expect(start) + "href=\"".len();
        html[at..at + html[at..].find('"').unwrap()].replace("&#38;", "&")
    };
    let (_, csv) = w.get(&link(&html, "/environments.csv?")).await;
    assert!(csv.contains("KV-GONE,NOT READ"), "{csv}");
    let (_, filtered) = w
        .get(&link(&html, "/environments?vaults=").replace("parity=", "parity=missing"))
        .await;
    assert!(filtered.contains("Not compared, because it isn't one"));
    let (_, cleared) = w.get(&link(&filtered, "/environments?vaults=")).await;
    assert!(cleared.contains("Not compared, because it isn't one"));
    // The filter form sends them too.
    assert!(html.contains("name=\"vaults\" value=\"kv-payments-dev,KV-GONE\""));
}

fn without_tags(html: &str) -> String {
    let tag = regex::Regex::new("<[^>]+>").unwrap();
    tag.replace_all(html, "").into_owned()
}

/// A group by name, in any case, and the cap: the vaults past it are named
/// on the page and in the file. Production isn't among them.
#[tokio::test]
async fn a_group_can_be_picked_and_a_large_one_is_capped() {
    let w = multi_world(&[]).await;
    w.dev.put("db-pass", "x");
    let (_, html) = w.get("/environments?group=PAYMENTS").await;
    assert!(html.contains("aria-current=\"page\">payments "));
    assert!(html.contains(">db-pass<"));
    let (_, html) = w.get("/environments?group=nothing").await;
    assert!(html.contains("No vaults selected"), "{html}");

    let rows = (0..9)
        .map(|i| {
            let mut v = support::vault_row(&format!("kv-app{i}"), "sub-nonprod", true);
            v["tags"] = json!({"app": "big", "env": if i == 4 { "prod" } else { "dev" }});
            v
        })
        .collect();
    *w.arm.state.vaults.lock().unwrap() = rows;
    let (_, html) = w.get("/environments?group=big").await;
    assert!(html.contains("1 past the limit"));
    assert!(!html.contains("Total secrets"));
    let text = without_tags(&html);
    let said = "Showing 8 of the 9 vaults in this selection. Not compared: kv-app8. Use";
    assert!(text.contains(said), "{text}");
    assert!(
        html.contains("href=\"/environments.csv?group=big&#38;"),
        "{html}"
    );
    let (_, csv) = w.get("/environments.csv?group=big").await;
    assert!(
        csv.contains("kv-app8,CUT OFF,Past the 8 vaults one comparison holds"),
        "{csv}"
    );

    // A secret's own page keeps its vault, and production, and says as much.
    let (_, html) = w.get("/v/kv-app8/secrets/db-pass").await;
    let text = without_tags(&html);
    assert!(
        html.contains(">kv-app8 <span class=\"badge\">Current<"),
        "{html}"
    );
    assert!(
        html.contains("href=\"/v/kv-app4/secrets/db-pass\""),
        "{html}"
    );
    let said = "Not here: kv-app7. Keyring compares up to 8 vaults at a time.";
    assert!(text.contains(said), "{text}");

    // With no groups it is every vault: too many to name them all.
    let rows = (10..33).map(|i| support::vault_row(&format!("kv-{i}"), "sub-nonprod", true));
    *w.arm.state.vaults.lock().unwrap() = rows.collect();
    let (_, html) = w.get("/environments").await;
    let text = without_tags(&html);
    assert!(text.contains("Not compared: kv-18, kv-19, "), "{text}");
    assert!(text.contains(", kv-29 and 3 more. Use"), "{text}");
}

/// A long value for each vault is within the limit of one, and so is the form
/// that they come in.
#[tokio::test]
async fn long_values_for_every_vault_are_taken() {
    let w = multi_world(&[]).await;
    let [a, b, c] = ["\u{20ac}", "\u{20ad}", "\u{20ae}"].map(|c| c.repeat(25 * 1024));
    let (status, html) = w
        .post(
            "/environments/set",
            &[
                (
                    "vaults",
                    "kv-payments-dev,kv-payments-test,kv-payments-prod",
                ),
                ("name", "settings"),
                ("env-vault-1", "kv-payments-dev"),
                ("env-val-1", &a),
                ("env-vault-2", "kv-payments-test"),
                ("env-val-2", &b),
                ("env-vault-3", "kv-payments-prod"),
                ("env-val-3", &c),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{html}");
    for vault in [&w.dev, &w.test, &w.prod] {
        assert_eq!(vault.version_count("settings"), 1, "{html}");
    }
}

/// Values aren't put back in a form that comes again, and a box left blank is
/// skipped: somebody who types only one again would leave the rest as they are.
#[tokio::test]
async fn values_lost_to_an_error_are_said_to_be() {
    let w = multi_world(&[]).await;
    let says = "Type every value again";
    let vaults = "kv-payments-dev,kv-payments-prod";
    let (_, html) = w.get(&format!("/environments/set?vaults={vaults}")).await;
    assert!(!html.contains(says), "{html}");
    let (status, html) = w
        .post(
            "/environments/set",
            &[
                ("vaults", vaults),
                ("name", "api-key"),
                ("env-vault-1", "kv-payments-dev"),
                ("env-val-1", "for-dev"),
                ("env-vault-2", "kv-payments-prod"),
                ("env-val-2", "for-prod"),
                ("expires", "2001-01-01"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{html}");
    assert!(html.contains(says), "{html}");
    assert!(!html.contains("for-prod"), "{html}");
}

/// Pasting a value with stray leading or trailing whitespace into Set across
/// environments keeps the exact bytes and notes it on the results page without
/// echoing any value.
#[tokio::test]
async fn edge_whitespace_is_noted_on_set_across_environments_results() {
    let w = multi_world(&[]).await;
    let vaults = "kv-payments-dev,kv-payments-prod";
    let notice = "Note: one or more saved values start or end with a space or line break.";

    let (status, html) = w
        .post(
            "/environments/set",
            &[
                ("vaults", vaults),
                ("name", "clean-env-secret"),
                ("env-vault-1", "kv-payments-dev"),
                ("env-val-1", "dev-clean"),
                ("env-vault-2", "kv-payments-prod"),
                ("env-val-2", "prod-clean"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(!html.contains(notice), "{html}");

    let (status, html) = w
        .post(
            "/environments/set",
            &[
                ("vaults", vaults),
                ("name", "padded-env-secret"),
                ("env-vault-1", "kv-payments-dev"),
                ("env-val-1", "dev-clean"),
                ("env-vault-2", "kv-payments-prod"),
                ("env-val-2", "prod-padded \n"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(html.contains(notice), "{html}");
    assert!(!html.contains("prod-padded"), "{html}");
    assert_eq!(
        w.prod.current("padded-env-secret").unwrap().value,
        "prod-padded \n"
    );
}

/// Set across environments warns on the form and results page when an existing
/// secret is disabled (and stays disabled) or expires within 30 days (and
/// keeps that date because Expires was left blank).
#[tokio::test]
async fn set_across_environments_warns_about_disabled_and_soon_expiring_existing_secrets() {
    let w = multi_world(&[]).await;
    let now = support::now_unix();
    let vaults = "kv-payments-test,kv-payments-prod";

    w.test.put_with("go-live-key", "test-old", |v| {
        v.exp = Some(now + 180 * DAY);
    });
    w.prod.put_with("go-live-key", "prod-old", |v| {
        v.enabled = false;
        v.exp = Some(now + 2 * DAY);
    });

    // Opening the form with the secret name surfaces both disabled and soon-expiring state.
    let (status, form_html) = w
        .get(&format!(
            "/environments/set?vaults={vaults}&name=go-live-key"
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{form_html}");
    assert!(
        form_html.contains("Disabled (stays disabled)"),
        "form note should flag disabled prod secret: {form_html}"
    );
    assert!(
        form_html.contains("leaving Expires blank keeps this date"),
        "form note should flag soon-expiring prod secret: {form_html}"
    );

    // Submitting with Expires left blank and Enabled ticked keeps prod disabled
    // and keeps its 2-day expiry, and flags both on the results page.
    let (status, res_html) = w
        .post(
            "/environments/set",
            &[
                ("vaults", vaults),
                ("name", "go-live-key"),
                ("env-vault-1", "kv-payments-test"),
                ("env-val-1", "new-test-go-live-val"),
                ("env-vault-2", "kv-payments-prod"),
                ("env-val-2", "new-prod-go-live-val"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{res_html}");
    assert!(
        res_html.contains("Still disabled"),
        "results row should flag disabled prod secret: {res_html}"
    );
    assert!(
        res_html.contains("Still expires "),
        "results row should flag soon-expiring prod secret: {res_html}"
    );
    assert!(
        res_html.contains("stayed disabled"),
        "results page should warn about disabled secrets: {res_html}"
    );
    assert!(
        res_html.contains("kept an expiry date within 30 days"),
        "results page should warn about kept soon-expiring dates: {res_html}"
    );
    let prod_cur = w.prod.current("go-live-key").unwrap();
    assert!(!prod_cur.enabled, "disabled secret stays disabled");
    assert_eq!(prod_cur.exp, Some(now + 2 * DAY));
    assert_eq!(res_html.matches("Still disabled").count(), 1);
    assert_eq!(res_html.matches("Still expires ").count(), 1);
    assert!(!res_html.contains("new-test-go-live-val"));
    assert!(!res_html.contains("new-prod-go-live-val"));

    // Providing a fresh expiry date and unticking Enabled suppresses both warnings.
    let future_date = keyring::dates::iso_date(now + 180 * DAY);
    let (status, clean_html) = w
        .post(
            "/environments/set",
            &[
                ("vaults", vaults),
                ("name", "go-live-key"),
                ("env-vault-2", "kv-payments-prod"),
                ("env-val-2", "extended-prod-val"),
                ("expires", &future_date),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{clean_html}");
    assert!(!clean_html.contains("Still disabled"), "{clean_html}");
    assert!(!clean_html.contains("Still expires "), "{clean_html}");

    // An expired secret shows the expired form note and drops the old date cleanly.
    w.prod.put_with("expired-key", "old-exp", |v| {
        v.exp = Some(now - 2 * DAY);
    });
    let (status, exp_form) = w
        .get(&format!(
            "/environments/set?vaults={vaults}&name=expired-key"
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{exp_form}");
    assert!(
        exp_form.contains("Expired (leaving Expires blank drops the old expiry date)"),
        "{exp_form}"
    );
}

#[tokio::test]
async fn incomplete_inventory_is_not_a_missing_environment_secret() {
    use support::fault::{Broken, Fault};
    let w = multi_world(&[]).await;
    w.dev.put("api-token", "dev-val");
    // Remove "value" after "nextLink" from the empty list response.
    *w.prod.fault.lock().unwrap() = Some(Fault::at("/secrets", Broken::Odd(1)));
    let (_, html) = w.get("/environments").await;
    assert!(html.contains(">Not read<"));
    let (_, csv) = w.get("/environments.csv").await;
    assert!(csv.contains("kv-payments-prod,NOT READ,"));
}

#[tokio::test]
async fn named_form_keeps_its_baseline_through_validation_errors() {
    let vaults = "kv-payments-dev,kv-payments-prod";
    for (there, blank) in [(true, false), (false, false), (true, true)] {
        let w = multi_world(&[("KEYRING_REQUIRE_REASON", "all")]).await;
        if there {
            w.prod.put("api-key", "original");
        }
        let (_, mut html) = w
            .get(&format!("/environments/set?vaults={vaults}&name=api-key"))
            .await;
        w.prod.put("api-key", "colleague");
        for attempt in 0..3 {
            let dev = support::hidden_value(&html, "env-saw-1").unwrap();
            let prod = support::hidden_value(&html, "env-saw-2").unwrap();
            let (status, page) = w
                .post(
                    "/environments/set",
                    &[
                        ("vaults", vaults),
                        ("saw_name", "api-key"),
                        ("name", "api-key"),
                        ("env-vault-1", "kv-payments-dev"),
                        ("env-saw-1", &dev),
                        ("env-val-1", "for-dev"),
                        ("env-vault-2", "kv-payments-prod"),
                        ("env-saw-2", &prod),
                        (
                            "env-val-2",
                            if blank && attempt == 0 {
                                ""
                            } else {
                                "for-prod"
                            },
                        ),
                        ("reason", if attempt == 2 { "scheduled change" } else { "" }),
                        ("enabled", "1"),
                    ],
                )
                .await;
            if attempt < 2 {
                assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
                assert!(page.contains("href=\"#reason\""));
                assert!(!page.contains("for-prod"));
            } else {
                assert_eq!(status, StatusCode::OK);
                assert_eq!(w.prod.current("api-key").unwrap().value, "colleague");
                assert_eq!(w.dev.current("api-key").unwrap().value, "for-dev");
                assert!(page.contains(">Changed since<"));
                assert!(html.contains("Changed since you opened this form"));
            }
            html = page;
        }
    }
}

#[tokio::test]
async fn named_form_never_replaces_an_unread_existing_secret() {
    let w = multi_world(&[]).await;
    w.prod.put("api-key", "original");
    let path = "/environments/set?vaults=kv-payments-prod&name=api-key";
    *w.prod.fail.lock().unwrap() = Some((403, "Forbidden"));
    let (_, html) = w.get(path).await;
    let saw = support::hidden_value(&html, "env-saw-1").unwrap();
    assert_eq!(saw, "");
    *w.prod.fail.lock().unwrap() = None;
    let (_, result) = w
        .post(
            "/environments/set",
            &[
                ("vaults", "kv-payments-prod"),
                ("saw_name", "api-key"),
                ("name", "api-key"),
                ("env-vault-1", "kv-payments-prod"),
                ("env-saw-1", &saw),
                ("env-val-1", "for-prod"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(w.prod.current("api-key").unwrap().value, "original");
    assert!(result.contains(">Not checked<"));
    assert!(result.contains("check this secret when you opened the form"));
    assert!(result.contains("/environments/set?vaults=kv-payments-prod&#38;name=api-key"));
    assert!(w.prod.value_reads().is_empty());
}

#[tokio::test]
async fn correcting_an_invalid_name_keeps_the_original_vault_checks() {
    let vaults = "kv-payments-dev,kv-payments-test,kv-payments-prod";
    for invalid in ["", "api/key", "-api-key"] {
        let w = multi_world(&[]).await;
        w.test.put("api-key", "original");
        w.prod.put("api-key", "unseen");
        *w.prod.fail.lock().unwrap() = Some((403, "Forbidden"));
        let (_, mut html) = w
            .get(&format!("/environments/set?vaults={vaults}&name=api-key"))
            .await;
        *w.prod.fail.lock().unwrap() = None;
        w.test.put("api-key", "colleague");
        for name in [invalid, invalid, "api-key"] {
            let [seen, dev, test, prod] = ["saw_name", "env-saw-1", "env-saw-2", "env-saw-3"]
                .map(|field| support::hidden_value(&html, field).unwrap());
            let (status, page) = w
                .post(
                    "/environments/set",
                    &[
                        ("vaults", vaults),
                        ("saw_name", &seen),
                        ("name", name),
                        ("env-vault-1", "kv-payments-dev"),
                        ("env-saw-1", &dev),
                        ("env-val-1", "for-dev"),
                        ("env-vault-2", "kv-payments-test"),
                        ("env-saw-2", &test),
                        ("env-val-2", "for-test"),
                        ("env-vault-3", "kv-payments-prod"),
                        ("env-saw-3", &prod),
                        ("env-val-3", "for-prod"),
                        ("enabled", "1"),
                    ],
                )
                .await;
            if name == invalid {
                assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
                assert!(!page.contains("for-prod"));
            } else {
                assert_eq!(status, StatusCode::OK);
                assert_eq!(w.test.current("api-key").unwrap().value, "colleague");
                assert_eq!(w.prod.current("api-key").unwrap().value, "unseen");
                assert_eq!(w.dev.current("api-key").unwrap().value, "for-dev");
                assert_eq!(seen, "api-key");
                assert!(page.contains(">Changed since<"));
                assert!(page.contains(">Not checked<"));
            }
            html = page;
        }
    }
}

#[tokio::test]
async fn environments_set_populates_owner_options_datalist() {
    let w = multi_world(&[]).await;
    w.dev.put_with("api-key", "v", |s| {
        s.tags.insert("owner".into(), "payments@example.com".into());
    });
    let (status, html) = w
        .get("/environments/set?vaults=kv-payments-dev,kv-payments-prod&name=api-key")
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("<datalist id=\"owner-options\">")
            && html.contains("<option value=\"payments@example.com\">"),
        "owner datalist must suggest existing owners: {html}"
    );
}
