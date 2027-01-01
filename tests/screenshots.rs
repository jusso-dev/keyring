//! A demo of Keyring for the README screenshots. Not a test: it serves the
//! real app, signed in, over the mocks in `tests/support`, with made-up
//! data, until it is stopped. `#[ignore]`d, so `cargo test` and CI skip it.
//!
//! ```sh
//! cargo test --test screenshots -- --ignored --nocapture
//! KEYRING_DEMO_COOKIE=keyring_session=... scripts/screenshots.sh
//! ```
//!
//! It listens on `127.0.0.1:3999` (or `KEYRING_DEMO_PORT`) and prints a
//! line `KEYRING_DEMO_COOKIE=keyring_session=...` once it is ready. Nothing
//! here talks to Azure. Every value is fake. A setting in its own
//! environment is used, such as `KEYRING_SHARING=true`, which the screenshots
//! go without, and `APP_BASE_URL` for a proxy in front of it.

mod support;

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::json;
use support::keyvault::KvState;

const DAY: i64 = 86_400;

/// A throwaway self-signed certificate, `CN=payments-api.demo.example`.
const DEMO_CERT_PEM: &str = include_str!("fixtures/demo-cert.pem");
/// Another, for the certificate that is about to expire.
const DEMO_CERT_SOON_PEM: &str = include_str!("fixtures/demo-cert-soon.pem");

const SETTLEMENT_APP: &str = "11111111-aaaa-4aaa-8aaa-111111111111";
const CHANGE_MINUTES: i64 = 38;
const PAYMENTS: &str = "kv-payments-prod";
const PAYMENTS_DEV: &str = "kv-payments-dev";
const PAYMENTS_TEST: &str = "kv-payments-test";
/// Real sign-in names and notes are long. The demo uses values as long as
/// a real tenant's, so a row that wraps shows up in the screenshots.
const OWNER_LONG: &str = "payments-platform-oncall@demo-enterprise.example";
const PERSON_LONG: &str = "alexandra.taylor-whitfield@demo-enterprise.example";
const WORKSPACE: &str = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-security/providers/Microsoft.OperationalInsights/workspaces/law-keyring-audit";
const PLATFORM: &str = "kv-platform-dev";
const IDENTITY: &str = "kv-identity-test";

fn now() -> i64 {
    keyring::azure::secrets::now_ts()
}

fn tags(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

/// The vault the main screenshots use.
fn seed_payments(kv: &KvState) {
    let n = now();
    // Older versions first, so the detail page has a history.
    kv.put_with("db-connection-string", "demo-old-connection-string", |v| {
        v.content_type = Some("text/plain".into());
        v.created = n - 120 * DAY;
        v.updated = n - 120 * DAY;
    });
    kv.put_with(
        "db-connection-string",
        "Server=demo-sql.example;Database=payments;User Id=demo-app;Password=demo-not-a-real-password",
        |v| {
            v.content_type = Some("text/plain".into());
            v.created = n - CHANGE_MINUTES * 60;
            v.updated = v.created;
            v.exp = Some(n + 18 * DAY);
            v.tags = tags(&[
                ("owner", OWNER_LONG),
                ("rotation", "quarterly"),
                (
                    "description",
                    "Connection string for the nightly settlement job that reconciles card payments with the bank file. Ask payments before rotating.",
                ),
            ]);
        },
    );
    kv.put_with(
        "payments-gateway-settlement-reconciliation-db-password",
        "demo-settlement-value",
        |v| {
            v.content_type = Some("application/vnd.demo.settlement-credentials+json".into());
            v.created = n - 75 * DAY;
            v.updated = n - 75 * DAY;
            v.exp = Some(n + 52 * DAY);
            v.tags = tags(&[
                ("owner", "kr-e2e-colleague-1118@demo-enterprise.example"),
                ("env", "prod"),
                (
                    "description",
                    "Read by the settlement reconciliation worker in the payments AKS cluster",
                ),
            ]);
        },
    );
    kv.put_with("stripe-webhook-secret", "demo-whsec-0000000000", |v| {
        v.content_type = Some("text/plain".into());
        v.created = n - 400 * DAY;
        v.updated = n - 400 * DAY;
        v.exp = Some(n - 6 * DAY);
        v.tags = tags(&[
            ("owner", OWNER_LONG),
            (
                "description",
                "Verifies webhook calls from the card processor",
            ),
        ]);
    });
    kv.put_with("legacy-ftp-password", "demo-legacy-value", |v| {
        v.enabled = false;
        v.created = n - 700 * DAY;
        v.updated = n - 90 * DAY;
        v.tags = tags(&[("status", "retired")]);
    });
    kv.put_with("partner-api-key", "demo-partner-key-0000", |v| {
        v.content_type = Some("application/x-api-key".into());
        v.created = n - DAY;
        v.updated = n - DAY;
        v.nbf = Some(n + 5 * DAY);
        v.exp = Some(n + 370 * DAY);
        v.tags = tags(&[("owner", "integrations")]);
    });
    kv.put_with(
        "jwt-signing-config",
        r#"{"issuer":"https://auth.demo.example","audience":"demo-api"}"#,
        |v| {
            v.content_type = Some("application/json".into());
            v.created = n - 30 * DAY;
            v.updated = n - 30 * DAY;
            v.exp = Some(n + 200 * DAY);
            v.tags = tags(&[("owner", "platform"), ("env", "prod")]);
        },
    );
    kv.put_with("smtp-relay-password", "demo-smtp-value", |v| {
        v.created = n - 60 * DAY;
        v.updated = n - 60 * DAY;
        v.exp = Some(n + 4 * DAY);
        v.tags = tags(&[("owner", "notifications")]);
    });
    kv.put_with("redis-access-key", "demo-redis-value", |v| {
        v.created = n - 45 * DAY;
        v.updated = n - 45 * DAY;
    });

    // Certificates. Each one also makes the key behind it.
    let policy = |subject: &str, exportable: bool, actions: serde_json::Value| {
        let mut p = support::certs::default_policy(exportable, false);
        p["x509_props"]["subject"] = json!(subject);
        p["lifetime_actions"] = actions;
        p
    };
    let version = kv.add_cert_version(
        "payments-api-tls",
        support::dated_cert(DEMO_CERT_PEM, n - 12 * DAY, n + 353 * DAY),
        policy(
            "CN=payments-api.demo.example",
            true,
            json!([{"trigger": {"days_before_expiry": 30}, "action": {"action_type": "AutoRenew"}}]),
        ),
        |v| {
            v.created = n - 12 * DAY;
            v.nbf = Some(n - 12 * DAY);
            v.exp = Some(n + 353 * DAY);
            v.tags = tags(&[("owner", "payments-team")]);
        },
    );
    behind(kv, "payments-api-tls", &version);

    let version = kv.add_cert_version(
        "internal-gateway",
        support::dated_cert(DEMO_CERT_SOON_PEM, n - 353 * DAY, n + 12 * DAY),
        policy(
            "CN=internal-gateway.demo.example",
            false,
            json!([{"trigger": {"days_before_expiry": 30}, "action": {"action_type": "EmailContacts"}}]),
        ),
        |v| {
            v.created = n - 353 * DAY;
            v.nbf = Some(n - 353 * DAY);
            v.exp = Some(n + 12 * DAY);
            v.tags = tags(&[("owner", "platform")]);
        },
    );
    behind(kv, "internal-gateway", &version);

    // Keys: RSA with a rotation policy, EC, and one about to expire.
    kv.add_key_with("payments-signing", "RSA", |v| {
        v.created = n - 200 * DAY;
        v.exp = Some(n + 165 * DAY);
        v.ops = vec!["sign".into(), "verify".into()];
        v.tags = tags(&[("owner", "payments-team")]);
    });
    kv.add_key_with("payments-signing", "RSA", |v| {
        v.created = n - 20 * DAY;
        v.exp = Some(n + 345 * DAY);
        v.ops = vec!["sign".into(), "verify".into()];
        v.tags = tags(&[("owner", "payments-team")]);
    });
    kv.keys
        .lock()
        .unwrap()
        .get_mut("payments-signing")
        .unwrap()
        .rotation = json!({
        "lifetimeActions": [
            {"trigger": {"timeAfterCreate": "P335D"}, "action": {"type": "Rotate"}},
            {"trigger": {"timeBeforeExpiry": "P30D"}, "action": {"type": "Notify"}}
        ],
        "attributes": {"expiryTime": "P365D", "created": n - 200 * DAY, "updated": n - 20 * DAY}
    });
    kv.add_key_with("card-data-wrap", "RSA-HSM", |v| {
        v.created = n - 90 * DAY;
        v.ops = vec!["wrapKey".into(), "unwrapKey".into()];
        v.tags = tags(&[("pci", "in-scope")]);
    });
    kv.add_key_with("webhook-signer", "EC", |v| {
        v.crv = Some("P-256".into());
        v.created = n - 340 * DAY;
        v.exp = Some(n + 25 * DAY);
        v.ops = vec!["sign".into(), "verify".into()];
    });
    *kv.premium.lock().unwrap() = true;

    // Deleted items.
    kv.put_with("old-merchant-token", "demo-deleted-value", |v| {
        v.created = n - 300 * DAY;
        v.updated = n - 300 * DAY;
        v.tags = tags(&[("owner", "payments-team")]);
    });
    kv.soft_delete("old-merchant-token");
    kv.put_with("test-card-processor-key", "demo-deleted-value", |v| {
        v.created = n - 100 * DAY;
        v.updated = n - 100 * DAY;
    });
    kv.soft_delete("test-card-processor-key");
    let mut deleted = kv.deleted.lock().unwrap();
    for (i, d) in deleted.values_mut().enumerate() {
        d.deleted = n - (3 + 9 * i as i64) * DAY;
        d.purge = d.deleted + 90 * DAY;
    }
}

/// The secret and key that Key Vault keeps behind a certificate version, with
/// its dates and tags.
fn behind(kv: &KvState, name: &str, version: &str) {
    let kind = "application/x-pkcs12".into();
    kv.add_backing_secret(name, version, "demo-pfx-placeholder", kind);
    let tags = kv.certs.lock().unwrap()[name]
        .versions
        .last()
        .unwrap()
        .tags
        .clone();
    kv.copy_cert_tags(name, version, &tags);
}

fn seed_payments_dev(kv: &KvState) {
    let n = now();
    kv.put_with(
        "db-connection-string",
        "Server=dev-sql.example;Database=payments_dev;User Id=dev-app;Password=demo-dev-only",
        |v| {
            v.content_type = Some("text/plain".into());
            v.created = n - 8 * DAY;
            v.updated = n - 8 * DAY;
            v.exp = Some(n + 120 * DAY);
            v.tags = tags(&[("owner", OWNER_LONG), ("env", "dev")]);
        },
    );
    kv.put_with("stripe-webhook-secret", "demo-whsec-dev-0001", |v| {
        v.content_type = Some("text/plain".into());
        v.created = n - 30 * DAY;
        v.updated = n - 30 * DAY;
        v.exp = Some(n + 180 * DAY);
        v.tags = tags(&[("owner", OWNER_LONG), ("env", "dev")]);
    });
    kv.put_with(
        "jwt-signing-config",
        r#"{"issuer":"https://auth.dev.example"}"#,
        |v| {
            v.content_type = Some("application/json".into());
            v.created = n - 20 * DAY;
            v.updated = n - 20 * DAY;
            v.exp = Some(n + 200 * DAY);
            v.tags = tags(&[("owner", "platform"), ("env", "dev")]);
        },
    );
    kv.put_with("apple-pay-merchant-key", "demo-applepay-dev", |v| {
        v.content_type = Some("application/x-api-key".into());
        v.created = n - 2 * DAY;
        v.updated = n - 2 * DAY;
        v.exp = Some(n + 360 * DAY);
        v.tags = tags(&[("owner", OWNER_LONG), ("env", "dev")]);
    });
}

fn seed_payments_test(kv: &KvState) {
    let n = now();
    kv.put_with(
        "db-connection-string",
        "Server=test-sql.example;Database=payments_test;User Id=test-app;Password=demo-test-only",
        |v| {
            v.content_type = Some("text/plain".into());
            v.created = n - 10 * DAY;
            v.updated = n - 10 * DAY;
            v.exp = Some(n + 90 * DAY);
            v.tags = tags(&[("owner", OWNER_LONG), ("env", "test")]);
        },
    );
    kv.put_with("stripe-webhook-secret", "demo-whsec-test-0002", |v| {
        v.content_type = Some("text/plain".into());
        v.created = n - 30 * DAY;
        v.updated = n - 30 * DAY;
        v.exp = Some(n + 150 * DAY);
        v.tags = tags(&[("owner", OWNER_LONG), ("env", "test")]);
    });
    kv.put_with(
        "jwt-signing-config",
        r#"{"issuer":"https://auth.test.example"}"#,
        |v| {
            v.content_type = Some("application/json".into());
            v.created = n - 25 * DAY;
            v.updated = n - 25 * DAY;
            v.exp = Some(n + 190 * DAY);
            v.tags = tags(&[
                ("owner", "payments-qa@demo-enterprise.example"),
                ("env", "test"),
            ]);
        },
    );
    kv.put_with("apple-pay-merchant-key", "demo-applepay-test", |v| {
        v.content_type = Some("application/x-api-key".into());
        v.created = n - DAY;
        v.updated = n - DAY;
        v.exp = Some(n + 360 * DAY);
        v.tags = tags(&[("owner", OWNER_LONG), ("env", "test")]);
    });
}

fn seed_platform(kv: &KvState) {
    let n = now();
    kv.put_with("github-actions-token", "demo-gha-token", |v| {
        v.created = n - 80 * DAY;
        v.updated = n - 80 * DAY;
        v.exp = Some(n + 10 * DAY);
        v.tags = tags(&[("owner", "platform")]);
    });
    kv.put_with("container-registry-password", "demo-acr-value", |v| {
        v.created = n - 340 * DAY;
        v.updated = n - 340 * DAY;
        v.exp = Some(n - 2 * DAY);
    });
    kv.put_with("grafana-admin", "demo-grafana-value", |v| {
        v.created = n - 20 * DAY;
        v.updated = n - 20 * DAY;
        v.exp = Some(n + 70 * DAY);
    });
    kv.put("feature-flags-sdk-key", "demo-flags-value");
    kv.add_key_with("terraform-state", "RSA", |v| {
        v.created = n - 150 * DAY;
        v.exp = Some(n + 215 * DAY);
    });
}

fn seed_identity(kv: &KvState) {
    let n = now();
    kv.put_with("oidc-client-secret", "demo-oidc-value", |v| {
        v.created = n - 170 * DAY;
        v.updated = n - 170 * DAY;
        v.exp = Some(n + 26 * DAY);
        v.tags = tags(&[("owner", "identity")]);
    });
    kv.put_with("saml-signing-passphrase", "demo-saml-value", |v| {
        v.created = n - 500 * DAY;
        v.updated = n - 500 * DAY;
        v.exp = Some(n + 140 * DAY);
    });
    let version = kv.add_cert_version(
        "sso-signing",
        support::dated_cert(DEMO_CERT_PEM, n - 40 * DAY, n + 50 * DAY),
        support::certs::default_policy(false, false),
        |v| {
            v.created = n - 40 * DAY;
            v.nbf = Some(n - 40 * DAY);
            v.exp = Some(n + 50 * DAY);
        },
    );
    behind(kv, "sso-signing", &version);
}

fn vault_row(name: &str, sub: &str, env: &str, location: &str) -> serde_json::Value {
    let mut row = support::vault_row(name, sub, true);
    let mut t = json!({"env": env, "owner": "platform"});
    if name.starts_with("kv-payments-") {
        t["app"] = json!("payments");
    }
    row["tags"] = t;
    row["location"] = json!(location);
    row["enablePurgeProtection"] = json!(env == "prod");
    row
}

fn audit_row(ago_minutes: i64, who: &str, op: &str, item: &str, status: u16) -> support::RawEvent {
    let time = keyring::dates::rfc3339(now() - ago_minutes * 60);
    support::RawEvent::new(PAYMENTS, &time, who, op, item, status)
}

/// Keyring's own events for the Keyring activity view, with a long
/// sign-in name and events no one signed in for.
fn keyring_rows() -> Vec<Vec<(&'static str, serde_json::Value)>> {
    let at = |ago_minutes: i64| {
        let t = now() - ago_minutes * 60;
        let secs = t.rem_euclid(DAY);
        format!(
            "{}T{:02}:{:02}:{:02}.123Z",
            keyring::dates::iso_date(t),
            secs / 3600,
            (secs % 3600) / 60,
            secs % 60
        )
    };
    let row = |ago: i64, action: &str, outcome: &str, who: &str, item: &str| {
        let mut r = vec![
            ("TimeGenerated", json!(at(ago))),
            ("Vault", json!(PAYMENTS)),
            ("Action", json!(action)),
            ("Outcome", json!(outcome)),
            ("ActorUpn", json!(who)),
            ("ItemKind", json!("secret")),
            ("ItemName", json!(item)),
        ];
        if !who.is_empty() {
            r.push(("ClientIp", json!("203.0.113.24")));
        }
        r
    };
    let mut refused = row(
        40,
        "secret.purge",
        "refused",
        PERSON_LONG,
        "old-merchant-token",
    );
    refused.push(("ReasonCode", json!("purge_disabled")));
    let mut revealed = row(
        12,
        "secret.reveal",
        "success",
        PERSON_LONG,
        "payments-gateway-settlement-reconciliation-db-password",
    );
    revealed.push((
        "Reason",
        json!("Checking the settlement job's database login after the failed nightly run"),
    ));
    revealed.push(("Ticket", json!("INC-20418")));
    vec![
        row(3, "notify.sent", "success", "", "stripe-webhook-secret"),
        revealed,
        row(
            25,
            "secret.bulk_update",
            "success",
            "alex.taylor@demo.example",
            "smtp-relay-password",
        ),
        refused,
        row(
            90,
            "share.revoke",
            "success",
            "alex.taylor@demo.example",
            "db-connection-string",
        ),
        row(180, "notify.failed", "failed", "", "github-actions-token"),
    ]
}

/// Role assignments and PIM state for the Access and My access pages of
/// the walkthrough guides. Made-up object IDs, all zeros but the last digit.
fn seed_access(arm: &support::ArmState) {
    const SUB: &str = "/subscriptions/sub-a";
    let rg = format!("{SUB}/resourceGroups/rg-{PAYMENTS}");
    let vault = format!("{rg}/providers/Microsoft.KeyVault/vaults/{PAYMENTS}");
    let who = |n: u32| format!("00000000-0000-0000-0000-00000000000{n}");
    let a = |scope: &str, role: &str, n: u32, kind: &str| {
        (scope.to_owned(), role.to_owned(), who(n), kind.to_owned())
    };
    let mut m = arm.authz.lock().unwrap();
    m.assignments = vec![
        a(SUB, support::OWNER_ROLE, 1, "User"),
        a(&rg, support::SECRETS_USER, 2, "Group"),
        a(&vault, support::CERT_OFFICER, 3, "ServicePrincipal"),
        a(&vault, support::SECRETS_USER, 4, "User"),
    ];
    m.eligible = vec![a(&vault, support::SECRETS_USER, 5, "User")];
    let end = support::rfc3339_utc(support::now_unix() + 95 * 60);
    m.pim.active = vec![(
        vault.clone(),
        support::SECRETS_USER.into(),
        "Activated".into(),
        Some(end),
    )];
    m.pim.eligible = vec![(
        rg,
        support::CERT_OFFICER.into(),
        format!(
            "{SUB}/providers/Microsoft.Authorization/roleEligibilitySchedules/00000000-0000-0000-0000-000000000009"
        ),
    )];
}

fn seed_audit(arm: &support::ArmState) {
    *arm.diagnostics.lock().unwrap() = Some(support::audit_settings(true));
    let events = vec![
        audit_row(1, "", "SecretGet", "db-connection-string", 200).by_app(
            SETTLEMENT_APP,
            "22222222-bbbb-4bbb-8bbb-222222222222",
            false,
        ),
        audit_row(
            2,
            PERSON_LONG,
            "SecretGet",
            "payments-gateway-settlement-reconciliation-db-password",
            200,
        ),
        audit_row(
            4,
            "alex.taylor@demo.example",
            "SecretGet",
            "db-connection-string",
            200,
        ),
        audit_row(
            CHANGE_MINUTES,
            "alex.taylor@demo.example",
            "SecretSet",
            "db-connection-string",
            200,
        ),
        audit_row(
            95,
            "deploy-pipeline (app)",
            "SecretGet",
            "stripe-webhook-secret",
            200,
        ),
        audit_row(
            160,
            "sam.nguyen@demo.example",
            "KeyRotate",
            "payments-signing",
            200,
        ),
        audit_row(
            300,
            "jordan.lee@demo.example",
            "SecretGet",
            "legacy-ftp-password",
            403,
        ),
        audit_row(
            420,
            "sam.nguyen@demo.example",
            "CertificatePolicyUpdate",
            "payments-api-tls",
            200,
        ),
        audit_row(
            1500,
            "alex.taylor@demo.example",
            "SecretDelete",
            "old-merchant-token",
            200,
        ),
        audit_row(
            2900,
            "deploy-pipeline (app)",
            "KeySign",
            "webhook-signer",
            200,
        ),
    ];

    *arm.workspace_events.lock().unwrap() = vec![("/workspaces/logs".into(), events)];
    *arm.keyring_rows.lock().unwrap() = keyring_rows();
}

async fn incident_demo() -> support::World {
    let kv = Arc::new(KvState::demo());
    seed_payments(&kv);
    let w = support::world_of_vaults_with(
        vec![(PAYMENTS, kv), (PAYMENTS_DEV, Arc::new(KvState::demo()))],
        &[],
    )
    .await;
    seed_audit(&w.arm.state);
    w
}

#[tokio::test]
async fn demo_rollback_is_current_on_the_versions_page() {
    let mut w = incident_demo().await;
    let name = "db-connection-string";
    let old = w.kv.state.secrets.lock().unwrap()[name].versions[0]
        .version
        .clone();
    let path = format!("/v/{PAYMENTS}/secrets/{name}");
    let (_, page) = w.page(&format!("{path}/rollback?version={old}")).await;
    w.csrf = support::hidden_value(&page, "csrf").unwrap();
    let res = w
        .post(&format!("{path}/rollback"), &[("version", &old)])
        .await;
    assert_eq!(res.status(), axum::http::StatusCode::SEE_OTHER);
    let current = w.kv.state.current(name).unwrap().version;
    assert_eq!(w.kv.state.version_count(name), 3);
    let (_, html) = w.page(&format!("{path}/versions")).await;
    let first = html
        .split("<tbody>")
        .nth(1)
        .unwrap()
        .split("</tr>")
        .next()
        .unwrap();
    assert!(first.contains(&current) && first.contains("Current"));
}

#[tokio::test]
async fn demo_audit_finds_the_change_and_the_consumer_of_this_secret() {
    let w = incident_demo().await;
    let (_, audit) = w
        .page(&format!(
            "/v/{PAYMENTS}/audit?item=db-connection-string&range=31d&from=secret"
        ))
        .await;
    assert!(audit.contains("Set secret value") && audit.contains("alex.taylor@demo.example"));
    assert!(!audit.contains("stripe-webhook-secret"));
    let (_, detail) = w
        .page(&format!("/v/{PAYMENTS}/secrets/db-connection-string"))
        .await;
    assert!(detail.contains(SETTLEMENT_APP));
    let (_, dev) = w
        .page(&format!(
            "/v/{PAYMENTS_DEV}/audit?item=db-connection-string&range=31d&from=secret"
        ))
        .await;
    assert!(!dev.contains(SETTLEMENT_APP), "prod reads appeared in dev");
    assert!(audit.contains("10.0.0.4") && detail.contains("10.0.0.4"));
    for report in ["reads", "person&person=11111111-aaaa"] {
        let (_, page) = w.page(&format!("/audit?report={report}")).await;
        assert!(
            page.split("<tr>").any(|row| row.contains(SETTLEMENT_APP)
                && row.contains("db-connection-string")
                && row.contains("10.0.0.4")),
            "missing consumer in {report}"
        );
    }
}

#[tokio::test]
#[ignore = "serves a demo for the README screenshots until stopped"]
async fn serve_demo_for_screenshots() {
    let port: u16 = std::env::var("KEYRING_DEMO_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3999);
    let here = format!("http://127.0.0.1:{port}");
    let base_url: &'static str = std::env::var("APP_BASE_URL").unwrap_or(here).leak();

    let idp = support::start_idp_as("localhost").await;
    let arm = support::start_arm().await;

    let vaults: Vec<(&'static str, Arc<KvState>)> =
        [PAYMENTS, PAYMENTS_DEV, PAYMENTS_TEST, PLATFORM, IDENTITY]
            .into_iter()
            .map(|n| (n, Arc::new(KvState::demo())))
            .collect();
    seed_payments(&vaults[0].1);
    seed_payments_dev(&vaults[1].1);
    seed_payments_test(&vaults[2].1);
    seed_platform(&vaults[3].1);
    seed_identity(&vaults[4].1);
    // Reproduce incomplete inventory without a live tenant. Use a fresh
    // demo process for each set so the session cache starts empty.
    if std::env::var("KEYRING_DEMO_COVERAGE").as_deref() == Ok("partial") {
        let test = &vaults[2].1;
        *test.fail.lock().unwrap() = Some((403, "Forbidden"));
        *test.fail_path.lock().unwrap() = Some("/keys".to_owned());
        let dev = &vaults[1].1;
        *dev.fail.lock().unwrap() = Some((403, "Forbidden"));
    }
    let kv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kv_url = format!("http://{}", kv_listener.local_addr().unwrap());
    let kv_app = support::keyvault::several_vaults(vaults);
    tokio::spawn(async move { axum::serve(kv_listener, kv_app).await.unwrap() });

    *arm.state.subscriptions.lock().unwrap() = vec![
        json!({"id": "/subscriptions/sub-a", "subscriptionId": "sub-a", "name": "Demo Production"}),
        json!({"id": "/subscriptions/sub-b", "subscriptionId": "sub-b", "name": "Demo Development"}),
    ];
    *arm.state.vaults.lock().unwrap() = vec![
        vault_row(PAYMENTS, "sub-a", "prod", "australiaeast"),
        vault_row(PAYMENTS_TEST, "sub-b", "test", "australiaeast"),
        vault_row(PAYMENTS_DEV, "sub-b", "dev", "australiaeast"),
        vault_row(IDENTITY, "sub-b", "test", "australiasoutheast"),
        vault_row(PLATFORM, "sub-b", "dev", "australiaeast"),
    ];
    seed_access(&arm.state);
    seed_audit(&arm.state);

    let mut env: std::collections::HashMap<&str, String> = std::collections::HashMap::from([
        ("KEYRING_AUDIT_WORKSPACE_ID", WORKSPACE.to_owned()),
        ("ENTRA_TENANT_ID", support::TENANT.to_owned()),
        ("ENTRA_CLIENT_ID", support::CLIENT_ID.to_owned()),
        ("ENTRA_CLIENT_SECRET", support::CLIENT_SECRET.to_owned()),
        ("ENTRA_AUTHORITY_HOST", idp.authority()),
        ("KEYRING_TEST_MANAGEMENT_URL", arm.url()),
        ("KEYRING_TEST_KEYVAULT_URL", kv_url),
        ("KEYRING_TEST_LOGANALYTICS_URL", arm.url()),
        ("APP_BASE_URL", base_url.to_owned()),
        (
            "SESSION_SECRET",
            "0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
        ),
    ]);
    let graph = support::share::start_graph().await;
    env.insert("KEYRING_TEST_GRAPH_URL", graph.url());
    for (n, name, group) in [
        (1, "Jordan Lee", false),
        (2, "Joanna Marsh", false),
        (3, "Payments on call", true),
    ] {
        let at = name.to_lowercase().replace(' ', ".");
        graph.add(support::share::Person {
            id: format!("00000000-0000-4000-8000-00000000000{n}"),
            name: name.to_owned(),
            mail: Some(format!("{at}@demo.example")),
            upn: format!("{at}@demo.example"),
            group,
            security: group,
        });
    }
    // Never the addresses above: the demo only talks to the stand-ins.
    for (name, value) in std::env::vars() {
        let ours = name.starts_with("KEYRING_")
            && !name.starts_with("KEYRING_DEMO_")
            && !name.starts_with("KEYRING_TEST_");
        if ours {
            env.insert(name.leak(), value);
        }
    }
    let lookup = |k: &str| env.get(k).cloned().or_else(|| support::nowhere(k));
    let config = keyring::config::Config::from_lookup(lookup).expect("demo config");

    use keyring::auth::session::{User, UserId, UserTokens};
    let state = keyring::AppState::new(config);
    let id = state.sessions.create(
        User {
            name: "Alex Taylor".into(),
            username: Some("alex.taylor@demo.example".into()),
            subject: UserId {
                sub: "demo-subject".into(),
                oid: Some(support::USER_OID.into()),
                tid: Some(support::TENANT.into()),
            },
        },
        UserTokens {
            access_token: keyring::secret::Secret::new("demo-user-token"),
            // Sessions end after the absolute timeout whatever this says.
            expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(8 * 3600),
            refresh_token: None,
        },
    );
    state
        .sessions
        .get(&id)
        .unwrap()
        .select_vault(PAYMENTS.into());

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("demo port is free");
    println!("Keyring demo at {base_url}");
    println!("KEYRING_DEMO_COOKIE=keyring_session={id}");
    keyring::serve::serve(listener, keyring::app(state), std::future::pending())
        .await
        .unwrap();
}
