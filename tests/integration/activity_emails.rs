//! Activity emails (#259): watched reads, deletes and bulk changes, and
//! role use, through the app against mock Key Vault, ARM and ACS, with the
//! audit sink off.

use crate::support;

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use support::acs::{self, MockAcs};
use support::{IDENTITY_CLIENT_ID, IDENTITY_HEADER, SECRETS_USER, pim_rules};

const VAULT_ID: &str =
    "/subscriptions/sub-a/resourceGroups/rg-kv-test/providers/Microsoft.KeyVault/vaults/kv-test";
const RG: &str = "/subscriptions/sub-a/resourceGroups/rg-kv-test";
const SCHEDULE: &str = "/subscriptions/sub-a/providers/Microsoft.Authorization/roleEligibilitySchedules/b1477448-2cc6-4ceb-93b4-54a202a89413";

async fn world_with(types: &str, extra: &[(&'static str, &str)]) -> (support::World, MockAcs) {
    let acs = acs::start().await;
    let identity = support::start_identity().await;
    let mut env = vec![
        (
            "KEYRING_MANAGED_IDENTITY_CLIENT_ID",
            IDENTITY_CLIENT_ID.to_owned(),
        ),
        ("IDENTITY_ENDPOINT", identity.endpoint()),
        ("IDENTITY_HEADER", IDENTITY_HEADER.to_owned()),
        (
            "KEYRING_NOTIFY_ACS_ENDPOINT",
            "https://keyring-mail.australia.communication.azure.com".to_owned(),
        ),
        (
            "KEYRING_NOTIFY_SENDER",
            "DoNotReply@mail.example.com".to_owned(),
        ),
        ("KEYRING_NOTIFY_TYPES", types.to_owned()),
        ("KEYRING_NOTIFY_ADMINS", "ops@example.com".to_owned()),
        ("KEYRING_TEST_NOTIFY_ACS_URL", acs.url()),
        // So that an event has the address `w.post` comes from.
        ("KEYRING_TRUSTED_PROXY_HOPS", "1".to_owned()),
    ];
    for (k, v) in extra {
        env.push((k, (*v).to_owned()));
    }
    let w = support::world_configured(env, |c| {
        let t = &mut c.notify.as_mut().unwrap().tuning;
        t.backoff_first = Duration::from_millis(10);
        t.poll_wait_default = Duration::from_millis(10);
        t.poll_wait_max = Duration::from_millis(20);
    })
    .await;
    assert!(w.state.audit_sink.is_none(), "the audit sink is off");
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    // Leak the identity mock: it must outlive the world.
    std::mem::forget(identity);
    (w, acs)
}

fn tag(w: &support::World, name: &str, k: &str, v: &str) {
    w.kv.state
        .secrets
        .lock()
        .unwrap()
        .get_mut(name)
        .unwrap()
        .versions
        .last_mut()
        .unwrap()
        .tags
        .insert(k.into(), v.into());
}

fn owners(w: &support::World, value: &str) {
    let mut row = support::vault_row("kv-test", "sub-a", true);
    row["tags"]["keyring-owners"] = json!(value);
    *w.arm.state.vaults.lock().unwrap() = vec![row];
}

/// Wait until `n` emails were sent, then a little more, and return them.
async fn mails(acs: &MockAcs, n: usize) -> Vec<Value> {
    let start = std::time::Instant::now();
    while acs.state.attempts().len() < n {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "waited for {n} emails, got {}",
            acs.state.attempts().len()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    acs.state.attempts().into_iter().map(|a| a.body).collect()
}

/// No email arrives in a short while.
async fn none(acs: &MockAcs) {
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(acs.state.attempts().len(), 0, "{}", acs.state.all_bodies());
}

fn to(m: &Value) -> Vec<String> {
    m["recipients"]["to"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["address"].as_str().unwrap().to_owned())
        .collect()
}

fn text(m: &Value) -> String {
    m["content"]["plainText"].as_str().unwrap().to_owned()
}

async fn reveal(w: &support::World) -> StatusCode {
    let res = w.post("/v/kv-test/secrets/db-password/reveal", &[]).await;
    let s = res.status();
    let _ = support::body_text(res).await;
    s
}

#[tokio::test]
async fn a_watched_reveal_emails_the_notify_list_not_the_actor() {
    let (w, acs) = world_with("watched-reads", &[]).await;
    w.kv.state.put("db-password", "VALUELEAK");
    tag(
        &w,
        "db-password",
        "notify",
        "sam@example.com, alex@example.com",
    );
    tag(&w, "db-password", "owner", "own@example.com");
    assert_eq!(reveal(&w).await, StatusCode::OK);
    let m = mails(&acs, 1).await;
    assert_eq!(m.len(), 1);
    // Not the actor, and not the owner (the setting is off).
    assert_eq!(to(&m[0]), ["sam@example.com"]);
    let t = text(&m[0]);
    assert!(t.contains("Who: alex@example.com"), "{t}");
    assert!(t.contains("What: revealed a secret's value"), "{t}");
    assert!(t.contains("Item: secret db-password"), "{t}");
    assert!(
        t.contains("http://localhost:3000/v/kv-test/audit?range=24h&item=db-password"),
        "{t}"
    );
    assert_eq!(
        m[0]["content"]["subject"],
        "[Keyring] Watched item read: secret db-password in kv-test"
    );
    assert!(!acs.state.all_bodies().contains("VALUELEAK"));
    assert!(acs.state.violations().is_empty());
}

/// The ticket is quoted only when it's the plain kind: the pattern is the
/// deployer's, and could let through something a mail client links.
#[tokio::test]
async fn a_plain_ticket_is_in_the_email_and_a_linkable_one_is_not() {
    for (ticket, quoted) in [("CHG-1234_a#2", true), ("evil.example", false)] {
        let (w, acs) = world_with(
            "watched-reads",
            &[
                ("KEYRING_REQUIRE_REASON", "reveal"),
                ("KEYRING_REASON_TICKET_PATTERN", ".+"),
            ],
        )
        .await;
        w.kv.state.put("db-password", "x");
        tag(&w, "db-password", "notify", "sam@example.com");
        let res = w
            .post(
                "/v/kv-test/secrets/db-password/reveal",
                &[("reason", "Looking into an outage"), ("ticket", ticket)],
            )
            .await;
        assert_eq!(res.status(), StatusCode::OK);
        let t = text(&mails(&acs, 1).await[0]).to_owned();
        assert_eq!(t.contains(&format!("Ticket: {ticket}")), quoted, "{t}");
        assert_eq!(t.contains(ticket), quoted, "{t}");
        assert!(!t.contains("outage"), "the reason stays in the log");
        assert!(t.contains("Reason: Given. It is on the event"), "{t}");
    }
}

#[tokio::test]
async fn the_owner_gets_it_with_the_setting_and_the_actor_when_alone() {
    let (w, acs) = world_with("watched-reads", &[("KEYRING_NOTIFY_OWNER_ON_READ", "true")]).await;
    w.kv.state.put("db-password", "v");
    tag(&w, "db-password", "owner", "own@example.com");
    assert_eq!(reveal(&w).await, StatusCode::OK);
    let m = mails(&acs, 1).await;
    assert_eq!(to(&m[0]), ["own@example.com"]);
    assert!(!text(&m[0]).contains("Reason:"), "none was asked for");

    // The actor is the only address left: they get it.
    let (w, acs) = world_with("watched-reads", &[]).await;
    w.kv.state.put("db-password", "v");
    tag(&w, "db-password", "notify", "Alex+watch@Example.com");
    assert_eq!(reveal(&w).await, StatusCode::OK);
    let m = mails(&acs, 1).await;
    assert_eq!(to(&m[0]), ["Alex+watch@example.com"]);
}

#[tokio::test]
async fn untagged_denied_and_off_send_nothing() {
    // Untagged.
    let (w, acs) = world_with("watched-reads", &[]).await;
    w.kv.state.put("db-password", "v");
    tag(&w, "db-password", "env", "prod");
    assert_eq!(reveal(&w).await, StatusCode::OK);
    none(&acs).await;
    // Denied by Key Vault.
    tag(&w, "db-password", "notify", "sam@example.com");
    *w.kv.state.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    assert_eq!(reveal(&w).await, StatusCode::FORBIDDEN);
    none(&acs).await;
    // The owner only, with the setting off.
    let (w, acs) = world_with("watched-reads", &[]).await;
    w.kv.state.put("db-password", "v");
    tag(&w, "db-password", "owner", "own@example.com");
    assert_eq!(reveal(&w).await, StatusCode::OK);
    none(&acs).await;
    // The type is off.
    let (w, acs) = world_with("destructive", &[]).await;
    w.kv.state.put("db-password", "v");
    tag(&w, "db-password", "notify", "sam@example.com");
    assert_eq!(reveal(&w).await, StatusCode::OK);
    none(&acs).await;
}

#[tokio::test]
async fn one_item_read_in_a_loop_sends_a_few_an_hour() {
    use keyring::notify::activity::READS_PER_ITEM_PER_HOUR;
    let (w, acs) = world_with("watched-reads", &[]).await;
    w.kv.state.put("db-password", "v");
    tag(&w, "db-password", "notify", "sam@example.com");
    for _ in 0..READS_PER_ITEM_PER_HOUR + 5 {
        assert_eq!(reveal(&w).await, StatusCode::OK);
    }
    let m = mails(&acs, READS_PER_ITEM_PER_HOUR).await;
    assert_eq!(m.len(), READS_PER_ITEM_PER_HOUR, "the per-item limit");
    // Quiet after this one isn't nobody reading it, and only this one says so.
    let last = |m: &Value| text(m).contains("This is the last email about reads of this item");
    let said: Vec<bool> = m.iter().map(last).collect();
    let (end, before) = said.split_last().unwrap();
    assert!(*end && before.iter().all(|x| !x), "{said:?}");
}

#[tokio::test]
async fn the_other_watched_reads_send() {
    let (w, acs) = world_with("watched-reads", &[]).await;
    // Rollback.
    let first = w.kv.state.put("db-password", "one");
    w.kv.state.put("db-password", "two");
    tag(&w, "db-password", "notify", "sam@example.com");
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/rollback",
            &[("version", &first)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let m = mails(&acs, 1).await;
    assert!(
        text(&m[0]).contains("rolled a secret back"),
        "{}",
        text(&m[0])
    );
    // Private key download.
    w.kv.state.add_cert("web-tls", true, "UEZY");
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
        .insert("notify".into(), "sam@example.com".into());
    let res = w
        .post(
            "/v/kv-test/certificates/web-tls/download-key",
            &[("confirm_name", "web-tls")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let m = mails(&acs, 2).await;
    assert!(
        text(&m[1]).contains("downloaded a certificate's private key"),
        "{}",
        text(&m[1])
    );
    // Copy.
    let copy = [("to_vault", "kv-test"), ("to_name", "db-copy")];
    let res = w.post("/v/kv-test/secrets/db-password/copy", &copy).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let m = mails(&acs, 3).await;
    assert_eq!(to(&m[2]), ["sam@example.com"]);
    assert!(
        text(&m[2]).contains("to copy it to another vault"),
        "{}",
        text(&m[2])
    );
}

#[tokio::test]
async fn a_delete_emails_the_vault_owners_or_the_admins() {
    let (w, acs) = world_with("destructive", &[]).await;
    owners(&w, "lead@example.com; alex@example.com");
    w.kv.state.put("db-password", "v");
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/delete",
            &[("confirm_name", "db-password")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let m = mails(&acs, 1).await;
    assert_eq!(to(&m[0]), ["lead@example.com"], "the owners, not the actor");
    assert!(text(&m[0]).contains("What: deleted a secret"));
    assert!(text(&m[0]).contains("From address: 203.0.113.7"));

    // No owners tag: the admins.
    let (w, acs) = world_with("destructive", &[]).await;
    w.kv.state.put("db-password", "v");
    let _ = w
        .post(
            "/v/kv-test/secrets/db-password/delete",
            &[("confirm_name", "db-password")],
        )
        .await;
    let m = mails(&acs, 1).await;
    assert_eq!(to(&m[0]), ["ops@example.com"]);

    // Resource Graph fails: the admins, and nothing says why.
    let (w, acs) = world_with("destructive", &[]).await;
    *w.arm.state.fail.lock().unwrap() = Some((403, "AuthorizationFailed"));
    w.kv.state.put("db-password", "v");
    let _ = w
        .post(
            "/v/kv-test/secrets/db-password/delete",
            &[("confirm_name", "db-password")],
        )
        .await;
    let m = mails(&acs, 1).await;
    assert_eq!(to(&m[0]), ["ops@example.com"]);
    assert!(!acs.state.all_bodies().contains("AuthorizationFailed"));

    // A refused delete (wrong name) sends nothing.
    let (w, acs) = world_with("destructive", &[]).await;
    w.kv.state.put("db-password", "v");
    let _ = w
        .post(
            "/v/kv-test/secrets/db-password/delete",
            &[("confirm_name", "nope")],
        )
        .await;
    none(&acs).await;
}

/// A change whose answer was lost may have gone through, and a purge can't
/// be taken back. The owners are told, and told that nobody knows. What
/// Azure clearly refused, or was never asked, is no news.
#[tokio::test]
async fn a_delete_that_may_have_happened_is_told_as_that() {
    use support::fault::{Broken, Fault};
    for (path, what) in [
        ("/v/kv-test/secrets/db-password/delete", "deleted a secret"),
        (
            "/v/kv-test/secrets/-/deleted/db-password/purge",
            "purged (permanently deleted) a secret",
        ),
    ] {
        for (how, told) in [
            (Broken::CutShort, true),
            (Broken::Status(500), true),
            (Broken::Status(403), false),
        ] {
            // Purge answers with nothing, so there is nothing to cut off.
            if how == Broken::CutShort && path.ends_with("purge") {
                continue;
            }
            let (w, acs) = world_with("destructive", &[("KEYRING_ALLOW_PURGE", "true")]).await;
            owners(&w, "lead@example.com");
            w.kv.state.put("db-password", "v");
            if path.ends_with("purge") {
                w.kv.state.soft_delete("db-password");
            }
            *w.kv.state.fault.lock().unwrap() = Some(Fault::writes(how));
            let _ = w.post(path, &[("confirm_name", "db-password")]).await;
            if !told {
                none(&acs).await;
                continue;
            }
            let m = mails(&acs, 1).await;
            assert_eq!(to(&m[0]), ["lead@example.com"]);
            let t = text(&m[0]);
            assert!(t.contains("An item may have been deleted"), "{t}");
            assert!(t.contains(&format!("What: {what}")), "{t}");
            assert!(t.contains("Result: Not known"), "{t}");
            assert!(!t.contains("An item was deleted"), "{t}");
            // Held by that change, so this one is never sent.
            *w.kv.state.fault.lock().unwrap() = None;
            let _ = w.post(path, &[("confirm_name", "db-password")]).await;
            assert_eq!(mails(&acs, 1).await.len(), 1, "{path}");
        }
    }
}

/// The items of a bulk change that nobody can tell about are in its email,
/// marked, even when they are all there is.
#[tokio::test]
async fn a_bulk_change_names_what_may_have_changed() {
    use support::fault::{Broken, Fault};
    let (w, acs) = world_with("destructive", &[]).await;
    owners(&w, "lead@example.com");
    for n in ["one", "two"] {
        w.kv.state.put(n, "v");
    }
    let form = [
        ("item", "one"),
        ("item", "two"),
        ("op", "tag_set"),
        ("tag_name", "rota"),
        ("tag_value", "x"),
    ];
    *w.kv.state.fault.lock().unwrap() = Some(Fault::writes(Broken::Status(500)));
    let _ = support::body_text(w.post("/v/kv-test/secrets/-/bulk/apply", &form).await).await;
    let m = mails(&acs, 1).await;
    let t = text(&m[0]);
    assert!(
        t.contains("Several items may have been changed at once"),
        "{t}"
    );
    assert!(
        t.contains("Changed: 0\n") && t.contains("May have changed: 2"),
        "{t}"
    );
    assert!(t.contains("- one (may have changed)\n"), "{t}");
}

/// Keyring's own time limit ends a request that Key Vault never answers. The
/// delete went through all the same, so the owners hear that it may have, and
/// the page doesn't say to try again.
#[tokio::test]
async fn a_delete_cut_off_by_the_time_limit_is_in_doubt() {
    use support::fault::{Broken, Fault};
    for path in [
        "/v/kv-test/secrets/db-password/delete",
        "/v/kv-test/secrets/-/deleted/old-one/purge",
    ] {
        let (mut w, acs) = world_with("destructive", &[("KEYRING_ALLOW_PURGE", "true")]).await;
        owners(&w, "lead@example.com");
        w.kv.state.put("db-password", "v");
        w.kv.state.put("old-one", "v");
        w.kv.state.soft_delete("old-one");
        w.state.request_limit = std::time::Duration::from_millis(1500);
        w.app = keyring::app(w.state.clone());
        let name = path.split('/').rev().nth(1).unwrap();

        // Only read so far: nothing was sent, and nobody is told.
        *w.kv.state.fault.lock().unwrap() = Some(Fault::every_request(Broken::Hang));
        let res = w.post(path, &[("confirm_name", name)]).await;
        assert_eq!(res.status(), StatusCode::GATEWAY_TIMEOUT);
        let html = support::body_text(res).await;
        assert!(html.contains("That took too long"), "{path}: {html}");

        *w.kv.state.fault.lock().unwrap() = Some(Fault::writes(Broken::Hang));
        let res = w.post(path, &[("confirm_name", name)]).await;
        assert_eq!(res.status(), StatusCode::GATEWAY_TIMEOUT);
        let html = support::body_text(res).await;
        assert!(
            html.contains("may or may not have been made"),
            "{path}: {html}"
        );
        assert!(!html.contains("Try again,"), "{path}: {html}");
        let m = mails(&acs, 1).await;
        assert_eq!(m.len(), 1, "{path}");
        let t = text(&m[0]);
        assert!(
            t.contains("can't tell whether this went through"),
            "{path}: {t}"
        );
    }
}

#[tokio::test]
async fn a_bulk_change_is_one_email_with_up_to_50_names() {
    let (w, acs) = world_with("destructive", &[]).await;
    owners(&w, "lead@example.com");
    let names: Vec<String> = (0..60).map(|i| format!("s{i:02}")).collect();
    for n in &names {
        w.kv.state.put(n, "v");
    }
    let mut f: Vec<(&str, &str)> = names.iter().map(|n| ("item", n.as_str())).collect();
    f.extend([
        ("op", "tag_set"),
        ("tag_name", "rota"),
        ("tag_value", "TAGLEAK"),
    ]);
    let res = w.post("/v/kv-test/secrets/-/bulk/apply", &f).await;
    assert_eq!(res.status(), StatusCode::OK);
    let _ = support::body_text(res).await;
    let m = mails(&acs, 1).await;
    assert_eq!(m.len(), 1, "one email for the request");
    let t = text(&m[0]);
    assert!(t.contains("Changed: 60"), "{t}");
    assert!(t.contains("From address: 203.0.113.7"), "{t}");
    assert!(t.contains("- s00\n") && t.contains("- s49\n"), "{t}");
    assert!(!t.contains("- s50"), "{t}");
    assert!(t.contains("and 10 more"), "{t}");
    assert!(!acs.state.all_bodies().contains("TAGLEAK"));
}

/// A role on the vault alone is its owners' business, however Azure writes
/// the vault's resource ID.
#[tokio::test]
async fn a_role_on_one_vault_isnt_the_admins_business() {
    for vault in ["vaults/kv-test", "Vaults/KV-Test"] {
        let (w, acs) = world_with("role-use", &[]).await;
        owners(&w, "lead@example.com");
        let scope = format!("{RG}/providers/Microsoft.KeyVault/{vault}");
        {
            let mut m = w.arm.state.authz.lock().unwrap();
            m.pim.eligible = vec![(scope.clone(), SECRETS_USER.into(), SCHEDULE.into())];
            let rules = pim_rules("PT8H", true, false, false);
            m.pim.policies.insert(SECRETS_USER.into(), rules);
        }
        let form = [
            ("role", SECRETS_USER),
            ("scope", scope.as_str()),
            ("schedule", SCHEDULE),
            ("back", "/v/kv-test/secrets"),
            ("minutes", "90"),
            ("justification", "A look at one vault"),
        ];
        let res = w.post("/v/kv-test/my-access/activate", &form).await;
        assert_eq!(res.status(), StatusCode::OK, "{vault}");
        let m = mails(&acs, 1).await;
        assert_eq!(to(&m[0]), ["lead@example.com"], "{vault}");
    }
}

#[tokio::test]
async fn role_use_emails_the_owners_with_role_scope_and_duration() {
    let (w, acs) = world_with("role-use", &[]).await;
    owners(&w, "lead@example.com");
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.pim.eligible = vec![(RG.into(), SECRETS_USER.into(), SCHEDULE.into())];
        m.pim
            .policies
            .insert(SECRETS_USER.into(), pim_rules("PT8H", true, false, false));
    }
    let res = w
        .post(
            "/v/kv-test/my-access/activate",
            &[
                ("role", SECRETS_USER),
                ("scope", RG),
                ("schedule", SCHEDULE),
                ("back", "/v/kv-test/secrets"),
                ("minutes", "90"),
                ("justification", "JUSTIFYLEAK https://evil.example/"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let m = mails(&acs, 1).await;
    // The role is at the resource group, above the vault, so it reaches
    // other vaults too: the admins are told as well as this vault's owners.
    assert_eq!(to(&m[0]), ["lead@example.com", "ops@example.com"]);
    let t = text(&m[0]);
    assert!(t.contains("Role: Key Vault Secrets User"), "{t}");
    assert!(t.contains(&format!("Scope: {RG}")), "{t}");
    assert!(t.contains("For: 1 hour 30 minutes"), "{t}");
    assert!(t.contains("Justification: Given."), "{t}");
    assert!(!acs.state.all_bodies().contains("JUSTIFYLEAK"));
    assert!(!acs.state.all_bodies().contains("evil.example"));
    assert!(t.contains("A PIM role was turned on"), "{t}");
    assert!(t.contains("From address: 203.0.113.7"), "{t}");

    // PIM's answer is lost: the role may be on, and they hear that.
    w.arm.state.authz.lock().unwrap().pim.reply = Some((500, json!({})));
    let _ = w
        .post(
            "/v/kv-test/my-access/activate",
            &[
                ("role", SECRETS_USER),
                ("scope", RG),
                ("schedule", SCHEDULE),
                ("back", "/v/kv-test/secrets"),
                ("minutes", "90"),
                ("justification", "Trying again"),
            ],
        )
        .await;
    let m = mails(&acs, 2).await;
    let t = text(&m[1]);
    assert!(t.contains("A PIM role may have been turned on"), "{t}");
    assert!(t.contains("Result: Not known"), "{t}");

    // Somebody has to approve it first: the role isn't on, so no email.
    w.arm.state.authz.lock().unwrap().pim.reply =
        Some((201, json!({"properties": {"status": "PendingApproval"}})));
    let res = w
        .post(
            "/v/kv-test/my-access/activate",
            &[
                ("role", SECRETS_USER),
                ("scope", RG),
                ("schedule", SCHEDULE),
                ("back", "/v/kv-test/secrets"),
                ("minutes", "90"),
                ("justification", "Once more"),
            ],
        )
        .await;
    assert!(
        support::body_text(res)
            .await
            .contains("Waiting for approval")
    );
    assert_eq!(mails(&acs, 2).await.len(), 2);
    let _ = VAULT_ID;
}

/// The role was on before: nothing was turned on, for any time, so nobody is
/// told that it was.
#[tokio::test]
async fn a_role_that_was_already_on_is_no_news() {
    let (w, acs) = world_with("role-use", &[]).await;
    owners(&w, "lead@example.com");
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.pim.eligible = vec![(RG.into(), SECRETS_USER.into(), SCHEDULE.into())];
        let rules = pim_rules("PT8H", true, false, false);
        m.pim.policies.insert(SECRETS_USER.into(), rules);
        let exists = json!({"error": {"code": "RoleAssignmentExists", "message": "x"}});
        m.pim.reply = Some((409, exists));
    }
    let form = [
        ("role", SECRETS_USER),
        ("scope", RG),
        ("schedule", SCHEDULE),
        ("back", "/v/kv-test/secrets"),
        ("minutes", "90"),
        ("justification", "Fixing a thing"),
    ];
    let res = w.post("/v/kv-test/my-access/activate", &form).await;
    let html = support::body_text(res).await;
    assert!(html.contains("This role is already on"), "{html}");
    none(&acs).await;
}

/// Deleted, purged or changed in bulk, a secret, a certificate or a key: the
/// email says which.
#[tokio::test]
async fn each_kind_of_item_is_told_as_what_it_is() {
    let allow = [("KEYRING_ALLOW_PURGE", "true")];
    let (w, acs) = world_with("destructive", &allow).await;
    let s = &w.kv.state;
    let mut sent = 0;
    for (kind, plural) in [
        ("secret", "secrets"),
        ("certificate", "certificates"),
        ("key", "keys"),
    ] {
        let name = format!("a-{kind}");
        match kind {
            "secret" => s.put(&name, "v"),
            "certificate" => s.add_cert(&name, true, "UEZY"),
            _ => s.add_key_with(&name, "RSA", |_| {}),
        };
        let typed = [("confirm_name", name.as_str())];
        let bulk = [
            ("item", name.as_str()),
            ("op", "disable"),
            ("confirm_count", "1"),
        ];
        let at = format!("/v/kv-test/{plural}");
        let purged = format!("What: purged (permanently deleted) a {kind}");
        for (path, form, what) in [
            (
                format!("{at}/-/bulk/apply"),
                &bulk[..],
                format!("What: changed several {plural} at once"),
            ),
            (
                format!("{at}/{name}/delete"),
                &typed[..],
                format!("What: deleted a {kind}"),
            ),
            (format!("{at}/-/deleted/{name}/purge"), &typed[..], purged),
        ] {
            let res = w.post(&path, form).await;
            assert!(!res.status().is_client_error(), "{path} {}", res.status());
            sent += 1;
            let m = mails(&acs, sent).await;
            assert_eq!(m.len(), sent, "{path}");
            let t = text(&m[sent - 1]);
            assert!(t.contains(&what), "{path}: {t}");
            let item = format!("Item: {kind} {name}");
            let listed = format!("- {name}\n");
            assert!(t.contains(&item) || t.contains(&listed), "{path}: {t}");
        }
    }
}

/// The owners are read after the response. Stopping waits for that read, so
/// its email is queued before the sender stops.
#[tokio::test]
async fn stopping_waits_for_the_owners_still_being_read() {
    let (w, acs) = world_with("destructive", &[]).await;
    owners(&w, "owner@example.com");
    w.kv.state.put("db-password", "x");
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/delete",
            &[("confirm_name", "db-password")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    // As `main` does after the last request.
    w.state.activity.as_ref().unwrap().shutdown().await;
    w.state.notifier.as_ref().unwrap().shutdown().await;
    let sent = acs.state.attempts();
    assert_eq!(sent.len(), 1);
    assert_eq!(to(&sent[0].body), ["owner@example.com"]);
}

/// Owners the allow-list keeps out can't be told, so the admins are. The
/// notice doesn't just vanish because of a tag on the vault.
#[tokio::test]
async fn owners_outside_the_allow_list_fall_back_to_the_admins() {
    let (w, acs) = world_with(
        "destructive",
        &[("KEYRING_NOTIFY_ALLOWED_DOMAINS", "example.com")],
    )
    .await;
    owners(&w, "someone@partner.example");
    w.kv.state.put("db-password", "VALUELEAK");
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/delete",
            &[("confirm_name", "db-password")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let m = mails(&acs, 1).await;
    assert_eq!(m.len(), 1);
    assert_eq!(to(&m[0]), ["ops@example.com"]);
}

/// One address as the model has it: who it reaches, and whether Keyring may
/// write to it at all.
fn mailbox(a: &str) -> Option<String> {
    let a = a.trim().to_ascii_lowercase();
    let (local, domain) = a.split_once('@')?;
    (domain == "example.com").then(|| format!("{}@{domain}", local.split('+').next().unwrap()))
}

/// Hours of random reveals, rollbacks, deletes, purges and bulk changes, with
/// watchers and owners coming and going. Every email that should be sent is,
/// to the people it should reach, and no other.
#[tokio::test]
async fn a_random_day_tells_the_right_people_and_nobody_else() {
    use crate::bug_history_props::Rng;
    const ME: &str = "alex@example.com";
    let r = &mut Rng::from_env(11);
    let owner_too = r.usize(2) == 0;
    let (w, acs) = world_with(
        "watched-reads,destructive",
        &[
            ("KEYRING_ALLOW_PURGE", "true"),
            ("KEYRING_NOTIFY_ALLOWED_DOMAINS", "example.com"),
            ("KEYRING_NOTIFY_RATE_PER_HOUR", "1000"),
            (
                "KEYRING_NOTIFY_OWNER_ON_READ",
                if owner_too { "true" } else { "false" },
            ),
        ],
    )
    .await;
    let kv = w.kv.state.clone();
    let people = [
        "sam@example.com",
        "Kim@Example.com",
        ME,
        "Alex+watch@example.com",
        "lead@example.com",
        "someone@elsewhere.test",
        "not an address",
    ];
    // Everyone in `named` that may be written to, once each, without the
    // person who did it unless there is nobody else.
    let told = |named: &[&str]| -> std::collections::BTreeSet<String> {
        let all: std::collections::BTreeSet<_> = named.iter().filter_map(|a| mailbox(a)).collect();
        let others: std::collections::BTreeSet<_> =
            all.iter().filter(|a| *a != ME).cloned().collect();
        if others.is_empty() { all } else { others }
    };
    let mut want: Vec<(String, String, String)> = Vec::new();
    let mut reads = std::collections::HashMap::<String, usize>::new();
    let mut vault_owners: Vec<&str> = Vec::new();
    for step in 0..140 {
        let name = ["one", "two", "three"][r.usize(3)];
        let base = "/v/kv-test/secrets";
        let live = kv.secrets.lock().unwrap().contains_key(name);
        let gone = kv.deleted.lock().unwrap().contains_key(name);
        let mut expect = |to: std::collections::BTreeSet<String>, what: &str, item: &str| {
            want.extend(
                to.into_iter()
                    .map(|a| (a, what.to_owned(), item.to_owned())),
            );
        };
        let owners_or_admins = |vault_owners: &[&str]| {
            let to = told(vault_owners);
            if to.is_empty() {
                told(&["ops@example.com"])
            } else {
                to
            }
        };
        match r.usize(10) {
            0 if !live && !gone => {
                kv.put(name, "v0");
            }
            0 => {
                vault_owners = (0..r.usize(3)).map(|_| *r.pick(&people)).collect();
                owners(&w, &vault_owners.join("; "));
            }
            1..=3 if live => {
                let owner = *r.pick(&people);
                let notify: Vec<&str> = (0..r.usize(4)).map(|_| *r.pick(&people)).collect();
                kv.put(name, &format!("v{step}"));
                tag(&w, name, "owner", owner);
                if !notify.is_empty() {
                    tag(&w, name, "notify", &notify.join(", "));
                }
            }
            4..=6 if live => {
                let tags = kv.current(name).unwrap().tags;
                let empty = String::new();
                let mut named: Vec<&str> =
                    tags.get("notify").unwrap_or(&empty).split(',').collect();
                if owner_too {
                    named.push(tags.get("owner").unwrap_or(&empty));
                }
                let first = kv.secrets.lock().unwrap()[name].versions[0].version.clone();
                let back = kv.version_count(name) > 1 && r.usize(3) == 0;
                let (what, res) = if back {
                    let form = [("version", first.as_str())];
                    let to = format!("{base}/{name}/rollback");
                    let what = "rolled a secret back to an earlier version";
                    (what, w.post(&to, &form).await)
                } else {
                    let to = format!("{base}/{name}/reveal");
                    ("revealed a secret's value", w.post(&to, &[]).await)
                };
                let done = res.status().is_success() || res.status().is_redirection();
                assert!(done, "{step}: {what}: {}", res.status());
                let to = told(&named);
                let n = reads.entry(name.into()).or_default();
                if !to.is_empty() && *n < 4 {
                    *n += 1;
                    expect(to, what, name);
                }
            }
            7 if live => {
                let form = [("confirm_name", name)];
                let res = w.post(&format!("{base}/{name}/delete"), &form).await;
                assert_eq!(res.status(), StatusCode::SEE_OTHER, "{step}");
                expect(owners_or_admins(&vault_owners), "deleted a secret", name);
            }
            7 | 8 if gone => {
                let form = [("confirm_name", name)];
                let res = w
                    .post(&format!("{base}/-/deleted/{name}/purge"), &form)
                    .await;
                assert_eq!(res.status(), StatusCode::SEE_OTHER, "{step}");
                let what = "purged (permanently deleted) a secret";
                expect(owners_or_admins(&vault_owners), what, name);
            }
            _ => {}
        }
        // The owners are read after the answer. Let that end, so that the
        // next step's owners aren't the ones it finds.
        w.state.activity.as_ref().unwrap().shutdown().await;
    }
    let sent = || -> Vec<(String, String, String)> {
        let bodies = acs.state.attempts().into_iter().map(|a| a.body);
        bodies
            .flat_map(|m| {
                let t = text(&m);
                let fact = |k: &str| {
                    let (_, v) = t.split_once(k).unwrap();
                    v.lines().next().unwrap().trim().to_owned()
                };
                let (what, item) = (fact("What: "), fact("Item: secret "));
                let to = to(&m).into_iter();
                to.map(|a| (mailbox(&a).unwrap(), what.clone(), item.clone()))
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    let start = std::time::Instant::now();
    while sent().len() < want.len() && start.elapsed() < Duration::from_secs(20) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut got = sent();
    got.sort();
    want.sort();
    assert!(want.len() > 5, "{want:?}");
    assert_eq!(got, want);
    assert!(acs.state.violations().is_empty());
}
