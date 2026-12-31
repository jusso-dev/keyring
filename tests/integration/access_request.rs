//! Request access from the 403 page (#258), against mock ARM, Key Vault and
//! ACS: shown only with no PIM offer and access requests on, emailed to the
//! vault's owners (or the admins) with a copy to the requester, one per
//! person, vault and role an hour.

use crate::support;

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::json;
use support::acs::{self, MockAcs};
use support::{SECRETS_USER, body_text, hidden_value};

const VAULT_ID: &str = "/subscriptions/00000000-0000-0000-0000-00000000000a/resourceGroups/rg-kv-test/providers/Microsoft.KeyVault/vaults/kv-test";
const REVEAL: &str = "/v/kv-test/secrets/db-password/reveal";
const FORM: &str = "/v/kv-test/my-access/request";

struct Rig {
    w: support::World,
    acs: MockAcs,
    _mi: support::MockIdentity,
}

impl Drop for Rig {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let v = self.acs.state.violations();
            assert!(v.is_empty(), "ACS rule broken: {v:?}");
        }
    }
}

async fn rig_with(types: &str, owners: Option<&str>, extra: &[(&'static str, &str)]) -> Rig {
    let acs = acs::start().await;
    let mi = support::start_identity().await;
    let mut env: Vec<(&'static str, String)> = vec![
        (
            "KEYRING_MANAGED_IDENTITY_CLIENT_ID",
            support::IDENTITY_CLIENT_ID.to_owned(),
        ),
        ("IDENTITY_ENDPOINT", mi.endpoint()),
        ("IDENTITY_HEADER", support::IDENTITY_HEADER.to_owned()),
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
    ];
    for (k, v) in extra {
        env.retain(|(n, _)| n != k);
        env.push((k, (*v).to_owned()));
    }
    let w = support::world_configured(env, |c| {
        let n = c.notify.as_mut().unwrap();
        n.tuning.backoff_first = Duration::from_millis(10);
        n.tuning.poll_wait_default = Duration::from_millis(10);
        n.tuning.poll_wait_max = Duration::from_millis(20);
    })
    .await;
    let mut row = support::vault_row("kv-test", "00000000-0000-0000-0000-00000000000a", true);
    if let Some(o) = owners {
        row["tags"] = json!({"env": "prod", "keyring-owners": o});
    }
    *w.arm.state.vaults.lock().unwrap() = vec![row];
    w.kv.state.put("db-password", "VALUE-1");
    *w.kv.state.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    Rig { w, acs, _mi: mi }
}

async fn rig(owners: Option<&str>) -> Rig {
    rig_with("access-requests", owners, &[]).await
}

async fn refused_page(w: &support::World) -> String {
    let res = w.post(REVEAL, &[]).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    body_text(res).await
}

fn fields<'a>(extra: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut f = vec![
        ("role", SECRETS_USER),
        ("scope", "item"),
        ("kind", "secret"),
        ("name", "db-password"),
        ("back", "/v/kv-test/secrets/db-password"),
        ("reason", "Fixing INC-42 in production"),
        ("ticket", "CHG-42"),
    ];
    for (k, v) in extra {
        f.retain(|(n, _)| n != k);
        f.push((k, v));
    }
    f
}

async fn until_mail(r: &Rig, n: usize) -> Vec<serde_json::Value> {
    let start = std::time::Instant::now();
    while r.acs.state.attempts().len() < n {
        assert!(start.elapsed() < Duration::from_secs(5), "{n} emails");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    r.acs.state.attempts().into_iter().map(|a| a.body).collect()
}

fn recipients(body: &serde_json::Value) -> Vec<String> {
    body["recipients"]["to"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["address"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn no_pim_offer_shows_request_access() {
    let r = rig(Some("owner@example.com")).await;
    let html = refused_page(&r.w).await;
    assert!(html.contains("What to ask for:"));
    assert!(html.contains(">Request access</a>"), "{html}");
    assert!(html.contains(&format!(
        "{FORM}?role={SECRETS_USER}&#38;kind=secret&#38;name=db-password&#38;back="
    )));
    assert!(!html.contains("Activate"));
    // The form names the role and offers the item or the vault.
    let (status, form) = r
        .w
        .page(&format!(
            "{FORM}?role={SECRETS_USER}&kind=secret&name=db-password&back=%2Fv%2Fkv-test%2Fsecrets%2Fdb-password"
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(form.contains("Key Vault Secrets User"));
    assert!(form.contains("Only the secret db-password"));
    assert!(form.contains("The whole vault kv-test"));
    assert_eq!(hidden_value(&form, "role").as_deref(), Some(SECRETS_USER));
    // Not the vault's owners on the page.
    assert!(!form.contains("owner@example.com"));
}

#[tokio::test]
async fn a_pim_offer_shows_instead() {
    let r = rig(Some("owner@example.com")).await;
    {
        let mut m = r.w.arm.state.authz.lock().unwrap();
        m.pim.eligible = vec![(
            "/subscriptions/00000000-0000-0000-0000-00000000000a/resourceGroups/rg-kv-test".into(),
            SECRETS_USER.into(),
            "/subscriptions/x/providers/Microsoft.Authorization/roleEligibilitySchedules/s".into(),
        )];
    }
    let html = refused_page(&r.w).await;
    assert!(
        html.contains(">Activate Key Vault Secrets User</a>"),
        "{html}"
    );
    assert!(!html.contains("Request access"));
}

/// On a vault with access policies a role opens nothing, so no owner is asked
/// to give one.
#[tokio::test]
async fn no_role_is_asked_for_on_an_access_policy_vault() {
    let r = rig(Some("owner@example.com")).await;
    r.w.arm.state.vaults.lock().unwrap()[0]["enableRbacAuthorization"] = json!(false);
    let (status, html) = r.w.page(&format!("{FORM}?role={SECRETS_USER}")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(html.contains("uses access policies"), "{html}");
    let res = r.w.post(FORM, &fields(&[])).await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let html = body_text(res).await;
    assert!(html.contains("Nothing was sent"), "{html}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(r.acs.state.attempts().is_empty());
}

/// Refused on a page of an item's own, such as saving its value, somebody can
/// ask for the role on that item alone.
#[tokio::test]
async fn a_refusal_on_an_items_own_page_can_ask_for_that_item() {
    let r = rig(Some("owner@example.com")).await;
    *r.w.kv.state.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    let (status, html) = r.w.page("/v/kv-test/secrets/db-password/value").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(html.contains(">Request access</a>"), "{html}");
    assert!(
        html.contains("&#38;kind=secret&#38;name=db-password&#38;"),
        "{html}"
    );
}

#[tokio::test]
async fn off_unless_access_requests_is_on() {
    let r = rig_with("expiry", Some("owner@example.com"), &[]).await;
    let html = refused_page(&r.w).await;
    assert!(!html.contains("Request access"), "{html}");
    let (status, _) = r.w.page(&format!("{FORM}?role={SECRETS_USER}")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let res = r.w.post(FORM, &fields(&[])).await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert!(r.acs.state.attempts().is_empty());
    // Email off altogether: the 403 page as before.
    let plain = support::world().await;
    *plain.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    plain.kv.state.put("db-password", "v");
    *plain.kv.state.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    assert!(!refused_page(&plain).await.contains("Request access"));
}

#[tokio::test]
async fn sent_to_the_owners_with_a_copy() {
    let r = rig(Some(
        "owner@example.com; second@example.com, not an address",
    ))
    .await;
    let res = r.w.post(FORM, &fields(&[])).await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = body_text(res).await;
    assert!(html.contains("<h1>Access request submitted</h1>"), "{html}");
    assert!(!html.contains("owner@example.com"));
    let mail = until_mail(&r, 2).await;
    assert_eq!(
        recipients(&mail[0]),
        ["owner@example.com", "second@example.com"]
    );
    // The requester's copy is its own email: it names nobody else, says
    // it is a copy and has no links.
    assert_eq!(recipients(&mail[1]), ["alex@example.com"]);
    let copy = mail[1]["content"]["plainText"].as_str().unwrap();
    assert!(copy.contains("Your access request was sent"), "{copy}");
    assert!(copy.contains("Role: Key Vault Secrets User"), "{copy}");
    assert!(!copy.contains("owner@example.com") && !copy.contains("portal.azure.com"));
    assert!(!copy.contains("names you"), "{copy}");
    let text = mail[0]["content"]["plainText"].as_str().unwrap();
    assert_eq!(mail[0]["content"]["subject"], "[Keyring] Access request");
    for want in [
        "Asked by: alex@example.com",
        "Role: Key Vault Secrets User",
        "Vault: kv-test",
        "Scope: secret db-password",
        "Reason: Fixing INC-42 in production",
        "Ticket: CHG-42",
        "can't grant access itself",
        "grant the role on this secret alone",
        &format!("https://portal.azure.com/#resource{VAULT_ID}/secrets\n"),
        "http://localhost:3000/v/kv-test/access",
    ] {
        assert!(text.contains(want), "{want}:\n{text}");
    }
    assert!(text.contains("because the vault's keyring-owners tag names you."));
    assert!(!text.contains("VALUE-1"));
}

#[tokio::test]
async fn admins_when_the_vault_names_nobody_or_cannot_be_read() {
    let r = rig(None).await;
    let res = r.w.post(FORM, &fields(&[("scope", "vault")])).await;
    assert_eq!(res.status(), StatusCode::OK);
    let mail = until_mail(&r, 2).await;
    assert_eq!(recipients(&mail[0]), ["ops@example.com"]);
    assert_eq!(recipients(&mail[1]), ["alex@example.com"]);
    let text = mail[0]["content"]["plainText"].as_str().unwrap();
    assert!(text.contains("Scope: The whole vault"), "{text}");
    let iam = format!("https://portal.azure.com/#resource{VAULT_ID}/users\n");
    assert!(text.contains(&iam), "{text}");

    // Resource Graph fails: the admins, and nothing of Azure's error.
    *r.w.arm.state.fail.lock().unwrap() = Some((500, "InternalServerError"));
    let res =
        r.w.post(FORM, &fields(&[("role", support::CERT_OFFICER)]))
            .await;
    let html = body_text(res).await;
    assert!(!html.contains("mock failure") && !html.contains("InternalServerError"));
    let mail = until_mail(&r, 4).await;
    assert_eq!(recipients(&mail[2]), ["ops@example.com"]);
    let text = mail[2]["content"]["plainText"].as_str().unwrap();
    assert!(!text.contains("mock failure") && !text.contains("InternalServerError"));
    assert!(text.contains("https://portal.azure.com/#browse/Microsoft.KeyVault%2Fvaults"));
}

#[tokio::test]
async fn the_allow_list_holds_every_recipient() {
    let r = rig_with(
        "access-requests",
        Some("owner@example.com, eve@evil.example"),
        &[("KEYRING_NOTIFY_ALLOWED_DOMAINS", "example.com")],
    )
    .await;
    let res = r.w.post(FORM, &fields(&[])).await;
    assert_eq!(res.status(), StatusCode::OK);
    let mail = until_mail(&r, 2).await;
    assert_eq!(recipients(&mail[0]), ["owner@example.com"]);
    assert_eq!(recipients(&mail[1]), ["alex@example.com"]);
}

/// A bad reason or ticket goes back to the form with everything kept,
/// including the item it was opened for when "The whole vault" is picked.
/// Nothing is sent, and the one request an hour isn't used up.
#[tokio::test]
async fn a_bad_reason_or_ticket_goes_back_to_the_form() {
    for (pattern, ticket_error) in [
        (None, "Use up to 64 characters with no spaces."),
        (
            Some("CHG-[0-9]+"),
            "Leave the ticket empty, or give one that matches CHG-[0-9]+.",
        ),
    ] {
        let extra: Vec<(&'static str, &str)> = pattern
            .iter()
            .flat_map(|p| {
                [
                    ("KEYRING_REQUIRE_REASON", "reveal"),
                    ("KEYRING_REASON_TICKET_PATTERN", *p),
                ]
            })
            .collect();
        let r = rig_with("access-requests", Some("owner@example.com"), &extra).await;
        for scope in ["item", "vault"] {
            let res =
                r.w.post(
                    FORM,
                    &fields(&[("scope", scope), ("reason", "why"), ("ticket", "two words")]),
                )
                .await;
            assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
            let html = body_text(res).await;
            assert!(
                html.contains("Give a reason of 5 to 200 characters."),
                "{html}"
            );
            assert!(html.contains(ticket_error), "{html}");
            assert!(html.contains(">why</textarea>"), "{html}");
            assert!(html.contains("value=\"two words\""), "{html}");
            assert!(html.contains("Only the secret db-password"), "{scope}");
            assert!(
                html.contains(&format!("value=\"{scope}\" checked")),
                "{scope} still picked"
            );
        }
        // Only what's wrong is marked.
        let res = r.w.post(FORM, &fields(&[("reason", "why")])).await;
        let html = body_text(res).await;
        assert!(html.contains("id=\"reason-error\"") && !html.contains("id=\"ticket-error\""));
        assert!(r.acs.state.attempts().is_empty());
        assert_eq!(r.w.post(FORM, &fields(&[])).await.status(), StatusCode::OK);
        until_mail(&r, 2).await;
    }
}

/// What no form of Keyring's posts is refused as not found, before any
/// email: another role, a scope or kind of item it doesn't know, an item
/// with no name.
#[tokio::test]
async fn posts_the_form_never_makes_send_nothing() {
    let r = rig(Some("owner@example.com")).await;
    for bad in [
        &[("role", support::OWNER_ROLE)][..],
        &[("role", "not-a-guid")],
        &[("scope", "subscription")],
        &[("scope", "")],
        &[("kind", "vault")],
        &[("name", "../x")],
        &[("kind", ""), ("name", "")],
    ] {
        let res = r.w.post(FORM, &fields(bad)).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "{bad:?}");
    }
    // Each kind of item is asked for by name, and the vault alone needs none.
    for (role, extra) in [
        (support::CERT_OFFICER, &[("kind", "certificate")][..]),
        ("14b46e9e-c2b7-41b4-b07b-48a6ebf60603", &[("kind", "key")]),
        (
            SECRETS_USER,
            &[("scope", "vault"), ("kind", ""), ("name", "")],
        ),
    ] {
        let post = [&[("role", role)], extra].concat();
        assert_eq!(
            r.w.post(FORM, &fields(&post)).await.status(),
            StatusCode::OK,
            "{extra:?}"
        );
    }
    let mail = until_mail(&r, 6).await;
    for want in [
        "Scope: certificate db-password",
        "Scope: key db-password",
        "Scope: The whole vault",
    ] {
        assert!(
            mail.iter()
                .any(|m| m["content"]["plainText"].as_str().unwrap().contains(want)),
            "{want}"
        );
    }
}

/// Someone with no role on the vault yet is who this is for, and Azure
/// doesn't list the vault for them. Key Vault refusing them for want of a
/// role shows that it is one of ours, so the admins hear of it.
#[tokio::test]
async fn a_newcomer_azure_lists_no_vault_for_can_ask() {
    for (answer, sent) in [
        (Some((403, "ForbiddenByRbac")), true),
        (Some((403, "AccessDenied")), true),
        (None, true),
        // Not there, another organisation's, or no way to tell.
        (Some((401, "Unauthorized")), false),
        (Some((404, "VaultNotFound")), false),
        (Some((403, "ForbiddenByFirewall")), false),
        (Some((500, "InternalServerError")), false),
    ] {
        let r = rig(Some("owner@example.com")).await;
        r.w.arm.state.vaults.lock().unwrap().clear();
        *r.w.kv.state.fail.lock().unwrap() = answer;
        let res = r.w.post(FORM, &fields(&[])).await;
        let status = res.status();
        let html = body_text(res).await;
        if sent {
            assert_eq!(status, StatusCode::OK, "{answer:?}");
            // My access has nothing for them until Azure lists the vault.
            assert!(!html.contains(">My access</a></p>"), "{html}");
            let mail = until_mail(&r, 2).await;
            assert_eq!(recipients(&mail[0]), ["ops@example.com"], "{answer:?}");
            // It does name one, which nobody could read.
            let text = mail[0]["content"]["plainText"].as_str().unwrap();
            assert!(text.contains("It may name an owner"), "{text}");
            assert!(!text.contains("names nobody"), "{text}");
            assert_eq!(recipients(&mail[1]), ["alex@example.com"]);
        } else {
            assert_eq!(status, StatusCode::NOT_FOUND, "{answer:?}");
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(r.acs.state.attempts().is_empty(), "{answer:?}");
        }
    }
}

/// A vault nobody can vouch for is not found, and asking again once they
/// can see it isn't held against them.
#[tokio::test]
async fn a_vault_out_of_sight_does_not_use_up_the_request() {
    let r = rig(Some("owner@example.com")).await;
    *r.w.kv.state.fail.lock().unwrap() = Some((404, "VaultNotFound"));
    let row = std::mem::take(&mut *r.w.arm.state.vaults.lock().unwrap());
    assert_eq!(
        r.w.post(FORM, &fields(&[])).await.status(),
        StatusCode::NOT_FOUND
    );
    assert!(r.acs.state.attempts().is_empty());
    *r.w.arm.state.vaults.lock().unwrap() = row;
    let res = r.w.post(FORM, &fields(&[])).await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = body_text(res).await;
    assert!(html.contains(">My access</a></p>"), "{html}");
    until_mail(&r, 2).await;
}

#[tokio::test]
async fn one_request_per_person_vault_and_role_an_hour() {
    let r = rig(Some("owner@example.com")).await;
    assert_eq!(r.w.post(FORM, &fields(&[])).await.status(), StatusCode::OK);
    let again = r.w.post(FORM, &fields(&[("scope", "vault")])).await;
    assert_eq!(again.status(), StatusCode::TOO_MANY_REQUESTS);
    let html = body_text(again).await;
    assert!(html.contains("already asked"), "{html}");
    // Another role is its own request.
    let other =
        r.w.post(FORM, &fields(&[("role", support::CERT_OFFICER)]))
            .await;
    assert_eq!(other.status(), StatusCode::OK);
    until_mail(&r, 4).await;
    assert_eq!(r.acs.state.attempts().len(), 4);
}

/// Key Vault's refusal, which vouches for the vault, isn't how the request
/// ended: that was sent.
#[tokio::test]
async fn a_newcomers_request_is_logged_as_sent() {
    let ingest = support::ingestion::start().await;
    let identity = support::start_identity().await;
    let sink = crate::audit_sink::sink_settings(&ingest, &identity);
    let extra: Vec<(&'static str, &str)> = sink.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let r = rig_with("access-requests", None, &extra).await;
    r.w.arm.state.vaults.lock().unwrap().clear();
    assert_eq!(r.w.post(FORM, &fields(&[])).await.status(), StatusCode::OK);
    r.w.state.audit_sink.as_ref().unwrap().shutdown().await;
    let rows = ingest.state.rows();
    let row = rows
        .iter()
        .find(|r| r["Action"] == "access.request")
        .unwrap_or_else(|| panic!("{rows:#?}"));
    assert_eq!(row["Outcome"], "success", "{row:#?}");
    assert_eq!(
        row["ReasonCode"].as_str().unwrap_or_default(),
        "",
        "{row:#?}"
    );
}

/// Ten live requests is as many as one person can have, whatever they are
/// for. The page doesn't say they asked for this one.
#[tokio::test]
async fn too_many_requests_isnt_called_a_repeat() {
    let r = rig(Some("owner@example.com")).await;
    let me = support::USER_OID.to_ascii_lowercase();
    for i in 0..keyring::notify::access::MAX_PER_PERSON {
        let key = format!("{me}|kv-{i}|r");
        assert_eq!(
            r.w.state.access_requests.take(&key),
            keyring::notify::access::Taken::Yes
        );
    }
    let res = r.w.post(FORM, &fields(&[])).await;
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    let html = body_text(res).await;
    assert!(html.contains("as many as you can ask for now"), "{html}");
    assert!(html.contains("up to 10 requests"), "{html}");
    assert!(!html.contains("already asked"), "{html}");
}

/// When everybody's requests are as many as Keyring counts, nobody is told
/// that it's theirs.
#[tokio::test]
async fn a_full_house_isnt_blamed_on_the_person_asking() {
    let r = rig(Some("owner@example.com")).await;
    let mut i = 0;
    while r.w.state.access_requests.take(&format!("p{i}|kv|r"))
        == keyring::notify::access::Taken::Yes
    {
        i += 1;
    }
    let res = r.w.post(FORM, &fields(&[])).await;
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    let html = body_text(res).await;
    assert!(html.contains("from everybody"), "{html}");
    assert!(!html.contains("as many as you"), "{html}");
    assert!(r.acs.state.attempts().is_empty());
}

/// Opened from one item, the request starts as one for that item.
#[tokio::test]
async fn a_request_from_an_item_starts_with_that_item() {
    let r = rig(Some("owner@example.com")).await;
    let url = format!("{FORM}?role={SECRETS_USER}");
    let (_, html) =
        r.w.page(&format!("{url}&kind=secret&name=db-password"))
            .await;
    assert!(html.contains("value=\"item\" checked"), "{html}");
    assert!(html.contains("value=\"vault\">"), "{html}");
    let (_, html) = r.w.page(&url).await;
    assert!(html.contains("name=\"scope\" value=\"vault\""), "{html}");
    // So does one from My access, when that was opened from the item.
    let from = "/v/kv-test/my-access?back=%2Fv%2Fkv-test%2Fsecrets%2Fdb-password";
    let (_, html) = r.w.page(from).await;
    // Only for a role that opens something there: one for keys does nothing on
    // a secret, and Key Vault Reader is for all three.
    let mut asked = 0;
    for link in html.split("/my-access/request?").skip(1) {
        let (address, rest) = link.split_once("\">").unwrap();
        let role = rest.split("</a>").next().unwrap();
        let fits = role.contains("Secrets") || role.ends_with("Reader");
        let item = address.contains("&#38;kind=secret&#38;name=db-password&#38;");
        assert_eq!(item, fits, "{role}: {address}");
        assert!(address.contains("db-password"), "it leads back: {address}");
        asked += 1;
    }
    assert!(asked > 3, "{html}");
    assert!(
        html.contains("a request for a role on secrets can be for it alone"),
        "{html}"
    );
}

/// An owner who asks is among the people it goes to, so has no copy of
/// their own as well.
#[tokio::test]
async fn an_owner_who_asks_gets_one_email() {
    let r = rig(Some("owner@example.com; Alex@Example.com")).await;
    let res = r.w.post(FORM, &fields(&[])).await;
    assert_eq!(res.status(), StatusCode::OK);
    until_mail(&r, 1).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mail = until_mail(&r, 1).await;
    assert_eq!(mail.len(), 1, "{mail:#?}");
    let to = recipients(&mail[0]);
    assert_eq!(to.len(), 2, "{to:?}");
    assert!(to[1].eq_ignore_ascii_case("alex@example.com"), "{to:?}");
}

/// A request that the form refuses still says in the audit log what was
/// asked for.
#[tokio::test]
async fn a_request_turned_back_is_logged_with_its_role_and_item() {
    let ingest = support::ingestion::start().await;
    let identity = support::start_identity().await;
    let sink = crate::audit_sink::sink_settings(&ingest, &identity);
    let sink: Vec<_> = sink.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let r = rig_with("access-requests", Some("owner@example.com"), &sink).await;
    let res = r.w.post(FORM, &fields(&[("reason", "why")])).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let rows = crate::audit_truth::events(&r.w, &ingest, 0, 1).await;
    let row = rows.last().unwrap();
    assert_eq!(row["Action"], "access.request", "{row:#?}");
    assert_eq!(row["Outcome"], "refused", "{row:#?}");
    assert_eq!(row["Role"], SECRETS_USER, "{row:#?}");
    assert_eq!(row["ItemName"], "db-password", "{row:#?}");
}

/// When nobody can say which roles are on, a request may be for one that is.
/// It is still offered, as the person may have none.
#[tokio::test]
async fn a_request_offered_blind_says_so() {
    let r = rig(Some("owner@example.com")).await;
    let said = "you may already have one of these";
    let (_, html) = r.w.page("/v/kv-test/my-access").await;
    assert!(html.contains("/my-access/request?"), "{html}");
    assert!(!html.contains(said), "{html}");
    r.w.arm.state.authz.lock().unwrap().pim.active_fails = Some((500, "InternalServerError"));
    r.w.arm.state.share.lock().unwrap().assigned_fail = Some((403, "AuthorizationFailed"));
    let (_, html) = r.w.page("/v/kv-test/my-access").await;
    assert!(html.contains("/my-access/request?"), "{html}");
    assert!(html.contains(said), "{html}");
}

/// With sharing on, an owner can give a secret's read role from Keyring, so
/// their email leads there and the page says so. The requester's copy has no
/// links.
#[tokio::test]
async fn an_owner_is_led_to_share_what_was_asked_for() {
    let r = rig_with(
        "access-requests",
        Some("owner@example.com"),
        &[("KEYRING_SHARING", "true")],
    )
    .await;
    let res = r.w.post(FORM, &fields(&[])).await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = body_text(res).await;
    assert!(
        html.contains("shares the secret with you from Keyring"),
        "{html}"
    );
    let mail = until_mail(&r, 2).await;
    let link = "/v/kv-test/secrets/db-password/share";
    let text = |m: &serde_json::Value| m["content"]["plainText"].as_str().unwrap().to_owned();
    assert!(text(&mail[0]).contains(link), "{}", text(&mail[0]));
    assert!(!text(&mail[1]).contains("/share"), "{}", text(&mail[1]));
    assert!(
        text(&mail[1]).contains("shares the secret with you"),
        "{}",
        text(&mail[1])
    );
}

/// When the email queue is full, an access request must not lie with "Your
/// request was sent" or lock the requester out for an hour: return 503 and
/// release the rate-limit slot so they can retry once the queue clears.
#[tokio::test]
async fn full_email_queue_refuses_honestly_and_releases_rate_limit() {
    let acs = acs::start().await;
    let mi = support::start_identity().await;
    let env: Vec<(&'static str, String)> = vec![
        (
            "KEYRING_MANAGED_IDENTITY_CLIENT_ID",
            support::IDENTITY_CLIENT_ID.to_owned(),
        ),
        ("IDENTITY_ENDPOINT", mi.endpoint()),
        ("IDENTITY_HEADER", support::IDENTITY_HEADER.to_owned()),
        (
            "KEYRING_NOTIFY_ACS_ENDPOINT",
            "https://keyring-mail.australia.communication.azure.com".to_owned(),
        ),
        (
            "KEYRING_NOTIFY_SENDER",
            "DoNotReply@mail.example.com".to_owned(),
        ),
        ("KEYRING_NOTIFY_TYPES", "access-requests,expiry".to_owned()),
        ("KEYRING_NOTIFY_ALLOWED_DOMAINS", "example.com".to_owned()),
        ("KEYRING_TEST_NOTIFY_ACS_URL", acs.url()),
    ];
    let w = support::world_configured(env, |c| {
        let n = c.notify.as_mut().unwrap();
        n.tuning.queue_capacity = 1;
        n.tuning.backoff_first = Duration::from_millis(10);
        n.tuning.poll_wait_default = Duration::from_millis(10);
        n.tuning.poll_wait_max = Duration::from_millis(20);
    })
    .await;
    let mut row = support::vault_row("kv-test", "00000000-0000-0000-0000-00000000000a", true);
    row["tags"] = json!({"env": "prod", "keyring-owners": "owner@example.com"});
    *w.arm.state.vaults.lock().unwrap() = vec![row];
    w.kv.state.put("db-password", "VALUE-1");
    *w.kv.state.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    // Hold ACS busy and fill the 1-slot queue with an expiry notice.
    for _ in 0..40 {
        acs.state
            .script
            .lock()
            .unwrap()
            .push_back(acs::Answer::Status(503, Some(1)));
    }
    let notifier = w.state.notifier.as_ref().unwrap();
    let exp = |addr: &str| keyring::notify::Notification {
        kind: keyring::notify::NotifyType::Expiry,
        to: vec![keyring::notify::Address::parse(addr).unwrap()],
        item: None,
        data: keyring::notify::Notice::new("exp").line("expiring"),
    };
    assert!(notifier.enqueue(exp("seed@example.com")).is_queued());
    let start = std::time::Instant::now();
    while acs.state.attempts().is_empty() {
        assert!(start.elapsed() < Duration::from_secs(5));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(notifier.enqueue(exp("queued@example.com")).is_queued());

    // Load the real form to get a real GUID `once` token.
    let (form_status, form_html) = w
        .page(&format!(
            "{FORM}?role={SECRETS_USER}&kind=secret&name=db-password&back=%2Fv%2Fkv-test%2Fsecrets%2Fdb-password"
        ))
        .await;
    assert_eq!(form_status, StatusCode::OK);
    let once = hidden_value(&form_html, "once").expect("once token");

    // Queue is full: submitting an access request must return 503 before
    // inspecting vault owners/recipients (no owner oracle), re-render the form
    // with the typed reason, ticket, scope and `once` token intact, and mark
    // the response `Cache-Control: no-store`.
    let res = w.post(FORM, &fields(&[("once", &once)])).await;
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        res.headers()
            .get(axum::http::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("no-store"))
    );
    let html = body_text(res).await;
    assert!(!html.contains("Access request submitted"), "{html}");
    assert!(
        html.contains("Keyring couldn&#39;t send your request right now")
            || html.contains("Keyring couldn't send your request right now"),
        "{html}"
    );
    assert!(
        html.contains("Fixing INC-42 in production"),
        "503 response must preserve the typed reason: {html}"
    );
    assert!(
        html.contains("value=\"CHG-42\""),
        "503 response must preserve the typed ticket: {html}"
    );
    assert_eq!(
        hidden_value(&html, "once").as_deref(),
        Some(once.as_str()),
        "503 response must preserve the form's once token"
    );
    assert!(
        html.contains("id=\"scope-item\" name=\"scope\" type=\"radio\" value=\"item\" checked"),
        "503 response must preserve the chosen scope: {html}"
    );
    // Choosing whole-vault scope on an item-scoped form must also keep both
    // radio options with `scope-vault` checked on 503.
    let res_vault_scope = w
        .post(FORM, &fields(&[("once", &once), ("scope", "vault")]))
        .await;
    assert_eq!(res_vault_scope.status(), StatusCode::SERVICE_UNAVAILABLE);
    let vault_scope_html = body_text(res_vault_scope).await;
    assert!(
        vault_scope_html
            .contains("id=\"scope-vault\" name=\"scope\" type=\"radio\" value=\"vault\" checked"),
        "503 response must preserve vault scope on an item-scoped form: {vault_scope_html}"
    );

    // Even when a vault has no allowed recipients (both vault owners and admin
    // fallback fall outside KEYRING_NOTIFY_ALLOWED_DOMAINS), a full queue still
    // returns 503 identically so 503 vs 200 cannot leak owner state.
    w.arm.state.vaults.lock().unwrap()[0]["tags"] =
        json!({"keyring-owners": "nobody@blocked.invalid"});
    let res2 = w.post(FORM, &fields(&[("once", &once)])).await;
    assert_eq!(res2.status(), StatusCode::SERVICE_UNAVAILABLE);
    w.arm.state.vaults.lock().unwrap()[0]["tags"] =
        json!({"env": "prod", "keyring-owners": "owner@example.com"});

    // Drain the queue: retrying with the preserved `once` token and same role
    // must succeed once.
    acs.state.script.lock().unwrap().clear();
    let start = std::time::Instant::now();
    while notifier.health().queued > 0
        || notifier.health().delivered + notifier.health().unknown < 2
    {
        assert!(start.elapsed() < Duration::from_secs(5));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let retry = w.post(FORM, &fields(&[("once", &once)])).await;
    assert_eq!(retry.status(), StatusCode::OK);
    // Refill the queue and reload/resubmit the already-spent form: it must
    // report "This form was sent already" (409) instead of a misleading 503.
    for _ in 0..40 {
        acs.state
            .script
            .lock()
            .unwrap()
            .push_back(acs::Answer::Status(503, Some(1)));
    }
    let _ = notifier.enqueue(exp("refill1@example.com"));
    let _ = notifier.enqueue(exp("refill2@example.com"));
    let reload_while_full = w.post(FORM, &fields(&[("once", &once)])).await;
    assert_eq!(reload_while_full.status(), StatusCode::CONFLICT);
    let reload_html = body_text(reload_while_full).await;
    assert!(
        reload_html.contains("This form was sent already"),
        "{reload_html}"
    );
    acs.state.script.lock().unwrap().clear();
    let start = std::time::Instant::now();
    while notifier.health().queued > 0 {
        assert!(start.elapsed() < Duration::from_secs(5));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let duplicate = w
        .post(FORM, &fields(&[("once", &keyring::audit::new_uuid())]))
        .await;
    assert_eq!(duplicate.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn receipt_confirms_the_requested_scope_without_promising_delivery() {
    for (scope, expected) in [
        ("item", "Only the secret db-password"),
        ("vault", "The whole vault kv-test"),
    ] {
        let r = rig(Some("owner@example.com")).await;
        let res = r.w.post(FORM, &fields(&[("scope", scope)])).await;
        assert_eq!(res.status(), StatusCode::OK);
        let html = body_text(res).await;
        assert!(html.contains(expected), "missing {expected}");
        assert!(html.contains("kv-test") && html.contains("Key Vault Secrets User"));
        assert_eq!(
            html.contains("Only the secret db-password"),
            scope == "item"
        );
        assert!(html.contains("does not confirm email delivery"));
        assert!(!html.contains("owner@example.com") && !html.contains("You'll get a copy"));
    }
}
