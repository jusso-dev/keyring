//! Access: who can reach a vault or an item, against mock Resource Graph
//! and ARM (role assignments, eligibility, role definitions and the vault
//! resource).

use crate::support;

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::json;
use support::{CERT_OFFICER, CRYPTO_USER, OWNER_ROLE, READER_ROLE, SECRETS_USER};

const SUB: &str = "/subscriptions/sub-a";
const RG: &str = "/subscriptions/sub-a/resourceGroups/rg-kv-test";
const VAULT: &str =
    "/subscriptions/sub-a/resourceGroups/rg-kv-test/providers/Microsoft.KeyVault/vaults/kv-test";

const ALICE: &str = "aaaaaaaa-0000-0000-0000-000000000001";
const OPS_GROUP: &str = "bbbbbbbb-0000-0000-0000-000000000002";
const APP: &str = "cccccccc-0000-0000-0000-000000000003";
const BOB: &str = "dddddddd-0000-0000-0000-000000000004";
const CAROL: &str = "eeeeeeee-0000-0000-0000-000000000005";

fn a(scope: &str, role: &str, who: &str, kind: &str) -> (String, String, String, String) {
    (scope.into(), role.into(), who.into(), kind.into())
}

async fn world(rbac: bool) -> support::World {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", rbac)];
    w
}

/// The page with apostrophes and quotes unescaped, so assertions read as
/// the text.
async fn page(w: &support::World, path: &str) -> (StatusCode, String) {
    let (status, html) = w.page(path).await;
    (status, html.replace("&#39;", "'").replace("&#34;", "\""))
}

/// The table row for one principal.
fn row<'a>(html: &'a str, who: &str) -> &'a str {
    let start = html
        .find(&format!(">{who}<"))
        .unwrap_or_else(|| panic!("no row for {who}"));
    let rest = &html[start..];
    &rest[..rest.find("</tr>").unwrap()]
}

#[tokio::test]
async fn vault_page_lists_inherited_and_vault_assignments_and_drops_the_rest() {
    let w = world(true).await;
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.assignments = vec![
            a(SUB, OWNER_ROLE, ALICE, "User"),
            a(RG, SECRETS_USER, OPS_GROUP, "Group"),
            a(VAULT, CERT_OFFICER, APP, "ServicePrincipal"),
            // Reader reaches nothing inside the vault: left out.
            a(VAULT, READER_ROLE, CAROL, "User"),
            // Below the vault: on the vault page, left out.
            a(
                &format!("{VAULT}/secrets/db-password"),
                SECRETS_USER,
                BOB,
                "User",
            ),
            // Another vault in the same group: not above this one.
            a(
                &format!("{RG}/providers/Microsoft.KeyVault/vaults/kv-other"),
                SECRETS_USER,
                CAROL,
                "User",
            ),
        ];
        m.eligible = vec![a(VAULT, SECRETS_USER, BOB, "User")];
    }
    let (status, html) = page(&w, "/v/kv-test/access").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("aria-current=\"page\">Access</a>"));

    let owner = row(&html, ALICE);
    assert!(owner.contains("Owner") && owner.contains("Can grant itself access"));
    assert!(owner.contains("Subscription"));
    assert!(html.contains(&format!("UserProfileMenuBlade/~/overview/userId/{ALICE}\"")));

    let group = row(&html, OPS_GROUP);
    assert!(group.contains("Group") && group.contains("Key Vault Secrets User"));
    assert!(group.contains("Resource group"));

    let app = row(&html, APP);
    assert!(app.contains("App or managed identity") && app.contains("The vault"));

    let eligible = row(&html, BOB);
    assert!(eligible.contains("Eligible") && eligible.contains("The vault"));
    assert!(
        !html.contains("This item"),
        "item-scope assignment left out"
    );
    assert!(!html.contains(CAROL), "Reader and other vaults left out");
    assert!(html.contains("Keyring doesn't look up their names"));
    assert!(html.contains("4 assignments, 1 of them to groups"));
    // Left out, and said to be.
    assert!(
        html.contains("1 more role assignment is on a single secret, certificate or key"),
        "{html}"
    );
}

/// ARM lists an eligible assignment before it starts. Nobody can turn it on
/// until then.
#[tokio::test]
async fn an_eligible_role_says_when_it_starts() {
    let now = support::now_unix();
    let at = |t: i64| Some(support::rfc3339_utc(t));
    let day = 86_400;
    let later = format!(
        "Eligible from {}",
        keyring::dates::format_date(now + 9 * day)
    );
    for (times, says) in [
        (
            (at(now + 9 * day), at(now + 99 * day)),
            Some(later.as_str()),
        ),
        ((at(now - 9 * day), at(now + 99 * day)), Some("Eligible")),
        ((at(now - 9 * day), None), Some("Eligible")),
        ((at(now - 9 * day), at(now - day)), None),
    ] {
        let w = world(true).await;
        w.kv.state.put("db", "VALUE-1");
        {
            let mut m = w.arm.state.authz.lock().unwrap();
            m.eligible = vec![a(&format!("{VAULT}/secrets/db"), SECRETS_USER, BOB, "User")];
            m.eligible_times = times.clone();
        }
        let (_, html) = page(&w, "/v/kv-test/secrets/db").await;
        assert_eq!(html.contains(BOB), says.is_some(), "{times:?}");
        let csv = support::body_text(w.get("/v/kv-test/access.csv").await).await;
        let review = support::body_text(w.get("/v/kv-test/access/review.csv").await).await;
        if let Some(says) = says {
            let badge = format!("badge-muted\">{says}</span>");
            assert!(row(&html, BOB).contains(&badge), "{times:?}: {html}");
            assert!(
                csv.contains(&format!("Secrets User,{says},One item")),
                "{csv}"
            );
            assert!(
                review.contains(&format!(", {} at", says.to_lowercase())),
                "{review}"
            );
        } else {
            assert!(
                !csv.contains(BOB) && !review.contains(BOB),
                "{csv}\n{review}"
            );
        }
    }
}

/// Somebody who can turn a role on for one item is on that item's page.
#[tokio::test]
async fn an_items_page_has_who_is_eligible_on_it() {
    let w = world(true).await;
    w.kv.state.put("db-password", "VALUE-1");
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    w.kv.state.add_cert("web-tls", true, "UEZY");
    let own = [
        ("secrets/db-password", SECRETS_USER, ALICE),
        ("keys/app-key", CRYPTO_USER, BOB),
        ("certificates/web-tls", CERT_OFFICER, CAROL),
    ];
    w.arm.state.authz.lock().unwrap().eligible = own
        .iter()
        .map(|(at, role, who)| a(&format!("{VAULT}/{at}"), role, who, "User"))
        .collect();
    for (at, _, who) in own {
        let (_, html) = page(&w, &format!("/v/kv-test/{at}")).await;
        let r = row(&html, who);
        assert!(r.contains("Eligible") && r.contains("This item"), "{r}");
        for (_, _, other) in own.iter().filter(|o| o.2 != who) {
            assert!(!html.contains(other), "{at}");
        }
    }
}

/// A role for one kind of item is on the pages of that kind, and on those of
/// certificates when it reaches what one is made of. The vault's page says
/// which kinds it is for.
#[tokio::test]
async fn an_items_page_leaves_out_roles_for_other_kinds() {
    let w = world(true).await;
    w.kv.state.put("db-password", "VALUE-1");
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    w.kv.state.add_cert("web-tls", true, "UEZY");
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.assignments = vec![
            a(SUB, OWNER_ROLE, ALICE, "User"),
            a(VAULT, CRYPTO_USER, BOB, "User"),
            a(VAULT, CERT_OFFICER, CAROL, "User"),
        ];
        m.eligible = vec![a(RG, SECRETS_USER, APP, "ServicePrincipal")];
    }
    for (path, listed, left_out) in [
        ("secrets/db-password", &[ALICE, APP][..], &[BOB, CAROL][..]),
        ("keys/app-key", &[ALICE, BOB], &[APP, CAROL]),
        ("certificates/web-tls", &[ALICE, APP, BOB, CAROL], &[]),
    ] {
        let (status, html) = page(&w, &format!("/v/kv-test/{path}")).await;
        assert_eq!(status, StatusCode::OK);
        for who in listed {
            row(&html, who);
        }
        for who in left_out {
            assert!(!html.contains(who), "{who} on {path}");
        }
        assert!(html.contains("A role that reaches only other kinds of item isn't listed."));
        assert!(!html.contains(" only)</span>"));
    }
    let (_, html) = page(&w, "/v/kv-test/access").await;
    assert!(row(&html, BOB).contains("(keys only)"));
    assert!(row(&html, CAROL).contains("(certificates only)"));
    assert!(row(&html, APP).contains("(secrets only)"));
    assert!(!row(&html, ALICE).contains("only)"));
}

#[tokio::test]
async fn item_section_shows_item_scope_and_inherited() {
    let w = world(true).await;
    w.kv.state.put("db-password", "VALUE-1");
    w.kv.state.put("other", "VALUE-2");
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.assignments = vec![
            a(SUB, OWNER_ROLE, ALICE, "User"),
            a(
                &format!("{VAULT}/secrets/db-password"),
                SECRETS_USER,
                BOB,
                "User",
            ),
            a(
                &format!("{VAULT}/secrets/other"),
                SECRETS_USER,
                CAROL,
                "User",
            ),
        ];
    }
    let (status, html) = page(&w, "/v/kv-test/secrets/db-password").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("id=\"access-heading\">Access</h2>"));
    assert!(row(&html, BOB).contains("This item"));
    assert!(row(&html, ALICE).contains("Subscription"));
    assert!(
        !html.contains(CAROL),
        "another secret's assignment left out"
    );
    assert!(!html.contains("VALUE-1"), "the page never shows the value");

    let paths = w.arm.state.authz.lock().unwrap().paths.clone();
    assert!(
        paths.iter().any(|p| p
            == &format!(
                "{VAULT}/secrets/db-password/providers/Microsoft.Authorization/roleAssignments"
            )),
        "asked at the item's scope: {paths:?}"
    );
}

#[tokio::test]
async fn certificate_and_key_pages_have_access_at_their_scope() {
    let w = world(true).await;
    w.kv.state.add_cert("web-tls", true, "UEZY");
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    w.arm.state.authz.lock().unwrap().assignments = vec![a(
        &format!("{VAULT}/certificates/web-tls"),
        CERT_OFFICER,
        BOB,
        "User",
    )];
    let (_, cert) = page(&w, "/v/kv-test/certificates/web-tls").await;
    assert!(row(&cert, BOB).contains("This item"));
    let (_, key) = page(&w, "/v/kv-test/keys/app-key").await;
    assert!(key.contains("id=\"access-heading\">Access</h2>"));
    assert!(!key.contains(BOB));
    let paths = w.arm.state.authz.lock().unwrap().paths.clone();
    assert!(
        paths
            .iter()
            .any(|p| p.starts_with(&format!("{VAULT}/certificates/web-tls/providers/")))
    );
    assert!(
        paths
            .iter()
            .any(|p| p.starts_with(&format!("{VAULT}/keys/app-key/providers/")))
    );
}

#[tokio::test]
async fn access_policy_vault_lists_policies_in_plain_words() {
    let w = world(false).await;
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.policies.insert(
            "kv-test".into(),
            json!([
                {"tenantId": support::TENANT, "objectId": ALICE, "permissions": {"secrets": ["Get", "List"], "keys": [], "certificates": ["all"]}},
                {"tenantId": support::TENANT, "objectId": BOB, "applicationId": APP, "permissions": {"keys": ["get", "sign"]}}
            ]),
        );
        m.assignments = vec![
            a(RG, OWNER_ROLE, CAROL, "User"),
            // A data role does nothing on an access policy vault.
            a(VAULT, SECRETS_USER, OPS_GROUP, "Group"),
        ];
    }
    let (status, html) = page(&w, "/v/kv-test/access").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("uses <strong>access policies</strong>"));
    let alice = row(&html, ALICE);
    assert!(alice.contains("read values, list") && alice.contains("everything"));
    assert!(alice.contains("Reads secret values"));
    let bob = row(&html, BOB);
    assert!(bob.contains("Only through the app") && bob.contains("read the public key, sign"));
    assert!(row(&html, CAROL).contains("Can grant itself access"));
    assert!(!html.contains(OPS_GROUP), "data roles don't apply");

    // On a key's page, only the policies that cover keys.
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    let (_, key) = page(&w, "/v/kv-test/keys/app-key").await;
    assert!(key.contains(BOB));
    assert!(!key.contains(ALICE));

    let csv = support::body_text(w.get("/v/kv-test/access.csv").await).await;
    assert!(csv.contains(&format!("{ALICE},Type not given,\"Secrets: read values, list; Certificates: everything\",Access policy")));
}

#[tokio::test]
async fn no_permission_to_read_assignments_is_explained_not_empty() {
    let w = world(true).await;
    w.arm.state.authz.lock().unwrap().assignments_forbidden = true;
    let (status, html) = page(&w, "/v/kv-test/access").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("You can't read the role assignments here"));
    assert!(html.contains("That doesn't mean nobody has it"));
    assert!(html.contains("What to ask for:</strong> the Reader role"));
    assert!(!html.contains("<table"), "no empty table");

    // The CSV has nothing to give: the explanation with a 403, not a file.
    let res = w.get("/v/kv-test/access.csv").await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let body = support::body_text(res).await.replace("&#39;", "'");
    assert!(body.contains("You can't read the role assignments here"));

    // The vault resource refused too.
    w.arm.state.authz.lock().unwrap().vault_forbidden = true;
    let (_, html) = page(&w, "/v/kv-test/access").await;
    assert!(html.contains("You can't read this vault's settings in Azure"));
}

#[tokio::test]
async fn a_tenant_without_pim_still_shows_active_assignments() {
    let w = world(true).await;
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.assignments = vec![a(VAULT, SECRETS_USER, ALICE, "User")];
        m.eligible_status = Some(400);
        m.eligible_code = Some("AadPremiumLicenseRequired");
    }
    let (_, html) = page(&w, "/v/kv-test/access").await;
    assert!(row(&html, ALICE).contains("Key Vault Secrets User"));
    assert!(!html.contains("Eligible (PIM)"));
    let csv = support::body_text(w.get("/v/kv-test/access.csv").await).await;
    assert!(!csv.contains("PARTLY READ"));
}

#[tokio::test]
async fn an_unrelated_bad_request_does_not_rule_out_eligible_assignments() {
    let w = world(true).await;
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.assignments = vec![a(VAULT, SECRETS_USER, ALICE, "User")];
        m.eligible_status = Some(400);
    }
    let (_, html) = page(&w, "/v/kv-test/access").await;
    assert!(row(&html, ALICE).contains("Key Vault Secrets User"));
    assert!(html.contains("Eligible (PIM) assignments aren't listed"));
}

#[tokio::test]
async fn every_call_carries_the_persons_management_token() {
    let w = world(true).await;
    w.kv.state.put("db-password", "VALUE-1");
    w.arm.state.authz.lock().unwrap().assignments = vec![a(VAULT, SECRETS_USER, ALICE, "User")];
    page(&w, "/v/kv-test/access").await;
    page(&w, "/v/kv-test/secrets/db-password").await;
    let m = w.arm.state.authz.lock().unwrap();
    assert!(m.paths.iter().any(|p| p.ends_with("/roleAssignments")));
    assert!(
        m.paths
            .iter()
            .any(|p| p.ends_with("/roleEligibilityScheduleInstances"))
    );
    assert!(m.paths.iter().any(|p| p.contains("/roleDefinitions/")));
    assert!(m.paths.iter().any(|p| p == VAULT));
    assert!(!m.bearers.is_empty());
    for b in &m.bearers {
        assert!(
            b.starts_with("Bearer obo:https://management.azure.com/.default:for:user-api-token"),
            "{b}"
        );
    }
}

#[tokio::test]
async fn a_slow_access_read_doesnt_hold_up_the_item_page() {
    let w = world(true).await;
    w.kv.state.put("db-password", "VALUE-1");
    w.arm.state.authz.lock().unwrap().delay = Duration::from_secs(30);
    let started = std::time::Instant::now();
    let (status, html) = page(&w, "/v/kv-test/secrets/db-password").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "page took {:?}",
        started.elapsed()
    );
    assert!(html.contains("Azure didn't answer within 5 seconds"));
    assert!(
        html.contains("Current version"),
        "the rest of the page is there"
    );
}

#[tokio::test]
async fn csv_lists_the_vaults_access_with_formula_guarding() {
    let w = world(true).await;
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.assignments = vec![
            a(SUB, OWNER_ROLE, ALICE, "User"),
            a(VAULT, SECRETS_USER, "=HYPERLINK(1)", "User"),
        ];
        m.eligible = vec![a(VAULT, SECRETS_USER, BOB, "User")];
    }
    let res = w.get("/v/kv-test/access.csv").await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "text/csv; charset=utf-8");
    assert!(
        res.headers()["cache-control"]
            .to_str()
            .unwrap()
            .contains("no-store")
    );
    assert!(
        res.headers()["content-disposition"]
            .to_str()
            .unwrap()
            .contains("keyring-access-kv-test.csv")
    );
    let csv = support::body_text(res).await;
    assert!(csv.starts_with("Principal object ID,Principal type,Role or permissions,"));
    assert!(csv.contains(&format!(
        "{ALICE},User,Owner,Active,Subscription,{SUB},Yes,No"
    )));
    assert!(csv.contains(&format!(
        "{BOB},User,Key Vault Secrets User,Eligible,The vault,"
    )));
    assert!(csv.contains("'=HYPERLINK(1)"));
}

#[tokio::test]
async fn bad_vault_access_address_is_not_found() {
    let w = world(true).await;
    let res = w.get("/access").await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let (status, _) = page(&w, "/v/bad..name/access").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

const RBAC_ADMIN: &str = "f58310d9-a9f6-439a-9e8d-f62e7b41a168";
const VAULT_CONTRIBUTOR: &str = "f25e0fa2-a7c8-4377-a976-54943a77a395";

/// Someone who can hand out roles, or change the vault or its policies, can
/// let themselves in, whatever the role is called.
#[tokio::test]
async fn any_role_that_can_grant_access_is_listed_and_flagged() {
    for rbac in [true, false] {
        let w = world(rbac).await;
        {
            let mut m = w.arm.state.authz.lock().unwrap();
            m.assignments = vec![
                a(VAULT, RBAC_ADMIN, ALICE, "User"),
                a(VAULT, VAULT_CONTRIBUTOR, BOB, "User"),
                a(VAULT, READER_ROLE, CAROL, "User"),
            ];
            for (guid, name, actions) in [
                (
                    RBAC_ADMIN,
                    "Role Based Access Control Administrator",
                    "Microsoft.Authorization/roleAssignments/write",
                ),
                (
                    VAULT_CONTRIBUTOR,
                    "Key Vault Contributor",
                    "Microsoft.KeyVault/*",
                ),
                (READER_ROLE, "Reader", "*/read"),
            ] {
                m.roles.insert(guid.into(), (name.into(), vec![]));
                m.role_actions.insert(guid.into(), vec![actions.into()]);
            }
        }
        let (_, html) = page(&w, "/v/kv-test/access").await;
        let admin = row(&html, ALICE);
        assert!(admin.contains("Role Based Access Control Administrator"));
        assert!(admin.contains("Can grant itself access"), "{admin}");
        // Key Vault Contributor can change policies, and have a vault that
        // goes by roles go by them.
        assert!(
            row(&html, BOB).contains("Can grant itself access"),
            "rbac {rbac}"
        );
        assert!(!html.contains(CAROL), "Reader can't");
        assert!(html.contains("doesn't read deny assignments"), "{html}");
    }
}

/// A key can have a secret's name, and what was given on it isn't access to
/// the secret.
#[tokio::test]
async fn a_secrets_page_leaves_out_the_key_with_its_name() {
    let w = world(true).await;
    w.kv.state.put("db", "x");
    w.arm.state.authz.lock().unwrap().assignments = vec![
        a(&format!("{VAULT}/secrets/db"), SECRETS_USER, ALICE, "User"),
        a(&format!("{VAULT}/keys/db"), SECRETS_USER, CAROL, "User"),
    ];
    let (_, html) = page(&w, "/v/kv-test/secrets/db").await;
    assert_eq!(html.matches(ALICE).count(), 2, "listed once, with its link");
    assert!(!html.contains(CAROL), "{html}");
}

/// A certificate's private key is read through its secret, so its page
/// counts what was given there, for roles and for policies.
#[tokio::test]
async fn a_certificates_page_counts_access_to_its_secret_and_key() {
    let w = world(true).await;
    w.kv.state.add_cert("web-tls", true, "UEZY");
    w.arm.state.authz.lock().unwrap().assignments = vec![
        a(
            &format!("{VAULT}/secrets/web-tls"),
            SECRETS_USER,
            ALICE,
            "User",
        ),
        a(
            &format!("{VAULT}/secrets/other"),
            SECRETS_USER,
            CAROL,
            "User",
        ),
        a(VAULT, CERT_OFFICER, BOB, "User"),
    ];
    let (_, html) = page(&w, "/v/kv-test/certificates/web-tls").await;
    assert!(row(&html, ALICE).contains("Its secret (the private key)"));
    assert!(!html.contains(CAROL), "another item's");
    assert_eq!(html.matches(BOB).count(), 2, "listed once, with its link");

    let w = world(false).await;
    w.kv.state.add_cert("web-tls", true, "UEZY");
    w.arm.state.authz.lock().unwrap().policies.insert(
        "kv-test".into(),
        json!([{"tenantId": support::TENANT, "objectId": ALICE, "permissions": {"secrets": ["get"]}}]),
    );
    let (_, html) = page(&w, "/v/kv-test/certificates/web-tls").await;
    let alice = row(&html, ALICE);
    assert!(alice.contains("read values") && alice.contains("Reads secret values"));
}

/// A certificate's private key is read through its secret or its key, so not
/// being able to say who has a role on those is said on its page.
#[tokio::test]
async fn a_certificates_page_says_when_its_secrets_roles_werent_read() {
    let said = "couldn't be read, so people who can reach its private key that way may be missing";
    for (at, missing) in [
        (None, false),
        (Some("/secrets/"), true),
        (Some("/keys/"), true),
    ] {
        let w = world(true).await;
        w.kv.state.add_cert("web-tls", true, "UEZY");
        w.arm.state.authz.lock().unwrap().assignments_forbidden_at = at;
        let (status, html) = page(&w, "/v/kv-test/certificates/web-tls").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(html.contains(said), missing, "{at:?}: {html}");
    }
}

/// Keyring looks up the first 50 different roles. The rest are listed all the
/// same, as roles it hasn't read, and the page says why.
#[tokio::test]
async fn more_roles_than_keyring_looks_up_are_listed_unread() {
    for (roles, unread) in [(50, 0), (53, 3)] {
        let w = world(true).await;
        {
            let mut m = w.arm.state.authz.lock().unwrap();
            m.assignments.clear();
            m.eligible.clear();
            for n in 0..roles {
                let guid = format!("eeeeeeee-0000-0000-0000-{n:012}");
                let read = vec!["Microsoft.KeyVault/vaults/secrets/getSecret/action".to_owned()];
                m.roles
                    .insert(guid.clone(), (format!("Custom {n:02}"), read));
                let who = format!("cccccccc-0000-0000-0000-{n:012}");
                m.assignments.push((VAULT.into(), guid, who, "User".into()));
            }
        }
        let (_, html) = page(&w, "/v/kv-test/access").await;
        // In its own column, and under who has it where that isn't shown.
        let said = html.matches(">Role not read<").count();
        assert_eq!(said, 2 * unread, "{html}");
        let said = html.contains("More than 50 different roles are used here.");
        assert_eq!(said, unread > 0);
        assert!(html.contains("Custom 49"));
        let csv = support::body_text(w.get("/v/kv-test/access.csv").await).await;
        assert_eq!(csv.contains("CUT OFF,,\"More than 50"), unread > 0);
    }
}

/// Roles on single items are only counted on this page, so they don't use up
/// the 50 or bring a note about roles that nobody can find on it.
#[tokio::test]
async fn roles_on_items_dont_crowd_out_those_on_the_vault() {
    let w = world(true).await;
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.assignments.clear();
        m.eligible.clear();
        // Those on items come first in Azure's answer.
        for n in 0..60 {
            let guid = format!("eeeeeeee-0000-0000-0000-{n:012}");
            let read = vec!["Microsoft.KeyVault/vaults/secrets/getSecret/action".to_owned()];
            m.roles
                .insert(guid.clone(), (format!("Custom {n:02}"), read));
            let who = format!("cccccccc-0000-0000-0000-{n:012}");
            let at = if n < 55 {
                format!("{VAULT}/secrets/s{n}")
            } else {
                VAULT.to_owned()
            };
            m.assignments.push((at, guid, who, "User".into()));
        }
    }
    let (_, html) = page(&w, "/v/kv-test/access").await;
    for n in 55..60 {
        assert!(html.contains(&format!("Custom {n}")), "{n}: {html}");
    }
    assert!(!html.contains("Role not read"), "{html}");
    assert!(!html.contains("different roles are used here"), "{html}");
    assert!(html.contains("5 assignments"), "{html}");
    assert!(
        html.contains("55 more role assignments are on a single secret, certificate or key"),
        "{html}"
    );
    // The CSV has them all, so there it is said.
    let csv = support::body_text(w.get("/v/kv-test/access.csv").await).await;
    assert!(csv.contains("Role not read"), "{csv}");
}

/// One on a single item is counted only when it reaches what is in the item,
/// so its role is looked up like the rest.
#[tokio::test]
async fn a_role_on_an_item_that_opens_nothing_isnt_counted() {
    let w = world(true).await;
    let item = format!("{VAULT}/secrets/db");
    let said = "on a single secret, certificate or key";
    for (role, counted) in [(READER_ROLE, false), (SECRETS_USER, true)] {
        {
            let mut m = w.arm.state.authz.lock().unwrap();
            m.eligible.clear();
            m.assignments = vec![
                a(VAULT, CERT_OFFICER, APP, "ServicePrincipal"),
                a(&item, role, CAROL, "User"),
            ];
        }
        let (_, html) = page(&w, "/v/kv-test/access").await;
        assert_eq!(html.contains(said), counted, "{role}: {html}");
    }
}

/// The file is what an auditor sorts and keeps, so every cell of it is held to
/// what each person can do, for both kinds of vault.
#[tokio::test]
async fn the_csv_says_who_can_do_what_cell_by_cell() {
    let lines = async |w: &support::World| -> Vec<String> {
        let res = w.get("/v/kv-test/access.csv").await;
        assert_eq!(res.status(), StatusCode::OK);
        let text = support::body_text(res).await;
        assert!(text.ends_with("\r\n"), "{text}");
        let mut lines: Vec<String> = text.lines().skip(1).map(str::to_owned).collect();
        // What no list of access has comes last, whatever was read.
        assert!(
            lines
                .pop()
                .unwrap()
                .starts_with("NOTE,,\"Keyring doesn't read deny")
        );
        lines.sort();
        lines
    };
    let w = world(true).await;
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.assignments = vec![
            a(SUB, OWNER_ROLE, ALICE, "User"),
            a(RG, SECRETS_USER, OPS_GROUP, "Group"),
            a(VAULT, CERT_OFFICER, APP, "ServicePrincipal"),
        ];
        // The access review sends people here for "the full list", so one on
        // a single item is here too, on or eligible.
        let item = format!("{VAULT}/secrets/db");
        m.assignments.push(a(&item, SECRETS_USER, CAROL, "User"));
        m.eligible = vec![
            a(VAULT, SECRETS_USER, BOB, "User"),
            a(&item, SECRETS_USER, CAROL, "User"),
        ];
        m.conditional = vec![OPS_GROUP.into()];
    }
    assert_eq!(
        lines(&w).await,
        [
            format!("{ALICE},User,Owner,Active,Subscription,{SUB},Yes,No,"),
            format!(
                "{OPS_GROUP},Group,Key Vault Secrets User,Active,Resource group,{RG},No,Yes,secrets only"
            ),
            format!(
                "{APP},App or managed identity,Key Vault Certificates Officer,Active,The vault,{VAULT},No,No,certificates only"
            ),
            format!(
                "{BOB},User,Key Vault Secrets User,Eligible,The vault,{VAULT},No,No,secrets only"
            ),
            format!(
                "{CAROL},User,Key Vault Secrets User,Active,One item,{VAULT}/secrets/db,No,No,"
            ),
            format!(
                "{CAROL},User,Key Vault Secrets User,Eligible,One item,{VAULT}/secrets/db,No,No,"
            ),
        ]
    );
    let w = world(false).await;
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        let policies = json!([
            {"tenantId": support::TENANT, "objectId": ALICE, "permissions": {"secrets": ["get"]}},
            {"tenantId": support::TENANT, "objectId": BOB, "applicationId": APP, "permissions": {"keys": ["sign"]}}
        ]);
        m.policies.insert("kv-test".into(), policies);
        m.assignments = vec![a(RG, OWNER_ROLE, CAROL, "User")];
    }
    assert_eq!(
        lines(&w).await,
        [
            format!("{ALICE},Type not given,Secrets: read values,Access policy,The vault,,No,No,"),
            format!("{BOB},Only through app {APP},Keys: sign,Access policy,The vault,,No,No,"),
            format!("{CAROL},User,Owner,Active,Resource group,{RG},Yes,No,"),
        ]
    );
}

/// Azure-controlled names and tags (subscription name, resource group, vault
/// tags, custom ARM role name, and Key Vault item descriptions/owners/tags set
/// outside Keyring) must strip Unicode bidirectional overrides, zero-width
/// characters, and control characters before rendering in HTML or CSV while
/// preserving normal Unicode scripts.
#[tokio::test]
async fn azure_display_names_and_tags_strip_bidi_and_control_characters() {
    let w = world(true).await;
    const RLO: char = '\u{202E}';
    const ZWSP: char = '\u{200B}';
    const ESC: char = '\x1b';
    const CUSTOM_ROLE: &str = "99999999-9999-4999-8999-999999999999";

    let sub_id = {
        let mut vaults = w.arm.state.vaults.lock().unwrap();
        vaults[0]["resourceGroup"] = json!(format!("rg-prod{RLO}fake{ZWSP}"));
        vaults[0]["tags"] = json!({
            format!("env{RLO}"): format!("prod{RLO}ved{ZWSP}")
        });
        vaults[0]["subscriptionId"].clone()
    };
    *w.arm.state.subscriptions.lock().unwrap() = vec![json!({
        "subscriptionId": sub_id,
        "name": format!("Prod{RLO}ved{ZWSP} Größe")
    })];
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.assignments = vec![a(VAULT, CUSTOM_ROLE, ALICE, "User")];
        m.roles.insert(
            CUSTOM_ROLE.into(),
            (
                format!("Key Vault Reader {RLO}nimdA{ZWSP} مرحبا"),
                vec!["Microsoft.KeyVault/vaults/secrets/readMetadata/action".into()],
            ),
        );
    }
    w.kv.state.put_with("db-prod", "secret-val", |v| {
        v.content_type = Some(format!("text/plain{RLO}spoof{ZWSP}"));
        v.tags.insert(
            "description".into(),
            format!("Payments DB{RLO}spoof{ZWSP}{ESC}[31m\nGröße"),
        );
        v.tags
            .insert("owner".into(), format!("Platform{RLO}Team{ZWSP}"));
        v.tags
            .insert(format!("app{RLO}"), format!("pay{RLO}ments{ZWSP}"));
    });

    for path in [
        "/vaults",
        "/v/kv-test/access",
        "/v/kv-test/access.csv",
        "/v/kv-test/access/review",
        "/v/kv-test/access/review.csv",
        "/v/kv-test/secrets",
        "/v/kv-test/secrets/db-prod",
        "/v/kv-test/secrets/db-prod/versions",
        "/v/kv-test/secrets/db-prod/delete",
        "/search?q=db-prod",
        "/expiry",
        "/expiry.csv",
        "/expiry/age.csv",
        "/environments?vaults=kv-test",
        "/environments.csv?vaults=kv-test",
    ] {
        let (status, body) = w.page(path).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert!(!body.contains(RLO), "{path} leaked RLO: {body}");
        assert!(!body.contains(ZWSP), "{path} leaked ZWSP: {body}");
        assert!(!body.contains(ESC), "{path} leaked ESC: {body}");
    }

    let (_, vaults_html) = w.page("/vaults").await;
    assert!(vaults_html.contains("Größe"), "{vaults_html}");
    let (_, access_html) = w.page("/v/kv-test/access").await;
    assert!(access_html.contains("مرحبا"), "{access_html}");
    let (_, detail_html) = w.page("/v/kv-test/secrets/db-prod").await;
    assert!(detail_html.contains("Größe"), "{detail_html}");
}

#[tokio::test]
async fn persian_hindi_and_multipart_emoji_stay_intact_and_dirty_vault_tags_cannot_overwrite_clean_ones()
 {
    let w = world(true).await;
    const RLO: char = '\u{202E}';
    let sub_id = {
        let mut vaults = w.arm.state.vaults.lock().unwrap();
        vaults[0]["tags"] = json!({
            "env": "prod",
            format!("env{RLO}"): "staging",
            "team": "می‌خواهم 🏳️‍🌈",
        });
        vaults[0]["subscriptionId"].clone()
    };
    *w.arm.state.subscriptions.lock().unwrap() = vec![json!({
        "subscriptionId": sub_id,
        "name": "تیم فارسی می‌خواهم 👨‍👩‍👧‍👦"
    })];
    w.kv.state.put_with("intl-secret", "secret-val", |v| {
        v.tags.insert(
            "description".into(),
            "می‌خواهم | क्\u{200D}ष क्\u{200C}ष | العربية | עברית | 👨‍👩‍👧‍👦 👩‍💻 🏳️‍🌈 ❤️".into(),
        );
        v.tags.insert("team-fa".into(), "می‌خواهم".into());
        v.tags.insert("squad".into(), "👩‍💻".into());
        v.tags.insert(format!("env{RLO}"), "staging".into());
    });

    let (_, vaults_html) = w.page("/vaults").await;
    assert!(
        vaults_html.contains("تیم فارسی می‌خواهم 👨‍👩‍👧‍👦"),
        "{vaults_html}"
    );
    assert!(
        vaults_html.contains("prod") && !vaults_html.contains("staging"),
        "dirty env tag must not overwrite clean env=prod: {vaults_html}"
    );

    let (_, detail_html) = w.page("/v/kv-test/secrets/intl-secret").await;
    for want in [
        "می‌خواهم",
        "क्\u{200D}ष",
        "क्\u{200C}ष",
        "العربية",
        "עברית",
        "👨‍👩‍👧‍👦",
        "👩‍💻",
        "🏳️‍🌈",
        "❤️",
    ] {
        assert!(
            detail_html.contains(want),
            "missing {want:?} in {detail_html}"
        );
    }
    assert!(!detail_html.contains(RLO), "{detail_html}");

    // Legitimate Persian and multi-part emoji tags stay editable in tag rows,
    // while the BiDi-tainted tag stays locked.
    let (_, edit_html) = w.page("/v/kv-test/secrets/intl-secret/edit").await;
    assert!(edit_html.contains("value=\"team-fa\""), "{edit_html}");
    assert!(edit_html.contains("value=\"می‌خواهم\""), "{edit_html}");
    assert!(edit_html.contains("value=\"squad\""), "{edit_html}");
    assert!(edit_html.contains("value=\"👩‍💻\""), "{edit_html}");
    assert!(edit_html.contains("kept as they are"), "{edit_html}");
}

#[tokio::test]
async fn empty_active_roles_do_not_rule_out_unread_eligible_roles() {
    let w = world(true).await;
    w.arm.state.authz.lock().unwrap().eligible_status = Some(403);
    let (_, html) = page(&w, "/v/kv-test/access").await;
    assert!(html.contains("No matching role assignments in what could be read"));
    let csv = support::body_text(w.get("/v/kv-test/access.csv").await).await;
    assert!(csv.contains("PARTLY READ,,Eligible (PIM)"));
}

#[tokio::test]
async fn access_csv_returns_502_not_403_on_arm_500() {
    use support::fault::{Broken, Fault};
    let w = world(true).await;
    *w.arm.state.fault.lock().unwrap() = Some(Fault::at(
        "/providers/Microsoft.Authorization/roleAssignments",
        Broken::Status(500),
    ));
    let res = w.get("/v/kv-test/access.csv").await;
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
}
