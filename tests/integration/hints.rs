//! Permission hints: buttons the person's roles don't allow are disabled,
//! with the role they need, and never hidden. Against mock ARM's
//! `permissions` and mock Key Vault. Key Vault still decides: a POST from
//! a person whose button was disabled still reaches it.

use crate::support;

use std::time::Duration;

use axum::http::StatusCode;
use support::{body_text, role_data_actions};

const VAULT: &str =
    "/subscriptions/sub-a/resourceGroups/rg-kv-test/providers/Microsoft.KeyVault/vaults/kv-test";

async fn world(rbac: bool, roles: Option<&[&str]>) -> support::World {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", rbac)];
    w.arm.state.authz.lock().unwrap().permissions =
        roles.map(|r| r.iter().map(|n| role_data_actions(n)).collect());
    w.kv.state.put("db-password", "VALUE-1");
    w.kv.state.add_cert("web-tls", true, "UEZY");
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    w
}

async fn page(w: &support::World, path: &str) -> String {
    let (status, html) = w.page(path).await;
    assert_eq!(status, StatusCode::OK, "{path}");
    html
}

/// The control labelled `label`: disabled, with "Needs {role}" tied to it.
fn assert_disabled(html: &str, id: &str, label: &str, role: &str) {
    // From an item's own page, My access is told which item.
    let link = |back: &str| {
        format!(
            "<span class=\"needs-role\" id=\"{id}-needs\">Needs <a href=\"/v/kv-test/my-access{back}\">{role}<span class=\"visually-hidden\">: see My access</span></a></span>"
        )
    };
    let from_item = html
        .split("/my-access?back=")
        .nth(1)
        .map(|b| format!("?back={}", b.split('"').next().unwrap()));
    let needs = link(from_item.as_deref().unwrap_or_default());
    assert!(html.contains(&needs), "no '{needs}' for {label}");
    let button = html
        .split("<button")
        .find(|b| b.contains(&format!("aria-describedby=\"{id}-needs\"")))
        .unwrap_or_else(|| panic!("no button described by {id}-needs"));
    assert!(button.contains(" disabled"), "{label}: {button}");
    assert!(
        button.contains(&format!(">{label}</button>")),
        "{label}: {button}"
    );
}

/// The control labelled `label` is there and usable.
fn assert_enabled(html: &str, label: &str) {
    assert!(
        html.contains(&format!("\">{label}</a>")) || html.contains(&format!(">{label}</button>")),
        "{label} missing"
    );
    for chunk in html.split("<button").skip(1) {
        let tag = &chunk[..chunk.find("</button>").unwrap_or(chunk.len())];
        if tag.ends_with(&format!(">{label}")) {
            assert!(!tag.contains(" disabled"), "{label} is disabled: {tag}");
        }
    }
    assert!(!html.contains("class=\"needs-role\""), "a role note shown");
}

#[tokio::test]
async fn reader_sees_change_buttons_disabled_with_the_role() {
    let w = world(true, Some(&["Key Vault Reader"])).await;

    let html = page(&w, "/v/kv-test/secrets/db-password").await;
    assert_disabled(
        &html,
        "set-value",
        "Set a new value",
        "Key Vault Secrets Officer",
    );
    assert_disabled(&html, "edit", "Edit details", "Key Vault Secrets Officer");
    assert_disabled(&html, "delete", "Delete", "Key Vault Secrets Officer");
    assert_disabled(&html, "disable", "Disable", "Key Vault Secrets Officer");
    assert_disabled(&html, "reveal", "Show value", "Key Vault Secrets User");
    assert!(
        !html.contains("/secrets/db-password/delete\""),
        "no link left"
    );
    // Reading pages stay links.
    assert!(html.contains("/secrets/db-password/versions\">Versions</a>"));

    let html = page(&w, "/v/kv-test/certificates/web-tls").await;
    assert_disabled(&html, "delete", "Delete", "Key Vault Certificates Officer");
    assert_disabled(
        &html,
        "disable",
        "Disable",
        "Key Vault Certificates Officer",
    );
    assert!(html.contains("/certificates/web-tls/cer\">Download .cer</a>"));
    assert!(
        html.contains("/download-key\">Download with private key</a>"),
        "never hinted: its backing secret's own scope isn't asked"
    );

    let html = page(&w, "/v/kv-test/keys/app-key").await;
    assert_disabled(&html, "rotate", "Rotate now", "Key Vault Crypto Officer");
    assert_disabled(&html, "delete", "Delete", "Key Vault Crypto Officer");

    let html = page(&w, "/v/kv-test/secrets").await;
    assert_disabled(
        &html,
        "create",
        "Create a secret",
        "Key Vault Secrets Officer",
    );
    let html = page(&w, "/v/kv-test/certificates").await;
    assert_disabled(
        &html,
        "upload",
        "Upload a certificate",
        "Key Vault Certificates Officer",
    );
    assert_disabled(
        &html,
        "create",
        "Create a certificate",
        "Key Vault Certificates Officer",
    );
    let html = page(&w, "/v/kv-test/keys").await;
    assert_disabled(&html, "create", "Create a key", "Key Vault Crypto Officer");
}

#[tokio::test]
async fn officer_sees_them_enabled() {
    let w = world(true, Some(&["Key Vault Secrets Officer"])).await;
    let html = page(&w, "/v/kv-test/secrets/db-password").await;
    for label in [
        "Set a new value",
        "Edit details",
        "Delete",
        "Disable",
        "Show value",
    ] {
        assert_enabled(&html, label);
    }
    assert_enabled(&page(&w, "/v/kv-test/secrets").await, "Create a secret");
    // Secrets Officer only: the key page still says what it needs.
    let keys = page(&w, "/v/kv-test/keys/app-key").await;
    assert_disabled(&keys, "rotate", "Rotate now", "Key Vault Crypto Officer");
}

#[tokio::test]
async fn not_data_actions_disable_just_what_they_take_away() {
    let w = world(true, None).await;
    w.arm.state.authz.lock().unwrap().permissions = Some(vec![(
        vec!["microsoft.keyvault/vaults/SECRETS/*".into()],
        vec!["Microsoft.KeyVault/vaults/secrets/delete".into()],
    )]);
    let html = page(&w, "/v/kv-test/secrets/db-password").await;
    assert_disabled(&html, "delete", "Delete", "Key Vault Secrets Officer");
    assert!(html.contains("/secrets/db-password/value\">Set a new value</a>"));
}

#[tokio::test]
async fn arm_failure_leaves_every_button_enabled() {
    for broken in ["status", "garbled", "slow", "not given"] {
        let w = world(true, Some(&["Key Vault Reader"])).await;
        {
            let mut m = w.arm.state.authz.lock().unwrap();
            match broken {
                "status" => m.permissions_status = Some(500),
                "garbled" => m.permissions_garbled = true,
                "slow" => m.permissions_delay = Duration::from_secs(4),
                _ => m.permissions = None,
            }
        }
        let started = std::time::Instant::now();
        let html = page(&w, "/v/kv-test/secrets/db-password").await;
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "{broken}: waited"
        );
        for label in ["Set a new value", "Delete", "Show value"] {
            assert_enabled(&html, label);
        }
        assert_enabled(&page(&w, "/v/kv-test/secrets").await, "Create a secret");
    }
}

#[tokio::test]
async fn vault_lookup_failure_leaves_every_button_enabled() {
    let w = world(true, Some(&["Key Vault Reader"])).await;
    w.arm.state.vaults.lock().unwrap().clear();
    let html = page(&w, "/v/kv-test/secrets/db-password").await;
    assert_enabled(&html, "Set a new value");
}

#[tokio::test]
async fn access_policy_vault_leaves_every_button_enabled() {
    let w = world(false, Some(&["Key Vault Reader"])).await;
    let html = page(&w, "/v/kv-test/secrets/db-password").await;
    for label in ["Set a new value", "Delete", "Show value"] {
        assert_enabled(&html, label);
    }
    assert_enabled(&page(&w, "/v/kv-test/keys/app-key").await, "Rotate now");
}

#[tokio::test]
async fn item_pages_ask_at_the_items_scope() {
    let w = world(true, Some(&["Key Vault Reader"])).await;
    // An Officer role given on this one secret only.
    w.arm.state.authz.lock().unwrap().permissions_at = vec![(
        format!("{VAULT}/secrets/db-password"),
        vec![role_data_actions("Key Vault Secrets Officer")],
    )];
    let html = page(&w, "/v/kv-test/secrets/db-password").await;
    assert_enabled(&html, "Set a new value");
    // The vault-scope answer still says Reader, for the list.
    let list = page(&w, "/v/kv-test/secrets").await;
    assert_disabled(
        &list,
        "create",
        "Create a secret",
        "Key Vault Secrets Officer",
    );
    let paths = w.arm.state.authz.lock().unwrap().paths.clone();
    assert!(
        paths.contains(&format!(
            "{VAULT}/secrets/db-password/providers/Microsoft.Authorization/permissions"
        )),
        "{paths:?}"
    );
}

#[tokio::test]
async fn item_scope_refused_leaves_buttons_enabled_even_if_the_vault_says_reader() {
    let w = world(true, None).await;
    // Reader at the vault, and the item's own scope refused.
    w.arm.state.authz.lock().unwrap().permissions_at = vec![(
        VAULT.to_owned(),
        vec![role_data_actions("Key Vault Reader")],
    )];
    assert_disabled(
        &page(&w, "/v/kv-test/secrets").await,
        "create",
        "Create a secret",
        "Key Vault Secrets Officer",
    );
    let html = page(&w, "/v/kv-test/secrets/db-password").await;
    assert_enabled(&html, "Set a new value");
    assert_enabled(&html, "Delete");
}

#[tokio::test]
async fn permissions_are_read_once_per_scope_and_session_with_the_persons_token() {
    let w = world(true, Some(&["Key Vault Reader"])).await;
    page(&w, "/v/kv-test/secrets").await;
    page(&w, "/v/kv-test/secrets").await;
    page(&w, "/v/kv-test/keys").await;
    let m = w.arm.state.authz.lock().unwrap();
    let reads: Vec<_> = m
        .paths
        .iter()
        .zip(&m.bearers)
        .filter(|(p, _)| p.ends_with("/providers/Microsoft.Authorization/permissions"))
        .collect();
    assert_eq!(reads.len(), 1, "{reads:?}");
    assert!(
        reads[0]
            .1
            .starts_with("Bearer obo:https://management.azure.com/.default:for:user-api-token"),
        "{}",
        reads[0].1
    );
}

#[tokio::test]
async fn a_post_from_a_disabled_button_still_reaches_key_vault() {
    let w = world(true, Some(&["Key Vault Reader"])).await;
    let html = page(&w, "/v/kv-test/secrets/db-password").await;
    assert_disabled(
        &html,
        "set-value",
        "Set a new value",
        "Key Vault Secrets Officer",
    );

    // The hint was wrong (a role it couldn't see): Key Vault allows it.
    let before = w.kv.state.version_count("db-password");
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/value",
            &[("value", "new"), ("enabled", "on")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(w.kv.state.version_count("db-password"), before + 1);

    // Key Vault refuses: its own 403 page, with the role.
    *w.kv.state.fail.lock().unwrap() = Some((403, "Forbidden"));
    for (path, fields) in [
        (
            "/v/kv-test/secrets/db-password/value",
            vec![("value", "again"), ("enabled", "on")],
        ),
        (
            "/v/kv-test/secrets/db-password/delete",
            vec![("confirm_name", "db-password")],
        ),
        ("/v/kv-test/keys/app-key/rotate", vec![]),
    ] {
        let before = w.kv.state.log.lock().unwrap().len();
        let res = w.post_seen(path, &fields).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{path}");
        assert!(
            w.kv.state.log.lock().unwrap().len() > before,
            "{path} reached Key Vault"
        );
        let html = body_text(res).await;
        assert!(html.contains("role on this vault"), "{path}");
    }
}

/// Said once above the table, and each button points at it. Without a hint
/// (here: ARM won't say what the person's roles are) every button works.
#[tokio::test]
async fn a_deleted_list_says_what_recover_needs() {
    for (kind, name, role) in [
        ("secrets", "old-secret", "Key Vault Secrets Officer"),
        ("certificates", "old-cert", "Key Vault Certificates Officer"),
        ("keys", "old-key", "Key Vault Crypto Officer"),
    ] {
        for (has, needs) in [
            (None, false),
            (Some("Key Vault Administrator"), false),
            (Some("Key Vault Reader"), true),
        ] {
            let w = crate::hardening::seeded().await;
            *w.arm.state.vaults.lock().unwrap() =
                vec![support::vault_row("kv-test", "sub-a", true)];
            w.arm.state.authz.lock().unwrap().permissions = has.map(|r| vec![role_data_actions(r)]);
            let html = page(&w, &format!("/v/kv-test/{kind}/-/deleted")).await;
            let button = html
                .split("<button")
                .find(|b| b.contains(&format!(" {name}</span></button>")))
                .unwrap_or_else(|| panic!("{kind}: {html}"));
            let off = button.contains(" disabled aria-describedby=\"recover-needs\"");
            assert_eq!(off, needs, "{kind} {has:?}: {button}");
            assert_eq!(
                html.matches("id=\"recover-needs\"").count(),
                usize::from(needs)
            );
            assert_eq!(html.contains(&format!("you need {role}")), needs, "{has:?}");
        }
    }
}

#[tokio::test]
async fn deleted_item_recover_and_purge_are_hinted_at_the_items_scope() {
    let w = support::world_with(&[("KEYRING_ALLOW_PURGE", "true")]).await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    w.arm.state.authz.lock().unwrap().permissions =
        Some(vec![role_data_actions("Key Vault Reader")]);
    w.kv.state.put("old-one", "x");
    w.kv.state.soft_delete("old-one");
    let html = page(&w, "/v/kv-test/secrets/-/deleted/old-one").await;
    assert_disabled(
        &html,
        "recover",
        "Recover old-one",
        "Key Vault Secrets Officer",
    );
    assert_disabled(
        &html,
        "purge",
        "Permanently delete",
        "Key Vault Secrets Officer",
    );
    let paths = w.arm.state.authz.lock().unwrap().paths.clone();
    assert!(
        paths.contains(&format!(
            "{VAULT}/secrets/old-one/providers/Microsoft.Authorization/permissions"
        )),
        "{paths:?}"
    );
}

/// Someone given a single item, by a share or a role on it, can't list the
/// vault. The page for that says how to open the one they have, and doesn't
/// leave them asking for the whole vault.
#[tokio::test]
async fn a_list_that_is_refused_offers_to_open_one_item() {
    for (list, name, noun) in [
        ("secrets", "db-password", "secret"),
        ("certificates", "web-tls", "certificate"),
        ("keys", "app-key", "key"),
    ] {
        let w = crate::hardening::seeded().await;
        w.kv.state.fail_each.lock().unwrap().push((
            axum::http::Method::GET,
            format!("/kv-test/{list}$"),
            403,
            "ForbiddenByRbac",
        ));
        let page = format!("/v/kv-test/{list}");
        let (status, html) = w.page(&page).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{list}");
        crate::accessibility::page_basics(&html, &page);
        assert!(html.contains("What to ask for:"), "the hint stays: {html}");
        assert!(
            html.contains(&format!("Open one {noun} by its name")),
            "{html}"
        );
        // Not "My shares": somebody with only a share can't see the vault in
        // Azure, and that page needs it.
        assert_eq!(
            html.contains("such as one somebody shared with you"),
            noun == "secret",
            "{html}"
        );
        assert!(!html.contains("/my-access/shares"), "{html}");

        // Its name, with the spaces a paste brings, opens it.
        let res = w.get(&format!("{page}?open=+{name}+")).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(support::location(&res), format!("{page}/{name}"));
        let (status, _) = w.page(&format!("{page}/{name}")).await;
        assert_eq!(status, StatusCode::OK, "{list}");

        // Anything that isn't a name goes nowhere, and is explained.
        for bad in ["..%2F..%2Fvaults", "%2F%2Fevil.example", "a+b", "-x"] {
            let (status, html) = w.page(&format!("{page}?open={bad}")).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{bad}");
            assert!(html.contains("id=\"open-error\""), "{bad}: {html}");
            crate::accessibility::page_basics(&html, &page);
        }
        // Nothing typed is explained as well.
        let (_, html) = w.page(&format!("{page}?open=")).await;
        assert!(html.contains("id=\"open-error\""), "{html}");
        let (_, html) = w.page(&page).await;
        assert!(!html.contains("id=\"open-error\""), "{html}");
    }
    // Any other failure holds for each item too, so it isn't offered.
    for fail in [
        (500, "InternalServerError"),
        (403, "ForbiddenByFirewall"),
        (403, "ForbiddenByConnection"),
    ] {
        let w = crate::hardening::seeded().await;
        *w.kv.state.fail.lock().unwrap() = Some(fail);
        let (status, html) = w.page("/v/kv-test/secrets").await;
        assert_ne!(status, StatusCode::OK);
        assert!(!html.contains("by its name"), "{fail:?}: {html}");
    }
}

/// Key Vault Secrets User has no right to read the vault itself, so Azure
/// lists no vault for someone with nothing else, while Key Vault lets them
/// work in it. No page may tell them the vault is gone, that there is no such
/// page, or that nothing is in it.
#[tokio::test]
async fn a_vault_azure_doesnt_list_is_never_called_missing_or_empty() {
    let w = crate::hardening::seeded().await;
    *w.arm.state.vaults.lock().unwrap() = Vec::new();
    // What they came for works.
    for page in ["/v/kv-test/secrets", "/v/kv-test/secrets/db-password"] {
        assert_eq!(w.page(page).await.0, StatusCode::OK, "{page}");
    }
    for (page, needs_it) in [
        ("/v/kv-test/audit", true),
        ("/v/kv-test/audit.csv", true),
        ("/v/kv-test/my-access", true),
        ("/v/kv-test/my-access/shares", true),
        ("/search?q=db", false),
        ("/expiry", false),
        ("/expiry/age", false),
        ("/environments", false),
        ("/vault-health", false),
        ("/vaults", false),
    ] {
        let (status, html) = w.page(page).await;
        crate::accessibility::page_basics(&html, page);
        let html = html.replace("&#39;", "'");
        if needs_it {
            assert_eq!(status, StatusCode::NOT_FOUND, "{page}");
            assert!(
                html.contains("Azure doesn't list this vault for you"),
                "{page}: {html}"
            );
            assert!(
                html.contains("href=\"/v/kv-test/secrets\">Open its secrets"),
                "{page}"
            );
        } else {
            assert_eq!(status, StatusCode::OK, "{page}");
            assert!(
                html.contains("You can't see any vaults yet"),
                "{page}: {html}"
            );
        }
        assert!(html.contains("Reader"), "{page} says what to ask for");
        for wrong in [
            "Page not found",
            "deleted or renamed",
            "Nothing matches",
            "Nothing to show",
            "vaults are empty",
        ] {
            assert!(!html.contains(wrong), "{page} says {wrong:?}: {html}");
        }
    }
}

/// A page that refuses something for good links to what helps, not to the
/// same thing again.
#[tokio::test]
async fn a_refusal_that_wont_change_doesnt_say_try_again() {
    let w = crate::hardening::seeded().await;
    let s = &w.kv.state;
    *s.retention.lock().unwrap() = Some(("Recoverable", 90));
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", false)];
    let old = s.put_with("db-password", "off", |v| v.enabled = false);
    let current = s.put("db-password", "three");
    s.put_with("switched-off", "x", |v| v.enabled = false);
    let item = "/v/kv-test/secrets/db-password";
    let deleted = "/v/kv-test/secrets/-/deleted/old-secret";
    for (path, says, url, label) in [
        (
            format!("{deleted}/purge"),
            "purge protection",
            deleted,
            "Back to its details",
        ),
        (
            format!("{item}/rollback?version={current}"),
            "already the current version",
            &format!("{item}/versions"),
            "See its versions",
        ),
        (
            format!("{item}/rollback?version={old}"),
            "That version is disabled",
            &format!("{item}/versions"),
            "See its versions",
        ),
        (
            "/v/kv-test/secrets/switched-off/copy".into(),
            "This secret is disabled",
            "/v/kv-test/secrets/switched-off",
            "Back to the secret",
        ),
        (
            format!("{item}/share"),
            "This vault can&#39;t share one secret",
            item,
            "Back to the secret",
        ),
    ] {
        let (status, html) = w.page(&path).await;
        assert!(status.is_client_error(), "{path}: {status}");
        assert!(html.contains(says), "{path}: {html}");
        assert!(!html.contains("Try again"), "{path}: {html}");
        let link = html
            .split("<a ")
            .find(|a| a.contains(&format!(">{label}</a>")))
            .unwrap_or_else(|| panic!("{path}: {html}"));
        assert!(link.contains(&format!("href=\"{url}\"")), "{path}: {link}");
    }
}

/// One that isn't there is named, and leads to the list and to the deleted
/// ones. One just recovered can be tried again.
#[tokio::test]
async fn an_item_that_isnt_there_leads_to_its_list() {
    let w = crate::hardening::seeded().await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    let mut opened = 0;
    for kind in ["secrets", "certificates", "keys"] {
        let list = format!("/v/kv-test/{kind}");
        let link = |url: &str, label: &str| format!("href=\"{url}\">{label}</a>");
        let see = link(&list, &format!("See all {kind}"));
        let of_one = format!("/v/{{vault}}/{kind}/{{name}}");
        let pages = crate::route_sweep::routes().into_iter();
        for (pattern, get, _) in pages {
            // That one is about a share, by an ID that the address must have.
            if !get || !pattern.starts_with(&of_one) || pattern.ends_with("/revoke") {
                continue;
            }
            opened += 1;
            let path = pattern
                .replace("{vault}", "kv-test")
                .replace("{name}", "nope");
            let (status, html) = w.page(&path).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
            assert!(html.contains(&see), "{path}: {html}");
            assert!(html.contains(">Try again</a>"), "{path}: {html}");
            let deleted = link(&format!("{list}/-/deleted"), &format!("See deleted {kind}"));
            assert!(html.contains(&deleted), "{path}: {html}");
            let one = kind.trim_end_matches('s');
            let says = format!("find a {one} called nope in kv-test. It may have been deleted.");
            assert!(html.contains(&says), "{path}: {html}");
        }
        let gone = format!("{list}/-/deleted");
        let (status, html) = w.page(&format!("{gone}/nope")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{gone}");
        assert!(
            html.contains(&link(&gone, &format!("See deleted {kind}"))),
            "{gone}: {html}"
        );
        assert!(!html.contains("Try again"), "{gone}: {html}");
        // Recovered twice, as a double click does.
        let name = &format!("old-{}", kind.trim_end_matches('s').replace("ificate", ""));
        let recover = format!("{gone}/{name}/recover");
        let res = w.post(&recover, &[]).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{recover}");
        let res = w.post(&recover, &[]).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "{recover}");
        let html = body_text(res).await;
        assert!(
            html.contains("It may have been recovered"),
            "{recover}: {html}"
        );
        assert!(html.contains(&link(&gone, &format!("See deleted {kind}"))));
    }
    assert!(opened > 20, "only {opened}");
}

/// What wasn't found is what the page says: not the item when it was only
/// one version, and not the secret when Azure doesn't know the vault.
#[tokio::test]
async fn an_item_is_not_blamed_for_what_else_is_missing() {
    let w = crate::hardening::seeded().await;
    let old = "0123456789abcdef0123456789abcdef";
    let html = w
        .page(&format!(
            "/v/kv-test/certificates/web-tls/cer?version={old}"
        ))
        .await
        .1;
    assert!(
        html.contains("that version of the certificate web-tls in kv-test"),
        "{html}"
    );
    let res = w
        .post("/v/kv-test/secrets/db-password/reveal", &[("version", old)])
        .await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let html = body_text(res).await;
    assert!(
        html.contains("that version of the secret db-password in kv-test"),
        "{html}"
    );
    // The vault is known here, and then moved: Azure has nothing at its ID.
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    let share = "/v/kv-test/secrets/db-password/share";
    assert_eq!(w.page(share).await.0, StatusCode::OK);
    w.arm.state.vaults.lock().unwrap().clear();
    let (status, html) = w.page(share).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{html}");
    assert!(!html.contains("db-password in kv-test"), "{html}");
    assert!(html.contains("Keyring couldn&#39;t find that."), "{html}");
}

/// A link that can only end in a refusal isn't offered.
#[tokio::test]
async fn share_and_copy_are_offered_only_where_they_can_work() {
    let w = crate::hardening::seeded().await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    let s = &w.kv.state;
    s.put_with("off", "x", |v| v.enabled = false);
    for (name, limit) in [("no-reveal", "none"), ("copy-only", "copy-only")] {
        s.put_with(name, "x", |v| {
            v.tags.insert("keyring-reveal".into(), limit.into());
        });
    }
    for (name, share, copy) in [
        ("db-password", true, true),
        ("off", true, false),
        ("no-reveal", false, false),
        ("copy-only", false, true),
    ] {
        let item = format!("/v/kv-test/secrets/{name}");
        let html = page(&w, &item).await;
        for (what, offered) in [("share", share), ("copy", copy)] {
            let link = format!("href=\"{item}/{what}\"");
            assert_eq!(html.contains(&link), offered, "{name} {what}");
            // The page itself agrees.
            let (status, _) = w.page(&format!("{item}/{what}")).await;
            assert_eq!(status == StatusCode::OK, offered, "{name} {what}: {status}");
        }
        assert_eq!(
            html.contains("Keyring won't share this secret while it has a reveal limit"),
            !share,
            "{name}"
        );
    }
}

/// What an empty field does depends on the page: on an item's own form it
/// removes the owner, across environments it keeps each vault's, and on a
/// new item there is none to remove.
#[tokio::test]
async fn only_a_form_that_edits_says_an_empty_owner_is_removed() {
    let w = crate::hardening::seeded().await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    for (path, edits) in [
        ("/v/kv-test/secrets/-/new", false),
        ("/v/kv-test/certificates/-/new", false),
        ("/v/kv-test/certificates/-/upload", false),
        ("/v/kv-test/keys/-/new", false),
        ("/environments/set?vaults=kv-test&name=db-password", false),
        ("/v/kv-test/secrets/db-password/edit", true),
        ("/v/kv-test/secrets/db-password/value", true),
        ("/v/kv-test/certificates/web-tls/details", true),
        ("/v/kv-test/keys/app-key/details", true),
    ] {
        let html = page(&w, path).await;
        for field in ["description", "owner", "notify"] {
            let help = html
                .split(&format!("id=\"{field}-help\">"))
                .nth(1)
                .unwrap_or_else(|| panic!("{path}: no {field}"));
            let help = &help[..help.find("</p>").unwrap()];
            assert_eq!(
                help.contains("Leave it empty to remove it"),
                edits,
                "{path} {field}: {help}"
            );
        }
    }
}

/// The item stays with them: from the button that needs a role, through My
/// access, to turning the role on, which leads back to the item.
#[tokio::test]
async fn my_access_keeps_the_item_that_it_was_opened_from() {
    let w = world(true, Some(&["Key Vault Reader"])).await;
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        let schedule = "11111111-aaaa-bbbb-cccc-000000000001".to_owned();
        m.pim.eligible = vec![(VAULT.into(), support::SECRETS_USER.into(), schedule)];
    }
    let back = "back=%2Fv%2Fkv-test%2Fsecrets%2Fdb-password";
    let html = page(&w, "/v/kv-test/secrets/db-password").await;
    assert!(
        html.contains(&format!("/v/kv-test/my-access?{back}\"")),
        "{html}"
    );
    let html = page(&w, &format!("/v/kv-test/my-access?{back}")).await;
    assert!(
        html.contains("For the secret <a href=\"/v/kv-test/secrets/db-password\""),
        "{html}"
    );
    let activate = html.split("/my-access/activate?").nth(1).expect("Activate");
    assert!(
        activate.split('"').next().unwrap().ends_with(back),
        "{activate}"
    );
    // A page that isn't an item's, or isn't this vault's, isn't kept.
    let html = page(&w, "/v/kv-test/secrets").await;
    assert!(!html.contains("/my-access?back="), "{html}");
    for back in [
        "/v/kv-other/secrets/db",
        "//evil.example/v/kv-test/secrets/db",
    ] {
        let back = keyring::auth::return_to::encode(back);
        let html = page(&w, &format!("/v/kv-test/my-access?back={back}")).await;
        assert!(
            !html.contains("For the secret") && !html.contains("evil"),
            "{html}"
        );
    }
}
