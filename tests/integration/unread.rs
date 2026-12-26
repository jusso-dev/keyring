//! What couldn't be read is never called none.
//!
//! No list of phrases: a world where every page has something to show is read
//! whole, one service is broken, and the pages are read again. Whatever says
//! "no", "nobody" or "0" only then is wrong, because what it speaks of is
//! there, unless the same sentence says that it couldn't be read.

use std::collections::BTreeSet;

use axum::http::{Method, StatusCode};

use crate::bug_history_props::Rng;
use crate::route_sweep::{fill, routes};
use crate::support;
use support::{RawEvent, SECRETS_USER, USER_OID};

const VAULT: &str =
    "/subscriptions/sub-a/resourceGroups/rg-kv-test/providers/Microsoft.KeyVault/vaults/kv-test";
const OTHER: &str = "aaaaaaaa-0000-0000-0000-000000000009";

/// A vault with something in every list, of every kind and age.
async fn full() -> support::World {
    let w = crate::hardening::seeded().await;
    let s = &w.kv.state;
    let now = keyring::azure::secrets::now_ts();
    let day = 86_400;
    for (name, made, expires) in [
        ("expired", 500, Some(-5)),
        ("this-week", 200, Some(3)),
        ("this-month", 100, Some(20)),
        ("this-quarter", 10, Some(60)),
        ("half-year", 10, Some(120)),
        ("next-year", 10, Some(300)),
    ] {
        s.put_with(name, "x", |v| {
            v.created = now - made * day;
            v.updated = v.created;
            v.exp = expires.map(|e| now + e * day);
            v.tags.insert("owner".into(), "alex@example.com".into());
        });
    }
    s.put_with("off", "x", |v| v.enabled = false);
    let event = |who: &str, what: &str, item: &str, status| {
        let time = support::rfc3339_utc(support::now_unix() - 3600);
        RawEvent::new("kv-test", &time, who, what, item, status)
    };
    *w.arm.state.diagnostics.lock().unwrap() = Some(support::settings_to("logs", true));
    *w.arm.state.workspace_events.lock().unwrap() = vec![(
        "/workspaces/logs".into(),
        vec![
            event("alex@example.com", "SecretGet", "db-password", 200),
            event("alex@example.com", "SecretGet", "web-tls", 200),
            event("alex@example.com", "KeyDecrypt", "app-key", 200),
            event("eve@example.com", "SecretGet", "db-password", 403),
            event("eve@example.com", "SecretDelete", "old-secret", 200),
        ],
    )];
    *w.arm.state.defender_plans.lock().unwrap() = vec![support::defender_plan("sub-a", "Standard")];
    *w.arm.state.defender_alerts.lock().unwrap() = vec![support::defender_alert(
        "kv-test", "sub-a", "High", "Active",
    )];
    let mut row = support::vault_row("kv-test", "sub-a", true);
    row["tags"]["keyring-owners"] = "alex@example.com".into();
    *w.arm.state.vaults.lock().unwrap() = vec![row];
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        *m = support::AuthzMock::with_builtin_roles();
        m.permissions = Some(vec![support::role_data_actions("Key Vault Administrator")]);
        m.assignments = vec![(
            VAULT.into(),
            SECRETS_USER.into(),
            USER_OID.into(),
            "User".into(),
        )];
        m.pim.active = vec![(VAULT.into(), SECRETS_USER.into(), "Activated".into(), None)];
        m.pim.eligible = vec![(
            VAULT.into(),
            support::CERT_OFFICER.into(),
            format!("{VAULT}/providers/Microsoft.Authorization/roleEligibilitySchedules/s"),
        )];
    }
    let share = |n: u32, by: &str, to: &str| support::share::Assigned {
        name: format!("dddddddd-0000-0000-0000-00000000000{n}"),
        scope: format!("{VAULT}/secrets/db-password"),
        role: SECRETS_USER.into(),
        principal_id: to.into(),
        principal_type: "User".into(),
        description: Some(format!(
            "Shared by Keyring by {by} until {}",
            support::dmy_in_days(5)
        )),
    };
    w.arm.state.share.lock().unwrap().assignments =
        vec![share(1, USER_OID, OTHER), share(2, OTHER, USER_OID)];
    w
}

/// Every page that needs no more than an address, and some with a filter.
fn pages() -> Vec<String> {
    let mut all: Vec<String> = routes()
        .into_iter()
        .filter(|(p, get, _)| {
            *get && ![
                "/auth", "/hooks", "/static", "/healthz", "/favicon", "/boom",
            ]
            .iter()
            .any(|skip| p.starts_with(skip))
        })
        .map(|(p, _, _)| fill(&mut Rng::from_env(1), &p, true))
        .collect();
    all.extend(
        [
            "/search?q=db-password",
            "/environments?vaults=kv-test",
            "/vault-health?vault=kv-test",
            "/audit?report=reads",
            "/audit?report=refused",
            "/audit?report=deletes",
            "/audit?report=private-keys",
            "/audit?report=person&person=alex",
            "/v/kv-test/audit?range=30d&item=db-password",
        ]
        .map(str::to_owned),
    );
    all
}

/// The sentences of a page's main part that say there is none of something.
fn claims(html: &str) -> BTreeSet<String> {
    const NONE: [&str; 10] = [
        "No ",
        "Nobody",
        "Nothing",
        "None",
        "0 ",
        "0%",
        "You have no",
        "You haven't",
        "There are no",
        "There's no",
    ];
    const HEDGED: [&str; 7] = [
        "read",
        "couldn't",
        "can't tell",
        "available logs",
        "Not known",
        "isn't one of",
        "\u{2265}",
    ];
    let main = html
        .split("<main")
        .nth(1)
        .and_then(|m| m.split("</main>").next())
        .unwrap_or_default();
    let mut text = String::new();
    for piece in main.split('<').skip(1) {
        let (tag, words) = piece.split_once('>').unwrap_or((piece, ""));
        let name = tag
            .trim_start_matches('/')
            .split([' ', '\n'])
            .next()
            .unwrap();
        if !["a", "strong", "span", "b", "em", "time"].contains(&name) {
            text.push('\n');
        }
        text.push_str(words);
    }
    text.replace("&#39;", "'")
        .split(['\n', '\u{b7}'])
        .flat_map(|l| l.split(". "))
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|s| NONE.iter().any(|n| s.starts_with(n)) && !HEDGED.iter().any(|h| s.contains(h)))
        .collect()
}

type Break = Box<dyn Fn(&support::World)>;

fn breaks() -> Vec<(String, Break)> {
    let mut all: Vec<(String, Break)> = Vec::new();
    for (status, code) in [(403, "ForbiddenByRbac"), (500, "InternalServerError")] {
        // All of Key Vault, then each kind of item alone.
        for part in [
            "",
            "/secrets",
            "/certificates",
            "/keys",
            "/deletedsecrets",
            "/versions",
        ] {
            all.push((
                format!("Key Vault{part} {status}"),
                Box::new(move |w| {
                    let each = &w.kv.state.fail_each;
                    each.lock()
                        .unwrap()
                        .push((Method::GET, part.into(), status, code));
                }),
            ));
        }
        all.push((
            format!("ARM {status}"),
            Box::new(move |w| *w.arm.state.fail.lock().unwrap() = Some((status, code))),
        ));
        all.push((
            format!("the workspace {status}"),
            Box::new(move |w| {
                *w.arm.state.audit_fail_workspace.lock().unwrap() =
                    vec![("/workspaces/logs".into(), status)];
            }),
        ));
        all.push((
            format!("PIM {status}"),
            Box::new(move |w| {
                let mut m = w.arm.state.authz.lock().unwrap();
                m.pim.eligible_status = Some(status);
                m.pim.pending_status = Some(status);
                m.eligible_status = Some(status);
                w.arm.state.share.lock().unwrap().list_fail = Some((status, code));
            }),
        ));
    }
    all.push((
        "assignments".into(),
        Box::new(|w| w.arm.state.authz.lock().unwrap().assignments_forbidden = true),
    ));
    all.push((
        "role definitions".into(),
        Box::new(|w| w.arm.state.authz.lock().unwrap().definitions_status = Some(500)),
    ));
    all.push((
        "Defender".into(),
        Box::new(|w| *w.arm.state.defender_forbidden.lock().unwrap() = true),
    ));
    all.push((
        "a partial answer from the workspace".into(),
        Box::new(|w| {
            *w.arm.state.audit_partial.lock().unwrap() = true;
            *w.arm.state.used_by_partial.lock().unwrap() = true;
        }),
    ));
    all
}

#[tokio::test]
async fn what_couldnt_be_read_is_never_called_none() {
    let whole = full().await;
    let mut wrong = Vec::new();
    let mut healthy = Vec::new();
    for path in pages() {
        let (_, before) = claimed_by(&whole, &path).await;
        healthy.push((path, before));
    }
    assert!(healthy.iter().any(|(_, claims)| !claims.is_empty()));
    for (what, break_it) in breaks() {
        let w = full().await;
        break_it(&w);
        for (path, before) in &healthy {
            let (status, now) = claimed_by(&w, path).await;
            for claim in now.difference(before) {
                wrong.push(format!("{what}: {path} {status}: {claim}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Some pages are downloads that aren't text.
async fn claimed_by(w: &support::World, path: &str) -> (StatusCode, BTreeSet<String>) {
    let res = w.get(path).await;
    let status = res.status();
    let bytes = support::body_bytes(res).await;
    (status, claims(&String::from_utf8_lossy(&bytes)))
}
