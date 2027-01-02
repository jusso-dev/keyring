//! Sharing a secret (#286), against mock ARM, PIM, Graph and Key Vault:
//! the setting, the form and the picker, grants through PIM and the plain
//! fallback, the Shared with panel and Revoke, My shares, every refusal,
//! and the emails.

use crate::support;

use axum::http::StatusCode;
use support::share::{LEAK, MockGraph, Person, start_graph};
use support::{SECRETS_USER, USER_OID, body_text, hidden_value, location};

const VAULT_ID: &str =
    "/subscriptions/sub-a/resourceGroups/rg-kv-test/providers/Microsoft.KeyVault/vaults/kv-test";
const SECRET_SCOPE: &str = "/subscriptions/sub-a/resourceGroups/rg-kv-test/providers/Microsoft.KeyVault/vaults/kv-test/secrets/db-password";
const BLAIR: &str = "aaaaaaaa-0000-0000-0000-000000000002";
const GUEST: &str = "aaaaaaaa-0000-0000-0000-000000000003";
const TEAM: &str = "cccccccc-0000-0000-0000-000000000001";
const M365: &str = "cccccccc-0000-0000-0000-000000000002";
const FORM: &str = "/v/kv-test/secrets/db-password/share";
const VALUE: &str = "Sup3r-S3cret-Share-Value";

struct World {
    w: support::World,
    graph: MockGraph,
}

async fn world_with(extra: &[(&'static str, String)]) -> World {
    let graph = start_graph().await;
    let mut env = vec![
        ("KEYRING_SHARING", "true".to_owned()),
        ("KEYRING_TEST_GRAPH_URL", graph.url()),
    ];
    env.extend(extra.iter().cloned());
    let w = support::world_configured(env, |c| {
        if let Some(sink) = &mut c.audit_sink {
            sink.tuning.flush_every = std::time::Duration::from_millis(5);
        }
    })
    .await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    w.kv.state.put("db-password", VALUE);
    graph.add(Person::user(USER_OID, "Alex Example", "alex@example.com"));
    graph.add(Person::user(BLAIR, "Blair Example", "blair@example.com"));
    let mut guest = Person::user(GUEST, "Gale Guest", "gale@partner.example");
    guest.upn = "gale_partner.example#EXT#@contoso.onmicrosoft.com".into();
    graph.add(guest);
    graph.add(Person::group(TEAM, "Payments team", true));
    graph.add(Person::group(M365, "Payments chat", false));
    World { w, graph }
}

async fn world() -> World {
    world_with(&[]).await
}

fn in_days(d: i64) -> String {
    support::iso_date_in_days(d)
}

/// The same on a page.
fn shown(d: i64) -> String {
    support::date_in_days(d)
}

fn dmy(d: i64) -> String {
    support::dmy_in_days(d)
}

fn writes(w: &support::World) -> Vec<(String, String)> {
    w.arm.state.share.lock().unwrap().writes.clone()
}

fn bodies(w: &support::World) -> Vec<(String, serde_json::Value)> {
    w.arm.state.share.lock().unwrap().bodies.clone()
}

async fn share_with(
    w: &support::World,
    principal: &str,
    who: &str,
    until: &str,
) -> axum::http::Response<axum::body::Body> {
    w.post(
        FORM,
        &[("principal", principal), ("who", who), ("until", until)],
    )
    .await
}

/// Sentinel's rule for a share with a guest goes by the event's type, and a
/// report of who has what by its date and how it was made.
#[tokio::test]
async fn the_event_says_who_it_was_shared_with_and_until_when() {
    for (who, kind) in [(BLAIR, "user"), (GUEST, "guest"), (TEAM, "group")] {
        for (pim_fails, path) in [
            (None, "pim"),
            (Some((400, "AadPremiumLicenseRequired")), "plain"),
        ] {
            let ingest = support::ingestion::start().await;
            let identity = support::start_identity().await;
            let World { w, .. } =
                world_with(&crate::audit_sink::sink_settings(&ingest, &identity)).await;
            w.arm.state.share.lock().unwrap().pim_fail = pim_fails;
            let res = share_with(&w, who, "", &in_days(7)).await;
            assert_eq!(res.status(), StatusCode::SEE_OTHER, "{kind} {path}");
            // The page has the same word for them, and Revoke has its event.
            let (_, html) = w.page("/v/kv-test/secrets/db-password").await;
            let shared = html.split("id=\"shared-caption\"").nth(1).unwrap();
            let label = match kind {
                "user" => "(Person)",
                "guest" => "(Guest)",
                _ => "(Group)",
            };
            assert!(shared.contains(label), "{kind} {path}: {shared}");
            let revoke = shared
                .split("href=\"")
                .nth(1)
                .unwrap()
                .split('"')
                .next()
                .unwrap();
            let (at, which) = revoke.split_once('?').expect("which share");
            let (field, id) = which.split_once('=').unwrap();
            let form = [(field, id), ("confirm_name", "db-password")];
            let res = w.post(at, &form).await;
            assert_eq!(res.status(), StatusCode::SEE_OTHER, "{kind} {path}");
            w.state.audit_sink.as_ref().unwrap().shutdown().await;
            let rows = ingest.state.rows();
            let ended = rows.iter().find(|r| r["Action"] == "share.revoke");
            let ended = ended.expect("its event");
            assert_eq!(ended["SharePrincipalId"], who);
            // Azure doesn't tell a guest from a member.
            let azure = if kind == "group" { "group" } else { "user" };
            assert_eq!(ended["SharePrincipalType"], azure, "{ended:#?}");
            let row = rows
                .iter()
                .find(|r| r["Action"] == "share.grant")
                .expect("an event");
            assert_eq!(row["Outcome"], "success");
            assert_eq!(row["SharePrincipalId"], who);
            assert_eq!(row["SharePrincipalType"], kind);
            assert_eq!(row["ShareUntil"], in_days(7));
            assert_eq!(row["SharePath"], path);
            assert_eq!(row["RoleScope"], SECRET_SCOPE);
        }
    }
}

#[tokio::test]
async fn off_by_default_every_route_is_not_found_and_pages_are_unchanged() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    w.kv.state.put("db-password", VALUE);
    for path in [
        FORM,
        "/v/kv-test/secrets/db-password/share/revoke",
        "/v/kv-test/share/people?q=bl",
        "/v/kv-test/my-access/shares",
    ] {
        let (status, _) = w.page(path).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
    let res = w
        .post(FORM, &[("principal", BLAIR), ("until", &in_days(7))])
        .await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/share/revoke",
            &[("confirm_name", "db-password")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let (_, html) = w.page("/v/kv-test/secrets/db-password").await;
    assert!(!html.contains("Shared with"));
    assert!(!html.contains("/share\""));
    assert!(!html.contains("share.js"));
    assert!(writes(&w).is_empty());
}

#[tokio::test]
async fn grant_through_pim_with_an_end_date() {
    let World { w, graph } = world().await;
    let (status, html) = w.page(FORM).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("data-share-picker=\"/v/kv-test/share/people\""));
    assert!(html.contains("share.js"));
    assert!(
        html.contains(&format!("value=\"{}\"", in_days(7))),
        "default 7 days"
    );
    assert!(
        html.contains(&format!("max=\"{}\"", in_days(30))),
        "default max 30 days"
    );

    let res = share_with(&w, BLAIR, "Blair Example", &in_days(7)).await;
    assert_eq!(
        res.status(),
        StatusCode::SEE_OTHER,
        "{}",
        body_text(res).await
    );
    assert_eq!(location(&res), "/v/kv-test/secrets/db-password");
    let b = bodies(&w);
    assert_eq!(b.len(), 1, "one PIM request, no plain assignment");
    let (path, body) = &b[0];
    assert!(
        path.starts_with(&format!(
            "{SECRET_SCOPE}/providers/Microsoft.Authorization/roleAssignmentScheduleRequests/"
        )),
        "{path}"
    );
    let p = &body["properties"];
    assert_eq!(p["requestType"], "AdminAssign");
    assert_eq!(p["principalId"], BLAIR);
    assert!(
        p["roleDefinitionId"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/roleDefinitions/{SECRETS_USER}"))
    );
    assert_eq!(p["scheduleInfo"]["expiration"]["type"], "AfterDateTime");
    assert_eq!(
        p["scheduleInfo"]["expiration"]["endDateTime"],
        format!("{}T23:59:59Z", in_days(7))
    );
    assert_eq!(
        p["justification"],
        format!("Shared by Keyring by {USER_OID} until {}", dmy(7))
    );
    // Made as the person, with their own Management token.
    let bearers = w.arm.state.authz.lock().unwrap().bearers.clone();
    assert!(
        bearers
            .iter()
            .all(|b| b.starts_with("Bearer obo:https://management.azure.com/.default"))
    );
    assert!(
        graph
            .state
            .bearers
            .lock()
            .unwrap()
            .iter()
            .all(|b| b.starts_with("Bearer obo:https://graph.microsoft.com/.default"))
    );

    // The panel shows it, made by Keyring, with Revoke.
    let (_, html) = w.page("/v/kv-test/secrets/db-password").await;
    assert!(html.contains("Shared with"));
    assert!(html.contains("Blair Example"), "named through Graph");
    assert!(html.contains(&format!("By Alex Example, until {}", shown(7))));
    assert!(html.contains("(Azure removes it)"));
    assert!(html.contains(&format!(
        "/v/kv-test/secrets/db-password/share/revoke?principal={BLAIR}"
    )));
}

#[tokio::test]
async fn falls_back_to_a_plain_assignment_when_pim_isnt_licensed() {
    let World { w, .. } = world().await;
    w.arm.state.share.lock().unwrap().pim_fail = Some((400, "AadPremiumLicenseRequired"));
    let res = share_with(&w, TEAM, "", &in_days(10)).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let b = bodies(&w);
    assert_eq!(b.len(), 2);
    assert_eq!(
        b[0].1["properties"]["requestType"], "AdminAssign",
        "PIM was tried first"
    );
    let (path, body) = &b[1];
    assert!(
        path.starts_with(&format!(
            "{SECRET_SCOPE}/providers/Microsoft.Authorization/roleAssignments/"
        )),
        "{path}"
    );
    let p = &body["properties"];
    assert_eq!(p["principalId"], TEAM);
    assert_eq!(p["principalType"], "Group");
    assert_eq!(
        p["description"],
        format!("Shared by Keyring by {USER_OID} until {}", dmy(10))
    );
    let (_, html) = w.page("/v/kv-test/secrets/db-password").await;
    assert!(html.contains("Payments team"));
    assert!(
        html.contains("(Azure won&#39;t remove it)") || html.contains("(Azure won't remove it)"),
        "{html}"
    );
    assert!(html.contains("share/revoke?assignment="));
}

#[tokio::test]
async fn a_pim_setting_that_refuses_is_not_stepped_round() {
    let World { w, .. } = world().await;
    w.arm.state.share.lock().unwrap().pim_fail =
        Some((400, "RoleAssignmentRequestPolicyValidationFailed"));
    let res = share_with(&w, BLAIR, "", &in_days(10)).await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let html = body_text(res).await;
    assert!(html.contains("Not shared"), "{html}");
    assert!(html.contains("no end date"), "{html}");
    // PIM was asked, and no plain assignment was made in its place.
    let b = bodies(&w);
    assert_eq!(b.len(), 1, "{b:?}");
    assert_eq!(b[0].1["properties"]["requestType"], "AdminAssign");
    // For want of MFA, the way on is a sign-in that asks for it, and after one
    // that did, nobody is sent round again.
    for (asked_before, says) in [(false, "Keyring asks for it"), (true, "Ask your admin")] {
        {
            let mut s = w.arm.state.share.lock().unwrap();
            s.pim_fail = Some((400, "RoleAssignmentRequestPolicyValidationFailed"));
            s.pim_rule = Some("MfaRule");
        }
        let id = w.cookie.split_once('=').unwrap().1;
        if asked_before {
            w.state.sessions.get(id).unwrap().set_mfa_asked();
        }
        let html = body_text(share_with(&w, BLAIR, "", &in_days(10)).await).await;
        assert!(html.contains(says), "{html}");
        assert_eq!(
            html.contains("/auth/sign-in?return_to="),
            !asked_before,
            "{html}"
        );
        if !asked_before {
            let res = w.get("/auth/start?return_to=%2F").await;
            assert!(location(&res).contains("mfa"), "{}", location(&res));
        }
    }
}

#[tokio::test]
async fn an_overdue_plain_share_is_flagged_on_the_panel_and_the_review() {
    // Its last day is still its own.
    for (days, late) in [(-3, true), (-1, true), (0, false)] {
        a_plain_share_that_ended(days, late).await;
    }
}

async fn a_plain_share_that_ended(days: i64, late: bool) {
    let World { w, .. } = world().await;
    let past = dmy(days);
    w.arm
        .state
        .share
        .lock()
        .unwrap()
        .assignments
        .push(support::share::Assigned {
            name: "dddddddd-0000-0000-0000-000000000001".into(),
            scope: SECRET_SCOPE.into(),
            role: SECRETS_USER.into(),
            principal_id: BLAIR.into(),
            principal_type: "User".into(),
            description: Some(format!("Shared by Keyring by {USER_OID} until {past}")),
        });
    let (_, html) = w.page("/v/kv-test/secrets/db-password").await;
    assert_eq!(html.contains("Overdue"), late, "{html}");
    // The access review: the item's own access says the share is overdue,
    // on the page and in the CSV.
    let (status, html) = w.page("/v/kv-test/access/review").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(html.contains("Overdue share"), late, "{html}");
    let (_, csv) = w.page("/v/kv-test/access/review.csv").await;
    assert_eq!(csv.contains("OVERDUE"), late, "{csv}");
}

#[tokio::test]
async fn revoke_a_plain_share_and_a_pim_share() {
    let World { w, .. } = world().await;
    w.arm.state.share.lock().unwrap().pim_fail = Some((400, "AadPremiumLicenseRequired"));
    assert_eq!(
        share_with(&w, BLAIR, "", &in_days(5)).await.status(),
        StatusCode::SEE_OTHER
    );
    let name = w.arm.state.share.lock().unwrap().assignments[0]
        .name
        .clone();
    let path = "/v/kv-test/secrets/db-password/share/revoke";
    let gone = "assignment=dddddddd-0000-0000-0000-0000000000ff";
    let (status, html) = w.page(&format!("{path}?{gone}")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(html.contains("No such share") && html.contains("Back to the secret"));
    let (status, html) = w.page(&format!("{path}?assignment={name}")).await;
    assert_eq!(status, StatusCode::OK);
    // By name, and by the ID that tells them from another of that name.
    assert!(html.contains("Blair Example") && html.contains(&format!("({BLAIR})")));
    // A wrong typed name changes nothing.
    let res = w
        .post(
            path,
            &[("assignment", &name), ("confirm_name", "db-passwor")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    // The same page again, so it still says whose access would end.
    let again = body_text(res).await;
    assert!(again.contains("Nothing was revoked."), "{again}");
    assert_eq!(
        html.matches("Blair Example").count(),
        again.matches("Blair Example").count()
    );
    assert_eq!(hidden_value(&again, "assignment"), Some(name.clone()));
    assert!(!writes(&w).iter().any(|(m, _)| m == "DELETE"));
    let res = w
        .post(
            path,
            &[("assignment", &name), ("confirm_name", "db-password")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let deletes: Vec<_> = writes(&w)
        .into_iter()
        .filter(|(m, _)| m == "DELETE")
        .collect();
    assert_eq!(deletes.len(), 1);
    assert_eq!(
        deletes[0].1,
        format!("{SECRET_SCOPE}/providers/Microsoft.Authorization/roleAssignments/{name}")
    );

    // Through PIM: AdminRemove at the secret's scope.
    assert_eq!(
        share_with(&w, BLAIR, "", &in_days(5)).await.status(),
        StatusCode::SEE_OTHER
    );
    let res = w
        .post(
            path,
            &[("principal", BLAIR), ("confirm_name", "db-password")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let last = bodies(&w).last().unwrap().clone();
    assert!(last.0.starts_with(&format!(
        "{SECRET_SCOPE}/providers/Microsoft.Authorization/roleAssignmentScheduleRequests/"
    )));
    assert_eq!(last.1["properties"]["requestType"], "AdminRemove");
    assert_eq!(last.1["properties"]["principalId"], BLAIR);
}

#[tokio::test]
async fn revoke_is_only_for_keyrings_own_shares_at_the_secrets_scope() {
    let World { w, .. } = world().await;
    let path = "/v/kv-test/secrets/db-password/share/revoke";
    let add = |name: &str, scope: &str, desc: Option<String>| {
        w.arm
            .state
            .share
            .lock()
            .unwrap()
            .assignments
            .push(support::share::Assigned {
                name: name.into(),
                scope: scope.into(),
                role: SECRETS_USER.into(),
                principal_id: BLAIR.into(),
                principal_type: "User".into(),
                description: desc,
            });
    };
    let mark = format!("Shared by Keyring by {USER_OID} until {}", dmy(3));
    // Not Keyring's: no description, or another one.
    add("dddddddd-0000-0000-0000-000000000001", SECRET_SCOPE, None);
    add(
        "dddddddd-0000-0000-0000-000000000002",
        SECRET_SCOPE,
        Some(format!("{mark} by hand")),
    );
    // Keyring's, but at the vault, not the secret.
    add(
        "dddddddd-0000-0000-0000-000000000003",
        VAULT_ID,
        Some(mark.clone()),
    );
    for name in [
        "dddddddd-0000-0000-0000-000000000001",
        "dddddddd-0000-0000-0000-000000000002",
        "dddddddd-0000-0000-0000-000000000003",
        "not-a-guid",
        "../../x",
    ] {
        let res = w
            .post(
                path,
                &[("assignment", name), ("confirm_name", "db-password")],
            )
            .await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "{name}");
    }
    assert!(!writes(&w).iter().any(|(m, _)| m == "DELETE"));
}

async fn refused_with(w: &support::World, fields: &[(&str, &str)], status: StatusCode, text: &str) {
    let res = w.post(FORM, fields).await;
    assert_eq!(res.status(), status, "{fields:?}");
    let html = body_text(res).await;
    assert!(html.contains(text), "{fields:?}: {html}");
    assert!(
        writes(w).is_empty(),
        "nothing changed in Azure for {fields:?}"
    );
}

#[tokio::test]
async fn refusals_before_anything_changes() {
    let World { w, .. } = world().await;
    let ok = in_days(7);
    // Yourself.
    refused_with(
        &w,
        &[("principal", USER_OID), ("until", &ok)],
        StatusCode::UNPROCESSABLE_ENTITY,
        "share a secret with yourself",
    )
    .await;
    // Dates: past, past the maximum, not a date.
    refused_with(
        &w,
        &[("principal", BLAIR), ("until", &in_days(-1))],
        StatusCode::UNPROCESSABLE_ENTITY,
        "in the past",
    )
    .await;
    refused_with(
        &w,
        &[("principal", BLAIR), ("until", &in_days(31))],
        StatusCode::UNPROCESSABLE_ENTITY,
        "at most 30 days",
    )
    .await;
    refused_with(
        &w,
        &[("principal", BLAIR), ("until", "soon")],
        StatusCode::UNPROCESSABLE_ENTITY,
        "real date",
    )
    .await;
    // Not a user or security group Graph knows, or not a GUID at all.
    for p in ["dddddddd-0000-0000-0000-00000000dead", M365] {
        refused_with(
            &w,
            &[("principal", p), ("until", &ok)],
            StatusCode::UNPROCESSABLE_ENTITY,
            "find a person or security group",
        )
        .await;
    }
    for p in ["Blair", "' or 1 eq 1", "../x"] {
        refused_with(
            &w,
            &[("principal", p), ("until", &ok)],
            StatusCode::UNPROCESSABLE_ENTITY,
            "Pick someone",
        )
        .await;
    }
    // A role GUID or anything else in the form is never used: only the
    // fixed role is assigned.
    let res = w
        .post(
            FORM,
            &[
                ("principal", BLAIR),
                ("until", &ok),
                ("role", "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let b = bodies(&w);
    assert!(
        b[0].1["properties"]["roleDefinitionId"]
            .as_str()
            .unwrap()
            .ends_with(SECRETS_USER)
    );
}

/// Azure's own no is a denial in the log, which is what the probing rule counts,
/// and the page says who can share. PIM says it with a 400.
#[tokio::test]
async fn a_share_azure_denies_is_logged_as_denied_whatever_the_status() {
    for (status, code) in [
        (403, "AuthorizationFailed"),
        (400, "InsufficientPermissions"),
    ] {
        let ingest = support::ingestion::start().await;
        let identity = support::start_identity().await;
        let World { w, .. } =
            world_with(&crate::audit_sink::sink_settings(&ingest, &identity)).await;
        w.arm.state.share.lock().unwrap().pim_fail = Some((status, code));
        let res = share_with(&w, BLAIR, "", &in_days(7)).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{code}");
        let html = body_text(res).await;
        assert!(html.contains("User Access Administrator"), "{code}: {html}");
        w.state.audit_sink.as_ref().unwrap().shutdown().await;
        let rows = ingest.state.rows();
        assert_eq!(rows.len(), 1, "{rows:#?}");
        assert_eq!(rows[0]["Outcome"], "denied", "{rows:#?}");
        assert_eq!(rows[0]["ReasonCode"], code);
        assert_eq!(rows[0]["Vault"], "kv-test");
    }
}

/// A search of the audit log for one of these codes finds every share that the
/// rule stopped.
#[tokio::test]
async fn a_refused_share_is_logged_with_the_rule_that_refused_it() {
    let ingest = support::ingestion::start().await;
    let identity = support::start_identity().await;
    let World { w, .. } = world_with(&crate::audit_sink::sink_settings(&ingest, &identity)).await;
    w.kv.state.put_with("limited", "x", |v| {
        v.tags.insert("keyring-reveal".into(), "none".into());
    });
    w.kv.state.add_cert("web-tls", true, "UEZY");
    let ok = in_days(7);
    let past = in_days(-1);
    let to = |who| [("principal", who), ("until", ok.as_str())];
    let cases = [
        ("db-password/share", to(USER_OID).to_vec(), "share_to_self"),
        ("db-password/share", to(M365).to_vec(), "share_principal"),
        ("db-password/share", to("Blair").to_vec(), "share_principal"),
        ("db-password/share", to("").to_vec(), "invalid_request"),
        (
            "db-password/share",
            vec![("principal", BLAIR), ("until", past.as_str())],
            "share_date",
        ),
        ("limited/share", to(BLAIR).to_vec(), "share_not_allowed"),
        ("web-tls/share", to(BLAIR).to_vec(), "managed_item"),
        (
            "db-password/share/revoke",
            vec![("principal", BLAIR), ("confirm_name", "db")],
            "typed_name_mismatch",
        ),
        (
            "db-password/share/revoke",
            vec![("principal", BLAIR), ("confirm_name", "db-password")],
            "invalid_request",
        ),
    ];
    for (path, fields, _) in &cases {
        let res = w.post(&format!("/v/kv-test/secrets/{path}"), fields).await;
        assert!(res.status().is_client_error(), "{path} {fields:?}");
    }
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", false)];
    let res = share_with(&w, BLAIR, "", &ok).await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    w.state.audit_sink.as_ref().unwrap().shutdown().await;
    let rows = ingest.state.rows();
    let codes: Vec<&str> = rows
        .iter()
        .map(|r| {
            assert_eq!(r["Outcome"], "refused", "{r}");
            r["ReasonCode"].as_str().unwrap()
        })
        .collect();
    let mut want: Vec<&str> = cases.iter().map(|(_, _, code)| *code).collect();
    want.push("share_not_allowed");
    assert_eq!(codes, want);
}

#[tokio::test]
async fn without_the_picker_an_exact_email_or_object_id_works() {
    let World { w, .. } = world().await;
    let res = w
        .post(
            FORM,
            &[("who", "blair@example.com"), ("until", &in_days(7))],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(bodies(&w)[0].1["properties"]["principalId"], BLAIR);
}

#[tokio::test]
async fn managed_and_reveal_limited_secrets_and_policy_vaults_are_refused() {
    let World { w, .. } = world().await;
    w.kv.state.add_cert("web-tls", true, "UEZY");
    let res = w
        .post(
            "/v/kv-test/secrets/web-tls/share",
            &[("principal", BLAIR), ("until", &in_days(7))],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(body_text(res).await.contains("belongs to a certificate"));
    for v in ["copy-only", "none", "anything"] {
        w.kv.state.put_with("limited", "x", |ver| {
            ver.tags.insert("keyring-reveal".into(), v.into());
        });
        let res = w
            .post(
                "/v/kv-test/secrets/limited/share",
                &[("principal", BLAIR), ("until", &in_days(7))],
            )
            .await;
        assert_eq!(res.status(), StatusCode::CONFLICT, "{v}");
        assert!(body_text(res).await.contains("reveal limit"));
    }
    // An older version with the tag counts too.
    w.kv.state.put_with("old-limit", "x", |ver| {
        ver.tags.insert("Keyring-Reveal".into(), "none".into());
    });
    w.kv.state.put("old-limit", "y");
    let res = w
        .post(
            "/v/kv-test/secrets/old-limit/share",
            &[("principal", BLAIR), ("until", &in_days(7))],
        )
        .await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    assert!(writes(&w).is_empty());
    // Access policies: no Share button, and refused on the server.
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", false)];
    let (_, html) = w.page("/v/kv-test/secrets/db-password").await;
    assert!(!html.contains("db-password/share\""), "no Share button");
    assert!(html.contains("access policies"));
    let res = share_with(&w, BLAIR, "", &in_days(7)).await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    assert!(writes(&w).is_empty());
}

/// Azure Resource Manager refuses a change by someone who signed in without
/// MFA, and says what it wants. The next sign-in asks for just that, and
/// when that didn't do it nobody is sent round again.
#[tokio::test]
async fn azures_own_demand_for_mfa_leads_to_that_sign_in() {
    use support::fault::{Broken, Fault, MFA_WANTED};
    for status in [401, 403] {
        let World { w, .. } = world().await;
        *w.arm.state.fault.lock().unwrap() = Some(Fault::writes(Broken::WantsMfa(status)));
        let res = share_with(&w, BLAIR, "", &in_days(7)).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{status}");
        let html = body_text(res).await;
        assert!(html.contains("Not shared"), "{html}");
        assert!(html.contains("Nothing changed in Azure."), "{html}");
        assert!(html.contains(">Sign in again</a>"), "{html}");
        assert!(!html.contains("User Access Administrator"), "{html}");
        assert!(!html.contains(LEAK) && !html.contains("LEAKED"), "{html}");
        assert!(writes(&w).is_empty());
        let res = w.get("/auth/start?return_to=%2F").await;
        let to = support::location(&res);
        let to = url::Url::parse(&to).unwrap();
        let asks = |name: &str| {
            let found = to.query_pairs().find(|(k, _)| k == name);
            found.map(|(_, v)| v.into_owned())
        };
        assert_eq!(asks("claims").as_deref(), Some(MFA_WANTED));
        assert_eq!(asks("prompt").as_deref(), Some("login"));

        // Signed in with MFA for another service's sake: Entra has yet to hear
        // of this one's challenge.
        let id = w.cookie.split('=').nth(1).unwrap();
        let session = w.state.sessions.get(id).unwrap();
        session.set_mfa_asked();
        let html = body_text(share_with(&w, BLAIR, "", &in_days(7)).await).await;
        assert!(html.contains(">Sign in again</a>"), "{html}");

        // Signed in for this one, and Azure still isn't content.
        session.set_challenge_asked(Some(keyring::auth::session::challenge_tag(MFA_WANTED)));
        let res = share_with(&w, BLAIR, "", &in_days(7)).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{status}");
        let html = body_text(res).await;
        assert!(!html.contains(">Sign in again</a>"), "{html}");
        assert!(html.contains("RequestDisallowedByPolicy"), "{html}");
        assert!(html.contains("portal.azure.com"), "{html}");
    }
}

/// It is still a refusal, and the audit log has Azure's own code for it.
#[tokio::test]
async fn azures_demand_for_mfa_is_logged_as_denied() {
    use support::fault::{Broken, Fault};
    let ingest = support::ingestion::start().await;
    let identity = support::start_identity().await;
    let World { w, .. } = world_with(&crate::audit_sink::sink_settings(&ingest, &identity)).await;
    *w.arm.state.fault.lock().unwrap() = Some(Fault::writes(Broken::WantsMfa(403)));
    let res = share_with(&w, BLAIR, "", &in_days(7)).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    w.state.audit_sink.as_ref().unwrap().shutdown().await;
    let rows = ingest.state.rows();
    let row = rows.iter().find(|r| r["Action"] == "share.grant").unwrap();
    assert_eq!(row["Outcome"], "denied", "{row:#?}");
    assert_eq!(row["ReasonCode"], "RequestDisallowedByPolicy", "{row:#?}");
}

#[tokio::test]
async fn a_403_names_who_can_share_and_hides_azures_message() {
    let World { w, .. } = world().await;
    w.arm.state.share.lock().unwrap().pim_fail = Some((403, "AuthorizationFailed"));
    let res = share_with(&w, BLAIR, "", &in_days(7)).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let html = body_text(res).await;
    assert!(html.contains("What to ask for"));
    assert!(html.contains("User Access Administrator"));
    // Which can't ask PIM, so where there is PIM it is no help.
    assert!(html.contains("Key Vault Data Access Administrator is enough only where"));
    assert!(!html.contains(LEAK));
    // The plain path's 403 too.
    {
        let mut s = w.arm.state.share.lock().unwrap();
        s.pim_fail = Some((400, "AadPremiumLicenseRequired"));
        s.assign_fail = Some((403, "AuthorizationFailed"));
    }
    let res = share_with(&w, BLAIR, "", &in_days(7)).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(!body_text(res).await.contains(LEAK));
}

#[tokio::test]
async fn the_picker_escapes_limits_and_lists_only_five_fields() {
    let World { w, graph } = world().await;
    let res = w.get("/v/kv-test/share/people?q=bl").await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers().get("cache-control").unwrap(), "no-store");
    assert_eq!(
        res.headers().get("content-type").unwrap(),
        "application/json"
    );
    let body: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    let results = body["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    let mut keys: Vec<&str> = results[0]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, ["id", "mail", "name", "type", "upn"]);
    assert_eq!(results[0]["name"], "Blair Example");
    assert_eq!(body["coverage"]["people"]["status"], "complete");
    assert_eq!(body["coverage"]["groups"]["status"], "empty");
    // Security groups only.
    let res = w.get("/v/kv-test/share/people?q=pay").await;
    let body: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    let names: Vec<&str> = body["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["Payments team"]);
    // Quotes and backslashes are escaped inside the clause; nothing else
    // can add a clause or a parameter.
    let _ = w
        .get("/v/kv-test/share/people?q=a%22%20OR%20%22mail%3Ax%5C")
        .await;
    let q = graph.queries().last().unwrap().clone();
    assert!(
        q.contains(r#"$search="displayName:a\" OR \"mail:x\\""#),
        "{q}"
    );
    let res = w.get("/v/kv-test/share/people?q=a%26%24top%3D999").await;
    assert!(
        !body_text(res).await.contains("message"),
        "an & is searched for"
    );
    let q = graph.queries().last().unwrap().clone();
    assert!(q.contains("$top=10"), "{q}");
    assert!(!q.contains("$top=999&"), "{q}");
    // Ten is as many as are asked for, and not all that there are.
    for n in 0..12 {
        let id = format!("cccccccc-0000-4000-8000-0000000000{n:02}");
        graph.add(support::share::Person::user(
            &id,
            &format!("Sam {n:02}"),
            "sam@example.com",
        ));
    }
    let res = w.get("/v/kv-test/share/people?q=sam").await;
    let body: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    assert_eq!(body["results"].as_array().unwrap().len(), 10);
    assert_eq!(
        body["message"],
        "The first 10 are listed. If they aren't among them, type more of the name."
    );
    assert!(body["problem"].is_null());
    // The same when groups can't be searched, and there is no more to find
    // with fewer than that.
    *graph.state.groups_fail.lock().unwrap() = Some((403, "Authorization_RequestDenied"));
    for (q, more) in [("sam", true), ("blair", false)] {
        let res = w.get(&format!("/v/kv-test/share/people?q={q}")).await;
        let body: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
        assert_eq!(body["coverage"]["groups"]["status"], "unread");
        assert_eq!(
            body["coverage"]["people"]["status"],
            if more { "cut_off" } else { "complete" }
        );
        let said = body["message"].as_str().unwrap();
        assert!(said.starts_with("Groups can't be searched"), "{said}");
        let first = "The first 10 people are listed. If yours isn't among them, type more";
        assert_eq!(said.contains(first), more, "{said}");
        assert_eq!(said.ends_with("People are listed."), !more, "{said}");
    }
    *graph.state.groups_fail.lock().unwrap() = None;
    // Ten groups are as many as ten people.
    for n in 0..10 {
        let id = format!("eeeeeeee-0000-4000-8000-0000000000{n:02}");
        graph.add(support::share::Person::group(
            &id,
            &format!("Ops {n}"),
            true,
        ));
    }
    let res = w.get("/v/kv-test/share/people?q=ops").await;
    let body: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    let said = body["message"].as_str().unwrap_or_default();
    assert!(said.starts_with("The first 10 are listed."), "{body}");
    assert_eq!(body["coverage"]["groups"]["status"], "cut_off");
    assert_eq!(body["coverage"]["people"]["status"], "empty");
    // Too short or too long: no call to Graph.
    let before = graph.queries().len();
    for q in ["a", &"x".repeat(65)] {
        let res = w.get(&format!("/v/kv-test/share/people?q={q}")).await;
        let body: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
        assert!(body["results"].as_array().unwrap().is_empty());
        assert_eq!(body["coverage"]["people"]["status"], "not_searched");
    }
    assert_eq!(graph.queries().len(), before);
}

#[tokio::test]
async fn the_picker_says_when_consent_is_missing_and_the_form_still_works() {
    let World { w, graph } = world().await;
    *graph.state.groups_fail.lock().unwrap() = Some((403, "Authorization_RequestDenied"));
    let res = w.get("/v/kv-test/share/people?q=bl").await;
    let body: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    assert_eq!(
        body["results"].as_array().unwrap().len(),
        1,
        "people still listed"
    );
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("GroupMember.Read.All")
    );
    *graph.state.fail.lock().unwrap() = Some((403, "Authorization_RequestDenied"));
    let res = w.get("/v/kv-test/share/people?q=bl").await;
    let text = body_text(res).await;
    assert!(text.contains("User.ReadBasic.All"));
    let body: serde_json::Value = serde_json::from_str(&text).unwrap();
    for source in ["people", "groups"] {
        assert_eq!(body["coverage"][source]["status"], "unread");
        assert_eq!(body["coverage"][source]["problem"], "consent");
    }
    assert!(!text.contains(LEAK));
}

#[tokio::test]
async fn the_picker_is_rate_limited_and_needs_a_session() {
    let World { w, .. } = world().await;
    let mut last = StatusCode::OK;
    for _ in 0..40 {
        last = w.get("/v/kv-test/share/people?q=bl").await.status();
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    use tower::ServiceExt;
    let res = w
        .app
        .clone()
        .oneshot(
            axum::http::Request::get("/v/kv-test/share/people?q=bl")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        res.status().is_redirection() || res.status() == StatusCode::UNAUTHORIZED,
        "{}",
        res.status()
    );
}

#[tokio::test]
async fn forged_and_cross_site_posts_change_nothing() {
    let World { w, .. } = world().await;
    use tower::ServiceExt;
    let post = |csrf: String, origin: Option<&'static str>, path: &'static str| {
        let w = &w;
        async move {
            let body = format!(
                "csrf={csrf}&principal={BLAIR}&until={}&confirm_name=db-password",
                in_days(7)
            );
            let mut req = axum::http::Request::post(path)
                .header("cookie", &w.cookie)
                .header("content-type", "application/x-www-form-urlencoded");
            if let Some(o) = origin {
                req = req.header("origin", o);
            }
            w.app
                .clone()
                .oneshot(req.body(axum::body::Body::from(body)).unwrap())
                .await
                .unwrap()
                .status()
        }
    };
    for path in [FORM, "/v/kv-test/secrets/db-password/share/revoke"] {
        assert_eq!(
            post("forged".into(), Some("http://localhost:3000"), path).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            post(w.csrf.clone(), Some("https://evil.example"), path).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            post(w.csrf.clone(), None, path).await,
            StatusCode::FORBIDDEN
        );
    }
    assert!(writes(&w).is_empty());
}

#[tokio::test]
async fn the_reason_gate_and_step_up_apply_as_for_reveal() {
    let World { w, .. } = world_with(&[("KEYRING_REQUIRE_REASON", "reveal".into())]).await;
    let res = share_with(&w, BLAIR, "", &in_days(7)).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(
        body_text(res)
            .await
            .contains("Why are you sharing this secret?")
    );
    assert!(writes(&w).is_empty());
    let res = w
        .post(
            FORM,
            &[
                ("principal", BLAIR),
                ("until", &in_days(7)),
                ("reason", "Handing over INC-42"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);

    let World { w, .. } = world_with(&[("KEYRING_STEP_UP_MAX_AGE", "15".into())]).await;
    let res = share_with(&w, BLAIR, "", &in_days(7)).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(body_text(res).await.contains("Confirm it"));
    let (status, html) = w.page(FORM).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "before the form is filled in"
    );
    assert!(html.contains("Confirm it"), "{html}");
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/share/revoke",
            &[("principal", BLAIR), ("confirm_name", "db-password")],
        )
        .await;
    assert_eq!(
        res.status(),
        StatusCode::FORBIDDEN,
        "revoke asks for step-up too"
    );
    assert!(writes(&w).is_empty());
    // As a share does, it asks before the name is typed, and comes back to
    // the same share.
    let form = format!("/v/kv-test/secrets/db-password/share/revoke?principal={BLAIR}");
    let (status, html) = w.page(&form).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let back = format!("return_to={}", keyring::auth::return_to::encode(&form));
    assert!(html.contains(&back), "{back}: {html}");
    let posted = [("principal", BLAIR), ("confirm_name", "db-password")];
    let to = "/v/kv-test/secrets/db-password/share/revoke";
    let html = body_text(w.post(to, &posted).await).await;
    assert!(html.contains(&back), "{html}");
    // Only a plain ID goes into that address.
    let odd = [
        ("principal", "x&return_to=/evil"),
        ("confirm_name", "db-password"),
    ];
    let html = body_text(w.post(to, &odd).await).await;
    assert!(!html.contains("evil"), "{html}");
}

/// Share is as the buttons beside it: there, and off with the reason, for
/// somebody whose roles don't let them give one.
#[tokio::test]
async fn share_is_off_for_somebody_who_cant_give_roles() {
    let World { w, .. } = world().await;
    let link = "href=\"/v/kv-test/secrets/db-password/share\">Share</a>";
    let off = "disabled aria-describedby=\"share-needs\">Share</button>";
    // What they may do couldn't be read, so Azure is left to say.
    for (read, may, on) in [
        (false, false, true),
        (true, false, false),
        (true, true, true),
    ] {
        {
            let mut m = w.arm.state.authz.lock().unwrap();
            let officer = support::role_data_actions("Key Vault Secrets Officer");
            m.permissions = read.then(|| vec![officer]);
            m.may_assign = may;
        }
        let id = w.cookie.split('=').nth(1).unwrap();
        w.state.sessions.get(id).unwrap().forget_list("kv-test");
        // My access asks Azure anew.
        w.page("/v/kv-test/my-access").await;
        let (_, html) = w.page("/v/kv-test/secrets/db-password").await;
        assert_eq!(html.contains(link), on, "{read} {may}: {html}");
        assert_eq!(html.contains(off), !on, "{read} {may}: {html}");
    }
}

/// A form that is shown again after a mistake is at its own address, so a
/// sign-in in between leads back to the same share.
#[tokio::test]
async fn a_revoke_form_keeps_which_share_it_is_for() {
    let World { w, .. } = world().await;
    assert_eq!(
        share_with(&w, BLAIR, "", &in_days(7)).await.status(),
        StatusCode::SEE_OTHER
    );
    let (_, html) = w.page("/v/kv-test/secrets/db-password").await;
    let link = html.split("/share/revoke?").nth(1).expect("a Revoke link");
    let link = link.split('"').next().unwrap();
    let url = format!("/v/kv-test/secrets/db-password/share/revoke?{link}");
    let (_, html) = w.page(&url).await;
    let action = format!("action=\"{url}\"");
    assert!(html.contains(&action), "{action}: {html}");
    let which = if link.starts_with("assignment") {
        "assignment"
    } else {
        "principal"
    };
    let id = link.split('=').nth(1).unwrap();
    let wrong = [(which, id), ("confirm_name", "not-it")];
    let res = w.post(&url, &wrong).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(html.contains(&action), "{action}: {html}");
    // So does the page that asks for a reason in between.
    let World { w, .. } = world_with(&[("KEYRING_REQUIRE_REASON", "all".into())]).await;
    let html = body_text(w.post(&url, &wrong).await).await;
    assert!(html.contains("name=\"reason\""), "{html}");
    assert!(html.contains(&action), "{action}: {html}");
}

#[tokio::test]
async fn my_shares_lists_both_sides() {
    let World { w, .. } = world().await;
    w.kv.state.put("api-key", "x");
    w.arm.state.share.lock().unwrap().pim_fail = Some((400, "AadPremiumLicenseRequired"));
    assert_eq!(
        share_with(&w, BLAIR, "", &in_days(5)).await.status(),
        StatusCode::SEE_OTHER
    );
    // Shared with me, by Blair, on another secret.
    w.arm
        .state
        .share
        .lock()
        .unwrap()
        .assignments
        .push(support::share::Assigned {
            name: "dddddddd-0000-0000-0000-000000000009".into(),
            scope: format!("{VAULT_ID}/secrets/api-key"),
            role: SECRETS_USER.into(),
            principal_id: USER_OID.into(),
            principal_type: "User".into(),
            description: Some(format!("Shared by Keyring by {BLAIR} until {}", dmy(2))),
        });
    let (status, html) = w.page("/v/kv-test/my-access/shares").await;
    assert_eq!(status, StatusCode::OK);
    let mine = &html[html.find("Shared with me").unwrap()..html.find("Shared by me").unwrap()];
    assert!(
        mine.contains("api-key") && mine.contains("Blair Example") && mine.contains(&shown(2)),
        "{mine}"
    );
    let made = &html[html.find("Shared by me").unwrap()..];
    assert!(
        made.contains("db-password") && made.contains("Blair Example") && made.contains(&shown(5)),
        "{made}"
    );
    let (_, my) = w.page("/v/kv-test/my-access").await;
    assert!(my.contains("/v/kv-test/my-access/shares"));
}

#[tokio::test]
async fn emails_go_to_graph_mail_and_carry_no_value_reason_or_azure_text() {
    let acs = support::acs::start().await;
    let identity = support::start_identity().await;
    let World { w, graph } = world_with(&[
        (
            "KEYRING_MANAGED_IDENTITY_CLIENT_ID",
            support::IDENTITY_CLIENT_ID.into(),
        ),
        ("IDENTITY_ENDPOINT", identity.endpoint()),
        ("IDENTITY_HEADER", support::IDENTITY_HEADER.into()),
        (
            "KEYRING_NOTIFY_ACS_ENDPOINT",
            "https://keyring-mail.australia.communication.azure.com".into(),
        ),
        (
            "KEYRING_NOTIFY_SENDER",
            "DoNotReply@mail.example.com".into(),
        ),
        ("KEYRING_NOTIFY_TYPES", "shares".into()),
        ("KEYRING_TEST_NOTIFY_ACS_URL", acs.url()),
        ("KEYRING_REQUIRE_REASON", "reveal".into()),
    ])
    .await;
    // A hostile display name for the sharer.
    graph.state.people.lock().unwrap()[0].name =
        "Alex <a href=\"https://evil.example\">x</a>".into();
    let res = w
        .post(
            FORM,
            &[
                ("principal", BLAIR),
                ("until", &in_days(7)),
                ("reason", "Reason-Text-Never-Mailed"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    for _ in 0..100 {
        if acs.state.attempts().len() >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let attempts = acs.state.attempts();
    assert_eq!(attempts.len(), 2, "recipient and receipt");
    let to: Vec<String> = attempts
        .iter()
        .map(|a| {
            a.body["recipients"]["to"][0]["address"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert!(to.contains(&"blair@example.com".to_owned()));
    assert!(to.contains(&"alex@example.com".to_owned()));
    let all = acs.state.all_bodies();
    for bad in [
        VALUE,
        "Reason-Text-Never-Mailed",
        LEAK,
        "<a href=\\\"https://evil.example",
    ] {
        assert!(!all.contains(bad), "{bad}");
    }
    assert!(all.contains("db-password") && all.contains(&shown(7)));
    let receipt = attempts
        .iter()
        .find(|a| a.body["recipients"]["to"][0]["address"] == "alex@example.com")
        .and_then(|a| a.body["content"]["plainText"].as_str())
        .unwrap();
    assert!(receipt.contains("Blair Example"), "{receipt}");
    assert!(all.contains("http://localhost:3000/v/kv-test/secrets/db-password"));
    assert!(acs.state.violations().is_empty());
    // A group gets no email.
    let before = acs.state.attempts().len();
    let res = w
        .post(
            FORM,
            &[
                ("principal", TEAM),
                ("until", &in_days(7)),
                ("reason", "Team handover"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let after: Vec<String> = acs.state.attempts()[before..]
        .iter()
        .map(|a| {
            a.body["recipients"]["to"][0]["address"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(after, ["alex@example.com"], "only the receipt");
}

/// Azure lists a PIM assignment among the role assignments too, without its
/// end date. The date comes from PIM's own list.
#[tokio::test]
async fn a_pim_share_with_me_shows_its_end_date() {
    let World { w, .. } = world().await;
    w.kv.state.put("api-key", "x");
    let scope = format!("{VAULT_ID}/secrets/api-key");
    w.arm
        .state
        .share
        .lock()
        .unwrap()
        .assignments
        .push(support::share::Assigned {
            name: "dddddddd-0000-0000-0000-000000000009".into(),
            scope: scope.clone(),
            role: SECRETS_USER.into(),
            principal_id: USER_OID.into(),
            principal_type: "User".into(),
            description: None,
        });
    let end = support::rfc3339_utc(support::now_unix() + 5 * 86_400);
    w.arm.state.authz.lock().unwrap().pim.active =
        vec![(scope, SECRETS_USER.into(), "Assigned".into(), Some(end))];
    let (_, html) = w.page("/v/kv-test/my-access/shares").await;
    let mine = &html[html.find("Shared with me").unwrap()..html.find("Shared by me").unwrap()];
    assert!(
        mine.contains("api-key") && mine.contains(&shown(5)),
        "{mine}"
    );
    assert!(!mine.contains("No end date"), "{mine}");
}

/// Azure doesn't end a plain share, so one past its date is still access and
/// is marked. A PIM one is over by then. Other roles aren't shares.
#[tokio::test]
async fn a_share_with_me_past_its_date_is_overdue_unless_azure_ends_it() {
    let World { w, .. } = world().await;
    let give = |n: u32, secret: &str, role: &str, days: i64| support::share::Assigned {
        name: format!("dddddddd-0000-0000-0000-00000000000{n}"),
        scope: format!("{VAULT_ID}/secrets/{secret}"),
        role: role.into(),
        principal_id: USER_OID.into(),
        principal_type: "User".into(),
        description: Some(format!("Shared by Keyring by {BLAIR} until {}", dmy(days))),
    };
    w.arm.state.share.lock().unwrap().assignments = vec![
        give(1, "late", SECRETS_USER, -3),
        give(2, "today", SECRETS_USER, 0),
        give(3, "read-only", support::READER_ROLE, 5),
    ];
    let (_, html) = w.page("/v/kv-test/my-access/shares").await;
    let mine = &html[html.find("Shared with me").unwrap()..html.find("Shared by me").unwrap()];
    let row = |secret: &str| {
        let at = mine.find(&format!(">{secret}</a>")).expect(secret);
        &mine[at..at + mine[at..].find("</tr>").unwrap()]
    };
    assert!(row("late").contains(&shown(-3)) && row("late").contains("Overdue"));
    assert!(row("today").contains(&shown(0)) && !row("today").contains("Overdue"));
    assert!(!mine.contains("read-only"), "{mine}");
}

/// A share lasts to the end of its last day, so on that day it's listed.
#[tokio::test]
async fn a_pim_share_is_listed_until_its_last_day_is_over() {
    let World { w, .. } = world().await;
    assert_eq!(
        share_with(&w, BLAIR, "", &in_days(5)).await.status(),
        StatusCode::SEE_OTHER
    );
    w.arm.state.share.lock().unwrap().assignments.clear();
    for (day, listed) in [(0, true), (-1, false)] {
        let date = keyring::dates::format_dmy(
            keyring::dates::parse_iso_date(&in_days(day)).expect("a date"),
        );
        w.arm.state.share.lock().unwrap().requests[0].body["properties"]["justification"] =
            format!("Shared by Keyring by {USER_OID} until {date}").into();
        let (_, html) = w.page("/v/kv-test/my-access/shares").await;
        let mine = &html[html.find("Shared by me").unwrap()..];
        assert_eq!(mine.contains("Blair Example"), listed, "{day}: {mine}");
    }
}

/// Azure can take a while to list the assignment PIM makes. Until then the
/// share comes from PIM's own list: by name, once, and beside whatever else
/// the person or anyone else has on the secret.
#[tokio::test]
async fn a_pim_share_azure_hasnt_set_up_yet_is_on_the_secrets_page() {
    let World { w, .. } = world().await;
    assert_eq!(
        share_with(&w, BLAIR, "", &in_days(5)).await.status(),
        StatusCode::SEE_OTHER
    );
    let set_up = std::mem::take(&mut w.arm.state.share.lock().unwrap().assignments);
    let direct = |n: u32, who: &str, role: &str| support::share::Assigned {
        name: format!("dddddddd-0000-0000-0000-00000000000{n}"),
        scope: SECRET_SCOPE.into(),
        role: role.into(),
        principal_id: who.into(),
        principal_type: "User".into(),
        description: None,
    };
    let reader = || direct(1, BLAIR, support::READER_ROLE);
    let guest = || direct(2, GUEST, SECRETS_USER);
    for (what, listed) in [
        ("nothing else", vec![]),
        ("someone else's role", vec![guest()]),
        ("another role of their own", vec![reader()]),
        ("both", vec![guest(), reader()]),
        ("the share itself", set_up),
    ] {
        w.arm.state.share.lock().unwrap().assignments = listed;
        let (_, html) = w.page("/v/kv-test/secrets/db-password").await;
        let revoke = format!("/share/revoke?principal={BLAIR}");
        assert_eq!(html.matches(&revoke).count(), 1, "{what}: {html}");
        let at = html.find(&revoke).unwrap();
        let row = &html[html[..at].rfind("<tr").unwrap()..at];
        assert!(row.contains("Blair Example"), "{what}: {row}");
        assert!(row.contains(&shown(5)), "{what}: {row}");
    }
}

/// Not set up by Azure yet, and listed to the end of its last day.
#[tokio::test]
async fn a_pim_share_is_on_the_secrets_page_on_its_last_day() {
    let World { w, .. } = world().await;
    share_with(&w, BLAIR, "", &in_days(5)).await;
    w.arm.state.share.lock().unwrap().assignments.clear();
    for (day, listed) in [(0, true), (-1, false)] {
        w.arm.state.share.lock().unwrap().requests[0].body["properties"]["justification"] =
            format!("Shared by Keyring by {USER_OID} until {}", dmy(day)).into();
        let (_, html) = w.page("/v/kv-test/secrets/db-password").await;
        assert_eq!(html.contains("Blair Example"), listed, "{day}: {html}");
    }
}

/// Anyone who can assign roles can write Keyring's words on an assignment.
/// Azure's own record of who made it decides.
#[tokio::test]
async fn a_share_with_someone_elses_name_on_it_isnt_theirs() {
    let World { w, .. } = world().await;
    let name = "dddddddd-0000-0000-0000-000000000001";
    w.arm.state.share.lock().unwrap().assignments = vec![support::share::Assigned {
        name: name.into(),
        scope: SECRET_SCOPE.into(),
        role: SECRETS_USER.into(),
        principal_id: BLAIR.into(),
        principal_type: "User".into(),
        description: Some(format!("Shared by Keyring by {USER_OID} until {}", dmy(5))),
    }];
    let page = "/v/kv-test/secrets/db-password";
    let mine = "/v/kv-test/my-access/shares";
    let revoke = format!("{page}/share/revoke?assignment={name}");
    assert!(w.page(page).await.1.contains("By Alex Example"));
    assert!(w.page(mine).await.1.contains("Blair Example"));
    assert_eq!(w.page(&revoke).await.0, StatusCode::OK);

    w.arm
        .state
        .share
        .lock()
        .unwrap()
        .made_by
        .insert(name.into(), GUEST.into());
    let (_, html) = w.page(page).await;
    assert!(html.contains("Not through Keyring"), "{html}");
    assert!(!html.contains("By Alex Example"), "{html}");
    assert!(!w.page(mine).await.1.contains("Blair Example"));
    assert_eq!(w.page(&revoke).await.0, StatusCode::NOT_FOUND);
}

/// Graph names 15 at a time. Everyone is still named.
#[tokio::test]
async fn everyone_ive_shared_with_is_named() {
    let World { w, graph } = world().await;
    let who = |n: usize| format!("aaaaaaaa-0000-0000-0000-0000000001{n:02}");
    for n in 0..40 {
        graph.add(Person::user(
            &who(n),
            &format!("Person {n:02}"),
            &format!("person{n}@example.com"),
        ));
    }
    w.arm.state.share.lock().unwrap().assignments = (0..40)
        .map(|n| support::share::Assigned {
            name: format!("dddddddd-0000-0000-0000-0000000000{n:02}"),
            scope: format!("{VAULT_ID}/secrets/shared-{n}"),
            role: SECRETS_USER.into(),
            principal_id: who(n),
            principal_type: "User".into(),
            description: Some(format!("Shared by Keyring by {USER_OID} until {}", dmy(9))),
        })
        .collect();
    // Names of groups need a consent of their own, which many never give.
    *graph.state.groups_fail.lock().unwrap() = Some((403, "Authorization_RequestDenied"));
    let (_, html) = w.page("/v/kv-test/my-access/shares").await;
    for n in 0..40 {
        assert!(html.contains(&format!("Person {n:02}")), "{n}: {html}");
        assert!(!html.contains(&who(n)), "{n}: {html}");
    }
}

/// Someone took the share back in the Azure portal, not through Keyring.
#[tokio::test]
async fn a_pim_share_removed_in_the_portal_is_no_longer_listed() {
    let World { w, .. } = world().await;
    assert_eq!(
        share_with(&w, BLAIR, "", &in_days(5)).await.status(),
        StatusCode::SEE_OTHER
    );
    let shares = "/v/kv-test/my-access/shares";
    let by_me = |html: String| html[html.find("Shared by me").unwrap()..].to_owned();
    assert!(by_me(w.page(shares).await.1).contains("Blair Example"));
    {
        let mut s = w.arm.state.share.lock().unwrap();
        let mut removal = s.requests[0].clone();
        removal.body["properties"]["requestType"] = "AdminRemove".into();
        removal.body["properties"]["justification"] = "Left the team".into();
        s.requests.push(removal);
        s.assignments.clear();
    }
    let made = by_me(w.page(shares).await.1);
    assert!(!made.contains("Blair Example"), "{made}");
}

/// Azure refusing a revoke leaves the access in place, so the page never
/// says "Not shared". No clear answer means it may have gone.
#[tokio::test]
async fn a_revoke_that_fails_says_what_is_left() {
    let World { w, .. } = world().await;
    w.arm.state.share.lock().unwrap().pim_fail = Some((400, "AadPremiumLicenseRequired"));
    assert_eq!(
        share_with(&w, BLAIR, "", &in_days(5)).await.status(),
        StatusCode::SEE_OTHER
    );
    let name = w.arm.state.share.lock().unwrap().assignments[0]
        .name
        .clone();
    let path = "/v/kv-test/secrets/db-password/share/revoke";
    let fields = [
        ("assignment", name.as_str()),
        ("confirm_name", "db-password"),
    ];
    for (status, code, want, heading) in [
        (403, "AuthorizationFailed", 403, "<h1>Not revoked</h1>"),
        (
            409,
            "RoleAssignmentUpdateNotPermitted",
            502,
            "<h1>Not revoked</h1>",
        ),
        (
            500,
            "InternalServerError",
            502,
            "<h1>Keyring can&#39;t tell if that worked</h1>",
        ),
    ] {
        w.arm.state.share.lock().unwrap().delete_fail = Some((status, code));
        let res = w.post(path, &fields).await;
        assert_eq!(res.status().as_u16(), want, "{status}");
        let html = body_text(res).await;
        assert!(html.contains(heading), "{status}: {html}");
        assert!(!html.contains("Not shared") && !html.contains("Already shared"));
        assert_eq!(
            html.contains("Nothing changed in Azure"),
            status != 500,
            "{status}: {html}"
        );
    }
}

/// A share made by mistake is taken back at once, which PIM doesn't allow in
/// its first five minutes. They need to know it is still there.
#[tokio::test]
async fn revoking_a_share_too_soon_says_they_can_still_read_it() {
    let World { w, .. } = world().await;
    assert_eq!(
        share_with(&w, BLAIR, "", &in_days(5)).await.status(),
        StatusCode::SEE_OTHER
    );
    w.arm.state.share.lock().unwrap().pim_fail = Some((400, "ActiveDurationTooShort"));
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/share/revoke",
            &[("principal", BLAIR), ("confirm_name", "db-password")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let html = body_text(res).await;
    assert!(html.contains("Not revoked yet"), "{html}");
    assert!(
        html.contains("the person can still read this secret"),
        "{html}"
    );
    assert!(html.contains("disable the secret"), "{html}");

    // Nobody has access yet, whichever way PIM says so.
    for answer in [
        (400, "PendingRoleAssignmentRequest"),
        (409, "RoleAssignmentRequestExists"),
    ] {
        w.arm.state.share.lock().unwrap().pim_fail = Some(answer);
        let res = share_with(&w, TEAM, "", &in_days(5)).await;
        assert_eq!(res.status(), StatusCode::CONFLICT);
        let html = body_text(res).await;
        assert!(html.contains("Already asked for"), "{html}");
        assert!(!html.contains("already have"), "{html}");
    }
}

/// PIM takes a request and answers with a word. Done, waiting for someone,
/// and refused are three different things on the page and in the audit log,
/// and a word Keyring doesn't know is none of them.
#[tokio::test]
async fn what_pim_answers_is_what_is_said_and_logged() {
    let unclear = "Keyring can&#39;t tell if that worked";
    let unknown = keyring::audit::OUTCOME_UNKNOWN;
    for (answer, shared, revoked, outcome, code) in [
        (
            "Provisioned",
            "Shared db-password with",
            "Revoked the share of db-password",
            "success",
            "",
        ),
        (
            "PendingApproval",
            "Asked to share db-password with",
            "so the person still has access",
            "success",
            "PendingApproval",
        ),
        (
            "Denied",
            "<h1>Not shared</h1>",
            "<h1>Not revoked</h1>",
            "failed",
            "pim_refused",
        ),
        ("SomethingNew", unclear, unclear, "failed", unknown),
        ("", unclear, unclear, "failed", unknown),
    ] {
        let ingest = support::ingestion::start().await;
        let identity = support::start_identity().await;
        let sink = crate::audit_sink::sink_settings(&ingest, &identity);
        let World { mut w, .. } = world_with(&sink).await;
        let signed_in = w.cookie.clone();
        for (action, says) in [("share.grant", shared), ("share.revoke", revoked)] {
            let revoke = action == "share.revoke";
            w.cookie.clone_from(&signed_in);
            if revoke {
                // One to revoke.
                w.arm.state.share.lock().unwrap().pim_status = None;
                share_with(&w, BLAIR, "", &in_days(5)).await;
            }
            // The share above, and the one made for the revoke.
            let skip = if revoke { 2 } else { 0 };
            crate::audit_truth::events(&w, &ingest, 0, skip).await;
            w.arm.state.share.lock().unwrap().pim_status = Some(answer);
            let res = if revoke {
                w.post(
                    "/v/kv-test/secrets/db-password/share/revoke",
                    &[("principal", BLAIR), ("confirm_name", "db-password")],
                )
                .await
            } else {
                share_with(&w, BLAIR, "", &in_days(5)).await
            };
            let html = if let Some(flash) = support::flash_cookie(&res) {
                assert_eq!(location(&res), "/v/kv-test/secrets/db-password");
                w.cookie = format!("{signed_in}; {flash}");
                w.page("/v/kv-test/secrets/db-password").await.1
            } else {
                body_text(res).await
            };
            assert!(html.contains(says), "{action} {answer:?}: {html}");
            let rows = crate::audit_truth::events(&w, &ingest, skip, 1).await;
            assert_eq!(rows.len(), 1, "{action} {answer:?}");
            assert_eq!(rows[0]["Action"], action);
            assert_eq!(rows[0]["Outcome"], outcome, "{action} {answer:?}");
            let got = rows[0]["ReasonCode"].as_str().unwrap_or_default();
            assert_eq!(got, code, "{action} {answer:?}");
            assert_eq!(rows[0]["SharePrincipalId"], BLAIR);
        }
    }
}

/// Keyring's own time limit can end a share or a revoke that Azure is still
/// working on. It may have been made: a guest may be reading the secret. The
/// event says so, or no alert would ever count it.
#[tokio::test]
async fn a_share_cut_off_by_the_time_limit_is_in_doubt() {
    use support::fault::{Broken, Fault};
    let ingest = support::ingestion::start().await;
    let identity = support::start_identity().await;
    let sink = crate::audit_sink::sink_settings(&ingest, &identity);
    let World { mut w, .. } = world_with(&sink).await;
    share_with(&w, BLAIR, "", &in_days(5)).await;
    w.state.request_limit = std::time::Duration::from_millis(1500);
    w.app = keyring::app(w.state.clone());
    *w.arm.state.fault.lock().unwrap() = Some(Fault::writes(Broken::Hang));
    let revoke = [("principal", BLAIR), ("confirm_name", "db-password")];
    let path = "/v/kv-test/secrets/db-password/share/revoke";
    for (n, res) in [
        share_with(&w, GUEST, "", &in_days(5)).await,
        w.post(path, &revoke).await,
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(res.status(), StatusCode::GATEWAY_TIMEOUT);
        let html = body_text(res).await;
        assert!(html.contains("may or may not have been made"), "{html}");
        let rows = crate::audit_truth::events(&w, &ingest, 1 + n, 1).await;
        assert_eq!(rows[0]["ReasonCode"], keyring::audit::OUTCOME_UNKNOWN);
    }
}

/// Once Azure has made the share, nothing that follows undoes it.
#[tokio::test]
async fn a_share_that_was_made_is_logged_as_made_however_slow_the_rest() {
    let ingest = support::ingestion::start().await;
    let identity = support::start_identity().await;
    let acs = support::acs::start().await;
    let mut env = crate::audit_sink::sink_settings(&ingest, &identity).to_vec();
    env.extend([
        (
            "KEYRING_NOTIFY_ACS_ENDPOINT",
            "https://keyring-mail.australia.communication.azure.com".into(),
        ),
        (
            "KEYRING_NOTIFY_SENDER",
            "DoNotReply@mail.example.com".into(),
        ),
        ("KEYRING_NOTIFY_TYPES", "shares".into()),
        ("KEYRING_TEST_NOTIFY_ACS_URL", acs.url()),
    ]);
    let World { mut w, graph } = world_with(&env).await;
    w.state.request_limit = std::time::Duration::from_millis(1500);
    w.app = keyring::app(w.state.clone());
    // Time for the look-up of who it is for, and the share, but not for the
    // sharer's own address after it.
    *graph.state.by_id_delay.lock().unwrap() = std::time::Duration::from_millis(900);
    let res = share_with(&w, BLAIR, "", &in_days(5)).await;
    assert_eq!(res.status(), StatusCode::GATEWAY_TIMEOUT);
    let html = body_text(res).await;
    assert!(html.contains("The change was made"), "{html}");
    assert!(!html.contains("Try again"), "{html}");
    let rows = crate::audit_truth::events(&w, &ingest, 0, 1).await;
    assert_eq!(rows[0]["Outcome"], "success", "{}", rows[0]);
}

/// PIM's list failing is said, since a share made through it then looks
/// like someone else's. A tenant without PIM has none to miss.
#[tokio::test]
async fn shares_through_pim_that_cannot_be_read_are_said() {
    let World { w, .. } = world().await;
    assert_eq!(
        share_with(&w, BLAIR, "", &in_days(5)).await.status(),
        StatusCode::SEE_OTHER
    );
    let warning = "couldn&#39;t read the shares made through PIM";
    let item = "/v/kv-test/secrets/db-password";
    let (_, html) = w.page(item).await;
    assert!(!html.contains(warning), "{html}");
    for (status, code, said) in [
        (403, "AuthorizationFailed", true),
        (400, "AadPremiumLicenseRequired", false),
    ] {
        w.arm.state.share.lock().unwrap().list_fail = Some((status, code));
        let (_, html) = w.page(item).await;
        assert_eq!(html.contains(warning), said, "{code}: {html}");
    }
}

/// A share lets them read every version, so a limit on an older one stops it.
/// The page doesn't offer what would always be refused, and says why.
#[tokio::test]
async fn a_limit_on_an_older_version_is_named() {
    let t = world().await;
    let kv = &t.w.kv.state;
    kv.put_with("db-password", "limited", |v| {
        v.tags.insert("keyring-reveal".into(), "none".into());
    });
    let old = kv.current("db-password").unwrap().version;
    let page = "/v/kv-test/secrets/db-password";
    let (_, html) = t.w.page(page).await;
    assert!(!html.contains("/db-password/share\">Share<"), "{html}");
    kv.put("db-password", "open again");
    let (_, html) = t.w.page(page).await;
    let html = html.replace("&#39;", "'");
    assert!(!html.contains("/db-password/share\">Share<"), "{html}");
    let why = "an older version still has a reveal limit";
    assert!(html.contains(why), "{html}");
    let (status, html) = t.w.page(FORM).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(html.contains(why), "{html}");
    assert!(!html.contains("has the keyring-reveal tag, so"), "{html}");

    // Nor is the old version's own value, while the others' are.
    let (_, html) = t.w.page(&format!("{page}/versions")).await;
    let row = |version: &str| {
        let from = html.find(&format!("version-id\">{version}<")).unwrap();
        let rest = &html[from..];
        rest[..rest.find("</tr>").unwrap()].to_owned()
    };
    assert!(!row(&old).contains("Show value"), "{}", row(&old));
    assert!(row(&old).contains("Its reveal limit was No reveal"));
    let now = kv.current("db-password").unwrap().version;
    assert!(row(&now).contains("Show value"), "{}", row(&now));
}

/// Azure throttling the vault lookup isn't a missing role.
#[tokio::test]
async fn my_shares_tells_a_failed_lookup_from_a_vault_not_listed() {
    let t = world().await;
    *t.w.arm.state.fail.lock().unwrap() = Some((429, "TooManyRequests"));
    let (status, html) = t.w.page("/v/kv-test/my-access/shares").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{html}");
    assert!(!html.contains("list this vault for you"), "{html}");
}

/// Shares and revokes at random, through PIM and without it, over three
/// secrets and three people. After each, every secret's page lists exactly
/// who it is shared with and until when, and My shares lists them all.
#[tokio::test]
async fn shares_come_and_go_and_both_pages_say_so() {
    use crate::bug_history_props::Rng;
    use std::collections::{BTreeMap, BTreeSet};
    const SECRETS: [&str; 3] = ["db-password", "api-key", "third"];
    const PEOPLE: [(&str, &str); 3] = [
        (BLAIR, "Blair Example"),
        (GUEST, "Gale Guest"),
        (TEAM, "Payments team"),
    ];
    let World { w, .. } = world().await;
    for s in &SECRETS[1..] {
        w.kv.state.put(s, "x");
    }
    let mut r = Rng::from_env(0x5eed_0030);
    // Who has what, until when, and whether Azure ends it.
    let mut model: BTreeMap<(&str, &str), (String, bool)> = BTreeMap::new();
    let mut did = [0; 3];
    for step in 0..60 {
        let secret = *r.pick(&SECRETS);
        let (id, name) = *r.pick(&PEOPLE);
        let form = format!("/v/kv-test/secrets/{secret}/share");
        let has = model.contains_key(&(secret, name));
        let said = format!("step {step}: {secret} and {name}, {has}");
        if r.usize(3) > 0 || !has {
            let days = 1 + r.usize(29) as i64;
            // Together, in case midnight comes between them.
            let (until, shown_until) = (in_days(days), shown(days));
            let pim = r.usize(2) == 0;
            if !pim {
                let code = Some((400, "AadPremiumLicenseRequired"));
                w.arm.state.share.lock().unwrap().pim_fail = code;
            }
            let fields = [("principal", id), ("who", ""), ("until", &*until)];
            let res = w.post(&form, &fields).await;
            let status = res.status();
            let html = body_text(res).await;
            assert_eq!(
                status == StatusCode::SEE_OTHER,
                !has,
                "{said}: {status} {html}"
            );
            if has {
                assert!(html.contains("already have"), "{said}: {html}");
                did[2] += 1;
            } else {
                model.insert((secret, name), (shown_until, pim));
                did[0] += 1;
            }
            w.arm.state.share.lock().unwrap().pim_fail = None;
        } else {
            let (_, html) = w.page(&format!("/v/kv-test/secrets/{secret}")).await;
            let row = html.split("<tr>").find(|t| t.contains(name)).expect(&said);
            let to = row
                .split("href=\"")
                .nth(1)
                .unwrap()
                .split('"')
                .next()
                .unwrap();
            let (status, html) = w.page(&to.replace("&#38;", "&")).await;
            assert_eq!(status, StatusCode::OK, "{said}: {html}");
            assert!(html.contains(name), "{said}: {html}");
            let action = format!("{form}/revoke");
            let mut fields = support::browser::untouched_form(&html, &action);
            fields.retain(|(k, _)| k != "csrf" && k != "confirm_name");
            fields.push(("confirm_name".into(), secret.into()));
            let fields: Vec<_> = fields.iter().map(|(k, v)| (&**k, &**v)).collect();
            let res = w.post(&action, &fields).await;
            let status = res.status();
            assert_eq!(
                status,
                StatusCode::SEE_OTHER,
                "{said}: {}",
                body_text(res).await
            );
            model.remove(&(secret, name));
            did[1] += 1;
        }

        let rows = |html: &str| -> BTreeSet<String> {
            html.split("<tr>")
                .skip(1)
                .filter(|t| t.contains("<td>"))
                .map(|t| {
                    crate::pages_agree::words(&format!("<tr>{}", t.split("</tr>").next().unwrap()))
                })
                .collect()
        };
        for s in SECRETS {
            let (_, html) = w.page(&format!("/v/kv-test/secrets/{s}")).await;
            let part = html.split("id=\"shared-heading\"").nth(1).unwrap();
            let shown = rows(part.split("</section>").next().unwrap());
            let want: Vec<_> = model.iter().filter(|((x, _), _)| *x == s).collect();
            assert_eq!(shown.len(), want.len(), "{said}: {s}: {shown:?} {want:?}");
            for ((_, name), (until, pim)) in want {
                let azure = if *pim {
                    "(Azure removes it)"
                } else {
                    "(Azure won't remove it)"
                };
                let says = format!("until {until} {azure}");
                let there = |r: &&String| r.contains(name) && r.contains(&says);
                assert!(
                    shown.iter().any(|r| there(&r)),
                    "{said}: {s}: {name} {says}: {shown:?}"
                );
            }
        }
        let (_, html) = w.page("/v/kv-test/my-access/shares").await;
        let shown = rows(html.split("Shared by me").nth(1).unwrap());
        assert_eq!(shown.len(), model.len(), "{said}: {shown:?} {model:?}");
        for ((secret, name), (until, _)) in &model {
            let there = |r: &String| r.contains(secret) && r.contains(name) && r.contains(until);
            assert!(
                shown.iter().any(there),
                "{said}: {secret} {name} {until}: {shown:?}"
            );
        }
    }
    assert!(did.iter().all(|n| *n > 5), "{did:?}");
}

/// Two people have the secret through PIM, and revoking one leaves the other.
#[tokio::test]
async fn revoking_one_persons_share_asks_pim_about_them_alone() {
    let World { w, .. } = world().await;
    for who in [GUEST, BLAIR] {
        let res = share_with(&w, who, "", &in_days(5)).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{who}");
    }
    let path = "/v/kv-test/secrets/db-password/share/revoke";
    for (who, name) in [(BLAIR, "Blair Example"), (GUEST, "Guest")] {
        let (status, html) = w.page(&format!("{path}?principal={who}")).await;
        assert_eq!(status, StatusCode::OK, "{html}");
        assert!(html.contains(name), "{who}: {html}");
        let form = [("principal", who), ("confirm_name", "db-password")];
        assert_eq!(w.post(path, &form).await.status(), StatusCode::SEE_OTHER);
        let last = bodies(&w).last().unwrap().1.clone();
        assert_eq!(last["properties"]["requestType"], "AdminRemove");
        assert_eq!(last["properties"]["principalId"], who);
    }
}

/// Access that has no end date can't be past it, and a share made by
/// somebody else isn't one of mine.
#[tokio::test]
async fn my_shares_has_only_mine_and_no_date_is_never_overdue() {
    let World { w, .. } = world().await;
    let give = |n: u32, secret: &str, to: &str, by: Option<&str>| support::share::Assigned {
        name: format!("dddddddd-0000-0000-0000-00000000000{n}"),
        scope: format!("{VAULT_ID}/secrets/{secret}"),
        role: SECRETS_USER.into(),
        principal_id: to.into(),
        principal_type: "User".into(),
        description: by.map(|by| format!("Shared by Keyring by {by} until {}", dmy(4))),
    };
    w.arm.state.share.lock().unwrap().assignments = vec![
        give(1, "for-ever", USER_OID, None),
        give(2, "by-me", BLAIR, Some(USER_OID)),
        give(3, "by-guest", BLAIR, Some(GUEST)),
    ];
    let (_, html) = w.page("/v/kv-test/my-access/shares").await;
    let (mine, made) = html.split_once("Shared by me").unwrap();
    assert!(
        mine.contains("for-ever") && mine.contains("No end date"),
        "{mine}"
    );
    assert!(!html.contains("Overdue"), "{html}");
    assert!(
        made.contains("by-me") && !made.contains("by-guest"),
        "{made}"
    );
    assert!(!made.contains("(Azure removes it)"), "{made}");
    // Through PIM, Azure does.
    w.arm.state.share.lock().unwrap().assignments.clear();
    share_with(&w, BLAIR, "", &in_days(5)).await;
    let (_, html) = w.page("/v/kv-test/my-access/shares").await;
    let made = html.split_once("Shared by me").unwrap().1;
    assert!(made.contains("(Azure removes it)"), "{made}");
}

/// A secret shared with a group is shared with whoever is in it, and nothing
/// else tells them: Keyring emails no groups.
#[tokio::test]
async fn my_shares_has_what_my_groups_were_given() {
    let World { w, .. } = world().await;
    let to = |n: u32, secret: &str, who: &str| support::share::Assigned {
        name: format!("dddddddd-0000-0000-0000-00000000000{n}"),
        scope: format!("{VAULT_ID}/secrets/{secret}"),
        role: SECRETS_USER.into(),
        principal_id: who.into(),
        principal_type: "Group".into(),
        description: Some(format!("Shared by Keyring by {BLAIR} until {}", dmy(4))),
    };
    {
        let mut s = w.arm.state.share.lock().unwrap();
        s.assignments = vec![to(1, "for-my-team", TEAM), to(2, "for-others", GUEST)];
        s.my_groups = vec![TEAM.into()];
    }
    let (_, html) = w.page("/v/kv-test/my-access/shares").await;
    let mine = html.split_once("Shared by me").unwrap().0;
    assert!(mine.contains("for-my-team"), "{mine}");
    assert!(mine.contains("(with a group you're in)"), "{mine}");
    assert!(
        mine.contains("Blair Example") && mine.contains(&shown(4)),
        "{mine}"
    );
    assert!(!html.contains("for-others"), "{html}");
}

/// One secret, shared with me for good and with my group until a day, or the
/// other way round. Each has its own date, in whichever order Azure lists
/// them.
#[tokio::test]
async fn a_date_of_my_groups_share_is_not_put_on_mine() {
    let scope = format!("{VAULT_ID}/secrets/api-key");
    let given = |n: u32, who: &str| support::share::Assigned {
        name: format!("dddddddd-0000-0000-0000-00000000000{n}"),
        scope: scope.clone(),
        role: SECRETS_USER.into(),
        principal_id: who.into(),
        principal_type: String::new(),
        description: None,
    };
    for order in [[USER_OID, TEAM], [TEAM, USER_OID]] {
        for dated in [USER_OID, TEAM] {
            let World { w, .. } = world().await;
            {
                let mut s = w.arm.state.share.lock().unwrap();
                s.my_groups = vec![TEAM.into()];
                s.assignments = vec![given(1, order[0]), given(2, order[1])];
                let mut m = w.arm.state.authz.lock().unwrap();
                let end = support::rfc3339_utc(support::now_unix() + 5 * 86_400);
                let ends = Some(end);
                m.pim.active = vec![(scope.clone(), SECRETS_USER.into(), "Assigned".into(), ends)];
                m.pim.active_for = Some(dated.into());
            }
            let (_, html) = w.page("/v/kv-test/my-access/shares").await;
            let mine = html.split_once("Shared by me").unwrap().0;
            let rows: Vec<&str> = mine
                .split("<tr>")
                .filter(|r| r.contains(">api-key</a>"))
                .collect();
            assert_eq!(rows.len(), 2, "{mine}");
            for row in rows {
                let group = row.contains("a group you're in");
                let is_dated = group == (dated == TEAM);
                assert_eq!(
                    row.contains(&shown(5)),
                    is_dated,
                    "{order:?} {dated}: {row}"
                );
                assert_eq!(row.contains("No end date"), !is_dated, "{row}");
            }
        }
    }
}

/// PIM gives a person their own requests and no others, so a share that an
/// admin ended isn't among them as ended. The role that is gone tells.
#[tokio::test]
async fn my_shares_leaves_out_one_that_somebody_else_ended() {
    let World { w, .. } = world().await;
    share_with(&w, BLAIR, "", &in_days(5)).await;
    let listed = async || {
        let (_, html) = w.page("/v/kv-test/my-access/shares").await;
        html.split_once("Shared by me")
            .unwrap()
            .1
            .contains("Blair Example")
    };
    assert!(listed().await);
    w.arm.state.share.lock().unwrap().assignments.clear();
    let made = |ago: i64| {
        let at = support::rfc3339_utc(support::now_unix() - ago);
        w.arm.state.share.lock().unwrap().requests[0].created = at;
    };
    // Azure takes a few minutes to list a new one.
    made(120);
    assert!(listed().await);
    made(3_600);
    assert!(!listed().await);
    // Somebody else's role on it, or Blair's on another, isn't this one. In
    // whichever case Azure writes the address, Blair's on it is.
    let role = |scope: &str, who: &str| support::share::Assigned {
        name: "dddddddd-0000-0000-0000-000000000007".into(),
        scope: format!("{VAULT_ID}{scope}"),
        role: SECRETS_USER.into(),
        principal_id: who.into(),
        principal_type: "User".into(),
        description: None,
    };
    let there = async |roles: Vec<support::share::Assigned>| {
        w.arm.state.share.lock().unwrap().assignments = roles;
        listed().await
    };
    let near = vec![
        role("/secrets/db-password", TEAM),
        role("/secrets/api-key", BLAIR),
    ];
    assert!(!there(near).await);
    assert!(there(vec![role("/SECRETS/DB-Password", BLAIR)]).await);
    // Nobody can tell when the roles can't be read.
    w.arm.state.share.lock().unwrap().assignments.clear();
    w.arm.state.authz.lock().unwrap().assignments_forbidden = true;
    let (_, html) = w.page("/v/kv-test/my-access/shares").await;
    let note = "Shares you made without PIM aren&#39;t listed";
    assert!(html.contains(note) && listed().await, "{html}");
}

/// PIM has a role of mine that Azure's list of roles doesn't show yet. It is
/// shared with me, or with a group I'm in, as PIM says.
#[tokio::test]
async fn a_share_that_only_pim_shows_is_listed_with_its_date() {
    for (who, through_group) in [(Some(USER_OID), false), (Some(TEAM), true), (None, false)] {
        let World { w, .. } = world().await;
        {
            let mut m = w.arm.state.authz.lock().unwrap();
            let scope = format!("{VAULT_ID}/secrets/api-key");
            let end = support::rfc3339_utc(support::now_unix() + 5 * 86_400);
            m.pim.active = vec![(scope, SECRETS_USER.into(), "Assigned".into(), Some(end))];
            m.pim.active_for = who.map(Into::into);
        }
        let (_, html) = w.page("/v/kv-test/my-access/shares").await;
        let mine = html.split_once("Shared by me").unwrap().0;
        let row = mine.split("<tr>").find(|r| r.contains(">api-key</a>"));
        let row = row.unwrap_or_else(|| panic!("{who:?}: {mine}"));
        assert!(row.contains(&shown(5)), "{who:?}: {row}");
        assert_eq!(
            row.contains("a group you're in"),
            through_group,
            "{who:?}: {row}"
        );
        assert!(!row.contains("Overdue"), "{who:?}: {row}");
    }
}

/// "No end date" says that access is for good. When PIM's dates couldn't be
/// read, nobody knows.
#[tokio::test]
async fn an_end_date_that_wasnt_read_is_not_called_none() {
    for (fails, says) in [
        (None, "No end date"),
        (Some((400, "AadPremiumLicenseRequired")), "No end date"),
        (Some((429, "TooManyRequests")), "Not known"),
    ] {
        let World { w, .. } = world().await;
        let given = |n: u32, secret: &str, says: Option<String>| support::share::Assigned {
            name: format!("dddddddd-0000-0000-0000-00000000000{n}"),
            scope: format!("{VAULT_ID}/secrets/{secret}"),
            role: SECRETS_USER.into(),
            principal_id: USER_OID.into(),
            principal_type: "User".into(),
            description: says,
        };
        let dated = format!("Shared by Keyring by {BLAIR} until {}", dmy(3));
        w.arm.state.share.lock().unwrap().assignments = vec![
            given(1, "db-password", None),
            given(2, "api-key", Some(dated)),
        ];
        w.arm.state.authz.lock().unwrap().pim.active_fails = fails;
        let (_, html) = w.page("/v/kv-test/my-access/shares").await;
        let mine = html.split_once("Shared by me").unwrap().0;
        assert!(
            mine.contains(&format!("<td>{says}</td>")),
            "{fails:?}: {mine}"
        );
        // One that says so itself has its date whatever PIM answers.
        assert!(mine.contains(&format!("<td>{}</td>", shown(3))), "{mine}");
        let note = "couldn&#39;t read your PIM assignments";
        assert_eq!(html.contains(note), says == "Not known", "{html}");
    }
}

/// With no script on the page, nothing drops an earlier pick when another name
/// is typed over it. The name that can be seen is the one that counts.
#[tokio::test]
async fn a_name_typed_over_an_earlier_pick_counts() {
    let World { w, .. } = world().await;
    // Blair was picked, and the date was wrong.
    let fields = [
        ("principal", BLAIR),
        ("who", "Blair Example"),
        ("until", ""),
    ];
    let res = w.post(FORM, &fields).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    let kept = |f: &str| support::hidden_value(&html, f).unwrap();
    assert_eq!(kept("principal"), BLAIR);
    let (principal, picked_as, until) = (kept("principal"), kept("picked_as"), in_days(3));
    let send = async |who: &str| {
        let fields = [
            ("principal", principal.as_str()),
            ("picked_as", picked_as.as_str()),
            ("who", who),
            ("until", until.as_str()),
        ];
        w.post(FORM, &fields).await.status()
    };
    assert_eq!(send("gale@partner.example").await, StatusCode::SEE_OTHER);
    let to = |n: usize| {
        w.arm.state.share.lock().unwrap().assignments[n]
            .principal_id
            .clone()
    };
    assert_eq!(to(0), GUEST);
    // Typed over and sent with a wrong date once more: the pick is gone, and
    // doesn't come back with the form.
    let fields = [
        ("principal", principal.as_str()),
        ("picked_as", picked_as.as_str()),
        ("who", "gale@partner.example"),
        ("until", ""),
    ];
    let again = body_text(w.post(FORM, &fields).await).await;
    let kept = |f: &str| support::hidden_value(&again, f).unwrap();
    assert_eq!(
        (kept("principal"), kept("picked_as")),
        (String::new(), String::new())
    );
    // Left alone, the pick stands.
    assert_eq!(send("Blair Example").await, StatusCode::SEE_OTHER);
    assert_eq!(to(1), BLAIR);
}

/// Two accounts can have one address: somebody's own and their admin account.
/// Neither is picked for the sharer, and neither is called missing.
#[tokio::test]
async fn an_address_of_two_accounts_is_not_called_nobodys() {
    let World { w, graph } = world().await;
    let mut second = support::share::Person::user(
        "aaaaaaaa-0000-0000-0000-0000000000aa",
        "Blair Admin",
        "blair@example.com",
    );
    second.upn = "adm-blair@example.com".into();
    graph.add(second);
    let res = share_with(&w, "", "blair@example.com", &in_days(3)).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(html.contains("More than one account"), "{html}");
    assert!(w.arm.state.share.lock().unwrap().writes.is_empty());
}

/// An object ID can be typed as well as picked, spaces and capitals and all.
/// One that nobody has is said to be that.
#[tokio::test]
async fn an_object_id_can_be_typed() {
    let World { w, .. } = world().await;
    let typed = format!(" {} ", BLAIR.to_uppercase());
    let res = share_with(&w, "", &typed, &in_days(3)).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let (_, html) = w.page("/v/kv-test/my-access/shares").await;
    let made = html.split_once("Shared by me").unwrap().1;
    assert!(made.contains("Blair Example"), "{made}");
    for (who, says) in [
        (
            "aaaaaaaa-0000-0000-0000-0000000000ff",
            "couldn&#39;t find a person",
        ),
        ("", "Type a name, an email address or an object ID."),
        (
            "somebody",
            "Pick someone from the list, or type their exact",
        ),
    ] {
        let res = share_with(&w, "", who, &in_days(3)).await;
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY, "{who}");
        let html = body_text(res).await;
        assert!(html.contains(says), "{who}: {html}");
    }
}

/// The last day of a share is still the share's: it isn't overdue then, and
/// it can be ended early.
#[tokio::test]
async fn a_share_on_its_last_day_can_be_revoked() {
    for by_pim in [true, false] {
        let World { w, .. } = world().await;
        if !by_pim {
            w.arm.state.share.lock().unwrap().pim_fail = Some((400, "AadPremiumLicenseRequired"));
        }
        share_with(&w, BLAIR, "", &in_days(0)).await;
        let (_, html) = w.page("/v/kv-test/secrets/db-password").await;
        assert!(
            html.contains(&shown(0)) && !html.contains("Overdue"),
            "{html}"
        );
        let at = html.find("/share/revoke?").expect("a way to revoke it");
        let link = html[at..]
            .split('"')
            .next()
            .unwrap()
            .replace("&#38;", "&")
            .replace("&amp;", "&");
        let (status, html) = w
            .page(&format!("/v/kv-test/secrets/db-password{link}"))
            .await;
        assert_eq!(status, StatusCode::OK, "{html}");
        let assignment = hidden_value(&html, "assignment").unwrap_or_default();
        let principal = hidden_value(&html, "principal").unwrap_or_default();
        let form = [
            ("assignment", assignment.as_str()),
            ("principal", principal.as_str()),
            ("confirm_name", "db-password"),
        ];
        let res = w
            .post("/v/kv-test/secrets/db-password/share/revoke", &form)
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "by PIM: {by_pim}");
    }
}

#[tokio::test]
async fn the_picker_keeps_valid_rows_beside_an_invalid_one() {
    let World { w, graph } = world().await;
    graph.add(Person::user("bad-id", "Blair Other", "other@example.com"));
    let res = w.get("/v/kv-test/share/people?q=bl").await;
    let body: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    assert_eq!(body["results"].as_array().unwrap().len(), 1);
    assert_eq!(body["coverage"]["people"]["status"], "partial");
    assert_eq!(body["coverage"]["people"]["invalid"], 1);
    assert_eq!(body["coverage"]["groups"]["status"], "empty");
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("could not be read")
    );
}

#[tokio::test]
async fn my_shares_hides_pim_warning_when_tenant_has_no_pim_licence() {
    let World { w, .. } = world().await;
    {
        let mut authz = w.arm.state.authz.lock().unwrap();
        authz.pim.active_fails = Some((400, "AadPremiumLicenseRequired"));
        authz.pim.pending_fails = Some((400, "AadPremiumLicenseRequired"));
    }
    let (status, html) = w.page("/v/kv-test/my-access/shares").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !html.contains("notice-warn"),
        "non-P2 tenant should not see a permanent PIM warning: {html}"
    );
    assert!(
        !html.contains("Shares you made through PIM aren&#39;t listed"),
        "{html}"
    );

    // A transient PIM error (e.g. 429) must still warn the user.
    w.arm.state.authz.lock().unwrap().pim.pending_fails = Some((429, "TooManyRequests"));
    let (status, html) = w.page("/v/kv-test/my-access/shares").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("Shares you made through PIM aren&#39;t listed"),
        "{html}"
    );
}
