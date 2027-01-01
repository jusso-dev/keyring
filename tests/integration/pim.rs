//! PIM role activation (#203), against mock ARM and mock Key Vault: the
//! "Activate" offer on a 403 page, the activation form and its results,
//! and My access with Deactivate.

use crate::support;

use std::time::Duration;

use axum::http::StatusCode;
use support::{SECRETS_USER, body_text, hidden_value, location, pim_rules};

const VAULT: &str =
    "/subscriptions/sub-a/resourceGroups/rg-kv-test/providers/Microsoft.KeyVault/vaults/kv-test";
const RG: &str = "/subscriptions/sub-a/resourceGroups/rg-kv-test";
const SCHEDULE: &str = "/subscriptions/sub-a/providers/Microsoft.Authorization/roleEligibilitySchedules/b1477448-2cc6-4ceb-93b4-54a202a89413";
const REVEAL: &str = "/v/kv-test/secrets/db-password/reveal";
const FORM: &str = "/v/kv-test/my-access/activate";

async fn world() -> support::World {
    ready(support::world().await)
}

/// `w` with a vault Azure lists and a secret in it.
fn ready(w: support::World) -> support::World {
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    w.kv.state.put("db-password", "VALUE-1");
    w
}

/// A world where Key Vault refuses with `code`, and the person is eligible
/// for Key Vault Secrets User on the resource group, with these PIM rules.
async fn eligible(rules: serde_json::Value) -> support::World {
    let w = world().await;
    *w.kv.state.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.pim.eligible = vec![(RG.into(), SECRETS_USER.into(), SCHEDULE.into())];
        m.pim.policies.insert(SECRETS_USER.into(), rules);
    }
    w
}

fn puts(w: &support::World) -> Vec<(String, serde_json::Value)> {
    w.arm.state.authz.lock().unwrap().pim.requests.clone()
}

fn pim_reads(w: &support::World) -> usize {
    w.arm.state.authz.lock().unwrap().pim.reads.len()
}

fn reply(w: &support::World, status: u16, body: serde_json::Value) {
    w.arm.state.authz.lock().unwrap().pim.reply = Some((status, body));
}

async fn refused_page(w: &support::World) -> String {
    let res = w.post(REVEAL, &[]).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    body_text(res).await
}

/// What the activation form posts for the eligibility at the resource
/// group, as `eligible()` sets up. `scope` and `schedule` say which
/// eligibility the form showed.
fn form_fields<'a>(extra: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut f = vec![
        ("role", SECRETS_USER),
        ("scope", RG),
        ("schedule", SCHEDULE),
        ("back", "/v/kv-test/secrets/db-password"),
        ("minutes", "60"),
        ("justification", "Fixing INC-42 in production"),
    ];
    for (k, v) in extra {
        f.retain(|(n, _)| n != k);
        f.push((k, v));
    }
    f
}

/// The roles a 403 page offers, least first, by GUID.
const ROLES: [(&str, &str); 7] = [
    ("Key Vault Reader", "21090545-7ca7-4776-b22c-e363652d74d2"),
    ("Key Vault Secrets User", SECRETS_USER),
    (
        "Key Vault Certificate User",
        "db79e9a7-68ee-4b58-9aeb-b90e7c24fcba",
    ),
    (
        "Key Vault Secrets Officer",
        "b86a8fe4-44ce-4948-aee5-eccb2c155cd7",
    ),
    ("Key Vault Certificates Officer", support::CERT_OFFICER),
    (
        "Key Vault Crypto Officer",
        "14b46e9e-c2b7-41b4-b07b-48a6ebf60603",
    ),
    (
        "Key Vault Administrator",
        "00482a5a-887f-4fb3-b363-3b7fe8e74483",
    ),
];

fn allows(role: &str, action: &str) -> bool {
    support::role_data_actions(role).0.iter().any(|a| {
        let mut parts = a.split('*');
        let (start, end) = (parts.next().unwrap(), parts.next());
        end.map_or(a == action, |e| {
            action.starts_with(start) && action.ends_with(e)
        })
    })
}

/// Being eligible for a role that allows more than the page needs still
/// lifts the refusal, so it is offered, but only when the smaller one isn't
/// there. What each role allows comes from Microsoft's definitions. The
/// Administrator role isn't one Keyring turns on.
#[tokio::test]
async fn a_larger_role_that_covers_it_is_offered_when_the_named_one_isnt_there() {
    let w = crate::hardening::seeded().await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    *w.kv.state.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    let base = "Microsoft.KeyVault/vaults";
    let read_values: &[&str] = &["secrets/getSecret/action", "secrets/readMetadata/action"];
    for (path, named, needs) in [
        ("secrets", "Key Vault Secrets User", read_values),
        ("secrets/-/deleted", "Key Vault Secrets User", read_values),
        (
            "secrets/-/deleted/old-secret",
            "Key Vault Secrets User",
            read_values,
        ),
        ("certificates", "Key Vault Reader", &["certificates/read"]),
        (
            "certificates/-/deleted",
            "Key Vault Reader",
            &["certificates/read"],
        ),
        ("keys", "Key Vault Reader", &["keys/read"]),
        ("keys/-/deleted", "Key Vault Reader", &["keys/read"]),
        (
            "secrets/-/deleted/old-secret/purge",
            "Key Vault Secrets Officer",
            &["secrets/purge/action"],
        ),
    ] {
        let covers = |role: &str| needs.iter().all(|n| allows(role, &format!("{base}/{n}")));
        assert!(covers(named), "{path}");
        let eligible = |roles: &[(&str, &str)]| {
            w.arm.state.authz.lock().unwrap().pim.eligible = roles
                .iter()
                .map(|(_, id)| (RG.into(), (*id).into(), SCHEDULE.into()))
                .collect();
        };
        let page = format!("/v/kv-test/{path}");
        for (role, id) in ROLES {
            eligible(&[(role, id)]);
            let (status, html) = w.page(&page).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
            assert!(
                html.contains(&format!("the {named} role")),
                "{path}: {html}"
            );
            let offered = html.contains(&format!("role={id}"));
            let expected = covers(role) && role != "Key Vault Administrator";
            assert_eq!(offered, expected, "{path}: {role}: {html}");
            assert_eq!(
                html.contains(&format!("eligible for {role} through")),
                offered
            );
        }
        // With all of them, the one the page names.
        eligible(&ROLES);
        let (_, html) = w.page(&page).await;
        let id = ROLES.iter().find(|(r, _)| *r == named).unwrap().1;
        assert!(html.contains(&format!("role={id}")), "{path}: {html}");
    }
}

/// Among larger roles that would do: the one that reaches least, then the
/// one that doesn't read secret values as well.
#[tokio::test]
async fn of_the_larger_roles_the_nearest_is_offered_then_the_least() {
    let sub = "/subscriptions/sub-a";
    let id = |role: &str| ROLES.iter().find(|(r, _)| *r == role).unwrap().1;
    let (user, secrets, certs, keys) = (
        "Key Vault Certificate User",
        "Key Vault Secrets Officer",
        "Key Vault Certificates Officer",
        "Key Vault Crypto Officer",
    );
    let w = world().await;
    *w.kv.state.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    for (list, eligible, offered) in [
        ("secrets", [(sub, user), (RG, secrets)], secrets),
        ("secrets", [(RG, secrets), (RG, user)], user),
        ("certificates", [(RG, user), (RG, certs)], certs),
        ("certificates", [(RG, user), (sub, certs)], user),
        ("keys", [(RG, user), (RG, keys)], keys),
        ("keys", [(sub, keys), (sub, secrets)], keys),
    ] {
        w.arm.state.authz.lock().unwrap().pim.eligible = eligible
            .iter()
            .map(|(scope, role)| ((*scope).into(), id(role).into(), SCHEDULE.into()))
            .collect();
        let (_, html) = w.page(&format!("/v/kv-test/{list}")).await;
        assert!(
            html.contains(&format!(">Activate {offered}</a>")),
            "{list} {eligible:?}: {html}"
        );
    }
}

#[tokio::test]
async fn without_eligibility_the_403_page_is_unchanged() {
    use keyring::auth::session::{ABSOLUTE_TIMEOUT, IDLE_TIMEOUT};
    let started_at = std::time::Instant::now();
    let w = world().await;
    // Only the two session clocks can change while we wait for ARM. Check
    // that both count down by elapsed time, then compare all other bytes.
    let ready_at = std::time::Instant::now();
    let page = || async {
        let earliest = ready_at.elapsed().as_secs();
        let mut html = refused_page(&w).await;
        let latest = started_at.elapsed().as_secs() + 1;
        for (attr, limit) in [
            ("data-remaining", IDLE_TIMEOUT),
            ("data-lifetime", ABSOLUTE_TIMEOUT),
        ] {
            let limit = limit.as_secs();
            let prefix = format!("{attr}=\"");
            let start = html.find(&prefix).unwrap() + prefix.len();
            let end = start + html[start..].find('"').unwrap();
            let remaining: u64 = html[start..end].parse().unwrap();
            assert!((limit - latest..=limit - earliest).contains(&remaining));
            html.replace_range(start..end, "countdown");
        }
        html
    };
    // A plain 403 (not RBAC) never looks for PIM: the page as it always was.
    *w.kv.state.fail.lock().unwrap() = Some((403, "Forbidden"));
    let before = page().await;
    assert_eq!(pim_reads(&w), 0, "no lookup for a 403 that isn't RBAC");
    assert!(before.contains("Key Vault Secrets User"));

    // An RBAC refusal with no eligibility, PIM not licensed (400), no
    // permission (403), not found (404), a server error, and a lookup that
    // takes too long: the same refusal page every time.
    *w.kv.state.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    assert_eq!(page().await, before, "no eligibility");
    for status in [400, 403, 404, 500] {
        w.arm.state.authz.lock().unwrap().pim.eligible_status = Some(status);
        assert_eq!(page().await, before, "eligibility answered {status}");
    }
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.pim.eligible_status = None;
        m.pim.eligible = vec![(RG.into(), SECRETS_USER.into(), SCHEDULE.into())];
        m.pim.eligible_delay = Duration::from_secs(7);
    }
    let started = std::time::Instant::now();
    assert_eq!(page().await, before, "lookup timed out");
    assert!(
        started.elapsed() < Duration::from_secs(7),
        "gave up at the limit"
    );
    // Eligible only for another role: still unchanged.
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.pim.eligible_delay = Duration::ZERO;
        m.pim.eligible = vec![(RG.into(), support::CERT_OFFICER.into(), SCHEDULE.into())];
    }
    assert_eq!(page().await, before, "another role");
    // Eligible on another vault's resource group: unchanged.
    w.arm.state.authz.lock().unwrap().pim.eligible = vec![(
        "/subscriptions/sub-a/resourceGroups/rg-other".into(),
        SECRETS_USER.into(),
        SCHEDULE.into(),
    )];
    assert_eq!(page().await, before, "another scope");
    assert!(!before.contains("Activate"));
    assert!(puts(&w).is_empty());
}

/// As a share: a role can't be turned on without the MFA Azure asks for.
#[tokio::test]
async fn azures_own_demand_for_mfa_leads_to_that_sign_in() {
    use support::fault::{Broken, Fault, MFA_WANTED};
    let w = eligible(pim_rules("PT7H", true, false, false)).await;
    *w.arm.state.fault.lock().unwrap() = Some(Fault::writes(Broken::WantsMfa(403)));
    let res = w.post(FORM, &form_fields(&[])).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let html = body_text(res).await;
    assert!(html.contains(">Sign in again</a>"), "{html}");
    let id = w.cookie.split('=').nth(1).unwrap();
    let asked = w.state.sessions.get(id).unwrap().recovery().unwrap();
    assert_eq!(
        (asked.claims.as_deref(), asked.mfa),
        (Some(MFA_WANTED), true)
    );
}

#[tokio::test]
async fn eligible_and_activated() {
    let w = eligible(pim_rules("PT7H", true, false, false)).await;
    let html = refused_page(&w).await;
    assert!(html.contains("What to ask for:"), "the hint stays");
    assert!(
        html.contains(">Activate Key Vault Secrets User</a>"),
        "{html}"
    );
    // The link names the eligibility it is for, so the form opens on it.
    let enc = |s: &str| s.replace('/', "%2F");
    let href = format!(
        "{FORM}?role={SECRETS_USER}&#38;scope={}&#38;schedule={}&#38;back=%2Fv%2Fkv-test%2Fsecrets%2Fdb-password",
        enc(RG),
        enc(SCHEDULE)
    );
    assert!(html.contains(&href), "{html}");

    let (status, form) = w
        .page(&format!(
            "{FORM}?role={SECRETS_USER}&back=%2Fv%2Fkv-test%2Fsecrets%2Fdb-password"
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{form}");
    assert!(form.contains("Activate <span class=\"muted\">Key Vault Secrets User</span>"));
    assert!(
        form.contains("the vault&#39;s whole resource group"),
        "{form}"
    );
    assert!(form.contains("Up to 7 hours"), "the policy's maximum");
    assert!(form.contains("<option value=\"420\""));
    assert!(
        !form.contains("<option value=\"480\""),
        "nothing above the maximum"
    );
    assert!(form.contains("t type secrets or personal details"));
    assert_eq!(hidden_value(&form, "role").as_deref(), Some(SECRETS_USER));

    let res = w.post(FORM, &form_fields(&[])).await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = body_text(res).await;
    assert!(html.contains("Role turned on"), "{html}");
    assert!(html.contains("Key Vault can take a few minutes"));
    assert!(
        html.contains("href=\"/v/kv-test/secrets/db-password\">Back to what you were doing</a>"),
        "{html}"
    );

    let sent = puts(&w);
    assert_eq!(sent.len(), 1);
    let (path, body) = &sent[0];
    assert!(
        path.starts_with(&format!(
            "{RG}/providers/Microsoft.Authorization/roleAssignmentScheduleRequests/"
        )),
        "at the eligibility's scope: {path}"
    );
    let p = &body["properties"];
    assert_eq!(p["requestType"], "SelfActivate");
    assert_eq!(p["principalId"], support::USER_OID);
    assert!(
        p["roleDefinitionId"]
            .as_str()
            .unwrap()
            .ends_with(SECRETS_USER)
    );
    assert_eq!(p["linkedRoleEligibilityScheduleId"], SCHEDULE);
    assert_eq!(p["scheduleInfo"]["expiration"]["type"], "AfterDuration");
    assert_eq!(p["scheduleInfo"]["expiration"]["duration"], "PT1H");
    assert_eq!(p["justification"], "Fixing INC-42 in production");
    assert!(p.get("ticketInfo").is_none());
    // The bearer was the person's Management token.
    let bearers = w.arm.state.authz.lock().unwrap().bearers.clone();
    assert!(
        bearers
            .iter()
            .all(|b| b.starts_with("Bearer obo:https://management.azure.com/.default:for:")),
        "{bearers:?}"
    );
}

#[tokio::test]
async fn approval_needed() {
    let w = eligible(pim_rules("PT8H", true, false, true)).await;
    let (_, form) = w.page(&format!("{FORM}?role={SECRETS_USER}")).await;
    assert!(form.contains("PIM needs someone to approve this"), "{form}");
    assert!(
        form.contains("Approvers: kv-approvers (Group).</p>"),
        "{form}"
    );
    reply(
        &w,
        201,
        serde_json::json!({"properties": {"status": "PendingApproval"}}),
    );
    let res = w.post(FORM, &form_fields(&[])).await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = body_text(res).await;
    assert!(html.contains("Waiting for approval"), "{html}");
    assert!(html.contains("is waiting for approval. PIM turns it on"));
    assert!(!html.contains("PIM is still working on"), "{html}");
    assert!(html.contains("kv-approvers (Group)"));
    assert!(html.contains("portal.azure.com"));
    // My access reads it back from ARM: nothing kept by Keyring.
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.pim.pending = vec![(RG.into(), SECRETS_USER.into(), "PendingApproval".into())];
    }
    let (_, mine) = w.page("/v/kv-test/my-access").await;
    assert!(mine.contains("Waiting for approval"), "{mine}");
}

#[tokio::test]
async fn policy_needs_a_ticket() {
    let w = eligible(pim_rules("PT8H", true, true, false)).await;
    let (_, form) = w.page(&format!("{FORM}?role={SECRETS_USER}")).await;
    assert!(
        form.contains("Ticket number</label>"),
        "not marked optional: {form}"
    );
    let res = w.post(FORM, &form_fields(&[])).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        body_text(res)
            .await
            .contains("Give the ticket number. PIM asks for one.")
    );
    assert!(puts(&w).is_empty());

    let res = w
        .post(
            FORM,
            &form_fields(&[
                ("ticket_system", "ServiceNow"),
                ("ticket_number", "CHG-1234"),
            ]),
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let sent = puts(&w);
    assert_eq!(
        sent[0].1["properties"]["ticketInfo"]["ticketNumber"],
        "CHG-1234"
    );
    assert_eq!(
        sent[0].1["properties"]["ticketInfo"]["ticketSystem"],
        "ServiceNow"
    );
}

#[tokio::test]
async fn acrs_challenge_sends_the_person_through_sign_in() {
    let w = eligible(pim_rules("PT8H", true, false, false)).await;
    reply(
        &w,
        400,
        serde_json::json!({"error": {"code": "RoleAssignmentRequestAcrsValidationFailed",
            "message": "&claims=%7B%22access_token%22%3A%7B%22acrs%22%3A%7B%22essential%22%3Atrue%2C%22value%22%3A%22c1%22%7D%7D%7D"}}),
    );
    let res = w.post(FORM, &form_fields(&[])).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let html = body_text(res).await;
    assert!(html.contains("PIM wants you to confirm it"), "{html}");
    assert!(
        !html.contains("Fixing INC-42"),
        "the justification is never in the page or a URL"
    );
    let start = html
        .split("href=\"")
        .find(|s| s.starts_with("/auth/start"))
        .and_then(|s| s.split('"').next())
        .unwrap()
        .replace("&#38;", "&")
        .replace("&amp;", "&");
    assert!(
        start.contains("return_to=%2Fv%2Fkv-test%2Fmy-access%2Factivate%3Frole%3D"),
        "{start}"
    );
    assert!(!start.contains("Fixing"), "{start}");
    // Sign-in carries the checked challenge to Entra.
    let res = w.get(&start).await;
    let entra = location(&res);
    let claims = url::Url::parse(&entra)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "claims")
        .map(|(_, v)| v.into_owned());
    assert_eq!(
        claims.as_deref(),
        Some(r#"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#)
    );
    assert!(!entra.contains("Fixing"));

    // Signed in that way, and PIM asks for it again: once more round would
    // end here too.
    let id = w.cookie.split_once('=').unwrap().1;
    let tag = keyring::auth::session::challenge_tag(&claims.unwrap());
    let session = w.state.sessions.get(id).unwrap();
    session.set_challenge_asked(Some(tag));
    let res = w.post(FORM, &form_fields(&[])).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let html = body_text(res).await;
    assert!(
        html.contains("PIM keeps asking for a stronger sign-in"),
        "{html}"
    );
    assert!(!html.contains("/auth/start"), "{html}");

    // A challenge that isn't one Keyring understands is never passed on:
    // the refusal shows ARM's code only.
    let w = eligible(pim_rules("PT8H", true, false, false)).await;
    reply(
        &w,
        400,
        serde_json::json!({"error": {"code": "RoleAssignmentRequestAcrsValidationFailed",
            "message": "&claims=%7B%22userinfo%22%3A%7B%7D%7D <script>"}}),
    );
    let res = w.post(FORM, &form_fields(&[])).await;
    let html = body_text(res).await;
    assert!(
        html.contains("RoleAssignmentRequestAcrsValidationFailed"),
        "{html}"
    );
    assert!(!html.contains("userinfo") && !html.contains("<script>"));
}

#[tokio::test]
async fn request_refused() {
    let w = eligible(pim_rules("PT8H", true, false, false)).await;
    reply(
        &w,
        403,
        serde_json::json!({"error": {"code": "AuthorizationFailed", "message": "private Azure detail"}}),
    );
    let res = w.post(FORM, &form_fields(&[])).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let html = body_text(res).await;
    assert!(html.contains("PIM didn"), "{html}");
    assert!(html.contains("AuthorizationFailed"));
    assert!(
        !html.contains("private Azure detail"),
        "never Azure's message"
    );

    // A request PIM accepted but then denied.
    reply(
        &w,
        201,
        serde_json::json!({"properties": {"status": "Denied"}}),
    );
    let html = body_text(w.post(FORM, &form_fields(&[])).await).await;
    assert!(html.contains("Nothing was turned on"), "{html}");

    // A word Keyring doesn't know is neither a yes nor a no.
    for unknown in [
        serde_json::json!({"properties": {"status": "SomethingNew"}}),
        serde_json::json!({"properties": {}}),
        serde_json::json!({}),
    ] {
        reply(&w, 201, unknown.clone());
        let res = w.post(FORM, &form_fields(&[])).await;
        assert_eq!(res.status(), StatusCode::BAD_GATEWAY, "{unknown}");
        let html = body_text(res).await;
        assert!(
            html.contains("Keyring can&#39;t tell if the role was turned on"),
            "{unknown}: {html}"
        );
    }

    // A policy rule ARM names puts the person back on the form.
    reply(
        &w,
        400,
        serde_json::json!({"error": {"code": "RoleAssignmentRequestPolicyValidationFailed",
        "message": "The following policy rules failed: [\"ExpirationRule\"]"}}),
    );
    let res = w.post(FORM, &form_fields(&[])).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        body_text(res)
            .await
            .contains("won&#39;t allow this role for that long")
    );
}

/// PIM's own rules, when it checks something the form's copy of them didn't:
/// each puts the person back on the form, on the field to change.
#[tokio::test]
async fn each_rule_pim_names_lands_on_its_field() {
    let w = eligible(pim_rules("PT8H", true, false, false)).await;
    for (rule, field, text) in [
        ("ExpirationRule", "minutes", "Pick a shorter time."),
        ("JustificationRule", "justification", "PIM wants a reason"),
        (
            "TicketingRule",
            "ticket_number",
            "PIM wants a ticket number",
        ),
        ("MfaRule", "minutes", "multifactor authentication"),
    ] {
        reply(
            &w,
            400,
            serde_json::json!({"error": {"code": "RoleAssignmentRequestPolicyValidationFailed",
            "message": format!("The following policy rules failed: [\"{rule}\"]")}}),
        );
        let res = w.post(FORM, &form_fields(&[])).await;
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY, "{rule}");
        let html = body_text(res).await;
        assert!(html.contains(text), "{rule}");
        assert!(html.contains(&format!("id=\"{field}-error\"")), "{rule}");
        assert!(!html.contains(rule), "never Azure's message");
        assert!(html.contains("Fixing INC-42"), "what was typed is kept");
        let way_on = html.split("href=\"/auth/sign-in?return_to=").nth(1);
        assert_eq!(way_on.is_some(), rule == "MfaRule", "{rule}: {html}");
        if let Some(back) = way_on {
            // To the form for the same role, not to the address it was sent to.
            let back = back.split('"').next().unwrap();
            let to = format!("x?to={}", back.replace("&#38;", "&"));
            let base = url::Url::parse("http://k/").unwrap();
            let to = base.join(&to).unwrap();
            let to = to.query_pairs().next().unwrap().1.into_owned();
            let (status, html) = w.page(&to).await;
            assert_eq!(status, StatusCode::OK, "{to}");
            assert!(html.contains("Key Vault Secrets User"), "{to}: {html}");
        }
    }
    // For MFA, the page leads to a sign-in that asks for it.
    let res = w.get("/auth/start?return_to=%2F").await;
    let url = support::location(&res);
    assert!(url.contains("claims=") && url.contains("mfa"), "{url}");
    // One that isn't the form's to fix ends on the result page.
    reply(
        &w,
        400,
        serde_json::json!({"error": {"code": "RoleAssignmentRequestPolicyValidationFailed",
        "message": "The following policy rules failed: [\"EligibilityRule\"]"}}),
    );
    let res = w.post(FORM, &form_fields(&[])).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(body_text(res).await.contains("Nothing was turned on"));
}

/// The page somebody came from has its button back as soon as the role is on,
/// though what Keyring knew of their roles is minutes old by then.
#[tokio::test]
async fn a_role_that_was_turned_on_shows_on_the_page_they_came_from() {
    let already = serde_json::json!({"error": {"code": "RoleAssignmentExists", "message": "x"}});
    for reply_with in [None, Some(already)] {
        let w = eligible(pim_rules("PT8H", true, false, false)).await;
        *w.kv.state.fail.lock().unwrap() = None;
        let may = |roles: &[&str]| {
            let all = roles
                .iter()
                .map(|r| support::role_data_actions(r))
                .collect();
            w.arm.state.authz.lock().unwrap().permissions = Some(all);
        };
        let shown = async || w.page("/v/kv-test/secrets/db-password").await.1;
        may(&["Key Vault Reader"]);
        assert!(shown().await.contains("id=\"reveal-needs\""));
        may(&["Key Vault Reader", "Key Vault Secrets User"]);
        assert!(shown().await.contains("id=\"reveal-needs\""), "still kept");
        if let Some(body) = &reply_with {
            reply(&w, 400, body.clone());
        }
        let res = w.post(FORM, &form_fields(&[])).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert!(
            !shown().await.contains("id=\"reveal-needs\""),
            "{reply_with:?}"
        );
    }
}

/// What the form itself refuses, before anything is sent to PIM.
#[tokio::test]
async fn the_form_checks_the_reason_and_the_ticket() {
    let w = eligible(pim_rules("PT8H", true, false, false)).await;
    let long = "x".repeat(65);
    for (extra, field, text) in [
        (
            vec![("justification", "")],
            "justification",
            "Say why you need the role",
        ),
        (vec![("justification", "abc")], "justification", "5 to 200"),
        (
            vec![("ticket_system", "ServiceNow")],
            "ticket_number",
            "Give the ticket number as well as the system.",
        ),
        (
            vec![("ticket_system", long.as_str()), ("ticket_number", "1")],
            "ticket_system",
            "Use up to 64 characters",
        ),
        (
            vec![("ticket_number", long.as_str())],
            "ticket_number",
            "Use up to 64 characters",
        ),
    ] {
        let res = w
            .post(
                FORM,
                &form_fields(&[&[("minutes", "120")], &extra[..]].concat()),
            )
            .await;
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY, "{extra:?}");
        let html = body_text(res).await;
        assert!(html.contains(text), "{extra:?}");
        assert!(html.contains(&format!("id=\"{field}-error\"")), "{extra:?}");
        assert_eq!(
            html.matches("<p class=\"field-error\"").count(),
            1,
            "{extra:?}: only the one field"
        );
        assert!(
            html.contains("<option value=\"120\" selected>"),
            "the time picked is kept"
        );
        assert_eq!(html.matches(" selected>").count(), 1);
    }
    assert!(puts(&w).is_empty());
    // PIM that doesn't ask for a reason gets none.
    let w = eligible(pim_rules("PT8H", false, false, false)).await;
    let res = w.post(FORM, &form_fields(&[("justification", "")])).await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = body_text(res).await;
    assert!(
        html.contains("is on for the vault&#39;s whole resource group for 1 hour."),
        "{html}"
    );
    assert!(!html.contains("already on"));
}

/// A server error or a dropped connection after the request was sent says
/// nothing about whether PIM acted on it.
#[tokio::test]
async fn no_clear_answer_from_pim_is_not_called_a_failure() {
    let mut w = eligible(pim_rules("PT8H", true, false, false)).await;
    let error = serde_json::json!({"error": {"code": "InternalServerError", "message": "private"}});
    reply(&w, 500, error.clone());
    let res = w.post(FORM, &form_fields(&[])).await;
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
    let html = body_text(res).await;
    assert!(
        html.contains("Keyring can&#39;t tell if the role was turned on"),
        "{html}"
    );
    // For the item that they came from.
    let mine = "href=\"/v/kv-test/my-access?back=%2Fv%2Fkv-test%2Fsecrets%2Fdb-password\"";
    assert!(html.contains(&format!("{mine}>Open My access</a>")));
    assert!(!html.contains("private"));

    w.arm.state.authz.lock().unwrap().pim.active = vec![(
        VAULT.into(),
        SECRETS_USER.into(),
        "Activated".into(),
        Some(support::rfc3339_utc(support::now_unix() + 3600)),
    )];
    let off = [("role", SECRETS_USER), ("scope", VAULT)];
    let res = w.post("/v/kv-test/my-access/deactivate", &off).await;
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
    let html = body_text(res).await;
    assert!(
        html.contains("Keyring can&#39;t tell if the role was turned off"),
        "{html}"
    );
    // A refusal is a refusal, and says so on My access. Waiting is neither.
    let signed_in = w.cookie.clone();
    for (status, body, says) in [
        (
            403,
            serde_json::json!({"error": {"code": "AuthorizationFailed", "message": "private"}}),
            "PIM didn&#39;t turn the role off. Azure gave the code AuthorizationFailed.",
        ),
        (
            201,
            serde_json::json!({"properties": {"status": "Denied"}}),
            "PIM didn&#39;t turn the role off. It answered Denied.",
        ),
        (
            201,
            serde_json::json!({"properties": {"status": "PendingApproval"}}),
            "Someone has to approve it first, so the role is still on.",
        ),
        (
            201,
            serde_json::json!({"properties": {"status": "Revoked"}}),
            "Role turned off.",
        ),
        (
            400,
            serde_json::json!({"error": {"code": "ActiveDurationTooShort", "message": "x"}}),
            "PIM keeps a role on for its first five minutes, so it&#39;s still on.",
        ),
    ] {
        reply(&w, status, body);
        let res = w.post("/v/kv-test/my-access/deactivate", &off).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let flash = support::flash_cookie(&res).expect("a message");
        w.cookie = format!("{signed_in}; {flash}");
        let (_, html) = w.page("/v/kv-test/my-access").await;
        assert!(html.contains(says), "{html}");
    }
}

/// Turning a role off starts with finding it among those that are on. When
/// that can't be read nothing is asked of PIM, and the page says why.
#[tokio::test]
async fn a_role_that_cant_be_looked_up_isnt_turned_off() {
    use support::fault::{Broken, Fault};
    let w = eligible(pim_rules("PT8H", true, false, false)).await;
    let off = [("role", SECRETS_USER), ("scope", VAULT)];
    for (how, status, says) in [
        (403, StatusCode::FORBIDDEN, "You don&#39;t have access"),
        (500, StatusCode::BAD_GATEWAY, "Azure"),
    ] {
        let list = Fault::at("/roleAssignmentScheduleInstances", Broken::Status(how));
        *w.arm.state.fault.lock().unwrap() = Some(list);
        let res = w.post("/v/kv-test/my-access/deactivate", &off).await;
        assert_eq!(res.status(), status);
        let html = body_text(res).await;
        assert!(
            html.contains(says) && !html.contains("turned off"),
            "{html}"
        );
        assert!(w.arm.state.authz.lock().unwrap().pim.requests.is_empty());
    }
}

#[tokio::test]
async fn duration_above_the_maximum_is_refused_on_the_server() {
    let w = eligible(pim_rules("PT7H", true, false, false)).await;
    for minutes in ["480", "100000", "-1", "0", "abc", ""] {
        let res = w.post(FORM, &form_fields(&[("minutes", minutes)])).await;
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY, "{minutes}");
        let html = body_text(res).await;
        let most = "PIM allows this role for up to 7 hours. Pick a shorter time.";
        let long = minutes.parse::<u32>().is_ok_and(|m| m > 420);
        assert_eq!(html.contains(most), long, "{minutes}: {html}");
    }
    assert!(puts(&w).is_empty());
    // Settings that can't be read: 8 hours at most.
    w.arm.state.authz.lock().unwrap().pim.policy_status = Some(403);
    let res = w.post(FORM, &form_fields(&[("minutes", "540")])).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    // That is Keyring's limit, not one of PIM's that it knows.
    let html = body_text(res).await;
    assert!(html.contains("Pick a time of up to 8 hours."), "{html}");
    let res = w.post(FORM, &form_fields(&[("minutes", "480")])).await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn hostile_justification_is_cleaned_or_refused() {
    let w = eligible(pim_rules("PT8H", true, false, false)).await;
    let res = w
        .post(
            FORM,
            &form_fields(&[(
                "justification",
                "Fix\u{202E} prod\r\nFORGED=1\u{0000}\u{200B} now",
            )]),
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        puts(&w)[0].1["properties"]["justification"],
        "Fix prod FORGED=1 now"
    );
    for bad in [
        "abc",
        "\u{0007}\u{0007}\u{0007}\u{0007}\u{0007}\u{0007}",
        &"x".repeat(201),
    ] {
        let res = w.post(FORM, &form_fields(&[("justification", bad)])).await;
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY, "{bad:?}");
    }
    let res = w
        .post(FORM, &form_fields(&[("ticket_number", &"9".repeat(65))]))
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(puts(&w).len(), 1);
    // Not eligible for a role named in the form: nothing sent.
    let res = w
        .post(FORM, &form_fields(&[("role", support::CERT_OFFICER)]))
        .await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let res = w.post(FORM, &form_fields(&[("role", "../../x")])).await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert_eq!(puts(&w).len(), 1);
}

#[tokio::test]
async fn forged_and_cross_site_posts_are_refused() {
    use tower::ServiceExt;
    let w = eligible(pim_rules("PT8H", false, false, false)).await;
    for (path, fields) in [
        (FORM, form_fields(&[])),
        (
            "/v/kv-test/my-access/deactivate",
            vec![("role", SECRETS_USER), ("scope", RG)],
        ),
    ] {
        for (csrf, origin) in [
            ("forged", "http://localhost:3000"),
            (w.csrf.as_str(), "https://evil.example"),
        ] {
            let mut all = vec![("csrf", csrf)];
            all.extend_from_slice(&fields);
            let body: String = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(all)
                .finish();
            let req = axum::http::Request::post(path)
                .header("origin", origin)
                .header("cookie", &w.cookie)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(axum::body::Body::from(body))
                .unwrap();
            let res = w.app.clone().oneshot(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::FORBIDDEN, "{path} {origin}");
        }
    }
    assert!(puts(&w).is_empty());
}

#[tokio::test]
async fn my_access_lists_roles_and_deactivates() {
    let w = world().await;
    let end = support::rfc3339_utc(support::now_unix() + 130 * 60);
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.pim.active = vec![
            (
                VAULT.into(),
                SECRETS_USER.into(),
                "Activated".into(),
                Some(end),
            ),
            (
                "/subscriptions/sub-a".into(),
                support::CERT_OFFICER.into(),
                "Assigned".into(),
                None,
            ),
            (
                "/subscriptions/sub-b".into(),
                SECRETS_USER.into(),
                "Activated".into(),
                None,
            ),
            (
                VAULT.into(),
                support::READER_ROLE.into(),
                "Assigned".into(),
                None,
            ),
        ];
        m.pim.eligible = vec![(RG.into(), SECRETS_USER.into(), SCHEDULE.into())];
    }
    let (status, html) = w.page("/v/kv-test/my-access").await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(
        html.contains("aria-current=\"page\">My access</a>"),
        "in the vault's navigation"
    );
    assert!(
        html.contains("Key Vault Secrets User <span class=\"badge badge-ok\">Activated</span>"),
        "{html}"
    );
    assert!(
        html.contains("2 hours 9 minutes left") || html.contains("2 hours 10 minutes left"),
        "{html}"
    );
    assert!(html.contains("Key Vault Certificates Officer"));
    assert!(html.contains("No end date"));
    assert!(!html.contains(">Reader<"), "not a Key Vault data role");
    assert_eq!(
        html.matches(">Deactivate<").count(),
        1,
        "only the PIM activation"
    );
    assert!(
        html.contains(&format!("{FORM}?role={SECRETS_USER}")),
        "eligible row offers Activate"
    );

    let res = w
        .post(
            "/v/kv-test/my-access/deactivate",
            &[("role", SECRETS_USER), ("scope", VAULT)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&res), "/v/kv-test/my-access");
    let sent = puts(&w);
    assert_eq!(sent.len(), 1);
    assert!(sent[0].0.starts_with(&format!(
        "{VAULT}/providers/Microsoft.Authorization/roleAssignmentScheduleRequests/"
    )));
    let p = &sent[0].1["properties"];
    assert_eq!(p["requestType"], "SelfDeactivate");
    assert_eq!(p["principalId"], support::USER_OID);
    assert!(p.get("scheduleInfo").is_none() && p.get("justification").is_none());

    // Only a role PIM lists as activated for this person here can be
    // turned off: a permanent one, another vault's, or a made-up scope
    // sends nothing.
    for (role, scope) in [
        (support::CERT_OFFICER, "/subscriptions/sub-a"),
        (SECRETS_USER, "/subscriptions/sub-b"),
        (SECRETS_USER, "/subscriptions/sub-a/x/../y"),
        ("not-a-guid", VAULT),
    ] {
        let res = w
            .post(
                "/v/kv-test/my-access/deactivate",
                &[("role", role), ("scope", scope)],
            )
            .await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "{role} {scope}");
    }
    assert_eq!(puts(&w).len(), 1);
}

#[tokio::test]
async fn my_access_without_pim() {
    let w = world().await;
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.pim.eligible_status = Some(400);
    }
    let (status, html) = w.page("/v/kv-test/my-access").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("PIM isn&#39;t available here"), "{html}");
    assert!(!html.contains("private Azure detail"));
}

const SUB: &str = "/subscriptions/sub-a";
/// A management group whose ID is longer than the subscription's.
const MG: &str =
    "/providers/Microsoft.Management/managementGroups/a-very-long-management-group-name";
const ROOT_MG: &str = "/providers/Microsoft.Management/managementGroups/root";

/// The scope the one schedule request was sent to.
fn put_scope(w: &support::World) -> String {
    let sent = puts(w);
    assert_eq!(sent.len(), 1, "one request sent");
    sent[0]
        .0
        .split("/providers/Microsoft.Authorization/roleAssignmentScheduleRequests/")
        .next()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn activates_at_the_nearest_scope_not_the_longest_id() {
    // Eligible at the subscription and at a management group with a longer
    // ID: the subscription is nearer the vault, so the role is turned on
    // there, not for everything under the management group.
    for (offered, want) in [
        (vec![SUB, MG], SUB),
        (vec![MG, SUB], SUB),
        (vec![ROOT_MG, MG, SUB, RG], RG),
        (vec![MG, RG, VAULT, SUB], VAULT),
        // Only a management group on offer: it is used, as ARM returned it.
        (vec![MG], MG),
    ] {
        let w = eligible(pim_rules("PT8H", true, false, false)).await;
        w.arm.state.authz.lock().unwrap().pim.eligible = offered
            .iter()
            .map(|s| {
                (
                    (*s).to_owned(),
                    SECRETS_USER.to_owned(),
                    SCHEDULE.to_owned(),
                )
            })
            .collect();
        // Open the form with no eligibility named, as an old link would:
        // it shows the nearest one, and posting what it shows uses it.
        let (status, form) = w
            .page(&format!(
                "{FORM}?role={SECRETS_USER}&back=/v/kv-test/secrets"
            ))
            .await;
        assert_eq!(status, StatusCode::OK);
        let shown = hidden_value(&form, "scope").expect("scope on the form");
        assert_eq!(shown.to_lowercase(), want.to_lowercase());
        let schedule = hidden_value(&form, "schedule").expect("schedule on the form");
        let res = w
            .post(
                FORM,
                &form_fields(&[("scope", &shown), ("schedule", &schedule)]),
            )
            .await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(put_scope(&w).to_lowercase(), want.to_lowercase());
    }
}

#[tokio::test]
async fn only_key_vault_roles_can_be_turned_on_or_off() {
    let w = eligible(pim_rules("PT8H", true, false, false)).await;
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        // Eligible for Owner and Reader as well, and Owner is on.
        m.pim
            .eligible
            .push((RG.into(), support::OWNER_ROLE.into(), SCHEDULE.into()));
        m.pim
            .eligible
            .push((RG.into(), support::READER_ROLE.into(), SCHEDULE.into()));
        m.pim.active = vec![(
            RG.into(),
            support::OWNER_ROLE.into(),
            "Activated".into(),
            None,
        )];
    }
    for role in [support::OWNER_ROLE, support::READER_ROLE] {
        // The form says there is nothing to activate, and reads nothing.
        let reads = pim_reads(&w);
        let (status, html) = w
            .page(&format!("{FORM}?role={role}&back=/v/kv-test/secrets"))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{role}");
        assert!(html.contains("Nothing to activate"));
        assert_eq!(pim_reads(&w), reads, "{role}: refused before any ARM call");
        // The post sends nothing.
        let res = w.post(FORM, &form_fields(&[("role", role)])).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "{role}");
        // Nor does turning it off.
        let res = w
            .post(
                "/v/kv-test/my-access/deactivate",
                &[("role", role), ("scope", RG)],
            )
            .await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "{role}");
    }
    assert!(puts(&w).is_empty(), "no request reached ARM");
    // The Key Vault role still works.
    let res = w.post(FORM, &form_fields(&[])).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(puts(&w).len(), 1);
}

#[tokio::test]
async fn a_role_that_is_not_a_guid_never_reaches_an_address() {
    let w = eligible(pim_rules("PT8H", true, false, false)).await;
    for role in [
        "x&back=https://evil.example",
        "../../secrets",
        "4633458b-17de-408a-b874-0445c86b69e6%26admin%3D1",
        "\"><script>",
    ] {
        // Step-up isn't set here, so the form is reached and refuses.
        let res = w.post(FORM, &form_fields(&[("role", role)])).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "{role}");
        let html = body_text(res).await;
        assert!(!html.contains("evil.example"), "{role}");
        assert!(!html.contains("<script>"), "{role}");
    }
    assert!(puts(&w).is_empty());
}

#[tokio::test]
async fn an_invisible_justification_is_refused() {
    let w = eligible(pim_rules("PT8H", true, false, false)).await;
    for only in ['\u{061C}', '\u{00AD}', '\u{E0041}', '\u{200B}', '\u{FE0F}'] {
        // Enough of them to pass a length check made before cleaning.
        let j = only.to_string().repeat(12);
        let res = w.post(FORM, &form_fields(&[("justification", &j)])).await;
        assert_eq!(
            res.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "U+{:04X}",
            only as u32
        );
        // Three letters padded out with invisible ones is still too
        // short: they become one space, and "ab c" is four characters.
        let padded = format!("ab{only}{only}{only}{only}c");
        let res = w
            .post(FORM, &form_fields(&[("justification", &padded)]))
            .await;
        assert_eq!(
            res.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "padded U+{:04X}",
            only as u32
        );
    }
    assert!(puts(&w).is_empty(), "nothing reached ARM");
}

#[tokio::test]
async fn hostile_values_from_arm_send_nothing() {
    // ARM is trusted, but what it returns still goes into a request
    // address and body. Anything that isn't a plain scope or ID is dropped.
    let good_schedule = SCHEDULE;
    for (scope, schedule) in [
        (
            "/subscriptions/sub-a/resourceGroups/rg-kv-test?x=1",
            good_schedule,
        ),
        (
            "/subscriptions/sub-a/resourceGroups/rg-kv-test%2F..%2F..",
            good_schedule,
        ),
        (
            "/subscriptions/sub-a/resourceGroups/../../providers/x",
            good_schedule,
        ),
        (
            "/subscriptions/sub-a/resourceGroups/rg-kv-test#frag",
            good_schedule,
        ),
        ("https://evil.example/subscriptions/sub-a", good_schedule),
        (RG, "/subscriptions/sub-a/providers/x?api-version=1"),
        (RG, "/subscriptions/sub-a/providers/..%2F..%2Fx"),
        (RG, "/subscriptions/sub-a/providers/../x"),
        (RG, "sched\r\nX-Injected: 1"),
    ] {
        let w = eligible(pim_rules("PT8H", true, false, false)).await;
        w.arm.state.authz.lock().unwrap().pim.eligible =
            vec![(scope.into(), SECRETS_USER.into(), schedule.into())];
        let res = w.post(FORM, &form_fields(&[])).await;
        assert!(
            res.status().is_client_error(),
            "{scope} {schedule}: {}",
            res.status()
        );
        assert!(
            puts(&w).is_empty(),
            "{scope} {schedule}: a request was sent"
        );
    }
}

#[tokio::test]
async fn hostile_role_definition_ids_from_arm_send_nothing() {
    let w = eligible(pim_rules("PT8H", true, false, false)).await;
    for id in [
        format!(
            "/subscriptions/sub-a/providers/Microsoft.Authorization/roleDefinitions/{SECRETS_USER}?x=1"
        ),
        format!("/subscriptions/sub-a/providers/../roleDefinitions/{SECRETS_USER}"),
        format!("https://evil.example/roleDefinitions/{SECRETS_USER}"),
        format!("/subscriptions/sub-a%2Fx/roleDefinitions/{SECRETS_USER}"),
    ] {
        w.arm.state.authz.lock().unwrap().pim.eligible_role_id = Some(id.clone());
        let res = w.post(FORM, &form_fields(&[])).await;
        assert!(res.status().is_client_error(), "{id}: {}", res.status());
        assert!(puts(&w).is_empty(), "{id}: a request was sent");
    }
}

#[tokio::test]
async fn an_acrs_challenge_with_step_up_set() {
    // Step-up asks for c1 before the form; PIM then asks for c2. Both end
    // up asked for at sign-in, and neither comes from the request.
    let w = support::world_with(&[("KEYRING_STEP_UP_AUTH_CONTEXT", "c1")]).await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.pim.eligible = vec![(RG.into(), SECRETS_USER.into(), SCHEDULE.into())];
        m.pim
            .policies
            .insert(SECRETS_USER.into(), pim_rules("PT8H", true, false, false));
    }
    // Without the step-up context the activation is stopped first: no
    // read of eligibility and no request.
    let res = w.post(FORM, &form_fields(&[])).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(body_text(res).await.contains("Confirm it&#39;s you"));
    assert!(puts(&w).is_empty());

    // With step-up met, PIM's own challenge is passed on.
    let id = w.cookie.split('=').nth(1).unwrap();
    let session = w.state.sessions.get(id).unwrap();
    session.set_sign_in_facts(keyring::auth::step_up::SignInFacts {
        acrs: vec!["c1".into()],
        auth_time: Some(keyring::auth::step_up::unix(std::time::SystemTime::now())),
    });
    reply(
        &w,
        400,
        serde_json::json!({"error": {"code": "RoleAssignmentRequestAcrsValidationFailed",
            "message": "&claims=%7B%22access_token%22%3A%7B%22acrs%22%3A%7B%22essential%22%3Atrue%2C%22value%22%3A%22c2%22%7D%7D%7D"}}),
    );
    let res = w.post(FORM, &form_fields(&[])).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let html = body_text(res).await;
    assert!(
        html.contains("PIM wants you to confirm it&#39;s you"),
        "{html}"
    );
    assert!(
        !html.contains("Fixing INC-42"),
        "the justification isn't carried into the sign-in link"
    );
    assert_eq!(puts(&w).len(), 1, "one request, refused by PIM");
    // The new sign-in takes the place of this one, so it asks for both: for
    // PIM's alone, the form would ask for a step-up again, and so on.
    let res = w.get("/auth/start?return_to=%2F").await;
    let url = url::Url::parse(&location(&res)).unwrap();
    let claims = url.query_pairs().find(|(k, _)| k == "claims").unwrap().1;
    let claims: serde_json::Value = serde_json::from_str(&claims).unwrap();
    assert_eq!(claims["access_token"]["acrs"]["value"], "c2");
    assert_eq!(claims["id_token"]["acrs"]["value"], "c1");
}

/// A second schedule, for the same role at the subscription.
const SUB_SCHEDULE: &str = "/subscriptions/sub-a/providers/Microsoft.Authorization/roleEligibilitySchedules/c2588559-3dd7-5dfc-a4c5-65b313b9a524";
const VAULT_SCHEDULE: &str = "/subscriptions/sub-a/providers/Microsoft.Authorization/roleEligibilitySchedules/d3699660-4ee8-6e0d-b5d6-76c424cab635";

#[tokio::test]
async fn activation_is_tied_to_the_eligibility_the_form_showed() {
    let w = eligible(pim_rules("PT8H", true, false, false)).await;
    // Eligible at the vault and at the subscription: the form shows the
    // vault, the nearer one.
    w.arm.state.authz.lock().unwrap().pim.eligible = vec![
        (VAULT.into(), SECRETS_USER.into(), VAULT_SCHEDULE.into()),
        (SUB.into(), SECRETS_USER.into(), SUB_SCHEDULE.into()),
    ];
    let (status, form) = w
        .page(&format!(
            "{FORM}?role={SECRETS_USER}&back=/v/kv-test/secrets"
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    let scope = hidden_value(&form, "scope").unwrap();
    let schedule = hidden_value(&form, "schedule").unwrap();
    assert_eq!(scope.to_lowercase(), VAULT.to_lowercase());
    assert!(form.contains("the vault kv-test"), "{form}");

    // A link made for one that has gone opens on the nearest, and says so.
    for (schedule, changed) in [(VAULT_SCHEDULE, false), ("/subscriptions/sub-a/gone", true)] {
        let link = format!("{FORM}?role={SECRETS_USER}&scope={VAULT}&schedule={schedule}");
        let (_, html) = w.page(&link).await;
        assert_eq!(
            html.contains("Your eligible roles changed"),
            changed,
            "{html}"
        );
    }

    // The vault eligibility goes before the form is posted. Only the
    // subscription is left: nothing is sent, and the form comes back
    // showing the subscription and saying it changed.
    w.arm.state.authz.lock().unwrap().pim.eligible =
        vec![(SUB.into(), SECRETS_USER.into(), SUB_SCHEDULE.into())];
    let posted = form_fields(&[("scope", &scope), ("schedule", &schedule)]);
    let res = w.post(FORM, &posted).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let again = body_text(res).await;
    assert!(puts(&w).is_empty(), "nothing was sent to a broader scope");
    assert!(again.contains("Your eligible roles changed"), "{again}");
    assert!(again.contains("whole subscription"), "{again}");
    assert_eq!(
        hidden_value(&again, "scope").unwrap().to_lowercase(),
        SUB.to_lowercase()
    );
    // What was typed is kept for the second go.
    assert!(again.contains("Fixing INC-42 in production"));

    // Posting what the new form shows is the confirmation: it goes to
    // the subscription, as shown.
    let res = w
        .post(
            FORM,
            &form_fields(&[("scope", SUB), ("schedule", SUB_SCHEDULE)]),
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(put_scope(&w).to_lowercase(), SUB.to_lowercase());
}

#[tokio::test]
async fn a_post_that_does_not_name_its_eligibility_sends_nothing() {
    let w = eligible(pim_rules("PT8H", true, false, false)).await;
    for (scope, schedule) in [
        // None named, as a hand-made post would be.
        ("", ""),
        // Same scope, another schedule: the eligibility was replaced.
        (RG, SUB_SCHEDULE),
        // Same schedule, another scope.
        (SUB, SCHEDULE),
        // Not plain ARM values: never used, never echoed as a target.
        (
            "/subscriptions/sub-a/resourceGroups/rg-kv-test?x=1",
            SCHEDULE,
        ),
        ("https://evil.example/subscriptions/sub-a", SCHEDULE),
        (RG, "/a/../b"),
    ] {
        let res = w
            .post(
                FORM,
                &form_fields(&[("scope", scope), ("schedule", schedule)]),
            )
            .await;
        assert_eq!(
            res.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{scope} {schedule}"
        );
        let html = body_text(res).await;
        assert!(html.contains("Your eligible roles changed"), "{scope}");
        // The form that comes back names what ARM lists, not what was posted.
        assert_eq!(
            hidden_value(&html, "scope").unwrap().to_lowercase(),
            RG.to_lowercase(),
            "{scope}"
        );
        assert!(!html.contains("evil.example"));
    }
    assert!(puts(&w).is_empty(), "nothing reached ARM");
}

#[tokio::test]
async fn my_access_links_name_their_eligibility() {
    let w = world().await;
    w.arm.state.authz.lock().unwrap().pim.eligible = vec![
        (VAULT.into(), SECRETS_USER.into(), VAULT_SCHEDULE.into()),
        (SUB.into(), SECRETS_USER.into(), SUB_SCHEDULE.into()),
    ];
    let (status, html) = w.page("/v/kv-test/my-access").await;
    assert_eq!(status, StatusCode::OK);
    let enc = |s: &str| s.replace('/', "%2F");
    for (scope, schedule) in [(VAULT, VAULT_SCHEDULE), (SUB, SUB_SCHEDULE)] {
        let link = format!(
            "{FORM}?role={SECRETS_USER}&#38;scope={}&#38;schedule={}",
            enc(scope),
            enc(schedule)
        );
        assert!(html.contains(&link), "{scope}: {html}");
    }
    // The subscription's link opens the form on the subscription, even
    // though the vault's is nearer.
    let (status, form) = w
        .page(&format!(
            "{FORM}?role={SECRETS_USER}&scope={}&schedule={}&back=/v/kv-test/my-access",
            enc(SUB),
            enc(SUB_SCHEDULE)
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        hidden_value(&form, "scope").unwrap().to_lowercase(),
        SUB.to_lowercase()
    );
    assert!(!form.contains("Your eligible roles changed"));
}

#[tokio::test]
async fn an_active_key_vault_role_is_listed_when_its_definition_cannot_be_read() {
    let w = world().await;
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.pim.active = vec![
            (VAULT.into(), SECRETS_USER.into(), "Activated".into(), None),
            (
                VAULT.into(),
                "11111111-2222-3333-4444-555555555555".into(),
                "Assigned".into(),
                None,
            ),
        ];
        // No role definition can be read.
        m.definitions_status = Some(403);
    }
    let (status, html) = w.page("/v/kv-test/my-access").await;
    assert_eq!(status, StatusCode::OK);
    // The built-in role is known by its GUID: named, and can be turned off.
    assert!(
        html.contains("Key Vault Secrets User <span class=\"badge badge-ok\">Activated</span>"),
        "{html}"
    );
    assert_eq!(html.matches(">Deactivate<").count(), 1);
    // The other one can't be told apart, so the page says so.
    assert!(html.contains("This list may be incomplete"), "{html}");
    assert!(!html.contains("No Key Vault role that reaches this vault is on"));
}

#[tokio::test]
async fn already_on_names_no_duration() {
    let w = eligible(pim_rules("PT8H", true, false, false)).await;
    reply(
        &w,
        409,
        serde_json::json!({"error": {"code": "RoleAssignmentExists", "message": "x"}}),
    );
    let res = w.post(FORM, &form_fields(&[("minutes", "60")])).await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = body_text(res).await;
    assert!(html.contains("This role is already on"), "{html}");
    assert!(html.contains("was already on"), "{html}");
    // Azure says the same of one that is only now being turned off.
    assert!(html.contains("Azure may still be ending it"), "{html}");
    assert!(!html.contains("for 1 hour"), "{html}");
}

/// Asked for twice, from two tabs or by two clicks.
#[tokio::test]
async fn a_role_asked_for_already_is_waiting_not_refused() {
    for (status, code) in [
        (400, "PendingRoleAssignmentRequest"),
        (409, "RoleAssignmentRequestExists"),
    ] {
        for approval in [true, false] {
            let w = eligible(pim_rules("PT8H", true, false, approval)).await;
            reply(
                &w,
                status,
                serde_json::json!({"error": {"code": code, "message": "x"}}),
            );
            let res = w.post(FORM, &form_fields(&[])).await;
            assert_eq!(res.status(), StatusCode::OK, "{code}");
            let html = body_text(res).await;
            assert!(html.contains("You&#39;ve asked for this already"), "{html}");
            assert_eq!(html.contains("is waiting for approval"), approval, "{html}");
            assert_eq!(
                html.contains("PIM is still working on"),
                !approval,
                "{html}"
            );
            assert!(!html.contains("refused"), "{html}");
        }
        // Without PIM's settings it is one or the other.
        let w = eligible(pim_rules("PT8H", true, false, false)).await;
        w.arm.state.authz.lock().unwrap().pim.policy_status = Some(500);
        let body = serde_json::json!({"error": {"code": code, "message": "x"}});
        reply(&w, status, body);
        let html = body_text(w.post(FORM, &form_fields(&[])).await).await;
        assert!(html.contains("You&#39;ve asked for this already"), "{html}");
        for sure in ["is waiting for approval", "PIM is still working on"] {
            assert!(!html.contains(sure), "{sure}: {html}");
        }
    }
}

/// What PIM's settings are isn't said when they couldn't be read.
#[tokio::test]
async fn settings_that_werent_read_are_not_guessed_at() {
    let w = eligible(pim_rules("PT8H", true, false, false)).await;
    let (_, form) = w.page(&format!("{FORM}?role={SECRETS_USER}")).await;
    assert!(form.contains("as PIM allows for this role"), "{form}");
    w.arm.state.authz.lock().unwrap().pim.policy_status = Some(500);
    let (_, form) = w.page(&format!("{FORM}?role={SECRETS_USER}")).await;
    assert!(
        form.contains("couldn't read this role's PIM settings"),
        "{form}"
    );
    assert!(!form.contains("as PIM allows for this role"), "{form}");
    let body =
        serde_json::json!({"error": {"code": "RoleAssignmentRequestExists", "message": "x"}});
    reply(&w, 409, body);
    let html = body_text(w.post(FORM, &form_fields(&[])).await).await;
    assert!(html.contains("You&#39;ve asked for this already"), "{html}");
    assert!(html.contains("It may be waiting for approval"), "{html}");
    assert!(!html.contains("is waiting for approval"), "{html}");
}

/// Azure keeps role assignments on a vault that goes by access policies, where
/// they open nothing.
#[tokio::test]
async fn on_an_access_policy_vault_no_role_is_offered() {
    for rbac in [true, false] {
        let w = eligible(pim_rules("PT8H", true, false, false)).await;
        *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", rbac)];
        let (_, html) = w.page("/v/kv-test/my-access").await;
        assert!(html.contains("Key Vault Secrets User"), "{html}");
        assert_eq!(html.contains(">Activate<"), rbac, "{html}");
        assert_eq!(
            html.contains("none of the roles below opens"),
            !rbac,
            "{html}"
        );
    }
}

#[tokio::test]
async fn more_roles_than_the_lookup_limit_says_the_list_may_be_incomplete() {
    let w = world().await;
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        // 60 other roles, all readable and none a Key Vault role, plus an
        // activated Key Vault role. Only 50 definitions are looked up.
        let mut active = vec![(
            VAULT.to_owned(),
            SECRETS_USER.to_owned(),
            "Activated".to_owned(),
            None,
        )];
        for n in 0..60 {
            let guid = format!("aaaaaaaa-0000-0000-0000-{n:012}");
            m.roles
                .insert(guid.clone(), (format!("Other role {n}"), vec![]));
            active.push((VAULT.to_owned(), guid, "Assigned".to_owned(), None));
        }
        m.pim.active = active;
    }
    let (status, html) = w.page("/v/kv-test/my-access").await;
    assert_eq!(status, StatusCode::OK);
    // The ten past the limit weren't looked up, and the page says so.
    assert!(
        html.contains("This list may be incomplete") && html.contains("10 of your roles"),
        "{html}"
    );
    // The Key Vault role is listed whatever the limit.
    assert!(
        html.contains("Key Vault Secrets User <span class=\"badge badge-ok\">Activated</span>"),
        "{html}"
    );
    assert_eq!(html.matches(">Deactivate<").count(), 1);

    // At the limit, with every definition read, there is no note.
    w.arm.state.authz.lock().unwrap().pim.active.truncate(51);
    let (_, html) = w.page("/v/kv-test/my-access").await;
    assert!(!html.contains("This list may be incomplete"), "{html}");
}

/// The part of My access between two headings.
fn section<'a>(html: &'a str, from: &str, to: &str) -> &'a str {
    let start = html.find(from).unwrap_or(html.len());
    let rest = &html[start..];
    let body = rest.len().min(from.len());
    &rest[..rest[body..].find(to).map_or(rest.len(), |i| i + body)]
}

#[tokio::test]
async fn an_assignment_that_starts_later_is_not_on_now() {
    let w = world().await;
    let starts = support::now_unix() + 86_400;
    let ends = starts + 2 * 3600;
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.pim.active = vec![(
            VAULT.into(),
            SECRETS_USER.into(),
            "Activated".into(),
            Some(support::rfc3339_utc(ends)),
        )];
        m.pim.active_starts = vec![Some(support::rfc3339_utc(starts))];
    }
    let (status, html) = w.page("/v/kv-test/my-access").await;
    assert_eq!(status, StatusCode::OK);
    let on_now = section(&html, "<h2>On now</h2>", "<h2>");
    assert!(
        on_now.contains("No Key Vault role that reaches this vault is on for you"),
        "{on_now}"
    );
    assert!(!html.contains(">Deactivate<"), "{html}");
    let later = section(&html, "<h2>Starting later</h2>", "<h2>Eligible</h2>");
    assert!(later.contains("Key Vault Secrets User"), "{html}");
    assert!(
        later.contains(&format!(
            "Starts {}",
            keyring::dates::format_datetime(starts)
        )),
        "{later}"
    );
    // A post naming it sends nothing: it isn't on yet.
    let res = w
        .post(
            "/v/kv-test/my-access/deactivate",
            &[("role", SECRETS_USER), ("scope", VAULT)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert!(puts(&w).is_empty());

    // Once it has started, it is on now.
    w.arm.state.authz.lock().unwrap().pim.active_starts =
        vec![Some(support::rfc3339_utc(support::now_unix() - 5 * 60))];
    let (_, html) = w.page("/v/kv-test/my-access").await;
    assert!(!html.contains("<h2>Starting later</h2>"), "{html}");
    assert_eq!(html.matches(">Deactivate<").count(), 1, "{html}");
}

#[tokio::test]
async fn an_unreadable_start_time_is_not_on_now() {
    let w = world().await;
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.pim.active = vec![(VAULT.into(), SECRETS_USER.into(), "Activated".into(), None)];
        m.pim.active_starts = vec![Some("next Tuesday".into())];
        m.pim.eligible = vec![(RG.into(), SECRETS_USER.into(), SCHEDULE.into())];
        m.pim.eligible_start = Some("soon".into());
    }
    let (status, html) = w.page("/v/kv-test/my-access").await;
    assert_eq!(status, StatusCode::OK);
    assert!(!html.contains(">Deactivate<"), "{html}");
    assert!(!html.contains(&format!("{FORM}?role=")), "{html}");
    assert!(html.contains("2 of your roles aren&#39;t shown"), "{html}");
    assert!(html.contains("couldn&#39;t read"), "{html}");
}

#[tokio::test]
async fn an_eligibility_that_starts_later_offers_no_activate() {
    let w = eligible(pim_rules("PT8H", true, false, false)).await;
    let starts = support::now_unix() + 2 * 86_400;
    w.arm.state.authz.lock().unwrap().pim.eligible_start = Some(support::rfc3339_utc(starts));
    let (_, html) = w.page("/v/kv-test/my-access").await;
    assert!(!html.contains(&format!("{FORM}?role=")), "{html}");
    assert!(
        html.contains(&format!(
            "Eligible from {}",
            keyring::dates::format_datetime(starts)
        )),
        "{html}"
    );
    // Nor on the 403 page, and a post for it sends nothing.
    let refused = refused_page(&w).await;
    assert!(
        !refused.contains("Activate Key Vault Secrets User"),
        "{refused}"
    );
    let _ = w.post(FORM, &form_fields(&[])).await;
    assert!(puts(&w).is_empty());
}

#[tokio::test]
async fn a_failed_request_read_says_so() {
    let w = eligible(pim_rules("PT8H", true, false, true)).await;
    w.arm.state.authz.lock().unwrap().pim.pending_status = Some(403);
    let (status, html) = w.page("/v/kv-test/my-access").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains(
            "Requests waiting for approval aren&#39;t listed: you can&#39;t read them here."
        ),
        "{html}"
    );
    assert!(!html.contains("private Azure detail"));
}

#[tokio::test]
async fn a_waiting_request_is_shown_when_eligibility_cannot_be_read() {
    let w = world().await;
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.pim.eligible_status = Some(403);
        m.pim.pending = vec![
            (RG.into(), SECRETS_USER.into(), "PendingApproval".into()),
            // Not a Key Vault role: not on this page.
            (
                RG.into(),
                support::OWNER_ROLE.into(),
                "PendingApproval".into(),
            ),
        ];
    }
    let (status, html) = w.page("/v/kv-test/my-access").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Eligible roles aren&#39;t listed"), "{html}");
    let waiting = section(&html, "<h2>Waiting for approval</h2>", "</table>");
    assert!(waiting.contains("Key Vault Secrets User"), "{html}");
    assert_eq!(waiting.matches("<tr>").count(), 2, "header and one row");
    assert!(html.contains("portal.azure.com"));
}

/// What My access says when there is nothing odd about the roles, when one
/// has yet to start, and when Azure won't list the active ones.
#[tokio::test]
async fn my_access_says_only_what_is_so() {
    let w = world().await;
    let (_, html) = w.page("/v/kv-test/my-access").await;
    assert!(!html.contains("roles aren&#39;t shown"), "{html}");
    let later = support::rfc3339_utc(support::now_unix() + 3 * 86_400);
    let end = support::rfc3339_utc(support::now_unix() + 9 * 86_400);
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.pim.active = vec![(
            VAULT.into(),
            SECRETS_USER.into(),
            "Activated".into(),
            Some(end),
        )];
        m.pim.active_starts = vec![Some(later)];
        // The same request twice, as when somebody asks again.
        let ask = |scope: &str| {
            let waiting = "PendingApproval";
            (
                scope.to_owned(),
                support::CERT_OFFICER.into(),
                waiting.into(),
            )
        };
        m.pim.pending = vec![ask(VAULT), ask(&VAULT.to_uppercase()), ask(RG)];
    }
    let (_, html) = w.page("/v/kv-test/my-access").await;
    assert!(html.contains("Starting later"), "{html}");
    assert!(!html.contains(">Deactivate<"), "{html}");
    let waiting = html.split("Waiting for approval</h2>").nth(1).unwrap();
    let rows = waiting.split("</table>").next().unwrap();
    assert_eq!(rows.matches("<tr").count(), 1 + 2, "a head and two: {rows}");
}

/// Turning a role on or off is in the audit log as what PIM did about it,
/// with the role, where it is, for how long, and why.
#[tokio::test]
async fn the_event_for_a_role_says_what_pim_did() {
    use crate::audit_truth::{audited, events};
    let ingest = support::ingestion::start().await;
    let identity = support::start_identity().await;
    let w = ready(audited(&ingest, &identity).await);
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.pim.eligible = vec![(RG.into(), SECRETS_USER.into(), SCHEDULE.into())];
        let rules = pim_rules("PT8H", true, true, false);
        m.pim.policies.insert(SECRETS_USER.into(), rules);
        let end = support::rfc3339_utc(support::now_unix() + 3600);
        let on = (VAULT.into(), SECRETS_USER.into(), "Activated".into());
        m.pim.active = vec![(on.0, on.1, on.2, Some(end))];
    }
    let is = |status: &str| serde_json::json!({"properties": {"status": status}});
    let error = |code: &str| serde_json::json!({"error": {"code": code, "message": "x"}});
    let on = form_fields(&[("ticket_system", "Jira"), ("ticket_number", "INC-42")]);
    let off = vec![("role", SECRETS_USER), ("scope", VAULT)];
    let unknown = keyring::audit::OUTCOME_UNKNOWN;
    for (status, body, outcome, code) in [
        (201, is("Provisioned"), "success", ""),
        (201, is("PendingApproval"), "success", "PendingApproval"),
        (201, is("Denied"), "denied", "Denied"),
        (201, is("SomethingNew"), "failed", unknown),
        (
            403,
            error("AuthorizationFailed"),
            "denied",
            "AuthorizationFailed",
        ),
        (500, error("InternalServerError"), "failed", unknown),
    ] {
        for (path, form, action) in [
            (FORM, &on, "role.activate"),
            ("/v/kv-test/my-access/deactivate", &off, "role.deactivate"),
        ] {
            let skip = ingest.state.rows().len();
            reply(&w, status, body.clone());
            w.post(path, form).await;
            let rows = events(&w, &ingest, skip, 1).await;
            let row = &rows[0];
            let what = format!("{action} {status} {body}: {rows:#?}");
            assert_eq!(rows.len(), 1, "{what}");
            let text = |column: &str| row[column].as_str().unwrap_or_default();
            assert_eq!(text("Action"), action, "{what}");
            let ended = (text("Outcome"), text("ReasonCode"));
            assert_eq!(ended, (outcome, code), "{what}");
            assert_eq!(text("Role"), SECRETS_USER, "{what}");
            assert_eq!(text("Vault"), "kv-test", "{what}");
            assert_eq!(text("ActorObjectId"), support::USER_OID, "{what}");
            if action == "role.activate" {
                assert_eq!(text("RoleScope"), RG, "{what}");
                assert_eq!(text("RoleDuration"), "PT1H", "{what}");
                assert_eq!(text("Reason"), "Fixing INC-42 in production", "{what}");
                assert_eq!(text("Ticket"), "Jira INC-42", "{what}");
            } else {
                assert_eq!(text("RoleScope"), VAULT, "{what}");
            }
        }
    }
    // A form about an eligibility that has changed asks PIM for nothing.
    let skip = ingest.state.rows().len();
    let sent = puts(&w).len();
    let old = form_fields(&[("schedule", "/subscriptions/sub-a/gone")]);
    w.post(FORM, &old).await;
    let rows = events(&w, &ingest, skip, 1).await;
    assert_eq!(rows[0]["Outcome"], "refused", "{rows:#?}");
    assert_eq!(rows[0]["ReasonCode"], "eligibility_changed", "{rows:#?}");
    assert_eq!(puts(&w).len(), sent);
}

/// With PIM's settings out of reach, the form asks for a reason, since PIM
/// may want one, and offers an hour, or the most there is when that's less.
#[tokio::test]
async fn the_form_starts_at_an_hour_and_asks_for_a_reason_when_unsure() {
    let link = format!("{FORM}?role={SECRETS_USER}");
    for (longest, first) in [("PT8H", "60"), ("PT30M", "30")] {
        let w = eligible(pim_rules(longest, true, false, false)).await;
        let (_, html) = w.page(&link).await;
        let picked = format!("<option value=\"{first}\" selected>");
        assert!(html.contains(&picked), "{longest}: {html}");
    }
    let w = eligible(pim_rules("PT8H", false, false, false)).await;
    w.arm.state.authz.lock().unwrap().pim.policies.clear();
    let res = w.post(FORM, &form_fields(&[("justification", "")])).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(html.contains("Say why you need the role"), "{html}");
    assert!(puts(&w).is_empty());
}

/// A role that PIM refused can be asked for again from the same page. One
/// that it took can't be asked for twice.
#[tokio::test]
async fn the_same_form_can_be_sent_again_only_after_a_refusal() {
    let w = eligible(pim_rules("PT8H", true, false, false)).await;
    let (_, html) = w.page(&format!("{FORM}?role={SECRETS_USER}")).await;
    let once = hidden_value(&html, "once").unwrap();
    let form = form_fields(&[("once", &once)]);
    let is = |status: &str| serde_json::json!({"properties": {"status": status}});
    for (answer, says) in [
        ("Denied", "refused"),
        ("Provisioned", "is on for"),
        ("Provisioned", "This form was sent already"),
    ] {
        reply(&w, 201, is(answer));
        let html = body_text(w.post(FORM, &form).await).await;
        assert!(html.contains(says), "{answer}: {html}");
    }
    assert_eq!(puts(&w).len(), 2);
}

/// An error from Azure isn't an answer. Someone whose roles couldn't be read
/// isn't sent to ask for one that they may have.
#[tokio::test]
async fn roles_that_couldnt_be_read_arent_said_to_be_missing() {
    let w = eligible(pim_rules("PT8H", true, false, false)).await;
    let link = format!("{FORM}?role={SECRETS_USER}");
    for (status, missing) in [(400, true), (403, true), (429, false), (500, false)] {
        w.arm.state.authz.lock().unwrap().pim.eligible_status = Some(status);
        let (_, asked) = w.page(&link).await;
        let sent = body_text(w.post(FORM, &form_fields(&[])).await).await;
        for html in [asked, sent] {
            assert_eq!(
                html.contains("Nothing to activate"),
                missing,
                "{status}: {html}"
            );
            let unread = "Keyring couldn&#39;t read your eligible roles";
            assert_eq!(html.contains(unread), !missing, "{status}: {html}");
            // Trying again is asking the same thing.
            let again = html.contains(&format!("href=\"{FORM}?role={SECRETS_USER}"));
            assert_eq!(again, !missing, "{status}: {html}");
        }
    }
    assert!(puts(&w).is_empty());
}

const ITEM: &str = "/subscriptions/sub-a/resourceGroups/rg-kv-test/providers/Microsoft.KeyVault/vaults/kv-test/secrets/db-password";

/// Somebody who may turn on a role for one secret alone. From its page they
/// are offered that, and from another's they aren't.
#[tokio::test]
async fn a_role_for_one_item_is_offered_from_that_item() {
    let w = eligible(pim_rules("PT8H", true, false, false)).await;
    w.kv.state.put("other", "VALUE-2");
    w.arm.state.authz.lock().unwrap().pim.eligible =
        vec![(ITEM.into(), SECRETS_USER.into(), SCHEDULE.into())];
    let offer = |name: &str| format!("/v/kv-test/secrets/{name}/reveal");
    let refused = async |name: &str| {
        let res = w.post(&offer(name), &[]).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        body_text(res).await
    };
    let activate = format!("href=\"{FORM}?role={SECRETS_USER}");
    assert!(!refused("other").await.contains(&activate));
    let html = refused("db-password").await;
    let link = html.split(&activate).nth(1).expect("Activate");
    let link = link.split('"').next().unwrap().replace("&#38;", "&");
    let (status, html) = w.page(&format!("{FORM}?role={SECRETS_USER}{link}")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("one item in this vault"), "{html}");
    // My access, from the item and from the vault.
    let mine = "/v/kv-test/my-access";
    let (_, html) = w
        .page(&format!(
            "{mine}?back=%2Fv%2Fkv-test%2Fsecrets%2Fdb-password"
        ))
        .await;
    assert!(
        section(&html, ">Eligible<", "</table>").contains("Activate<"),
        "{html}"
    );
    let (_, html) = w.page(mine).await;
    assert!(
        html.contains("You have no eligible PIM assignment"),
        "{html}"
    );
}

/// Without PIM, Azure still says which roles somebody holds. A role that they
/// have isn't one to ask for.
#[tokio::test]
async fn my_access_lists_held_roles_without_pim() {
    for (code, licensed) in [
        ("AadPremiumLicenseRequired", false),
        ("InternalServerError", true),
    ] {
        let w = ready(support::world_with(&[]).await);
        {
            let mut m = w.arm.state.authz.lock().unwrap();
            m.pim.active_fails = Some((if licensed { 500 } else { 400 }, code));
            m.pim.eligible_status = Some(400);
        }
        let held = support::share::Assigned {
            name: "11111111-0000-0000-0000-000000000001".into(),
            scope: RG.into(),
            role: SECRETS_USER.into(),
            principal_id: support::USER_OID.into(),
            principal_type: "User".into(),
            description: None,
        };
        w.arm.state.share.lock().unwrap().assignments.push(held);
        let (_, html) = w.page("/v/kv-test/my-access").await;
        let on = section(&html, ">On now<", "<h2>Eligible");
        assert!(on.contains("Key Vault Secrets User"), "{code}: {html}");
        assert_eq!(on.contains("No end date"), !licensed, "{code}: {on}");
        assert_eq!(on.contains("Not known"), licensed, "{code}: {on}");
        assert!(!html.contains("Active roles aren"), "{code}: {html}");
    }
}

/// PIM's settings can take their time. The form comes without them, as it does
/// when they can't be read.
#[tokio::test]
async fn slow_settings_dont_stop_the_form() {
    let w = eligible(pim_rules("PT2H", true, false, false)).await;
    let link = format!("{FORM}?role={SECRETS_USER}");
    let (_, html) = w.page(&link).await;
    assert!(html.contains("2 hours"), "{html}");
    w.arm.state.authz.lock().unwrap().pim.policies_delay = Duration::from_secs(6);
    let (status, html) = w.page(&link).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(html.contains("8 hours"), "{html}");
}

/// Turned on for one secret, a role is looked after on that secret's My
/// access: turning it off leads back there, where the rest of them are.
#[tokio::test]
async fn a_role_on_one_item_is_turned_off_from_that_items_page() {
    let w = world().await;
    w.arm.state.authz.lock().unwrap().pim.active = vec![(
        ITEM.into(),
        SECRETS_USER.into(),
        "Activated".into(),
        Some(support::rfc3339_utc(support::now_unix() + 3600)),
    )];
    let back = "/v/kv-test/secrets/db-password";
    let mine = "/v/kv-test/my-access?back=%2Fv%2Fkv-test%2Fsecrets%2Fdb-password";
    let (_, html) = w.page(mine).await;
    let form = section(&html, "/my-access/deactivate\"", "</form>");
    assert!(
        form.contains(&format!("name=\"back\" value=\"{back}\"")),
        "{form}"
    );
    let off = async |back: &str| {
        w.post(
            "/v/kv-test/my-access/deactivate",
            &[("role", SECRETS_USER), ("scope", ITEM), ("back", back)],
        )
        .await
    };
    assert_eq!(location(&off(back).await), mine);
    // Nowhere outside the vault.
    for other in [
        "",
        "https://evil.example/",
        "//evil.example",
        "/v/other/keys",
    ] {
        assert_eq!(
            location(&off(other).await),
            "/v/kv-test/my-access",
            "{other}"
        );
    }
    // Without a clear answer, that page is where to look.
    w.arm.state.share.lock().unwrap().pim_fail = Some((500, "InternalServerError"));
    let html = body_text(off(back).await).await;
    assert!(html.contains(&format!("href=\"{mine}\"")), "{html}");
}

/// The page that says a role is on, or waiting, leads to the same place.
#[tokio::test]
async fn the_result_leads_to_my_access_for_the_item() {
    let w = eligible(pim_rules("PT8H", true, false, false)).await;
    let mine = "href=\"/v/kv-test/my-access?back=%2Fv%2Fkv-test%2Fsecrets%2Fdb-password\"";
    for status in ["Provisioned", "PendingApproval"] {
        reply(
            &w,
            201,
            serde_json::json!({"properties": {"status": status, "requestType": "SelfActivate"}}),
        );
        let res = w.post(FORM, &form_fields(&[])).await;
        assert_eq!(res.status(), StatusCode::OK, "{status}");
        let html = body_text(res).await;
        assert!(html.contains(mine), "{status}: {html}");
    }
}

/// A role given to a management group, or to everything, reaches the vault.
#[tokio::test]
async fn my_access_without_pim_has_roles_from_above_the_subscription() {
    for scope in [MG, "/"] {
        let w = ready(support::world_with(&[]).await);
        w.arm.state.authz.lock().unwrap().pim.active_fails =
            Some((400, "AadPremiumLicenseRequired"));
        let held = support::share::Assigned {
            name: "11111111-0000-0000-0000-000000000001".into(),
            scope: scope.into(),
            role: SECRETS_USER.into(),
            principal_id: support::USER_OID.into(),
            principal_type: "User".into(),
            description: None,
        };
        w.arm.state.share.lock().unwrap().assignments.push(held);
        let (_, html) = w.page("/v/kv-test/my-access").await;
        let on = section(&html, ">On now<", "<h2>Eligible");
        assert!(on.contains("Key Vault Secrets User"), "{scope}: {html}");
    }
}

/// PIM can be too slow to wait for. What Azure says of the roles somebody has
/// still comes in time.
#[tokio::test]
async fn a_slow_pim_doesnt_hide_the_roles_somebody_has() {
    let w = ready(support::world_with(&[]).await);
    w.arm.state.authz.lock().unwrap().pim.active_delay = Duration::from_secs(30);
    let held = support::share::Assigned {
        name: "11111111-0000-0000-0000-000000000001".into(),
        scope: RG.into(),
        role: SECRETS_USER.into(),
        principal_id: support::USER_OID.into(),
        principal_type: "User".into(),
        description: None,
    };
    w.arm.state.share.lock().unwrap().assignments.push(held);
    let (status, html) = w.page("/v/kv-test/my-access").await;
    assert_eq!(status, StatusCode::OK);
    let on = section(&html, ">On now<", "<h2>Eligible");
    assert!(on.contains("Key Vault Secrets User"), "{html}");
    assert!(on.contains("Not known"), "{on}");
}

/// A certificate's private key is read from the secret of its name, so a role
/// on that secret is offered where the download is refused, and one on the
/// certificate alone isn't.
#[tokio::test]
async fn a_key_download_is_judged_at_the_certificates_secret() {
    let cert = format!("{VAULT}/certificates/web-tls");
    let secret = format!("{VAULT}/secrets/web-tls");
    let user = ROLES[2].1;
    for (scope, offered) in [(&secret, true), (&cert, false)] {
        let w = crate::hardening::seeded().await;
        *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
        w.kv.state.fail_each.lock().unwrap().push((
            axum::http::Method::GET,
            "/secrets/web-tls".into(),
            403,
            "ForbiddenByRbac",
        ));
        w.arm.state.authz.lock().unwrap().pim.eligible =
            vec![(scope.clone(), user.into(), SCHEDULE.into())];
        let res = w
            .post(
                "/v/kv-test/certificates/web-tls/download-key",
                &[("confirm_name", "web-tls")],
            )
            .await;
        let status = res.status();
        let html = body_text(res).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{html}");
        let activate = format!("href=\"{FORM}?role={user}");
        assert_eq!(html.contains(&activate), offered, "{scope}: {html}");
    }
}

/// The form has nothing to show without the list of roles that can be turned
/// on, so it waits as long as it can, and a list that never came isn't called
/// an error of Azure's.
#[tokio::test]
async fn a_form_whose_roles_never_came_says_that_it_took_too_long() {
    let w = eligible(pim_rules("PT8H", true, false, false)).await;
    // The vault's own address is known by now.
    w.page("/v/kv-test/my-access").await;
    w.arm.state.authz.lock().unwrap().pim.eligible_delay = Duration::from_secs(30);
    let (status, html) = w.page(&format!("{FORM}?role={SECRETS_USER}")).await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT, "{html}");
    assert!(html.contains("Azure took too long"), "{html}");
}

/// PIM's own list can have a role given for the whole tenant.
#[tokio::test]
async fn a_role_for_the_whole_tenant_is_on_too() {
    let w = world().await;
    w.arm.state.authz.lock().unwrap().pim.active =
        vec![("/".into(), SECRETS_USER.into(), "Activated".into(), None)];
    let (_, html) = w.page("/v/kv-test/my-access").await;
    let on = section(&html, ">On now<", "<h2>Eligible");
    assert!(on.contains("Key Vault Secrets User"), "{html}");
    assert!(!on.contains("Deactivate"), "{on}");
}

/// A role on one deleted secret is offered from its page.
#[tokio::test]
async fn a_role_on_a_deleted_item_is_offered_from_its_page() {
    let w = eligible(pim_rules("PT8H", true, false, false)).await;
    w.arm.state.authz.lock().unwrap().pim.eligible =
        vec![(ITEM.into(), SECRETS_USER.into(), SCHEDULE.into())];
    let (status, html) = w.page("/v/kv-test/secrets/-/deleted/db-password").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let link = format!("href=\"{FORM}?role={SECRETS_USER}");
    let link = section(&html, &link, "\"");
    assert!(
        link.contains("back=%2Fv%2Fkv-test%2Fsecrets%2F-%2Fdeleted%2Fdb-password"),
        "{link}: {html}"
    );
    // The page that asks before it is gone for good leads there too.
    let purge = support::world_with(&[("KEYRING_ALLOW_PURGE", "true")]).await;
    let purge = ready(purge);
    *purge.kv.state.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    let officer = ROLES[3].1;
    purge.arm.state.authz.lock().unwrap().pim.eligible =
        vec![(ITEM.into(), officer.into(), SCHEDULE.into())];
    let page = "/v/kv-test/secrets/-/deleted/db-password/purge";
    let (_, html) = purge.page(page).await;
    assert!(html.contains(&format!("{FORM}?role={officer}")), "{html}");
    // Turned on, it is looked after from there.
    w.arm.state.authz.lock().unwrap().pim.active =
        vec![(ITEM.into(), SECRETS_USER.into(), "Activated".into(), None)];
    let back = "/v/kv-test/secrets/-/deleted/db-password";
    let mine = keyring::auth::return_to::encode(back);
    let (_, html) = w.page(&format!("/v/kv-test/my-access?back={mine}")).await;
    assert!(html.contains("For the deleted secret <a"), "{html}");
    let form = section(&html, "/my-access/deactivate\"", "</form>");
    assert!(
        form.contains(&format!("name=\"back\" value=\"{back}\"")),
        "{html}"
    );
    let (_, html) = w.page("/v/kv-test/secrets/-/deleted/other").await;
    assert!(
        !html.contains(&format!("{FORM}?role={SECRETS_USER}")),
        "{html}"
    );
}

/// Turned on from My access, a role leads back there, and to nothing that was
/// refused.
#[tokio::test]
async fn a_role_turned_on_from_my_access_leads_back_to_it() {
    let w = eligible(pim_rules("PT8H", true, false, false)).await;
    let mine = "/v/kv-test/my-access";
    let res = w.post(FORM, &form_fields(&[("back", mine)])).await;
    let html = body_text(res).await;
    assert!(html.contains("Role turned on"), "{html}");
    assert!(!html.contains("Back to what you were doing"), "{html}");
    let button = format!("<a class=\"button\" href=\"{mine}\">My access</a>");
    assert!(html.contains(&button), "{html}");
}
