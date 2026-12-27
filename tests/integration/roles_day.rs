//! A long day of roles, against a PIM that keeps what it is asked: somebody
//! turns roles on and off, an approver decides, an admin gives and takes
//! eligibility, and time goes by. After each step My access lists what PIM
//! has, every answer says what PIM did, and a secret's page offers what the
//! roles now on allow.

use crate::bug_history_props::Rng;
use crate::support::{
    self, CERT_OFFICER, LivePim, LiveRole, SECRETS_USER, World, body_text, browser::untouched_form,
    now_unix, pim_rules, role_data_actions,
};

const VAULT: &str =
    "/subscriptions/sub-a/resourceGroups/rg-kv-test/providers/Microsoft.KeyVault/vaults/kv-test";
const SECRETS_OFFICER: &str = "b86a8fe4-44ce-4948-aee5-eccb2c155cd7";
const PAGE: &str = "/v/kv-test/my-access";
const ACTIVATE: &str = "/v/kv-test/my-access/activate";
const DEACTIVATE: &str = "/v/kv-test/my-access/deactivate";
const SECRET: &str = "/v/kv-test/secrets/db-password";

/// Where a role may be given, nearest first, with what the pages call it.
const SCOPES: [(&str, &str); 3] = [
    (VAULT, "The vault"),
    (
        "/subscriptions/sub-a/resourceGroups/rg-kv-test",
        "Resource group",
    ),
    ("/subscriptions/sub-a", "Subscription"),
];

/// A role, what PIM asks for to turn it on, and whether it reads values.
struct Role {
    id: &'static str,
    name: &'static str,
    most: i64,
    reason: bool,
    ticket: bool,
    approval: bool,
    reads: bool,
}

const ROLES: [Role; 3] = [
    Role {
        id: SECRETS_USER,
        name: "Key Vault Secrets User",
        most: 480,
        reason: false,
        ticket: false,
        approval: false,
        reads: true,
    },
    Role {
        id: SECRETS_OFFICER,
        name: "Key Vault Secrets Officer",
        most: 90,
        reason: true,
        ticket: false,
        approval: true,
        reads: true,
    },
    Role {
        id: CERT_OFFICER,
        name: "Key Vault Certificates Officer",
        most: 120,
        reason: true,
        ticket: true,
        approval: false,
        reads: false,
    },
];

fn role(id: &str) -> &'static Role {
    ROLES.iter().find(|r| r.id == id).unwrap()
}

/// The cells of each row of the table named by `caption`, as text.
fn rows(html: &str, caption: &str) -> Vec<Vec<String>> {
    let Some((_, table)) = html.split_once(&format!("id=\"{caption}\"")) else {
        return Vec::new();
    };
    let table = table.split("</table>").next().unwrap();
    let body = table.split_once("<tbody>").unwrap().1;
    let text = |cell: &str| {
        let (_, inside) = cell.split_once('>').unwrap();
        let outside_tags = inside
            .split('<')
            .map(|t| t.split_once('>').map_or(t, |(_, t)| t));
        let words = outside_tags.collect::<String>();
        words.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    body.split("<tr>")
        .skip(1)
        .map(|row| row.split("<t").skip(1).map(text).collect())
        .collect()
}

fn at(scope: &str) -> &'static str {
    let found = SCOPES.iter().find(|(s, _)| s.eq_ignore_ascii_case(scope));
    found.unwrap().1
}

type Eligible = Vec<(String, String, String)>;

fn state(w: &World) -> (LivePim, Eligible) {
    let m = w.arm.state.authz.lock().unwrap();
    (m.pim.live.clone().unwrap(), m.pim.eligible.clone())
}

fn change(w: &World, f: impl FnOnce(&mut LivePim)) {
    f(w.arm.state.authz.lock().unwrap().pim.live.as_mut().unwrap());
}

/// What Azure says the person may do follows the roles that are on.
fn follow(w: &World) {
    let mut m = w.arm.state.authz.lock().unwrap();
    let now = now_unix();
    let mut sets = vec![role_data_actions("Key Vault Reader")];
    let live = m.pim.live.as_ref().unwrap();
    let on = live.on.iter().filter(|a| a.is_on(now));
    sets.extend(on.map(|a| role_data_actions(role(&a.role).name)));
    m.permissions = Some(sets);
}

/// My access and the secret's page agree with PIM.
async fn agrees(w: &World, said: &str) {
    follow(w);
    let (pim, eligible) = state(w);
    let now = now_unix();
    let (status, html) = w.page(PAGE).await;
    assert_eq!(status, 200, "{said}");
    let sorted = |mut v: Vec<(String, String, bool)>| {
        v.sort();
        v
    };
    let named = |caption: &str, last: &str| {
        let rows = rows(&html, caption).into_iter();
        let read = rows.map(|c| {
            // On a narrow screen where it comes from is under the name.
            let name = c[0].trim_end_matches(&c[1]).trim_end();
            let name = name.trim_end_matches(" Activated").to_owned();
            // A button's name goes on with the role's.
            let has = |x: &String| x.ends_with(last) || x.starts_with(&format!("{last} "));
            (name, c[1].clone(), c.iter().any(has))
        });
        sorted(read.collect())
    };
    let is = |a: &LiveRole| (role(&a.role).name.to_owned(), at(&a.scope).to_owned());

    let on = pim.on.iter().filter(|a| a.is_on(now));
    let want = on.map(|a| (is(a).0, is(a).1, a.activated)).collect();
    assert_eq!(
        named("active-caption", "Deactivate"),
        sorted(want),
        "{said}: on now"
    );
    let later = pim.on.iter().filter(|a| a.from > now);
    let want = later.map(|a| (is(a).0, is(a).1, true)).collect();
    assert_eq!(named("upcoming-caption", ""), sorted(want), "{said}: later");

    let waits = |scope: &str, id: &str| {
        pim.requests
            .iter()
            .any(|r| r.scope == scope && r.role == id && r.status == "PendingApproval")
    };
    let on_here = |scope: &str, id: &str| {
        pim.on
            .iter()
            .any(|a| a.scope == scope && a.role == id && a.is_on(now))
    };
    for (last, is_it) in [("On now", 0), ("Waiting for approval", 1), ("Activate", 2)] {
        let want = eligible.iter().map(|(scope, id, _)| {
            let now = match (on_here(scope, id), waits(scope, id)) {
                (true, _) => 0,
                (_, true) => 1,
                _ => 2,
            };
            (role(id).name.to_owned(), at(scope).to_owned(), now == is_it)
        });
        let want = sorted(want.collect());
        assert_eq!(named("eligible-caption", last), want, "{said}: {last}");
    }
    let mut want: Vec<_> = pim
        .requests
        .iter()
        .filter(|r| r.status == "PendingApproval")
        .map(|r| (role(&r.role).name.to_owned(), at(&r.scope).to_owned(), true))
        .collect();
    want.dedup();
    assert_eq!(
        named("waiting-caption", ""),
        sorted(want),
        "{said}: waiting"
    );

    let (status, html) = w.page(SECRET).await;
    assert_eq!(status, 200, "{said}");
    let may = pim.on.iter().any(|a| a.is_on(now) && role(&a.role).reads);
    assert_eq!(
        !html.contains("id=\"reveal-needs\""),
        may,
        "{said}: Show value"
    );
}

/// The page that says a role is on sends its form again on a reload, or on
/// Back to it in Safari. A role that somebody has turned off stays off.
#[tokio::test]
async fn a_role_turned_off_isnt_turned_on_by_the_form_from_before() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.pim.live = Some(LivePim::default());
        let schedule = format!(
            "{VAULT}/providers/Microsoft.Authorization/roleEligibilitySchedules/{SECRETS_OFFICER}"
        );
        m.pim.eligible = vec![(VAULT.into(), SECRETS_USER.into(), schedule)];
        let rules = pim_rules("PT8H", false, false, false);
        m.pim.policies.insert(SECRETS_USER.into(), rules);
    }
    let (_, html) = w.page(PAGE).await;
    let link = html
        .split("class=\"button button-secondary\" href=\"")
        .nth(1)
        .unwrap();
    let link = link.split('"').next().unwrap().replace("&#38;", "&");
    let mut form = untouched_form(&w.page(&link).await.1, ACTIVATE);
    form.retain(|(name, _)| name != "csrf");
    let fields: Vec<_> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let on = || state(&w).0.on.len();
    let res = w.post(ACTIVATE, &fields).await;
    assert_eq!((res.status().as_u16(), on()), (200, 1));

    change(&w, |p| p.on[0].from -= 600);
    let off = [("role", SECRETS_USER), ("scope", VAULT)];
    let res = w.post(DEACTIVATE, &off).await;
    assert_eq!((res.status().as_u16(), on()), (303, 0));
    let res = w.post(ACTIVATE, &fields).await;
    assert_eq!(res.status().as_u16(), 409);
    let html = body_text(res).await;
    assert!(html.contains("This form was sent already"), "{html}");
    assert!(html.contains("Open My access"), "{html}");
    assert_eq!(on(), 0);
}

#[tokio::test]
async fn a_long_day_of_roles_ends_where_pim_says() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    w.kv.state.put("db-password", "v");
    {
        let mut m = w.arm.state.authz.lock().unwrap();
        m.pim.live = Some(LivePim::default());
        for r in &ROLES {
            let rules = pim_rules(&format!("PT{}M", r.most), r.reason, r.ticket, r.approval);
            m.pim.policies.insert(r.id.into(), rules);
        }
    }
    let r = &mut Rng::from_env(7);
    let mut did = std::collections::BTreeMap::<&str, usize>::new();
    // Activation forms open in three tabs, some for a while, each with
    // whether PIM has taken it once.
    let mut tabs: Vec<(Vec<(String, String)>, bool)> = Vec::new();
    for step in 0..600 {
        let now = now_unix();
        let (pim, eligible) = state(&w);
        let what = match r.usize(13) {
            // An admin.
            0 | 12 => {
                let (id, scope) = (r.pick(&ROLES).id, r.pick(&SCOPES).0);
                let mut m = w.arm.state.authz.lock().unwrap();
                let n = m.pim.eligible.len();
                m.pim.eligible.retain(|(s, g, _)| s != scope || g != id);
                if m.pim.eligible.len() == n {
                    let schedule = format!(
                        "{scope}/providers/Microsoft.Authorization/roleEligibilitySchedules/{}",
                        r.guid()
                    );
                    m.pim.eligible.push((scope.into(), id.into(), schedule));
                }
                "eligibility"
            }
            1 if pim.on.iter().filter(|a| !a.activated).count() < 2 => {
                let from = now + [-3600, 600, 86_400][r.usize(3)];
                let given = LiveRole {
                    scope: r.pick(&SCOPES).0.into(),
                    role: r.pick(&ROLES).id.into(),
                    activated: false,
                    from,
                    until: Some(from + 3 * 3600),
                };
                if pim
                    .on
                    .iter()
                    .any(|a| a.scope == given.scope && a.role == given.role)
                {
                    continue;
                }
                change(&w, |p| p.on.push(given));
                "given"
            }
            // An approver.
            2 | 3 => {
                let waiting = |r: &support::LiveRequest| r.status == "PendingApproval";
                let Some(n) = pim.requests.iter().position(waiting) else {
                    continue;
                };
                let (yes, asked) = (r.usize(2) > 0, pim.requests[n].clone());
                change(&w, |p| {
                    p.requests[n].status = if yes { "Provisioned" } else { "Denied" }.into();
                    if yes {
                        p.turn_on(&asked.scope, &asked.role, asked.minutes);
                    }
                });
                if yes { "approved" } else { "denied" }
            }
            // Time.
            4 | 5 => {
                let by = 60 * (1 + r.usize(90) as i64);
                // Azure goes on listing a role that ended for a while.
                let keep = r.usize(2) == 0;
                change(&w, |p| {
                    for a in &mut p.on {
                        a.from -= by;
                        a.until = a.until.map(|t| t - by);
                    }
                    p.on.retain(|a| keep || a.until.is_none_or(|t| t > now));
                });
                "time"
            }
            // The person turns one off, maybe with a page from before.
            6 | 7 => {
                let Some(a) = (!pim.on.is_empty()).then(|| r.pick(&pim.on).clone()) else {
                    continue;
                };
                let form = [("role", a.role.as_str()), ("scope", a.scope.as_str())];
                let res = w.post(DEACTIVATE, &form).await;
                let status = res.status();
                // The form names a role and a scope. Azure may still list an
                // ended one beside the one that is on, and an admin's beside
                // the person's own, which is the one that they can end.
                let same = |x: &&LiveRole| x.scope == a.scope && x.role == a.role;
                let on = pim.on.iter().filter(same).filter(|x| x.is_on(now));
                let a = on.max_by_key(|x| x.activated).cloned().unwrap_or(a.clone());
                let known = a.is_on(now) && a.activated;
                assert_eq!(status == 303, known, "{step}: {a:?}: {status}");
                if !known {
                    assert_eq!(status, 404, "{step}: {a:?}");
                    assert!(
                        body_text(res)
                            .await
                            .contains("PIM doesn&#39;t list that role")
                    );
                    "nothing to turn off"
                } else {
                    let html = w.landed(res).await;
                    let early = now - a.from < 5 * 60;
                    let says = if early {
                        "keeps a role on for its first five minutes"
                    } else {
                        "Role turned off"
                    };
                    assert!(html.contains(says), "{step}: {says}: {html}");
                    assert_eq!(state(&w).0.on.contains(&a), early, "{step}: {a:?}");
                    if early { "too early" } else { "off" }
                }
            }
            // Opens the form of a role and leaves it.
            8 if !eligible.is_empty() => {
                let (_, html) = w.page(PAGE).await;
                let links: Vec<&str> = html
                    .split("class=\"button button-secondary\" href=\"")
                    .skip(1)
                    .map(|t| t.split('"').next().unwrap())
                    .collect();
                if links.is_empty() {
                    continue;
                }
                let link = r.pick(&links).replace("&#38;", "&").replace("&amp;", "&");
                // Now and then in two tabs.
                for _ in 0..1 + r.usize(2) {
                    let (status, html) = w.page(&link).await;
                    assert_eq!(status, 200, "{link}");
                    let mut form = untouched_form(&html, ACTIVATE);
                    form.retain(|(name, _)| name != "csrf");
                    if tabs.len() == 3 {
                        tabs.remove(0);
                    }
                    tabs.push((form, false));
                }
                continue;
            }
            // And sends it, straight away or much later.
            _ => {
                if tabs.is_empty() {
                    continue;
                }
                let tab = r.usize(tabs.len());
                let (mut form, spent) = tabs[tab].clone();
                let get = |form: &[(String, String)], n: &str| {
                    form.iter().find(|(k, _)| k == n).unwrap().1.clone()
                };
                let mut put = |n: &str, v: &str| {
                    form.iter_mut().find(|(k, _)| k == n).unwrap().1 = v.into();
                };
                let minutes = *r.pick(&[1, 30, 60, 90, 100, 480, 481]);
                put("minutes", &minutes.to_string());
                let (reason, ticket) = (r.usize(4) > 0, r.usize(4) > 0);
                put("justification", if reason { "Fixing INC-42" } else { "" });
                put("ticket_number", if ticket { "INC-42" } else { "" });
                let (id, scope) = (get(&form, "role"), get(&form, "scope"));
                let schedule = get(&form, "schedule");
                let rules = role(&id);
                let still = eligible.iter().any(|(_, _, s)| *s == schedule);
                let other = eligible.iter().any(|(_, g, _)| *g == id);
                let bad =
                    minutes > rules.most || (rules.reason && !reason) || (rules.ticket && !ticket);
                let same = |s: &str, g: &str| s == scope && g == id;
                let on = pim
                    .on
                    .iter()
                    .any(|a| same(&a.scope, &a.role) && a.is_on(now));
                let waits = |r: &support::LiveRequest| {
                    same(&r.scope, &r.role) && r.status == "PendingApproval"
                };
                let (what, status, says) = if !still && !other {
                    ("not eligible", 404, "Nothing to activate")
                } else if !still {
                    ("eligible elsewhere", 422, "Your eligible roles changed")
                } else if bad {
                    ("refused by the form", 422, "")
                } else if spent {
                    ("sent before", 409, "This form was sent already")
                } else if on {
                    ("already on", 200, "This role is already on")
                } else if pim.requests.iter().any(waits) {
                    ("already asked", 200, "asked for this already")
                } else if rules.approval {
                    ("asked", 200, "is waiting for approval")
                } else {
                    ("on", 200, "Role turned on")
                };
                let fields: Vec<_> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                let res = w.post(ACTIVATE, &fields).await;
                let got = res.status();
                let html = body_text(res).await;
                assert_eq!(got, status, "{step}: {what}");
                if status == 422 {
                    assert!(
                        html.contains(&format!("action=\"{ACTIVATE}?role=")),
                        "{step}"
                    );
                }
                if what == "refused by the form" {
                    for (field, bad) in [
                        ("minutes", minutes > rules.most),
                        ("justification", rules.reason && !reason),
                        ("ticket_number", rules.ticket && !ticket),
                    ] {
                        let shown = html.contains(&format!("id=\"{field}-error\""));
                        assert_eq!(shown, bad, "{step}: {field}");
                    }
                } else {
                    assert!(html.contains(says), "{step}: {what}: {html}");
                }
                let after = state(&w).0;
                let more = after.on.len() - pim.on.len();
                assert_eq!(more, usize::from(what == "on"), "{step}: {what}");
                let more = after.requests.len() - pim.requests.len();
                tabs[tab].1 |= more == 1;
                assert_eq!(more, usize::from(matches!(what, "on" | "asked")), "{step}");
                what
            }
        };
        *did.entry(what).or_default() += 1;
        agrees(&w, &format!("step {step}: {what}")).await;
    }
    // By chance, another seed can miss one of the rarer ones.
    if std::env::var("PROPTEST_SEED").is_err() {
        assert_eq!(did.len(), 16, "{did:?}");
    }
}
