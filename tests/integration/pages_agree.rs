//! Pages agree with each other, over random vaults. Every count is the
//! number of things behind it: each count's own link is followed and what
//! comes back is counted. Search finds what each vault's list filter finds,
//! an item has the same status everywhere, and no link leads nowhere.

use crate::bug_history_props::Rng;
use crate::support::{self, World, keyvault::KvState};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

const DAY: i64 = 86_400;

/// The text of `html` with its tags taken out and spaces run together.
pub(crate) fn words(html: &str) -> String {
    let mut out = String::new();
    let mut tag = false;
    for c in html.chars() {
        match c {
            '<' => {
                tag = true;
                out.push(' ');
            }
            '>' => tag = false,
            _ if !tag => out.push(c),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn number(s: &str) -> usize {
    let d: String = s
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    d.parse().unwrap_or_else(|_| panic!("no number in {s:?}"))
}

/// The part of `html` from `start` up to the next `end`.
fn between<'a>(html: &'a str, start: &str, end: &str) -> &'a str {
    let from = html
        .find(start)
        .unwrap_or_else(|| panic!("no {start} in {html}"));
    let rest = &html[from..];
    &rest[..rest.find(end).unwrap_or(rest.len())]
}

/// Each link in `html`: its address and its text.
fn links(html: &str) -> Vec<(String, String)> {
    html.split("<a ")
        .skip(1)
        .map(|a| {
            let a = &a[..a.find("</a>").unwrap()];
            let href = between(&a[a.find("href=\"").unwrap() + 6..], "", "\"");
            let text = words(&a[a.find('>').unwrap() + 1..]);
            (href.replace("&#38;", "&").replace("&amp;", "&"), text)
        })
        .collect()
}

/// Rows in the bodies of the tables in `html`.
fn body_rows(html: &str) -> usize {
    html.split("<tbody>")
        .skip(1)
        .map(|b| b[..b.find("</tbody>").unwrap()].matches("<tr").count())
        .sum()
}

fn fill(kv: &KvState, rng: &mut Rng) {
    let now = keyring::azure::secrets::now_ts();
    let tags = |rng: &mut Rng| {
        let mut t = BTreeMap::new();
        if rng.usize(3) == 0 {
            t.insert("owner".to_owned(), "alex@example.com".to_owned());
        }
        if rng.usize(3) == 0 {
            t.insert("env".to_owned(), ["a", "b"][rng.usize(2)].to_owned());
        }
        t
    };
    let when = |rng: &mut Rng| {
        let ends = (rng.usize(4) > 0).then(|| {
            let days = [-400, -3, 0, 3, 7, 12, 30, 45, 90, 91, 200][rng.usize(11)];
            now + days * DAY + [-90, 90, 50_000][rng.usize(3)]
        });
        let made = now - [1, 60, 89, 91, 179, 181, 364, 366, 900][rng.usize(9)] * DAY;
        (ends, made)
    };
    for n in 0..14 {
        if rng.usize(3) > 0 {
            let (ends, made) = when(rng);
            let starts = [None, None, Some(made), Some(now + DAY)][rng.usize(4)];
            let t = tags(rng);
            let on = rng.usize(5) > 0;
            kv.put_with(&format!("s-{n}"), "x", |v| {
                (v.exp, v.created, v.updated, v.tags, v.enabled) = (ends, made, made, t, on);
                v.nbf = starts;
            });
        }
        if rng.usize(4) == 0 {
            let (ends, made) = when(rng);
            let starts = [None, None, Some(made), Some(now + DAY)][rng.usize(4)];
            let t = tags(rng);
            let on = rng.usize(5) > 0;
            let der = support::pem_first_cert(support::TEST_CERT_PEM);
            let name = format!("c-{n}");
            let v = kv.add_cert_version(
                &name,
                der,
                support::certs::default_policy(true, false),
                |v| {
                    v.exp = Some(ends.unwrap_or(now + 500 * DAY));
                    (v.created, v.updated, v.tags, v.enabled) = (made, made, t, on);
                    v.nbf = starts;
                },
            );
            kv.add_backing_secret(&name, &v, "x", "application/x-pkcs12".into());
        }
        if rng.usize(4) == 0 {
            let (ends, made) = when(rng);
            let starts = [None, None, Some(made), Some(now + DAY)][rng.usize(4)];
            let t = tags(rng);
            let on = rng.usize(5) > 0;
            kv.add_key_with(&format!("k-{n}"), "RSA", |v| {
                (v.exp, v.created, v.updated, v.tags, v.enabled) = (ends, made, made, t, on);
                v.nbf = starts;
            });
        }
    }
}

/// Every "(in 7 days)" in a group's rows is in the group's own range, such
/// as "8 to 30 days". `text` is its count and its name.
fn in_its_group(section: &str, text: &str) {
    let limits: Vec<usize> = text
        .split(' ')
        .skip(1)
        .filter_map(|w| w.parse().ok())
        .collect();
    let (from, to) = match (limits.as_slice(), text) {
        ([from, to], _) => (*from, *to),
        ([to], t) if t.contains("Next") => (0, *to),
        ([from], t) if t.contains("More than") => (from + 1, usize::MAX),
        _ => return,
    };
    for note in section.split("(in ").skip(1) {
        let days = number(note);
        assert!((from..=to).contains(&days), "in {days} days under {text}");
    }
}

/// The enabled items in each of Expiry's groups at `path`.
async fn enabled_groups(w: &World, path: &str) -> BTreeMap<String, usize> {
    let (_, html) = w.page(path).await;
    html.split("<h2 id=\"group-")
        .skip(1)
        .map(|h| {
            let slug = between(h, "", "\"");
            let head = words(between(h, "(", ")"));
            let off = head
                .split_once(", ")
                .map_or(0, |(_, disabled)| number(disabled));
            (slug.to_owned(), number(&head[1..]) - off)
        })
        .collect()
}

#[tokio::test]
async fn every_count_is_what_its_link_shows() {
    const VAULTS: [&str; 3] = ["kv-pay-dev", "kv-pay-test", "kv-pay-prod"];
    let mut rng = Rng::from_env(0x5eed_0012);
    for seed in 1..=12 {
        let states: Vec<Arc<KvState>> = VAULTS.iter().map(|_| Arc::default()).collect();
        for s in &states {
            fill(s, &mut rng);
        }
        let w = support::world_of_vaults_with(VAULTS.into_iter().zip(states).collect(), &[]).await;

        // The lists of a vault: the counts above each, and the vault's total.
        for v in VAULTS {
            for kind in ["secrets", "certificates", "keys"] {
                let path = format!("/v/{v}/{kind}");
                let (_, html) = w.page(&path).await;
                if html.contains("empty-state") && !html.contains("toolbar-meta") {
                    continue;
                }
                let meta = between(&html, "<p class=\"toolbar-meta\">", "</p>");
                let total = number(&words(meta));
                assert_eq!(body_rows(&html), total, "seed {seed} {path}");
                for (href, text) in links(meta) {
                    let (_, html) = w.page(&href).await;
                    // It is a filter, so there is a way back out of it.
                    assert!(html.contains(">Clear</a>"), "{href}: {html}");
                    assert_eq!(
                        body_rows(&html),
                        number(&text),
                        "seed {seed} {path}: {text} at {href}"
                    );
                    // And it says how many of them all these are.
                    let says = words(between(&html, "<p class=\"toolbar-meta\">", "</strong>"));
                    let of = format!("{} of {total} ", number(&text));
                    assert!(says.starts_with(&of), "seed {seed} {href}: {says}");
                }
            }
        }

        // The groups on Expiry and Age, for every vault, one, and one kind.
        for page in ["/expiry", "/expiry/age"] {
            for q in ["", "?vault=kv-pay-dev", "?type=secret", "?type=key&tag=env"] {
                let path = format!("{page}{q}");
                let (_, html) = w.page(&path).await;
                let nav = between(&html, "<ul class=\"group-summary\">", "</ul>");
                let mut sum = 0;
                for (href, text) in links(nav) {
                    let n = number(&text);
                    sum += n;
                    let rows = if let Some(id) = href.strip_prefix('#') {
                        let section = between(&html, &format!("<h2 id=\"{id}\""), "</section>");
                        let head = words(between(section, "<span class=\"muted\">(", "</h2>"));
                        assert_eq!(number(&head[1..]), n, "seed {seed} {path}: {head}");
                        in_its_group(section, &text);
                        body_rows(section)
                    } else {
                        body_rows(&w.page(&href).await.1)
                    };
                    assert_eq!(rows, n, "seed {seed} {path}: {text} at {href}");
                }
                assert_eq!(body_rows(&html), sum, "seed {seed} {path}");
                let csv = links(&html)
                    .into_iter()
                    .find(|(_, t)| t == "Download CSV")
                    .unwrap()
                    .0;
                let (_, csv) = w.page(&csv).await;
                assert_eq!(csv.lines().count() - 1, sum, "seed {seed} {path}: {csv}");
            }
        }

        // Environments: the tiles, the table and the CSV.
        for q in ["", "&q=s-1", "&tag=env", "&mine=1", "&parity=missing"] {
            let path = format!("/environments?vaults={}{q}", VAULTS.join(","));
            let (_, html) = w.page(&path).await;
            if !html.contains("<div class=\"tiles\">") {
                continue;
            }
            let tiles = links(between(&html, "<div class=\"tiles\">", "</div>"));
            assert_eq!(tiles.len(), 5);
            let of: Vec<usize> = tiles.iter().map(|(_, t)| number(t)).collect();
            assert_eq!(
                of[0],
                of[1..].iter().sum::<usize>(),
                "seed {seed} {path}: {tiles:?}"
            );
            for (href, text) in tiles {
                let (_, html) = w.page(&href).await;
                assert_eq!(
                    body_rows(&html),
                    number(&text),
                    "seed {seed} {path}: {text} at {href}"
                );
            }
        }

        // Home counts the enabled ones of what Expiry lists.
        let groups = enabled_groups(&w, "/expiry").await;
        let of = |slugs: &[&str]| slugs.iter().filter_map(|s| groups.get(*s)).sum::<usize>();
        let (_, home) = w.page("/").await;
        let bars: BTreeMap<String, usize> =
            links(between(&home, "<ul class=\"horizon\">", "</ul>"))
                .into_iter()
                .map(|(_, t)| {
                    let (n, label) = t.split_once(' ').unwrap();
                    (label.to_owned(), number(n))
                })
                .collect();
        for (label, want) in [
            ("Expired", of(&["expired"])),
            ("Next 7 days", of(&["7"])),
            ("8 to 30 days", of(&["30"])),
            ("31 to 90 days", of(&["90"])),
            ("More than 90 days", of(&["later"])),
            ("No expiry set", of(&["none"])),
        ] {
            assert_eq!(bars[label], want, "seed {seed} Home: {label}");
        }
        // The report's headline figure is the first three of them.
        let report = words(&w.page("/reports/executive").await.1);
        let says = format!(
            "Expired or within 30 days {} {} expired",
            bars["Expired"] + bars["Next 7 days"] + bars["8 to 30 days"],
            bars["Expired"]
        );
        assert!(
            report.contains(&says),
            "seed {seed} report: {says}: {report}"
        );

        // Vault health warns about as many as Expiry has for the vault.
        for v in VAULTS {
            let groups = enabled_groups(&w, &format!("/expiry?vault={v}")).await;
            let get = |s: &str| groups.get(s).copied().unwrap_or(0);
            let secrets = enabled_groups(&w, &format!("/expiry?vault={v}&type=secret")).await;
            let (_, csv) = w.page(&format!("/vault-health.csv?vault={v}")).await;
            let numbers = |check: &str| -> Vec<usize> {
                let line = csv.lines().find(|l| l.contains(check)).unwrap();
                let detail = line.split(check).nth(1).unwrap();
                detail
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .filter_map(|x| x.parse().ok())
                    .collect()
            };
            let mut want = vec![get("expired"), get("7") + get("30")];
            let soon = want[1] > 0;
            want.retain(|n| *n > 0);
            want.extend(soon.then_some(30));
            assert_eq!(numbers("Expiring soon,"), want, "seed {seed} {v}: {csv}");
            let none = secrets.get("none").copied().unwrap_or(0);
            let want: Vec<usize> = (none > 0).then_some(none).into_iter().collect();
            assert_eq!(numbers("Secret expiry,"), want, "seed {seed} {v}: {csv}");
        }
    }
}

/// The items a page links to in vault `v`, as `secrets/<name>`.
fn names(html: &str, v: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for kind in ["secrets", "certificates", "keys"] {
        let start = format!("clip clip-lg\" href=\"/v/{v}/{kind}/");
        for part in html.split(&start).skip(1) {
            out.insert(format!("{kind}/{}", &part[..part.find('"').unwrap()]));
        }
    }
    out
}

fn odd_tags(rng: &mut Rng) -> BTreeMap<String, String> {
    let mut t = BTreeMap::new();
    let k = ["env", "Env", "a=b", "rotation", "équipe", "x y"];
    let v = [
        "prod",
        "PROD",
        "a=b=c",
        "",
        "Zoë",
        "alex@example.com",
        "two words",
    ];
    for _ in 0..rng.usize(3) {
        t.insert(k[rng.usize(6)].to_owned(), v[rng.usize(7)].to_owned());
    }
    if rng.usize(3) == 0 {
        t.insert(
            "owner".into(),
            ["alex@example.com", "Team Ops", "Bo <bo@Example.com>"][rng.usize(3)].into(),
        );
    }
    if rng.usize(3) == 0 {
        t.insert("notify".into(), "sam@example.com, ops@example.com".into());
    }
    if rng.usize(3) == 0 {
        t.insert(
            "description".into(),
            ["Used by the nightly job", "café & <b>", "a=b", "Two\nlines"][rng.usize(4)].into(),
        );
    }
    t
}

#[tokio::test]
async fn search_finds_what_the_lists_find() {
    const VAULTS: [&str; 2] = ["kv-one", "kv-two"];
    let mut rng = Rng::from_env(0x5eed_0013);
    let mut bad = BTreeMap::new();
    let mut hits = 0;
    for _ in 0..3 {
        let states: Vec<Arc<KvState>> = VAULTS.iter().map(|_| Arc::default()).collect();
        for s in &states {
            for n in 0..8 {
                let ct = [
                    None,
                    Some("text/plain"),
                    Some("application/JSON"),
                    Some("Café"),
                    Some("application/vnd.keyring.login+json;v=1"),
                    Some("application/vnd.keyring.ssh-key+json;v=1"),
                ][rng.usize(6)];
                let t = odd_tags(&mut rng);
                s.put_with(&format!("App-s{n}"), "x", |v| {
                    v.content_type = ct.map(Into::into);
                    v.tags = t;
                });
                let t = odd_tags(&mut rng);
                if n % 3 == 0 {
                    s.add_key_with(&format!("sign-K{n}"), "RSA", |v| v.tags = t);
                }
                let t = odd_tags(&mut rng);
                if n % 4 == 0 {
                    let der = support::pem_first_cert(support::TEST_CERT_PEM);
                    let name = format!("web-{n}");
                    let v = s.add_cert_version(
                        &name,
                        der,
                        support::certs::default_policy(true, false),
                        |v| v.tags = t.clone(),
                    );
                    s.add_backing_secret(&name, &v, "x", "application/x-pkcs12".into());
                }
            }
        }
        let w = support::world_of_vaults_with(VAULTS.into_iter().zip(states).collect(), &[]).await;
        for q in [
            "app",
            "S1",
            "-s",
            "env",
            "env=prod",
            "ENV=PROD",
            "=prod",
            "a=b",
            "a=b=a=b",
            "a=b=c",
            "=",
            "zoë",
            "ZOË",
            "é",
            "É",
            "équipe=",
            "alex",
            "owner=alex",
            "Owner",
            "notify=sam",
            "description",
            "description=used",
            "nightly",
            "json",
            "text/",
            "café",
            "team ops",
            "bo <",
            "<b>",
            "&",
            "x y=",
            "two words",
            "web",
            "pkcs12",
            "k3",
            "e",
            "rotation",
            "login",
            "SSH private key",
            "vnd.keyring",
            // Over a line break in one, and never from a name into its tags.
            "two lines",
            "s1 env",
        ] {
            let enc: String = url::form_urlencoded::byte_serialize(q.as_bytes()).collect();
            let (_, found) = w.page(&format!("/search?q={enc}")).await;
            // Keyring's own types go by their names, as in the lists.
            assert!(!found.contains(">application/vnd.keyring."), "{q}: {found}");
            let compared = format!("/environments?vaults={}&q={enc}", VAULTS.join(","));
            let (_, compared) = w.page(&compared).await;
            for v in VAULTS {
                let mut listed = BTreeSet::new();
                for kind in ["secrets", "certificates", "keys"] {
                    let (_, html) = w.page(&format!("/v/{v}/{kind}?q={enc}")).await;
                    listed.extend(names(&html, v));
                }
                // Environments has the secrets of its own: a row for each
                // name that any of the vaults' lists has.
                for name in listed.iter().filter(|n| n.starts_with("secrets/App-")) {
                    let there = compared.contains(&format!("href=\"/v/{v}/{name}\""));
                    assert!(there, "{q}: {v} {name} isn't on Environments");
                }
                let found = names(&found, v);
                hits += found.len();
                if found != listed {
                    let only_list: Vec<_> = listed.difference(&found).cloned().collect();
                    let only_search: Vec<_> = found.difference(&listed).cloned().collect();
                    bad.entry(q).or_insert((only_list, only_search));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{hits} hits; {bad:?}");
    assert!(hits > 300, "{hits}");
}

/// The badges in the row that links to `item`, one of a list's rows.
fn badges(html: &str, item: &str) -> Vec<String> {
    let row = html
        .split("<tr")
        .find(|r| r.contains(&format!("href=\"{item}\"")))
        .unwrap_or_else(|| panic!("no row for {item}"));
    badges_in(row)
}

fn badges_in(html: &str) -> Vec<String> {
    html.split("<span class=\"badge ")
        .skip(1)
        .map(|b| words(&b[b.find('>').unwrap() + 1..b.find("</span>").unwrap()]))
        // Under Expires, not a status.
        .filter(|b| b != "No expiry")
        .collect()
}

/// An item has the same status in its vault's list, on its own page, in
/// Search and on Environments.
#[tokio::test]
async fn an_item_has_one_status() {
    const VAULTS: [&str; 2] = ["kv-pay-dev", "kv-pay-prod"];
    let mut rng = Rng::from_env(0x5eed_0014);
    let mut seen = BTreeSet::new();
    let missing = |seen: &BTreeSet<(&str, String)>| {
        ["secrets", "certificates", "keys"]
            .into_iter()
            .find_map(|kind| {
                ["Active", "Expired", "Not active yet", "Disabled"]
                    .into_iter()
                    .find(|status| !seen.iter().any(|(k, s)| *k == kind && s.contains(status)))
                    .map(|status| (kind, status))
            })
    };
    // Four at least, and until each kind has been in each state.
    for round in 0..20 {
        if round >= 4 && missing(&seen).is_none() {
            break;
        }
        let states: Vec<Arc<KvState>> = VAULTS.iter().map(|_| Arc::default()).collect();
        for s in &states {
            fill(s, &mut rng);
        }
        let w = support::world_of_vaults_with(VAULTS.into_iter().zip(states).collect(), &[]).await;
        let (_, search) = w.page("/search?q=-").await;
        let (_, matrix) = w
            .page(&format!("/environments?vaults={}", VAULTS.join(",")))
            .await;
        for v in VAULTS {
            for kind in ["secrets", "certificates", "keys"] {
                let (_, list) = w.page(&format!("/v/{v}/{kind}")).await;
                for name in names(&list, v) {
                    let item = format!("/v/{v}/{name}");
                    let listed = badges(&list, &item);
                    let (_, own) = w.page(&item).await;
                    let own = badges_in(between(&own, "<div class=\"badges\">", "</div>"));
                    assert_eq!(own, listed, "{item}: its own page");
                    // Search leaves out how old the value is.
                    let mut status = listed.clone();
                    status.retain(|b| !b.starts_with("Not changed"));
                    assert_eq!(badges(&search, &item), status, "{item}: Search");
                    if name.starts_with("secrets/s-") {
                        let link = matrix.find(&format!("<a href=\"{item}\"")).expect("a link");
                        let cell = matrix[..link].rfind("<td").unwrap();
                        let shown = badges_in(&matrix[cell..link]);
                        assert_eq!(shown, listed, "{item}: Environments");
                    }
                    seen.insert((kind, status.join(", ")));
                }
            }
        }
    }
    assert_eq!(missing(&seen), None, "{seen:?}");
}

const WORKSPACE: &str = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law";

/// Roles, eligible ones too, audit events by odd callers for odd items, and
/// Defender alerts, so the pages about them have rows and links.
pub(crate) fn people_and_events(w: &World) {
    const SUB: &str = "/subscriptions/sub-a";
    let group = format!("{SUB}/resourceGroups/rg-kv-test");
    let vault = format!("{group}/providers/Microsoft.KeyVault/vaults/kv-test");
    let on_item = format!("{vault}/secrets/odd-1");
    let one = |n: u32| format!("00000000-0000-0000-0000-00000000000{n}");
    let row = |scope: &str, role: &str, n: u32, kind: &str| {
        (scope.to_owned(), role.to_owned(), one(n), kind.to_owned())
    };
    let arm = &w.arm.state;
    {
        let mut m = arm.authz.lock().unwrap();
        m.assignments = vec![
            row(SUB, support::OWNER_ROLE, 1, "User"),
            row(&group, support::SECRETS_USER, 2, "Group"),
            row(&vault, support::CERT_OFFICER, 3, "ServicePrincipal"),
            row(&on_item, support::SECRETS_USER, 4, "User"),
        ];
        m.eligible = vec![row(&vault, support::SECRETS_USER, 5, "User")];
        let ends = support::rfc3339_utc(support::now_unix() + 5_000);
        let role = support::SECRETS_USER.to_owned();
        m.pim.active = vec![(vault, role, "Activated".into(), Some(ends))];
        let schedule = format!(
            "{SUB}/providers/Microsoft.Authorization/roleEligibilitySchedules/{}",
            one(9)
        );
        m.pim.eligible = vec![(group, support::CERT_OFFICER.into(), schedule)];
    }
    *arm.diagnostics.lock().unwrap() = Some(support::audit_settings(true));
    let at = |minutes: i64| support::rfc3339_utc(support::now_unix() - minutes * 60);
    let event = |ago: i64, who: &str, what: &str, item: &str, result: &str| {
        [&at(ago), who, what, item, result, "203.0.113.9"].map(str::to_owned)
    };
    *arm.audit_rows.lock().unwrap() = vec![
        event(1, "alex@example.com", "SecretGet", "odd-1", "OK"),
        event(2, "=cmd & \"co\" <x>#y", "SecretSet", "s-1", "OK"),
        event(3, "deploy (app)", "KeySign", "k-1", "Forbidden"),
        event(4, "", "VaultGet", "", "OK"),
        event(
            5,
            "o'brien+x@example.com",
            "SecretGet",
            "c-1",
            "Unauthorized",
        ),
    ];
    let own = |ago: i64, action: &str, outcome: &str, who: &str| {
        vec![
            ("TimeGenerated", json!(at(ago))),
            ("Vault", json!("kv-test")),
            ("Action", json!(action)),
            ("Outcome", json!(outcome)),
            ("ActorUpn", json!(who)),
            ("ItemKind", json!("secret")),
            ("ItemName", json!("odd-1")),
            ("Reason", json!("Because & <b>#1</b>")),
        ]
    };
    *arm.keyring_rows.lock().unwrap() = vec![
        own(1, "secret.reveal", "success", "alex@example.com"),
        own(2, "notify.sent", "success", ""),
        own(3, "secret.purge", "refused", "o'brien+x@example.com"),
    ];
    *arm.defender_plans.lock().unwrap() = vec![support::defender_plan("sub-a", "Free")];
    *arm.defender_alerts.lock().unwrap() = vec![
        support::defender_alert("kv-test", "sub-a", "High", "Active"),
        support::defender_alert("kv-pay-dev", "sub-a", "Low", "Dismissed"),
    ];
}

/// From Home, every link on every page opens, and a link to a part of a
/// page finds that part. Tags with odd characters make the filter links.
/// Each page keeps the rules for markup and accessibility.
#[tokio::test]
async fn every_link_opens() {
    // The session's own vault first.
    const VAULTS: [&str; 3] = ["kv-test", "kv-pay-dev", "kv-pay-prod"];
    let mut rng = Rng::from_env(0x5eed_0015);
    let states: Vec<Arc<KvState>> = VAULTS.iter().map(|_| Arc::default()).collect();
    for s in &states {
        fill(s, &mut rng);
        for n in 0..4 {
            let t = odd_tags(&mut rng);
            s.put_with(&format!("odd-{n}"), "x", |v| v.tags = t);
        }
    }
    let settings = [
        ("KEYRING_SHARING", "true"),
        ("KEYRING_ALLOW_PURGE", "true"),
        ("KEYRING_AUDIT_WORKSPACE_ID", WORKSPACE),
        // One of each, as "1 days" is easily written.
        ("KEYRING_EXPIRY_WARN_DAYS", "1"),
        ("KEYRING_STALE_AFTER_DAYS", "1"),
        ("KEYRING_SHARE_MAX_DAYS", "1"),
        ("KEYRING_PASSWORD_POLICY", "min=1,digit"),
    ];
    let vaults = VAULTS.into_iter().zip(states).collect();
    let w = support::world_of_vaults_with(vaults, &settings).await;
    people_and_events(&w);

    let mut ids: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut parts = Vec::new();
    let mut forms = BTreeMap::new();
    let mut bad = Vec::new();
    let mut seen = BTreeSet::from(["/".to_owned()]);
    let mut queue = VecDeque::from([("/".to_owned(), String::new())]);
    while let Some((path, from)) = queue.pop_front() {
        let res = w.get(&path).await;
        if res.status() != 200 {
            bad.push(format!("{} at {path}, from {from}", res.status()));
            continue;
        }
        let kind = res.headers().get("content-type").cloned().unwrap();
        if !kind.to_str().unwrap().starts_with("text/html") {
            continue;
        }
        let html = support::body_text(res).await;
        let said = words(&html);
        for noun in [
            "days",
            "months",
            "hours",
            "minutes",
            "vaults",
            "secrets",
            "certificates",
            "certs",
            "keys",
            "items",
            "events",
            "alerts",
            "people",
            "characters",
            "warnings",
            "checks",
            "subscriptions",
            "credentials",
            "requests",
        ] {
            assert!(!said.contains(&format!(" 1 {noun}")), "{path}: 1 {noun}");
        }
        if path.starts_with("/reports/executive/export") {
            // A document of its own, with no menu to skip.
            let problem = support::browser::structure_problem(&html);
            assert_eq!(problem, None, "{path}");
        } else {
            crate::accessibility::page_basics(&html, &path);
        }
        for (href, text) in links(&html) {
            let href = href
                .replace("&#39;", "'")
                .replace("&#34;", "\"")
                .replace("&#60;", "<")
                .replace("&#62;", ">");
            let (to, part) = match href.split_once('#') {
                Some((to, part)) => (to, Some(part)),
                None => (href.as_str(), None),
            };
            let to = if to.is_empty() { path.as_str() } else { to };
            if !to.starts_with('/') || to.starts_with("/auth/") {
                continue;
            }
            let from = format!("{path} ({text})");
            if let Some(part) = part {
                parts.push((to.to_owned(), part.to_owned(), from.clone()));
            }
            if seen.insert(to.to_owned()) {
                queue.push_back((to.to_owned(), from));
            }
        }
        for form in html.split("<form ").skip(1) {
            let tag = between(form, "", ">");
            if tag.contains("method=\"post\"") {
                let to = between(&tag[tag.find("action=\"").unwrap() + 8..], "", "\"");
                forms.insert(to.to_owned(), tag.contains("multipart/form-data"));
            }
        }
        let own = html
            .split(" id=\"")
            .skip(1)
            .map(|p| between(p, "", "\"").to_owned());
        ids.insert(path, own.collect());
        assert!(ids.len() < 5_000, "links without end");
    }
    for (to, part, from) in parts {
        if ids.get(&to).is_some_and(|i| !i.contains(&part)) {
            bad.push(format!("no #{part} on {to}, from {from}"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
    assert!(ids.len() > 500, "only {} pages", ids.len());

    // Every form on them goes to a route that is there, and that refuses it
    // without the page's own token.
    let before = w.kv.state.log.lock().unwrap().len();
    let mut routes = BTreeSet::new();
    for (to, multipart) in forms {
        let res = if multipart {
            w.post_multipart_with_csrf("forged", &to, &[]).await
        } else {
            let req = axum::http::Request::post(&to)
                .header("origin", "http://localhost:3000")
                .header("cookie", &w.cookie)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(axum::body::Body::from("csrf=forged"))
                .unwrap();
            tower::ServiceExt::oneshot(w.app.clone(), req)
                .await
                .unwrap()
        };
        assert_eq!(res.status(), 403, "{to}");
        let html = support::body_text(res).await;
        assert!(html.contains("out of date"), "{to}: {html}");
        routes.insert(to.replace(|c: char| c.is_ascii_digit(), ""));
    }
    let after = w.kv.state.log.lock().unwrap();
    let wrote = |l: &&String| !l.starts_with("GET");
    assert_eq!(after[before..].iter().find(wrote), None);
    assert!(routes.len() > 60, "{routes:?}");
}

/// Each list goes forward to its last page and back to its first, with the
/// same rows on the way back as on the way there.
#[tokio::test]
async fn a_list_goes_back_the_way_it_came() {
    let w = support::world().await;
    let vault = |name: &str| support::vault_row(name, "sub-a", true);
    let mut vaults = vec![vault("kv-test")];
    vaults.extend((0..405).map(|i| vault(&format!("kv-{i:03}"))));
    for i in 0..205 {
        w.kv.state.put(&format!("secret-{i:03}"), "x");
        w.kv.state.add_cert(&format!("cert-{i:03}"), false, "x");
        w.kv.state
            .add_key_with(&format!("key-{i:03}"), "RSA", |_| {});
    }
    *w.arm.state.vaults.lock().unwrap() = vaults;
    let link = |html: &str, label: &str| {
        let end = html.find(&format!("\">{label}</a>"))?;
        let start = html[..end].rfind("href=\"")? + "href=\"".len();
        Some(html[start..end].replace("&#38;", "&"))
    };
    let rows = |html: &str| {
        let body = html.split("<tbody").nth(1).expect("a table");
        words(&format!("<tbody{}", body.split("</tbody>").next().unwrap()))
    };
    for list in [
        "/vaults",
        "/v/kv-test/secrets",
        "/v/kv-test/certificates",
        "/v/kv-test/keys",
        "/v/kv-test/access/review",
    ] {
        let mut seen = Vec::new();
        let mut at = Some(list.to_owned());
        let mut last = String::new();
        while let Some(path) = at {
            let (status, html) = w.page(&path).await;
            assert_eq!(status, 200, "{path}");
            assert_eq!(
                link(&html, "Previous").is_some(),
                !seen.is_empty(),
                "{path}"
            );
            seen.push(rows(&html));
            at = link(&html, "Next");
            last = html;
        }
        assert!(seen.len() >= 3, "{list} has {} pages", seen.len());
        while let Some(path) = link(&last, "Previous") {
            seen.pop();
            last = w.page(&path).await.1;
            assert_eq!(Some(&rows(&last)), seen.last(), "back to {path}");
        }
        assert_eq!(seen.len(), 1, "{list} goes back to its start");
    }
}

/// Somebody who can see more vaults than Keyring reads at once is told so on
/// every page and in every file that covers "every" vault: a file goes to
/// people who never see the page.
#[tokio::test]
async fn a_part_of_the_vaults_never_passes_for_all() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = (0..101)
        .map(|i| support::vault_row(&format!("kv-{i:03}"), "sub-a", true))
        .collect();
    *w.arm.state.diagnostics.lock().unwrap() = Some(support::settings_to("logs", true));
    w.kv.state.put("db-password", "x");
    for page in [
        "/",
        "/expiry",
        "/expiry/age",
        "/vault-health",
        "/search?q=db",
        "/audit?report=reads",
        "/reports/executive",
    ] {
        let (status, html) = w.page(page).await;
        assert_eq!(status, 200, "{page}");
        let said = words(&html);
        let first = said.contains("first 100 ") && said.contains("by name");
        assert!(first, "{page}: {said}");
    }
    for file in [
        "/expiry.csv",
        "/expiry/age.csv",
        "/vault-health.csv",
        "/audit.csv?report=reads",
        "/reports/executive/export?format=csv",
        "/reports/executive/export?format=json",
        "/reports/executive/export",
    ] {
        let res = w.get(file).await;
        assert_eq!(res.status(), 200, "{file}");
        let text = support::body_text(res).await.to_lowercase();
        let said = text.contains("first 100 of 101 vaults")
            || (text.contains("\"visible_vaults\": 101") && text.contains("\"capped\": true"));
        let tail: String = text
            .chars()
            .rev()
            .take(1500)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        assert!(said, "{file}: {tail}");
    }
    // One that was left out can still be asked for by itself.
    for page in ["/expiry", "/expiry/age", "/vault-health", "/search"] {
        let (_, html) = w.page(&format!("{page}?q=db&vault=kv-100")).await;
        let said = words(&html);
        assert!(!said.contains("the first 100 by name"), "{page}: {said}");
    }
}
