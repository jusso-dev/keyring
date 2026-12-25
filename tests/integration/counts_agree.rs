//! Every count a page shows is the number of things behind it. Follows each
//! count's own link, over random vaults, and counts what comes back.

use crate::bug_history_props::Rng;
use crate::support::{self, World, keyvault::KvState};
use std::collections::BTreeMap;
use std::sync::Arc;

const DAY: i64 = 86_400;

/// The text of `html` with its tags taken out and spaces run together.
fn words(html: &str) -> String {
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
            now + days * DAY + [-90, 90, 4000][rng.usize(3)]
        });
        let made = now - [1, 60, 89, 91, 179, 181, 364, 366, 900][rng.usize(9)] * DAY;
        (ends, made)
    };
    for n in 0..14 {
        if rng.usize(3) > 0 {
            let (ends, made) = when(rng);
            let t = tags(rng);
            let on = rng.usize(5) > 0;
            kv.put_with(&format!("s-{n}"), "x", |v| {
                (v.exp, v.created, v.updated, v.tags, v.enabled) = (ends, made, made, t, on);
            });
        }
        if rng.usize(4) == 0 {
            let (ends, made) = when(rng);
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
                },
            );
            kv.add_backing_secret(&name, &v, "x", "application/x-pkcs12".into());
        }
        if rng.usize(4) == 0 {
            let (ends, made) = when(rng);
            let t = tags(rng);
            let on = rng.usize(5) > 0;
            kv.add_key_with(&format!("k-{n}"), "RSA", |v| {
                (v.exp, v.created, v.updated, v.tags, v.enabled) = (ends, made, made, t, on);
            });
        }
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
                    assert_eq!(
                        body_rows(&html),
                        number(&text),
                        "seed {seed} {path}: {text} at {href}"
                    );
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
            links(between(&home, "<div class=\"horizon-links\">", "</div>"))
                .into_iter()
                .map(|(_, t)| {
                    let (label, n) = t.split_once(": ").unwrap();
                    (label.to_owned(), number(n))
                })
                .collect();
        for (label, want) in [
            ("Expired", of(&["expired"])),
            ("Next 30 days", of(&["7", "30"])),
            ("31 to 90 days", of(&["90"])),
            ("No expiry", of(&["none"])),
        ] {
            assert_eq!(bars[label], want, "seed {seed} Home: {label}");
        }
        let later = bars["91 to 180 days"] + bars["Over 180 days"];
        assert_eq!(later, of(&["later"]), "seed {seed} Home");
        let home = words(&home);
        for says in [
            format!(
                "{} expired \u{b7} {} within 30 days",
                bars["Expired"], bars["Next 30 days"]
            ),
            format!("{} no expiry", bars["No expiry"]),
        ] {
            assert!(home.contains(&says), "seed {seed} Home: {says}: {home}");
        }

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
