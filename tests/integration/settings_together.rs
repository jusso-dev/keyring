//! Settings turned on together. Each rule has tests of its own, on its own or
//! with every other one on. Here somebody opens every page and sends every
//! form under mixes of the settings which hold each pair of their values, and
//! a plain model says which forms go through and what their events have.

use std::time::Duration;

use axum::http::StatusCode;

use crate::audit_sink::sink_settings;
use crate::audit_truth::events;
use crate::bug_history_props::Rng;
use crate::hardening::{self, STRICT_FIELDS, form_that_works, kv_snapshot};
use crate::route_sweep::{fill, routes};
use crate::support;
use support::ingestion;

/// A setting and its values: `""` leaves it out.
const SETTINGS: [(&str, &[&str]); 11] = [
    ("KEYRING_REQUIRE_REASON", &["", "reveal", "all"]),
    ("KEYRING_REASON_TICKET_PATTERN", &["", "(INC|CHG)[0-9]{7}"]),
    ("KEYRING_REQUIRE_OWNER", &["", "true"]),
    (
        "KEYRING_PASSWORD_POLICY",
        &["", "min=14,upper,lower,digit,symbol"],
    ),
    ("KEYRING_ALLOW_PURGE", &["", "true"]),
    ("KEYRING_SHARING", &["", "true"]),
    ("KEYRING_STEP_UP_MAX_AGE", &["", "720"]),
    ("KEYRING_STALE_AFTER_DAYS", &["", "1"]),
    ("KEYRING_EXPIRY_WARN_DAYS", &["", "365"]),
    ("KEYRING_SHARE_MAX_DAYS", &["", "1"]),
    // The audit table, which `mix_world` sets up: off, on, or needed.
    ("KEYRING_AUDIT_REQUIRED", &["", "false", "true"]),
];

/// One value of each setting, by its place in [`SETTINGS`].
#[derive(Clone, Debug, PartialEq)]
struct Mix([usize; SETTINGS.len()]);

impl Mix {
    fn value(&self, name: &str) -> &'static str {
        let i = SETTINGS.iter().position(|(n, _)| *n == name).unwrap();
        SETTINGS[i].1[self.0[i]]
    }

    fn on(&self, name: &str) -> bool {
        !self.value(name).is_empty()
    }

    /// Keyring doesn't start with a ticket pattern and no reason to put it
    /// beside.
    fn starts(&self) -> bool {
        self.on("KEYRING_REQUIRE_REASON") || !self.on("KEYRING_REASON_TICKET_PATTERN")
    }

    fn pairs(&self) -> impl Iterator<Item = [(usize, usize); 2]> {
        let v = self.0;
        (0..v.len()).flat_map(move |a| (a + 1..v.len()).map(move |b| [(a, v[a]), (b, v[b])]))
    }

    fn audited(&self) -> bool {
        self.on("KEYRING_AUDIT_REQUIRED")
    }

    fn asks_reason(&self, reads: bool) -> bool {
        match self.value("KEYRING_REQUIRE_REASON") {
            "all" => true,
            "reveal" => reads,
            _ => false,
        }
    }
}

/// Mixes that hold every pair of values that Keyring starts with.
fn mixes(r: &mut Rng) -> Vec<Mix> {
    let any = |r: &mut Rng| loop {
        let m = Mix(SETTINGS.map(|(_, values)| r.usize(values.len())));
        if m.starts() {
            return m;
        }
    };
    let mut left: Vec<_> = Vec::new();
    for (a, (_, va)) in SETTINGS.iter().enumerate() {
        for (b, (_, vb)) in SETTINGS.iter().enumerate().skip(a + 1) {
            left.extend((0..va.len()).flat_map(|x| (0..vb.len()).map(move |y| [(a, x), (b, y)])));
        }
    }
    // The one pair that it refuses to start with.
    left.retain(|p| *p != [(0, 0), (1, 1)]);
    let mut all = Vec::new();
    while !left.is_empty() {
        let new = |m: &Mix| m.pairs().filter(|p| left.contains(p)).count();
        let best = (0..200).map(|_| any(r)).max_by_key(new).unwrap();
        // One of what is left goes in as it is, so this ends.
        let best = if new(&best) > 0 {
            best
        } else {
            loop {
                let mut m = any(r);
                for (at, v) in left[0] {
                    m.0[at] = v;
                }
                if m.starts() {
                    break m;
                }
            }
        };
        left.retain(|p| !best.pairs().any(|q| q == *p));
        all.push(best);
    }
    all
}

#[test]
fn the_mixes_hold_every_pair() {
    let all = mixes(&mut Rng::from_env(0x5eed_0031));
    assert!(all.iter().all(Mix::starts));
    assert!((9..=20).contains(&all.len()), "{} mixes", all.len());
    for (a, (na, va)) in SETTINGS.iter().enumerate() {
        for (b, (nb, vb)) in SETTINGS.iter().enumerate().skip(a + 1) {
            for (x, y) in (0..va.len()).flat_map(|x| (0..vb.len()).map(move |y| (x, y))) {
                let held = all.iter().any(|m| m.0[a] == x && m.0[b] == y);
                let refused = (a, x, b, y) == (0, 0, 1, 1);
                assert_ne!(held, refused, "{na}={:?}, {nb}={:?}", va[x], vb[y]);
            }
        }
    }
}

/// A seeded world with this mix on, by someone who has just signed in.
async fn mix_world(
    mix: &Mix,
    ingest: &ingestion::MockIngestion,
    identity: &support::MockIdentity,
) -> support::World {
    let mut settings = if mix.audited() {
        sink_settings(ingest, identity)
    } else {
        Vec::new()
    };
    for (name, _) in SETTINGS {
        let v = mix.value(name);
        if !v.is_empty() {
            settings.push((name, v.to_owned()));
        }
    }
    let w = support::world_configured(settings, |c| {
        if let Some(sink) = &mut c.audit_sink {
            sink.tuning.flush_every = Duration::from_millis(5);
        }
    })
    .await;
    hardening::just_signed_in(&w);
    let w = hardening::seed(w).await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    w
}

/// Every page, under every mix: it opens, it keeps the rules that all pages
/// keep, and it offers what this mix has and nothing that it hasn't.
#[tokio::test]
async fn every_page_opens_under_every_mix() {
    for mix in mixes(&mut Rng::from_env(0x5eed_0031)) {
        let ingest = ingestion::start().await;
        let identity = support::start_identity().await;
        let w = mix_world(&mix, &ingest, &identity).await;
        let mut opened = 0;
        for (pattern, get, _) in routes() {
            if !get || pattern.starts_with("/auth/") || pattern.contains("{file}") {
                continue;
            }
            let path = fill(&mut Rng::from_env(1), &pattern, true);
            let res = w.get(&path).await;
            let status = res.status();
            // One of them is a certificate.
            let html = support::body_bytes(res).await;
            let html = String::from_utf8_lossy(&html);
            let what = format!("{path} with {mix:?}: {status}");
            assert!(
                !status.is_server_error() || path.starts_with("/healthz"),
                "{what}"
            );
            // What isn't on isn't offered, and says so if it's asked for.
            for (setting, link) in [
                ("KEYRING_SHARING", "/share\""),
                ("KEYRING_ALLOW_PURGE", "/purge\""),
            ] {
                assert!(mix.on(setting) || !html.contains(link), "{what}: {link}");
            }
            // The report to download is a page of its own, with no site around it.
            if status != StatusCode::OK || !html.contains("<main id=\"main\"") {
                continue;
            }
            opened += 1;
            crate::accessibility::page_basics(&html, &what);
            for form in html.split("<form ").skip(1) {
                let form = form.split("</form>").next().unwrap();
                let changes = form.starts_with("method=\"post\"")
                    && form.contains("action=\"/v/kv-test/")
                    && form.contains("name=\"reason\"");
                assert!(
                    !changes || mix.on("KEYRING_REQUIRE_REASON") || pattern.contains("/my-access"),
                    "{what}: asks for a reason nobody needs: {form}"
                );
            }
        }
        assert!(opened > 45, "only {opened} pages with {mix:?}");
        let one = w.page("/v/kv-test/secrets/db-password").await.1;
        assert_eq!(
            one.contains("/share\""),
            mix.on("KEYRING_SHARING"),
            "{mix:?}"
        );
        let gone = w.page("/v/kv-test/secrets/-/deleted/old-secret").await.1;
        let purge = gone.contains("/purge\"");
        assert_eq!(purge, mix.on("KEYRING_ALLOW_PURGE"), "{mix:?}");
    }
}

/// Forms that change an item, sent once with only what the page itself needs
/// and once with everything that a rule could ask for. The first goes through
/// when no rule of this mix is broken, and the second always does.
#[tokio::test]
async fn every_change_goes_through_when_its_rules_are_met() {
    let (mut through, mut stopped) = (0, 0);
    for mix in mixes(&mut Rng::from_env(0x5eed_0031)) {
        let ingest = ingestion::start().await;
        let identity = support::start_identity().await;
        let w = mix_world(&mix, &ingest, &identity).await;
        let stock = w.kv.state.stock();
        for (pattern, _, post) in routes() {
            let own_tests = [
                "/my-access/",
                "/share",
                "/-/bulk",
                "/-/upload",
                "/-/import",
                "/copy",
                "/cancel",
            ];
            if !post || !pattern.starts_with("/v/") || own_tests.iter().any(|r| pattern.contains(r))
            {
                continue;
            }
            let path = fill(&mut Rng::from_env(1), &pattern, true);
            let reads = ["/reveal", "/download-key"]
                .iter()
                .any(|e| path.ends_with(e));
            for full in [false, true] {
                w.kv.state.put_back(&stock);
                let page = w.page(&path).await.1;
                let mut form = form_that_works(&w, &path, full).await;
                let sent = if mix.audited() {
                    // Setup deleted a certificate and key. Both page reads
                    // can also log a refusal (e.g. when purge is disabled).
                    // Drain them before measuring the POST on its own.
                    events(&w, &ingest, 0, 2).await.len()
                } else {
                    0
                };
                // Keyring keeps the name of a certificate it asked for.
                for (k, v) in &mut form {
                    if *k == "name" {
                        *v = format!("new-{}", through + stopped);
                    }
                }
                let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
                let before = kv_snapshot(&w);
                let res = w.post(&path, &form).await;
                let status = res.status();
                let shown = reads
                    && status == StatusCode::OK
                    && !support::body_text(res).await.contains("name=\"reason\"");
                let done = shown || kv_snapshot(&w) != before;

                let off = path.ends_with("/purge") && !mix.on("KEYRING_ALLOW_PURGE");
                let reason = mix.asks_reason(reads);
                let owner = mix.on("KEYRING_REQUIRE_OWNER") && page.contains("name=\"owner\"");
                let policy = mix.on("KEYRING_PASSWORD_POLICY") && page.contains("name=\"value\"");
                let want = !off && (full || !(reason || owner || policy));
                let what = format!("{path}, everything: {full}, {mix:?}: {status}");
                assert_eq!(done, want, "{what}");
                *if done { &mut through } else { &mut stopped } += 1;

                if !mix.audited() {
                    assert!(ingest.state.rows().is_empty(), "{what}");
                    continue;
                }
                let rows = events(&w, &ingest, sent, 1).await;
                assert_eq!(rows.len(), 1, "{what}: {rows:#?}");
                let row = &rows[0];
                assert_eq!(row["Outcome"] == "success", done, "{what}: {row:#?}");
                // Done or refused, it says what it was about.
                assert_eq!(row["Vault"], "kv-test", "{what}: {row:#?}");
                let named = row["ItemName"].is_string();
                assert!(named || !pattern.contains("{name}"), "{what}: {row:#?}");
                // The reason and ticket are in the event when they were asked
                // for, and what somebody adds to a form unasked isn't.
                let given = |k: &str| STRICT_FIELDS.iter().find(|(n, _)| *n == k).unwrap().1;
                let kept = |k: &str| (full && reason && !off).then(|| given(k));
                assert_eq!(
                    row["Reason"].as_str().filter(|v| !v.is_empty()),
                    kept("reason"),
                    "{what}: {row:#?}"
                );
                let ticket = row["Ticket"].as_str().filter(|v| !v.is_empty());
                let asked = mix.on("KEYRING_REASON_TICKET_PATTERN");
                let kept = kept("ticket").filter(|_| asked);
                assert_eq!(ticket, kept, "{what}: {row:#?}");
            }
        }
    }
    assert!(through > 300 && stopped > 100, "{through}, {stopped}");
}
