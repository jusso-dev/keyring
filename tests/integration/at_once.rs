//! Several people saving the same item at the same moment, or one after the
//! other from pages opened together. At most one save goes through, everyone
//! else is told why theirs didn't, and Key Vault ends up with exactly the
//! one that did.

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;

use crate::support;

/// Each page, and what it posts beside the fields it was filled in with.
/// `#` is the number of the person saving.
const SAVES: [(&str, &[(&str, &str)]); 8] = [
    (
        "/v/kv-test/secrets/db-password/edit",
        &[
            ("tag-name-1", "by"),
            ("tag-value-1", "#"),
            ("enabled", "on"),
        ],
    ),
    (
        "/v/kv-test/secrets/db-password/value",
        &[("value", "value-#"), ("enabled", "on")],
    ),
    (
        "/v/kv-test/secrets/-/new",
        &[
            ("name", "brand-new"),
            ("value", "value-#"),
            ("enabled", "on"),
        ],
    ),
    (
        "/v/kv-test/secrets/db-password/delete",
        &[("confirm_name", "db-password")],
    ),
    ("/v/kv-test/keys/app-key/rotate", &[]),
    (
        "/v/kv-test/keys/app-key/details",
        &[("description", "by #")],
    ),
    (
        "/v/kv-test/certificates/web-tls/details",
        &[("description", "by #")],
    ),
    (
        "/v/kv-test/certificates/web-tls/delete",
        &[("confirm_name", "web-tls")],
    ),
];

struct Saved {
    who: usize,
    status: StatusCode,
    text: String,
}

/// Open `path` once, then post it as each of `people`, together or in turn.
async fn save(
    path: &'static str,
    fields: &'static [(&str, &str)],
    people: usize,
    together: bool,
) -> (Arc<support::World>, Vec<Saved>, usize) {
    let w = Arc::new(crate::hardening::seeded().await);
    let (status, html) = w.page(path).await;
    assert_eq!(status, StatusCode::OK, "{path}");
    let shown: Vec<(&str, String)> = ["version", "updated", "seen"]
        .into_iter()
        .filter_map(|n| Some((n, support::hidden_value(&html, n)?)))
        .collect();
    let before = writes(&w);
    // Long enough for the saves to overlap inside Key Vault.
    *w.kv.state.delay.lock().unwrap() = Duration::from_millis(if together { 10 } else { 0 });
    let post = |who: usize| {
        let (w, mut form) = (w.clone(), shown.clone());
        form.extend(
            fields
                .iter()
                .map(|(k, v)| (*k, v.replace('#', &who.to_string()))),
        );
        async move {
            let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let res = w.post(path, &form).await;
            Saved {
                who,
                status: res.status(),
                text: support::body_text(res).await,
            }
        }
    };
    let mut saves = Vec::new();
    if together {
        let mut set = tokio::task::JoinSet::new();
        for who in 0..people {
            set.spawn(post(who));
        }
        saves = set.join_all().await;
    } else {
        for who in 0..people {
            saves.push(post(who).await);
        }
    }
    let made = writes(&w) - before;
    (w, saves, made)
}

fn writes(w: &support::World) -> usize {
    let log = w.kv.state.log.lock().unwrap();
    log.iter().filter(|l| !l.starts_with("GET ")).count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_one_save_goes_through() {
    for (path, fields) in SAVES {
        for (people, together) in [(8, true), (3, false)] {
            let what = format!("{path}, {people} people, together: {together}");
            let (w, saves, made) = save(path, fields, people, together).await;
            let done: Vec<usize> = saves
                .iter()
                .filter(|s| s.status.is_redirection())
                .map(|s| s.who)
                .collect();
            let [winner] = done[..] else {
                panic!("{done:?} went through: {what}");
            };
            // Key Vault itself turns down a delete of something gone.
            if !path.ends_with("/delete") {
                assert_eq!(made, 1, "changes sent to Key Vault: {what}");
            }
            for s in saves.iter().filter(|s| s.who != winner) {
                // Busy, changed since, taken, or gone: never a crash, and
                // never a page that reads as if it had worked.
                assert!(
                    matches!(s.status.as_u16(), 404 | 409 | 422 | 503),
                    "{} {what}",
                    s.status
                );
                assert!(!s.text.is_empty(), "{what}");
            }
            // What was kept is the winner's, whole.
            let tagged = |tags: &std::collections::BTreeMap<String, String>, k: &str| {
                tags.get(k).cloned().unwrap_or_default()
            };
            match path {
                "/v/kv-test/secrets/db-password/edit" => {
                    let v = w.kv.state.current("db-password").unwrap();
                    assert_eq!(tagged(&v.tags, "by"), winner.to_string(), "{what}");
                }
                "/v/kv-test/secrets/db-password/value" => {
                    let v = w.kv.state.current("db-password").unwrap();
                    assert_eq!(v.value, format!("value-{winner}"), "{what}");
                    assert_eq!(w.kv.state.version_count("db-password"), 3, "{what}");
                }
                "/v/kv-test/secrets/-/new" => {
                    let v = w.kv.state.current("brand-new").unwrap();
                    assert_eq!(v.value, format!("value-{winner}"), "{what}");
                    assert_eq!(w.kv.state.version_count("brand-new"), 1, "{what}");
                }
                "/v/kv-test/keys/app-key/rotate" => {
                    assert_eq!(w.kv.state.key_versions("app-key"), 2, "{what}");
                }
                _ => {}
            }
        }
    }
}
