//! A button pressed twice. The browser shows the answer to the second press,
//! so that one has to make sense beside the first having worked.

use std::time::Duration;

use axum::http::StatusCode;

use crate::bug_history_props::Rng;
use crate::hardening::{form_that_works, seeded};
use crate::route_sweep::{fill, routes};
use crate::support;

/// The changes one press of a button makes to one item in Key Vault.
fn changes() -> Vec<String> {
    let not_one = [
        "/bulk",
        "/import",
        "/upload",
        "/share",
        "/copy",
        "/reveal",
        "/download-key",
        "/pending/cancel",
    ];
    routes()
        .into_iter()
        .filter(|(p, _, post)| {
            *post
                && p.starts_with("/v/{vault}/")
                && !p.contains("/my-access/")
                && !not_one.iter().any(|n| p.contains(n))
        })
        .map(|(p, _, _)| fill(&mut Rng::from_env(1), &p, true))
        .collect()
}

#[tokio::test]
async fn the_second_press_says_the_first_is_doing_it() {
    let all = changes();
    assert!(all.len() >= 18, "{all:?}");
    // Side by side, each in worlds of its own: the pauses add up otherwise.
    let mut set = tokio::task::JoinSet::new();
    for path in all {
        set.spawn(async move { pressed_twice(&path).await });
    }
    while let Some(done) = set.join_next().await {
        done.unwrap();
    }
}

async fn pressed_twice(path: &str) {
    let once = seeded().await;
    let first = press(&once, path, Duration::ZERO).await;
    assert_eq!(first.status(), StatusCode::SEE_OTHER, "{path}");

    let w = seeded().await;
    *w.kv.state.delay.lock().unwrap() = Duration::from_millis(400);
    let (first, second) = tokio::join!(
        press(&w, path, Duration::ZERO),
        press(&w, path, Duration::from_millis(100)),
    );
    *w.kv.state.delay.lock().unwrap() = Duration::ZERO;
    assert_eq!(first.status(), StatusCode::SEE_OTHER, "{path}");
    assert_eq!(second.status(), StatusCode::CONFLICT, "{path}");
    let html = support::body_text(second).await;
    assert!(
        html.contains("the first press is doing it"),
        "{path}: {html}"
    );
    // To a page that is there, to see what came of it.
    let link = html.split(">Check it now</a>").next().unwrap();
    let to = link.rsplit("href=\"").next().unwrap();
    let to = to.split('"').next().unwrap();
    assert_eq!(w.page(to).await.0, StatusCode::OK, "{path} leads to {to}");
    assert_eq!(writes(&w), writes(&once), "{path}: made once");
}

/// Post the form that makes the change, `after` filling it in.
async fn press(w: &support::World, path: &str, after: Duration) -> axum::response::Response {
    let form = form_that_works(w, path, false).await;
    let fields: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
    tokio::time::sleep(after).await;
    w.post(path, &fields).await
}

/// What Key Vault was asked to change, in order.
fn writes(w: &support::World) -> Vec<String> {
    let log = w.kv.state.log.lock().unwrap();
    let mut writes: Vec<String> = log
        .iter()
        .filter(|l| !l.starts_with("GET "))
        .cloned()
        .collect();
    // Version numbers differ between two worlds only in what they are.
    writes.sort();
    writes
}

/// Somebody with no role on the vault, trying again and again. Each try holds
/// the item while Key Vault is asked, so after a few they have to wait, and
/// Key Vault isn't asked again.
#[tokio::test]
async fn a_change_refused_over_and_over_has_to_wait() {
    let w = seeded().await;
    *w.kv.state.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    let path = "/v/kv-test/secrets/db-password/enabled";
    for _ in 0..10 {
        let res = w.post(path, &[("state", "off")]).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }
    let asked = w.kv.state.log.lock().unwrap().len();
    let res = w.post(path, &[("state", "off")]).await;
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    let html = support::body_text(res).await;
    assert!(html.contains("Try again in half a minute"), "{html}");
    assert_eq!(w.kv.state.log.lock().unwrap().len(), asked);
}
