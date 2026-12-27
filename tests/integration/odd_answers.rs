//! Azure answers, and one value in the answer isn't what it should be: gone,
//! null, of another type, empty, endless, or written by somebody who wants to
//! get into the page. Whichever value it is, each page is still Keyring's own.

use axum::http::StatusCode;

use crate::bug_history_props::{Rng, cases};
use crate::fault_sweep::{swept, try_change};
use crate::route_sweep::{fill, routes};
use crate::support;
use support::fault::{Broken, Fault, HOSTILE};

/// Seeded, with roles, events and alerts, so that every kind of answer has
/// something in it.
async fn full_world() -> support::World {
    let w = crate::hardening::seeded().await;
    let mut row = support::vault_row("kv-test", "sub-a", true);
    row["tags"] =
        serde_json::json!({"env": "prod", "app": "pay", "keyring-owners": "a@example.com"});
    *w.arm.state.vaults.lock().unwrap() =
        vec![row, support::vault_row("kv-pay-dev", "sub-a", true)];
    crate::pages_agree::people_and_events(&w);
    w
}

fn is_page(res: &axum::http::Response<axum::body::Body>) -> bool {
    let kind = res.headers().get("content-type");
    kind.is_some_and(|k| k.to_str().unwrap().starts_with("text/html"))
}

#[tokio::test]
async fn one_odd_value_never_breaks_a_page() {
    let r = &mut Rng::from_env(0x5eed_0032);
    let mut shown = 0;
    for _ in 0..cases().div_ceil(64) {
        for (pattern, get, _) in routes() {
            if !get || !swept(&pattern) {
                continue;
            }
            let mut path = fill(r, &pattern, true);
            match pattern.as_str() {
                "/search" => path += "?q=db",
                p if p.starts_with("/environments") => path += "?vaults=kv-test,kv-pay-dev",
                _ => {}
            }
            // Its own: what one page reads is kept for the next.
            let w = full_world().await;
            let how = Broken::Odd(r.next_u64());
            let (vault, azure) = (r.usize(4) != 0, r.usize(4) != 0);
            let fault = Some(Fault::every_request(how));
            *w.kv.state.fault.lock().unwrap() = fault.filter(|_| vault || !azure);
            *w.arm.state.fault.lock().unwrap() = fault.filter(|_| azure);
            let res = w.get(&path).await;
            let status = res.status();
            let what = format!("{path} with {how:?}, vault {vault}, azure {azure}: {status}");
            assert_ne!(status, StatusCode::INTERNAL_SERVER_ERROR, "{what}");
            if !is_page(&res) {
                continue;
            }
            let html = support::body_text(res).await;
            assert!(!html.contains(HOSTILE), "{what}");
            if status == StatusCode::OK && html.contains("<main id=\"main\"") {
                shown += 1;
                crate::accessibility::page_basics(&html, &what);
            }
        }
    }
    assert!(shown > 60, "only {shown} pages were shown");
}

/// Key Vault makes the change, and one value in what it answers is odd. The
/// person is told that it was made, or that nobody can tell. Not that it
/// failed: they would do it again.
#[tokio::test]
async fn a_change_that_was_made_is_never_called_refused() {
    let r = &mut Rng::from_env(0x5eed_0033);
    let (mut told, mut unclear) = (0, 0);
    for _ in 0..cases().div_ceil(80) {
        for (pattern, _, post) in routes() {
            if !post || !swept(&pattern) {
                continue;
            }
            let strict = r.usize(2) == 0;
            let how = Broken::Odd(r.next_u64());
            let (a, changed) = try_change(strict, &pattern, Some(how)).await;
            if !changed {
                // The form needs more than the sweep fills in.
                continue;
            }
            let what = format!("{pattern} (strict: {strict}) with {how:?}: {}", a.status);
            assert!(!a.text.contains(HOSTILE), "{what}");
            if a.status.is_redirection() {
                told += 1;
            } else {
                assert!(
                    a.text.contains("can't tell if that worked"),
                    "{what}: {}",
                    a.text
                );
                unclear += 1;
            }
        }
    }
    assert!(told > 20 && unclear > 5, "{told} and {unclear}");
}
