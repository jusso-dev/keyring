//! Every route again, with the services behind it broken: errors, a
//! gateway's page, nothing, the wrong shape, an answer cut off half way.
//!
//! What must hold whatever breaks: the answer is a page of Keyring's own,
//! nothing of Azure's or a gateway's text is in it, a change that wasn't
//! made is never shown as made, one that may have been is said to be
//! unclear, and something that couldn't be read isn't called empty.

use axum::http::StatusCode;

use crate::bug_history_props::Rng;
use crate::route_sweep::{fill, routes};
use crate::support;
use support::fault::{Broken, Fault};

/// An answer: its status, where it redirects, and its body as text.
pub(crate) struct Answer {
    pub status: StatusCode,
    pub to: String,
    pub text: String,
}

async fn read(res: axum::http::Response<axum::body::Body>) -> Answer {
    use http_body_util::BodyExt;
    let (status, to) = (res.status(), support::location(&res));
    // Some downloads aren't text.
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes).replace("&#39;", "'");
    assert!(!text.contains("LEAKED-GATEWAY-PAGE"), "a gateway's page");
    // Key Vault's explanation of a refusal is shown where the form says whose
    // words they are, and nowhere else.
    assert!(
        !text.contains("LEAKED-AZURE-MESSAGE") || text.contains("Key Vault said:"),
        "Azure's own text: {status} {text}"
    );
    Answer { status, to, text }
}

/// The routes this sweep opens: not sign-in, static files or health, which
/// call neither service.
pub(crate) fn swept(pattern: &str) -> bool {
    !["/auth", "/hooks", "/static", "/healthz", "/favicon"]
        .iter()
        .any(|p| pattern.starts_with(p))
}

/// Post a form that would work, with every change Key Vault is asked for
/// going wrong in one way (or, with `None`, going right). Also whether
/// Key Vault changed. `strict`: with every optional check on.
pub(crate) async fn try_change(strict: bool, pattern: &str, how: Option<Broken>) -> (Answer, bool) {
    let path = fill(&mut Rng::from_env(1), pattern, true);
    let w = if strict {
        crate::hardening::seeded_strict().await
    } else {
        crate::hardening::seeded().await
    };
    let form = crate::hardening::form_that_works(&w, &path, strict).await;
    let fields: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let before = crate::hardening::kv_snapshot(&w);
    *w.kv.state.fault.lock().unwrap() = how.map(Fault::writes);
    let answer = read(w.post(&path, &fields).await).await;
    (answer, before != crate::hardening::kv_snapshot(&w))
}

#[tokio::test]
async fn a_change_is_never_called_done_unless_key_vault_says_so() {
    let r = &mut Rng::from_env(0x5eed_0003);
    let mut covered = 0;
    for (pattern, _, post) in routes() {
        if !post || !swept(&pattern) {
            continue;
        }
        let strict = r.usize(2) == 0;
        let (healthy, changed) = try_change(strict, &pattern, None).await;
        if !changed {
            // This form needs more than the sweep fills in, or changes
            // nothing in Key Vault.
            continue;
        }
        covered += 1;
        assert!(healthy.status.is_redirection(), "{pattern}");
        // The two that look most like success, and two of the others.
        let mut faults = vec![Broken::Html, Broken::CutShort];
        for _ in 0..2 {
            faults.push(*r.pick(&Broken::ALL));
        }
        for how in faults {
            // An object of the wrong shape can still be Key Vault's yes.
            if how == Broken::WrongTypes {
                continue;
            }
            let (a, changed) = try_change(strict, &pattern, Some(how)).await;
            let what = format!(
                "{pattern} (strict: {strict}) with {how:?}: {} {}",
                a.status, a.to
            );
            assert_eq!(changed, how.carried_out(), "{what}");
            // Purge answers with no body, so there is nothing to cut off
            // and nothing to miss.
            let bodiless =
                pattern.ends_with("/purge") && matches!(how, Broken::CutShort | Broken::Empty);
            if bodiless {
                assert!(a.status.is_redirection(), "{what}");
                continue;
            }
            assert!(
                !a.status.is_redirection() && a.status != StatusCode::OK,
                "{what}"
            );
            assert_ne!(a.status, StatusCode::INTERNAL_SERVER_ERROR, "{what}");
            // A plain refusal is one. After anything else the change may
            // have been made, so the page says that and nothing firmer.
            let refused = matches!(how, Broken::Status(400..=499) | Broken::WantsMfa(_));
            assert_eq!(
                a.text.contains("can't tell if that worked"),
                !refused,
                "{what}"
            );
        }
    }
    assert!(covered >= 21, "only {covered} changes were swept");
}

#[tokio::test]
async fn pages_say_what_could_not_be_read() {
    let r = &mut Rng::from_env(0x5eed_0004);
    // The two services in turn, each with a few ways of breaking.
    for key_vault in [true, false] {
        for how in [
            Broken::Status(500),
            Broken::Html,
            *r.pick(&Broken::ALL),
            *r.pick(&Broken::ALL),
        ] {
            let w = crate::hardening::seeded().await;
            *w.arm.state.vaults.lock().unwrap() =
                vec![support::vault_row("kv-test", "sub-a", true)];
            let fault = Some(Fault::every_request(how));
            if key_vault {
                *w.kv.state.fault.lock().unwrap() = fault;
            } else {
                *w.arm.state.fault.lock().unwrap() = fault;
            }
            for (pattern, get, _) in routes() {
                if !get || !swept(&pattern) {
                    continue;
                }
                let mut path = fill(r, &pattern, true);
                match pattern.as_str() {
                    "/search" => path += "?q=db",
                    p if p.starts_with("/environments") => path += "?vaults=kv-test",
                    _ => {}
                }
                let a = read(w.get(&path).await).await;
                let broken = if key_vault { "Key Vault" } else { "ARM" };
                let what = format!("{path} with {broken} {how:?}: {}", a.status);
                assert_ne!(a.status, StatusCode::INTERNAL_SERVER_ERROR, "{what}");
                if a.status != StatusCode::OK {
                    continue;
                }
                // Said as a fact, these would be wrong.
                for claim in [
                    "No secrets found in the selected vaults",
                    "these vaults are empty",
                    "Nothing matches.",
                    "No secrets here yet",
                ] {
                    assert!(!a.text.contains(claim), "{claim:?} on {what}");
                }
                if key_vault && ["/expiry.csv", "/expiry/age.csv"].contains(&&*pattern) {
                    assert!(a.text.contains("NOT READ"), "{what}");
                }
            }
            if !key_vault {
                let a = read(w.get("/").await).await;
                assert!(
                    a.text.contains("summary of your vaults isn't shown"),
                    "{how:?}"
                );
            }
        }
    }
}
