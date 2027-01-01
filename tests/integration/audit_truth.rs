//! What the audit log says about a change is what happened to it. Every form
//! that changes something is posted with Key Vault well, refusing, failing,
//! or answering so badly that nobody can tell, and the one event it leaves
//! is compared with Key Vault itself.

use std::time::Duration;

use axum::http::{Method, StatusCode};

use crate::audit_sink::sink_settings;
use crate::bug_history_props::Rng;
use crate::route_sweep::{fill, routes};
use crate::support;
use keyring::audit::OUTCOME_UNKNOWN;
use support::fault::{Broken, Fault};
use support::ingestion::{self, MockIngestion};

/// Wait for every event so far to arrive, and return those after `skip`.
/// `ingest` is this world's own: it is compared with what its sink sent.
pub(crate) async fn events(
    w: &support::World,
    ingest: &MockIngestion,
    skip: usize,
    at_least: usize,
) -> Vec<serde_json::Value> {
    let sink = w.state.audit_sink.as_ref().unwrap();
    for _ in 0..4_000 {
        let health = sink.health();
        let arrived = ingest.state.rows().len();
        if health.queued == 0
            && health.in_flight == 0
            && health.sent as usize == arrived
            && arrived >= skip + at_least
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let rows = ingest.state.rows();
    let sent = sink.health().sent as usize;
    assert!(
        sent == rows.len() && rows.len() >= skip + at_least,
        "sent {sent}, {} arrived, wanted {at_least} after {skip}",
        rows.len()
    );
    rows[skip..].to_vec()
}

#[tokio::test]
async fn the_event_for_a_change_says_what_happened_to_it() {
    check_events(false).await;
}

/// The same with every optional check on. The event also has the reason and
/// ticket given.
#[tokio::test]
async fn the_event_for_a_change_says_so_with_every_check_on() {
    check_events(true).await;
}

/// Forms that change nothing in Key Vault, or take more than one post or
/// vault: `tests/audit_events.rs` and each page's own tests have them.
const ELSEWHERE: [&str; 12] = [
    "/-/bulk",
    "/-/bulk/apply",
    "/-/upload",
    "/-/upload/cancel",
    "/-/upload/confirm",
    "/-/import",
    "/-/import/cancel",
    "/-/import/confirm",
    "/{name}/copy",
    "/{name}/reveal",
    "/{name}/download-key",
    "/pending/cancel",
];

async fn check_events(strict: bool) {
    let mut covered = 0;
    for (pattern, _, post) in routes() {
        // Changes to items in Key Vault. Roles and shares have their own.
        let roles = ["/my-access/", "/share"]
            .iter()
            .any(|r| pattern.contains(r));
        if !post || !pattern.starts_with("/v/") || roles {
            continue;
        }
        for how in [
            None,
            Some(Broken::Status(403)),
            Some(Broken::Status(500)),
            Some(Broken::CutShort),
        ] {
            let ingest = ingestion::start().await;
            let identity = support::start_identity().await;
            let mut settings = sink_settings(&ingest, &identity);
            if strict {
                settings.extend(crate::hardening::STRICT.map(|(k, v)| (k, v.to_owned())));
            } else {
                settings.push(("KEYRING_ALLOW_PURGE", "true".into()));
                settings.push(("KEYRING_SHARING", "true".into()));
            }
            let w = support::world_configured(settings, |c| {
                c.audit_sink.as_mut().unwrap().tuning.flush_every = Duration::from_millis(5);
            })
            .await;
            if strict {
                crate::hardening::just_signed_in(&w);
            }
            let w = crate::hardening::seed(w).await;
            let path = fill(&mut Rng::from_env(1), &pattern, true);
            let form = crate::hardening::form_that_works(&w, &path, strict).await;
            let fields: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
            // Setting up deleted a certificate and a key.
            let skip = events(&w, &ingest, 0, 2).await.len();
            let before = crate::hardening::kv_snapshot(&w);
            *w.kv.state.fault.lock().unwrap() = how.map(Fault::writes);
            let status = w.post(&path, &fields).await.status();
            let changed = before != crate::hardening::kv_snapshot(&w);
            if how.is_none() {
                let elsewhere = ELSEWHERE.iter().any(|e| pattern.ends_with(e));
                assert_ne!(changed, elsewhere, "{pattern}: {status}");
                if !changed {
                    break;
                }
                covered += 1;
            }
            let rows = events(&w, &ingest, skip, 1).await;
            let what = format!("{pattern} with {how:?} ({status}): {rows:#?}");
            assert_eq!(rows.len(), 1, "one event: {what}");
            let row = &rows[0];
            // A purge answers with nothing, so there is nothing to cut off.
            let how = how.filter(|h| !(pattern.ends_with("/purge") && *h == Broken::CutShort));
            let want = match how {
                None => ("success", ""),
                Some(Broken::Status(403)) => ("denied", "MockFault"),
                _ => ("failed", OUTCOME_UNKNOWN),
            };
            let code = row["ReasonCode"].as_str().unwrap_or_default();
            assert_eq!((row["Outcome"].as_str().unwrap(), code), want, "{what}");
            // Enough to find the call in Key Vault's own log, and who made it.
            for column in ["KvRequestId", "ActorObjectId", "ItemName", "SessionRef"] {
                let value = row[column].as_str().unwrap_or_default();
                assert!(!value.is_empty(), "no {column}: {what}");
            }
            assert_eq!(row["Vault"], "kv-test", "{what}");
            if strict {
                assert_eq!(row["Reason"], "Checking every form", "{what}");
                assert_eq!(row["Ticket"], "INC0012345", "{what}");
            }
            if want.0 == "success" {
                assert!(changed && status.is_redirection(), "{what}");
            }
        }
    }
    assert!(covered >= 21, "only {covered} changes were checked");
}

/// A world with the audit sink on, writing to `ingest`.
pub(crate) async fn audited(
    ingest: &MockIngestion,
    identity: &support::MockIdentity,
) -> support::World {
    audited_with(ingest, identity, &[]).await
}

pub(crate) async fn audited_with(
    ingest: &MockIngestion,
    identity: &support::MockIdentity,
    extra: &[(&'static str, &str)],
) -> support::World {
    let mut settings = sink_settings(ingest, identity);
    settings.extend(extra.iter().map(|(k, v)| (*k, (*v).to_owned())));
    let w = support::world_configured(settings, |c| {
        c.audit_sink.as_mut().unwrap().tuning.flush_every = Duration::from_millis(5);
    })
    .await;
    w.kv.state.put("db-password", "one");
    w
}

const PENDING: &str = "/v/kv-test/certificates/pub-tls/pending/cancel";
const NEW_CERTIFICATE: [(&str, &str); 6] = [
    ("name", "pub-tls"),
    ("common_name", "app.example.com"),
    ("validity_months", "12"),
    ("format", "pfx"),
    ("renewal", "auto"),
    ("issuer", "DigiCert-OV"),
];

/// The ID of the request for `pub-tls`, as its page posts it.
async fn request_id(w: &support::World) -> String {
    let (_, html) = w.page("/v/kv-test/certificates/pub-tls").await;
    support::hidden_value(&html, "request").expect("a request under way")
}

/// Cancelling a certificate request has its own way of claiming the item,
/// since the request holds a claim already.
#[tokio::test]
async fn an_unclear_cancel_is_logged_as_unclear() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let w = audited(&ingest, &identity).await;
    *w.kv.state.cert_extra.issuers.lock().unwrap() = vec!["DigiCert-OV".into()];
    let res = w
        .post("/v/kv-test/certificates/-/new", &NEW_CERTIFICATE)
        .await;
    assert!(res.status().is_redirection(), "{}", res.status());
    let skip = events(&w, &ingest, 0, 1).await.len();
    let id = request_id(&w).await;
    *w.kv.state.fault.lock().unwrap() = Some(Fault::writes(Broken::CutShort));
    let html = support::body_text(w.post(PENDING, &[("request", &id)]).await).await;
    assert!(html.contains("can&#39;t tell if that worked"), "{html}");
    let rows = events(&w, &ingest, skip, 1).await;
    assert_eq!(rows[0]["Action"], "certificate.pending.cancel");
    assert_eq!(rows[0]["ReasonCode"], OUTCOME_UNKNOWN);
}

/// The event of a disable says which version it was, and one of a form that
/// was saved as it was says that nothing changed.
#[tokio::test]
async fn an_event_says_what_was_changed_and_when_nothing_was() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let w = audited(&ingest, &identity).await;
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    let version = w.kv.state.current("db-password").unwrap().version;
    w.post(
        "/v/kv-test/secrets/db-password/enabled",
        &[("state", "off")],
    )
    .await;
    let rows = events(&w, &ingest, 0, 1).await;
    assert_eq!(rows[0]["Action"], "secret.enabled.set");
    assert_eq!(rows[0]["ItemVersion"], version.as_str());

    let form = "/v/kv-test/keys/app-key/details";
    let (_, html) = w.page(form).await;
    let seen = |f: &str| support::hidden_value(&html, f).unwrap_or_default();
    let (version, updated) = (seen("version"), seen("updated"));
    let same = [("version", version.as_str()), ("updated", updated.as_str())];
    let res = w.post(form, &same).await;
    assert_eq!(res.status(), axum::http::StatusCode::SEE_OTHER);
    let rows = events(&w, &ingest, 1, 1).await;
    assert_eq!(rows[0]["Action"], "key.update");
    assert_eq!(rows[0]["Outcome"], "success");
    assert_eq!(rows[0]["ReasonCode"], keyring::audit::NO_CHANGE);
}

/// Someone else's change holds the item, so this one is never sent. That
/// isn't "it may have been made", on the page or in the log.
#[tokio::test]
async fn a_change_that_was_never_sent_says_so() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let w = audited(&ingest, &identity).await;
    *w.kv.state.cert_extra.issuers.lock().unwrap() = vec!["DigiCert-OV".into()];
    // Two changes with no clear answer, which hold their items.
    *w.kv.state.fault.lock().unwrap() = Some(Fault::writes(Broken::CutShort));
    w.post("/v/kv-test/certificates/-/new", &NEW_CERTIFICATE)
        .await;
    w.post(
        "/v/kv-test/secrets/db-password/enabled",
        &[("state", "off")],
    )
    .await;
    *w.kv.state.fault.lock().unwrap() = None;
    let skip = events(&w, &ingest, 0, 2).await.len();
    let id = request_id(&w).await;
    let sent = w.kv.state.log.lock().unwrap().len();
    for (n, path, fields) in [
        (1, PENDING, &[("request", id.as_str())][..]),
        (
            2,
            "/v/kv-test/secrets/db-password/enabled",
            &[("state", "on")],
        ),
    ] {
        let res = w.post(path, fields).await;
        assert_eq!(res.status(), axum::http::StatusCode::CONFLICT);
        let html = support::body_text(res).await;
        assert!(
            html.contains("A change to this is still going through"),
            "{path}: {html}"
        );
        let rows = events(&w, &ingest, skip, n).await;
        let row = rows.last().unwrap();
        assert_eq!(row["ReasonCode"], keyring::audit::ITEM_BUSY, "{path}");
        assert_eq!(row["Outcome"], "failed", "{path}");
    }
    // The form comes again with what was typed, for which the secret is read.
    // That Azure says no to that isn't what became of the change.
    *w.kv.state.fail_path.lock().unwrap() = Some("/secrets/db-password".into());
    for (n, fail) in [(3, None), (4, Some((403, "ForbiddenByRbac")))] {
        *w.kv.state.fail.lock().unwrap() = fail;
        let form = "/v/kv-test/secrets/db-password/edit";
        let res = w.post(form, &[("description", "x")]).await;
        assert_eq!(res.status(), axum::http::StatusCode::CONFLICT);
        let rows = events(&w, &ingest, skip, n).await;
        let row = rows.last().unwrap();
        assert_eq!(row["ReasonCode"], keyring::audit::ITEM_BUSY, "{fail:?}");
        assert_eq!(row["Outcome"], "failed", "{fail:?}");
    }
    let log = w.kv.state.log.lock().unwrap()[sent..].to_vec();
    assert!(log.iter().all(|l| l.starts_with("GET ")), "{log:?}");
}

/// An import where Azure said no to all it was asked is denied. A row the
/// file itself left out isn't an answer from Azure either way.
#[tokio::test]
async fn an_import_azure_refused_whole_is_logged_as_denied() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let w = audited(&ingest, &identity).await;
    let file = support::Part::File("file", ".env", b"EMPTY=\nA=1\nB=2\n");
    let res = w
        .post_multipart("/v/kv-test/secrets/-/import", &[file])
        .await;
    let html = support::body_text(res).await;
    let id = support::hidden_value(&html, "import_id").expect("a preview");
    *w.kv.state.fault.lock().unwrap() = Some(Fault::writes(Broken::Status(403)));
    w.post("/v/kv-test/secrets/-/import/confirm", &[("import_id", &id)])
        .await;
    let rows = events(&w, &ingest, 0, 3).await;
    let whole = rows.last().unwrap();
    assert_eq!(whole["Action"], "secret.import", "{rows:#?}");
    assert_eq!(whole["Outcome"], "denied", "{rows:#?}");
    assert_eq!(whole["ReasonCode"], "none_written");
}

/// One that wrote some of its secrets, or may have, isn't said to have
/// written none.
#[tokio::test]
async fn an_import_that_went_in_part_is_logged_as_that() {
    for (how, code) in [
        (Some(Broken::CutShort), "partly_written"),
        (Some(Broken::Status(403)), "none_written"),
        (None, "partly_written"),
    ] {
        let ingest = ingestion::start().await;
        let identity = support::start_identity().await;
        let w = audited(&ingest, &identity).await;
        let file = support::Part::File("file", ".env", b"A=1\nB=2\n");
        let res = w
            .post_multipart("/v/kv-test/secrets/-/import", &[file])
            .await;
        let html = support::body_text(res).await;
        let id = support::hidden_value(&html, "import_id").expect("a preview");
        if how.is_none() {
            // Another person made one of them since the preview.
            w.kv.state.put("A", "theirs");
        }
        *w.kv.state.fault.lock().unwrap() = how.map(Fault::writes);
        w.post("/v/kv-test/secrets/-/import/confirm", &[("import_id", &id)])
            .await;
        let rows = events(&w, &ingest, 0, 3).await;
        let whole = rows.last().unwrap();
        assert_eq!(whole["Action"], "secret.import", "{rows:#?}");
        assert_eq!(whole["ReasonCode"], code, "{how:?}: {rows:#?}");
    }
}

/// A bulk change is denied as a whole only when Azure refused all of it. One
/// that got through makes it a partial change, which is another alert.
#[tokio::test]
async fn a_bulk_change_refused_in_part_isnt_logged_as_denied() {
    for (refused, outcome, code) in [
        (&["one", "two"][..], "denied", "none_changed"),
        (&["two"], "failed", "partly_changed"),
        (&[], "success", ""),
    ] {
        let ingest = ingestion::start().await;
        let identity = support::start_identity().await;
        let w = audited(&ingest, &identity).await;
        for name in ["one", "two"] {
            w.kv.state.put(name, "v");
        }
        for name in refused {
            w.kv.state.fail_each.lock().unwrap().push((
                axum::http::Method::PATCH,
                format!("/secrets/{name}/"),
                403,
                "ForbiddenByRbac",
            ));
        }
        let form = [
            ("item", "one"),
            ("item", "two"),
            ("op", "tag_set"),
            ("tag_name", "rota"),
            ("tag_value", "x"),
        ];
        let res = w.post("/v/kv-test/secrets/-/bulk/apply", &form).await;
        support::body_text(res).await;
        // One for each item, then the request's own.
        let rows = events(&w, &ingest, 0, 3).await;
        let whole = rows
            .iter()
            .find(|r| r["ItemName"].as_str().unwrap_or_default().is_empty())
            .unwrap_or_else(|| panic!("{rows:#?}"));
        assert_eq!(whole["Outcome"], outcome, "{refused:?}: {rows:#?}");
        assert_eq!(whole["ReasonCode"].as_str().unwrap_or_default(), code);
    }
}

/// A name that isn't free is looked up again to say why. The event is about
/// the write that was refused, not about what that look-up met.
#[tokio::test]
async fn a_look_up_to_explain_a_conflict_stays_out_of_the_event() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let w = audited(&ingest, &identity).await;
    let issuers = &w.kv.state.cert_extra.issuers;
    issuers.lock().unwrap().push("DigiCert-OV".into());
    let put = |path: &str| (Method::PUT, path.to_owned(), 409, "Conflict");
    let get = |path: &str| (Method::GET, path.to_owned(), 403, "ForbiddenByRbac");
    let post = |path: &str| (Method::POST, path.to_owned(), 409, "Conflict");
    *w.kv.state.fail_each.lock().unwrap() = vec![
        put("/secrets/taken$"),
        get("/deletedsecrets/taken"),
        post("/certificates/pub-tls/create"),
        get("/certificates/pub-tls/pending"),
    ];
    let secret = [("name", "taken"), ("value", "x"), ("enabled", "on")];
    for (n, (path, form)) in [
        ("/v/kv-test/secrets/-/new", &secret[..]),
        ("/v/kv-test/certificates/-/new", &NEW_CERTIFICATE[..]),
    ]
    .into_iter()
    .enumerate()
    {
        let before = w.kv.state.client_request_ids.lock().unwrap().len();
        let res = w.post(path, form).await;
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY, "{path}");
        let rows = events(&w, &ingest, n, 1).await;
        let row = &rows[0];
        assert_eq!(row["ReasonCode"], "Conflict", "{path}: {row}");
        assert_eq!(row["Outcome"], "failed", "{path}: {row}");
        // The ID joins the event to the write in Key Vault's own log.
        let ids = w.kv.state.client_request_ids.lock().unwrap()[before..].to_vec();
        let log = w.kv.state.log.lock().unwrap().clone();
        let calls = &log[log.len() - ids.len()..];
        let write = calls
            .iter()
            .position(|l| l.starts_with("PUT") || l.ends_with("/create"))
            .unwrap();
        assert!(write + 1 < ids.len(), "{calls:?}: looked up after it");
        assert_eq!(row["KvRequestId"], ids[write].as_str(), "{calls:?}: {row}");
    }
}

/// A private key that left Keyring, and a secret whose details changed: the
/// event says which version it was, as a reveal's does.
#[tokio::test]
async fn the_event_says_which_version_it_was() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let w = audited(&ingest, &identity).await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    w.kv.state.put("db-password", "two");
    w.kv.state.add_cert("web-tls", true, "UEZY");
    let secret = w.kv.state.current("db-password").unwrap().version;
    let certificate = w.kv.state.certs.lock().unwrap()["web-tls"]
        .versions
        .last()
        .unwrap()
        .version
        .clone();
    let edit = "/v/kv-test/secrets/db-password/edit";
    let (_, html) = w.page(edit).await;
    let mut form = support::browser::untouched_form(&html, edit);
    form.retain(|(k, _)| k != "csrf" && k != "description");
    form.push(("description".into(), "Changed".into()));
    let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    for (n, (path, form, version)) in [
        (edit, &form[..], &secret),
        (
            "/v/kv-test/certificates/web-tls/download-key",
            &[("confirm_name", "web-tls")][..],
            &certificate,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let status = w.post(path, form).await.status();
        assert!(!status.is_client_error(), "{path}: {status}");
        let rows = events(&w, &ingest, n, 1).await;
        assert_eq!(rows[0]["Outcome"], "success", "{path}: {rows:#?}");
        assert_eq!(rows[0]["ItemVersion"], version.as_str(), "{path}");
    }
    // A copy has an event for each secret, with that one's version.
    let to = [("to_vault", "kv-test"), ("to_name", "free")];
    w.post("/v/kv-test/secrets/db-password/copy", &to).await;
    let rows = events(&w, &ingest, 2, 2).await;
    let copied = w.kv.state.current("free").unwrap().version;
    for (action, version) in [
        ("secret.copy.read", &secret),
        ("secret.copy.write", &copied),
    ] {
        let row = rows.iter().find(|r| r["Action"] == action).unwrap();
        assert_eq!(row["ItemVersion"], version.as_str(), "{rows:#?}");
    }
}

/// An event says what became of a request, in Keyring's own codes: held by
/// another change, and taken by Key Vault but not acted on.
#[tokio::test]
async fn a_held_item_and_an_ignored_change_have_codes_of_their_own() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let w = audited(&ingest, &identity).await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    // One change is still with Key Vault, and holds the secret.
    let busy = ("/secrets/db-password".to_owned(), 500, "InternalError");
    let fault = (Method::PUT, busy.0, busy.1, busy.2);
    w.kv.state.fail_each.lock().unwrap().push(fault);
    let set = [
        ("vaults", "kv-test"),
        ("name", "db-password"),
        ("env-vault-1", "kv-test"),
        ("env-val-1", "a-value"),
        ("enabled", "1"),
    ];
    w.post("/environments/set", &set).await;
    let before = events(&w, &ingest, 0, 2).await.len();
    let res = w.post("/environments/set", &set).await;
    assert_eq!(res.status(), StatusCode::OK);
    let rows = events(&w, &ingest, before, 2).await;
    let item = rows.iter().find(|r| r["ItemName"] == "db-password");
    assert_eq!(item.unwrap()["ReasonCode"], "item_busy", "{rows:#?}");

    // Key Vault answers 200 and keeps the renewal it had.
    let skip = ingest.state.rows().len();
    w.kv.state.add_cert("web-tls", false, "x");
    *w.kv.state.cert_extra.keep_lifetime_actions.lock().unwrap() = true;
    let form = [("renewal", "email"), ("renew_days", "14")];
    let res = w
        .post_seen("/v/kv-test/certificates/web-tls/renewal", &form)
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let rows = events(&w, &ingest, skip, 1).await;
    let row = &rows[0];
    assert_eq!(row["Outcome"], "failed", "{row}");
    assert_eq!(row["ReasonCode"], "not_applied", "{row}");
}

/// A new version of a secret with `n` tags that start with `letter`.
fn with_tags(w: &support::World, name: &str, letter: char, n: usize) {
    w.kv.state.put_with(name, "x", |v| {
        v.tags = (0..n)
            .map(|i| (format!("{letter}{i}"), "v".into()))
            .collect();
    });
}

/// A new version of `db-password` that nobody may see the value of.
fn never_shown(w: &support::World) {
    w.kv.state.put_with("db-password", "x", |v| {
        v.tags.insert("keyring-reveal".into(), "none".into());
    });
}

/// What Keyring itself refuses is logged as refused, with the rule that it
/// broke, so refusals can be counted by rule.
#[tokio::test]
async fn a_refusal_is_logged_with_the_rule_it_broke() {
    struct Case {
        on: &'static [(&'static str, &'static str)],
        there: fn(&support::World),
        path: &'static str,
        form: &'static [(&'static str, &'static str)],
        code: &'static str,
    }
    const REVEAL: &str = "/v/kv-test/secrets/db-password/reveal";
    const COPY: &str = "/v/kv-test/secrets/db-password/copy";
    const BULK: &str = "/v/kv-test/secrets/-/bulk/apply";
    const TO_FREE: &[(&str, &str)] = &[("to_vault", "kv-test"), ("to_name", "free")];
    const OWNERS: &[(&str, &str)] = &[("KEYRING_REQUIRE_OWNER", "true")];
    let case = |code, on, there, path, form| Case {
        on,
        there,
        path,
        form,
        code,
    };
    for c in [
        case("reveal_limited", &[], never_shown, REVEAL, &[]),
        case("reveal_limited", &[], never_shown, COPY, TO_FREE),
        case(
            "reveal_limited",
            &[],
            |_| {},
            BULK,
            &[
                ("item", "db-password"),
                ("op", "tag_set"),
                ("tag_name", "keyring-reveal"),
                ("tag_value", "any"),
            ],
        ),
        // A full secret that would have to take the limit as well.
        case(
            "tag_limit",
            &[],
            |w| {
                w.kv.state.put_with("db-password", "x", |v| {
                    v.tags.insert("keyring-reveal".into(), "copy-only".into());
                });
                with_tags(w, "other", 'b', 15);
            },
            COPY,
            &[
                ("to_vault", "kv-test"),
                ("to_name", "other"),
                ("seen", "as the review has it"),
            ],
        ),
        // Going back to a version with a limit, with no room to keep it.
        case(
            "tag_limit",
            &[],
            |w| {
                never_shown(w);
                with_tags(w, "db-password", 'a', 15);
            },
            "/v/kv-test/secrets/db-password/rollback",
            &[("version", "the limited one")],
        ),
        case("owner_required", OWNERS, |_| {}, COPY, TO_FREE),
        case(
            "owner_required",
            OWNERS,
            |_| {},
            "/v/kv-test/secrets/-/new",
            &[("name", "new-item"), ("value", "x"), ("enabled", "on")],
        ),
        case(
            "owner_required",
            OWNERS,
            |_| {},
            BULK,
            &[("item", "db-password"), ("op", "owner_remove")],
        ),
        case(
            "typed_name_mismatch",
            &[],
            |_| {},
            "/v/kv-test/secrets/db-password/delete",
            &[("confirm_name", "another")],
        ),
    ] {
        let ingest = ingestion::start().await;
        let identity = support::start_identity().await;
        let w = audited_with(&ingest, &identity, c.on).await;
        *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
        (c.there)(&w);
        let limited = {
            let secrets = w.kv.state.secrets.lock().unwrap();
            let limited = |v: &&support::keyvault::Version| v.tags.contains_key("keyring-reveal");
            let found = secrets["db-password"].versions.iter().find(limited);
            found.map(|v| v.version.clone()).unwrap_or_default()
        };
        let mut form = c.form.to_vec();
        // The review would refuse this itself, so the limit goes on after it.
        let put_tags = |tags| {
            let mut all = w.kv.state.secrets.lock().unwrap();
            let versions = &mut all.get_mut("db-password").unwrap().versions;
            std::mem::replace(&mut versions.last_mut().unwrap().tags, tags)
        };
        let tags = put_tags(Default::default());
        let review = format!("{COPY}/review?to_vault=kv-test&to_name=other");
        let (_, review) = w.page(&review).await;
        put_tags(tags);
        let seen = support::hidden_value(&review, "seen").unwrap_or_default();
        for (name, value) in &mut form {
            match *name {
                "version" => *value = &limited,
                "seen" => *value = &seen,
                _ => {}
            }
        }
        let before = crate::hardening::kv_snapshot(&w);
        let status = w.post(c.path, &form).await.status();
        let rows = events(&w, &ingest, 0, 1).await;
        let what = format!("{} ({status}): {rows:#?}", c.path);
        assert!(status.is_client_error(), "{what}");
        assert_eq!(rows.len(), 1, "{what}");
        assert_eq!(rows[0]["Outcome"], "refused", "{what}");
        assert_eq!(rows[0]["ReasonCode"], c.code, "{what}");
        assert_eq!(before, crate::hardening::kv_snapshot(&w), "{what}");
    }
}

/// Azure said no to the look at where a copy goes, so there is an event of that
/// for where it goes. Nothing was read of the secret itself.
#[tokio::test]
async fn a_copy_to_where_azure_says_no_is_logged_as_denied() {
    use support::fault::{Broken, Fault};
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let w = audited_with(&ingest, &identity, &[]).await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    w.kv.state.put("db-password", "x");
    let there = Fault::at("/secrets/other/versions", Broken::Status(403));
    *w.kv.state.fault.lock().unwrap() = Some(there);
    let form = [
        ("to_vault", "kv-test"),
        ("to_name", "other"),
        ("seen", "new"),
    ];
    let res = w.post("/v/kv-test/secrets/db-password/copy", &form).await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let html = support::body_text(res).await;
    assert!(
        html.contains("Keyring couldn&#39;t check the target"),
        "{html}"
    );
    let rows = events(&w, &ingest, 0, 2).await;
    let mut said: Vec<_> = rows
        .iter()
        .map(|r| ["Action", "ItemName", "Outcome"].map(|c| r[c].as_str().unwrap().to_owned()))
        .collect();
    said.sort();
    assert_eq!(
        said,
        [
            ["secret.copy.read", "db-password", "refused"],
            ["secret.copy.write", "other", "denied"]
        ],
        "{rows:#?}"
    );
}

/// Signing out where nobody is signed in does nothing, and the event says
/// that: it isn't a sign-out that worked.
#[tokio::test]
async fn a_sign_out_with_no_session_is_logged_as_that() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let mut w = audited(&ingest, &identity).await;
    for (cookie, code) in [
        (w.cookie.clone(), ""),
        // The same again: the session has gone.
        (w.cookie.clone(), "no_session"),
        ("other=1".to_owned(), "no_session"),
    ] {
        let skip = ingest.state.rows().len();
        w.cookie = cookie;
        let res = w.post("/auth/sign-out", &[]).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let rows = events(&w, &ingest, skip, 1).await;
        assert_eq!(rows.len(), 1, "{rows:#?}");
        assert_eq!(rows[0]["Action"], "session.sign_out", "{rows:#?}");
        let said = rows[0]["ReasonCode"].as_str().unwrap_or_default();
        assert_eq!(said, code, "{rows:#?}");
        let outcome = if code.is_empty() { "success" } else { "failed" };
        assert_eq!(rows[0]["Outcome"], outcome, "{rows:#?}");
    }
}

/// A visit does nothing, whatever address it is to, so it leaves no event:
/// least of all one that says that a value was shown. Another site can send
/// somebody to any address with a link.
#[tokio::test]
async fn a_visit_to_a_forms_address_leaves_no_event() {
    for strict in [false, true] {
        let ingest = ingestion::start().await;
        let identity = support::start_identity().await;
        let on: &[(&str, &str)] = if strict {
            &crate::hardening::STRICT
        } else {
            &[("KEYRING_ALLOW_PURGE", "true"), ("KEYRING_SHARING", "true")]
        };
        let w = audited_with(&ingest, &identity, on).await;
        if strict {
            crate::hardening::just_signed_in(&w);
        }
        let w = crate::hardening::seed(w).await;
        *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
        // Setting up deleted a certificate and a key.
        let before = events(&w, &ingest, 0, 2).await.len();
        let mut seen = 0;
        for (pattern, get, _) in routes() {
            if get {
                continue;
            }
            seen += 1;
            let path = fill(&mut Rng::from_env(1), &pattern, true);
            let status = w.get(&path).await.status();
            let nowhere = pattern == "/auth/sign-out";
            let want = if nowhere { 405 } else { 303 };
            assert_eq!(status.as_u16(), want, "{path}, strict: {strict}");
        }
        assert!(seen > 15, "only {seen}");
        let after = events(&w, &ingest, before, 0).await;
        assert!(after.is_empty(), "strict: {strict}: {after:#?}");
    }
}

/// A rule of Keyring's own that turns a form down, and the code its event has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rule {
    Reason,
    Ticket,
    TypedName,
    Owner,
    Password,
    Managed,
    Limited,
}

impl Rule {
    const ALL: [Self; 7] = [
        Self::Reason,
        Self::Ticket,
        Self::TypedName,
        Self::Owner,
        Self::Password,
        Self::Managed,
        Self::Limited,
    ];

    fn code(self) -> &'static str {
        match self {
            Self::Reason | Self::Ticket => "reason_required",
            Self::TypedName => "typed_name_mismatch",
            Self::Owner => "owner_required",
            Self::Password => "password_policy",
            Self::Managed => "managed_item",
            Self::Limited => "reveal_limited",
        }
    }

    /// The field that is wrong, and what it says instead.
    fn spoils(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Reason => Some(("reason", "")),
            Self::Ticket => Some(("ticket", "later")),
            Self::TypedName => Some(("confirm_name", "oops")),
            Self::Owner => Some(("owner", "")),
            Self::Password => Some(("value", "short")),
            Self::Managed | Self::Limited => None,
        }
    }

    fn applies(self, pattern: &str, page: &str) -> bool {
        let ends = |all: &[&str]| all.iter().any(|e| pattern.ends_with(e));
        match self {
            Self::Reason | Self::Ticket => true,
            Self::TypedName => ends(&["/delete", "/purge", "/download-key"]),
            Self::Owner => page.contains("name=\"owner\""),
            Self::Password => page.contains("name=\"value\""),
            // Live secrets and keys: a certificate's are changed on it.
            Self::Managed => {
                pattern.contains("/{name}/")
                    && !pattern.contains("/certificates/")
                    && !pattern.contains("/deleted/")
            }
            Self::Limited => ends(&["/reveal", "/copy", "/download-key"]),
        }
    }
}

/// A refused form's event says which of Keyring's rules it was, so a search of
/// the log for one finds every form that it stopped.
#[tokio::test]
async fn the_event_for_a_refusal_says_which_rule_it_was() {
    let mut tried = std::collections::BTreeMap::new();
    for (pattern, _, post) in routes() {
        let roles = ["/my-access/", "/share", "/-/bulk", "/-/upload", "/-/import"];
        let other = roles.iter().any(|r| pattern.contains(r)) || pattern.ends_with("/cancel");
        if !post || !pattern.starts_with("/v/") || other {
            continue;
        }
        // One each: there is a limit on how much a person can ask in a minute.
        let ingest = ingestion::start().await;
        let identity = support::start_identity().await;
        let w = audited_with(&ingest, &identity, &crate::hardening::STRICT).await;
        crate::hardening::just_signed_in(&w);
        let w = crate::hardening::seed(w).await;
        *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
        let mut skip = events(&w, &ingest, 0, 2).await.len();
        let path = fill(&mut Rng::from_env(1), &pattern, true);
        let mut good = crate::hardening::form_that_works(&w, &path, true).await;
        good.push(("to_vault", "kv-test".into()));
        good.push(("to_name", "copied".into()));
        let page = support::body_text(w.get(&path).await).await;
        for rule in Rule::ALL {
            if !rule.applies(&pattern, &page) {
                continue;
            }
            let mut form = good.clone();
            let mut at = path.clone();
            if let Some((field, bad)) = rule.spoils() {
                form.retain(|(k, _)| *k != field);
                form.push((field, bad.into()));
            }
            match rule {
                Rule::Managed => {
                    for name in ["db-password", "app-key"] {
                        at = at.replace(name, "web-tls");
                    }
                    form.retain(|(k, _)| *k != "confirm_name");
                    form.push(("confirm_name", "web-tls".into()));
                }
                Rule::Limited => limit_reveals(&w, true),
                _ => {}
            }
            let fields: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let before = crate::hardening::kv_snapshot(&w);
            let status = w.post(&at, &fields).await.status();
            assert_eq!(before, crate::hardening::kv_snapshot(&w), "{at}, {rule:?}");
            limit_reveals(&w, false);
            let rows = events(&w, &ingest, skip, 1).await;
            skip += rows.len();
            let what = format!("{at}, {rule:?} ({status}): {rows:#?}");
            assert_eq!(rows.len(), 1, "one event: {what}");
            assert_eq!(rows[0]["Outcome"], "refused", "{what}");
            assert_eq!(rows[0]["ReasonCode"], rule.code(), "{what}");
            assert_eq!(rows[0]["Vault"], "kv-test", "{what}");
            let name = if pattern.contains("{name}") {
                let after = ["/secrets/", "/keys/", "/certificates/"]
                    .iter()
                    .find_map(|k| at.split_once(k))
                    .unwrap()
                    .1;
                let after = after.strip_prefix("-/deleted/").unwrap_or(after);
                Some(after.split('/').next().unwrap())
            } else {
                None
            };
            assert_eq!(rows[0]["ItemName"].as_str(), name, "{what}");
            *tried.entry(rule.code()).or_insert(0) += 1;
        }
    }
    for (code, least) in [
        ("reason_required", 40),
        ("typed_name_mismatch", 7),
        ("owner_required", 5),
        ("password_policy", 2),
        ("managed_item", 7),
        ("reveal_limited", 3),
    ] {
        assert!(tried[code] >= least, "{tried:?}");
    }
}

/// `keyring-reveal: none` on the secret and the certificate, or taken off.
fn limit_reveals(w: &support::World, on: bool) {
    let set = |tags: &mut std::collections::BTreeMap<String, String>| {
        tags.remove("keyring-reveal");
        if on {
            tags.insert("keyring-reveal".into(), "none".into());
        }
    };
    for v in &mut w
        .kv
        .state
        .secrets
        .lock()
        .unwrap()
        .get_mut("db-password")
        .unwrap()
        .versions
    {
        set(&mut v.tags);
    }
    for v in &mut w
        .kv
        .state
        .certs
        .lock()
        .unwrap()
        .get_mut("web-tls")
        .unwrap()
        .versions
    {
        set(&mut v.tags);
    }
}

/// Key Vault takes 15 tags. Where Keyring adds the ones already there, or the
/// reveal limit, and that passes it, nothing is written and the event says so,
/// after every look at Key Vault that went well.
#[tokio::test]
async fn too_many_tags_to_keep_is_what_the_event_says() {
    let full = || -> std::collections::BTreeMap<String, String> {
        (0..15).map(|i| (format!("t{i}"), "x".into())).collect()
    };
    let limited = |v: &mut support::keyvault::Version| {
        v.tags.insert("keyring-reveal".into(), "copy-only".into());
    };
    for way in ["rollback", "copy", "import", "upload"] {
        let ingest = ingestion::start().await;
        let identity = support::start_identity().await;
        let w = audited_with(&ingest, &identity, &[]).await;
        *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
        let s = &w.kv.state;
        let v1 = s.put_with("source", "good", limited);
        s.put_with("full", "old", |v| v.tags = full());
        s.add_cert("web-tls", true, "x");
        s.certs.lock().unwrap().get_mut("web-tls").unwrap().versions[0].tags = full();
        let here = "/v/kv-test/secrets";
        let mut form: Vec<(&str, String)> = Vec::new();
        let path = match way {
            "rollback" => {
                s.put_with("source", "oops", |v| v.tags = full());
                form.push(("version", v1));
                format!("{here}/source/rollback")
            }
            "copy" => {
                let to = "to_vault=kv-test&to_name=full";
                // The limit is put on after the review, which would say so.
                let limit = |on: bool| {
                    let mut all = s.secrets.lock().unwrap();
                    let v = &mut all.get_mut("source").unwrap().versions[0];
                    v.tags.clear();
                    if on {
                        limited(v);
                    }
                };
                limit(false);
                let (_, html) = w.page(&format!("{here}/source/copy/review?{to}")).await;
                limit(true);
                form.push((
                    "seen",
                    support::hidden_value(&html, "seen").unwrap_or_default(),
                ));
                form.push(("to_vault", "kv-test".into()));
                form.push(("to_name", "full".into()));
                format!("{here}/source/copy")
            }
            _ => {
                let (path, id, parts) = if way == "import" {
                    let file: &[u8] = b"name,value,tags\nfull,new,one-more=v\n";
                    let parts = vec![support::Part::File("file", "a.csv", file)];
                    (format!("{here}/-/import"), "import_id", parts)
                } else {
                    let file: &[u8] = include_bytes!("../fixtures/test-plain.pfx");
                    let mut parts = vec![support::Part::File("file", "a.pfx", file)];
                    for (k, v) in [
                        ("name", "web-tls"),
                        ("tag-name-1", "one-more"),
                        ("tag-value-1", "v"),
                    ] {
                        parts.push(support::Part::Text(k, v));
                    }
                    (
                        "/v/kv-test/certificates/-/upload".into(),
                        "upload_id",
                        parts,
                    )
                };
                // The check page refuses it, unless it couldn't see what is there.
                let unseen = (Method::GET, "/certificates/web-tls".into(), 500, "x");
                w.kv.state.fail_each.lock().unwrap().push(unseen);
                let html = support::body_text(w.post_multipart(&path, &parts).await).await;
                w.kv.state.fail_each.lock().unwrap().clear();
                form.push((id, support::hidden_value(&html, id).expect("a preview")));
                format!("{path}/confirm")
            }
        };
        let skip = events(&w, &ingest, 0, 0).await.len();
        let before = crate::hardening::kv_snapshot(&w);
        let fields: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        w.post(&path, &fields).await;
        assert_eq!(before, crate::hardening::kv_snapshot(&w), "{way}");
        let rows = events(&w, &ingest, skip, 1).await;
        let codes: Vec<_> = rows
            .iter()
            .filter(|r| r["ReasonCode"] == "tag_limit" && r["Outcome"] == "refused")
            .collect();
        assert_eq!(codes.len(), 1, "{way}: {rows:#?}");
        assert!(
            rows.iter().all(|r| r["Outcome"] != "success"),
            "{way}: {rows:#?}"
        );
    }
}

/// Taking a reveal limit off asks for a reason even where only reveals need
/// one. The event of a try without says what it was to become.
#[tokio::test]
async fn loosening_a_limit_without_a_reason_is_logged_as_that() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let w = audited_with(&ingest, &identity, &[("KEYRING_REQUIRE_REASON", "reveal")]).await;
    w.kv.state.put_with("db-password", "x", |v| {
        v.tags.insert("keyring-reveal".into(), "none".into());
    });
    let path = "/v/kv-test/secrets/db-password/edit";
    let mut form = crate::route_sweep::shown_by(&w, path).await;
    form.retain(|(k, _)| *k != "reveal" && *k != "reason");
    form.push(("enabled", "on".into()));
    form.push(("reveal", String::new()));
    let fields: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let status = w.post(path, &fields).await.status();
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let rows = events(&w, &ingest, 0, 1).await;
    assert_eq!(rows.len(), 1, "{rows:#?}");
    for (column, want) in [
        ("Action", "secret.update"),
        ("Outcome", "refused"),
        ("ReasonCode", "reason_required"),
        ("RevealLimitFrom", "none"),
        ("RevealLimitTo", "unset"),
    ] {
        assert_eq!(rows[0][column], want, "{column}: {rows:#?}");
    }
}

/// Whichever way a write changes a secret's reveal limit, its event has what
/// it was and what it is. One that leaves it alone has neither.
#[tokio::test]
async fn a_limit_is_on_the_event_however_it_was_set() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let w = audited(&ingest, &identity).await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    let limit = |name: &str, to: &str| {
        let mut secrets = w.kv.state.secrets.lock().unwrap();
        let last = secrets.get_mut(name).unwrap().versions.last_mut().unwrap();
        last.tags.insert("keyring-reveal".into(), to.into());
    };
    let mut skip = 0;
    let mut post = async |to: &str, form: &[(&str, &str)], action: &str| {
        let status = w.post(to, form).await.status();
        assert!(
            !status.is_client_error() && !status.is_server_error(),
            "{to}: {status}"
        );
        let rows = events(&w, &ingest, skip, 1).await;
        skip += rows.len();
        let row = rows.iter().find(|r| r["Action"] == action).expect(action);
        assert_eq!(row["Outcome"], "success", "{row:#?}");
        let of = |c: &str| row[c].as_str().unwrap_or("-").to_owned();
        (of("RevealLimitFrom"), of("RevealLimitTo"))
    };
    let pair = |a: &str, b: &str| (a.to_owned(), b.to_owned());
    let new = "/v/kv-test/secrets/-/new";
    let plain = [("name", "made"), ("value", "x"), ("enabled", "on")];
    assert_eq!(post(new, &plain, "secret.create").await, pair("-", "-"));
    let limited = [
        ("name", "strict"),
        ("value", "x"),
        ("enabled", "on"),
        ("reveal", "none"),
    ];
    assert_eq!(
        post(new, &limited, "secret.create").await,
        pair("unset", "none")
    );
    // Across environments, onto one that has none.
    let across = [
        ("vaults", "kv-test"),
        ("name", "made"),
        ("env-vault-1", "kv-test"),
        ("env-val-1", "y"),
        ("enabled", "1"),
        ("reveal", "copy-only"),
    ];
    let set = post("/environments/set", &across, "secret.set").await;
    assert_eq!(set, pair("unset", "copy-only"));
    // A copy takes its source's limit along.
    let copy = [
        ("to_vault", "kv-test"),
        ("to_name", "copied"),
        ("value", "on"),
    ];
    let form = [&copy[..], &[("tags", "on"), ("enabled", "on")]].concat();
    let made = post("/v/kv-test/secrets/made/copy", &form, "secret.copy.write").await;
    assert_eq!(made, pair("unset", "copy-only"));
    // Rolled back to a version with a stricter one than the current has.
    w.kv.state.put("rolled", "one");
    limit("rolled", "none");
    w.kv.state.put("rolled", "two");
    let versions: Vec<String> = {
        let secrets = w.kv.state.secrets.lock().unwrap();
        secrets["rolled"]
            .versions
            .iter()
            .map(|v| v.version.clone())
            .collect()
    };
    let form = [("version", &*versions[0]), ("current", &*versions[1])];
    let back = post(
        "/v/kv-test/secrets/rolled/rollback",
        &form,
        "secret.rollback",
    )
    .await;
    assert_eq!(back, pair("unset", "none"));
}
