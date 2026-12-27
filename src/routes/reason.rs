//! The reason gate (`KEYRING_REQUIRE_REASON`). One place, run by
//! `audited(...)` for every audited route, so no handler checks a reason
//! itself.
//!
//! When the action needs a reason, the gate reads the posted form. If the
//! form token is wrong, step-up isn't met, or purge is off, it steps aside
//! and the handler refuses as it always has: the form token comes first,
//! then step-up, then the reason. Otherwise it checks the reason and
//! ticket ([`crate::reason`]) before the handler runs, so before any Key
//! Vault call. A good reason goes on the audit event. A missing or bad one
//! is refused with `reason_required`, and a page asks for it, posting the
//! same form again with the reason added. The reason is never put in an
//! address.
//!
//! The gate fails closed. Once a reason is needed, the only requests it
//! hands on unchecked are ones the handler is about to refuse anyway for a
//! bad form token, unmet step-up or purge being off. Anything it can't
//! place is refused here, and so is a form that gives a field the gate
//! decides by more than once, which the handler might read differently.

use std::time::SystemTime;

use askama::Template;
use axum::body::Body;
use axum::extract::{FromRequest, FromRequestParts, OriginalUri, RawPathParams, Request};
use axum::http::StatusCode;
use axum::http::header::CONTENT_TYPE;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::audit::{Action, Refusal};
use crate::auth::CurrentSession;
use crate::azure::vaults::is_valid_vault_name;
use crate::config::Config;
use crate::environments::MAX_COMPARE_VAULTS;
use crate::reason::Problems;
use crate::routes::assets::render;
use crate::routes::error::{PageError, Problem};
use crate::routes::forms::FieldErrors;
use crate::routes::secrets::reveal::no_store;
use crate::routes::shell::{Section, Shell};
use crate::routes::vault_ctx::is_valid_object_name;

/// Most fields carried over to the reason page. More than any of
/// Keyring's own forms post: a bulk change's items, each with what the review
/// showed of it, and its other fields.
const MAX_CARRIED_FIELDS: usize = 2 * super::bulk::MAX_ITEMS + 64;

/// Fields the gate decides by. It must read what the handler does, so a form
/// has each of them once at most.
const READ_HERE: [&str; 4] = ["csrf", "reason", "ticket", "version"];

/// Fields the reason page never carries: its own.
const NOT_CARRIED: [&str; 3] = ["csrf", "reason", "ticket"];

#[derive(Template)]
#[template(path = "reason.html")]
struct ReasonPage {
    shell: Shell,
    heading: &'static str,
    intro: &'static str,
    button: &'static str,
    /// What was asked for, and of which item and vault.
    what: &'static str,
    item: String,
    vault: String,
    action: String,
    cancel: String,
    /// The original form's other fields, posted again as they were.
    fields: Vec<(String, String)>,
    /// False when the form held secret material: the person goes back to
    /// the form instead.
    carry: bool,
    errors: FieldErrors,
    reason: String,
    ticket: String,
}

/// A post with a value in it that the gate refused for want of a reason. The
/// form is shown again with what was typed, bar the value, so only that and
/// the reason have to be typed again.
#[derive(Default)]
pub(crate) struct ReasonAsked {
    pub errors: FieldErrors,
    pub reason: String,
    pub ticket: String,
}

/// The form `action` was posted from, again. None of these can write: they
/// only build the page. `None` when there is no such form, or it can't be read.
async fn form_again(
    action: Action,
    parts: &axum::http::request::Parts,
    bytes: axum::body::Bytes,
    session: &CurrentSession,
    shell: &Shell,
    target: &Target,
    asked: ReasonAsked,
) -> Option<Response> {
    let state = parts.extensions.get::<crate::AppState>()?;
    let shell = shell.clone();
    if action == Action::SecretMultiEnvSet {
        let page = super::environments::again(state, session, shell, bytes, asked).await;
        return Some(page.into_response());
    }
    let vault = target.vault.as_deref()?;
    let posted = Request::from_parts(parts.clone(), Body::from(bytes));
    let axum::Form(form) =
        axum::Form::<super::secrets::form::SecretForm>::from_request(posted, &())
            .await
            .ok()?;
    let page = match (action, target.name.as_deref()) {
        (Action::SecretCreate, _) => {
            super::secrets::edit::create_again(state, session, shell, vault, &form, asked).await
        }
        (Action::SecretSet, Some(name)) => {
            super::secrets::edit::value_again(state, session, shell, vault, name, form, asked).await
        }
        _ => return None,
    };
    Some(page.into_response())
}

/// Run before an audited route's handler. Does nothing unless the
/// settings ask for a reason for `action`.
///
/// Fails closed: once the settings ask for a reason, a request this gate
/// can't place (no session, no vault it can check, an action that isn't on
/// an item) is refused here and never handed to the handler. The vault and
/// item come from the route's own decoded parameters, the same ones the
/// handler's `Path` reads, so a percent-encoded segment such as
/// `/v/%6bv-test/...` is checked as `kv-test` and can't slip past.
pub(crate) async fn gate(action: Action, req: Request, next: Next) -> Response {
    let Some(config) = req
        .extensions()
        .get::<crate::AppState>()
        .map(|s| s.config.clone())
    else {
        // Only the signed-out routes (sign-out) are wired without the
        // settings. An item action without them is a wiring fault: stop.
        if action.item_kind().is_some() {
            return (StatusCode::INTERNAL_SERVER_ERROR, "not available").into_response();
        }
        return next.run(req).await;
    };
    if !config.reason.needs(action) {
        return next.run(req).await;
    }
    let (mut parts, body) = req.into_parts();
    let session = parts.extensions.get::<CurrentSession>().cloned();
    let params = RawPathParams::from_request_parts(&mut parts, &())
        .await
        .ok();
    let target = params.as_ref().and_then(|p| Target::from_route(action, p));
    let (Some(session), Some(target)) = (session, target) else {
        return refuse(parts, Problem::not_found()).await;
    };
    // Whoever refuses this, its event says what it was about.
    if let Some(vault) = &target.vault {
        crate::audit::note_vault(vault);
    }
    if let Some(name) = &target.name {
        crate::audit::note_item(name);
    }
    // With its query: a form's address can say what it is for.
    let own = parts.extensions.get::<OriginalUri>().map(|u| &u.0);
    let path = own
        .unwrap_or(&parts.uri)
        .path_and_query()
        .map_or_else(String::new, |p| p.as_str().to_owned());
    // Every audited form is URL-encoded. Anything else can't carry a
    // reason, so it's refused here rather than left for the handler.
    let is_form = parts
        .headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| {
            v.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    if !is_form {
        return (StatusCode::UNSUPPORTED_MEDIA_TYPE, "form expected").into_response();
    }

    // Read under the route's own body limit. A rejection is plain text, so
    // the rejection layer shows its page.
    let bytes = match axum::body::Bytes::from_request(Request::from_parts(parts.clone(), body), &())
        .await
    {
        Ok(b) => b,
        Err(rejection) => return rejection.into_response(),
    };
    let fields: Vec<(String, String)> = url::form_urlencoded::parse(&bytes).into_owned().collect();
    let field = |k: &str| fields.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());

    // A browser never sends one of these twice. The gate would read the first
    // and a handler may read the last: a bad token and then a good one would
    // have the gate step aside for a refusal that never comes.
    let twice = |k: &&str| fields.iter().filter(|(n, _)| n == k).count() > 1;
    if READ_HERE.iter().any(twice) {
        return refuse(parts, Problem::stale_form()).await;
    }

    // The checks that come first. If any would refuse, let the handler
    // do it, with its own page and reason code.
    let csrf_val = field("csrf").unwrap_or_default();
    let csrf_ok = match &target.vault {
        Some(v) => session.0.csrf_matches_vault(csrf_val, v),
        None => session.0.csrf_matches_any(csrf_val),
    };
    let step_up_ok = !crate::routes::step_up::guards(action)
        || config
            .step_up
            .check(&session.0.sign_in_facts(), SystemTime::now())
            .is_ok();
    let purge_ok = !is_purge(action) || config.allow_purge;
    // A reveal limit that refuses this anyway is said first, before the
    // person is sent to step up or asked for a reason. Read from
    // properties only, never a value.
    if csrf_ok
        && crate::reason::is_reveal(action)
        && let (Some(state), Some(vault), Some(name)) = (
            parts.extensions.get::<crate::AppState>().cloned(),
            target.vault.as_deref(),
            target.name.clone(),
        )
    {
        let shell = Shell::from_request_parts(&mut parts, &())
            .await
            .unwrap_or_default()
            .for_vault(vault, &session)
            .at(target.section);
        if let Some(res) = crate::routes::reveal_limit::refuse_early(
            &state,
            &session,
            shell,
            action,
            vault,
            &name,
            field("version").unwrap_or_default(),
        )
        .await
        {
            return res;
        }
    }
    if csrf_ok && step_up_ok && purge_ok {
        let asked = field("reason").is_some();
        match config.reason.check(
            field("reason").unwrap_or_default(),
            field("ticket").unwrap_or_default(),
        ) {
            Ok(given) => crate::audit::note_reason(&given),
            Err(problems) => {
                crate::audit::refuse(Refusal::ReasonRequired);
                let base_shell = Shell::from_request_parts(&mut parts, &())
                    .await
                    .unwrap_or_default();
                let shell = match &target.vault {
                    Some(v) => base_shell.for_vault(v, &session).at(target.section),
                    None => base_shell.at(target.section),
                };
                if action.holds_secret_material() {
                    let asked = ReasonAsked {
                        errors: said(&config, &problems, true),
                        reason: crate::reason::typed(
                            field("reason").unwrap_or_default(),
                            crate::reason::MAX_REASON_CHARS,
                        ),
                        ticket: crate::reason::typed(
                            field("ticket").unwrap_or_default(),
                            crate::reason::MAX_TICKET_CHARS,
                        ),
                    };
                    let again =
                        form_again(action, &parts, bytes, &session, &shell, &target, asked).await;
                    if let Some(page) = again {
                        return no_store(page);
                    }
                }
                return ask(
                    shell,
                    action,
                    &config,
                    &target,
                    &path,
                    &fields,
                    asked.then_some(problems),
                );
            }
        }
    }
    next.run(Request::from_parts(parts, Body::from(bytes)))
        .await
}

/// The answer for a request the gate can't place or read one way only: a
/// plain page, a `refused` audit event, and nothing passed on.
async fn refuse(mut parts: axum::http::request::Parts, problem: Problem) -> Response {
    crate::audit::refuse(Refusal::InvalidRequest);
    let shell = Shell::from_request_parts(&mut parts, &())
        .await
        .unwrap_or_default();
    no_store(PageError::new(shell, problem).into_response())
}

fn is_purge(action: Action) -> bool {
    matches!(
        action,
        Action::SecretPurge | Action::CertificatePurge | Action::KeyPurge
    )
}

/// Whether the reason page may hold what was posted, to post it again. Never
/// a value, in any field.
fn can_carry(action: Action, fields: &[(String, String)]) -> bool {
    fields.len() <= MAX_CARRIED_FIELDS
        && !action.holds_secret_material()
        && !fields.iter().any(|(k, _)| k == "value")
}

/// The page that asks for a reason. `problems` is `None` the first time,
/// when the form had no reason field at all.
fn ask(
    shell: Shell,
    action: Action,
    config: &Config,
    target: &Target,
    path: &str,
    fields: &[(String, String)],
    problems: Option<Problems>,
) -> Response {
    let carried: Vec<(String, String)> = fields
        .iter()
        .filter(|(k, _)| !NOT_CARRIED.contains(&k.as_str()))
        .cloned()
        .collect();
    let carry = can_carry(action, &carried);
    let errors = problems.map_or_else(FieldErrors::new, |p| said(config, &p, carry));
    let field = |k: &str| {
        fields
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let (heading, intro, button) = words(action);
    let status = if errors.is_empty() {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    let page = ReasonPage {
        shell,
        heading,
        intro,
        button,
        what: match (action, field("state").as_str()) {
            (
                Action::SecretEnabledSet | Action::CertificateEnabledSet | Action::KeyEnabledSet,
                state @ ("on" | "off"),
            ) => {
                if state == "on" {
                    "Enable"
                } else {
                    "Disable"
                }
            }
            _ => action.label(),
        },
        item: target.name.clone().unwrap_or_default(),
        vault: target.vault.clone().unwrap_or_default(),
        action: crate::auth::return_to::sanitise(Some(path)),
        cancel: if carry {
            target.cancel_url()
        } else {
            target.form_url(action, &field("vaults"), &field("name"))
        },
        fields: if carry { carried } else { Vec::new() },
        carry,
        errors,
        reason: crate::reason::typed(&field("reason"), crate::reason::MAX_REASON_CHARS),
        ticket: crate::reason::typed(&field("ticket"), crate::reason::MAX_TICKET_CHARS),
    };
    no_store((status, render(&page)).into_response())
}

/// What is wrong with the reason and the ticket. `linked` when the page has
/// their fields to link to.
fn said(config: &Config, problems: &Problems, linked: bool) -> FieldErrors {
    let on = |field: &'static str| if linked { field } else { "" };
    let mut errors = FieldErrors::new();
    if problems.reason {
        errors.push(
            on("reason"),
            format!(
                "Give a reason of {} to {} characters.",
                crate::reason::MIN_REASON_CHARS,
                crate::reason::MAX_REASON_CHARS
            ),
        );
    }
    if problems.ticket {
        let pattern = config
            .reason
            .ticket
            .as_ref()
            .map(|t| t.source().to_owned())
            .unwrap_or_default();
        errors.push(
            on("ticket"),
            format!("Give a ticket reference that matches {pattern}."),
        );
    }
    errors
}

/// What the page says for each kind of action.
fn words(action: Action) -> (&'static str, &'static str, &'static str) {
    match action {
        Action::SecretReveal => (
            "Why do you need to see this value?",
            "Your organisation asks for a reason before Keyring shows a secret value. Nothing has been shown yet.",
            "Show value",
        ),
        Action::SecretCopyRead => (
            "Why are you copying this value?",
            "Your organisation asks for a reason before Keyring reads a secret value, including to copy it. Nothing has been read or copied yet.",
            "Copy value",
        ),
        Action::ShareGrant => (
            "Why are you sharing this secret?",
            "Your organisation asks for a reason before Keyring gives anyone else access to a secret. Nothing has been shared yet.",
            "Share",
        ),
        Action::CertificateDownloadPrivateKey => (
            "Why do you need the private key?",
            "Your organisation asks for a reason before Keyring downloads a private key. Nothing has been downloaded yet.",
            "Download with private key",
        ),
        _ => (
            "Why are you making this change?",
            "Your organisation asks for a reason before Keyring changes anything in a vault. Nothing has been changed yet.",
            "Continue",
        ),
    }
}

/// The vault and item a request acts on, from the route's decoded
/// parameters and the action.
struct Target {
    vault: Option<String>,
    /// `secrets`, `certificates` or `keys`.
    kind: &'static str,
    section: Section,
    name: Option<String>,
    /// True for a deleted item's page (`/-/deleted/{name}`).
    deleted: bool,
}

impl Target {
    /// `None` when there is no `vault` parameter (except for cross-vault
    /// actions such as [`Action::SecretMultiEnvSet`]), the vault isn't a vault
    /// name, or the action isn't on a secret, certificate or key. The gate
    /// refuses those. A missing or malformed item name is not a reason to
    /// refuse: routes such as `/-/new` have none, and the handler rejects
    /// a bad one after the reason check.
    fn from_route(action: Action, params: &RawPathParams) -> Option<Self> {
        if action == Action::SecretMultiEnvSet {
            return Some(Self {
                vault: None,
                kind: "secrets",
                section: Section::Environments,
                name: None,
                deleted: false,
            });
        }
        let param = |k: &str| params.iter().find(|(n, _)| *n == k).map(|(_, v)| v);
        Self::from_parts(action, param("vault")?, param("name"))
    }

    fn from_parts(action: Action, vault: &str, name: Option<&str>) -> Option<Self> {
        if !is_valid_vault_name(vault) {
            return None;
        }
        let (kind, section) = match action.item_kind()? {
            "secret" => ("secrets", Section::Secrets),
            "certificate" => ("certificates", Section::Certificates),
            "key" => ("keys", Section::Keys),
            _ => return None,
        };
        let verb = action.as_str();
        Some(Self {
            vault: Some(vault.to_owned()),
            kind,
            section,
            name: name.filter(|n| is_valid_object_name(n)).map(str::to_owned),
            deleted: verb.ends_with(".recover") || verb.ends_with(".purge"),
        })
    }

    /// The form to fill in again, when what was posted can't be carried.
    /// Where Keyring has no form for `action`, it's where "Cancel" goes.
    /// `vaults` and `name` are what the Environments form posted.
    fn form_url(&self, action: Action, vaults: &str, name: &str) -> String {
        match (action, &self.vault, &self.name) {
            (Action::SecretCreate, Some(v), _) => format!("/v/{v}/secrets/-/new"),
            (Action::SecretSet, Some(v), Some(n)) => format!("/v/{v}/secrets/{n}/value"),
            (Action::SecretMultiEnvSet, ..) => {
                let vaults: Vec<&str> = vaults
                    .split(',')
                    .filter(|v| is_valid_vault_name(v))
                    .take(MAX_COMPARE_VAULTS)
                    .collect();
                let name = if is_valid_object_name(name) { name } else { "" };
                format!(
                    "/environments/set?vaults={}&name={name}",
                    vaults.join("%2C")
                )
            }
            _ => self.cancel_url(),
        }
    }

    /// Where "Cancel" goes: the item's page, the list, or Environments.
    fn cancel_url(&self) -> String {
        let Some(vault) = &self.vault else {
            return "/environments".to_owned();
        };
        let base = format!("/v/{vault}/{}", self.kind);
        match (&self.name, self.deleted) {
            (Some(n), true) => format!("{base}/-/deleted/{n}"),
            (Some(n), false) => format!("{base}/{n}"),
            (None, _) => base,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reason_page_never_holds_a_value() {
        let posted = |names: &[&str]| -> Vec<(String, String)> {
            names
                .iter()
                .map(|n| ((*n).to_owned(), "x".to_owned()))
                .collect()
        };
        assert!(can_carry(Action::SecretReveal, &posted(&["version"])));
        assert!(!can_carry(
            Action::SecretReveal,
            &posted(&["version", "value"])
        ));
        // A typed secret's parts have names of their own.
        for action in [
            Action::SecretCreate,
            Action::SecretSet,
            Action::SecretMultiEnvSet,
        ] {
            assert!(
                !can_carry(action, &posted(&["name", "password"])),
                "{action:?}"
            );
            assert!(!can_carry(action, &[]), "{action:?}");
        }
        let most = posted(&["item"; MAX_CARRIED_FIELDS]);
        assert!(can_carry(Action::SecretBulkUpdate, &most));
        let more = posted(&["item"; MAX_CARRIED_FIELDS + 1]);
        assert!(!can_carry(Action::SecretBulkUpdate, &more));
    }

    #[test]
    fn targets_come_from_the_route() {
        let t = Target::from_parts(Action::SecretReveal, "kv-test", Some("db")).unwrap();
        assert_eq!(
            (t.vault.as_deref(), t.kind, t.name.as_deref()),
            (Some("kv-test"), "secrets", Some("db"))
        );
        assert_eq!(t.cancel_url(), "/v/kv-test/secrets/db");
        let t = Target::from_parts(Action::KeyPurge, "kv-test", Some("old")).unwrap();
        assert_eq!(t.cancel_url(), "/v/kv-test/keys/-/deleted/old");
        let t = Target::from_parts(Action::CertificateUpload, "kv-test", None).unwrap();
        assert_eq!(t.cancel_url(), "/v/kv-test/certificates");
        assert_eq!(
            t.form_url(Action::CertificateUpload, "", ""),
            "/v/kv-test/certificates"
        );
        // A bad item name isn't used, but the request is still placed.
        let t = Target::from_parts(Action::SecretReveal, "kv-test", Some("bad name")).unwrap();
        assert_eq!(t.cancel_url(), "/v/kv-test/secrets");
        // Nothing to place: the gate refuses these.
        assert!(Target::from_parts(Action::SecretReveal, "x", Some("db")).is_none());
        assert!(Target::from_parts(Action::SecretReveal, "%6bv-test", Some("db")).is_none());
        assert!(Target::from_parts(Action::SessionSignOut, "kv-test", None).is_none());
    }
}
