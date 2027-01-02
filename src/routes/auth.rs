//! Sign-in, callback and sign-out pages.

use askama::Template;
use axum::Form;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::AppState;
use crate::auth::entra::EntraAdvice;
use crate::auth::oidc::{PendingLogin, SignInError, StepUpAsk};
use crate::auth::session::challenge_tag;
use crate::auth::{CurrentSession, LOGIN_COOKIE, SESSION_COOKIE, cookies, crypto, return_to};
use crate::routes::assets::render;
use crate::routes::error::{PageError, Problem};
use crate::routes::flash::{self, Flash};
use crate::routes::shell::Shell;

/// The claims request sent when Entra refused an on-behalf-of exchange for
/// want of MFA and didn't send its own challenge: an access token whose
/// `amr` includes `mfa`. Sent with `prompt=login`, so Entra can't reuse a
/// password-only single sign-on session.
pub(crate) const MFA_CLAIMS: &str =
    r#"{"access_token":{"amr":{"essential":true,"values":["mfa"]}}}"#;

/// How long someone has to finish signing in at Entra.
const LOGIN_COOKIE_SECS: u64 = 10 * 60;

#[derive(Template)]
#[template(path = "auth/sign_in.html")]
struct SignInPage {
    shell: Shell,
    start_url: String,
    expired: bool,
    /// Signed out before a form was saved.
    unsaved: bool,
    locked: bool,
    /// Minutes without user activity.
    idle_minutes: u64,
    maximum_minutes: u64,
}

#[derive(Template)]
#[template(path = "auth/problem.html")]
struct ProblemPage {
    shell: Shell,
    heading: &'static str,
    message: &'static str,
    /// For an admin, such as the Entra error code. Never Entra's own text.
    detail: Option<String>,
    retry_url: String,
}

#[derive(Template)]
#[template(path = "auth/step_up_not_met.html")]
struct StepUpNotMetPage {
    shell: Shell,
    /// The ID token didn't say when the person signed in, so no sign-in can
    /// be recent enough until the app registration asks for that claim.
    no_time: bool,
    /// The confirmation step, never sign-in again.
    back_url: String,
}

#[derive(Template)]
#[template(path = "auth/signed_out.html")]
struct SignedOutPage {
    shell: Shell,
}

#[derive(Deserialize)]
pub(super) struct AuthQuery {
    #[serde(default)]
    return_to: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

/// `reason` values the session guard sends to the sign-in page.
pub(super) const REASON_EXPIRED: &str = "expired";
/// Signed out, and the form being posted was not saved.
pub(super) const REASON_UNSAVED: &str = "unsaved";

pub(super) async fn sign_in(State(state): State<AppState>, Query(q): Query<AuthQuery>) -> Response {
    let return_to = return_to::sanitise(q.return_to.as_deref());
    let unsaved = q.reason.as_deref() == Some(REASON_UNSAVED);
    let mut start_url = format!("/auth/start?return_to={}", return_to::encode(&return_to));
    if unsaved {
        start_url.push_str("&reason=");
        start_url.push_str(REASON_UNSAVED);
    }
    let page = SignInPage {
        shell: Shell::anonymous(),
        start_url,
        expired: unsaved || q.reason.as_deref() == Some(REASON_EXPIRED),
        unsaved,
        locked: q.reason.as_deref() == Some("locked"),
        idle_minutes: state.config.session_idle.as_secs() / 60,
        maximum_minutes: state.config.session_max.as_secs() / 60,
    };
    render(&page).into_response()
}

/// Send the browser to Entra ID, keeping state, nonce and the PKCE verifier
/// in a short-lived encrypted cookie.
pub(super) async fn start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
) -> Response {
    // Subresource loads (<img>, fetch, <iframe>) must not overwrite an
    // in-progress login cookie and cancel the user's sign-in.
    let non_navigation = headers
        .get("sec-fetch-mode")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|m| m != "navigate")
        || headers
            .get("sec-fetch-dest")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|d| d != "document");
    if non_navigation {
        return (
            StatusCode::FORBIDDEN,
            crate::routes::assets::plain_page(
                "That request was refused",
                "Sign-in must be opened as a page, not loaded inside another one.",
            ),
        )
            .into_response();
    }
    let return_to = return_to::sanitise(q.return_to.as_deref());
    // From this browser's current session, if any: a claims challenge from
    // Entra, and whether an exchange was refused for want of MFA. Both are
    // set by the token broker, never from the request.
    let cookie = cookies::get(&headers, &state.cookies.name(SESSION_COOKIE));
    let current = cookie.and_then(|id| state.sessions.get(id));
    // The lock marker and expired IDs never authorize a request. Ask Entra
    // to authenticate again even if someone opened /auth/start directly.
    let fresh = cookie.is_some() && current.is_none();
    // One record, read once, so the challenge and the MFA ask always come
    // from the same refusal.
    let recovery = current
        .as_ref()
        .and_then(|s| s.recovery())
        .unwrap_or_default();
    let (challenge, mfa_needed) = (recovery.claims, recovery.mfa);
    let asked = challenge.as_deref().map(challenge_tag);
    let unsaved = q.reason.as_deref() == Some(REASON_UNSAVED);
    // A step-up sign-in before a sensitive action. What it asks for comes
    // from Keyring's settings, never from the request.
    let policy = &state.config.step_up;
    let step_up = (q.reason.as_deref() == Some(crate::routes::step_up::REASON) && policy.is_on())
        .then_some(StepUpAsk {
            max_age: policy.max_age,
        });
    // If Entra or Azure wanted MFA, ask for a fresh sign-in, with the challenge
    // when one was sent and an explicit MFA request when it wasn't (#294). The
    // new sign-in takes the place of this one, so a step-up asks for the MFA
    // this one had, and one for anybody else's challenge for the context.
    let had_mfa = current.as_ref().is_some_and(|s| s.signed_in_for_mfa());
    let had_context = policy.auth_context.as_ref().is_some_and(|c| {
        let facts = current.as_ref().map(|s| s.sign_in_facts());
        facts.is_some_and(|f| f.acrs.contains(c))
    });
    let mfa = mfa_needed || (step_up.is_some() && had_mfa);
    if mfa {
        // Whether Entra sent a challenge, never the challenge itself.
        tracing::info!(
            entra_challenge = challenge.is_some(),
            "asking Entra for MFA on the next sign-in"
        );
    }
    let claims = if mfa {
        Some(challenge.unwrap_or_else(|| MFA_CLAIMS.to_owned()))
    } else {
        challenge
    };
    let claims = if step_up.is_some() || (claims.is_some() && had_context) {
        policy.claims(claims.as_deref())
    } else {
        claims
    };
    match state
        .oidc
        .begin_with(return_to.clone(), unsaved, claims, step_up, mfa, fresh)
        .await
    {
        Ok((url, mut pending)) => {
            pending.asked = asked;
            pending.replacing = current.map(|s| s.audit_ref.clone());
            let name = state.cookies.name(LOGIN_COOKIE);
            let json = serde_json::to_vec(&pending).expect("pending login serialises");
            let sealed = state.sealer.seal(&name, &json);
            let mut res = Redirect::to(&url).into_response();
            state
                .cookies
                .append_set(res.headers_mut(), &name, &sealed, Some(LOGIN_COOKIE_SECS));
            res
        }
        Err(err) => {
            tracing::warn!(error = ?err.to_string(), "could not start sign-in");
            problem(
                StatusCode::BAD_GATEWAY,
                "Can't reach Microsoft sign-in",
                "Keyring couldn't reach Entra ID to sign you in. Wait a minute and try again. If it keeps happening, ask your admin to check Keyring's settings.",
                None,
                &return_to,
                unsaved,
            )
        }
    }
}

#[derive(Deserialize)]
pub(super) struct CallbackQuery {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
    /// Only its Entra error number is read. Never shown or logged.
    #[serde(default)]
    error_description: Option<String>,
}

pub(super) async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let login_name = state.cookies.name(LOGIN_COOKIE);
    let pending: Option<PendingLogin> = cookies::get(&headers, &login_name)
        .and_then(|v| state.sealer.open(&login_name, v))
        .and_then(|raw| serde_json::from_slice(&raw).ok());

    // The returned `state` must match before anything else is believed,
    // errors included: Entra sends `state` back with errors too, and a
    // cross-site link to `?error=...` must not cancel a sign-in under way.
    let pending = match pending {
        None => Err(SignInError::Stale(
            "missing, old or unreadable login cookie".into(),
        )),
        Some(p)
            if q.state.as_deref().is_some_and(|returned| {
                crypto::constant_time_eq(p.state.as_bytes(), returned.as_bytes())
            }) =>
        {
            Ok(p)
        }
        Some(_) => Err(SignInError::Stale("state missing or mismatched".into())),
    };
    // Where the person was going, once this is known to be the answer to
    // their own sign-in.
    let (going, unsaved) = match &pending {
        Ok(p) => (p.return_to.clone(), p.unsaved),
        Err(_) => ("/".to_owned(), false),
    };
    let result = match (pending, q.error, q.code) {
        (Err(e), ..) => Err(e),
        (Ok(_), Some(code), _) => Err(SignInError::Provider {
            code: crate::auth::oidc::safe_code(&code),
            codes: crate::auth::oidc::aadsts_code(q.error_description.as_deref())
                .into_iter()
                .collect(),
        }),
        (Ok(p), None, Some(code)) => state.oidc.finish(&p, &code).await.map(|ok| (ok, p)),
        (Ok(_), None, None) => Err(SignInError::Stale("no code returned".into())),
    };
    // A forged callback must not cancel the sign-in in progress, so keep
    // the login cookie unless this callback really was the reply to it.
    let consumed = !matches!(result, Err(SignInError::Stale(_)));

    let mut res = match result {
        // A step-up that came back without what was asked for. Refused,
        // and the old session kept as it was. The page links back to the
        // confirmation step, not to sign-in, so it can't loop.
        Ok(((user, _, facts), p))
            if p.step_up
                && state
                    .config
                    .step_up
                    .check(&facts, std::time::SystemTime::now())
                    .is_err() =>
        {
            let no_time = state.config.step_up.max_age.is_some() && facts.auth_time.is_none();
            tracing::warn!(
                auth_time_missing = no_time,
                "step-up sign-in did not meet KEYRING_STEP_UP_*"
            );
            crate::audit::set_action(crate::audit::Action::SessionSignInFailed);
            crate::audit::note_user(&user);
            crate::audit::refuse(crate::audit::Refusal::StepUpNotMet);
            step_up_not_met(&p.return_to, no_time)
        }
        Ok(((user, tokens, facts), p)) => {
            let session_name = state.cookies.name(SESSION_COOKIE);
            let previous = cookies::get(&headers, &session_name);
            let Some((id, s)) =
                state
                    .sessions
                    .sign_in(previous, p.replacing.as_deref(), user, tokens)
            else {
                crate::audit::set_action(crate::audit::Action::SessionSignInFailed);
                crate::audit::refuse(crate::audit::Refusal::StaleSignIn);
                // Do not overwrite cookies from Lock or a newer sign-in.
                let err = SignInError::Stale("session ended during sign-in".into());
                let (heading, message, detail) = describe(&err);
                return problem(
                    StatusCode::BAD_REQUEST,
                    heading,
                    message,
                    detail,
                    &going,
                    unsaved,
                );
            };
            s.set_sign_in_facts(facts);
            // From the sealed login cookie: this sign-in asked for MFA.
            if p.mfa {
                s.set_mfa_asked();
            }
            s.set_challenge_asked(p.asked);
            crate::audit::note_session(&s);
            crate::audit::set_action(crate::audit::Action::SessionSignIn);
            if state
                .config
                .emergency_account_oid
                .as_deref()
                .zip(s.user.subject.oid.as_deref())
                .is_some_and(|(configured, actual)| configured.eq_ignore_ascii_case(actual))
            {
                let now = std::time::SystemTime::now();
                state.note_emergency_sign_in(now);
                let mut ev = crate::audit::from_this_browser(
                    crate::audit::AuditEvent::new(
                        crate::audit::Action::SessionEmergencySignIn,
                        crate::audit::Outcome::Success,
                    )
                    .by(&s),
                );
                ev.target = Some("/auth/callback".into());
                crate::audit::record(ev, state.audit_sink.as_deref());
                if let Some(h) = &state.health {
                    h.emergency_sign_in(now);
                }
            }
            let mut res = Redirect::to(&p.return_to).into_response();
            state
                .cookies
                .append_set(res.headers_mut(), &session_name, &id, None);
            if p.unsaved {
                flash::set(
                    &state,
                    &mut res,
                    &Flash::error(
                        "You were signed out before that was saved. Nothing changed. Enter it again.",
                    ),
                );
            }
            res
        }
        Err(err) => {
            tracing::warn!(error = ?err.to_string(), "sign-in failed");
            crate::audit::set_action(crate::audit::Action::SessionSignInFailed);
            sign_in_failure(&err);
            let (heading, message, detail) = describe(&err);
            // Entra not answering isn't the browser's doing.
            let status = match err {
                SignInError::Unreachable(_) | SignInError::OwnIdentity(_) => {
                    StatusCode::BAD_GATEWAY
                }
                _ if err.advice() == Some(EntraAdvice::TryLater) => StatusCode::BAD_GATEWAY,
                _ => StatusCode::BAD_REQUEST,
            };
            // Still to be told that what they had entered wasn't saved.
            problem(status, heading, message, detail, &going, unsaved)
        }
    };
    if consumed {
        state.cookies.append_clear(res.headers_mut(), &login_name);
    }
    res
}

#[derive(Deserialize)]
pub(super) struct SignOutForm {
    #[serde(default)]
    csrf: String,
}

/// Sign out: forget the session here, then sign out of Entra ID too.
pub(super) async fn sign_out(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    Form(form): Form<SignOutForm>,
) -> Response {
    let session_name = state.cookies.name(SESSION_COOKIE);
    let Some(id) = cookies::get(&headers, &session_name) else {
        crate::audit::end(crate::audit::Outcome::Failed, "no_session");
        return Redirect::to("/auth/signed-out").into_response();
    };
    match state.sessions.get(id) {
        // Sign-out doesn't act on a vault, so a form from any vault will do.
        Some(s) if !s.csrf_matches_any(&form.csrf) => {
            crate::audit::note_session(&s);
            crate::audit::refuse(crate::audit::Refusal::Csrf);
            return PageError::new(Shell::anonymous(), Problem::stale_form()).into_response();
        }
        Some(s) => crate::audit::note_session(&s),
        // Already gone: expired, or signed out in another tab.
        None => crate::audit::end(crate::audit::Outcome::Failed, "no_session"),
    }
    state.sessions.remove(id);
    if uri.path() == "/auth/lock" {
        let mut res = Redirect::to("/auth/sign-in?reason=locked").into_response();
        // Replace the ID with a non-credential marker and discard any
        // outstanding sign-in, including an unfinished step-up.
        state
            .cookies
            .append_set(res.headers_mut(), &session_name, "locked", None);
        state
            .cookies
            .append_clear(res.headers_mut(), &state.cookies.name(LOGIN_COOKIE));
        return res;
    }
    let target = state
        .oidc
        .end_session_url()
        .await
        .unwrap_or_else(|| "/auth/signed-out".to_owned());
    let mut res = Redirect::to(&target).into_response();
    state.cookies.append_clear(res.headers_mut(), &session_name);
    state
        .cookies
        .append_clear(res.headers_mut(), &state.cookies.name(LOGIN_COOKIE));
    res
}

/// A cross-tab sign-out check is passive. Only an explicit activity
/// signal from a page of this session can renew the idle deadline.
pub(super) async fn keepalive(
    session: CurrentSession,
    headers: HeaderMap,
    method: axum::http::Method,
) -> Response {
    let activity = headers.get("x-keyring-activity");
    // Check the original tab's proof even if another session has already
    // replaced the shared cookie before the sign-out check arrives.
    if let Some(proof) = activity.or_else(|| headers.get("x-keyring-check")) {
        if !proof
            .to_str()
            .is_ok_and(|token| session.0.csrf_matches_any(token))
        {
            // A stale tab may keep a draft only across a verified renewal.
            // Neither mismatch counts as activity or permits a form post.
            if headers
                .get("x-keyring-continuity")
                .is_some_and(|v| v == session.0.continuity.as_str())
            {
                return StatusCode::CONFLICT.into_response();
            }
            return StatusCode::UNAUTHORIZED.into_response();
        }
        if method == axum::http::Method::GET && activity.is_some() {
            session.0.record_activity();
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Template)]
#[template(path = "auth/status.html")]
struct StatusPage {
    shell: Shell,
    delivery: Option<Delivery>,
    notify: Option<NotifyDelivery>,
    omitted: u64,
    idle: u64,
    maximum: u64,
    emergency_configured: bool,
    emergency: Option<(String, u64)>,
}

struct Delivery {
    last: String,
    waiting: usize,
    lost: u64,
    degraded: bool,
    reduced: bool,
}

struct NotifyDelivery {
    queued: usize,
    delivered: u64,
    failed: u64,
    unknown: u64,
    degraded: bool,
}

#[derive(Template)]
#[template(path = "auth/about.html")]
struct AboutPage {
    shell: Shell,
    package_version: &'static str,
    build_version: String,
    vcs_ref: String,
    instance: &'static str,
    marking: String,
}

pub(super) async fn status(State(state): State<AppState>, shell: Shell) -> Response {
    let delivery = state.audit_sink.as_ref().map(|sink| {
        let h = sink.health();
        Delivery {
            last: h
                .last_confirmed
                .map(crate::audit::rfc3339_millis)
                .unwrap_or_else(|| "Unknown".into()),
            waiting: h.queued + h.in_flight,
            lost: h.dropped_queue_full + h.dropped_rejected + h.dropped_at_shutdown,
            degraded: h.degraded,
            reduced: state.config.audit_sink.as_ref().is_some_and(|s| s.minimise),
        }
    });
    let notify = state.notifier.as_ref().map(|n| {
        let h = n.health();
        NotifyDelivery {
            queued: h.queued,
            delivered: h.delivered,
            failed: h.failed + h.dropped_queue_full + h.dropped_at_shutdown,
            unknown: h.unknown,
            degraded: h.degraded,
        }
    });
    let emergency = state
        .emergency_usage()
        .map(|(at, count)| (crate::audit::rfc3339_millis(at), count));
    render(&StatusPage {
        shell,
        delivery,
        notify,
        omitted: crate::lock(&state.anonymous_audit).total_omitted,
        idle: state.config.session_idle.as_secs() / 60,
        maximum: state.config.session_max.as_secs() / 60,
        emergency_configured: state.config.emergency_account_oid.is_some(),
        emergency,
    })
    .into_response()
}

pub(super) async fn about(shell: Shell) -> Response {
    let version = std::env::var("KEYRING_VERSION").ok();
    let vcs_ref = std::env::var("KEYRING_VCS_REF").ok();
    render(&AboutPage {
        shell,
        package_version: crate::audit::KEYRING_VERSION,
        build_version: crate::telemetry::build_label(version.as_deref())
            .unwrap_or_else(|| "Not set".into()),
        vcs_ref: crate::telemetry::build_label(vcs_ref.as_deref())
            .unwrap_or_else(|| "Not set".into()),
        instance: crate::audit::instance(),
        marking: crate::marking::label().unwrap_or("Off").to_owned(),
    })
    .into_response()
}

pub(super) async fn signed_out() -> Response {
    render(&SignedOutPage {
        shell: Shell::anonymous(),
    })
    .into_response()
}

/// Note why a sign-in failed on its audit event. Who it was isn't known:
/// Keyring only believes the ID token once it has passed every check.
fn sign_in_failure(err: &SignInError) {
    use crate::audit::{Outcome, Refusal, end, refuse};
    match err {
        SignInError::Stale(_) => refuse(Refusal::StaleSignIn),
        SignInError::Rejected(_) => refuse(Refusal::IdTokenRejected),
        SignInError::Provider { .. } if err.advice() == Some(EntraAdvice::TryLater) => {
            end(Outcome::Failed, "entra_unreachable");
        }
        // Entra said no, with an OAuth code checked by `safe_code`.
        SignInError::Provider { code, .. } => end(Outcome::Denied, code),
        SignInError::Unreachable(_) => end(Outcome::Failed, "entra_unreachable"),
        SignInError::OwnIdentity(_) => end(Outcome::Failed, crate::audit::OWN_IDENTITY),
    }
}

fn describe(err: &SignInError) -> (&'static str, &'static str, Option<String>) {
    match (err, err.advice()) {
        (_, Some(EntraAdvice::Cancelled)) => (
            "Sign-in was cancelled",
            "You didn't finish signing in. Try again when you're ready.",
            None,
        ),
        (_, Some(EntraAdvice::ConsentNeeded)) => (
            "Your organisation needs to approve Keyring",
            "Keyring needs permission to act on your behalf. Ask your admin to grant consent for the Keyring app in Entra ID, then try again.",
            None,
        ),
        (_, Some(EntraAdvice::SignInAgain)) => (
            "Microsoft sign-in needs another try",
            "Entra ID asked for a fresh sign-in, for example to check a second factor. Start again from the sign-in page.",
            None,
        ),
        (_, Some(EntraAdvice::PolicyNotMet { code })) => (
            "Your organisation's sign-in rules weren't met",
            "Entra ID didn't let this sign-in through, for example because of the device or place you're signing in from, or a sign-in method you haven't set up. Signing in again won't change that. Ask your admin which Conditional Access policy applies.",
            Some(format!("Entra ID gave the code {code}.")),
        ),
        (_, Some(EntraAdvice::Configuration { code })) => (
            "Microsoft sign-in didn't finish",
            "Entra ID stopped the sign-in. Try again. If it keeps happening, ask your admin to check the Keyring app registration.",
            Some(format!("Entra ID gave the code {code}.")),
        ),
        (SignInError::OwnIdentity(_), None) => (
            "Keyring couldn't sign in as itself",
            "Keyring proves who it is to Entra ID with a managed identity, and couldn't get its token, so nobody can sign in. Nothing is wrong with your account. Let whoever runs Keyring know: the identity it is set to use has to be assigned to it.",
            None,
        ),
        (SignInError::Unreachable(_), None) | (_, Some(EntraAdvice::TryLater)) => (
            "Can't reach Microsoft sign-in",
            "Keyring couldn't finish signing you in because Entra ID didn't answer. Wait a minute and try again.",
            None,
        ),
        (SignInError::Rejected(_), None) => (
            "Keyring couldn't check your sign-in",
            "Entra ID's answer didn't pass Keyring's checks, so you aren't signed in. Try again. If it keeps happening, ask your admin to check Keyring's Entra ID settings (tenant ID and client ID).",
            None,
        ),
        (SignInError::Stale(_) | SignInError::Provider { .. }, None) => (
            "Sign-in expired",
            "Your sign-in took too long or was started in another tab. Start again from the sign-in page.",
            None,
        ),
    }
}

/// The page for a step-up sign-in that came back without the
/// authentication context or a fresh enough sign-in.
fn step_up_not_met(return_to: &str, no_time: bool) -> Response {
    let page = StepUpNotMetPage {
        shell: Shell::anonymous(),
        no_time,
        back_url: return_to::sanitise(Some(return_to)),
    };
    (StatusCode::FORBIDDEN, render(&page)).into_response()
}

fn problem(
    status: StatusCode,
    heading: &'static str,
    message: &'static str,
    detail: Option<String>,
    return_to: &str,
    unsaved: bool,
) -> Response {
    let mut retry_url = format!("/auth/sign-in?return_to={}", return_to::encode(return_to));
    if unsaved {
        retry_url.push_str(&format!("&reason={REASON_UNSAVED}"));
    }
    let page = ProblemPage {
        shell: Shell::anonymous(),
        heading,
        message,
        detail,
        retry_url,
    };
    (status, render(&page)).into_response()
}
