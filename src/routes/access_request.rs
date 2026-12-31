//! Request access (#258): when Key Vault refuses and no PIM eligibility is
//! offered, a person can ask the vault's owners for the role the 403 page
//! names. Keyring emails them (see `crate::notify::access`), keeps no
//! request and grants nothing.
//!
//! Shown only with email on and `access-requests` in
//! `KEYRING_NOTIFY_TYPES`; otherwise the 403 page and My access are as
//! they were, and the form's address is "not found".
//!
//! Nothing from the form chooses who gets the email or what it links to:
//! the role is a GUID looked up in Keyring's own list, the vault is the one
//! in the address (the form token is bound to it), the item is a kind from
//! a fixed list and a name that passes Key Vault's rules, the recipients
//! are the vault's `keyring-owners` tag (read as the person from Resource
//! Graph) or the admins, plus the requester's own sign-in name from the
//! session. Accepted requests get the same confirmation page whether the
//! email queued, had no allowed recipients, or hit a recipient's rate limit,
//! while global queue-full or shutdown states fail early with HTTP 503
//! before checking recipients so no owner information is disclosed.

use std::time::Duration;

use askama::Template;
use axum::Form;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::AppState;
use crate::audit::{Outcome as AuditOutcome, Refusal};
use crate::auth::CurrentSession;
use crate::auth::return_to;
use crate::azure::authz::is_guid;
use crate::notify::access::{self, Request, SentTo, Taken};
use crate::notify::{Address, ItemKind, Notification, NotifyType};
use crate::routes::assets::render;
use crate::routes::error::{Halt, PageError, PageResult, Problem};
use crate::routes::forms::{FieldErrors, once_id, sent_already, spend_once};
use crate::routes::pim::{OFFERED_NEEDS, is_offered_role, offered_name, role_for, safe_back};
use crate::routes::secrets::reveal::no_store;
use crate::routes::shell::{Section, Shell};
use crate::routes::vault_ctx::{self, check_csrf, is_valid_object_name, vault_path};

/// Longest wait for the vault's tags from Resource Graph. Past it, the
/// request goes to the admins.
const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// True when access requests are on: email on, and `access-requests` in
/// `KEYRING_NOTIFY_TYPES`.
pub(crate) fn is_on(state: &AppState) -> bool {
    state
        .notifier
        .as_ref()
        .is_some_and(|n| n.is_on(NotifyType::AccessRequests))
}

/// The item kinds a request can name, as posted, with their path part.
fn kind_of(raw: &str) -> Option<ItemKind> {
    match raw {
        "secret" => Some(ItemKind::Secret),
        "certificate" => Some(ItemKind::Certificate),
        "key" => Some(ItemKind::Key),
        _ => None,
    }
}

/// The item a local path under the vault is about: the secret `db` for
/// `/v/kv/secrets/db`, or for a page of its own such as
/// `/v/kv/secrets/db/value`. `None` for anything else.
pub(crate) fn item_of(vault: &str, path: &str) -> Option<(ItemKind, String)> {
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let rest = path.strip_prefix(&vault_path(vault, "/"))?;
    let (kind, name) = rest.split_once('/')?;
    let name = name.split('/').next().unwrap_or_default();
    let kind = match kind {
        "secrets" => ItemKind::Secret,
        "certificates" => ItemKind::Certificate,
        "keys" => ItemKind::Key,
        _ => return None,
    };
    is_valid_object_name(name).then(|| (kind, name.to_owned()))
}

/// The page of the item that [`item_of`] finds in `path`.
pub(crate) fn item_page(vault: &str, path: &str) -> Option<String> {
    let (kind, name) = item_of(vault, path)?;
    Some(vault_path(vault, &format!("/{}/{name}", kind.path())))
}

/// Does `role`, one that Keyring names, open anything on an item of this kind?
/// Given on a secret, a role for keys does nothing.
pub(crate) fn acts_on(role: &str, kind: ItemKind) -> bool {
    use crate::routes::error::Need as N;
    OFFERED_NEEDS
        .into_iter()
        .filter(|n| role_for(*n).is_some_and(|g| g == role))
        .any(|n| match n {
            N::ReadSecrets | N::ManageSecrets => kind == ItemKind::Secret,
            N::ExportCertificate | N::ManageCertificates => kind == ItemKind::Certificate,
            N::ManageKeys => kind == ItemKind::Key,
            // Key Vault Reader is for them all.
            N::ReadCertificates | N::ReadKeys => true,
            N::ListVaults | N::ReadAuditLogs => false,
        })
}

/// The request form's address. `role` must be one of the roles Keyring
/// names; anything else gives the address with no role, which the form
/// refuses. `back` must already be a local path under the vault.
pub(crate) fn request_url(vault: &str, role: &str, back: &str) -> String {
    let role = if is_guid(role) && is_offered_role(role) {
        role
    } else {
        ""
    };
    let item = item_of(vault, back)
        .map(|(k, n)| format!("&kind={}&name={n}", k.as_str()))
        .unwrap_or_default();
    format!(
        "{}?role={role}{item}&back={}",
        vault_path(vault, "/my-access/request"),
        return_to::encode(back)
    )
}

/// Each Key Vault role Keyring names, once, with its name: for My access.
pub(crate) fn roles() -> Vec<(&'static str, &'static str)> {
    let mut out: Vec<(&'static str, &'static str)> = Vec::new();
    for n in OFFERED_NEEDS {
        if let Some(g) = role_for(n)
            && !out.iter().any(|(r, _)| *r == g)
        {
            out.push((g, n.role()));
        }
    }
    out
}

#[derive(Deserialize, Default)]
pub(super) struct RequestQuery {
    #[serde(default)]
    role: String,
    #[serde(default)]
    kind: String,
    /// The item's name. Called `name`, as on other forms.
    #[serde(default)]
    name: String,
    #[serde(default)]
    back: Option<String>,
}

#[derive(Deserialize, Default)]
pub(super) struct RequestForm {
    #[serde(default)]
    csrf: String,
    /// See [`once_id`].
    #[serde(default)]
    once: String,
    #[serde(default)]
    role: String,
    /// `vault` or `item`.
    #[serde(default)]
    scope: String,
    #[serde(default)]
    kind: String,
    /// The item's name. Called `name`, as on other forms.
    #[serde(default)]
    name: String,
    #[serde(default)]
    back: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    ticket: String,
}

#[derive(Template)]
#[template(path = "access_request/form.html")]
struct FormPage {
    shell: Shell,
    /// See [`once_id`].
    once: String,
    vault: String,
    role: &'static str,
    role_name: &'static str,
    /// `(kind, name)` when the request can be for one item.
    item: Option<(&'static str, String)>,
    whole_vault: bool,
    back: String,
    /// Where the form posts to: its own address, so that it asks for the same
    /// thing again after a sign-in.
    action: String,
    reason: String,
    ticket: String,
    errors: FieldErrors,
    queue_error: Option<&'static str>,
}

#[derive(Template)]
#[template(path = "access_request/sent.html")]
struct SentPage {
    shell: Shell,
    vault: String,
    item: Option<(&'static str, String)>,
    role_name: &'static str,
    back: String,
    /// Azure lists the vault for them. My access has nothing to say without.
    listed: bool,
    /// An owner can grant this one from Keyring.
    shareable: bool,
}

#[derive(Template)]
#[template(path = "access_request/limited.html")]
struct LimitedPage {
    shell: Shell,
    /// For this role on this vault, not only for as many as one person can.
    already: bool,
    /// Everybody's together, not this person's.
    full: bool,
    role_name: &'static str,
    back: String,
}

/// What a form or address names, checked: the role and, when given, the
/// item. `None` refuses.
struct Named {
    role: &'static str,
    role_name: &'static str,
    item: Option<(ItemKind, String)>,
}

fn named(role: &str, kind: &str, item: &str) -> Option<Named> {
    let role = role.trim().to_ascii_lowercase();
    if !is_guid(&role) {
        return None;
    }
    let role_name = offered_name(&role)?;
    // The GUID as Keyring's own list writes it, never the posted text.
    let role = roles().into_iter().find(|(g, _)| *g == role)?.0;
    let item = match (kind.trim(), item.trim()) {
        ("", "") => None,
        (k, n) if is_valid_object_name(n) => Some((kind_of(k)?, n.to_owned())),
        _ => return None,
    };
    Some(Named {
        role,
        role_name,
        item,
    })
}

/// [`crate::azure::secrets::SecretsApi::is_theirs`], within the limit.
async fn is_theirs(state: &AppState, session: &CurrentSession, vault: &str) -> bool {
    let secrets = crate::azure::secrets::SecretsApi {
        azure: &state.azure,
        session: &session.0,
        vault_url: state.config.vault_url(vault),
    };
    tokio::time::timeout(READ_TIMEOUT, secrets.is_theirs())
        .await
        .unwrap_or(false)
}

/// The vault goes by access policies, where no role opens anything. False when
/// Azure's answer doesn't come, or doesn't have the vault.
/// <https://learn.microsoft.com/azure/key-vault/general/access-control-default>
pub(super) async fn by_policies(state: &AppState, session: &CurrentSession, vault: &str) -> bool {
    let url = &state.config.management_url;
    let all = crate::azure::vaults::recent_vaults(&state.azure, &session.0, url, vault);
    match tokio::time::timeout(READ_TIMEOUT, all).await {
        Ok(Ok(all)) => all
            .iter()
            .any(|v| v.name.eq_ignore_ascii_case(vault) && !v.rbac),
        _ => false,
    }
}

/// Nobody is asked for a role that would do nothing.
fn no_role_helps(shell: Shell, vault: &str) -> Halt {
    crate::audit::refuse(Refusal::InvalidRequest);
    let problem = Problem::new(
        StatusCode::CONFLICT,
        "A role doesn't open this vault",
        format!(
            "{vault} uses access policies, not Azure RBAC, so a role wouldn't give you access to anything in it. Nothing was sent. Ask whoever looks after the vault to add you to an access policy."
        ),
    );
    let page = vault_path(vault, "/access");
    PageError::new(shell, problem.leading_to(&page, "See who has access")).into()
}

fn off(shell: Shell) -> Halt {
    crate::audit::refuse(Refusal::InvalidRequest);
    PageError::new(shell, Problem::not_found()).into()
}

pub(super) async fn form(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
    Query(q): Query<RequestQuery>,
) -> PageResult {
    let (vault, shell) = vault_ctx::path_vault(&session, shell, Section::MyAccess, &vault)?;
    if !is_on(&state) {
        return Err(off(shell));
    }
    let Some(n) = named(&q.role, &q.kind, &q.name) else {
        return Err(off(shell));
    };
    if by_policies(&state, &session, &vault).await {
        return Err(no_role_helps(shell, &vault));
    }
    let back = safe_back(&vault, q.back.as_deref());
    // Opened from one item, that item is what they were after.
    let whole_vault = n.item.is_none();
    Ok(form_page(
        shell,
        vault,
        &n,
        back,
        whole_vault,
        RequestForm {
            once: once_id(&session, ""),
            ..RequestForm::default()
        },
        FieldErrors::new(),
        None,
    ))
}

/// The request form's own URL, so retries lead back to the form rather than
/// an inaccessible item page.
fn form_url(vault: &str, n: &Named, back: &str) -> String {
    let item = match &n.item {
        Some((k, name)) => format!("&kind={}&name={name}", k.as_str()),
        None => String::new(),
    };
    format!(
        "{}?role={}{item}&back={}",
        vault_path(vault, "/my-access/request"),
        n.role,
        return_to::encode(back)
    )
}

/// The form, with what was `typed` into it.
#[allow(clippy::too_many_arguments)]
fn form_page(
    shell: Shell,
    vault: String,
    n: &Named,
    back: String,
    whole_vault: bool,
    typed: RequestForm,
    errors: FieldErrors,
    queue_error: Option<&'static str>,
) -> Response {
    let status = if queue_error.is_some() {
        StatusCode::SERVICE_UNAVAILABLE
    } else if errors.is_empty() {
        StatusCode::OK
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    let page = FormPage {
        shell,
        action: form_url(&vault, n, &back),
        vault,
        role: n.role,
        role_name: n.role_name,
        item: n.item.as_ref().map(|(k, name)| (k.as_str(), name.clone())),
        whole_vault,
        back,
        once: typed.once,
        reason: crate::reason::typed(&typed.reason, crate::reason::MAX_REASON_CHARS),
        ticket: crate::reason::typed(&typed.ticket, crate::reason::MAX_TICKET_CHARS),
        errors,
        queue_error,
    };
    no_store((status, render(&page)).into_response())
}

pub(super) async fn send(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
    Form(form): Form<RequestForm>,
) -> PageResult {
    let (vault, shell) = vault_ctx::path_vault(&session, shell, Section::MyAccess, &vault)?;
    // The token first, as on every form: a forged post is refused the
    // same way whether or not access requests are on.
    let shell = check_csrf(&session, &vault, &form.csrf, shell)?;
    let Some(notifier) = state
        .notifier
        .clone()
        .filter(|n| n.is_on(NotifyType::AccessRequests))
    else {
        return Err(off(shell));
    };
    // The scope is the vault, or the one item the form named.
    let for_item = match form.scope.as_str() {
        "vault" => false,
        "item" => true,
        _ => return Err(off(shell)),
    };
    let Some(mut n) = named(&form.role, &form.kind, &form.name) else {
        return Err(off(shell));
    };
    if for_item && n.item.is_none() {
        return Err(off(shell));
    }
    let shown_item = n.item.is_some();
    if !for_item {
        n.item = None;
    }
    let back = safe_back(&vault, Some(&form.back));
    if let Some((_, name)) = &n.item {
        crate::audit::note_item(name);
    }
    let kind = n.item.as_ref().map(|(k, _)| k.as_str());
    crate::audit::note_access_request(n.role, None, kind, None);

    let given = match state
        .config
        .reason
        .check_request(&form.reason, &form.ticket)
    {
        Ok(g) => g,
        Err(p) => {
            crate::audit::refuse(Refusal::ReasonRequired);
            let mut errors = FieldErrors::new();
            if p.reason {
                errors.push(
                    "reason",
                    format!(
                        "Give a reason of {} to {} characters.",
                        crate::reason::MIN_REASON_CHARS,
                        crate::reason::MAX_REASON_CHARS
                    ),
                );
            }
            if p.ticket {
                errors.push(
                    "ticket",
                    match &state.config.reason.ticket {
                        Some(t) => format!(
                            "Leave the ticket empty, or give one that matches {}.",
                            t.source()
                        ),
                        None => format!(
                            "Use up to {} characters with no spaces.",
                            crate::reason::MAX_TICKET_CHARS
                        ),
                    },
                );
            }
            if !for_item && shown_item {
                n.item = named(&form.role, &form.kind, &form.name).and_then(|x| x.item);
            }
            return Ok(form_page(
                shell,
                vault,
                &n,
                back,
                !for_item,
                RequestForm {
                    once: once_id(&session, &form.once),
                    ..form
                },
                errors,
                None,
            ));
        }
    };
    crate::audit::note_access_request(n.role, None, kind, Some(&given));

    let queue_busy = |shell,
                      vault: String,
                      mut n: Named,
                      back: String,
                      form: RequestForm,
                      why: crate::notify::sender::QueueUnavailable|
     -> Response {
        let (code, message) = match why {
            crate::notify::sender::QueueUnavailable::Full => (
                "queue_full",
                "Keyring's email queue is full, so your request wasn't sent. Try again in a few minutes.",
            ),
            crate::notify::sender::QueueUnavailable::Closed => (
                "shutdown",
                "Keyring is restarting, so your request wasn't sent. Try again in a moment.",
            ),
        };
        crate::audit::end(AuditOutcome::Failed, code);
        if !for_item && shown_item {
            n.item = named(&form.role, &form.kind, &form.name).and_then(|x| x.item);
        }
        form_page(
            shell,
            vault,
            &n,
            back,
            !for_item,
            RequestForm {
                once: once_id(&session, &form.once),
                ..form
            },
            FieldErrors::new(),
            Some(message),
        )
    };

    // If this form was already submitted and accepted, always report that
    // before checking global queue availability so a reload/Back while the
    // queue is full never returns a misleading 503 or mints a fresh `once` ID.
    let mine = vault_path(&vault, "/my-access");
    if is_guid(&form.once) && session.0.form_is_spent(&form.once) {
        return Err(sent_already(shell, (&mine, "Open My access")));
    }

    // Check global queue availability BEFORE consuming the hourly limit or
    // reading vault owners/per-recipient limits so 503 vs 200 can never act
    // as an owner-existence or owner-rate-limit oracle.
    if let Some(why) = notifier.queue_unavailable() {
        return Ok(queue_busy(shell, vault, n, back, form, why));
    }

    // One request per person, vault and role an hour.
    let who = session
        .0
        .user
        .subject
        .oid
        .clone()
        .map(|o| o.to_ascii_lowercase())
        .or_else(|| session.0.user.username.clone().map(|u| u.to_lowercase()));
    let Some(who) = who else {
        return Err(off(shell));
    };
    // The vault in lower case: the address keeps the capitals typed, and
    // each spelling must not be its own request.
    let key = format!("{who}|{}|{}", vault.to_ascii_lowercase(), n.role);
    let taken = state.access_requests.take(&key);
    if taken != Taken::Yes {
        crate::audit::refuse(Refusal::RateLimited);
        return Ok((
            StatusCode::TOO_MANY_REQUESTS,
            render(&LimitedPage {
                shell,
                already: taken == Taken::Already,
                full: taken == Taken::Full,
                role_name: n.role_name,
                back,
            }),
        )
            .into_response());
    }

    // An hour later the limit is no help: the same form would ask again.
    let shell = spend_once(&session, &form.once, shell, (&mine, "Open My access"))
        .inspect_err(|_| state.access_requests.release(&key))?;

    // The vault as the person sees it in Resource Graph. One that can't be
    // read goes to the admins. So does one it doesn't list for them, which
    // is anyone with no role on the vault yet, if Key Vault says it is a
    // vault of this organisation. Any other name is refused, so that nobody
    // is emailed about a vault that isn't there.
    let read = tokio::time::timeout(
        READ_TIMEOUT,
        crate::azure::vaults::list_vaults(&state.azure, &session.0, &state.config.management_url),
    )
    .await;
    let seen = match read {
        Ok(Ok(all)) => match all
            .into_iter()
            .find(|v| v.name.eq_ignore_ascii_case(&vault))
        {
            Some(v) if !v.rbac => {
                state.access_requests.release(&key);
                session.0.release_form(&form.once);
                return Err(no_role_helps(shell, &vault));
            }
            Some(v) => Some(v),
            None if is_theirs(&state, &session, &vault).await => {
                tracing::info!(
                    "access request: Azure doesn't list the vault for them; sending to the admins"
                );
                None
            }
            None => {
                state.access_requests.release(&key);
                session.0.release_form(&form.once);
                crate::audit::refuse(Refusal::InvalidRequest);
                return Err(PageError::new(shell, Problem::vault_not_listed(&vault)).into());
            }
        },
        Ok(Err(_)) | Err(_) => {
            tracing::info!(
                "access request: the vault's tags couldn't be read; sending to the admins"
            );
            None
        }
    };
    let vault_id = seen
        .as_ref()
        .map(|v| v.id.clone())
        .filter(|id| crate::notify::expiry::checked_topic(id, &vault));
    let owners: Vec<Address> = seen
        .as_ref()
        .map(|v| crate::owner::vault_owners(&v.tags))
        .unwrap_or_default()
        .into_iter()
        .filter(|a| notifier.allows(a))
        .collect();
    let (to, sent_to) = match (owners.is_empty(), &seen) {
        (false, _) => (owners, SentTo::Owners),
        (true, Some(_)) => (notifier.admins().to_vec(), SentTo::AdminsNoOwner),
        (true, None) => (notifier.admins().to_vec(), SentTo::AdminsNotRead),
    };
    let upn = session.0.user.username.clone().unwrap_or_default();
    let scope = vault_id.as_ref().map(|id| match &n.item {
        Some((k, name)) => format!("{id}/{}/{name}", k.path()),
        None => id.clone(),
    });
    crate::audit::note_access_request(n.role, scope.as_deref(), kind, Some(&given));
    let when = crate::dates::format_datetime(crate::azure::secrets::now_ts());
    let shareable = access::shareable(
        state.config.sharing,
        n.role_name,
        n.item.as_ref().map(|(k, _)| k.as_str()),
    );
    let notice = access::notice(&Request {
        requester: if upn.is_empty() {
            "an unnamed person"
        } else {
            &upn
        },
        role: n.role_name,
        vault: &vault,
        item: n.item.as_ref().map(|(k, name)| (k.as_str(), name.as_str())),
        reason: &given.reason,
        ticket: given.ticket.as_deref(),
        ticket_pattern: state.config.reason.ticket.is_some(),
        when: &when,
        vault_id: vault_id.as_deref(),
        base_url: &state.config.base_url,
        sent_to,
        sharing: state.config.sharing,
    });
    // The requester's copy is its own email, so it never shows who the
    // owners or admins are.
    let copy = Address::parse(&upn)
        .ok()
        .filter(|me| !to.iter().any(|a| a.mailbox_key() == me.mailbox_key()))
        .map(|me| (me, access::for_requester(notice.clone(), shareable)));
    // Check again right before enqueue so even if the queue filled during the
    // Resource Graph read above, we fail on global queue state before
    // `Notifier::put` evaluates recipient allow-lists or per-recipient limits.
    if let Some(why) = notifier.queue_unavailable() {
        state.access_requests.release(&key);
        session.0.release_form(&form.once);
        return Ok(queue_busy(shell, vault, n, back, form, why));
    }
    let queued = notifier.enqueue(Notification {
        kind: NotifyType::AccessRequests,
        to,
        item: None,
        data: notice,
    });
    if let (crate::notify::Enqueued::Queued { .. }, Some((me, data))) = (&queued, copy) {
        let _ = notifier.enqueue(Notification {
            kind: NotifyType::AccessRequests,
            to: vec![me],
            item: None,
            data,
        });
    }
    // QueueFull and ShuttingDown are process-wide operational states that reveal
    // nothing about vault owners or per-recipient limits: release the rate-limit
    // slot and tell the requester to try again so nobody waits for an email that
    // was never queued. NoRecipients and RateLimited keep the same confirmation
    // page so owner existence and owner rate limits are never disclosed.
    match queued {
        crate::notify::Enqueued::Queued { .. } => crate::audit::succeed(),
        crate::notify::Enqueued::QueueFull => {
            state.access_requests.release(&key);
            session.0.release_form(&form.once);
            return Ok(queue_busy(
                shell,
                vault,
                n,
                back,
                form,
                crate::notify::sender::QueueUnavailable::Full,
            ));
        }
        crate::notify::Enqueued::ShuttingDown => {
            state.access_requests.release(&key);
            session.0.release_form(&form.once);
            return Ok(queue_busy(
                shell,
                vault,
                n,
                back,
                form,
                crate::notify::sender::QueueUnavailable::Closed,
            ));
        }
        other => crate::audit::end(
            AuditOutcome::Failed,
            match other {
                crate::notify::Enqueued::RateLimited => "recipient_rate_limited",
                crate::notify::Enqueued::NoRecipients => "no_recipients",
                _ => "not_sent",
            },
        ),
    }
    Ok(render(&SentPage {
        shell,
        vault,
        item: n.item.map(|(kind, name)| (kind.as_str(), name)),
        shareable,
        role_name: n.role_name,
        back,
        listed: seen.is_some(),
    })
    .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    const R: &str = "4633458b-17de-408a-b874-0445c86b69e6";

    #[test]
    fn only_named_roles_and_checked_items() {
        assert!(named(R, "", "").is_some());
        assert!(named(&R.to_ascii_uppercase(), "secret", "db").is_some());
        for (role, kind, item) in [
            ("8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "", ""), // Owner
            ("Key Vault Secrets User", "", ""),
            (R, "vault", "db"),
            (R, "secret", "bad name"),
            (R, "secret", "a/../b"),
            (R, "", "db"),
            (R, "secret", ""),
        ] {
            assert!(named(role, kind, item).is_none(), "{role} {kind} {item}");
        }
        assert_eq!(roles().len(), 6);
    }

    #[test]
    fn items_come_from_the_vault_path_only() {
        assert_eq!(
            item_of("kv", "/v/kv/secrets/db?x=1"),
            Some((ItemKind::Secret, "db".into()))
        );
        assert!(item_of("kv", "/v/kv/secrets").is_none());
        for page in [
            "value",
            "versions",
            "details?x=/v/kv",
            "versions/0123/reveal",
        ] {
            assert_eq!(
                item_of("kv", &format!("/v/kv/secrets/db/{page}")),
                Some((ItemKind::Secret, "db".into())),
                "{page}"
            );
        }
        assert_eq!(
            item_of("kv", "/v/kv/keys/app-key/rotation"),
            Some((ItemKind::Key, "app-key".into()))
        );
        for all in ["-/new", "-/deleted/db/purge", "", "/db", "bad_name/value"] {
            assert_eq!(
                item_of("kv", &format!("/v/kv/secrets/{all}")),
                None,
                "{all}"
            );
        }
        assert!(item_of("kv", "/v/other/secrets/db").is_none());
        assert!(item_of("kv", "/v/kv/audit/x").is_none());
        let u = request_url("kv", R, "/v/kv/keys/app-key");
        assert_eq!(
            u,
            format!(
                "/v/kv/my-access/request?role={R}&kind=key&name=app-key&back=%2Fv%2Fkv%2Fkeys%2Fapp-key"
            )
        );
        assert!(request_url("kv", "x&y=1", "/v/kv/secrets").contains("?role=&back="));
    }
}
