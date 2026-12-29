//! `KEYRING_AUDIT_REQUIRED`: refuse reveals, copies, shares, private key
//! downloads, reveal-limit loosening and permanent deletes while the audit
//! sink is degraded, for organisations where an unrecorded sensitive action
//! isn't acceptable. A rollback goes ahead: it shows the old value to nobody.

use axum::http::StatusCode;

use crate::AppState;
use crate::audit::sink::Reservation;
use crate::routes::error::{Halt, PageError, Problem};
use crate::routes::shell::Shell;

/// Pass the shell back if the read may go ahead. Refuses, with a page that
/// says auditing is unavailable, only when `KEYRING_AUDIT_REQUIRED` is on
/// and the sink cannot reserve a slot for this request.
pub(crate) fn require_audit(state: &AppState, shell: Shell) -> Result<Shell, Halt> {
    if !state.config.audit_required
        || state
            .audit_sink
            .as_ref()
            .is_some_and(crate::audit::reserve_required)
    {
        return Ok(shell);
    }
    Err(unavailable(shell))
}

/// A place for one more event than the request's own, for an action that
/// writes two: the event of a copy's write is the only one that says where
/// the secret went. Taken before anything is read. `None` when no audit is
/// required.
pub(crate) fn reserve_another(
    state: &AppState,
    shell: Shell,
) -> Result<(Option<Reservation>, Shell), Halt> {
    if !state.config.audit_required {
        return Ok((None, shell));
    }
    match state.audit_sink.as_ref().and_then(|s| s.reserve()) {
        Some(place) => Ok((Some(place), shell)),
        None => Err(unavailable(shell)),
    }
}

fn unavailable(shell: Shell) -> Halt {
    crate::audit::refuse(crate::audit::Refusal::AuditUnavailable);
    PageError::new(
        shell,
        Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Auditing is unavailable",
            "Keyring can't send its audit records right now, and this deployment doesn't allow showing, copying or sharing a secret, downloading a private key, loosening a reveal limit, or permanently deleting an item without one. Nothing was read or changed. Try again in a few minutes, and if it keeps happening, let whoever runs Keyring know.",
        ),
    )
    .into()
}
