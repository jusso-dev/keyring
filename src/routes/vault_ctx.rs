//! Helpers shared by the secrets, certificates and keys pages: the chosen
//! vault, name checks and turning Azure errors into pages.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};

use crate::auth::CurrentSession;
use crate::azure::AzureError;
use crate::azure::vaults::is_valid_vault_name;
use crate::routes::error::{Halt, Need, NextStep, OpenByName, PageError, Problem};
use crate::routes::lifecycle::Kind;
use crate::routes::shell::{Section, Shell};

/// The vault named in the path. Checked against Key Vault naming rules.
/// Remembered as the last vault used, for the nav links.
///
/// Key Vault's own 403 or 404 on the first call covers a vault the person
/// can't see, so Resource Graph isn't asked here.
pub(crate) fn path_vault(
    session: &CurrentSession,
    shell: Shell,
    section: Section,
    vault: &str,
) -> Result<(String, Shell), Halt> {
    if !is_valid_vault_name(vault) {
        crate::audit::refuse(crate::audit::Refusal::InvalidRequest);
        return Err(PageError::new(shell.at(section), Problem::not_found()).into());
    }
    crate::audit::note_vault(vault);
    session.0.note_vault_used(vault);
    Ok((
        vault.to_owned(),
        shell.for_vault(vault, session).at(section),
    ))
}

/// `rest` (such as `/secrets/db`) under the vault's address.
///
/// The vault name is checked to be letters, digits and hyphens before it
/// gets here (see `is_valid_vault_name`), so it needs no URL encoding.
pub(crate) fn vault_path(vault: &str, rest: &str) -> String {
    format!("/v/{vault}{rest}")
}

/// Turn a failed Azure call into an error page that offers to retry `path`.
///
/// For an item that isn't there it leads to the list it isn't in, with
/// "Try again" beside it: one just recovered or made can take a moment.
pub(crate) fn azure_problem(shell: Shell, err: &AzureError, need: Need, path: &str) -> Halt {
    let mut problem = Problem::from_azure(err, need).returning_to(path);
    if problem.status == StatusCode::NOT_FOUND
        && let Some((list, label)) = list_of(path)
    {
        if list.ends_with("/deleted") {
            problem.message = "It isn't among the deleted ones now. It may have been recovered, or permanently deleted.".into();
        }
        problem = problem.leading_to(&list, label);
        if list != path {
            problem = problem.with_also(NextStep::Retry(path.to_owned()));
        }
    }
    PageError::new(shell, problem).into()
}

/// The list that holds the item at `path` (`/v/{vault}/secrets/{name}` and
/// what is under it), or the list of deleted ones for `.../-/deleted`.
fn list_of(path: &str) -> Option<(String, &'static str)> {
    let mut parts = path.strip_prefix("/v/")?.split(['/', '?']);
    let vault = parts.next()?;
    let base = parts.next()?;
    let (kind, all, gone) = [
        (Kind::Secret, "See all secrets", "See deleted secrets"),
        (
            Kind::Certificate,
            "See all certificates",
            "See deleted certificates",
        ),
        (Kind::Key, "See all keys", "See deleted keys"),
    ]
    .into_iter()
    .find(|(k, ..)| k.plural() == base)?;
    match parts.next()? {
        "-" => (parts.next() == Some("deleted")).then(|| (kind.deleted_list_url(vault), gone)),
        _ => Some((kind.list_url(vault), all)),
    }
}

/// [`azure_problem`] for a list of `kind`. Someone let in to one item can't
/// read the list, so a refusal for want of a role also offers to open an
/// item by its name. `typed` is what they last typed there.
pub(crate) fn list_problem(
    shell: Shell,
    err: &AzureError,
    need: Need,
    kind: Kind,
    vault: &str,
    typed: &str,
) -> Halt {
    let list = kind.list_url(vault);
    let mut problem = Problem::from_azure(err, need).returning_to(&list);
    // Not a firewall's refusal, say, which holds for every item.
    if problem.pim_need.is_some() {
        problem.open = Some(OpenByName {
            noun: kind.noun(),
            action: list,
            bad_name: !typed.trim().is_empty(),
        });
    }
    PageError::new(shell, problem).into()
}

/// The item a list was asked to open by its name ([`list_problem`]), if that
/// is a name. Whether they may see it is Key Vault's to say.
pub(crate) fn open_by_name(kind: Kind, vault: &str, typed: &str) -> Option<Response> {
    let name = typed.trim();
    is_valid_object_name(name).then(|| Redirect::to(&kind.item_url(vault, name)).into_response())
}

/// The page for the error from a guarded write. When Key Vault may have
/// made the change anyway it says so and links to `check`, where the person
/// can see. Otherwise it is [`azure_problem`], with "Try again" to `path`.
pub(crate) fn write_problem(
    shell: Shell,
    err: &AzureError,
    need: Need,
    path: &str,
    check: &str,
) -> Halt {
    if err.may_have_applied() {
        return PageError::new(shell, Problem::in_doubt(check)).into();
    }
    if err.is_claim_unavailable() {
        return busy(shell);
    }
    azure_problem(shell, err, need, path)
}

/// Key Vault object names (secrets, certificates, keys): 1 to 127 letters,
/// digits and hyphens, not starting with a hyphen.
///
/// Microsoft's docs say names start with a letter. The REST reference's
/// pattern (`^[0-9a-zA-Z-]+$`) allows a digit first, so a digit is let
/// through, and an item made elsewhere with one can still be opened. A
/// leading hyphen is refused, so `-` is never a name and the fixed pages
/// under `/secrets/-/` can't collide with an item.
pub(crate) fn is_valid_object_name(name: &str) -> bool {
    (1..=127).contains(&name.len())
        && !name.starts_with('-')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Validate a name from the URL. Anything that couldn't be a Key Vault
/// name is "not found", so nothing odd reaches a request URL.
pub(crate) fn checked_name(name: &str, shell: Shell) -> Result<(String, Shell), Halt> {
    if is_valid_object_name(name) {
        crate::audit::note_item(name);
        Ok((name.to_owned(), shell))
    } else {
        crate::audit::refuse(crate::audit::Refusal::InvalidRequest);
        Err(PageError::new(shell, Problem::not_found()).into())
    }
}

/// Check the form token: this session's, and rendered for the vault chosen
/// now. A form from another vault gets a page saying so.
pub(crate) fn check_csrf(
    session: &CurrentSession,
    vault: &str,
    presented: &str,
    shell: Shell,
) -> Result<Shell, Halt> {
    match session.0.verify_csrf_for_vault(presented, vault) {
        Ok(()) => Ok(shell),
        Err(other_vault) => {
            crate::audit::refuse(crate::audit::Refusal::Csrf);
            let problem = match other_vault {
                Some(v) => Problem::vault_changed(v),
                None => Problem::stale_form(),
            };
            Err(PageError::new(shell, problem).into())
        }
    }
}

/// The "stale form" problem for a refused token, naming the vault the form
/// was for when that is why it was refused.
pub(crate) fn stale_form_for(
    session: &crate::auth::session::Session,
    vault: &str,
    presented: &str,
) -> Problem {
    match session.verify_csrf_for_vault(presented, vault) {
        Err(Some(other)) => Problem::vault_changed(other),
        _ => Problem::stale_form(),
    }
}

/// Claim the item before reading any metadata used to authorize or build a write.
pub(crate) async fn write_guard(
    state: &crate::AppState,
    shell: &Shell,
    vault: &str,
    name: &str,
) -> Result<crate::azure::write_lock::WriteGuard, Halt> {
    state
        .azure
        .writes
        .acquire(&state.config.vault_url(vault), name)
        .await
        .map_err(|_| busy(shell.clone()))
}

/// The page when someone else's change holds the item, or its claim can't be
/// made. Nothing was sent.
fn busy(shell: Shell) -> Halt {
    PageError::new(
        shell,
        Problem::new(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "This item cannot be changed right now",
            crate::azure::write_lock::UNAVAILABLE_MESSAGE,
        ),
    )
    .into()
}

/// Claim a certificate for writing, first reconciling any pending creation claim
/// against Key Vault if one exists.
pub(crate) async fn cert_write_guard(
    state: &crate::AppState,
    session: &crate::auth::session::Session,
    shell: &Shell,
    vault: &str,
    name: &str,
) -> Result<crate::azure::write_lock::WriteGuard, Halt> {
    let vault_url = state.config.vault_url(vault);
    let certs = crate::azure::certs::CertsApi {
        azure: &state.azure,
        session,
        vault_url: vault_url.clone(),
    };
    state
        .azure
        .writes
        .reconcile_certificate_if_pending(&vault_url, name, || certs.pending(name))
        .await;
    write_guard(state, shell, vault, name).await
}

/// Claim an item of any kind for one change.
pub(crate) async fn item_guard(
    state: &crate::AppState,
    session: &CurrentSession,
    shell: &Shell,
    kind: Kind,
    vault: &str,
    name: &str,
) -> Result<crate::azure::write_lock::WriteGuard, Halt> {
    match kind {
        Kind::Certificate => cert_write_guard(state, &session.0, shell, vault, name).await,
        _ => write_guard(state, shell, vault, name).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_names() {
        for ok in ["a", "db-password", "1st-key", "ends-", &"a".repeat(127)] {
            assert!(is_valid_object_name(ok), "{ok}");
        }
        for bad in [
            "",
            "-",
            "-new",
            "a_b",
            "a b",
            "a/b",
            "\u{e9}",
            &"a".repeat(128),
        ] {
            assert!(!is_valid_object_name(bad), "{bad}");
        }
    }
}
