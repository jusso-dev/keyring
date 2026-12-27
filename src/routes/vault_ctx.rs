//! Helpers shared by the secrets, certificates and keys pages: the chosen
//! vault, name checks and turning Azure errors into pages.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};

use crate::auth::CurrentSession;
use crate::azure::AzureError;
use crate::azure::vaults::is_valid_vault_name;
use crate::azure::write_lock::{NoClaim, WriteGuard};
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
/// For an item that isn't there it says which one, and leads to the list it
/// isn't in and to the deleted ones, with "Try again" beside them: one just
/// recovered or made can take a moment.
pub(crate) fn azure_problem(shell: Shell, err: &AzureError, need: Need, path: &str) -> Halt {
    read_problem(shell, err, need, path, None)
}

/// [`azure_problem`] for a read of one version of an item, when `version`
/// names one: the item itself may well be there.
pub(crate) fn read_problem(
    shell: Shell,
    err: &AzureError,
    need: Need,
    path: &str,
    version: Option<&str>,
) -> Halt {
    let mut problem = Problem::from_azure(err, need).returning_to(path);
    // Asking Azure about the vault says nothing about what is in it.
    if problem.status == StatusCode::NOT_FOUND
        && need.uses_vault_rbac()
        && let Some(looked_for) = LookedFor::at(path)
    {
        problem = looked_for.explain(problem, path, version.is_some());
    }
    PageError::new(shell, problem).into()
}

/// The page for a secret with no versions, which is one that isn't there:
/// Key Vault answers with an empty list.
pub(crate) fn no_such_secret(shell: Shell, path: &str) -> Halt {
    let err = crate::azure::secrets::not_there();
    azure_problem(shell, &err, Need::ReadSecrets, path)
}

/// What the page at a path is about, read from the path.
struct LookedFor<'a> {
    vault: &'a str,
    kind: Kind,
    /// `None` on the pages about deleted ones.
    name: Option<&'a str>,
}

impl<'a> LookedFor<'a> {
    /// `/v/{vault}/secrets/{name}` and what is under it, or
    /// `/v/{vault}/secrets/-/deleted` and what is under that.
    fn at(path: &'a str) -> Option<Self> {
        let mut parts = path.strip_prefix("/v/")?.split(['/', '?']);
        let vault = parts.next()?;
        let base = parts.next()?;
        let kind = [Kind::Secret, Kind::Certificate, Kind::Key]
            .into_iter()
            .find(|k| k.plural() == base)?;
        let name = match parts.next()? {
            "-" if parts.next() == Some("deleted") => None,
            "-" => return None,
            name => Some(name),
        };
        Some(Self { vault, kind, name })
    }

    fn explain(&self, mut problem: Problem, path: &str, version: bool) -> Problem {
        let (all, gone) = match self.kind {
            Kind::Secret => ("See all secrets", "See deleted secrets"),
            Kind::Certificate => ("See all certificates", "See deleted certificates"),
            Kind::Key => ("See all keys", "See deleted keys"),
        };
        let gone_url = self.kind.deleted_list_url(self.vault);
        let Some(name) = self.name else {
            problem.message = "It isn't among the deleted ones now. It may have been recovered, or permanently deleted. If you deleted it a moment ago, it can take a few seconds to show: try again.".into();
            problem = problem.leading_to(&gone_url, gone);
            if gone_url != path {
                problem = problem.with_also(NextStep::Retry(path.to_owned()));
            }
            return problem;
        };
        let (vault, noun) = (self.vault, self.kind.noun());
        problem.message = if version {
            format!(
                "Keyring couldn't find that version of the {noun} {name} in {vault}. The {noun} may have been deleted."
            )
        } else {
            format!(
                "Keyring couldn't find a {noun} called {name} in {vault}. It may have been deleted."
            )
        };
        problem
            .leading_to(&self.kind.list_url(self.vault), all)
            .with_also(NextStep::Go {
                url: gone_url,
                label: gone,
            })
            .with_also(NextStep::Retry(path.to_owned()))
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
    typed: Option<&str>,
) -> Halt {
    let list = kind.list_url(vault);
    let mut problem = Problem::from_azure(err, need).returning_to(&list);
    // Not a firewall's refusal, say, which holds for every item.
    if problem.pim_need.is_some() {
        problem.open = Some(OpenByName {
            noun: kind.noun(),
            action: list,
            bad_name: typed.is_some(),
        });
    }
    PageError::new(shell, problem).into()
}

/// The item a list was asked to open by its name ([`list_problem`]), if that
/// is a name. Whether they may see it is Key Vault's to say.
pub(crate) fn open_by_name(kind: Kind, vault: &str, typed: Option<&str>) -> Option<Response> {
    let name = typed?.trim();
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
    if let Some(claim) = NoClaim::of(err) {
        return PageError::new(shell, busy(claim, check)).into();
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

/// The page when another change holds the item, or its claim can't be made.
/// Nothing was sent.
fn busy(claim: NoClaim, check: &str) -> Problem {
    let problem = match claim {
        NoClaim::Held => Problem::new(
            StatusCode::CONFLICT,
            "A change to this is still going through",
            "Keyring makes one change to an item at a time, so this one wasn't sent. If you pressed the button twice, the first press is doing it. Check before you try again.",
        )
        .with_hint("A change that got no clear answer from Key Vault holds the item for up to 5 minutes, in case it is still going through."),
        NoClaim::Requested => Problem::new(
            StatusCode::CONFLICT,
            "A certificate request with this name hasn't finished",
            "Keyring holds a name for a certificate request that it made, until the request finishes or an hour has passed, so this wasn't sent. Try again then, or cancel the request on the certificate's page if you don't need it.",
        ),
        NoClaim::Tired => Problem::new(
            StatusCode::TOO_MANY_REQUESTS,
            "Wait half a minute",
            "Your last few tries to change this came to nothing, and nobody else can change it while Keyring looks into each. This one wasn't sent. Try again in half a minute.",
        ),
        NoClaim::Unreachable => Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Keyring can't make changes right now",
            "It couldn't reach the storage where it keeps track of changes in progress, so this one wasn't sent. Wait a moment and try again. If it keeps happening, tell whoever runs Keyring.",
        ),
    };
    problem.leading_to(check, "Check it now")
}

/// Claim an item for one change, before reading any metadata used to
/// authorize or build it. `check` is where to see what became of another
/// change that has it.
///
/// A certificate just created keeps its claim until its request has ended, so
/// Key Vault is asked about that first.
pub(crate) async fn item_guard(
    state: &crate::AppState,
    session: &CurrentSession,
    shell: &Shell,
    kind: Kind,
    vault: &str,
    name: &str,
    check: &str,
) -> Result<WriteGuard, Halt> {
    let claimed = try_guard(state, session, kind, vault, name, check).await;
    claimed.map_err(|p| PageError::new(shell.clone(), *p).into())
}

/// [`item_guard`], with what is to be said as it is, for a page that says it
/// over what was typed.
pub(crate) async fn try_guard(
    state: &crate::AppState,
    session: &CurrentSession,
    kind: Kind,
    vault: &str,
    name: &str,
    check: &str,
) -> Result<WriteGuard, Box<Problem>> {
    let writes = &state.azure.writes;
    let vault_url = state.config.vault_url(vault);
    let refused = |e: &AzureError| {
        let claim = NoClaim::of(e).unwrap_or(NoClaim::Unreachable);
        // Where the request is, whichever page the change is made from.
        let page = (claim == NoClaim::Requested).then(|| Kind::Certificate.item_url(vault, name));
        Box::new(busy(claim, page.as_deref().unwrap_or(check)))
    };
    let who = session.0.who();
    let claimed = if kind == Kind::Certificate {
        let certs = crate::azure::certs::CertsApi {
            azure: &state.azure,
            session: &session.0,
            vault_url: vault_url.clone(),
        };
        writes
            .acquire_certificate(&who, &vault_url, name, || certs.pending(name))
            .await
    } else {
        writes.acquire(&who, &vault_url, name).await
    };
    claimed.map_err(|e| refused(&e))
}

/// [`item_guard`] for a change that its own page shows.
pub(crate) async fn write_guard(
    state: &crate::AppState,
    session: &CurrentSession,
    shell: &Shell,
    kind: Kind,
    vault: &str,
    name: &str,
) -> Result<WriteGuard, Halt> {
    let page = kind.item_url(vault, name);
    item_guard(state, session, shell, kind, vault, name, &page).await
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
