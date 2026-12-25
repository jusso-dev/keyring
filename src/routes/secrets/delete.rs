//! What secrets add to delete, recover and purge
//! ([`crate::routes::lifecycle::handlers`]). A certificate's backing secret
//! is refused, on the form and on submit, and the delete page and message
//! give the vault's real retention.

use crate::AppState;
use crate::auth::CurrentSession;
use crate::routes::error::{Halt, Need};
use crate::routes::lifecycle::handlers::{Lifecycle, Stage};
use crate::routes::lifecycle::{Kind, Recovery};
use crate::routes::secrets::{api, azure_problem};
use crate::routes::shell::Shell;

pub(crate) struct Secrets;

impl Lifecycle for Secrets {
    const KIND: Kind = Kind::Secret;
    const READ: Need = Need::ReadSecrets;
    const MANAGE: Need = Need::ManageSecrets;

    /// Read the secret first, so a missing or certificate-owned secret gets
    /// its own page and the warning can give the vault's real retention.
    /// Refuse if we can't tell.
    async fn check_delete(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
        shell: Shell,
        _stage: Stage,
    ) -> Result<(Shell, Recovery), Halt> {
        match api(state, session, vault).properties(name).await {
            Ok(item) if item.managed.unwrap_or(false) => Err(
                crate::routes::secrets::reveal::managed_problem(shell, vault, name),
            ),
            Ok(item) => Ok((shell, Recovery::of(&item.attributes))),
            Err(err) => Err(azure_problem(
                shell,
                &err,
                Self::MANAGE,
                &Self::KIND.item_url(vault, name),
            )),
        }
    }

    fn deleted_message(name: &str, recovery: Recovery) -> String {
        format!(
            "Deleted {name}. You can recover it from deleted secrets {}.",
            recovery.period()
        )
    }
}
