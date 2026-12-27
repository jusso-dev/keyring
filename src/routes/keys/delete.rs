//! What keys add to delete, recover and purge
//! ([`crate::routes::lifecycle::handlers`]).

use crate::AppState;
use crate::auth::CurrentSession;
use crate::routes::error::{Halt, Need};
use crate::routes::lifecycle::handlers::{Lifecycle, Stage};
use crate::routes::lifecycle::{Checked, Kind};
use crate::routes::shell::Shell;

use super::unmanaged_key;

pub(crate) struct Keys;

impl Lifecycle for Keys {
    const KIND: Kind = Kind::Key;
    const READ: Need = Need::ReadKeys;
    const MANAGE: Need = Need::ManageKeys;

    /// A certificate's key is refused, on the form and on submit.
    async fn check_delete(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
        shell: Shell,
        _stage: Stage,
    ) -> Result<(Shell, Checked), Halt> {
        let (key, shell) = unmanaged_key(state, session, vault, name, shell).await?;
        Ok((shell, Checked::of(&key.attributes, key.tags.as_ref())))
    }
}
