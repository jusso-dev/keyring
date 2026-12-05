//! Delete, deleted list, recover and purge for keys. The handlers are in
//! [`crate::routes::lifecycle::handlers`]; this is the keys part.

use crate::AppState;
use crate::auth::CurrentSession;
use crate::azure::AzureError;
use crate::routes::error::{Halt, Need};
use crate::routes::lifecycle::handlers::{DeletedPages, Lifecycle, Stage};
use crate::routes::lifecycle::{self, DeletedRow, Kind, Recovery};
use crate::routes::shell::Shell;
use crate::routes::vault_ctx::azure_problem;

use super::{api, unmanaged_key};

fn recovery_of(a: &crate::azure::secrets::Attributes) -> Recovery {
    Recovery::new(a.recovery_level.as_deref(), a.recoverable_days)
}

/// Keys, for the shared lifecycle handlers.
pub(crate) struct Keys;

impl Lifecycle for Keys {
    const KIND: Kind = Kind::Key;
    const MANAGE: Need = Need::ManageKeys;

    async fn delete(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
    ) -> Result<(), AzureError> {
        api(state, session, vault).delete(name).await
    }

    async fn recover(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
    ) -> Result<(), AzureError> {
        api(state, session, vault).recover(name).await
    }

    async fn purge(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
    ) -> Result<(), AzureError> {
        api(state, session, vault).purge(name).await
    }

    /// A certificate's key is refused, on the form and on submit.
    async fn check_delete(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
        shell: Shell,
        _stage: Stage,
    ) -> Result<(Shell, Recovery), Halt> {
        let (_, shell) = unmanaged_key(state, session, vault, name, shell).await?;
        Ok((shell, Recovery::default()))
    }

    /// Refuse early when the deleted key says the vault has purge protection.
    async fn check_purge(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
        shell: Shell,
    ) -> Result<Shell, Halt> {
        let item = api(state, session, vault)
            .get_deleted(name)
            .await
            .map_err(|err| {
                azure_problem(
                    shell.clone(),
                    &err,
                    Need::ManageKeys,
                    &Kind::Key.deleted_list_url(vault),
                )
            })?;
        lifecycle::purge_not_protected(shell, Kind::Key, vault, name, recovery_of(&item.attributes))
    }

    fn purge_error(shell: Shell, err: &AzureError, vault: &str, name: &str) -> Halt {
        lifecycle::purge_problem(shell, err, Kind::Key, vault, name, Need::ManageKeys)
    }
}

impl DeletedPages for Keys {
    async fn list_deleted(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        now: i64,
    ) -> Result<Vec<DeletedRow>, AzureError> {
        let items = api(state, session, vault).list_deleted().await?;
        Ok(items
            .iter()
            .map(|d| {
                DeletedRow::new(d.name(), d.deleted_date, d.scheduled_purge_date, now)
                    .with_recovery(&d.attributes)
            })
            .collect())
    }

    async fn get_deleted(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
        now: i64,
    ) -> Result<DeletedRow, AzureError> {
        let d = api(state, session, vault).get_deleted(name).await?;
        Ok(
            DeletedRow::new(d.name(), d.deleted_date, d.scheduled_purge_date, now)
                .with_recovery(&d.attributes),
        )
    }
}
