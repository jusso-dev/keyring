//! Delete, deleted list, recover and purge for certificates. The handlers
//! are in [`crate::routes::lifecycle::handlers`]; this is the certificates
//! part.

use crate::AppState;
use crate::auth::CurrentSession;
use crate::azure::AzureError;
use crate::routes::error::{Halt, Need};
use crate::routes::lifecycle::handlers::{DeletedPages, Lifecycle, Stage};
use crate::routes::lifecycle::{self, DeletedRow, Kind, Recovery};
use crate::routes::shell::Shell;
use crate::routes::vault_ctx::azure_problem;

use super::api;

fn recovery_of(a: &crate::azure::secrets::Attributes) -> Recovery {
    Recovery::new(a.recovery_level.as_deref(), a.recoverable_days)
}

/// Certificates, for the shared lifecycle handlers.
pub(crate) struct Certificates;

impl Lifecycle for Certificates {
    const KIND: Kind = Kind::Certificate;
    const MANAGE: Need = Need::ManageCertificates;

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

    /// Make sure there's something to delete before asking for the name.
    /// On submit Key Vault's own answer is enough.
    async fn check_delete(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
        shell: Shell,
        stage: Stage,
    ) -> Result<(Shell, Recovery), Halt> {
        if stage == Stage::Form
            && let Err(e) = api(state, session, vault).get_cert(name, None).await
        {
            return Err(azure_problem(
                shell,
                &e,
                Need::ReadCertificates,
                &Kind::Certificate.item_url(vault, name),
            ));
        }
        Ok((shell, Recovery::default()))
    }

    /// Refuse early when the deleted certificate says the vault has purge
    /// protection.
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
                    Need::ManageCertificates,
                    &Kind::Certificate.deleted_list_url(vault),
                )
            })?;
        lifecycle::purge_not_protected(
            shell,
            Kind::Certificate,
            vault,
            name,
            recovery_of(&item.attributes),
        )
    }

    fn purge_error(shell: Shell, err: &AzureError, vault: &str, name: &str) -> Halt {
        lifecycle::purge_problem(
            shell,
            err,
            Kind::Certificate,
            vault,
            name,
            Need::ManageCertificates,
        )
    }
}

impl DeletedPages for Certificates {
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
