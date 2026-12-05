//! Delete, deleted list, recover and purge handlers, written once for every
//! kind of item. Each kind gives its Azure calls and checks through
//! [`Lifecycle`], and the router names it, as in `delete::<Keys>`.

use std::future::Future;

use axum::Form;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;

use crate::AppState;
use crate::auth::CurrentSession;
use crate::azure::AzureError;
use crate::azure::secrets::now_ts;
use crate::routes::confirm::ConfirmForm;
use crate::routes::error::{Halt, Need, PageResult};
use crate::routes::forms::CsrfForm;
use crate::routes::paging::PageQuery;
use crate::routes::shell::Shell;
use crate::routes::vault_ctx::{self, azure_problem, check_csrf, checked_name};

use super::{DeletedRow, Kind, Recovery};

/// Where a delete check runs: showing the confirm form, or acting on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    Form,
    Submit,
}

/// One kind of item's part in delete, recover and purge.
pub(crate) trait Lifecycle: Send + Sync + 'static {
    const KIND: Kind;
    /// What delete, recover and purge need.
    const MANAGE: Need;

    fn delete(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
    ) -> impl Future<Output = Result<(), AzureError>> + Send;

    fn recover(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
    ) -> impl Future<Output = Result<(), AzureError>> + Send;

    fn purge(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
    ) -> impl Future<Output = Result<(), AzureError>> + Send;

    /// Checks before a delete, such as refusing an item that belongs to a
    /// certificate. Gives what the item says about recovery, when it says.
    fn check_delete(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
        shell: Shell,
        stage: Stage,
    ) -> impl Future<Output = Result<(Shell, Recovery), Halt>> + Send;

    /// Checks before a purge, on the form and on submit. None by default:
    /// Key Vault has the final say.
    fn check_purge(
        _state: &AppState,
        _session: &CurrentSession,
        _vault: &str,
        _name: &str,
        shell: Shell,
    ) -> impl Future<Output = Result<Shell, Halt>> + Send {
        async { Ok(shell) }
    }

    /// The message after a delete.
    fn deleted_message(name: &str, _recovery: Recovery) -> String {
        format!(
            "Deleted {name}. You can recover it from deleted {}.",
            Self::KIND.plural()
        )
    }

    /// The page for a failed purge.
    fn purge_error(shell: Shell, err: &AzureError, vault: &str, name: &str) -> Halt {
        azure_problem(
            shell,
            err,
            Self::MANAGE,
            &Self::KIND.deleted_url(vault, name),
        )
    }
}

/// The deleted list and deleted item page, for kinds that use the shared
/// templates.
pub(crate) trait DeletedPages: Lifecycle {
    fn list_deleted(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        now: i64,
    ) -> impl Future<Output = Result<Vec<DeletedRow>, AzureError>> + Send;

    fn get_deleted(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
        now: i64,
    ) -> impl Future<Output = Result<DeletedRow, AzureError>> + Send;
}

fn current_vault<L: Lifecycle>(
    session: &CurrentSession,
    shell: Shell,
    vault: &str,
) -> Result<(String, Shell), Halt> {
    vault_ctx::path_vault(session, shell, L::KIND.section(), vault)
}

pub(crate) async fn delete_form<L: Lifecycle>(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
) -> PageResult {
    let (vault, shell) = current_vault::<L>(&session, shell, &vault)?;
    let (name, shell) = checked_name(&name, shell)?;
    // Check first, so a missing item gets its own page before the name is
    // asked for, and the warning can give the vault's real retention.
    // Who used it loads beside the check, within its own time limit.
    let (checked, used_by) = tokio::join!(
        L::check_delete(&state, &session, &vault, &name, shell, Stage::Form),
        crate::routes::used_by::for_item(&state, &session, &vault, L::KIND, &name),
    );
    let (shell, recovery) = checked?;
    Ok(super::delete_page(
        shell,
        super::delete_view_for(L::KIND, &vault, &name, recovery),
        used_by,
    ))
}

pub(crate) async fn delete<L: Lifecycle>(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
    Form(form): Form<ConfirmForm>,
) -> PageResult {
    let (vault, shell) = current_vault::<L>(&session, shell, &vault)?;
    let (name, shell) = checked_name(&name, shell)?;
    let shell = super::verify(
        &session,
        &vault,
        &form,
        &name,
        shell,
        super::delete_view(L::KIND, &vault, &name),
    )?;
    let guard = if L::KIND == crate::routes::lifecycle::Kind::Certificate {
        crate::routes::vault_ctx::cert_write_guard(&state, &session.0, &shell, &vault, &name)
            .await?
    } else {
        crate::routes::vault_ctx::write_guard(&state, &shell, &vault, &name).await?
    };
    let (shell, recovery) =
        L::check_delete(&state, &session, &vault, &name, shell, Stage::Submit).await?;
    match guard
        .write(L::delete(&state, &session, &vault, &name))
        .await
    {
        Ok(()) => Ok(super::redirect_with(
            &state,
            &L::KIND.list_url(&vault),
            L::deleted_message(&name, recovery),
        )),
        Err(e) => Err(azure_problem(
            shell,
            &e,
            L::MANAGE,
            &L::KIND.item_url(&vault, &name),
        )),
    }
}

pub(crate) async fn list_deleted<L: DeletedPages>(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
    Query(query): Query<PageQuery>,
) -> PageResult {
    let (vault, shell) = current_vault::<L>(&session, shell, &vault)?;
    match L::list_deleted(&state, &session, &vault, now_ts()).await {
        Ok(rows) => Ok(super::deleted_list(shell, vault, L::KIND, rows, query.page)),
        Err(e) => Err(azure_problem(
            shell,
            &e,
            L::MANAGE,
            &L::KIND.deleted_list_url(&vault),
        )),
    }
}

pub(crate) async fn deleted_detail<L: DeletedPages>(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
) -> PageResult {
    let (vault, shell) = current_vault::<L>(&session, shell, &vault)?;
    let (name, shell) = checked_name(&name, shell)?;
    // Asked at the item's scope like the other item pages, never only at
    // the vault's: an item-level role may still apply to a deleted item.
    let (row, hints) = tokio::join!(
        L::get_deleted(&state, &session, &vault, &name, now_ts()),
        crate::routes::hints::for_item(&state, &session, &vault, L::KIND, &name),
    );
    match row {
        Ok(row) => Ok(super::deleted_detail(
            &state,
            shell,
            vault,
            L::KIND,
            &row,
            hints,
        )),
        Err(e) => Err(azure_problem(
            shell,
            &e,
            L::MANAGE,
            &L::KIND.deleted_list_url(&vault),
        )),
    }
}

pub(crate) async fn recover<L: Lifecycle>(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
    Form(form): Form<CsrfForm>,
) -> PageResult {
    let (vault, shell) = current_vault::<L>(&session, shell, &vault)?;
    let (name, shell) = checked_name(&name, shell)?;
    let shell = check_csrf(&session, &vault, &form.csrf, shell)?;
    let guard = if L::KIND == crate::routes::lifecycle::Kind::Certificate {
        crate::routes::vault_ctx::cert_write_guard(&state, &session.0, &shell, &vault, &name)
            .await?
    } else {
        crate::routes::vault_ctx::write_guard(&state, &shell, &vault, &name).await?
    };
    match guard
        .write(L::recover(&state, &session, &vault, &name))
        .await
    {
        Ok(()) => Ok(super::recovered(&state, L::KIND, &vault, &name)),
        Err(e) => Err(azure_problem(
            shell,
            &e,
            L::MANAGE,
            &L::KIND.deleted_url(&vault, &name),
        )),
    }
}

/// Step-up before a purge. Comes back to the purge confirmation page.
fn purge_step_up<L: Lifecycle>(
    state: &AppState,
    session: &CurrentSession,
    shell: Shell,
    vault: &str,
    name: &str,
) -> Result<Shell, Halt> {
    let deleted = L::KIND.deleted_url(vault, name);
    crate::routes::step_up::require(
        state,
        &session.0,
        shell,
        &format!("{deleted}/purge"),
        &deleted,
    )
}

pub(crate) async fn purge_form<L: Lifecycle>(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
) -> PageResult {
    let shell = super::purge_allowed(&state, shell, L::KIND)?;
    let (vault, shell) = current_vault::<L>(&session, shell, &vault)?;
    let (name, shell) = checked_name(&name, shell)?;
    let shell = purge_step_up::<L>(&state, &session, shell, &vault, &name)?;
    let shell = L::check_purge(&state, &session, &vault, &name, shell).await?;
    Ok(super::confirm_page(
        shell,
        super::purge_view(L::KIND, &vault, &name),
        StatusCode::OK,
    ))
}

pub(crate) async fn purge<L: Lifecycle>(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
    Form(form): Form<ConfirmForm>,
) -> PageResult {
    let shell = super::purge_allowed(&state, shell, L::KIND)?;
    let (vault, shell) = current_vault::<L>(&session, shell, &vault)?;
    let (name, shell) = checked_name(&name, shell)?;
    let shell = super::verify(
        &session,
        &vault,
        &form,
        &name,
        shell,
        super::purge_view(L::KIND, &vault, &name),
    )?;
    let shell = purge_step_up::<L>(&state, &session, shell, &vault, &name)?;
    let guard = if L::KIND == crate::routes::lifecycle::Kind::Certificate {
        crate::routes::vault_ctx::cert_write_guard(&state, &session.0, &shell, &vault, &name)
            .await?
    } else {
        crate::routes::vault_ctx::write_guard(&state, &shell, &vault, &name).await?
    };
    let shell = L::check_purge(&state, &session, &vault, &name, shell).await?;
    match guard.write(L::purge(&state, &session, &vault, &name)).await {
        Ok(()) => Ok(super::redirect_with(
            &state,
            &L::KIND.deleted_list_url(&vault),
            format!("Permanently deleted {name}."),
        )),
        Err(e) => Err(L::purge_error(shell, &e, &vault, &name)),
    }
}
