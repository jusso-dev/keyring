//! Delete, deleted list, recover and purge handlers, written once for every
//! kind of item. Key Vault's calls are the same for all of them
//! ([`SoftDelete`]); what a kind adds is in [`Lifecycle`], and the router
//! names it, as in `delete::<Keys>`.

use std::future::Future;

use axum::Form;
use axum::extract::{Path, Query, State};

use crate::AppState;
use crate::auth::CurrentSession;
use crate::azure::secrets::now_ts;
use crate::azure::soft_delete::SoftDelete;
use crate::routes::confirm::ConfirmForm;
use crate::routes::error::{Halt, Need, PageError, PageResult};
use crate::routes::forms::CsrfForm;
use crate::routes::paging::PageQuery;
use crate::routes::shell::Shell;
use crate::routes::vault_ctx::{self, azure_problem, check_csrf, checked_name, write_problem};

use super::{Checked, DeletedRow, Kind, Recovery};

/// Where a delete check runs: showing the confirm form, or acting on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    Form,
    Submit,
}

/// What one kind of item adds to delete, recover and purge.
pub(crate) trait Lifecycle: Send + Sync + 'static {
    const KIND: Kind;
    /// What seeing deleted items needs: Key Vault asks only for what listing
    /// the others does.
    const READ: Need;
    /// What delete, recover and purge need.
    const MANAGE: Need;

    /// Checks before a delete, such as refusing an item that belongs to a
    /// certificate. Gives what the item says of itself, when it was read.
    fn check_delete(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
        shell: Shell,
        stage: Stage,
    ) -> impl Future<Output = Result<(Shell, Checked), Halt>> + Send;
}

/// Key Vault's calls for a kind of item in the vault at `vault_url`.
fn calls<'a, L: Lifecycle>(
    state: &'a AppState,
    session: &'a CurrentSession,
    vault_url: &'a str,
) -> SoftDelete<'a> {
    SoftDelete::new(&state.azure, &session.0, vault_url, L::KIND.plural())
}

/// Refuse a purge, on the form and on submit, when the deleted item says the
/// vault has purge protection or that it belongs to a certificate.
async fn check_purge<L: Lifecycle>(
    calls: &SoftDelete<'_>,
    vault: &str,
    name: &str,
    shell: Shell,
) -> Result<Shell, Halt> {
    match calls.get(name).await {
        Ok(item) if item.managed => {
            Err(super::deleted_with_certificate(shell, L::KIND, vault, name))
        }
        Ok(item) if Recovery::of(&item.attributes).purge_protected => {
            Err(PageError::new(shell, super::purge_protected_problem(L::KIND, vault, name)).into())
        }
        Ok(_) => Ok(shell),
        Err(e) => Err(azure_problem(
            shell,
            &e,
            L::MANAGE,
            &L::KIND.deleted_list_url(vault),
        )),
    }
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
    ask_to_delete::<L>(&state, &session, shell, &vault, &name, None).await
}

/// The delete confirmation, the first time or, with an `error`, again.
async fn ask_to_delete<L: Lifecycle>(
    state: &AppState,
    session: &CurrentSession,
    shell: Shell,
    vault: &str,
    name: &str,
    error: Option<String>,
) -> PageResult {
    // Check first, so a missing item gets its own page before the name is
    // asked for, and the warning can give the vault's real retention.
    // Who used it loads beside the check, within its own time limit.
    let (checked, used_by) = tokio::join!(
        L::check_delete(state, session, vault, name, shell, Stage::Form),
        crate::routes::used_by::for_item(state, session, vault, L::KIND, name),
    );
    let (shell, found) = checked?;
    let mut view = super::delete_view(L::KIND, vault, name, found);
    view.error = error;
    Ok(super::delete_page(shell, view, used_by))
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
    let (shell, mistyped) = super::verify(&session, &vault, &form, &name, shell)?;
    if mistyped.is_some() {
        return ask_to_delete::<L>(&state, &session, shell, &vault, &name, mistyped).await;
    }
    let check = L::KIND.list_url(&vault);
    let guard =
        vault_ctx::item_guard(&state, &session, &shell, L::KIND, &vault, &name, &check).await?;
    let (shell, found) =
        L::check_delete(&state, &session, &vault, &name, shell, Stage::Submit).await?;
    let url = state.config.vault_url(&vault);
    let calls = calls::<L>(&state, &session, &url);
    match guard.write(calls.delete(&name)).await {
        Ok(()) => Ok(super::redirect_with(
            &state,
            &L::KIND.list_url(&vault),
            format!(
                "Deleted {name}. You can recover it from deleted {} {}.",
                L::KIND.plural(),
                found.recovery.left()
            ),
        )),
        Err(e) => Err(write_problem(
            shell,
            &e,
            L::MANAGE,
            &L::KIND.item_url(&vault, &name),
            &L::KIND.list_url(&vault),
        )),
    }
}

pub(crate) async fn list_deleted<L: Lifecycle>(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
    Query(query): Query<PageQuery>,
) -> PageResult {
    let (vault, shell) = current_vault::<L>(&session, shell, &vault)?;
    let url = state.config.vault_url(&vault);
    let calls = calls::<L>(&state, &session, &url);
    let (items, hints) = tokio::join!(
        calls.list(),
        crate::routes::hints::for_vault(&state, &session, &vault),
    );
    match items {
        Ok(items) => {
            let now = now_ts();
            let rows = items.iter().map(|d| DeletedRow::of(d, now)).collect();
            Ok(super::deleted_list(
                shell,
                vault,
                L::KIND,
                rows,
                query.page,
                hints,
            ))
        }
        Err(e) => Err(azure_problem(
            shell,
            &e,
            L::READ,
            &L::KIND.deleted_list_url(&vault),
        )),
    }
}

pub(crate) async fn deleted_detail<L: Lifecycle>(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
) -> PageResult {
    let (vault, shell) = current_vault::<L>(&session, shell, &vault)?;
    let (name, shell) = checked_name(&name, shell)?;
    // Asked at the item's scope like the other item pages, never only at
    // the vault's: an item-level role may still apply to a deleted item.
    let url = state.config.vault_url(&vault);
    let calls = calls::<L>(&state, &session, &url);
    let (item, hints) = tokio::join!(
        calls.get(&name),
        crate::routes::hints::for_item(&state, &session, &vault, L::KIND, &name),
    );
    match item {
        Ok(item) => Ok(super::deleted_detail(
            &state,
            shell,
            vault,
            L::KIND,
            &DeletedRow::of(&item, now_ts()),
            hints,
        )),
        Err(e) => Err(azure_problem(
            shell,
            &e,
            L::READ,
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
    let check = L::KIND.deleted_list_url(&vault);
    let guard =
        vault_ctx::item_guard(&state, &session, &shell, L::KIND, &vault, &name, &check).await?;
    let url = state.config.vault_url(&vault);
    let calls = calls::<L>(&state, &session, &url);
    // A certificate's own secret or key only comes back with it. When the
    // read fails, Key Vault has the final say.
    if calls.get(&name).await.is_ok_and(|item| item.managed) {
        return Err(super::deleted_with_certificate(
            shell,
            L::KIND,
            &vault,
            &name,
        ));
    }
    match guard.write(calls.recover(&name)).await {
        Ok(()) => Ok(super::recovered(&state, L::KIND, &vault, &name)),
        Err(e) => Err(write_problem(
            shell,
            &e,
            L::MANAGE,
            &L::KIND.deleted_url(&vault, &name),
            &L::KIND.deleted_list_url(&vault),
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
    let url = state.config.vault_url(&vault);
    let shell = check_purge::<L>(&calls::<L>(&state, &session, &url), &vault, &name, shell).await?;
    Ok(super::confirm_page(
        shell,
        super::purge_view(L::KIND, &vault, &name),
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
    let (shell, mistyped) = super::verify(&session, &vault, &form, &name, shell)?;
    if mistyped.is_some() {
        let mut view = super::purge_view(L::KIND, &vault, &name);
        view.error = mistyped;
        return Ok(super::confirm_page(shell, view));
    }
    let shell = purge_step_up::<L>(&state, &session, shell, &vault, &name)?;
    let check = L::KIND.deleted_list_url(&vault);
    let guard =
        vault_ctx::item_guard(&state, &session, &shell, L::KIND, &vault, &name, &check).await?;
    let url = state.config.vault_url(&vault);
    let calls = calls::<L>(&state, &session, &url);
    let shell = check_purge::<L>(&calls, &vault, &name, shell).await?;
    match guard.write(calls.purge(&name)).await {
        Ok(()) => Ok(super::redirect_with(
            &state,
            &L::KIND.deleted_list_url(&vault),
            format!("Permanently deleted {name}."),
        )),
        Err(e) => Err(super::purge_problem(
            shell,
            &e,
            L::KIND,
            &vault,
            &name,
            L::MANAGE,
        )),
    }
}
