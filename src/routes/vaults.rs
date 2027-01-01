//! The vault list and the vault picker.

use askama::Template;
use axum::Form;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::AppState;
use crate::auth::CurrentSession;
use crate::azure::vaults::{self, Vault, VaultFilter};
use crate::routes::assets::render;
use crate::routes::error::{Need, NextStep, PageError, Problem};
use crate::routes::flash::{self, Flash};
use crate::routes::shell::{Section, Shell};
use crate::routes::vault_ctx::vault_path;

/// Vaults shown per page of the list.
pub(super) const PER_PAGE: usize = 200;

pub(super) struct SubscriptionOption {
    pub id: String,
    pub name: String,
    pub selected: bool,
}

/// What the vault list shows about a vault's audit logs.
pub(super) enum AuditBadge {
    /// Sent to a Log Analytics workspace, so the audit view works.
    On,
    /// Sent somewhere, but not to a workspace Keyring can read.
    Elsewhere,
    /// No diagnostic setting sends them anywhere.
    Off,
    /// Couldn't be read, with the reason.
    Unknown(String),
}

#[derive(Template)]
#[template(path = "vaults/list.html")]
struct VaultList {
    shell: Shell,
    vaults: Vec<(Vault, AuditBadge)>,
    total: usize,
    shown_from: usize,
    filter: VaultFilter,
    subscriptions: Vec<SubscriptionOption>,
    page: usize,
    pages: usize,
    prev_url: Option<String>,
    next_url: Option<String>,
    selected: Option<String>,
    /// Suggestions for the tag filter, from every vault's tags.
    tag_options: Vec<String>,
    /// What was typed to open isn't a vault's name.
    bad_name: bool,
}

impl VaultList {
    /// The vault that the menu is on. Azure's own spelling of a name may have
    /// capitals that an address typed by hand didn't.
    fn is_current(&self, v: &Vault) -> bool {
        (self.selected.as_deref()).is_some_and(|s| s.eq_ignore_ascii_case(&v.name))
    }
}

impl VaultList {
    /// Some vault here keeps no audit log. One that sends it elsewhere than to
    /// Log Analytics has one, though Keyring can't read it.
    fn any_audit_off(&self) -> bool {
        self.vaults
            .iter()
            .any(|(_, a)| matches!(a, AuditBadge::Off))
    }
}

#[derive(Deserialize, Default)]
pub(super) struct ListQuery {
    #[serde(flatten)]
    #[serde(default)]
    filter: VaultFilter,
    #[serde(default)]
    page: Option<usize>,
    /// "Open a vault by its name". Not a filter.
    open: Option<String>,
}

fn page_url(filter: &VaultFilter, page: usize) -> String {
    let enc = crate::auth::return_to::encode;
    format!(
        "/vaults?q={}&subscription={}&tag={}&page={page}",
        enc(&filter.q),
        enc(&filter.subscription),
        enc(&filter.tag)
    )
}

pub(super) async fn list(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Query(query): Query<ListQuery>,
) -> Response {
    // Azure lists a vault only to someone who can read the vault itself.
    // Key Vault Secrets User, for one, can't, and can still read what is in
    // it. Whether they may is Key Vault's to say.
    let asked = query.open.is_some();
    let open = query.open.as_deref().unwrap_or_default();
    let open = open.trim().to_ascii_lowercase();
    if vaults::is_valid_vault_name(&open) {
        return Redirect::to(&vault_path(&open, "/secrets")).into_response();
    }
    let shell = shell.at(Section::Vaults);
    let all =
        match vaults::list_vaults(&state.azure, &session.0, &state.config.management_url).await {
            Ok(v) => v,
            Err(err) => {
                let problem = Problem::from_azure(&err, Need::ListVaults).returning_to("/vaults");
                return PageError::new(shell, problem).into_response();
            }
        };

    let mut subscriptions: Vec<SubscriptionOption> = Vec::new();
    for v in &all {
        if !subscriptions
            .iter()
            .any(|s| s.id.eq_ignore_ascii_case(&v.subscription_id))
        {
            subscriptions.push(SubscriptionOption {
                id: v.subscription_id.clone(),
                name: if v.subscription_name.is_empty() {
                    v.subscription_id.clone()
                } else {
                    v.subscription_name.clone()
                },
                selected: v
                    .subscription_id
                    .eq_ignore_ascii_case(&query.filter.subscription),
            });
        }
    }
    subscriptions.sort_by_key(|s| s.name.to_lowercase());

    let total = all.len();
    let tag_options = crate::routes::tag_rows::Suggestions::from_sets(
        all.iter()
            .map(|v| v.tags.iter().map(|(k, v)| (k.as_str(), v.as_str()))),
    )
    .filter_options();
    let matching: Vec<Vault> = all
        .into_iter()
        .filter(|v| query.filter.matches(v))
        .collect();
    let pages = matching.len().div_ceil(PER_PAGE).max(1);
    let page = query.page.unwrap_or(1).clamp(1, pages);
    let shown_from = (page - 1) * PER_PAGE;
    let vaults: Vec<Vault> = matching
        .into_iter()
        .skip(shown_from)
        .take(PER_PAGE)
        .collect();
    let mut audit = super::vault_health::audit_status(&state, &session, &vaults).await;
    let vaults = vaults
        .into_iter()
        .map(|v| {
            let badge = match audit.remove(&v.name) {
                Some(Ok(s)) if s.workspaces > 0 => AuditBadge::On,
                Some(Ok(s)) if s.any > 0 => AuditBadge::Elsewhere,
                Some(Ok(_)) => AuditBadge::Off,
                Some(Err(why)) => AuditBadge::Unknown(why),
                None => AuditBadge::Unknown("Not checked in time".into()),
            };
            (v, badge)
        })
        .collect();

    let page_view = VaultList {
        selected: session.0.selected_vault(),
        prev_url: (page > 1).then(|| page_url(&query.filter, page - 1)),
        next_url: (page < pages).then(|| page_url(&query.filter, page + 1)),
        shell,
        vaults,
        total,
        shown_from,
        filter: query.filter,
        subscriptions,
        page,
        pages,
        tag_options,
        bad_name: asked,
    };
    render(&page_view).into_response()
}

/// A bare vault page such as `/secrets/x` gets the chosen vault in front.
/// Anything else (`/expiry`, an address that already names a vault) is left
/// as it is.
fn with_vault(vault: &str, path: &str) -> String {
    let scoped = ["/secrets", "/certificates", "/keys", "/audit"]
        .iter()
        .any(|base| {
            path.strip_prefix(base)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '?', '.']))
        });
    if scoped {
        vault_path(vault, path)
    } else {
        path.to_owned()
    }
}

#[derive(Deserialize)]
pub(super) struct SelectForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    name: String,
    /// Where to go next. Local paths only; anything else goes to `/`.
    #[serde(default)]
    return_to: String,
}

/// Pick a vault. Only remembered in this session.
pub(super) async fn select(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Form(form): Form<SelectForm>,
) -> Response {
    if !session.0.csrf_matches_any(&form.csrf) {
        crate::audit::refuse(crate::audit::Refusal::Csrf);
        return PageError::new(shell, Problem::stale_form()).into_response();
    }
    let name = form.name.trim();
    if !vaults::is_valid_vault_name(name) {
        let problem = Problem::new(
            axum::http::StatusCode::BAD_REQUEST,
            "That isn't a vault name",
            "Pick a vault from the list.",
        )
        .returning_to("/vaults");
        return PageError::new(shell, problem).into_response();
    }
    // Only a vault the user can actually see. A stale form, a vault deleted
    // since the list was shown or a hand-made post would otherwise leave a
    // name that every page reports as unreachable.
    let all =
        match vaults::list_vaults(&state.azure, &session.0, &state.config.management_url).await {
            Ok(v) => v,
            Err(err) => {
                let problem = Problem::from_azure(&err, Need::ListVaults).returning_to("/vaults");
                return PageError::new(shell, problem).into_response();
            }
        };
    let Some(vault) = all.into_iter().find(|v| v.name.eq_ignore_ascii_case(name)) else {
        let problem = Problem::new(
            axum::http::StatusCode::NOT_FOUND,
            "That vault isn't in your list",
            "Keyring can't find a vault with that name among the ones you can see. It may have been deleted, or you may have lost access. Pick a vault from the list.",
        )
        .with_next(NextStep::Go {
            url: "/vaults".into(),
            label: "Choose a vault",
        });
        return PageError::new(shell, problem).into_response();
    };
    let name = vault.name;
    crate::audit::note_vault(&name);
    // Kept with the name so the audit view doesn't need to look it up.
    session.0.select_vault_with_id(name.clone(), vault.id);
    let next = if form.return_to.is_empty() {
        vault_path(&name, "/secrets")
    } else {
        with_vault(
            &name,
            &crate::auth::return_to::sanitise(Some(&form.return_to)),
        )
    };
    let mut res = Redirect::to(&next).into_response();
    flash::set(
        &state,
        &mut res,
        &Flash::success(format!("Now working in {name}.")),
    );
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_vault_page_gets_the_chosen_vault() {
        for (given, want) in [
            ("/secrets", "/v/kv/secrets"),
            ("/secrets/db", "/v/kv/secrets/db"),
            ("/audit?item=db", "/v/kv/audit?item=db"),
            ("/audit.csv", "/v/kv/audit.csv"),
            ("/certificates/-/new", "/v/kv/certificates/-/new"),
            ("/keys/k", "/v/kv/keys/k"),
            ("/expiry", "/expiry"),
            ("/", "/"),
            ("/secretsx", "/secretsx"),
            ("/v/other/secrets", "/v/other/secrets"),
        ] {
            assert_eq!(with_vault("kv", given), want, "{given}");
        }
    }
}
