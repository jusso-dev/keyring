//! A secret's version history, and rolling back to an older value.
//!
//! Rollback reads the old version's value and saves it as a new version.
//! Nothing is deleted, so history is kept and the rollback can itself be
//! undone.

use askama::Template;
use axum::Form;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Redirect};
use serde::Deserialize;

use crate::AppState;
use crate::auth::CurrentSession;
use crate::azure::secrets::{
    ExpiryState, SecretItem, SetSecret, Timestamp, is_managed, is_valid_version, now_ts,
};
use crate::dates;
use crate::reveal_limit::Limit;
use crate::routes::assets::render;
use crate::routes::error::{Halt, Need, PageError, PageResult, Problem};
use crate::routes::flash::{self, Flash};
use crate::routes::lifecycle::Kind;
use crate::routes::secrets::{
    SecretRow, api, azure_problem, checked_name, current_vault, write_problem,
};
use crate::routes::shell::Shell;
use crate::routes::vault_ctx::{no_such_secret, read_problem, vault_path};

pub(crate) struct VersionRow {
    pub version: String,
    pub short: String,
    pub created: String,
    pub enabled: bool,
    pub expires: String,
    pub expired: bool,
    pub is_current: bool,
    pub content_type: String,
    /// The stricter of its own reveal limit and the current version's, as a
    /// reveal of it would go by.
    pub limit: Limit,
}

impl VersionRow {
    fn from_item(item: &SecretItem, current: Limit, is_current: bool, now: Timestamp) -> Self {
        let a = &item.attributes;
        let version = item.version().to_owned();
        Self {
            short: version.chars().take(8).collect(),
            version,
            created: a.created.map(dates::format_datetime).unwrap_or_default(),
            enabled: a.is_enabled(),
            expires: a.expires.map(dates::format_date).unwrap_or_default(),
            expired: a.expiry_state(now) == ExpiryState::Expired,
            is_current,
            content_type: crate::secret_types::shown(
                item.content_type.as_deref().unwrap_or_default(),
            )
            .into_owned(),
            limit: current.max(crate::reveal_limit::of(item.tags())),
        }
    }
}

#[derive(Template)]
#[template(path = "secrets/versions.html")]
struct VersionsPage {
    shell: Shell,
    vault: String,
    row: SecretRow,
    versions: Vec<VersionRow>,
    review: Option<Review>,
}

#[derive(Deserialize)]
pub(crate) struct VersionsQuery {
    review: Option<String>,
}

/// A link identifies a version, never proof of who wrote it or a lock on it.
/// Keep the ordinary history available even when the link is stale.
struct Review {
    version: String,
    warning: Option<&'static str>,
    ambiguous: bool,
}

impl Review {
    fn check(version: String, items: &[SecretItem]) -> Self {
        let current = &items[0];
        let ambiguous = items.iter().any(|i| i.attributes.created.is_none())
            || items
                .get(1)
                .is_some_and(|v| v.attributes.created == current.attributes.created);
        let warning = if !is_valid_version(&version)
            || !items
                .iter()
                .any(|i| i.version().eq_ignore_ascii_case(&version))
        {
            Some("The linked version is not in this history.")
        } else if ambiguous {
            Some(
                "The newest versions have the same creation time or a date is missing. Keyring cannot tell which came last.",
            )
        } else if !current.version().eq_ignore_ascii_case(&version) {
            Some("A different version is current.")
        } else if is_managed(items) {
            Some("This secret belongs to a certificate. Manage it from the certificate.")
        } else if items.len() > 1 && !items[1..].iter().any(|i| i.attributes.is_enabled()) {
            Some("All earlier versions are disabled.")
        } else {
            None
        };
        Self {
            version,
            warning,
            ambiguous,
        }
    }
}

impl VersionsPage {
    fn can_roll_back(&self) -> bool {
        !self.row.managed && self.review.as_ref().is_none_or(|r| r.warning.is_none())
    }
    fn marked(&self, version: &str) -> bool {
        self.review
            .as_ref()
            .is_some_and(|r| r.version.eq_ignore_ascii_case(version))
    }
}

async fn load_versions(
    state: &AppState,
    session: &CurrentSession,
    shell: Shell,
    vault: &str,
    name: &str,
) -> Result<(String, Shell, String, Vec<SecretItem>), Halt> {
    let (vault, shell) = current_vault(session, shell, vault)?;
    let (name, shell) = checked_name(name, shell)?;
    let (shell, v) = fetch_versions(state, session, shell, &vault, &name).await?;
    Ok((vault, shell, name, v))
}

/// Every version, newest first. An empty list is "not found".
async fn fetch_versions(
    state: &AppState,
    session: &CurrentSession,
    shell: Shell,
    vault: &str,
    name: &str,
) -> Result<(Shell, Vec<SecretItem>), Halt> {
    let path = vault_path(vault, &format!("/secrets/{name}/versions"));
    match api(state, session, vault).versions(name).await {
        Ok(v) if !v.is_empty() => Ok((shell, v)),
        Ok(_) => Err(no_such_secret(shell, &path)),
        Err(err) => Err(azure_problem(shell, &err, Need::ReadSecrets, &path)),
    }
}

pub(crate) async fn list(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
    Query(query): Query<VersionsQuery>,
) -> PageResult {
    let (vault, shell, _, items) = load_versions(&state, &session, shell, &vault, &name).await?;
    let now = now_ts();
    let row = SecretRow::from_item(&items[0], now);
    let review = query.review.map(|version| Review::check(version, &items));
    let current_known = review.as_ref().is_none_or(|r| !r.ambiguous);
    let versions = items
        .iter()
        .enumerate()
        .map(|(i, item)| VersionRow::from_item(item, row.limit, i == 0 && current_known, now))
        .collect();
    Ok(render(&VersionsPage {
        review,
        shell,
        vault,
        row,
        versions,
    })
    .into_response())
}

#[derive(Template)]
#[template(path = "secrets/rollback.html")]
struct RollbackPage {
    shell: Shell,
    vault: String,
    name: String,
    target: VersionRow,
    current: VersionRow,
    /// The current expiry has passed, so the new version won't have one.
    expiry_dropped: bool,
    /// The older version's reveal limit, when it is the stricter: it comes with
    /// the value.
    limit_added: &'static str,
    used_by: crate::routes::used_by::UsedBy,
}

/// The current version's expiry, if it hasn't passed. A new version with
/// an expiry in the past couldn't be read, so a passed one isn't copied.
fn carried_expiry(current: &SecretItem, now: i64) -> Option<i64> {
    current.attributes.expires.filter(|e| *e > now)
}

#[derive(Deserialize)]
pub(crate) struct RollbackQuery {
    #[serde(default)]
    version: String,
    review: Option<String>,
}

/// Check the version the user saw before offering or applying a rollback.
/// A fresh listing must not silently replace that baseline.
fn check_current(
    shell: Shell,
    expected: Option<String>,
    items: &[SecretItem],
    vault: &str,
    name: &str,
) -> Result<Shell, Halt> {
    if let Some(review) = expected.map(|id| Review::check(id, items))
        && let Some(reason) = review.warning
    {
        crate::audit::refuse(crate::audit::Refusal::InvalidRequest);
        return Err(PageError::new(
            shell,
            Problem::new(
                axum::http::StatusCode::CONFLICT,
                if review.ambiguous || items[0].version().eq_ignore_ascii_case(&review.version) {
                    "Check the versions again"
                } else {
                    "This secret changed since you opened it"
                },
                format!("{reason} Nothing was rolled back. Check the history with the owner before making changes."),
            )
            .leading_to(&vault_path(vault, &format!("/secrets/{name}/versions")), "See its versions"),
        )
        .into());
    }
    Ok(shell)
}

/// Find `version` in the list, refusing the current one.
fn pick<'a>(
    items: &'a [SecretItem],
    version: &str,
    shell: Shell,
    vault: &str,
    name: &str,
) -> Result<(Shell, &'a SecretItem), Halt> {
    if !is_valid_version(version) {
        return Err(PageError::new(shell, Problem::not_found()).into());
    }
    match items
        .iter()
        .position(|i| i.version().eq_ignore_ascii_case(version))
    {
        Some(0) => Err(PageError::new(
            shell,
            Problem::new(
                axum::http::StatusCode::BAD_REQUEST,
                "That's already the current version",
                "There's nothing to roll back to. Pick an older version from the list of versions.",
            )
            .leading_to(&vault_path(vault, &format!("/secrets/{name}/versions")), "See its versions"),
        )
        .into()),
        // Key Vault won't hand out a disabled version's value.
        Some(i) if !items[i].attributes.is_enabled() => Err(PageError::new(
            shell,
            Problem::new(
                axum::http::StatusCode::BAD_REQUEST,
                "That version is disabled",
                "Key Vault won't read the value of a disabled version, so Keyring can't copy it. Pick an enabled version.",
            )
            .leading_to(&vault_path(vault, &format!("/secrets/{name}/versions")), "See its versions"),
        )
        .into()),
        Some(i) => Ok((shell, &items[i])),
        None => Err(PageError::new(shell, Problem::not_found()).into()),
    }
}

pub(crate) async fn confirm(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
    Query(q): Query<RollbackQuery>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    let (name, shell) = checked_name(&name, shell)?;
    let shell = rollback_step_up(
        &state,
        &session,
        shell,
        &vault,
        &name,
        &q.version,
        q.review.as_deref(),
    )?;
    let (fetched, used_by) = tokio::join!(
        fetch_versions(&state, &session, shell, &vault, &name),
        crate::routes::used_by::for_item(
            &state,
            &session,
            &vault,
            crate::routes::lifecycle::Kind::Secret,
            &name
        ),
    );
    let (shell, items) = fetched?;
    if is_managed(&items) {
        return Err(crate::routes::secrets::reveal::managed_problem(
            shell, &vault, &name,
        ));
    }
    let shell = check_current(shell, q.review, &items, &vault, &name)?;
    let (shell, target) = pick(&items, &q.version, shell, &vault, &name)?;
    let shell = tags_fit(shell, &rolled_back_tags(&items, target), &vault, &name)?;
    let now = now_ts();
    Ok(render(&RollbackPage {
        used_by,
        target: VersionRow::from_item(target, Limit::Open, false, now),
        current: VersionRow::from_item(&items[0], Limit::Open, true, now),
        limit_added: {
            let old = crate::reveal_limit::of(target.tags());
            if old > crate::reveal_limit::of(items[0].tags()) {
                old.in_words()
            } else {
                ""
            }
        },
        expiry_dropped: items[0].attributes.expires.is_some()
            && carried_expiry(&items[0], now_ts()).is_none(),
        shell,
        vault,
        name,
    })
    .into_response())
}

/// The tags that `target`, rolled back to, would have: the current version's,
/// with the stricter `keyring-reveal` of the two. A rollback is never a way to
/// drop the limit.
fn rolled_back_tags(
    items: &[SecretItem],
    target: &SecretItem,
) -> std::collections::BTreeMap<String, String> {
    let tags = crate::reveal_limit::carry(items[0].tags(), target.tags());
    crate::routes::reveal_limit::carry_current(tags, items)
}

/// Refuse a rollback that would take the secret past Key Vault's tags.
fn tags_fit(
    shell: Shell,
    tags: &std::collections::BTreeMap<String, String>,
    vault: &str,
    name: &str,
) -> Result<Shell, Halt> {
    let max = crate::routes::secrets::form::MAX_TAGS;
    if tags.len() <= max {
        return Ok(shell);
    }
    crate::audit::refuse(crate::audit::Refusal::TagLimit);
    Err(PageError::new(
        shell,
        Problem::new(
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "Too many tags",
            format!(
                "Keeping the reveal limit would take this secret past Key Vault's {max} tags. Remove one tag before rolling back."
            ),
        )
        .leading_to(&vault_path(vault, &format!("/secrets/{name}/edit")), "Edit its tags"),
    )
    .into())
}

/// Step-up before a rollback. Comes back to the rollback's confirmation
/// page for the same version.
fn rollback_step_up(
    state: &AppState,
    session: &CurrentSession,
    shell: Shell,
    vault: &str,
    name: &str,
    version: &str,
    review: Option<&str>,
) -> Result<Shell, Halt> {
    let versions = vault_path(vault, &format!("/secrets/{name}/versions"));
    // Only well-formed IDs go in the return path.
    let confirm = if is_valid_version(version) && review.is_none_or(is_valid_version) {
        let mut path = vault_path(
            vault,
            &format!("/secrets/{name}/rollback?version={version}"),
        );
        if let Some(id) = review {
            path.push_str("&review=");
            path.push_str(id);
        }
        path
    } else {
        versions.clone()
    };
    crate::routes::step_up::require(state, &session.0, shell, &confirm, &versions)
}

#[derive(Deserialize)]
pub(crate) struct RollbackForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    version: String,
    /// The version the page said would be replaced.
    #[serde(default)]
    current: String,
}

pub(crate) async fn rollback(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
    Form(f): Form<RollbackForm>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    let (name, shell) = checked_name(&name, shell)?;
    let shell = crate::routes::vault_ctx::check_csrf(&session, &vault, &f.csrf, shell)?;
    let expected = (!f.current.is_empty()).then_some(f.current);
    let shell = rollback_step_up(
        &state,
        &session,
        shell,
        &vault,
        &name,
        &f.version,
        expected.as_deref(),
    )?;
    let guard = crate::routes::vault_ctx::write_guard(
        &state,
        &session,
        &shell,
        Kind::Secret,
        &vault,
        &name,
    )
    .await?;
    let (shell, items) = fetch_versions(&state, &session, shell, &vault, &name).await?;
    if is_managed(&items) {
        return Err(crate::routes::secrets::reveal::managed_problem(
            shell, &vault, &name,
        ));
    }
    let (shell, target) = pick(&items, &f.version, shell, &vault, &name)?;
    let back = vault_path(&vault, &format!("/secrets/{name}/versions"));
    let shell = check_current(shell, expected, &items, &vault, &name)?;
    let tags = rolled_back_tags(&items, target);
    // Record the restored-from version early so failed or unknown outcomes
    // carry it too.
    crate::audit::note_version(target.version());
    // Before the value is read, for nothing.
    let shell = tags_fit(shell, &tags, &vault, &name)?;
    let secrets = api(&state, &session, &vault);
    let old = match secrets.get_value(&name, Some(target.version())).await {
        Ok(b) => b,
        Err(err) => {
            let asked = Some(target.version());
            return Err(read_problem(shell, &err, Need::ReadSecrets, &back, asked));
        }
    };
    if old.item.managed.unwrap_or(false) {
        drop(old);
        return Err(crate::routes::secrets::reveal::managed_problem(
            shell, &vault, &name,
        ));
    }
    // Note the watched read before the write so a post-write timeout or
    // disconnect during lock release still sends the watched-reads alert
    // (ActivityWatch only fires when the final event outcome is Success).
    crate::notify::activity::note_read(items[0].tags.as_ref());
    // The value isn't shown, so a rollback is allowed whatever the reveal
    // limit, and what was just read may have a stricter one. The new version
    // takes the old value and content type. Enabled, dates and tags come from
    // the current version, so rolling back a value doesn't also turn a disabled
    // secret back on or bring back an old expiry date. The confirm page says so.
    let tags = crate::reveal_limit::carry(&tags, old.item.tags());
    let shell = tags_fit(shell, &tags, &vault, &name)?;
    crate::routes::reveal_limit::note_change(items[0].tags(), &tags);
    let current = &items[0].attributes;
    let body = SetSecret {
        value: old.value,
        content_type: old.item.content_type.clone(),
        attributes: crate::azure::secrets::Attributes {
            enabled: Some(current.is_enabled()),
            expires: carried_expiry(&items[0], now_ts()),
            not_before: current.not_before,
            ..Default::default()
        },
        tags: (items[0].tags.is_some() || !tags.is_empty()).then_some(tags),
    };
    match guard.write(secrets.set(&name, &body)).await {
        Ok(new) => {
            let short: String = target.version().chars().take(8).collect();
            let mut res = Redirect::to(&back).into_response();
            let new_short: String = new.version().chars().take(8).collect();
            flash::set(
                &state,
                &mut res,
                &Flash::success(format!(
                    "Rolled back {name}. Version {new_short} is a copy of {short} and is now current. Nothing was deleted."
                )),
            );
            Ok(res)
        }
        Err(err) => Err(write_problem(
            shell,
            &err,
            Need::ManageSecrets,
            &back,
            &back,
        )),
    }
}
