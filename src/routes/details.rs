//! "Edit details" for a certificate or a key: its description and tags.
//! Secrets have their own, fuller form (`secrets::edit`). Turning the
//! current version on or off is here too, for all three.
//!
//! Read, merge, write. The current version is read as the person, the form
//! is checked against it, and only `tags` is sent back, with
//! `PATCH /certificates/{name}/{version}` or `PATCH /keys/{name}/{version}`
//! on the person's on-behalf-of token. Every attribute, the policy and any
//! tag the form doesn't show are left as they are. If someone changed the
//! version since the form was opened, nothing is saved.
//!
//! The route is `audited(...)`, so the form token, the reason gate and the
//! audit event (`certificate.update`, `key.update`) are handled the same
//! way as every other change. The description is never logged or put in
//! the event.

use std::collections::BTreeMap;

use askama::Template;
use axum::Form;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::AppState;
use crate::auth::CurrentSession;
use crate::azure::AzureError;
use crate::azure::certs::CertsApi;
use crate::azure::keys::KeysApi;
use crate::azure::secrets::{Attributes, UpdateProperties};
use crate::description;
use crate::routes::assets::render;
use crate::routes::error::{Halt, Need, PageError, PageResult, Problem};
use crate::routes::forms::{FieldErrors, ToggleForm};
use crate::routes::lifecycle::{Kind, redirect_with};
use crate::routes::secrets::form::with_fields;
use crate::routes::secrets::reveal::no_store;
use crate::routes::shell::Shell;
use crate::routes::tag_rows::{self, TagField, TagPost};
use crate::routes::unsaved::{Outdated, Unsaved};
use crate::routes::vault_ctx::{
    self, azure_problem, check_csrf, checked_name, vault_path, write_problem,
};

/// What the form posts.
#[derive(Deserialize, Default)]
pub(crate) struct DetailsForm {
    #[serde(default)]
    pub csrf: String,
    #[serde(default)]
    pub description: String,
    /// The `owner` and `notify` tags. Not posted keeps them.
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub notify: Option<String>,
    /// The reveal limit, on certificates only. Not posted keeps it.
    #[serde(default)]
    pub reveal: Option<String>,
    /// A reason and ticket, asked for when the reveal limit is loosened.
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub ticket: String,
    /// The tag rows, without the description, owner and notify.
    #[serde(flatten)]
    pub tag_rows: TagPost,
    /// The version the form was opened on, and its `updated` time.
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub updated: String,
    /// Optional expiry dashboard URL to return to after saving.
    #[serde(default)]
    pub from: String,
}

impl std::fmt::Debug for DetailsForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DetailsForm")
            .field("version", &self.version)
            .field("tag_rows", &self.tag_rows)
            .finish_non_exhaustive()
    }
}

/// The current version, as far as this form is concerned.
pub(crate) struct Current {
    pub version: String,
    pub attributes: Attributes,
    pub tags: BTreeMap<String, String>,
    /// A certificate that was only asked for.
    pub unissued: bool,
}

impl Current {
    fn updated(&self) -> String {
        crate::azure::secrets::edit_stamp(&self.attributes, &self.tags, None)
    }
}

impl DetailsForm {
    /// Was it opened on `current`, as that is now?
    fn is_of(&self, current: &Current) -> bool {
        self.version == current.version && self.updated == current.updated()
    }

    fn owners(&self) -> crate::owner::Posted<'_> {
        crate::owner::Posted {
            owner: self.owner.as_deref(),
            notify: self.notify.as_deref(),
        }
    }
}

/// The tags to write, from the form and the current tags. `Ok(None)` when
/// nothing would change. Tags a row can't show are kept as they are, and
/// so are an owner or notify list left as the form showed them.
pub(crate) fn new_tags(
    form: &DetailsForm,
    current: &BTreeMap<String, String>,
    rules: crate::owner::Rules<'_>,
) -> Result<Option<BTreeMap<String, String>>, FieldErrors> {
    let mut errors = FieldErrors::new();
    let base = tag_rows::check(&form.tag_rows, current, &mut errors);
    let tags = with_fields(
        &base,
        current,
        &form.description,
        form.owners(),
        rules,
        &mut errors,
    );
    let tags =
        crate::reveal_limit::merge_posted(&tags, current, form.reveal.as_deref(), &mut errors);
    if !errors.is_empty() {
        return Err(errors);
    }
    Ok((tags != *current).then_some(tags))
}

#[derive(Template)]
#[template(path = "details.html")]
struct DetailsPage {
    shell: Shell,
    vault: String,
    kind: Kind,
    name: String,
    description: String,
    owners: crate::owner::Fields,
    /// The reveal limit control: certificates only.
    reveal: Option<crate::reveal_limit::Field>,
    tags: TagField,
    version: String,
    updated: String,
    errors: FieldErrors,
    /// Set when somebody else is at the same item.
    unsaved: Option<Unsaved>,
    /// Optional expiry dashboard URL to return to after saving.
    from: Option<String>,
}

impl DetailsPage {
    fn cancel_url(&self) -> String {
        crate::auth::return_to::append_from(
            &self.kind.item_url(&self.vault, &self.name),
            self.from.as_deref(),
        )
    }
}

/// The form, filled from `current`, or from `posted` after an error. A form
/// that was opened on something older comes back as the item is now, unless
/// nothing could be sent (`not_sent`), when it stays as it was.
#[allow(clippy::too_many_arguments)]
fn page(
    shell: Shell,
    vault: String,
    kind: Kind,
    name: String,
    current: &Current,
    posted: Option<&DetailsForm>,
    errors: FieldErrors,
    not_sent: Option<Box<Problem>>,
    suggest: tag_rows::Suggestions,
    from: Option<String>,
) -> Response {
    let fields = |posted: Option<&DetailsForm>| match posted {
        Some(f) => (
            f.description.clone(),
            crate::owner::Fields::posted(f.owners(), &current.tags),
            TagField::posted(&f.tag_rows, &current.tags),
            crate::reveal_limit::Field::posted(f.reveal.as_deref(), &current.tags),
        ),
        None => (
            description::of(&current.tags)
                .unwrap_or_default()
                .to_owned(),
            crate::owner::Fields::of(&current.tags),
            TagField::of(&current.tags),
            crate::reveal_limit::Field::of(&current.tags),
        ),
    };
    let is_old = not_sent.is_none() && posted.is_some_and(|f| !f.is_of(current));
    let (description, owners, tags, reveal) = fields(posted.filter(|_| !is_old));
    let outdated = posted.filter(|_| is_old).map(|f| {
        let had = fields(Some(f));
        let limit = if kind == Kind::Certificate {
            &had.3
        } else {
            &reveal
        };
        Outdated::default()
            .field("Description", &had.0, &description)
            .owners(&had.1, &owners)
            .reveal(limit, &reveal)
            .tags(&f.tag_rows, &tags)
    });
    let reveal = (kind == Kind::Certificate).then_some(reveal);
    let status = if is_old {
        StatusCode::CONFLICT
    } else if let Some(p) = &not_sent {
        p.status
    } else if errors.is_empty() {
        StatusCode::OK
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    // Not sent, it is still of what it was opened on.
    let (version, updated) = match posted.filter(|_| not_sent.is_some()) {
        Some(f) => (f.version.clone(), f.updated.clone()),
        None => (current.version.clone(), current.updated()),
    };
    no_store(
        (
            status,
            render(&DetailsPage {
                shell,
                vault,
                kind,
                name,
                description,
                owners,
                reveal,
                tags: tags.with(suggest),
                version,
                updated,
                errors,
                unsaved: (outdated.map(Unsaved::Outdated)).or(not_sent.map(Unsaved::NotSent)),
                from,
            }),
        )
            .into_response(),
    )
}

/// The page for a button pressed on an older version.
fn changed_problem(shell: Shell, vault: &str, kind: Kind, name: &str) -> Halt {
    PageError::new(
        shell,
        Problem::new(
            StatusCode::CONFLICT,
            match kind {
                Kind::Certificate => "This certificate changed since you opened it",
                Kind::Secret => "This secret changed since you opened it",
                Kind::Key => "This key changed since you opened it",
            },
            format!(
                "Someone saved a change to {name} after you opened the page, so nothing was changed. Look at it as it is now, then try again."
            ),
        )
        .returning_to(&kind.item_url(vault, name)),
    )
    .into()
}

/// One kind of item: how to read its current version and change it.
pub(crate) trait Editable: Send + Sync + 'static {
    const KIND: Kind;
    const READ: Need;
    const WRITE: Need;
    /// The current version, or the page to show instead.
    fn current(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
        shell: Shell,
    ) -> impl Future<Output = Result<(Current, Shell), Halt>> + Send;
    /// `PATCH` the version with `body` and nothing else.
    fn write(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
        version: &str,
        body: &UpdateProperties,
    ) -> impl Future<Output = Result<(), AzureError>> + Send;
}

pub(crate) struct Secrets;
pub(crate) struct Certificates;
pub(crate) struct Keys;

impl Editable for Secrets {
    const KIND: Kind = Kind::Secret;
    const READ: Need = Need::ReadSecrets;
    const WRITE: Need = Need::ManageSecrets;

    async fn current(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
        shell: Shell,
    ) -> Result<(Current, Shell), Halt> {
        // A certificate's backing secret is refused.
        let (shell, item) = super::secrets::edit::fetch(state, session, shell, vault, name).await?;
        Ok((
            Current {
                unissued: false,
                version: item.version().to_owned(),
                attributes: item.attributes,
                tags: item.tags.unwrap_or_default(),
            },
            shell,
        ))
    }

    async fn write(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
        version: &str,
        body: &UpdateProperties,
    ) -> Result<(), AzureError> {
        super::secrets::api(state, session, vault)
            .update(name, version, body)
            .await
            .map(|_| ())
    }
}

impl Editable for Certificates {
    const KIND: Kind = Kind::Certificate;
    const READ: Need = Need::ReadCertificates;
    const WRITE: Need = Need::ManageCertificates;

    async fn current(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
        shell: Shell,
    ) -> Result<(Current, Shell), Halt> {
        match certs_api(state, session, vault).get_cert(name, None).await {
            Ok(b) => Ok((
                Current {
                    unissued: b.unissued(),
                    version: b.version().to_owned(),
                    attributes: b.attributes,
                    tags: b.tags.unwrap_or_default(),
                },
                shell,
            )),
            Err(e) => Err(azure_problem(
                shell,
                &e,
                Self::READ,
                &Self::KIND.item_url(vault, name),
            )),
        }
    }

    async fn write(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
        version: &str,
        body: &UpdateProperties,
    ) -> Result<(), AzureError> {
        certs_api(state, session, vault)
            .update(name, version, body)
            .await
            .map(|_| ())
    }
}

impl Editable for Keys {
    const KIND: Kind = Kind::Key;
    const READ: Need = Need::ReadKeys;
    const WRITE: Need = Need::ManageKeys;

    async fn current(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
        shell: Shell,
    ) -> Result<(Current, Shell), Halt> {
        // A certificate's key is changed through the certificate.
        let (b, shell) = super::keys::unmanaged_key(state, session, vault, name, shell).await?;
        Ok((
            Current {
                unissued: false,
                version: b.version().to_owned(),
                attributes: b.attributes,
                tags: b.tags.unwrap_or_default(),
            },
            shell,
        ))
    }

    async fn write(
        state: &AppState,
        session: &CurrentSession,
        vault: &str,
        name: &str,
        version: &str,
        body: &UpdateProperties,
    ) -> Result<(), AzureError> {
        keys_api(state, session, vault)
            .update(name, version, body)
            .await
            .map(|_| ())
    }
}

fn certs_api<'a>(state: &'a AppState, session: &'a CurrentSession, vault: &str) -> CertsApi<'a> {
    CertsApi {
        azure: &state.azure,
        session: &session.0,
        vault_url: state.config.vault_url(vault),
    }
}

fn keys_api<'a>(state: &'a AppState, session: &'a CurrentSession, vault: &str) -> KeysApi<'a> {
    KeysApi {
        azure: &state.azure,
        session: &session.0,
        vault_url: state.config.vault_url(vault),
    }
}

/// Check the vault and the name from the address.
fn place<E: Editable>(
    session: &CurrentSession,
    shell: Shell,
    vault: &str,
    name: &str,
) -> Result<(String, String, Shell), Halt> {
    let (vault, shell) = vault_ctx::path_vault(session, shell, E::KIND.section(), vault)?;
    let (name, shell) = checked_name(name, shell)?;
    Ok((vault, name, shell))
}

/// Ask before disabling. Reads the item first, so a missing one, or one
/// that belongs to a certificate, gets its own page.
pub(crate) async fn disable_form<E: Editable>(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
    Query(q): Query<crate::routes::forms::FromQuery>,
) -> PageResult {
    let (vault, name, shell) = place::<E>(&session, shell, &vault, &name)?;
    let (current, used_by) = tokio::join!(
        E::current(&state, &session, &vault, &name, shell),
        super::used_by::for_item(&state, &session, &vault, E::KIND, &name),
    );
    let (current, shell) = current?;
    Ok(super::lifecycle::disable_page(
        shell,
        &vault,
        E::KIND,
        &name,
        current.version,
        super::lifecycle::About::of(&current.tags),
        used_by,
        q.expiry(),
    ))
}

/// Enable or disable the current version. Only `enabled` is sent, and Key
/// Vault keeps everything else.
pub(crate) async fn set_enabled<E: Editable>(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
    Form(f): Form<ToggleForm>,
) -> PageResult {
    let (vault, name, shell) = place::<E>(&session, shell, &vault, &name)?;
    let shell = check_csrf(&session, &vault, &f.csrf, shell)?;
    let Some(enable) = f.enable() else {
        return Err(PageError::new(shell, Problem::not_found()).into());
    };
    let guard =
        crate::routes::vault_ctx::write_guard(&state, &session, &shell, E::KIND, &vault, &name)
            .await?;
    let (current, shell) = E::current(&state, &session, &vault, &name, shell).await?;
    // Each version is on or off by itself. A newer one than the page showed
    // isn't the one that was meant.
    if !f.version.is_empty() && f.version != current.version {
        return Err(changed_problem(shell, &vault, E::KIND, &name));
    }
    if enable && current.unissued {
        crate::audit::refuse(crate::audit::Refusal::InvalidRequest);
        let page = E::KIND.item_url(&vault, &name);
        let problem = Problem::new(
            StatusCode::CONFLICT,
            "There's no certificate to enable yet",
            format!(
                "No certificate has been issued for {name}, so there is nothing to turn on. Its page says how its request is going."
            ),
        );
        return Err(PageError::new(shell, problem.leading_to(&page, "See the certificate")).into());
    }
    crate::audit::note_version(&current.version);
    let body = UpdateProperties::enabled(enable);
    let write = E::write(&state, &session, &vault, &name, &current.version, &body);
    let item = E::KIND.item_url(&vault, &name);
    let dest = crate::auth::return_to::expiry_return(Some(&f.from)).unwrap_or_else(|| item.clone());
    match guard.write(write).await {
        Ok(()) => {
            let done = if enable { "Enabled" } else { "Disabled" };
            Ok(redirect_with(&state, &dest, format!("{done} {name}.")))
        }
        Err(e) => Err(write_problem(shell, &e, E::WRITE, &item, &item)),
    }
}

pub(crate) async fn form<E: Editable>(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
    Query(q): Query<crate::routes::forms::FromQuery>,
) -> PageResult {
    let (vault, name, shell) = place::<E>(&session, shell, &vault, &name)?;
    // The tag suggestions load beside the item, within their own limit.
    let (current, suggest) = tokio::join!(
        E::current(&state, &session, &vault, &name, shell),
        tag_rows::for_vault(&state, &session, &vault),
    );
    let (current, shell) = current?;
    Ok(page(
        shell,
        vault,
        E::KIND,
        name,
        &current,
        None,
        FieldErrors::new(),
        None,
        suggest,
        q.expiry(),
    ))
}

pub(crate) async fn save<E: Editable>(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
    Form(f): Form<DetailsForm>,
) -> PageResult {
    let (vault, name, shell) = place::<E>(&session, shell, &vault, &name)?;
    let shell = check_csrf(&session, &vault, &f.csrf, shell)?;
    let from = crate::auth::return_to::expiry_return(Some(&f.from));
    let check = E::KIND.item_url(&vault, &name);
    let claimed = vault_ctx::try_guard(&state, &session, E::KIND, &vault, &name, &check).await;
    let read = E::current(&state, &session, &vault, &name, shell.clone());
    let (guard, not_sent, (current, shell)) = match claimed {
        Ok(guard) => (Some(guard), None, read.await?),
        // Only for the page: the event is about what couldn't be sent.
        Err(problem) => match crate::audit::aside(read).await {
            Ok(read) => (None, Some(problem), read),
            Err(_) => return Err(PageError::new(shell, *problem).into()),
        },
    };
    let Some(guard) = guard.filter(|_| f.is_of(&current)) else {
        let suggest = tag_rows::for_vault(&state, &session, &vault).await;
        return Ok(page(
            shell,
            vault,
            E::KIND,
            name,
            &current,
            Some(&f),
            FieldErrors::new(),
            not_sent,
            suggest,
            from,
        ));
    };
    crate::audit::note_version(&current.version);
    let item = E::KIND.item_url(&vault, &name);
    // Keys have no value, so their form has no limit control; a limit tag
    // set elsewhere is kept as it is.
    let mut f = f;
    if E::KIND != Kind::Certificate {
        f.reveal = None;
    }
    let mut long = FieldErrors::new();
    if E::KIND == Kind::Key {
        tag_rows::check_key_names(&f.tag_rows, &mut long);
    }
    let tags = match new_tags(&f, &current.tags, crate::owner::Rules::of(&state.config)) {
        Ok(t) if long.is_empty() => Ok(t),
        Ok(_) => Err(long),
        Err(mut errors) => {
            errors.extend(long);
            Err(errors)
        }
    };
    let tags = match tags {
        Ok(Some(t)) => t,
        Ok(None) => {
            crate::audit::end(crate::audit::Outcome::Success, crate::audit::NO_CHANGE);
            let dest = from.as_deref().unwrap_or(&item);
            return Ok(redirect_with(
                &state,
                dest,
                format!("No changes to {name}."),
            ));
        }
        Err(errors) => {
            crate::audit::refuse(crate::audit::Refusal::InvalidRequest);
            let suggest = tag_rows::for_vault(&state, &session, &vault).await;
            return Ok(page(
                shell,
                vault,
                E::KIND,
                name,
                &current,
                Some(&f),
                errors,
                None,
                suggest,
                from,
            ));
        }
    };
    // Loosening the reveal limit: step-up and a reason, as for a reveal.
    let form_url = crate::auth::return_to::append_from(
        &vault_path(&vault, &format!("{}/{name}/details", E::KIND.base())),
        from.as_deref(),
    );
    let (shell, errors) = crate::routes::reveal_limit::loosening(
        &state,
        &session,
        shell,
        crate::audit::Action::CertificateUpdate,
        &current.tags,
        &tags,
        &f.reason,
        &f.ticket,
        &form_url,
    )?;
    if !errors.is_empty() {
        let suggest = tag_rows::for_vault(&state, &session, &vault).await;
        return Ok(page(
            shell,
            vault,
            E::KIND,
            name,
            &current,
            Some(&f),
            errors,
            None,
            suggest,
            from,
        ));
    }
    let body = UpdateProperties {
        tags: Some(tags),
        ..UpdateProperties::default()
    };
    let write = E::write(&state, &session, &vault, &name, &current.version, &body);
    let dest = from.as_deref().unwrap_or(&item);
    match guard.write(write).await {
        Ok(()) => Ok(redirect_with(
            &state,
            dest,
            format!("Saved changes to {name}."),
        )),
        Err(e) => Err(write_problem(
            shell,
            &e,
            E::WRITE,
            &vault_path(&vault, &format!("{}/{name}/details", E::KIND.base())),
            &item,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tags(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect()
    }

    const R: crate::owner::Rules<'static> = crate::owner::Rules::OFF;

    fn form(description: &str, rows: &[(&str, &str)]) -> DetailsForm {
        DetailsForm {
            description: description.into(),
            tag_rows: TagPost::rows(rows),
            ..DetailsForm::default()
        }
    }

    #[test]
    fn note_is_merged_with_the_tags() {
        let cur = tags(&[("env", "prod")]);
        let t = new_tags(&form("Web front end", &[("env", "prod")]), &cur, R)
            .unwrap()
            .unwrap();
        assert_eq!(
            t,
            tags(&[("env", "prod"), ("description", "Web front end")])
        );
        // Unchanged: nothing to send.
        assert!(
            new_tags(&form("Web front end", &[("env", "prod")]), &t, R)
                .unwrap()
                .is_none()
        );
        // Empty removes the note and keeps the rest.
        let t2 = new_tags(&form("", &[("env", "prod")]), &t, R)
            .unwrap()
            .unwrap();
        assert_eq!(t2, cur);
    }

    #[test]
    fn tags_a_row_cant_show_are_kept() {
        let cur = tags(&[("a=b", " c "), ("two", "x\ny"), ("description", "old")]);
        // a=b has a row and comes back as it was; the other is kept.
        let t = new_tags(&form("new", &[("a=b", " c ")]), &cur, R)
            .unwrap()
            .unwrap();
        assert_eq!(
            t,
            tags(&[("a=b", " c "), ("two", "x\ny"), ("description", "new")])
        );
    }

    #[test]
    fn problems_are_refused_before_azure() {
        let full: BTreeMap<String, String> =
            (0..15).map(|i| (format!("k{i}"), "v".into())).collect();
        let rows: Vec<(&str, &str)> = full.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let e = new_tags(&form("note", &rows), &full, R).unwrap_err();
        assert!(e.error_for("description").unwrap().contains("15 tags"));
        let e = new_tags(&form("", &[("description", "sneaky")]), &BTreeMap::new(), R).unwrap_err();
        assert!(
            e.error_for("tag-name-1")
                .unwrap()
                .contains("Description field")
        );
        let e = new_tags(&form("a\u{202E}b", &[]), &BTreeMap::new(), R).unwrap_err();
        assert!(e.error_for("description").is_some());
    }

    #[test]
    fn owner_and_notify_are_merged_and_checked() {
        let cur = tags(&[("env", "prod"), ("owner", "Payments Team")]);
        // Untouched odd owner, new notify: the owner is kept as it is.
        let mut f = form("", &[("env", "prod")]);
        f.owner = Some("Payments Team".into());
        f.notify = Some("sam@example.com".into());
        let on = crate::owner::Rules {
            allowed: None,
            require: true,
        };
        let t = new_tags(&f, &cur, on).unwrap().unwrap();
        assert_eq!(t["owner"], "Payments Team");
        assert_eq!(t["notify"], "sam@example.com");
        // A changed owner is checked.
        f.owner = Some("Payments".into());
        let e = new_tags(&f, &cur, R).unwrap_err();
        assert!(e.error_for("owner").is_some());
        // Removing the owner is refused with the policy on.
        f.owner = Some(String::new());
        let e = new_tags(&f, &cur, on).unwrap_err();
        assert_eq!(e.error_for("owner"), Some(crate::owner::OWNER_NEEDED));
        assert!(
            !new_tags(&f, &cur, R)
                .unwrap()
                .unwrap()
                .contains_key("owner")
        );
        // A form from before the fields keeps both.
        let old = form("", &[("env", "prod")]);
        assert!(new_tags(&old, &cur, on).unwrap().is_none());
    }

    #[test]
    fn debug_hides_the_note() {
        let f = form("TOPSECRETNOTE", &[]);
        assert!(!format!("{f:?}").contains("TOPSECRETNOTE"));
    }
}
