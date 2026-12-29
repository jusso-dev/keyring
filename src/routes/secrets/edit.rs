//! Create a secret, set a new value, edit properties, enable and disable.

use std::collections::BTreeMap;

use askama::Template;
use axum::Form;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};

use crate::AppState;
use crate::auth::CurrentSession;
use crate::azure::AzureError;
use crate::azure::secrets::{
    EXPIRING_SOON_DAYS, SecretItem, SecretsApi, UpdateSecret, is_managed, now_ts,
};
use crate::dates;
use crate::routes::assets::render;
use crate::routes::error::{Halt, Need, PageError, PageResult, Problem};
use crate::routes::flash::{self, Flash};
use crate::routes::forms::FieldErrors;
use crate::routes::lifecycle::{Kind, NotFree};
use crate::routes::reason::ReasonAsked;
use crate::routes::secrets::form::{self, SecretForm};
use crate::routes::secrets::reveal::no_store;
use crate::routes::secrets::{api, azure_problem, checked_name, current_vault, write_problem};
use crate::routes::shell::Shell;
use crate::routes::tag_rows::{self, Suggestions, TagField};
use crate::routes::unsaved::{Outdated, Unsaved};
use crate::routes::used_by::{self, UsedBy};
use crate::routes::vault_ctx::{check_csrf, no_such_secret, vault_path};
use crate::secret_types::{ContentKind, Field, SecretType, classify};

/// Which form is being shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Create,
    NewValue,
    Properties,
}

/// Values to put back in the form. Never includes the secret value.
#[derive(Default)]
pub(crate) struct FormView {
    pub name: String,
    pub content_type: String,
    pub expires: String,
    /// When it expires now, for the time of day that the field can't show.
    pub expires_at: Option<i64>,
    pub not_before: String,
    /// The tag rows, the tags a row can't show, and the suggestions.
    pub tags: TagField,
    /// The note in the `description` tag, as typed or as it is.
    pub description: String,
    /// The `owner` and `notify` tags, as typed or as they are.
    pub owners: crate::owner::Fields,
    /// The reveal limit control (`keyring-reveal`).
    pub reveal: crate::reveal_limit::Field,
    pub enabled: bool,
    /// The version the edit form was opened on, and its `updated` time.
    pub version: String,
    pub updated: String,
    /// A typed secret: one input per field in place of the value box.
    /// Field values are never put back into the form.
    pub secret_type: Option<SecretType>,
    /// The reason and ticket as typed, after the reason gate refused them.
    /// Empty otherwise: they are never filled in from an earlier post.
    pub reason: String,
    pub ticket: String,
    /// Optional expiry dashboard URL to return to after saving.
    pub from: Option<String>,
}

impl FormView {
    fn with_from(mut self, from: Option<String>) -> Self {
        self.from = from;
        self
    }

    fn asked(mut self, asked: &ReasonAsked) -> Self {
        self.reason.clone_from(&asked.reason);
        self.ticket.clone_from(&asked.ticket);
        self
    }

    /// The form as posted. `current` is the item's tags, for the ones a
    /// row can't show.
    fn from_form(f: &SecretForm, current: &BTreeMap<String, String>) -> Self {
        Self {
            name: f.name.trim().to_owned(),
            content_type: f.content_type.clone(),
            expires: f.expires.clone(),
            expires_at: None,
            not_before: f.not_before.clone(),
            tags: TagField::posted(&f.tag_rows, current),
            description: f.description.clone(),
            owners: crate::owner::Fields::posted(f.owners(), current),
            reveal: crate::reveal_limit::Field::posted(f.reveal.as_deref(), current),
            enabled: f.enabled.is_some(),
            version: f.version.clone(),
            updated: f.updated.clone(),
            secret_type: f.chosen_type().ok().flatten(),
            reason: String::new(),
            ticket: String::new(),
            from: crate::auth::return_to::expiry_return(Some(&f.from)),
        }
    }

    /// The type and the exact expiry the secret already has, for "Set a new
    /// value" and "Edit details", whatever the form posted.
    fn typed_as(mut self, item: &SecretItem) -> Self {
        self.expires_at = item.attributes.expires;
        self.secret_type = match classify(item.content_type.as_deref()) {
            ContentKind::Typed(t) => Some(t),
            _ => None,
        };
        if self.secret_type.is_some() {
            self.content_type = item.content_type.clone().unwrap_or_default();
        }
        self
    }

    fn from_item(item: &SecretItem) -> Self {
        let a = &item.attributes;
        Self {
            name: item.name().to_owned(),
            content_type: item.content_type.clone().unwrap_or_default(),
            expires: a.expires.map(dates::iso_date).unwrap_or_default(),
            expires_at: a.expires,
            not_before: a.not_before.map(dates::iso_date).unwrap_or_default(),
            tags: TagField::of(item.tags()),
            description: crate::description::of(item.tags())
                .unwrap_or_default()
                .to_owned(),
            owners: crate::owner::Fields::of(item.tags()),
            reveal: crate::reveal_limit::Field::of(item.tags()),
            enabled: a.is_enabled(),
            version: item.version().to_owned(),
            updated: updated_stamp(item),
            secret_type: None,
            reason: String::new(),
            ticket: String::new(),
            from: None,
        }
        .typed_as(item)
    }

    /// An expiry that has passed is the old value's. Filled in, it would be
    /// refused, or on its own day end the new value that night.
    fn for_a_new_value(mut self) -> Self {
        if self.expires_at.is_some_and(|at| at <= now_ts()) {
            self.expires.clear();
        }
        self
    }

    fn suggesting(mut self, s: Suggestions) -> Self {
        self.tags.suggest = s;
        self
    }
}

fn updated_stamp(item: &SecretItem) -> String {
    crate::azure::secrets::edit_stamp(&item.attributes, item.tags(), item.content_type.as_deref())
}

fn expires_soon(at: i64) -> bool {
    dates::within_days(at, now_ts(), EXPIRING_SOON_DAYS)
}

#[derive(Template)]
#[template(path = "secrets/form.html")]
struct FormPage {
    shell: Shell,
    vault: String,
    mode: Mode,
    form: FormView,
    errors: FieldErrors,
    /// Set when a create clashed with a soft-deleted secret of the same name.
    deleted_clash: Option<String>,
    /// Who read the secret lately, on Set a new value.
    used_by: Option<UsedBy>,
    /// Set when somebody else is at the same secret.
    unsaved: Option<Unsaved>,
}

impl FormPage {
    /// Shown a second time, with nothing in the fields that hold the value.
    fn is_again(&self) -> bool {
        !self.errors.is_empty() || self.deleted_clash.is_some() || self.unsaved.is_some()
    }

    fn is_create(&self) -> bool {
        self.mode == Mode::Create
    }

    fn has_value_field(&self) -> bool {
        self.mode != Mode::Properties
    }

    /// What the date field can't show of the expiry there is: that a new value
    /// doesn't take over one that has passed, that it does take one that is
    /// near, or the time that is kept when its day is left alone, if that
    /// isn't the end of it, as of one picked here.
    fn expires_note(&self) -> Option<String> {
        let at = self.form.expires_at?;
        let time = dates::format_datetime(at);
        if self.has_value_field() && at <= now_ts() {
            return Some(format!(
                "The value it has now expired on {time}. Pick a date for the new one, or leave this empty for none."
            ));
        }
        // Filled in, and easy to save without a look.
        if self.mode == Mode::NewValue
            && expires_soon(at)
            && self.form.expires == dates::iso_date(at)
        {
            return Some(format!(
                "The value it has now expires on {time}. The new one gets the same date unless you change it."
            ));
        }
        (at.rem_euclid(86_400) != 86_399)
            .then(|| format!("Left on the same day, it keeps the time that it has: {time}."))
    }

    fn expires_help(&self) -> &'static str {
        match self.expires_note() {
            Some(_) => "dates-help expires-kept",
            None => "dates-help",
        }
    }

    /// The typed secret's fields, when the form shows them.
    fn typed_fields(&self) -> &'static [Field] {
        match self.form.secret_type {
            Some(t) if self.has_value_field() => t.fields(),
            _ => &[],
        }
    }

    fn type_label(&self) -> &'static str {
        self.form.secret_type.map_or("Password", SecretType::label)
    }

    /// Is `field` checked against `KEYRING_PASSWORD_POLICY` on this form?
    /// `value` for a Password, Login's `password`, while a policy is on.
    fn has_policy(&self, field: &str) -> bool {
        let checked = match self.form.secret_type {
            None => field == "value",
            Some(t) => t.policy_field() == Some(field),
        };
        checked && self.has_value_field() && self.shell.password_policy.is_on()
    }

    /// What the policy asks for, said before the person types.
    fn policy_help(&self) -> String {
        format!(
            "Keyring's password policy: {}. Checked when you save. The Azure CLI and portal don't apply it.",
            self.shell.password_policy.describe()
        )
    }

    /// The plain Value box's policy line: every plain value counts as a
    /// password, so a key or connection string is checked too.
    fn value_policy_help(&self) -> String {
        format!(
            "{} Every plain value is checked as a password, so for a key, PEM block or connection string choose its type (SSH private key, API key, Database) or use the Azure CLI.",
            self.policy_help()
        )
    }

    /// The help a typed field's `aria-describedby` names, if any.
    fn field_help_ids(&self, f: &Field) -> String {
        let mut ids = Vec::new();
        if !f.help.is_empty() {
            ids.push(format!("{}-help", f.name));
        }
        if self.has_policy(f.name) {
            ids.push(format!("{}-policy", f.name));
        }
        ids.join(" ")
    }

    /// `minlength` for a field with a policy, as a hint only: the server
    /// check is the real one.
    fn policy_min(&self) -> usize {
        self.shell.password_policy.min.unwrap_or(0)
    }

    /// The create form's type picker: each type, its link, and whether it
    /// is the one shown.
    fn type_choices(&self) -> Vec<(&'static str, String, bool)> {
        let base = vault_path(&self.vault, "/secrets/-/new");
        let name_q = if self.form.name.is_empty() {
            String::new()
        } else {
            format!("name={}", crate::auth::return_to::encode(&self.form.name))
        };
        let plain_url = if name_q.is_empty() {
            base.clone()
        } else {
            format!("{base}?{name_q}")
        };
        std::iter::once(("Password", plain_url, self.form.secret_type.is_none()))
            .chain(SecretType::ALL.into_iter().map(|t| {
                let url = if name_q.is_empty() {
                    format!("{base}?type={}", t.slug())
                } else {
                    format!("{base}?type={}&{name_q}", t.slug())
                };
                (t.label(), url, self.form.secret_type == Some(t))
            }))
            .collect()
    }

    /// What a typed secret's content type is, or will be.
    fn typed_content_type(&self) -> String {
        match self.form.secret_type {
            Some(_) if !self.form.content_type.is_empty() => self.form.content_type.clone(),
            Some(t) => t.content_type(),
            None => String::new(),
        }
    }

    fn secret_type_slug(&self) -> &'static str {
        self.form.secret_type.map_or("", SecretType::slug)
    }

    fn action(&self) -> String {
        match self.mode {
            Mode::Create => vault_path(&self.vault, "/secrets/-/new"),
            Mode::NewValue => {
                vault_path(&self.vault, &format!("/secrets/{}/value", self.form.name))
            }
            Mode::Properties => {
                vault_path(&self.vault, &format!("/secrets/{}/edit", self.form.name))
            }
        }
    }

    fn heading(&self) -> String {
        match self.mode {
            Mode::Create => "Create a secret".into(),
            Mode::NewValue => format!("New value for {}", self.form.name),
            Mode::Properties => format!("Edit {}", self.form.name),
        }
    }

    fn cancel_url(&self) -> String {
        match self.mode {
            Mode::Create => vault_path(&self.vault, "/secrets"),
            _ => crate::auth::return_to::append_from(
                &vault_path(&self.vault, &format!("/secrets/{}", self.form.name)),
                self.form.from.as_deref(),
            ),
        }
    }
}

fn form_page(
    shell: Shell,
    vault: String,
    mode: Mode,
    form: FormView,
    errors: FieldErrors,
    deleted_clash: Option<String>,
) -> Response {
    form_page_with(shell, vault, mode, form, errors, deleted_clash, None)
}

fn form_page_with(
    shell: Shell,
    vault: String,
    mode: Mode,
    form: FormView,
    errors: FieldErrors,
    deleted_clash: Option<String>,
    used_by: Option<UsedBy>,
) -> Response {
    let status = if errors.is_empty() && deleted_clash.is_none() {
        StatusCode::OK
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    // Forms can hold a value on the way back in, so never cache them.
    no_store(
        (
            status,
            render(&FormPage {
                shell,
                vault,
                mode,
                form,
                errors,
                deleted_clash,
                used_by,
                unsaved: None,
            }),
        )
            .into_response(),
    )
}

fn saved(state: &AppState, to: &str, message: String) -> Response {
    let mut res = Redirect::to(to).into_response();
    flash::set(state, &mut res, &Flash::success(message));
    res
}

#[derive(serde::Deserialize)]
pub(crate) struct NewQuery {
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    name: String,
}

pub(crate) async fn new_form(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
    Query(q): Query<NewQuery>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    let prefill_name = q.name.trim();
    let name = if !prefill_name.is_empty()
        && crate::routes::vault_ctx::is_valid_object_name(prefill_name)
    {
        prefill_name.to_owned()
    } else {
        String::new()
    };
    // An unknown type shows the plain form.
    let view = FormView {
        name,
        enabled: true,
        secret_type: SecretType::from_slug(&q.kind),
        ..FormView::default()
    }
    .suggesting(tag_rows::for_vault(&state, &session, &vault).await);
    Ok(form_page(
        shell,
        vault,
        Mode::Create,
        view,
        FieldErrors::new(),
        None,
    ))
}

/// The create form again, for [`ReasonAsked`].
/// Nothing here can write.
pub(crate) async fn create_again(
    state: &AppState,
    session: &CurrentSession,
    shell: Shell,
    vault: &str,
    f: &SecretForm,
    asked: ReasonAsked,
) -> PageResult {
    let view = FormView::from_form(f, &BTreeMap::new()).asked(&asked);
    // Whatever else is wrong is said at the same time.
    let mut errors = form::for_create(
        f,
        now_ts(),
        &state.config.password_policy,
        crate::owner::Rules::of(&state.config),
    )
    .err()
    .unwrap_or_default();
    let name = f.name.trim();
    if errors.error_for("name").is_none()
        && let Ok(v) = api(state, session, vault).versions(name).await
        && !v.is_empty()
    {
        errors.push("name", taken(name, &v));
    }
    errors.extend(asked.errors);
    let suggest = tag_rows::for_vault(state, session, vault).await;
    Ok(form_page(
        shell,
        vault.to_owned(),
        Mode::Create,
        view.suggesting(suggest),
        errors,
        None,
    ))
}

/// The "Set a new value" form again, as [`create_again`].
pub(crate) async fn value_again(
    state: &AppState,
    session: &CurrentSession,
    shell: Shell,
    vault: &str,
    name: &str,
    mut f: SecretForm,
    asked: ReasonAsked,
) -> PageResult {
    let (shell, item) = fetch_for_value(state, session, shell, vault, name).await?;
    // A form that can't be saved isn't worth typing a value into again.
    if is_reviewed(&f) && !is_current(&f, &item) {
        let vault = vault.to_owned();
        return Ok(out_of_date(state, session, shell, vault, Mode::NewValue, &f, &item).await);
    }
    name.clone_into(&mut f.name);
    let mut errors = form::for_new_value(
        &f,
        &item,
        now_ts(),
        &state.config.password_policy,
        crate::owner::Rules::of(&state.config),
    )
    .err()
    .unwrap_or_default();
    errors.extend(asked.errors.clone());
    let suggest = tag_rows::for_vault(state, session, vault).await;
    Ok(form_page(
        shell,
        vault.to_owned(),
        Mode::NewValue,
        FormView::from_form(&f, item.tags())
            .typed_as(&item)
            .asked(&asked)
            .suggesting(suggest),
        errors,
        None,
    ))
}

/// What's wrong with a new secret's name that `versions` have already.
fn taken(name: &str, versions: &[SecretItem]) -> String {
    if is_managed(versions) {
        return format!(
            "The certificate {name} keeps its private key in a secret with this name. Pick another name."
        );
    }
    format!(
        "There's already a secret called {name}. Pick another name, or open it and set a new value."
    )
}

/// Does the form say which version it was opened on? Older ones don't.
fn is_reviewed(f: &SecretForm) -> bool {
    !f.version.is_empty() || !f.updated.is_empty()
}

/// Is that still the current one, as it was?
fn is_current(f: &SecretForm, item: &SecretItem) -> bool {
    f.version == item.version() && f.updated == updated_stamp(item)
}

/// Is there a soft-deleted secret with this name?
async fn is_soft_deleted(api: &SecretsApi<'_>, name: &str) -> bool {
    api.soft_delete().get(name).await.is_ok()
}

pub(crate) async fn create(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
    Form(f): Form<SecretForm>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    let shell = check_csrf(&session, &vault, &f.csrf, shell)?;
    let (name, body) = match form::for_create(
        &f,
        now_ts(),
        &state.config.password_policy,
        crate::owner::Rules::of(&state.config),
    ) {
        Ok(ok) => {
            crate::audit::note_item(&ok.0);
            ok
        }
        Err(errors) => {
            let suggest = tag_rows::for_vault(&state, &session, &vault).await;
            return Ok(form_page(
                shell,
                vault,
                Mode::Create,
                FormView::from_form(&f, &BTreeMap::new()).suggesting(suggest),
                errors,
                None,
            ));
        }
    };
    let guard = crate::routes::vault_ctx::write_guard(
        &state,
        &session,
        &shell,
        Kind::Secret,
        &vault,
        &name,
    )
    .await?;
    let api = api(&state, &session, &vault);

    // Setting a value on an existing name would silently add a version.
    // Check first so "Add" never overwrites. A name is taken when it has at
    // least one version. Key Vault answers an unknown name with an empty
    // list, and Keyring also takes a 404 to mean the name is free.
    match api.versions(&name).await {
        Ok(v) if v.is_empty() => {}
        Ok(v) => {
            let errors = FieldErrors::one("name", taken(&name, &v));
            let suggest = tag_rows::for_vault(&state, &session, &vault).await;
            return Ok(form_page(
                shell,
                vault,
                Mode::Create,
                FormView::from_form(&f, &BTreeMap::new()).suggesting(suggest),
                errors,
                None,
            ));
        }
        Err(AzureError::Status { status: 404, .. }) => {}
        Err(err) => {
            return Err(azure_problem(
                shell,
                &err,
                Need::ManageSecrets,
                &vault_path(&vault, "/secrets/-/new"),
            ));
        }
    }

    let none = BTreeMap::new();
    crate::routes::reveal_limit::note_change(&none, body.tags.as_ref().unwrap_or(&none));
    let edge_ws = form::value_has_edge_whitespace(body.content_type.as_deref(), &body.value);
    match guard.write(api.set(&name, &body)).await {
        Ok(new) => {
            crate::audit::note_version(new.version());
            let mut msg = format!("Created {name}.");
            if edge_ws {
                msg.push_str(" Note: this value starts or ends with a space or line break.");
            }
            let dest = crate::auth::return_to::expiry_return(Some(&f.from))
                .unwrap_or_else(|| vault_path(&vault, &format!("/secrets/{name}")));
            Ok(saved(&state, &dest, msg))
        }
        // Not a new secret, and not an error page either: that would lose
        // what was typed.
        Err(e @ AzureError::Status { status: 409, .. }) => {
            let mut why = NotFree::of(&e);
            if why == NotFree::Busy && crate::audit::aside(is_soft_deleted(&api, &name)).await {
                why = NotFree::Deleted;
            }
            let (errors, clash) = match why {
                NotFree::Deleted => (FieldErrors::new(), Some(name)),
                _ => (
                    FieldErrors::one("name", why.says(Kind::Secret, &name)),
                    None,
                ),
            };
            let suggest = tag_rows::for_vault(&state, &session, &vault).await;
            Ok(form_page(
                shell,
                vault,
                Mode::Create,
                FormView::from_form(&f, &BTreeMap::new()).suggesting(suggest),
                errors,
                clash,
            ))
        }
        Err(err) => Err(write_problem(
            shell,
            &err,
            Need::ManageSecrets,
            &vault_path(&vault, "/secrets/-/new"),
            &vault_path(&vault, &format!("/secrets/{name}")),
        )),
    }
}

/// The current version's properties, refusing a certificate's backing
/// secret. `vault` and `name` are already checked.
pub(crate) async fn fetch(
    state: &AppState,
    session: &CurrentSession,
    shell: Shell,
    vault: &str,
    name: &str,
) -> Result<(Shell, SecretItem), Halt> {
    match api(state, session, vault).properties(name).await {
        // Key Vault refuses changes to a certificate's backing secret;
        // say why instead of showing a confusing 403.
        Ok(item) if item.managed.unwrap_or(false) => Err(
            crate::routes::secrets::reveal::managed_problem(shell, vault, name),
        ),
        Ok(item) => Ok((shell, item)),
        Err(err) => Err(azure_problem(
            shell,
            &err,
            Need::ReadSecrets,
            &vault_path(vault, &format!("/secrets/{name}")),
        )),
    }
}

/// Latest metadata for a new version. Resolve the strictest reveal limit
/// across all heads tied at Key Vault's one-second timestamp precision.
async fn fetch_for_value(
    state: &AppState,
    session: &CurrentSession,
    shell: Shell,
    vault: &str,
    name: &str,
) -> Result<(Shell, SecretItem), Halt> {
    let path = vault_path(vault, &format!("/secrets/{name}"));
    let versions = api(state, session, vault)
        .versions(name)
        .await
        .map_err(|err| azure_problem(shell.clone(), &err, Need::ManageSecrets, &path))?;
    let Some(mut item) = versions.first().cloned() else {
        return Err(no_such_secret(shell, &path));
    };
    if is_managed(&versions) {
        return Err(crate::routes::secrets::reveal::managed_problem(
            shell, vault, name,
        ));
    }
    item.tags = Some(crate::routes::reveal_limit::carry_current(
        item.tags().clone(),
        &versions,
    ));
    Ok((shell, item))
}

pub(crate) async fn value_form(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
    Query(q): Query<crate::routes::forms::FromQuery>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    let (name, shell) = checked_name(&name, shell)?;
    // Who used it loads beside the secret, within its own time limit.
    // So do the tag suggestions.
    let (fetched, used_by, suggest) = tokio::join!(
        fetch_for_value(&state, &session, shell, &vault, &name),
        used_by::for_item(&state, &session, &vault, Kind::Secret, &name),
        tag_rows::for_vault(&state, &session, &vault),
    );
    let (shell, item) = fetched?;
    Ok(form_page_with(
        shell,
        vault,
        Mode::NewValue,
        FormView::from_item(&item)
            .for_a_new_value()
            .with_from(q.expiry())
            .suggesting(suggest),
        FieldErrors::new(),
        None,
        Some(used_by),
    ))
}

pub(crate) async fn set_value(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
    Form(mut f): Form<SecretForm>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    let (name, shell) = checked_name(&name, shell)?;
    let shell = check_csrf(&session, &vault, &f.csrf, shell)?;
    // Refuse a certificate's backing secret, and refuse if we can't tell.
    let page = vault_path(&vault, &format!("/secrets/{name}"));
    let claimed =
        crate::routes::vault_ctx::try_guard(&state, &session, Kind::Secret, &vault, &name, &page);
    let guard = match claimed.await {
        Ok(g) => g,
        Err(p) => {
            return not_sent(&state, &session, shell, vault, Mode::NewValue, &f, &name, p).await;
        }
    };
    let (shell, item) = fetch_for_value(&state, &session, shell, &vault, &name).await?;
    let reviewed = is_reviewed(&f);
    if reviewed && !is_current(&f, &item) {
        return Ok(out_of_date(&state, &session, shell, vault, Mode::NewValue, &f, &item).await);
    }
    f.name = name.clone();
    let body = match form::for_new_value(
        &f,
        &item,
        now_ts(),
        &state.config.password_policy,
        crate::owner::Rules::of(&state.config),
    ) {
        Ok(b) => b,
        Err(errors) => {
            let suggest = tag_rows::for_vault(&state, &session, &vault).await;
            return Ok(form_page(
                shell,
                vault,
                Mode::NewValue,
                FormView::from_form(&f, item.tags())
                    .typed_as(&item)
                    .suggesting(suggest),
                errors,
                None,
            ));
        }
    };
    let form_url = crate::auth::return_to::append_from(
        &vault_path(&vault, &format!("/secrets/{name}/value")),
        Some(&f.from),
    );
    let empty = BTreeMap::new();
    // Older forms carry no edit token. They may save a value while
    // preserving or strengthening the current policy.
    if !reviewed
        && crate::reveal_limit::of(body.tags.as_ref().unwrap_or(&empty))
            < crate::reveal_limit::of(item.tags())
    {
        return Ok(out_of_date(&state, &session, shell, vault, Mode::NewValue, &f, &item).await);
    }
    let (shell, errors) = crate::routes::reveal_limit::loosening(
        &state,
        &session,
        shell,
        crate::audit::Action::SecretSet,
        item.tags(),
        body.tags.as_ref().unwrap_or(&empty),
        &f.reason,
        &f.ticket,
        &form_url,
    )?;
    if !errors.is_empty() {
        let suggest = tag_rows::for_vault(&state, &session, &vault).await;
        return Ok(form_page(
            shell,
            vault,
            Mode::NewValue,
            FormView::from_form(&f, item.tags())
                .typed_as(&item)
                .suggesting(suggest),
            errors,
            None,
        ));
    }
    let edge_ws = form::value_has_edge_whitespace(body.content_type.as_deref(), &body.value);
    let soon = body.attributes.expires.filter(|at| expires_soon(*at));
    match guard
        .write(api(&state, &session, &vault).set(&name, &body))
        .await
    {
        Ok(new) => {
            crate::audit::note_version(new.version());
            let mut msg =
                format!("Saved a new version of {name}. The old value is still in its versions.");
            if let Some(at) = soon {
                let (off, day) = (dates::relative_days(at, now_ts()), dates::format_date(at));
                msg.push_str(&format!(" It expires {off}, on {day}."));
            }
            if edge_ws {
                msg.push_str(" Note: this value starts or ends with a space or line break.");
            }
            let dest = crate::auth::return_to::expiry_return(Some(&f.from))
                .unwrap_or_else(|| vault_path(&vault, &format!("/secrets/{name}")));
            Ok(saved(&state, &dest, msg))
        }
        Err(err) => Err(write_problem(
            shell,
            &err,
            Need::ManageSecrets,
            &vault_path(&vault, &format!("/secrets/{name}/value")),
            &vault_path(&vault, &format!("/secrets/{name}/versions")),
        )),
    }
}

pub(crate) async fn edit_form(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
    Query(q): Query<crate::routes::forms::FromQuery>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    let (name, shell) = checked_name(&name, shell)?;
    // The tag suggestions load beside the secret, within their own limit.
    let (fetched, suggest) = tokio::join!(
        fetch(&state, &session, shell, &vault, &name),
        tag_rows::for_vault(&state, &session, &vault),
    );
    let (shell, item) = fetched?;
    Ok(form_page(
        shell,
        vault,
        Mode::Properties,
        FormView::from_item(&item)
            .with_from(q.expiry())
            .suggesting(suggest),
        FieldErrors::new(),
        None,
    ))
}

pub(crate) async fn update(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
    Form(mut f): Form<SecretForm>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    let (name, shell) = checked_name(&name, shell)?;
    let shell = check_csrf(&session, &vault, &f.csrf, shell)?;
    let page = vault_path(&vault, &format!("/secrets/{name}"));
    let claimed =
        crate::routes::vault_ctx::try_guard(&state, &session, Kind::Secret, &vault, &name, &page);
    let guard = match claimed.await {
        Ok(g) => g,
        Err(p) => {
            return not_sent(
                &state,
                &session,
                shell,
                vault,
                Mode::Properties,
                &f,
                &name,
                p,
            )
            .await;
        }
    };
    let (shell, item) = fetch(&state, &session, shell, &vault, &name).await?;
    crate::audit::note_version(item.version());
    // The whole form is written back, so refuse if someone else saved a
    // new version or changed this one since the form was opened.
    if !is_current(&f, &item) {
        return Ok(out_of_date(&state, &session, shell, vault, Mode::Properties, &f, &item).await);
    }
    f.name = item.name().to_owned();
    f.value = None;
    let body = match form::for_update(&f, &item, now_ts(), crate::owner::Rules::of(&state.config)) {
        Ok(b) => b,
        Err(errors) => {
            let suggest = tag_rows::for_vault(&state, &session, &vault).await;
            return Ok(form_page(
                shell,
                vault,
                Mode::Properties,
                FormView::from_form(&f, item.tags())
                    .typed_as(&item)
                    .suggesting(suggest),
                errors,
                None,
            ));
        }
    };
    let form_url = crate::auth::return_to::append_from(
        &vault_path(&vault, &format!("/secrets/{}/edit", item.name())),
        Some(&f.from),
    );
    let (shell, errors) = crate::routes::reveal_limit::loosening(
        &state,
        &session,
        shell,
        crate::audit::Action::SecretUpdate,
        item.tags(),
        body.tags.as_ref().unwrap_or(item.tags()),
        &f.reason,
        &f.ticket,
        &form_url,
    )?;
    if !errors.is_empty() {
        let suggest = tag_rows::for_vault(&state, &session, &vault).await;
        return Ok(form_page(
            shell,
            vault,
            Mode::Properties,
            FormView::from_form(&f, item.tags())
                .typed_as(&item)
                .suggesting(suggest),
            errors,
            None,
        ));
    }
    update_current(guard, &state, &session, shell, &vault, &item, &body).await?;
    let name = item.name();
    let dest = crate::auth::return_to::expiry_return(Some(&f.from))
        .unwrap_or_else(|| vault_path(&vault, &format!("/secrets/{name}")));
    Ok(saved(&state, &dest, format!("Saved changes to {name}.")))
}

/// The form again when the secret isn't as it was when `f` was opened: with
/// what it is now, and what `f` had instead.
async fn out_of_date(
    state: &AppState,
    session: &CurrentSession,
    shell: Shell,
    vault: String,
    mode: Mode,
    f: &SecretForm,
    item: &SecretItem,
) -> Response {
    let from = crate::auth::return_to::expiry_return(Some(&f.from));
    let now = match mode {
        Mode::NewValue => FormView::from_item(item).for_a_new_value().with_from(from),
        _ => FormView::from_item(item).with_from(from),
    };
    let had = FormView::from_form(f, item.tags()).typed_as(item);
    let on = |enabled: bool| if enabled { "Yes" } else { "No" };
    let outdated = Outdated::default()
        .field("Active from", &had.not_before, &now.not_before)
        .field("Expires", &had.expires, &now.expires)
        .field("Description", &had.description, &now.description)
        .owners(&had.owners, &now.owners)
        .reveal(&had.reveal, &now.reveal)
        .tags(&f.tag_rows, &now.tags)
        .field("Content type", &had.content_type, &now.content_type)
        .field("Enabled", on(had.enabled), on(now.enabled));
    let suggest = tag_rows::for_vault(state, session, &vault).await;
    let page = FormPage {
        shell,
        vault,
        mode,
        form: now.suggesting(suggest),
        errors: FieldErrors::new(),
        deleted_clash: None,
        used_by: None,
        unsaved: Some(Unsaved::Outdated(outdated)),
    };
    no_store((StatusCode::CONFLICT, render(&page)).into_response())
}

/// The form as `f` was sent, when nothing could be: another change to the
/// secret is still going through, say.
#[allow(clippy::too_many_arguments)]
async fn not_sent(
    state: &AppState,
    session: &CurrentSession,
    shell: Shell,
    vault: String,
    mode: Mode,
    f: &SecretForm,
    name: &str,
    problem: Box<Problem>,
) -> PageResult {
    // Only for the page: the event is about what couldn't be sent.
    let read = crate::audit::aside(async {
        match mode {
            Mode::NewValue => fetch_for_value(state, session, shell.clone(), &vault, name).await,
            _ => fetch(state, session, shell.clone(), &vault, name).await,
        }
    });
    let Ok((shell, item)) = read.await else {
        return Err(PageError::new(shell, *problem).into());
    };
    let suggest = tag_rows::for_vault(state, session, &vault).await;
    let mut form = FormView::from_form(f, item.tags()).typed_as(&item);
    name.clone_into(&mut form.name);
    let status = problem.status;
    let page = FormPage {
        shell,
        vault,
        mode,
        form: form.suggesting(suggest),
        errors: FieldErrors::new(),
        deleted_clash: None,
        used_by: None,
        unsaved: Some(Unsaved::NotSent(problem)),
    };
    Ok(no_store((status, render(&page)).into_response()))
}

/// Save `body` onto the current version. The caller logs and redirects.
async fn update_current(
    guard: crate::azure::write_lock::WriteGuard,
    state: &AppState,
    session: &CurrentSession,
    shell: Shell,
    vault: &str,
    item: &SecretItem,
    body: &UpdateSecret,
) -> Result<(), Halt> {
    let name = item.name();
    guard
        .write(api(state, session, vault).update(name, item.version(), body))
        .await
        .map(|_| ())
        .map_err(|err| {
            let path = vault_path(vault, &format!("/secrets/{name}"));
            write_problem(shell, &err, Need::ManageSecrets, &path, &path)
        })
}
