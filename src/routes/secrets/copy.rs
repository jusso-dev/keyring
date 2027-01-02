//! Copy a secret to another vault without showing its value.
//!
//! Three steps, all under the source secret's address so the reason gate
//! places the request from the route's own `vault` and `name`:
//!
//! - `GET /copy`: pick the target vault (from the vaults the person can
//!   see), the target name and what to bring.
//! - `GET /copy/review`: the confirmation. Names both vaults, says the
//!   value isn't shown, and looks at the target name: new, a new version
//!   of an existing secret, or soft-deleted (stop, recover first). Reads
//!   names and properties only.
//! - `POST /copy`: as the person, read the value from the source with
//!   `getSecret` and write it to the target with `setSecret`. The value is
//!   held in [`crate::secret::Secret`] and never rendered, logged, put in
//!   an address, a flash message, an error page or an audit event.
//!
//! The post is guarded like a reveal, in the same order: form token (bound
//! to the source vault in the address), `KEYRING_AUDIT_REQUIRED`, step-up,
//! and the reason gate (in `audited(...)`). The request's own audit event
//! is the read (`secret.copy.read`, source vault and name). The write is a
//! second event (`secret.copy.write`, target vault and name), so a refusal
//! from either vault can be told apart.

use askama::Template;
use axum::Form;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::AppState;
use crate::audit::{Action, ItemEvents, Refusal};
use crate::auth::CurrentSession;
use crate::azure::AzureError;
use crate::azure::secrets::{Attributes, SecretItem, SetSecret, is_managed, now_ts};
use crate::azure::vaults::{self, is_valid_vault_name};
use crate::routes::assets::render;
use crate::routes::error::{Halt, Need, NextStep, PageError, PageResult, Problem};
use crate::routes::flash::{self, Flash};
use crate::routes::forms::FieldErrors;
use crate::routes::lifecycle::{Kind, NotFree};
use crate::routes::secrets::reveal::{managed_problem, no_store};
use crate::routes::secrets::{api, azure_problem, checked_name, current_vault};
use crate::routes::shell::Shell;
use crate::routes::vault_ctx::{is_valid_object_name, vault_path};

/// What the person asked for, from the form or the review's query. Each
/// "bring" box is sent only when ticked.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct CopyForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    to_vault: String,
    #[serde(default)]
    to_name: String,
    #[serde(default)]
    content_type: Option<String>,
    #[serde(default)]
    tags: Option<String>,
    #[serde(default)]
    dates: Option<String>,
    #[serde(default)]
    enabled: Option<String>,
    /// What the review found at the target ([`AtTarget::stamp`]), so the
    /// copy goes ahead only onto that.
    #[serde(default)]
    seen: String,
}

/// What to bring besides the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Bring {
    content_type: bool,
    tags: bool,
    dates: bool,
    enabled: bool,
}

impl Bring {
    const ALL: Self = Self {
        content_type: true,
        tags: true,
        dates: true,
        enabled: true,
    };

    fn from_form(f: &CopyForm) -> Self {
        Self {
            content_type: f.content_type.is_some(),
            tags: f.tags.is_some(),
            dates: f.dates.is_some(),
            enabled: f.enabled.is_some(),
        }
    }

    /// As a form's address has it: the boxes that are ticked, by name.
    fn param(self) -> String {
        let ticked = [
            (self.content_type, "content_type"),
            (self.tags, "tags"),
            (self.dates, "dates"),
            (self.enabled, "enabled"),
        ];
        let names: Vec<&str> = (ticked.iter().filter(|(on, _)| *on))
            .map(|(_, name)| *name)
            .collect();
        names.join(".")
    }

    fn of_param(param: &str) -> Self {
        let has = |name| param.split('.').any(|p| p == name);
        Self {
            content_type: has("content_type"),
            tags: has("tags"),
            dates: has("dates"),
            enabled: has("enabled"),
        }
    }
}

/// A target that passed every check: a vault the person can see (its
/// name as Azure lists it) and a valid item name, not the source itself.
struct Target {
    vault: String,
    name: String,
}

#[derive(Template)]
#[template(path = "secrets/copy.html")]
struct CopyPage {
    shell: Shell,
    vault: String,
    name: String,
    vaults: Vec<String>,
    to_vault: String,
    to_name: String,
    bring: Bring,
    errors: FieldErrors,
}

/// What the review found at the target name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AtTarget {
    New,
    /// An existing secret, with its versions, newest first: what isn't
    /// brought, and a reveal limit there, is carried onto the new version.
    Exists(Vec<SecretItem>),
    Deleted,
    /// A certificate's backing secret: never written over.
    Managed,
    /// Couldn't look. The write decides.
    Unknown,
}

impl AtTarget {
    /// The existing secret's tags, with its reveal limit. Empty otherwise.
    fn tags(&self) -> std::collections::BTreeMap<String, String> {
        match self {
            Self::Exists(v) => crate::routes::reveal_limit::carry_current(v[0].tags().clone(), v),
            _ => std::collections::BTreeMap::new(),
        }
    }

    /// It exists, and is enabled now.
    fn is_enabled(&self) -> bool {
        matches!(self, Self::Exists(v) if v[0].attributes.is_enabled())
    }

    /// It exists, and is disabled now.
    fn is_disabled(&self) -> bool {
        matches!(self, Self::Exists(v) if !v[0].attributes.is_enabled())
    }

    /// What the review posts back. Empty when there is nothing to hold the
    /// copy to: Keyring couldn't look, or won't copy there.
    fn stamp(&self) -> String {
        use base64::Engine;
        match self {
            Self::New => "new".to_owned(),
            Self::Exists(v) => crate::routes::secrets::import::head_stamp(v)
                .map(|s| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s))
                .unwrap_or_default(),
            _ => String::new(),
        }
    }
}

#[derive(Template)]
#[template(path = "secrets/copy_review.html")]
struct ReviewPage {
    shell: Shell,
    vault: String,
    name: String,
    to_vault: String,
    to_name: String,
    bring: Bring,
    at_target: AtTarget,
    content_type: String,
    tag_count: usize,
    has_start: bool,
    has_expiry: bool,
    /// The source's expiry has passed, so the copy won't have one.
    expiry_dropped: bool,
    /// `KEYRING_REQUIRE_OWNER` is on and the copy would have no owner.
    owner_missing: bool,
    /// The source has an owner to bring.
    has_owner: bool,
    /// [`tag_limit`], when the copy would have too many tags.
    tag_limit: Option<String>,
    /// The form again, with what was picked on it.
    form_url: String,
    /// [`DATES_CLASH`], when a date brought doesn't fit one kept there.
    dates_clash: Option<&'static str>,
    /// The source's reveal limit. `none` refuses the copy.
    limit: crate::reveal_limit::Limit,
    /// The limit the copy will carry: the source's or the target's,
    /// whichever is stricter, whatever is ticked.
    carried: crate::reveal_limit::Limit,
}

impl ReviewPage {
    fn can_copy(&self) -> bool {
        !matches!(
            self.at_target,
            AtTarget::Deleted | AtTarget::Managed | AtTarget::Unknown
        ) && !self.owner_missing
            && self.dates_clash.is_none()
            && self.tag_limit.is_none()
            && !self.limit.refuses_reveal()
    }

    /// What the copy will have from the source, as a sentence has it.
    fn brings(&self) -> String {
        let mut parts = vec!["the value".to_owned()];
        if self.bring.content_type && !self.content_type.is_empty() {
            parts.push(format!(
                "the content type {}",
                crate::text::one_line(&self.content_type)
            ));
        }
        if self.bring.tags && self.tag_count > 0 {
            parts.push(crate::text::count(self.tag_count, "tag"));
        }
        if self.bring.dates {
            match (self.has_start, self.has_expiry && !self.expiry_dropped) {
                (true, true) => parts.push("the start and expiry dates".into()),
                (true, false) => parts.push("the start date".into()),
                (false, true) => parts.push("the expiry date".into()),
                (false, false) => {}
            }
        }
        crate::text::and(&parts)
    }

    /// The copy's `keyring-reveal`, said on the review.
    fn limit_word(&self) -> &'static str {
        self.carried.in_words()
    }
}

/// With `KEYRING_REQUIRE_OWNER` on, would the copy be written without an
/// owner? It brings the source's tags as they are, so that is a source
/// with no `owner` tag, or Tags left unticked.
fn owner_missing(item: &SecretItem, bring: Bring, require: bool) -> bool {
    require && !(bring.tags && crate::owner::owner_of(item.tags()).is_some())
}

/// How many tags there are to bring. The reveal limit isn't one: it always
/// goes, and the pages show it apart from the tags.
fn tags_to_bring(item: &SecretItem) -> usize {
    let limit = |k: &&String| crate::reveal_limit::is_tag(k);
    item.tags().keys().filter(|k| !limit(k)).count()
}

/// Said when a copy would have no owner while the policy is on.
const OWNER_MISSING: &str = "Keyring is set to need an owner on every secret it writes, and this copy doesn't bring one. Give the source an owner with Edit details and bring its tags, then copy it. Nothing was copied.";

/// Said when a date the copy brings doesn't fit one the target keeps.
const DATES_CLASH: &str = "The start date would be on or after the expiry date, counting the one the secret there already has. Untick Start and expiry dates, or change the dates first.";

fn form_path(vault: &str, name: &str) -> String {
    vault_path(vault, &format!("/secrets/{name}/copy"))
}

/// The form's address with what was picked on it, so far as that could be a
/// target. Nothing else from the request is in it.
fn picked_path(vault: &str, name: &str, to: (&str, &str), bring: Bring) -> String {
    let mut path = form_path(vault, name);
    let (to_vault, to_name) = (to.0.trim(), to.1.trim());
    if is_valid_vault_name(to_vault) {
        path = format!("{path}?to_vault={to_vault}");
        if is_valid_object_name(to_name) {
            path = format!("{path}&to_name={to_name}");
        }
        if bring != Bring::ALL {
            path = format!("{path}&bring={}", bring.param());
        }
    }
    path
}

/// Read the source secret's versions once and check its reveal limit before
/// step-up, returning the current version for reuse without a second call.
async fn load_source_before_step_up(
    state: &AppState,
    session: &CurrentSession,
    shell: Shell,
    vault: &str,
    name: &str,
) -> Result<(Shell, SecretItem), Halt> {
    let path = vault_path(vault, &format!("/secrets/{name}"));
    let versions = match api(state, session, vault).versions(name).await {
        Ok(v) => v,
        Err(err) => return Err(azure_problem(shell, &err, Need::ReadSecrets, &path)),
    };
    if crate::routes::reveal_limit::of_versions(&versions, None).refuses_reveal() {
        return Err(crate::routes::reveal_limit::refused(
            shell, vault, "secret", &path,
        ));
    }
    let any_managed = is_managed(&versions);
    let Some(mut item) = versions.first().cloned() else {
        return Err(azure_problem(
            shell,
            &AzureError::Status {
                status: 404,
                code: Some("SecretNotFound".into()),
                message: None,
                inner_message: None,
            },
            Need::ReadSecrets,
            &path,
        ));
    };
    if any_managed {
        item.managed = Some(true);
    }
    item.tags = Some(crate::routes::reveal_limit::carry_current(
        item.tags().clone(),
        &versions,
    ));
    Ok((shell, item))
}

/// Refuse a certificate's backing secret or a disabled secret (Key Vault won't
/// read its value).
fn check_copyable_source(
    shell: Shell,
    vault: &str,
    name: &str,
    item: SecretItem,
) -> Result<(Shell, SecretItem), Halt> {
    let path = vault_path(vault, &format!("/secrets/{name}"));
    if item.managed.unwrap_or(false) {
        return Err(managed_problem(shell, vault, name));
    }
    if !item.attributes.is_enabled() {
        return Err(PageError::new(
            shell,
            Problem::new(
                StatusCode::BAD_REQUEST,
                "This secret is disabled",
                "Key Vault won't read the value of a disabled secret, so Keyring can't copy it. Enable it first.",
            )
            .leading_to(&path, "Back to the secret"),
        )
        .into());
    }
    Ok((shell, item))
}

/// Step-up before the form, the review and the copy. Comes back to the form,
/// at [`picked_path`].
fn copy_step_up(
    state: &AppState,
    session: &CurrentSession,
    shell: Shell,
    vault: &str,
    name: &str,
    to: (&str, &str),
    bring: Bring,
) -> Result<Shell, Halt> {
    let back = picked_path(vault, name, to, bring);
    crate::routes::step_up::require(
        state,
        &session.0,
        shell,
        &back,
        &vault_path(vault, &format!("/secrets/{name}")),
    )
}

/// The vaults the person can see, by name, read as them.
async fn visible_vaults(
    state: &AppState,
    session: &CurrentSession,
    shell: Shell,
    back: &str,
) -> Result<(Shell, Vec<String>), Halt> {
    match vaults::list_vaults(&state.azure, &session.0, &state.config.management_url).await {
        Ok(all) => {
            let mut names: Vec<String> = all
                .into_iter()
                .map(|v| v.name)
                .filter(|n| is_valid_vault_name(n))
                .collect();
            names.sort_by_key(|n| n.to_ascii_lowercase());
            names.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
            Ok((shell, names))
        }
        Err(err) => Err(azure_problem(shell, &err, Need::ListVaults, back)),
    }
}

/// Check the target from the form: a well-formed vault name that is in
/// `visible`, a well-formed item name, and not the source itself.
fn check_target(
    f: &CopyForm,
    visible: &[String],
    vault: &str,
    name: &str,
) -> Result<Target, FieldErrors> {
    let mut errors = FieldErrors::new();
    let to_vault = f.to_vault.trim();
    let to_name = f.to_name.trim();
    let listed = is_valid_vault_name(to_vault)
        .then(|| visible.iter().find(|v| v.eq_ignore_ascii_case(to_vault)))
        .flatten();
    match listed {
        Some(_) => {}
        None if to_vault.is_empty() => errors.push("to_vault", "Pick the vault to copy to."),
        None => errors.push(
            "to_vault",
            "That vault isn't one you can see. Pick a vault from the list.",
        ),
    }
    if let Some(msg) = crate::routes::forms::name_problem(Kind::Secret, to_name) {
        errors.push("to_name", msg);
    }
    if let Some(v) = listed
        && errors.is_empty()
        && v.eq_ignore_ascii_case(vault)
        && to_name.eq_ignore_ascii_case(name)
    {
        errors.push(
            "to_name",
            "That's this secret. Pick another vault, or give the copy another name.",
        );
    }
    match listed {
        Some(v) if errors.is_empty() && is_valid_object_name(to_name) => Ok(Target {
            vault: v.clone(),
            name: to_name.to_owned(),
        }),
        _ => Err(errors),
    }
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct PageQuery {
    #[serde(default)]
    to_vault: String,
    #[serde(default)]
    to_name: String,
    /// See [`Bring::param`]. Everything is ticked without it.
    bring: Option<String>,
}

async fn page_inner(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
    Query(q): Query<PageQuery>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    let (name, shell) = checked_name(&name, shell)?;
    let (shell, item) = load_source_before_step_up(&state, &session, shell, &vault, &name).await?;
    let (shell, _) = check_copyable_source(shell, &vault, &name, item)?;
    // Before the form is filled in: a new sign-in would lose what was picked.
    let target = (q.to_vault.as_str(), q.to_name.as_str());
    let bring = q.bring.as_deref().map_or(Bring::ALL, Bring::of_param);
    let shell = copy_step_up(&state, &session, shell, &vault, &name, target, bring)?;
    let back = form_path(&vault, &name);
    let (shell, vaults) = visible_vaults(&state, &session, shell, &back).await?;
    let prefill_vault = vaults
        .iter()
        .find(|v| v.eq_ignore_ascii_case(q.to_vault.trim()))
        .cloned()
        .unwrap_or_default();
    let prefill_name = {
        let trimmed = q.to_name.trim();
        if !trimmed.is_empty() && is_valid_object_name(trimmed) {
            trimmed.to_owned()
        } else {
            name.clone()
        }
    };
    Ok(no_store(
        render(&CopyPage {
            shell,
            to_vault: prefill_vault,
            to_name: prefill_name,
            vault,
            name,
            vaults,
            bring,
            errors: FieldErrors::new(),
        })
        .into_response(),
    ))
}

/// The form again, with what was wrong.
fn form_again(
    shell: Shell,
    vault: String,
    name: String,
    vaults: Vec<String>,
    f: &CopyForm,
    errors: FieldErrors,
) -> Response {
    no_store(
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            render(&CopyPage {
                shell,
                vault,
                name,
                vaults,
                to_vault: f.to_vault.trim().to_owned(),
                to_name: f.to_name.trim().chars().take(127).collect(),
                bring: Bring::from_form(f),
                errors,
            }),
        )
            .into_response(),
    )
}

/// What's at the target name, from its versions list and, if it has none,
/// the deleted secrets. Names and properties only. With Azure's error when it
/// can't be told.
async fn look_at_target(
    state: &AppState,
    session: &CurrentSession,
    t: &Target,
) -> (AtTarget, Option<AzureError>) {
    let mut why = None;
    let mut unknown = |e| {
        why = Some(e);
        AtTarget::Unknown
    };
    let target = api(state, session, &t.vault);
    let found = match target.versions(&t.name).await {
        Ok(v) if is_managed(&v) => AtTarget::Managed,
        Ok(v) if !v.is_empty() => AtTarget::Exists(v),
        Ok(_) | Err(AzureError::Status { status: 404, .. }) => {
            match target.soft_delete().get(&t.name).await {
                Ok(_) => AtTarget::Deleted,
                Err(AzureError::Status { status: 404, .. }) => AtTarget::New,
                Err(e) => unknown(e),
            }
        }
        Err(e) => unknown(e),
    };
    (found, why)
}

async fn review_inner(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
    Query(f): Query<CopyForm>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    let (name, shell) = checked_name(&name, shell)?;
    let (shell, item) = load_source_before_step_up(&state, &session, shell, &vault, &name).await?;
    let target = (f.to_vault.as_str(), f.to_name.as_str());
    let bring = Bring::from_form(&f);
    let shell = copy_step_up(&state, &session, shell, &vault, &name, target, bring)?;
    let (shell, item) = check_copyable_source(shell, &vault, &name, item)?;
    let back = form_path(&vault, &name);
    let (shell, vaults) = visible_vaults(&state, &session, shell, &back).await?;
    let target = match check_target(&f, &vaults, &vault, &name) {
        Ok(t) => t,
        Err(errors) => return Ok(form_again(shell, vault, name, vaults, &f, errors)),
    };
    let (at_target, _) = look_at_target(&state, &session, &target).await;
    let a = &item.attributes;
    let limit = crate::reveal_limit::of(item.tags());
    let carried = limit.max(crate::reveal_limit::of(&at_target.tags()));
    let page = ReviewPage {
        limit,
        carried,
        bring,
        content_type: item.content_type.clone().unwrap_or_default(),
        tag_count: tags_to_bring(&item),
        has_start: a.not_before.is_some(),
        has_expiry: a.expires.is_some(),
        expiry_dropped: a.expires.is_some_and(|e| e <= now_ts()),
        owner_missing: owner_missing(&item, bring, state.config.require_owner),
        has_owner: crate::owner::owner_of(item.tags()).is_some(),
        tag_limit: tag_limit(&item, bring, &at_target, &target),
        form_url: picked_path(&vault, &name, (&target.vault, &target.name), bring),
        dates_clash: dates_clash(&item, bring, &at_target).then_some(DATES_CLASH),
        at_target,
        to_vault: target.vault,
        to_name: target.name,
        shell,
        vault,
        name,
    };
    let status = if page.can_copy() {
        StatusCode::OK
    } else {
        StatusCode::CONFLICT
    };
    Ok(no_store((status, render(&page)).into_response()))
}

/// A refused post: a page, no Key Vault call.
fn refused(
    shell: Shell,
    status: StatusCode,
    heading: &'static str,
    msg: String,
    back: &str,
) -> Halt {
    crate::audit::refuse(Refusal::InvalidRequest);
    no_store(
        PageError::new(shell, Problem::new(status, heading, msg).returning_to(back))
            .into_response(),
    )
    .into()
}

/// The body for the target: the value always, the rest as asked. A passed
/// expiry isn't brought: a copy that had already expired couldn't be used.
/// The reveal limit always goes, ticked or not: the source's, or the
/// target's current one (`target_tags`) when that is stricter, so no
/// option makes a copy with a weaker `keyring-reveal` than either. Tags stay
/// as the target has them when they aren't brought, or there are none to.
fn body_for(
    item: &SecretItem,
    value: crate::secret::Secret,
    bring: Bring,
    target_tags: &std::collections::BTreeMap<String, String>,
) -> SetSecret {
    let a = &item.attributes;
    let base = if bring.tags && tags_to_bring(item) > 0 {
        item.tags().clone()
    } else {
        target_tags.clone()
    };
    let tags =
        crate::reveal_limit::carry(&crate::reveal_limit::carry(&base, item.tags()), target_tags);
    SetSecret {
        value,
        content_type: if bring.content_type {
            item.content_type.clone()
        } else {
            None
        },
        attributes: Attributes {
            // The source is enabled (Key Vault won't read a disabled
            // one), so unticked means "make the copy disabled".
            enabled: Some(bring.enabled && a.is_enabled()),
            not_before: if bring.dates { a.not_before } else { None },
            expires: if bring.dates {
                a.expires.filter(|e| *e > now_ts())
            } else {
                None
            },
            ..Default::default()
        },
        tags: (!tags.is_empty()).then_some(tags),
    }
}

/// Onto a secret that already exists, a content type or date the copy
/// doesn't bring stays as it is there, bar an expiry that has passed. That
/// is one left unticked, one the source doesn't have, or a passed expiry.
fn keep_targets(body: &mut SetSecret, target: &SecretItem) {
    if body.content_type.is_none() {
        // A Keyring type there describes the old value, not this one.
        body.content_type = target.content_type.clone().filter(|c| {
            crate::secret_types::classify(Some(c)) == crate::secret_types::ContentKind::Plain
        });
    }
    let (new, old) = (&mut body.attributes, &target.attributes);
    new.not_before = new.not_before.or(old.not_before);
    new.expires = new.expires.or(old.expires.filter(|e| *e > now_ts()));
}

/// Would a date the copy brings not fit one it leaves in place there?
fn dates_clash(item: &SecretItem, bring: Bring, at_target: &AtTarget) -> bool {
    let AtTarget::Exists(versions) = at_target else {
        return false;
    };
    let mut body = body_for(
        item,
        crate::secret::Secret::new(String::new()),
        bring,
        &std::collections::BTreeMap::new(),
    );
    keep_targets(&mut body, &versions[0]);
    crate::routes::secrets::form::dates_clash(&body.attributes, versions)
}

/// Why the copy would have more tags than Key Vault takes, if it would. The
/// reveal limit goes along with whichever side's tags the copy has.
fn tag_limit(item: &SecretItem, bring: Bring, at_target: &AtTarget, t: &Target) -> Option<String> {
    let nothing = crate::secret::Secret::new(String::new());
    let body = body_for(item, nothing, bring, &at_target.tags());
    let max = crate::routes::secrets::form::MAX_TAGS;
    body.tags.filter(|tags| tags.len() > max)?;
    // With none of the source's own tags in it, the target is what's full.
    let what_to_do = if bring.tags && tags_to_bring(item) > 0 {
        "Untick Tags or remove a tag first."
    } else {
        "Remove a tag from it there first."
    };
    Some(format!(
        "Carrying the reveal limit onto {} in {} would pass Key Vault's {max} tags. {what_to_do}",
        t.name, t.vault
    ))
}

/// The page for [`tag_limit`], in answer to the post.
fn too_many_tags(shell: Shell, why: &str, back: &str) -> Halt {
    crate::audit::refuse(Refusal::TagLimit);
    PageError::new(
        shell,
        Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Not copied",
            format!("{why} Nothing was copied."),
        )
        .returning_to(back),
    )
    .into()
}

/// "Not copied", with the role to ask for on a 403, or Key Vault's error
/// code. Never Key Vault's message.
fn not_copied(shell: Shell, err: &AzureError, name: &str, t: &Target, back: &str) -> Halt {
    if err.may_have_applied() {
        let problem = Problem::new(
            StatusCode::BAD_GATEWAY,
            "Keyring can't tell if it was copied",
            format!(
                "Key Vault in {} didn't give a clear answer, so {name} may or may not have been copied there as {}. Nothing changed in this vault. Check there before you copy it again.",
                t.vault, t.name
            ),
        )
        .with_next(NextStep::Go {
            url: vault_path(&t.vault, &format!("/secrets/{}/versions", t.name)),
            label: "Check it now",
        });
        return no_store(PageError::new(shell, problem).into_response()).into();
    }
    let lead = format!(
        "{name} wasn't copied to {}. Nothing was written there, and nothing changed in this vault.",
        t.vault
    );
    let problem = match err {
        AzureError::Status {
            status: 403, code, ..
        } if !matches!(
            code.as_deref(),
            Some("ForbiddenByFirewall" | "ForbiddenByConnection")
        ) =>
        {
            Problem::new(
                StatusCode::FORBIDDEN,
                "Not copied",
                format!("{lead} Key Vault in {} refused the write.", t.vault),
            )
            .with_role_hint(format!(
                "Ask your admin for the {} role on {}, or on the secret {} in it.",
                crate::routes::hints::Action::SetSecret.need().role(),
                t.vault,
                t.name
            ))
        }
        AzureError::Status { status: 409, .. } => {
            let why = NotFree::of(err).says(Kind::Secret, &t.name);
            Problem::new(StatusCode::CONFLICT, "Not copied", format!("{lead} {why}"))
        }
        AzureError::Status { status, code, .. } => {
            let code = code
                .as_deref()
                .map(crate::audit::safe_code)
                .unwrap_or_else(|| format!("http_{status}"));
            Problem::new(StatusCode::BAD_GATEWAY, "Not copied", lead).with_hint(format!(
                "Key Vault in {} answered {status} {code}.",
                t.vault
            ))
        }
        other => {
            let p = Problem::from_azure(other, Need::ManageSecrets);
            Problem::new(p.status, "Not copied", format!("{lead} {}", p.message))
        }
    };
    no_store(PageError::new(shell, problem.returning_to(back)).into_response()).into()
}

async fn apply_inner(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
    Form(f): Form<CopyForm>,
) -> PageResult {
    // The same checks as a reveal, in the same order. The reason gate ran
    // before this handler.
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    let (name, shell) = checked_name(&name, shell)?;
    let shell = crate::routes::vault_ctx::check_csrf(&session, &vault, &f.csrf, shell)?;
    let shell = crate::routes::audit_gate::require_audit(&state, shell)?;
    let (place, shell) = crate::routes::audit_gate::reserve_another(&state, shell)?;
    let (shell, item) = load_source_before_step_up(&state, &session, shell, &vault, &name).await?;
    let target = (f.to_vault.as_str(), f.to_name.as_str());
    let bring = Bring::from_form(&f);
    let shell = copy_step_up(&state, &session, shell, &vault, &name, target, bring)?;
    let back = picked_path(&vault, &name, target, bring);
    let source_path = vault_path(&vault, &format!("/secrets/{name}"));

    // The target, from the form: well-formed, and a vault the person can
    // see, read as them. Checked before the value is read.
    let to_vault = f.to_vault.trim();
    let to_name = f.to_name.trim();
    if !is_valid_vault_name(to_vault) || !is_valid_object_name(to_name) {
        return Err(refused(
            shell,
            StatusCode::BAD_REQUEST,
            "That isn't a vault and name Keyring can copy to",
            "Go back to the form and pick a vault from the list and a name of letters, numbers and hyphens. Nothing was copied.".into(),
            &back,
        ));
    }
    let (shell, visible) = visible_vaults(&state, &session, shell, &back).await?;
    let target = match check_target(&f, &visible, &vault, &name) {
        Ok(t) => t,
        Err(errors) => {
            let msg = errors
                .iter()
                .map(|e| e.message.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            return Err(refused(
                shell,
                StatusCode::BAD_REQUEST,
                "Not copied",
                format!("{msg} Nothing was copied."),
                &back,
            ));
        }
    };

    // The source: not a certificate's backing secret, and enabled. With
    // KEYRING_REQUIRE_OWNER on, it must bring an owner: refused before the
    // value is read.
    let (shell, item) = check_copyable_source(shell, &vault, &name, item)?;
    if owner_missing(&item, bring, state.config.require_owner) {
        crate::audit::refuse(Refusal::OwnerRequired);
        return Err(no_store(
            PageError::new(
                shell,
                Problem::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Not copied",
                    OWNER_MISSING,
                )
                .returning_to(&back),
            )
            .into_response(),
        )
        .into());
    }

    // The target name: stop before reading anything if it's a deleted
    // secret or a certificate's. If Keyring can't look, the write decides.
    let guard = crate::routes::vault_ctx::write_guard(
        &state,
        &session,
        &shell,
        Kind::Secret,
        &target.vault,
        &target.name,
    )
    .await?;
    let (at_target, unread) = look_at_target(&state, &session, &target).await;
    let target_tags = at_target.tags();
    match &at_target {
        AtTarget::Deleted => {
            return Err(refused(
                shell,
                StatusCode::CONFLICT,
                "A deleted secret has that name",
                format!(
                    "A deleted secret called {} is still kept in {}, so Key Vault won't take a new one with that name. Recover it first, or pick another name. Nothing was copied.",
                    target.name, target.vault
                ),
                &back,
            ));
        }
        AtTarget::Managed => {
            return Err(refused(
                shell,
                StatusCode::CONFLICT,
                "That name belongs to a certificate",
                format!(
                    "{} in {} holds a certificate's private key, so Keyring won't write over it. Pick another name. Nothing was copied.",
                    target.name, target.vault
                ),
                &back,
            ));
        }
        // Keyring can't see whether the target has a reveal limit of its
        // own, so a copy could write a version without it. Refused.
        AtTarget::Unknown => {
            // Azure's no is about the target, so that is where it is logged.
            // Nothing was read of the source, which this request's event says.
            if let Some(e) = unread {
                let events =
                    ItemEvents::for_request(Action::SecretCopyWrite, state.audit_sink.clone())
                        .in_vault(&target.vault);
                let _ = events
                    .run_with(place, &target.name, async {
                        crate::audit::note_azure_error(&e);
                        Err::<(), _>(e)
                    })
                    .await;
            }
            return Err(refused(
                shell,
                StatusCode::CONFLICT,
                "Keyring couldn't check the target",
                format!(
                    "Keyring couldn't read {} in {}, so it can't tell whether a copy would keep that secret's reveal limit. Check you can read secrets there, then try again. Nothing was copied.",
                    target.name, target.vault
                ),
                &back,
            ));
        }
        AtTarget::New | AtTarget::Exists(_) => {}
    }
    // Never over a secret the review didn't describe. With no stamp, only a
    // name that is still free may be written.
    let as_reviewed = if f.seen.is_empty() {
        matches!(at_target, AtTarget::New)
    } else {
        f.seen == at_target.stamp()
    };
    if !as_reviewed {
        return Err(refused(
            shell,
            StatusCode::CONFLICT,
            "The target changed since you checked it",
            format!(
                "Someone saved a change to {} in {} after Keyring showed you what the copy would do. Check it again, then copy. Nothing was copied.",
                target.name, target.vault
            ),
            &back,
        ));
    }

    if let Some(why) = tag_limit(&item, bring, &at_target, &target) {
        return Err(too_many_tags(shell, &why, &back));
    }

    // The read, as the person. On failure nothing is written.
    let bundle = match api(&state, &session, &vault).get_value(&name, None).await {
        Ok(b) => b,
        Err(err) => return Err(azure_problem(shell, &err, Need::ReadSecrets, &source_path)),
    };
    crate::audit::note_version(bundle.item.version());
    crate::notify::activity::note_read(bundle.item.tags.as_ref());
    // Checked again on what was read, in case it changed since the
    // properties were read. The value is dropped unused.
    if bundle.item.managed.unwrap_or(false) {
        drop(bundle);
        return Err(managed_problem(shell, &vault, &name));
    }
    if crate::reveal_limit::of(bundle.item.tags()).refuses_reveal() {
        drop(bundle);
        return Err(crate::routes::reveal_limit::refused_after_read(
            shell,
            &vault,
            "secret",
            &source_path,
        ));
    }
    if owner_missing(&bundle.item, bring, state.config.require_owner) {
        crate::audit::refuse(Refusal::OwnerRequired);
        return Err(PageError::new(
            shell,
            Problem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Not copied",
                OWNER_MISSING,
            )
            .returning_to(&back),
        )
        .into());
    }
    // The limit carried is the stricter of what was just read and what the
    // properties said, so a tag removed in between doesn't loosen the copy.
    let source_tags = crate::reveal_limit::carry(bundle.item.tags(), item.tags());
    let mut source = bundle.item.clone();
    source.tags = Some(source_tags);
    // The review and the check above refuse this too, before the read.
    if let Some(why) = tag_limit(&source, bring, &at_target, &target) {
        drop(bundle);
        return Err(too_many_tags(shell, &why, &back));
    }
    let mut body = body_for(&source, bundle.value, bring, &target_tags);
    if let AtTarget::Exists(v) = &at_target {
        keep_targets(&mut body, &v[0]);
        // The review refuses this too; the source may have changed since.
        if crate::routes::secrets::form::dates_clash(&body.attributes, v) {
            drop(body);
            return Err(refused(
                shell,
                StatusCode::UNPROCESSABLE_ENTITY,
                "Not copied",
                format!("{DATES_CLASH} Nothing was copied."),
                &back,
            ));
        }
    }
    // The value was read and is about to be used: that is this request's own
    // event, however the write goes, or if the time runs out during it.
    crate::audit::succeed();

    // The write, as the person, with its own audit event on the target.
    // The target's kept list is dropped, as `forget_on_change` does for
    // the vault in the address.
    session.0.forget_list(&target.vault);
    let events = ItemEvents::for_request(Action::SecretCopyWrite, state.audit_sink.clone())
        .in_vault(&target.vault);
    let target_api = api(&state, &session, &target.vault);
    let written = events
        .run_with(place, &target.name, async {
            let new = body.tags.as_ref().unwrap_or(&target_tags);
            crate::routes::reveal_limit::note_change(&target_tags, new);
            let r = guard.write(target_api.set(&target.name, &body)).await;
            if let Ok(new) = &r {
                crate::audit::note_version(new.version());
            }
            r
        })
        .await;
    drop(body);
    session.0.forget_list(&target.vault);
    match written {
        Ok(new) => {
            let short: String = new.version().chars().take(8).collect();
            let mut res = Redirect::to(&source_path).into_response();
            flash::set(
                &state,
                &mut res,
                &Flash::success(format!(
                    "Copied {name} to {} as {}. Version {short} is now current there. The value wasn't shown.",
                    target.vault, target.name
                )),
            );
            Ok(res)
        }
        Err(err) => {
            // The write's own event says how it failed.
            Err(not_copied(shell, &err, &name, &target, &back))
        }
    }
}

/// Every page in the flow, error pages included, is `no-store`.
pub(crate) async fn page(
    state: State<AppState>,
    session: CurrentSession,
    shell: Shell,
    path: Path<(String, String)>,
    query: Query<PageQuery>,
) -> Response {
    no_store(
        page_inner(state, session, shell, path, query)
            .await
            .into_response(),
    )
}

pub(crate) async fn review(
    state: State<AppState>,
    session: CurrentSession,
    shell: Shell,
    path: Path<(String, String)>,
    query: Query<CopyForm>,
) -> Response {
    no_store(
        review_inner(state, session, shell, path, query)
            .await
            .into_response(),
    )
}

pub(crate) async fn apply(
    state: State<AppState>,
    session: CurrentSession,
    shell: Shell,
    path: Path<(String, String)>,
    form: Form<CopyForm>,
) -> Response {
    no_store(
        apply_inner(state, session, shell, path, form)
            .await
            .into_response(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(vault: &str, name: &str) -> CopyForm {
        CopyForm {
            to_vault: vault.into(),
            to_name: name.into(),
            ..Default::default()
        }
    }

    #[test]
    fn what_was_picked_is_in_the_forms_address_when_it_could_be_a_target() {
        let form = "/v/kv-test/secrets/db/copy";
        for (vault, name, query) in [
            (" kv-prod ", " db-2\t", "?to_vault=kv-prod&to_name=db-2"),
            ("kv-prod", "not a name", "?to_vault=kv-prod"),
            ("kv prod", "db-2", ""),
        ] {
            let path = picked_path("kv-test", "db", (vault, name), Bring::ALL);
            assert_eq!(path, format!("{form}{query}"));
        }
    }

    #[test]
    fn targets_are_checked() {
        let seen = vec!["kv-prod".to_owned(), "kv-test".to_owned()];
        let t = check_target(&form("KV-PROD", " db "), &seen, "kv-test", "db").unwrap();
        assert_eq!((t.vault.as_str(), t.name.as_str()), ("kv-prod", "db"));
        // Same vault, another name: fine.
        assert!(check_target(&form("kv-test", "db-2"), &seen, "kv-test", "db").is_ok());
        // The source itself, in any case.
        assert!(check_target(&form("kv-test", "DB"), &seen, "kv-test", "db").is_err());
        // Not in the list, or not a vault name at all.
        for v in [
            "kv-other",
            "",
            "evil.example.com",
            "kv-prod/../x",
            "%6bv-prod",
        ] {
            assert!(
                check_target(&form(v, "db"), &seen, "kv-test", "db").is_err(),
                "{v}"
            );
        }
        for n in ["", "-x", "a b", "a/b", "../x", &"a".repeat(128)] {
            assert!(
                check_target(&form("kv-prod", n), &seen, "kv-test", "db").is_err(),
                "{n}"
            );
        }
    }

    #[test]
    fn require_owner_needs_the_sources_owner_brought() {
        let mut item = SecretItem {
            id: "https://kv.vault.azure.net/secrets/s/0123456789abcdef0123456789abcdef".into(),
            attributes: Attributes::default(),
            tags: None,
            content_type: None,
            managed: None,
        };
        let all = Bring::ALL;
        let bare = Bring {
            tags: false,
            ..Bring::ALL
        };
        assert!(!owner_missing(&item, all, false), "off: never");
        assert!(owner_missing(&item, all, true));
        item.tags = Some([("owner".to_owned(), "a@example.com".to_owned())].into());
        assert!(!owner_missing(&item, all, true));
        assert!(owner_missing(&item, bare, true), "tags not brought");
        // An odd owner set elsewhere is brought as it is.
        item.tags = Some([("owner".to_owned(), "Payments Team".to_owned())].into());
        assert!(!owner_missing(&item, all, true));
    }

    #[test]
    fn what_is_brought() {
        let item = SecretItem {
            id: "https://kv/secrets/db/v1".into(),
            attributes: Attributes {
                enabled: Some(true),
                not_before: Some(100),
                expires: Some(i64::MAX),
                ..Default::default()
            },
            tags: Some([("env".to_owned(), "prod".to_owned())].into()),
            content_type: Some("text/plain".into()),
            managed: None,
        };
        let nt = std::collections::BTreeMap::new();
        let all = body_for(&item, crate::secret::Secret::new("v"), Bring::ALL, &nt);
        assert_eq!(all.content_type.as_deref(), Some("text/plain"));
        assert_eq!(all.attributes.enabled, Some(true));
        assert_eq!(all.attributes.not_before, Some(100));
        assert!(all.tags.is_some());
        let none = Bring {
            content_type: false,
            tags: false,
            dates: false,
            enabled: false,
        };
        let bare = body_for(&item, crate::secret::Secret::new("v"), none, &nt);
        assert_eq!(bare.content_type, None);
        assert_eq!(bare.attributes.enabled, Some(false));
        assert_eq!(bare.attributes.not_before, None);
        assert_eq!(bare.attributes.expires, None);
        assert!(bare.tags.is_none());
        // A passed expiry isn't brought.
        let mut old = item.clone();
        old.attributes.expires = Some(1);
        let b = body_for(&old, crate::secret::Secret::new("v"), Bring::ALL, &nt);
        assert_eq!(b.attributes.expires, None);
    }

    #[test]
    fn no_option_weakens_the_reveal_limit() {
        let lim = |v: &str| -> std::collections::BTreeMap<String, String> {
            [("keyring-reveal".to_owned(), v.to_owned())].into()
        };
        let mut item = SecretItem {
            id: "https://kv/secrets/db/v1".into(),
            attributes: Attributes::default(),
            tags: Some(lim("copy-only")),
            content_type: None,
            managed: None,
        };
        let nt = std::collections::BTreeMap::new();
        for tags in [false, true] {
            for ct in [false, true] {
                let bring = Bring {
                    content_type: ct,
                    tags,
                    dates: tags,
                    enabled: ct,
                };
                let b = body_for(&item, crate::secret::Secret::new("v"), bring, &nt);
                let t = b.tags.unwrap_or_default();
                assert_eq!(
                    crate::reveal_limit::of(&t),
                    crate::reveal_limit::Limit::CopyOnly
                );
                // A stricter target keeps its own.
                let b = body_for(&item, crate::secret::Secret::new("v"), bring, &lim("none"));
                let t = b.tags.unwrap_or_default();
                assert_eq!(
                    crate::reveal_limit::of(&t),
                    crate::reveal_limit::Limit::NoReveal
                );
            }
        }
        // An unknown value is carried exactly.
        item.tags = Some([("Keyring-Reveal".to_owned(), "maybe".to_owned())].into());
        let none = Bring {
            content_type: false,
            tags: false,
            dates: false,
            enabled: false,
        };
        let b = body_for(&item, crate::secret::Secret::new("v"), none, &nt);
        assert_eq!(b.tags.unwrap()["Keyring-Reveal"], "maybe");
    }
}
