//! Create keys, rotate now and edit the rotation policy.

use std::collections::BTreeMap;

use askama::Template;
use axum::Form;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde::Deserialize;

use crate::AppState;
use crate::auth::CurrentSession;
use crate::azure::AzureError;
use crate::azure::keys::{CreateKey, RotateAt, RotationPolicy, about_days, iso_days};
use crate::azure::secrets::{Attributes, now_ts};
use crate::dates;
use crate::routes::assets::render;
use crate::routes::error::{Need, PageError, PageResult, Problem, rejection_message};
use crate::routes::forms::{FieldErrors, name_problem, stamp};
use crate::routes::lifecycle::{Kind, NotFree, redirect_with};
use crate::routes::secrets::form::with_fields;
use crate::routes::shell::Shell;
use crate::routes::tag_rows::{self, Suggestions, TagField, TagPost};
use crate::routes::unsaved::{Outdated, Unsaved};
use crate::routes::vault_ctx::{
    azure_problem, check_csrf, checked_name, vault_path, write_problem,
};

use super::{api, current_vault, unmanaged_key};

pub(crate) const KEY_TYPES: [(&str, &str); 7] = [
    ("RSA-3072", "RSA 3072 (recommended)"),
    ("RSA-2048", "RSA 2048"),
    ("RSA-4096", "RSA 4096"),
    ("EC-P-256", "EC P-256"),
    ("EC-P-384", "EC P-384"),
    ("EC-P-521", "EC P-521"),
    ("EC-P-256K", "EC P-256K (secp256k1)"),
];

pub(crate) const OPERATIONS: [(&str, &str); 6] = [
    ("encrypt", "Encrypt"),
    ("decrypt", "Decrypt"),
    ("sign", "Sign"),
    ("verify", "Verify signatures"),
    ("wrapKey", "Wrap other keys"),
    ("unwrapKey", "Unwrap other keys"),
];

/// HTML forms send repeated checkboxes as repeated fields, so read the
/// raw pairs.
pub(crate) struct CreateForm {
    pub csrf: String,
    pub name: String,
    pub key_type: String,
    pub hsm: bool,
    pub ops: Vec<String>,
    pub expires: String,
    pub tag_rows: TagPost,
    /// The note, kept in the `description` tag.
    pub description: String,
    /// The `owner` and `notify` tags, when posted.
    pub owner: Option<String>,
    pub notify: Option<String>,
}

impl CreateForm {
    pub(crate) fn from_pairs(pairs: Vec<(String, String)>) -> Self {
        let mut f = Self {
            csrf: String::new(),
            name: String::new(),
            key_type: String::new(),
            hsm: false,
            ops: Vec::new(),
            expires: String::new(),
            tag_rows: TagPost::default(),
            description: String::new(),
            owner: None,
            notify: None,
        };
        for (k, v) in pairs {
            match k.as_str() {
                "csrf" => f.csrf = v,
                "name" => f.name = v.trim().to_owned(),
                "key_type" => f.key_type = v,
                "hsm" => f.hsm = true,
                "ops" => f.ops.push(v),
                "expires" => f.expires = v,
                "description" => f.description = v,
                "owner" => f.owner = Some(v),
                "notify" => f.notify = Some(v),
                k => {
                    f.tag_rows.take(k, v);
                }
            }
        }
        f
    }

    fn defaults() -> Self {
        Self {
            csrf: String::new(),
            name: String::new(),
            key_type: KEY_TYPES[0].0.into(),
            hsm: false,
            ops: Vec::new(),
            expires: String::new(),
            tag_rows: TagPost::default(),
            description: String::new(),
            owner: None,
            notify: None,
        }
    }

    fn owners(&self) -> crate::owner::Posted<'_> {
        crate::owner::Posted {
            owner: self.owner.as_deref(),
            notify: self.notify.as_deref(),
        }
    }
}

/// Default operations for a key type: RSA can encrypt, sign and wrap; EC
/// can only sign.
pub(crate) fn default_ops(kty: &str) -> Vec<String> {
    if kty.starts_with("EC") {
        vec!["sign".into(), "verify".into()]
    } else {
        OPERATIONS.iter().map(|(o, _)| (*o).to_owned()).collect()
    }
}

pub(crate) fn build(
    f: &CreateForm,
    now: i64,
    rules: crate::owner::Rules<'_>,
) -> Result<(String, CreateKey), FieldErrors> {
    let mut errors = FieldErrors::new();
    if let Some(m) = name_problem(Kind::Key, &f.name) {
        errors.push("name", m);
    }
    let (mut kty, key_size, crv): (String, Option<u32>, Option<String>) = match f.key_type.as_str()
    {
        "" | "RSA-3072" => ("RSA".into(), Some(3072), None),
        "RSA-2048" => ("RSA".into(), Some(2048), None),
        "RSA-4096" => ("RSA".into(), Some(4096), None),
        "EC-P-256" => ("EC".into(), None, Some("P-256".into())),
        "EC-P-384" => ("EC".into(), None, Some("P-384".into())),
        "EC-P-521" => ("EC".into(), None, Some("P-521".into())),
        "EC-P-256K" => ("EC".into(), None, Some("P-256K".into())),
        _ => {
            errors.push("key_type", "Pick a key type from the list.");
            ("RSA".into(), Some(3072), None)
        }
    };
    if f.hsm {
        kty.push_str("-HSM");
    }
    let ops = if f.ops.is_empty() {
        default_ops(&kty)
    } else {
        f.ops.clone()
    };
    if ops.iter().any(|o| !OPERATIONS.iter().any(|(k, _)| k == o)) {
        errors.push("ops", "Pick operations from the list.");
    }
    if kty.starts_with("EC") && ops.iter().any(|o| !matches!(o.as_str(), "sign" | "verify")) {
        errors.push(
            "ops",
            "EC keys can only sign and verify. Pick an RSA key to encrypt or wrap keys.",
        );
    }
    let expires = match f.expires.trim() {
        "" => None,
        s => match dates::parse_iso_date(s) {
            Some(d) if d + 86_399 > now => Some(d + 86_399),
            Some(_) => {
                errors.push(
                    "expires",
                    "The expiry date has already passed. Pick a later date, or leave it blank.",
                );
                None
            }
            None => {
                errors.push(
                    "expires",
                    "Expiry date isn't a real date. Use the date picker or type YYYY-MM-DD.",
                );
                None
            }
        },
    };
    let tags: BTreeMap<String, String> =
        tag_rows::check(&f.tag_rows, &BTreeMap::new(), &mut errors);
    tag_rows::check_key_names(&f.tag_rows, &mut errors);
    let none = BTreeMap::new();
    let tags = with_fields(&tags, &none, &f.description, f.owners(), rules, &mut errors);
    if !errors.is_empty() {
        return Err(errors);
    }
    Ok((
        f.name.clone(),
        CreateKey {
            kty,
            key_size,
            crv,
            key_ops: ops,
            attributes: Attributes {
                enabled: Some(true),
                expires,
                ..Attributes::default()
            },
            tags: Some(tags),
        },
    ))
}

#[derive(Template)]
#[template(path = "keys/create.html")]
struct CreatePage {
    shell: Shell,
    vault: String,
    form: CreateForm,
    errors: FieldErrors,
    /// Key Vault's own reason, after it refused the request.
    azure_message: Option<String>,
    tags: TagField,
    owners: crate::owner::Fields,
}

impl CreatePage {
    fn key_types(&self) -> &'static [(&'static str, &'static str)] {
        &KEY_TYPES
    }
    fn operations(&self) -> &'static [(&'static str, &'static str)] {
        &OPERATIONS
    }
    fn op_checked(&self, op: &str) -> bool {
        self.form.ops.iter().any(|o| o == op)
    }
}

fn create_page(
    shell: Shell,
    vault: String,
    (form, suggest): (CreateForm, Suggestions),
    errors: FieldErrors,
) -> axum::response::Response {
    create_page_with(shell, vault, (form, suggest), errors, None)
}

fn create_page_with(
    shell: Shell,
    vault: String,
    (form, suggest): (CreateForm, Suggestions),
    errors: FieldErrors,
    azure_message: Option<String>,
) -> axum::response::Response {
    let tags = TagField::posted(&form.tag_rows, &BTreeMap::new()).with(suggest);
    let owners = crate::owner::Fields::posted(form.owners(), &BTreeMap::new());
    let status = if errors.is_empty() && azure_message.is_none() {
        StatusCode::OK
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    (
        status,
        render(&CreatePage {
            shell,
            vault,
            form,
            errors,
            azure_message,
            tags,
            owners,
        }),
    )
        .into_response()
}

/// Key Vault's refusal of an HSM key on a Standard vault: `403 Forbidden`
/// with inner code `HardwareKeysNotSupported` (checked on a real vault).
/// Matched on the code alone, so other 400s and 403s aren't blamed on HSM.
fn is_hsm_refusal(err: &AzureError) -> bool {
    matches!(
        err,
        AzureError::Status { code: Some(c), .. } if c.eq_ignore_ascii_case("HardwareKeysNotSupported")
    )
}

pub(crate) async fn create_form(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    let suggest = tag_rows::for_vault(&state, &session, &vault).await;
    Ok(create_page(
        shell,
        vault,
        (CreateForm::defaults(), suggest),
        FieldErrors::new(),
    ))
}

pub(crate) async fn create(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
    Form(pairs): Form<Vec<(String, String)>>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    let f = CreateForm::from_pairs(pairs);
    let shell = check_csrf(&session, &vault, &f.csrf, shell)?;
    let (name, body) = match build(&f, now_ts(), crate::owner::Rules::of(&state.config)) {
        Ok(ok) => {
            crate::audit::note_item(&ok.0);
            ok
        }
        Err(errors) => {
            let suggest = tag_rows::for_vault(&state, &session, &vault).await;
            return Ok(create_page(shell, vault, (f, suggest), errors));
        }
    };
    let guard =
        crate::routes::vault_ctx::write_guard(&state, &session, &shell, Kind::Key, &vault, &name)
            .await?;
    let keys = api(&state, &session, &vault);
    // Creating over an existing name adds a version, so refuse. Key Vault
    // may answer an unknown name with 404 or with an empty list.
    match keys.versions(&name).await {
        Ok(v) if !v.is_empty() => {
            let of_a_certificate = v.iter().any(|k| k.managed.unwrap_or(false));
            let errors = FieldErrors::one(
                "name",
                if of_a_certificate {
                    format!("The certificate {name} has a key with this name. Pick another name.")
                } else {
                    format!(
                        "There's already a key called {name}. Pick another name, or open it and rotate it."
                    )
                },
            );
            let suggest = tag_rows::for_vault(&state, &session, &vault).await;
            return Ok(create_page(shell, vault, (f, suggest), errors));
        }
        Ok(_) | Err(AzureError::Status { status: 404, .. }) => {}
        Err(e) => {
            return Err(azure_problem(
                shell,
                &e,
                Need::ManageKeys,
                &vault_path(&vault, "/keys/-/new"),
            ));
        }
    }
    match guard.write(keys.create(&name, &body)).await {
        Ok(b) => {
            crate::audit::note_version(b.version());
            Ok(redirect_with(
                &state,
                &vault_path(&vault, &format!("/keys/{name}")),
                format!("Created {name}."),
            ))
        }
        Err(e @ AzureError::Status { status: 409, .. }) => {
            let errors = FieldErrors::one("name", NotFree::of(&e).says(Kind::Key, &name));
            let suggest = tag_rows::for_vault(&state, &session, &vault).await;
            Ok(create_page(shell, vault, (f, suggest), errors))
        }
        Err(e) if f.hsm && is_hsm_refusal(&e) => {
            let errors = FieldErrors::one(
                "key_type",
                "This vault can't make HSM-protected keys. It needs the Premium tier. Untick HSM, or use a Premium vault.",
            );
            let suggest = tag_rows::for_vault(&state, &session, &vault).await;
            Ok(create_page(shell, vault, (f, suggest), errors))
        }
        Err(e) => match rejection_message(&e) {
            Some(m) => {
                let suggest = tag_rows::for_vault(&state, &session, &vault).await;
                Ok(create_page_with(
                    shell,
                    vault,
                    (f, suggest),
                    FieldErrors::new(),
                    Some(m),
                ))
            }
            None => Err(write_problem(
                shell,
                &e,
                Need::ManageKeys,
                &vault_path(&vault, "/keys/-/new"),
                &vault_path(&vault, &format!("/keys/{name}")),
            )),
        },
    }
}

#[derive(Template)]
#[template(path = "keys/rotate.html")]
struct RotatePage {
    shell: Shell,
    vault: String,
    name: String,
    /// The version that is current now, posted back.
    seen: String,
    /// Whether that version is enabled.
    enabled: bool,
    /// When that version expires, if it does.
    expires: Option<String>,
    used_by: crate::routes::used_by::UsedBy,
    from: Option<String>,
}

impl RotatePage {
    fn cancel_url(&self) -> String {
        crate::auth::return_to::append_from(
            &vault_path(&self.vault, &format!("/keys/{}", self.name)),
            self.from.as_deref(),
        )
    }
}

pub(crate) async fn rotate_form(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
    Query(q): Query<crate::routes::forms::FromQuery>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    let (name, shell) = checked_name(&name, shell)?;
    let (checked, used_by) = tokio::join!(
        unmanaged_key(&state, &session, &vault, &name, shell),
        crate::routes::used_by::for_item(
            &state,
            &session,
            &vault,
            crate::routes::lifecycle::Kind::Key,
            &name
        ),
    );
    let (key, shell) = checked?;
    Ok(render(&RotatePage {
        shell,
        vault,
        name,
        seen: key.version().to_owned(),
        enabled: key.attributes.is_enabled(),
        expires: key.attributes.expires.map(dates::format_date),
        used_by,
        from: q.expiry(),
    })
    .into_response())
}

#[derive(Deserialize)]
pub(crate) struct RotateForm {
    #[serde(default)]
    csrf: String,
    /// The current version when the page was opened. A key has moved on if
    /// it's another one, so posting the page twice, or after a colleague
    /// rotated the key, doesn't rotate it again.
    #[serde(default)]
    seen: String,
    /// Optional expiry dashboard URL to return to after rotating.
    #[serde(default)]
    from: String,
}

pub(crate) async fn rotate(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
    Form(f): Form<RotateForm>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    let (name, shell) = checked_name(&name, shell)?;
    let shell = check_csrf(&session, &vault, &f.csrf, shell)?;
    let guard =
        crate::routes::vault_ctx::write_guard(&state, &session, &shell, Kind::Key, &vault, &name)
            .await?;
    let (key, shell) = unmanaged_key(&state, &session, &vault, &name, shell).await?;
    if key.version() != f.seen {
        crate::audit::refuse(crate::audit::Refusal::InvalidRequest);
        return Err(PageError::new(
            shell,
            Problem::new(
                StatusCode::CONFLICT,
                "This key changed since you opened it",
                format!("{name} has a new version since you opened the page, so it may already have been rotated. Nothing was changed. Check its versions, and rotate it again only if it still needs it."),
            )
            .leading_to(&vault_path(&vault, &format!("/keys/{name}")), "See the key"),
        )
        .into());
    }
    match guard
        .write(api(&state, &session, &vault).rotate(&name))
        .await
    {
        Ok(b) => {
            crate::audit::note_version(b.version());
            let short: String = b.version().chars().take(8).collect();
            let old = if key.attributes.is_enabled() {
                "Older versions still work for decrypting and verifying."
            } else {
                "The version before it is still disabled."
            };
            let new = if b.attributes.is_enabled() {
                "is now current"
            } else {
                "is now current, and disabled"
            };
            // Only the key's rotation policy gives a new version one.
            let dates = match (key.attributes.expires, b.attributes.expires) {
                (Some(_), None) => {
                    " It has no expiry date, though the version before it had one. To set one, tick the key on the list and use Set expiry date."
                }
                _ => "",
            };
            let dest = crate::auth::return_to::expiry_return(Some(&f.from))
                .unwrap_or_else(|| vault_path(&vault, &format!("/keys/{name}")));
            Ok(redirect_with(
                &state,
                &dest,
                format!("Rotated {name}. Version {short} {new}. {old}{dates}"),
            ))
        }
        Err(e) => {
            let path = vault_path(&vault, &format!("/keys/{name}"));
            Err(write_problem(shell, &e, Need::ManageKeys, &path, &path))
        }
    }
}

#[derive(Template)]
#[template(path = "keys/rotation.html")]
struct RotationPage {
    shell: Shell,
    vault: String,
    name: String,
    form: RotationForm,
    errors: FieldErrors,
    /// Parts of the current policy the form can't show.
    unsupported: Vec<String>,
    now: InMonths,
    /// Key Vault's own reason, after it refused the policy.
    azure_message: Option<String>,
    /// Set when somebody else changed the policy meanwhile.
    unsaved: Option<Unsaved>,
    from: Option<String>,
}

impl RotationPage {
    fn cancel_url(&self) -> String {
        crate::auth::return_to::append_from(
            &vault_path(&self.vault, &format!("/keys/{}", self.name)),
            self.from.as_deref(),
        )
    }
}

/// What the policy has in months or years, and about how many days that is:
/// the form shows days.
#[derive(Default)]
struct InMonths {
    rotate: Option<(String, u32)>,
    expiry: Option<(String, u32)>,
    notify: Option<(String, u32)>,
}

impl InMonths {
    fn of(p: &RotationPolicy) -> Self {
        Self {
            rotate: p.rotate_at().and_then(|r| match r {
                RotateAt::AfterCreate(d) | RotateAt::BeforeExpiry(d) => about_days(&d),
            }),
            expiry: p.expiry().and_then(about_days),
            notify: p.notify_before().and_then(about_days),
        }
    }
}

impl RotationPage {
    fn rotate_before_expiry(&self) -> bool {
        self.form.rotate_when == "expiry"
    }
}

#[derive(Deserialize, Default)]
pub(crate) struct RotationForm {
    #[serde(default)]
    pub csrf: String,
    /// `create` (count from when each version is made) or `expiry` (count
    /// back from when it expires).
    #[serde(default)]
    pub rotate_when: String,
    #[serde(default)]
    pub rotate_days: String,
    #[serde(default)]
    pub notify_before: String,
    #[serde(default)]
    pub expiry: String,
    /// Ticked to replace a policy that has parts the form can't show.
    #[serde(default)]
    pub replace: Option<String>,
    /// [`stamp`] of the policy the form was filled in from.
    #[serde(default)]
    pub seen: String,
    /// Optional expiry dashboard URL to return to after saving.
    #[serde(default)]
    pub from: String,
}

impl RotationForm {
    /// The form as it would be filled in from `p`.
    pub(crate) fn from_policy(p: &RotationPolicy) -> Self {
        let show = |d: Option<u32>| d.map(|d| d.to_string()).unwrap_or_default();
        if p.is_key_vault_default() {
            return Self {
                rotate_when: "create".into(),
                seen: stamp(p),
                ..Self::default()
            };
        }
        let (rotate_when, rotate_days) = match p.rotate_at() {
            Some(RotateAt::BeforeExpiry(d)) => ("expiry", show(iso_days(&d))),
            Some(RotateAt::AfterCreate(d)) => ("create", show(iso_days(&d))),
            None => ("create", String::new()),
        };
        Self {
            csrf: String::new(),
            rotate_when: rotate_when.into(),
            rotate_days,
            notify_before: show(p.notify_before_days()),
            expiry: show(p.expiry_days()),
            replace: None,
            seen: stamp(p),
            from: String::new(),
        }
    }
}

/// A number of days somebody typed. One left as it was (`was`) is Key
/// Vault's own, so it is taken whatever it is.
fn days_field(
    field: &'static str,
    v: &str,
    label: &str,
    min: u32,
    was: Option<u32>,
    errors: &mut FieldErrors,
) -> Option<u32> {
    match v.trim() {
        "" => None,
        s => match s.parse::<u32>() {
            Ok(d) if was == Some(d) || (min..=36_500).contains(&d) => Some(d),
            _ => {
                errors.push(
                    field,
                    format!("{label} needs a whole number of days, at least {min}."),
                );
                None
            }
        },
    }
}

/// The duration to send for a field: Key Vault's original string if the
/// person left the number as it was shown, so `P18M` stays `P18M`, else
/// whole days.
fn keep_or_days(original: Option<&str>, typed: Option<u32>) -> Option<String> {
    let typed = typed?;
    match original {
        Some(o) if iso_days(o) == Some(typed) => Some(o.to_owned()),
        _ => Some(format!("P{typed}D")),
    }
}

/// Key Vault's rotation policy limits, from "Configure cryptographic key
/// auto-rotation in Azure Key Vault": expiry at least 28 days, triggers at
/// least 7 days, and a rotate trigger at least 7 days before expiry.
pub(crate) const MIN_EXPIRY_DAYS: u32 = 28;
pub(crate) const MIN_TRIGGER_DAYS: u32 = 7;
pub(crate) const MIN_GAP_DAYS: u32 = 7;

/// Check the rotation form against Key Vault's rules and build the policy
/// to save. `current` is the policy as Key Vault has it now: fields left
/// as they were keep its original durations, and a policy with parts the
/// form can't show is only replaced when the person ticks the box.
pub(crate) fn build_rotation(
    f: &RotationForm,
    current: &RotationPolicy,
) -> Result<RotationPolicy, FieldErrors> {
    let mut errors = FieldErrors::new();
    let before_expiry = match f.rotate_when.as_str() {
        "" | "create" => false,
        "expiry" => true,
        _ => {
            errors.push("rotate_days", "Pick when to rotate from the list.");
            false
        }
    };
    let original_rotate = current.rotate_at().and_then(|r| match (r, before_expiry) {
        (RotateAt::AfterCreate(d), false) | (RotateAt::BeforeExpiry(d), true) => Some(d),
        _ => None,
    });
    let original_notify = (!current.is_key_vault_default())
        .then(|| current.notify_before())
        .flatten();
    let was_rotate = original_rotate.as_deref().and_then(iso_days);
    let was_notify = original_notify.and_then(iso_days);
    let was_expiry = current.expiry_days();
    let rotate = days_field(
        "rotate_days",
        &f.rotate_days,
        "Number of days",
        MIN_TRIGGER_DAYS,
        was_rotate,
        &mut errors,
    );
    let notify = days_field(
        "notify_before",
        &f.notify_before,
        "Send a near-expiry event",
        MIN_TRIGGER_DAYS,
        was_notify,
        &mut errors,
    );
    let expiry = days_field(
        "expiry",
        &f.expiry,
        "Each version expires after",
        MIN_EXPIRY_DAYS,
        was_expiry,
        &mut errors,
    );
    // Key Vault has two that were left alone together already, and counts
    // months by the calendar, which Keyring can't.
    let same_expiry = expiry == was_expiry;
    match (rotate, expiry, before_expiry) {
        (Some(_), Some(_), _) if same_expiry && rotate == was_rotate => {}
        (Some(_), None, true) => errors.push("rotate_days", "Rotating before expiry counts back from expiry, so set an expiry too."),
        (Some(r), Some(e), false) if r.saturating_add(MIN_GAP_DAYS) > e => errors.push("rotate_days", format!(
                "Rotate the key at least {MIN_GAP_DAYS} days before it expires: pick {} days or fewer, or a longer expiry.",
                e.saturating_sub(MIN_GAP_DAYS)
            )),
        (Some(r), Some(e), true) if r.saturating_add(MIN_GAP_DAYS) > e => errors.push("rotate_days", format!(
                "Key Vault needs each version to last at least {MIN_GAP_DAYS} days before it rotates: pick {} days or fewer, or a longer expiry.",
                e.saturating_sub(MIN_GAP_DAYS)
            )),
        _ => {}
    }
    if notify.is_some() && expiry.is_none() {
        errors.push(
            "notify_before",
            "Notifications count back from expiry, so set an expiry too.",
        );
    }
    if let (Some(n), Some(e)) = (notify, expiry)
        && n >= e
        && !(same_expiry && notify == was_notify)
    {
        errors.push("notify_before", "Pick fewer days than the expiry.");
    }
    if !current.unsupported().is_empty() && f.replace.is_none() {
        errors.push("replace", "This key's policy has parts the form can't show. Tick the box to replace the whole policy with what's on this page.");
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let rotate = keep_or_days(original_rotate.as_deref(), rotate).map(|d| {
        if before_expiry {
            RotateAt::BeforeExpiry(d)
        } else {
            RotateAt::AfterCreate(d)
        }
    });
    Ok(RotationPolicy::from_parts(
        rotate,
        keep_or_days(original_notify, notify),
        keep_or_days(current.expiry(), expiry),
    ))
}

#[allow(clippy::too_many_arguments)]
fn rotation_page(
    shell: Shell,
    vault: String,
    name: String,
    form: RotationForm,
    errors: FieldErrors,
    current: &RotationPolicy,
    azure_message: Option<String>,
    unsaved: Option<Unsaved>,
) -> axum::response::Response {
    let from = crate::auth::return_to::expiry_return(Some(&form.from));
    let status = if let Some(u) = &unsaved {
        u.status()
    } else if errors.is_empty() && azure_message.is_none() {
        StatusCode::OK
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    (
        status,
        render(&RotationPage {
            shell,
            vault,
            name,
            form,
            errors,
            unsupported: current.unsupported(),
            now: InMonths::of(current),
            azure_message,
            unsaved,
            from,
        }),
    )
        .into_response()
}

pub(crate) async fn rotation_form(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
    Query(q): Query<crate::routes::forms::FromQuery>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    let (name, shell) = checked_name(&name, shell)?;
    let keys = api(&state, &session, &vault);
    let (checked, policy_res) = tokio::join!(
        unmanaged_key(&state, &session, &vault, &name, shell),
        keys.rotation_policy(&name),
    );
    let (_, shell) = checked?;
    let p = match policy_res {
        Ok(p) => p,
        Err(e) => {
            return Err(azure_problem(
                shell,
                &e,
                Need::ManageKeys,
                &vault_path(&vault, &format!("/keys/{name}")),
            ));
        }
    };
    let mut form = RotationForm::from_policy(&p);
    if let Some(f) = q.expiry() {
        form.from = f;
    }
    Ok(rotation_page(
        shell,
        vault,
        name,
        form,
        FieldErrors::new(),
        &p,
        None,
        None,
    ))
}

pub(crate) async fn save_rotation(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
    Form(f): Form<RotationForm>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    let (name, shell) = checked_name(&name, shell)?;
    let shell = check_csrf(&session, &vault, &f.csrf, shell)?;
    let keys = api(&state, &session, &vault);
    let check = Kind::Key.item_url(&vault, &name);
    let claimed =
        crate::routes::vault_ctx::try_guard(&state, &session, Kind::Key, &vault, &name, &check);
    let guard = match claimed.await {
        Ok(guard) => guard,
        // The form as it was sent. What it reads is only for the page: the event
        // is about what couldn't be sent.
        Err(problem) => {
            return match crate::audit::aside(keys.rotation_policy(&name)).await {
                Ok(p) => Ok(rotation_page(
                    shell,
                    vault,
                    name,
                    f,
                    FieldErrors::new(),
                    &p,
                    None,
                    Some(Unsaved::NotSent(problem)),
                )),
                Err(_) => Err(PageError::new(shell, *problem).into()),
            };
        }
    };
    let (_, shell) = unmanaged_key(&state, &session, &vault, &name, shell).await?;
    let path = vault_path(&vault, &format!("/keys/{name}/rotation"));
    // Read the policy as it is now, so unchanged fields keep Key Vault's
    // own durations.
    let current = match keys.rotation_policy(&name).await {
        Ok(p) => p,
        Err(e) => return Err(azure_problem(shell, &e, Need::ManageKeys, &path)),
    };
    if f.seen != stamp(&current) {
        crate::audit::refuse(crate::audit::Refusal::InvalidRequest);
        let mut now = RotationForm::from_policy(&current);
        now.from = f.from.clone();
        let counts = |f: &RotationForm| match f.rotate_when.as_str() {
            "expiry" => "days before each version expires",
            _ => "days after each version is made",
        };
        let rotate = |f: &RotationForm| match f.rotate_days.trim() {
            "" => String::new(),
            days => format!("{days} {}", counts(f)),
        };
        let had = Outdated::default()
            .field("Rotate", &rotate(&f), &rotate(&now))
            .field("Each version expires after", &f.expiry, &now.expiry)
            .field(
                "Send a near-expiry event",
                &f.notify_before,
                &now.notify_before,
            );
        return Ok(rotation_page(
            shell,
            vault,
            name,
            now,
            FieldErrors::new(),
            &current,
            None,
            Some(Unsaved::Outdated(had)),
        ));
    }
    let policy = match build_rotation(&f, &current) {
        Ok(p) => p,
        Err(errors) => {
            return Ok(rotation_page(
                shell, vault, name, f, errors, &current, None, None,
            ));
        }
    };
    match guard.write(keys.set_rotation_policy(&name, &policy)).await {
        Ok(_) => {
            let dest = crate::auth::return_to::expiry_return(Some(&f.from))
                .unwrap_or_else(|| vault_path(&vault, &format!("/keys/{name}")));
            Ok(redirect_with(
                &state,
                &dest,
                format!("Saved the rotation policy for {name}."),
            ))
        }
        Err(e) => match rejection_message(&e) {
            Some(m) => Ok(rotation_page(
                shell,
                vault,
                name,
                f,
                FieldErrors::new(),
                &current,
                Some(m),
                None,
            )),
            None => Err(write_problem(shell, &e, Need::ManageKeys, &path, &path)),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const R: crate::owner::Rules<'static> = crate::owner::Rules::OFF;

    fn pairs(v: &[(&str, &str)]) -> CreateForm {
        CreateForm::from_pairs(v.iter().map(|(a, b)| ((*a).into(), (*b).into())).collect())
    }

    #[test]
    fn defaults_in_one_step() {
        let (name, body) = build(&pairs(&[("name", "app-key")]), 0, R).unwrap();
        assert_eq!(name, "app-key");
        assert_eq!(body.kty, "RSA");
        assert_eq!(body.key_size, Some(3072));
        assert_eq!(body.key_ops.len(), 6);
        let (_, body) = build(&pairs(&[("name", "sig"), ("key_type", "EC-P-256")]), 0, R).unwrap();
        assert_eq!(body.crv.as_deref(), Some("P-256"));
        assert_eq!(body.key_ops, vec!["sign", "verify"]);
    }

    #[test]
    fn options_and_errors() {
        let (_, body) = build(
            &pairs(&[
                ("name", "k"),
                ("hsm", "on"),
                ("ops", "wrapKey"),
                ("ops", "unwrapKey"),
            ]),
            0,
            R,
        )
        .unwrap();
        assert_eq!(body.kty, "RSA-HSM");
        assert_eq!(body.key_ops, vec!["wrapKey", "unwrapKey"]);
        let e = build(
            &pairs(&[("name", "k"), ("key_type", "EC-P-256"), ("ops", "encrypt")]),
            0,
            R,
        )
        .err()
        .unwrap();
        assert!(e[0].message.contains("EC keys can only sign"));
        let e = build(
            &pairs(&[
                ("name", "bad name"),
                ("key_type", "DSA"),
                ("expires", "2000-01-01"),
            ]),
            1_790_000_000,
            R,
        )
        .err()
        .unwrap();
        let fields: Vec<_> = e.iter().map(|x| x.field).collect();
        assert_eq!(fields, vec!["name", "key_type", "expires"]);
    }

    fn rf(when: &str, r: &str, n: &str, e: &str) -> RotationForm {
        RotationForm {
            csrf: String::new(),
            rotate_when: when.into(),
            rotate_days: r.into(),
            notify_before: n.into(),
            expiry: e.into(),
            replace: None,
            seen: String::new(),
            from: String::new(),
        }
    }

    fn policy(v: serde_json::Value) -> RotationPolicy {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn rotation_rules() {
        let none = RotationPolicy::default();
        let f = |r: &str, n: &str, e: &str| rf("create", r, n, e);
        assert!(build_rotation(&f("90", "30", "365"), &none).is_ok());
        assert!(
            build_rotation(&f("", "", ""), &none)
                .unwrap()
                .lifetime_actions
                .is_empty()
        );
        assert_eq!(
            build_rotation(&f("400", "", "365"), &none).err().unwrap()[0].field,
            "rotate_days"
        );
        assert_eq!(
            build_rotation(&f("", "30", ""), &none).err().unwrap()[0].field,
            "notify_before"
        );
        assert_eq!(
            build_rotation(&f("3", "", ""), &none).err().unwrap()[0].field,
            "rotate_days"
        );
        assert_eq!(
            build_rotation(&f("", "", "10"), &none).err().unwrap()[0].field,
            "expiry"
        );
    }

    #[test]
    fn rotate_needs_a_seven_day_gap_before_expiry() {
        let none = RotationPolicy::default();
        let e = build_rotation(&rf("create", "85", "", "90"), &none)
            .err()
            .unwrap();
        assert_eq!(e[0].field, "rotate_days");
        assert!(
            e[0].message.contains("83 days or fewer"),
            "{}",
            e[0].message
        );
        assert!(build_rotation(&rf("create", "83", "", "90"), &none).is_ok());
        assert!(build_rotation(&rf("expiry", "85", "", "90"), &none).is_err());
        assert!(build_rotation(&rf("expiry", "30", "", "90"), &none).is_ok());
        assert!(
            build_rotation(&rf("expiry", "30", "", ""), &none).is_err(),
            "before expiry needs an expiry"
        );
    }

    #[test]
    fn before_expiry_policies_round_trip() {
        let p = policy(serde_json::json!({
            "lifetimeActions": [
                {"trigger": {"timeBeforeExpiry": "P30D"}, "action": {"type": "Rotate"}},
                {"trigger": {"timeBeforeExpiry": "P10D"}, "action": {"type": "Notify"}}
            ],
            "attributes": {"expiryTime": "P90D"}
        }));
        let f = RotationForm::from_policy(&p);
        assert_eq!(f.rotate_when, "expiry");
        assert_eq!(f.rotate_days, "30");
        // Changing only the notify period keeps the rotate trigger.
        let mut f = f;
        f.notify_before = "14".into();
        let saved = build_rotation(&f, &p).unwrap();
        assert_eq!(
            saved.rotate_at(),
            Some(RotateAt::BeforeExpiry("P30D".into()))
        );
        assert_eq!(saved.notify_before(), Some("P14D"));
    }

    #[test]
    fn unchanged_fields_keep_key_vault_durations() {
        let p = policy(serde_json::json!({
            "lifetimeActions": [{"trigger": {"timeAfterCreate": "P1Y"}, "action": {"type": "Rotate"}}],
            "attributes": {"expiryTime": "P2Y"}
        }));
        let f = RotationForm::from_policy(&p);
        assert_eq!((f.rotate_days.as_str(), f.expiry.as_str()), ("365", "730"));
        let saved = build_rotation(&f, &p).unwrap();
        assert_eq!(saved, p, "open and save changes nothing");
        let mut changed = RotationForm::from_policy(&p);
        changed.expiry = "800".into();
        let saved = build_rotation(&changed, &p).unwrap();
        assert_eq!(saved.expiry(), Some("P800D"));
        assert_eq!(saved.rotate_at(), Some(RotateAt::AfterCreate("P1Y".into())));
    }

    #[test]
    fn policies_the_form_cant_show_need_replace() {
        let p = policy(serde_json::json!({
            "lifetimeActions": [{"trigger": {"timeAfterCreate": "PT48H"}, "action": {"type": "Rotate"}}]
        }));
        let f = RotationForm::from_policy(&p);
        assert_eq!(f.rotate_days, "");
        let e = build_rotation(&f, &p).err().unwrap();
        assert_eq!(e[0].field, "replace");
        let mut f = f;
        f.replace = Some("on".into());
        assert!(build_rotation(&f, &p).is_ok());
    }

    /// 12 months and 365 days are as long. A policy that Key Vault holds is
    /// never too short for the form, and a number typed anew can be.
    #[test]
    fn times_left_alone_are_never_refused() {
        let p = |rotate: &str, notify: &str, expiry: &str| {
            policy(serde_json::json!({
                "lifetimeActions": [
                    {"trigger": {"timeAfterCreate": rotate}, "action": {"type": "Rotate"}},
                    {"trigger": {"timeBeforeExpiry": notify}, "action": {"type": "Notify"}},
                ],
                "attributes": {"expiryTime": expiry},
            }))
        };
        let current = p("P355D", "P3D", "P12M");
        let f = RotationForm::from_policy(&current);
        let saved = build_rotation(&f, &current).expect("left alone");
        assert_eq!(saved.expiry(), Some("P12M"));
        assert_eq!(saved.notify_before(), Some("P3D"));
        // Another field changed: the others are still what they were.
        let with = |change: &dyn Fn(&mut RotationForm)| {
            let mut f = RotationForm::from_policy(&current);
            change(&mut f);
            build_rotation(&f, &current).map_err(|e| e[0].field)
        };
        assert!(with(&|f| f.rotate_days = "300".into()).is_ok());
        assert_eq!(
            with(&|f| f.notify_before = "4".into()).err(),
            Some("notify_before")
        );
        assert_eq!(
            with(&|f| f.rotate_days = "360".into()).err(),
            Some("rotate_days")
        );
        assert_eq!(
            with(&|f| f.expiry = "360".into()).err(),
            Some("rotate_days")
        );
        // The same number, counted from the other end, is a new time.
        let short = p("P5D", "P7D", "P90D");
        let mut f = RotationForm::from_policy(&short);
        assert!(build_rotation(&f, &short).is_ok());
        f.rotate_when = "expiry".into();
        assert_eq!(
            build_rotation(&f, &short).err().unwrap()[0].field,
            "rotate_days"
        );
    }

    #[test]
    fn key_vault_default_policy_saves_untouched() {
        let p = policy(serde_json::json!({
            "lifetimeActions": [{"trigger": {"timeBeforeExpiry": "P30D"}, "action": {"type": "Notify"}}],
            "attributes": {}
        }));
        let f = RotationForm::from_policy(&p);
        assert_eq!(f.notify_before, "", "default shown as no policy");
        assert!(
            build_rotation(&f, &p).is_ok(),
            "Save on an untouched form works"
        );
    }

    #[test]
    fn hsm_refusal_is_matched_narrowly() {
        let e = |status: u16, code: &str| AzureError::Status {
            status,
            code: Some(code.into()),
            message: Some("Hardware key operation not allowed on standard vault".into()),
            inner_message: None,
        };
        assert!(is_hsm_refusal(&e(403, "HardwareKeysNotSupported")));
        assert!(!is_hsm_refusal(&e(403, "Forbidden")), "a missing role");
        assert!(!is_hsm_refusal(&e(400, "BadParameter")));
    }
}
