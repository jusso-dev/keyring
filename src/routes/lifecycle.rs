//! Delete, recover and purge pieces shared by secrets, certificates and
//! keys.
//!
//! Every delete needs the item's name typed and checked on the server.
//! Purge is refused on the server unless `KEYRING_ALLOW_PURGE=true`, and on
//! vaults with purge protection.

pub(crate) mod handlers;

use std::collections::BTreeMap;

use askama::Template;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use crate::AppState;
use crate::auth::CurrentSession;
use crate::azure::AzureError;
use crate::azure::secrets::Attributes;
use crate::azure::soft_delete::DeletedItem;
use crate::dates;
use crate::routes::assets::render;
use crate::routes::confirm::{self, ConfirmForm, ConfirmView};
use crate::routes::error::{Halt, PageError, Problem};
use crate::routes::flash;
use crate::routes::hints::{Action, Hints};
use crate::routes::paging::{Pager, paginate};
use crate::routes::shell::Shell;
use crate::routes::vault_ctx::{vault_path, write_problem};

/// What kind of item, for wording and URLs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Secret,
    Certificate,
    Key,
}

impl Kind {
    pub(crate) fn noun(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Certificate => "certificate",
            Self::Key => "key",
        }
    }

    /// What somebody does to read one, after "when somebody". Empty for a
    /// key. Downloading an exportable private key is a certificate action.
    pub(crate) fn read_in_words(self) -> &'static str {
        match self {
            Self::Secret => "shows or copies the value",
            Self::Certificate => "downloads the private key",
            Self::Key => "",
        }
    }

    pub(crate) fn plural(self) -> &'static str {
        match self {
            Self::Secret => "secrets",
            Self::Certificate => "certificates",
            Self::Key => "keys",
        }
    }

    /// URL prefix below the vault, `/secrets`, `/certificates` or `/keys`.
    pub(crate) fn base(self) -> &'static str {
        match self {
            Self::Secret => "/secrets",
            Self::Certificate => "/certificates",
            Self::Key => "/keys",
        }
    }

    /// The nav section the item's pages sit under.
    pub(crate) fn section(self) -> crate::routes::shell::Section {
        use crate::routes::shell::Section;
        match self {
            Self::Secret => Section::Secrets,
            Self::Certificate => Section::Certificates,
            Self::Key => Section::Keys,
        }
    }

    /// The list of this kind in `vault`, `/v/<vault>/secrets`.
    pub(crate) fn list_url(self, vault: &str) -> String {
        vault_path(vault, self.base())
    }

    /// The item's own page.
    pub(crate) fn item_url(self, vault: &str, name: &str) -> String {
        vault_path(vault, &format!("{}/{name}", self.base()))
    }

    /// A fixed page of this kind, such as `/v/<vault>/secrets/-/new`. Fixed
    /// pages sit under `/-/`, which can't be an item: Key Vault names start
    /// with a letter.
    pub(crate) fn page_url(self, vault: &str, page: &str) -> String {
        vault_path(vault, &format!("{}/-/{page}", self.base()))
    }

    /// The deleted list.
    pub(crate) fn deleted_list_url(self, vault: &str) -> String {
        self.page_url(vault, "deleted")
    }

    /// One deleted item's page.
    pub(crate) fn deleted_url(self, vault: &str, name: &str) -> String {
        format!("{}/{name}", self.deleted_list_url(vault))
    }

    /// The role that allows delete, recover and purge.
    fn officer_role(self) -> &'static str {
        match self {
            Self::Secret => "Key Vault Secrets Officer",
            Self::Certificate => "Key Vault Certificates Officer",
            Self::Key => "Key Vault Crypto Officer",
        }
    }

    fn delete_effect(self) -> &'static str {
        match self {
            Self::Secret => "Apps using it will stop being able to read it straight away.",
            Self::Certificate => {
                "Its key and backing secret go with it, and apps using it lose access straight away."
            }
            Self::Key => {
                "Anything that encrypts, decrypts or signs with it will stop working straight away. Data encrypted with it can't be read until it's recovered."
            }
        }
    }

    /// What stops working when the current version is disabled.
    fn disable_effect(self) -> &'static str {
        match self {
            Self::Secret => {
                "Key Vault will refuse to hand out the current version's value. Apps that read this secret will start failing on their next read."
            }
            Self::Certificate => {
                "Key Vault will refuse to hand out the current version. Apps that read this certificate, or its key or secret, can start failing on their next read."
            }
            Self::Key => {
                "Key Vault will refuse to use the current version. Anything that encrypts, decrypts, signs or verifies with it will start failing."
            }
        }
    }
}

#[derive(Template)]
#[template(path = "confirm.html")]
struct ConfirmPage {
    shell: Shell,
    confirm: ConfirmView,
}

pub(crate) fn confirm_page(shell: Shell, confirm: ConfirmView) -> Response {
    let status = status_of(&confirm);
    (status, render(&ConfirmPage { shell, confirm })).into_response()
}

#[derive(Template)]
#[template(path = "lifecycle/delete.html")]
struct DeleteConfirmPage {
    shell: Shell,
    confirm: ConfirmView,
    used_by: crate::routes::used_by::UsedBy,
}

/// The delete confirmation, with who used the item lately under it.
pub(crate) fn delete_page(
    shell: Shell,
    confirm: ConfirmView,
    used_by: crate::routes::used_by::UsedBy,
) -> Response {
    let status = status_of(&confirm);
    let page = DeleteConfirmPage {
        shell,
        confirm,
        used_by,
    };
    (status, render(&page)).into_response()
}

/// A confirmation shown again to somebody who mistyped the name is a 422.
fn status_of(confirm: &ConfirmView) -> StatusCode {
    if confirm.error.is_some() {
        StatusCode::UNPROCESSABLE_ENTITY
    } else {
        StatusCode::OK
    }
}

#[derive(Template)]
#[template(path = "lifecycle/disable.html")]
struct DisablePage<'a> {
    shell: Shell,
    vault: &'a str,
    kind: Kind,
    name: &'a str,
    effect: &'static str,
    about: About,
    used_by: crate::routes::used_by::UsedBy,
    /// The one the page is about, for the form to say.
    version: String,
    from: Option<String>,
}

impl DisablePage<'_> {
    fn cancel_url(&self) -> String {
        crate::auth::return_to::append_from(
            &self.kind.item_url(self.vault, self.name),
            self.from.as_deref(),
        )
    }
}

/// The confirmation before a disable. Disabling can break apps as fast as
/// a delete, so it is never one click. The form posts to the existing
/// `enabled` route.
#[allow(clippy::too_many_arguments)]
pub(crate) fn disable_page(
    shell: Shell,
    vault: &str,
    kind: Kind,
    name: &str,
    version: String,
    about: About,
    used_by: crate::routes::used_by::UsedBy,
    from: Option<String>,
) -> Response {
    render(&DisablePage {
        shell,
        vault,
        kind,
        name,
        effect: kind.disable_effect(),
        about,
        used_by,
        version,
        from,
    })
    .into_response()
}

/// How long a deleted item can be recovered for, and whether it can be
/// purged early. Read from the item's own attributes, so it needs no extra
/// call to Azure.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Recovery {
    /// The vault's retention period, when Key Vault sent it.
    pub days: Option<u32>,
    /// True when the vault has purge protection.
    pub purge_protected: bool,
    /// True when Key Vault reported a purgeable recovery level (purge protection is off).
    pub purgeable: bool,
}

impl Recovery {
    /// From an item's `recoveryLevel` and `recoverableDays`.
    ///
    /// Key Vault's recovery levels include "Purgeable" only when a purge is
    /// possible: `Recoverable` and `CustomizedRecoverable` (with or without
    /// `+ProtectedSubscription`) mean purge protection is on. See
    /// <https://learn.microsoft.com/rest/api/keyvault/secrets/get-secret/get-secret#deletionrecoverylevel>.
    /// An unknown level is treated as purgeable for showing the purge option,
    /// and Key Vault has the final say.
    pub(crate) fn of(a: &Attributes) -> Self {
        Self::new(a.recovery_level.as_deref(), a.recoverable_days)
    }

    fn new(level: Option<&str>, days: Option<u32>) -> Self {
        let lower = level.map(str::to_ascii_lowercase);
        let purge_protected = matches!(
            lower.as_deref(),
            Some(
                "recoverable"
                    | "recoverable+protectedsubscription"
                    | "customizedrecoverable"
                    | "customizedrecoverable+protectedsubscription"
            )
        );
        let purgeable = matches!(
            lower.as_deref(),
            Some("purgeable" | "recoverable+purgeable" | "customizedrecoverable+purgeable")
        );
        Self {
            // 0 means soft delete is off, which Key Vault no longer allows.
            // Don't promise a figure we can't trust.
            days: days.filter(|d| *d > 0),
            purge_protected,
            purgeable,
        }
    }

    /// Finishes "You can recover it ..." before a delete.
    pub(crate) fn period(&self) -> String {
        let left = self.left();
        match self.days {
            Some(_) => format!("{left} after it's deleted"),
            None => format!("{left}. Each vault sets its own, from 7 to 90 days"),
        }
    }

    /// The same, just after one.
    pub(crate) fn left(&self) -> String {
        self.days.map_or_else(
            || "until the vault's retention period ends".into(),
            |d| format!("for {}", crate::text::days(d)),
        )
    }

    /// One sentence for a detail page about what happens on delete.
    pub(crate) fn sentence(&self, kind: Kind) -> String {
        let mut s = match self.days {
            Some(1) => format!(
                "Deleted {} in this vault can be recovered for 1 day.",
                kind.plural()
            ),
            Some(d) => format!(
                "Deleted {} in this vault can be recovered for {d} days.",
                kind.plural()
            ),
            None => format!(
                "Deleted {} can be recovered until the vault's retention period ends.",
                kind.plural()
            ),
        };
        if self.purge_protected {
            s.push_str(
                " The vault has purge protection, so nobody can permanently delete one before then.",
            );
        } else if self.purgeable {
            s.push_str(
                " Purge protection is off on this vault, so someone with the Officer role can permanently delete one before then.",
            );
        } else {
            s.push_str(" Keyring couldn't confirm whether this vault has purge protection.");
        }
        s
    }
}

/// What an item says of itself, for the pages that ask before it is deleted or
/// disabled: that is where "ask this team first" has to be read.
#[derive(Debug, Clone, Default)]
pub(crate) struct About {
    pub note: String,
    pub owner: crate::owner::Display,
}

impl About {
    pub(crate) fn of(tags: &BTreeMap<String, String>) -> Self {
        Self {
            note: crate::description::display(tags),
            owner: crate::owner::OfItem::of(tags).owner_shown(),
        }
    }
}

/// What a check before a delete found out from the item.
#[derive(Debug, Clone, Default)]
pub(crate) struct Checked {
    pub recovery: Recovery,
    pub about: About,
}

impl Checked {
    pub(crate) fn of(attributes: &Attributes, tags: Option<&BTreeMap<String, String>>) -> Self {
        Self {
            recovery: Recovery::of(attributes),
            about: tags.map(About::of).unwrap_or_default(),
        }
    }
}

/// The delete confirmation, with what the item says of itself and the vault's
/// real retention period.
pub(crate) fn delete_view(kind: Kind, vault: &str, name: &str, found: Checked) -> ConfirmView {
    let purge_note = if found.recovery.purgeable {
        " Purge protection is off on this vault, so someone with the Officer role can permanently delete it before then."
    } else if !found.recovery.purge_protected {
        " Keyring couldn't confirm whether this vault has purge protection."
    } else {
        ""
    };
    ConfirmView {
        heading: format!("Delete {name} in {vault}?"),
        about: found.about,
        warning: format!(
            "{name} will move to deleted {}. {} You can recover it {}.{purge_note}",
            kind.plural(),
            kind.delete_effect(),
            found.recovery.period()
        ),
        expected: name.to_owned(),
        action: format!("{}/delete", kind.item_url(vault, name)),
        button: format!("Delete {}", kind.noun()),
        cancel_url: kind.item_url(vault, name),
        second_warning: None,
        error: None,
        reveals: false,
        seen: String::new(),
    }
}

pub(crate) fn purge_view(kind: Kind, vault: &str, name: &str, seen: String) -> ConfirmView {
    ConfirmView {
        about: About::default(),
        heading: format!("Permanently delete {name}?"),
        warning: format!(
            "This permanently deletes {name} and every version of it from {vault}. It can't be recovered by you, Keyring or Microsoft."
        ),
        expected: name.to_owned(),
        action: format!("{}/purge", kind.deleted_url(vault, name)),
        button: "Permanently delete".into(),
        cancel_url: kind.deleted_url(vault, name),
        second_warning: Some(match kind {
            Kind::Secret => "Only do this if you're sure nothing needs this secret any more, or a policy requires it to be destroyed.".into(),
            Kind::Key => "Anything encrypted with this key can never be decrypted again. Only do this if you're sure.".into(),
            Kind::Certificate => "Only do this if you're sure nothing needs this certificate any more, or a policy requires it to be destroyed.".into(),
        }),
        error: None,
        reveals: false,
        seen,
    }
}

/// Check the form token and typed name. For a mistyped one, gives what to say
/// on the confirmation when it is shown again. Delete and purge both delete,
/// so the one verb fits both.
pub(crate) fn verify(
    session: &CurrentSession,
    vault: &str,
    form: &ConfirmForm,
    expected: &str,
    shell: Shell,
) -> Result<(Shell, Option<String>), Halt> {
    match confirm::verify(&session.0, vault, form, expected) {
        Ok(()) => Ok((shell, None)),
        Err(confirm::ConfirmError::StaleForm) => Err(PageError::new(
            shell,
            crate::routes::vault_ctx::stale_form_for(&session.0, vault, &form.csrf),
        )
        .into()),
        Err(confirm::ConfirmError::NameMismatch) => {
            let said = confirm::ConfirmError::mismatch(expected, "deleted");
            Ok((shell, Some(said)))
        }
    }
}

/// With purge turned off, purge routes refuse everything.
pub(crate) fn purge_allowed(state: &AppState, shell: Shell, kind: Kind) -> Result<Shell, Halt> {
    if state.config.allow_purge {
        return Ok(shell);
    }
    crate::audit::refuse(crate::audit::Refusal::PurgeDisabled);
    let role = kind.officer_role();
    Err(PageError::new(
        shell,
        Problem::new(
            StatusCode::FORBIDDEN,
            "Permanent delete is turned off",
            format!(
                "This Keyring doesn't allow permanent deletes. Deleted {} are kept until Key Vault purges them on schedule, and can be recovered until then.",
                kind.plural()
            ),
        )
        .with_hint(format!(
            "Whoever runs Keyring can turn this on with KEYRING_ALLOW_PURGE=true. You'd also need the {role} role."
        )),
    )
    .into())
}

/// The page for a purge the vault won't allow.
fn purge_protected_problem(kind: Kind, vault: &str, name: &str) -> Problem {
    Problem::new(
        StatusCode::FORBIDDEN,
        "This vault has purge protection",
        format!(
            "Nobody can permanently delete {name} before its purge date, whatever their role. Key Vault permanently deletes deleted {} once the vault's retention period ends, and they can be recovered until then.",
            kind.plural()
        ),
    )
    .leading_to(&kind.deleted_url(vault, name), "Back to its details")
}

/// Whether a failed purge was refused because of purge protection. Key
/// Vault answers 403 with a message that names it, so without this the
/// page would say a role is missing. The message is only matched, never
/// shown or logged.
fn is_purge_protection_error(err: &AzureError) -> bool {
    matches!(
        err,
        AzureError::Status { status: 403, message: Some(m), .. }
            if m.to_ascii_lowercase().contains("purge protection")
    )
}

/// The page for a deleted secret or key that belongs to a certificate. Key
/// Vault deleted it with the certificate, and brings it back or destroys it
/// the same way.
fn deleted_with_certificate(shell: Shell, kind: Kind, vault: &str, name: &str) -> Halt {
    crate::audit::refuse(crate::audit::Refusal::ManagedItem);
    PageError::new(
        shell,
        Problem::new(
            StatusCode::FORBIDDEN,
            match kind {
                Kind::Key => "This key belongs to a certificate",
                _ => "This secret belongs to a certificate",
            },
            format!(
                "It was deleted with the certificate {name}. Recover or permanently delete the certificate, and Key Vault does the same to this {}.",
                kind.noun()
            ),
        )
        .leading_to(
            &Kind::Certificate.deleted_url(vault, name),
            "Open the deleted certificate",
        ),
    )
    .into()
}

/// Turn a failed purge into a page, naming purge protection when that's
/// the reason.
pub(crate) fn purge_problem(
    shell: Shell,
    err: &AzureError,
    kind: Kind,
    vault: &str,
    name: &str,
    need: crate::routes::error::Need,
) -> Halt {
    if is_purge_protection_error(err) {
        PageError::new(shell, purge_protected_problem(kind, vault, name)).into()
    } else {
        write_problem(
            shell,
            err,
            need,
            &kind.deleted_url(vault, name),
            &kind.deleted_list_url(vault),
        )
    }
}

/// A deleted item, ready to show.
pub(crate) struct DeletedRow {
    pub name: String,
    pub deleted: String,
    pub purge: String,
    pub purge_note: String,
    /// Empty when the item has none, or its kind doesn't carry one.
    pub content_type: String,
    /// What the vault allows, from the deleted item's own attributes.
    pub recovery: Recovery,
    /// The secret or key behind a certificate.
    pub managed: bool,
}

impl DeletedRow {
    pub(crate) fn of(item: &DeletedItem, now: i64) -> Self {
        let purge = item.scheduled_purge_date;
        Self {
            name: item.name.clone(),
            deleted: item
                .deleted_date
                .map(dates::format_datetime)
                .unwrap_or_default(),
            purge: purge.map(dates::format_date).unwrap_or_default(),
            purge_note: purge
                .map(|p| dates::relative_days(p, now))
                .unwrap_or_default(),
            content_type: item
                .content_type
                .as_deref()
                .map(crate::text::one_line)
                .unwrap_or_default(),
            recovery: Recovery::of(&item.attributes),
            managed: item.managed,
        }
    }
}

#[derive(Template)]
#[template(path = "lifecycle/deleted.html")]
struct DeletedList {
    shell: Shell,
    vault: String,
    kind: Kind,
    rows: Vec<DeletedRow>,
    pager: Pager,
    hints: Hints,
}

/// The deleted list, one page of it.
pub(crate) fn deleted_list(
    shell: Shell,
    vault: String,
    kind: Kind,
    rows: Vec<DeletedRow>,
    page: Option<usize>,
    hints: Hints,
) -> Response {
    let (rows, pager) = deleted_page(kind, &vault, rows, page);
    render(&DeletedList {
        shell,
        vault,
        kind,
        rows,
        pager,
        hints,
    })
    .into_response()
}

/// One page of a deleted list, with links to the others.
pub(crate) fn deleted_page<T>(
    kind: Kind,
    vault: &str,
    rows: Vec<T>,
    page: Option<usize>,
) -> (Vec<T>, Pager) {
    let base = kind.deleted_list_url(vault);
    let noun = match kind {
        Kind::Secret => "deleted secrets",
        Kind::Certificate => "deleted certificates",
        Kind::Key => "deleted keys",
    };
    paginate(rows, page, noun, |p| format!("{base}?page={p}"))
}

#[derive(Template)]
#[template(path = "lifecycle/deleted_detail.html")]
struct DeletedDetail<'a> {
    shell: Shell,
    vault: String,
    kind: Kind,
    row: &'a DeletedRow,
    allow_purge: bool,
    hints: Hints,
}

impl DeletedDetail<'_> {
    /// What a recover brings back. A secret's value comes back too.
    fn restores(&self) -> &'static str {
        match self.kind {
            Kind::Secret => "with every version and its value",
            Kind::Certificate | Kind::Key => "with every version",
        }
    }

    /// Link to this vault's audit log for the deleted item over the last 31
    /// days. Omits `from` so the audit page doesn't link back to the live
    /// item URLs (which 404 while the item is deleted).
    fn audit_url(&self) -> String {
        let item: String = url::form_urlencoded::byte_serialize(self.row.name.as_bytes()).collect();
        format!(
            "{}/audit?item={item}&range=31d",
            vault_path(&self.vault, "")
        )
    }
}

pub(crate) fn deleted_detail(
    state: &AppState,
    shell: Shell,
    vault: String,
    kind: Kind,
    row: &DeletedRow,
    hints: Hints,
) -> Response {
    render(&DeletedDetail {
        shell,
        vault,
        kind,
        row,
        allow_purge: state.config.allow_purge,
        hints,
    })
    .into_response()
}

/// Why Key Vault answered 409 to making something with a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotFree {
    /// A deleted one is still kept.
    Deleted,
    Recovering,
    Deleting,
    /// A certificate request for the name is still in progress.
    Requested,
    /// Anything else, such as a secret or key a new certificate would need
    /// the name of.
    Busy,
}

impl NotFree {
    pub(crate) fn of(err: &AzureError) -> Self {
        if crate::routes::error::is_deleted_name(err) {
            return Self::Deleted;
        }
        let AzureError::Status { code: Some(c), .. } = err else {
            return Self::Busy;
        };
        match c.to_ascii_lowercase().as_str() {
            "objectisbeingrecovered" => Self::Recovering,
            "objectisbeingdeleted" => Self::Deleting,
            _ => Self::Busy,
        }
    }

    pub(crate) fn says(self, kind: Kind, name: &str) -> String {
        let (noun, plural) = (kind.noun(), kind.plural());
        match self {
            Self::Deleted => format!(
                "A deleted {noun} called {name} is still being kept. Recover it from deleted {plural}, or pick another name."
            ),
            Self::Recovering => format!(
                "A deleted {noun} called {name} is being recovered. Wait a few seconds, then open it from the list of {plural}."
            ),
            Self::Deleting => format!(
                "A {noun} called {name} is being deleted. Wait a minute and try again, or pick another name."
            ),
            Self::Requested => format!(
                "A request for {name} hasn't finished, and Key Vault takes nothing else for that name until it has. Wait for it, or cancel it on the certificate's page."
            ),
            Self::Busy if kind == Kind::Certificate => format!(
                "Key Vault won't take the name {name} now. A certificate needs a secret and a key of the same name, so one of those may have it already, or it may be changing. Pick another name, or try again in a moment."
            ),
            Self::Busy => format!(
                "Key Vault is busy with a {noun} called {name}. Wait a moment and try again, or pick another name."
            ),
        }
    }
}

pub(crate) fn redirect_with(state: &AppState, to: &str, message: String) -> Response {
    flash::redirect_success(state, to, message)
}

/// After a recover. Key Vault accepts a recover at once but the item can
/// take a few seconds to be readable, so go to the deleted list rather
/// than a detail page that may still say "not found". Keyring doesn't
/// poll; the message says to wait.
pub(crate) fn recovered(state: &AppState, kind: Kind, vault: &str, name: &str) -> Response {
    let extra = match kind {
        Kind::Secret => ", with its value and versions",
        Kind::Certificate | Kind::Key => ", with every version",
    };
    redirect_with(
        state,
        &kind.deleted_list_url(vault),
        format!(
            "Recovering {name}{extra}. It can take a few seconds to show in {}. Refresh that list if it isn't there yet.",
            kind.plural()
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_that_isnt_free_says_why() {
        let conflict = |code: Option<&str>| AzureError::Status {
            status: 409,
            code: code.map(str::to_owned),
            message: None,
            inner_message: None,
        };
        for (code, why, says) in [
            (
                Some("ObjectIsDeletedButRecoverable"),
                NotFree::Deleted,
                "A deleted key called k is still being kept. Recover it from deleted keys, or pick another name.",
            ),
            (
                Some("ObjectIsBeingRecovered"),
                NotFree::Recovering,
                "is being recovered",
            ),
            (
                Some("ObjectIsBeingDeleted"),
                NotFree::Deleting,
                "is being deleted",
            ),
            (
                Some("Conflict"),
                NotFree::Busy,
                "Key Vault is busy with a key called k",
            ),
            (None, NotFree::Busy, "try again"),
        ] {
            assert_eq!(NotFree::of(&conflict(code)), why, "{code:?}");
            let said = why.says(Kind::Key, "k");
            assert!(said.contains(says), "{said}");
        }
        let old = AzureError::Status {
            status: 409,
            code: Some("Conflict".into()),
            message: Some("Secret x is currently in a deleted but recoverable state".into()),
            inner_message: None,
        };
        assert_eq!(NotFree::of(&old), NotFree::Deleted, "no inner code");
        assert!(
            NotFree::Requested
                .says(Kind::Certificate, "c")
                .starts_with("A request for c hasn't finished")
        );
    }

    #[test]
    fn recovery_levels() {
        for (level, protected, purgeable) in [
            (Some("Recoverable+Purgeable"), false, true),
            (Some("CustomizedRecoverable+Purgeable"), false, true),
            (Some("Purgeable"), false, true),
            (Some("Recoverable"), true, false),
            (Some("Recoverable+ProtectedSubscription"), true, false),
            (Some("CustomizedRecoverable"), true, false),
            (
                Some("CustomizedRecoverable+ProtectedSubscription"),
                true,
                false,
            ),
            (Some("SomeUnknownFutureLevel"), false, false),
            (Some("NotPurgeable"), false, false),
            (Some("recoverable"), true, false),
            (Some("recoverable+purgeable"), false, true),
            (Some(""), false, false),
            (None, false, false),
        ] {
            let r = Recovery::new(level, None);
            assert_eq!(r.purge_protected, protected, "{level:?}");
            assert_eq!(r.purgeable, purgeable, "{level:?}");
        }
    }

    #[test]
    fn retention_wording() {
        let seven = Recovery::new(Some("CustomizedRecoverable+Purgeable"), Some(7));
        assert_eq!(seven.period(), "for 7 days after it's deleted");
        let unknown = Recovery::new(None, Some(0));
        assert_eq!(unknown.days, None);
        assert!(unknown.period().contains("7 to 90 days"));
        let found = Checked {
            recovery: seven,
            ..Checked::default()
        };
        let view = delete_view(Kind::Secret, "kv", "db", found);
        assert!(view.warning.contains("for 7 days"), "{}", view.warning);
        assert!(!view.warning.contains("usually 90"));
        let s = Recovery::new(Some("Recoverable"), Some(90)).sentence(Kind::Key);
        assert!(
            s.contains("90 days") && s.contains("purge protection"),
            "{s}"
        );
    }

    #[test]
    fn purge_protection_is_spotted_in_the_error() {
        let protected = AzureError::Status {
            status: 403,
            code: Some("Forbidden".into()),
            message: Some("Operation \"purge\" is not allowed because purge protection is enabled for this vault.".into()),
            inner_message: None,
        };
        assert!(is_purge_protection_error(&protected));
        let role = AzureError::Status {
            status: 403,
            code: Some("Forbidden".into()),
            message: Some("Caller is not authorised".into()),
            inner_message: None,
        };
        assert!(!is_purge_protection_error(&role));
    }
}
