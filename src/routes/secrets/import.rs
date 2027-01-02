//! Import secrets from a `.env` or CSV file.
//!
//! Like a certificate upload: the file is read into memory and shown as a
//! preview of names (never values). The secrets wait in the server-side
//! session, as [`Secret`](crate::secret::Secret)s that are zeroised when dropped, until the person
//! imports them, starts again, or 10 minutes pass. On import each one is
//! written as the person, four at a time, and a results page shows what
//! happened to each. There is deliberately no export.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use askama::Template;
use axum::Form;
use axum::extract::{Multipart, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::AppState;
use crate::audit::{Action, ItemEvents, Outcome};
use crate::auth::CurrentSession;
use crate::auth::crypto::random_token;
use crate::auth::session::{PendingImport, PendingSecret, SkippedSecret};
use crate::azure::AzureError;
use crate::azure::secrets::{Attributes, SecretItem, SecretsApi, SetSecret, is_managed, now_ts};
use crate::dates;
use crate::routes::assets::render;
use crate::routes::error::{Need, PageError, PageResult, Problem};
use crate::routes::flash;
use crate::routes::forms::{FieldErrors, sent_already};
use crate::routes::lifecycle::{Kind, NotFree};
use crate::routes::secrets::form::Properties;
use crate::routes::secrets::reveal::no_store;
use crate::routes::shell::Shell;
use crate::routes::vault_ctx::{azure_problem, check_csrf, vault_path};

use super::import_file::{self, Format, MAX_FILE_BYTES, MAX_ROWS};
use super::{api, current_vault};

use crate::azure::write_lock::NoClaim;
use crate::routes::batch::{self, Deadlines, Failure, Ran};

const IMPORT_PATH: &str = "/secrets/-/import";

/// A row whose value misses `KEYRING_PASSWORD_POLICY`. Fixed words: no
/// rule, no length, nothing about the value.
pub(crate) const POLICY_PROBLEM: &str = "Its value doesn't meet Keyring's password policy.";
/// The problem for a row with no owner while `KEYRING_REQUIRE_OWNER` is on.
pub(crate) const OWNER_PROBLEM: &str = "It has no owner, and Keyring is set to need one. Add an owner column with an address for each row.";

#[derive(Template)]
#[template(path = "secrets/import.html")]
struct ImportPage {
    shell: Shell,
    vault: String,
    errors: FieldErrors,
    max_kb: usize,
    max_rows: usize,
}

/// What will happen to one row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Plan {
    New,
    NewVersion,
    /// A deleted secret with this name can still be recovered.
    BlockedDeleted,
    /// The name belongs to a certificate.
    BlockedManaged,
    /// The row itself has a problem.
    Invalid,
}

pub(crate) struct PreviewRow {
    pub line: usize,
    pub original: String,
    pub name: String,
    pub plan: Plan,
    pub why: String,
    pub content_type: String,
    pub expires: String,
    /// Tags, without the description, owner and notify.
    pub tags: Vec<(String, String)>,
    pub description: String,
    pub owner: crate::owner::Display,
    pub notify: crate::owner::Display,
    /// It would be written without what follows a # on its line.
    pub cut: bool,
    /// The file's own row has a problem, so what looks blank may not be.
    pub unread: bool,
}

impl PreviewRow {
    fn converted(&self) -> bool {
        self.original != self.name
    }
}

#[derive(Template)]
#[template(path = "secrets/import_preview.html")]
struct PreviewPage {
    shell: Shell,
    vault: String,
    file_name: String,
    rows: Vec<PreviewRow>,
    new: usize,
    versions: usize,
    skipped: usize,
    /// Deleted secrets couldn't be listed, so a name may still be blocked.
    deleted_unknown: bool,
    import_id: String,
    /// What `KEYRING_PASSWORD_POLICY` asks for, or empty when it is off.
    policy: String,
}

impl PreviewPage {
    fn show_notify(&self) -> bool {
        self.rows.iter().any(|r| !r.notify.is_empty())
    }

    fn writes(&self) -> usize {
        self.new + self.versions
    }
}

/// How one row ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Written {
    Created,
    NewVersion,
    Skipped,
    BlockedDeleted,
    Denied,
    Failed,
    /// Not sent: Keyring ran out of time first.
    NotStarted,
    /// Sent, but Keyring stopped waiting for the answer, or Key Vault gave
    /// no clear one.
    Unknown,
}

impl Written {
    fn ok(self) -> bool {
        matches!(self, Self::Created | Self::NewVersion)
    }
}

pub(crate) struct ResultRow {
    pub line: usize,
    pub original: String,
    pub name: String,
    pub result: Written,
    pub version: String,
    pub why: String,
}

#[derive(Template)]
#[template(path = "secrets/import_results.html")]
struct ResultsPage {
    shell: Shell,
    vault: String,
    rows: Vec<ResultRow>,
    written: usize,
    not_written: usize,
    /// Rows that may or may not have been written.
    unknown: usize,
}

fn import_page(shell: Shell, vault: String, errors: FieldErrors) -> Response {
    let status = if errors.is_empty() {
        StatusCode::OK
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    no_store(
        (
            status,
            render(&ImportPage {
                shell,
                vault,
                errors,
                max_kb: MAX_FILE_BYTES / 1024,
                max_rows: MAX_ROWS,
            }),
        )
            .into_response(),
    )
}

fn too_big_message() -> String {
    format!(
        "That file is over {} KB. Split it into smaller files.",
        MAX_FILE_BYTES / 1024
    )
}

pub(crate) async fn form(
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    // A fresh form means any import waiting from before isn't wanted.
    session.0.forget_pending_import();
    Ok(import_page(shell, vault, FieldErrors::new()))
}

#[derive(Deserialize)]
pub(crate) struct StartAgain {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    cancel_id: String,
}

/// "Start again" on the preview: drop the waiting secrets and go back.
pub(crate) async fn cancel(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
    Form(f): Form<StartAgain>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    if !session.0.csrf_matches_any(&f.csrf) {
        return Err(PageError::new(shell, Problem::stale_form()).into());
    }
    // A reset during a preview has no ID yet. Once shown, cancel only that file.
    let cleared = if f.cancel_id.is_empty() {
        session.0.forget_pending_import()
    } else {
        session
            .0
            .take_pending_import(&vault, &f.cancel_id)
            .is_some()
    };
    if !cleared {
        // Opening the form again would also clear a newer preview.
        return Ok(flash::redirect_success(
            &state,
            &vault_path(&vault, "/secrets"),
            "This import preview is no longer waiting. Any newer preview is unchanged. If you pressed Import before this, look for the secrets in the list before trying again.",
        ));
    }
    let said = "Keyring has forgotten that file. Nothing was imported.";
    let form = vault_path(&vault, IMPORT_PATH);
    Ok(flash::redirect_success(&state, &form, said))
}

/// The posted form. The file is wiped when dropped.
#[derive(Default)]
struct Posted {
    csrf: String,
    file: Option<Zeroizing<Vec<u8>>>,
    file_name: String,
    too_big: bool,
}

enum ReadError {
    TooBig,
    Broken,
    /// More than one file part. The form has one.
    TwoFiles,
}

impl From<axum::extract::multipart::MultipartError> for ReadError {
    fn from(e: axum::extract::multipart::MultipartError) -> Self {
        if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
            Self::TooBig
        } else {
            Self::Broken
        }
    }
}

async fn read_multipart(mut mp: Multipart, p: &mut Posted) -> Result<(), ReadError> {
    let mut seen_file = false;
    while let Some(mut field) = mp.next_field().await? {
        let name = field.name().unwrap_or_default().to_owned();
        match name.as_str() {
            "file" => {
                if seen_file {
                    return Err(ReadError::TwoFiles);
                }
                seen_file = true;
                p.file_name = field.file_name().unwrap_or_default().to_owned();
                match crate::routes::forms::read_bounded_secret_part(&mut field, MAX_FILE_BYTES)
                    .await?
                {
                    crate::routes::forms::SecretPart::Bytes(buf) => p.file = Some(buf),
                    crate::routes::forms::SecretPart::TooBig => p.too_big = true,
                    crate::routes::forms::SecretPart::Empty => {}
                }
            }
            "csrf" => p.csrf = field.text().await?,
            _ => {}
        }
    }
    Ok(())
}

/// What's in the vault now, by lower-case name.
struct Existing {
    live: HashMap<String, bool>,
    deleted: Option<HashSet<String>>,
}

async fn existing(api: &SecretsApi<'_>) -> Result<Existing, AzureError> {
    let deleted = api.soft_delete();
    let (live_res, deleted_res) = tokio::join!(api.list(), deleted.list());
    let live = live_res?
        .into_iter()
        .map(|s| (s.name().to_ascii_lowercase(), s.managed.unwrap_or_default()))
        .collect();
    // Listing deleted secrets needs a little more than writing them. If
    // it's refused, say so on the preview, and a blocked name is reported
    // when the import is tried.
    let deleted = match deleted_res {
        Ok(d) => Some(d.iter().map(|s| s.name.to_ascii_lowercase()).collect()),
        Err(e) => {
            tracing::warn!(error = %e, "couldn't list deleted secrets for an import preview");
            None
        }
    };
    Ok(Existing { live, deleted })
}

/// What matters about the secret a row's value would go onto.
#[derive(Default)]
struct There {
    owned: bool,
    disabled: bool,
    /// The Keyring type it has. The file has one plain value, while whatever
    /// reads this secret expects its fields.
    typed: Option<String>,
}

impl There {
    fn of(current: &SecretItem) -> Self {
        let kind = crate::secret_types::classify(current.content_type.as_deref());
        Self {
            owned: crate::owner::owner_of(current.tags()).is_some(),
            disabled: !current.attributes.is_enabled(),
            typed: (kind != crate::secret_types::ContentKind::Plain).then(|| {
                let t = current.content_type.as_deref().unwrap_or_default();
                crate::secret_types::shown(t).into_owned()
            }),
        }
    }

    /// What a new version would change that the file doesn't say, or leave.
    fn note(&self) -> String {
        let mut says = Vec::new();
        if let Some(t) = &self.typed {
            says.push(format!(
                "This is a {t} secret now. The import makes it a plain one, without its fields."
            ));
        }
        if self.disabled {
            says.push("It's disabled now, and stays disabled.".into());
        }
        says.join(" ")
    }
}

pub(crate) async fn preview(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
    multipart: Multipart,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    // Read before anything else, so "Start again" or a fresh form while
    // this preview runs means its import isn't kept.
    let number = session.0.start_import();
    let mut p = Posted::default();
    let read = read_multipart(multipart, &mut p).await;
    // A body cut off at the size limit may end before the form token
    // arrived. Then all Keyring can say is that the file is too big:
    // nothing goes to Key Vault and nothing is kept.
    if matches!(read, Err(ReadError::TooBig)) && p.csrf.is_empty() {
        return Ok(import_page(
            shell,
            vault,
            FieldErrors::one("file", too_big_message()),
        ));
    }
    let shell = check_csrf(&session, &vault, &p.csrf, shell)?;
    let file_error = match (read, p.too_big, &p.file) {
        (Err(ReadError::TooBig), _, _) | (_, true, _) => Some(too_big_message()),
        (Err(ReadError::Broken), _, _) => Some("The upload didn't come through. Try again.".into()),
        (Err(ReadError::TwoFiles), _, _) => Some("Choose one file to import at a time.".into()),
        // Nothing picked has no name either.
        (Ok(()), false, None) if !p.file_name.is_empty() => {
            Some(crate::routes::forms::EMPTY_FILE.into())
        }
        (Ok(()), false, None) => Some("Choose a file to import.".into()),
        _ => None,
    };
    if let Some(m) = file_error {
        return Ok(import_page(shell, vault, FieldErrors::one("file", m)));
    }
    let bytes = p.file.as_deref().map(Vec::as_slice).unwrap_or_default();
    let rules = crate::owner::Rules::of(&state.config);
    let rows =
        match import_file::parse(bytes, Format::from_file_name(&p.file_name), now_ts(), rules) {
            Ok(rows) => rows,
            Err(m) => return Ok(import_page(shell, vault, FieldErrors::one("file", m))),
        };
    let secrets = api(&state, &session, &vault);
    let have = match existing(&secrets).await {
        Ok(e) => e,
        Err(err) => {
            return Err(azure_problem(
                shell,
                &err,
                Need::ManageSecrets,
                &vault_path(&vault, IMPORT_PATH),
            ));
        }
    };

    // The vault list omits version IDs. Resolve only reviewed replacements.
    let mut snapshots = HashMap::new();
    for chunk in rows.chunks(crate::routes::batch::CONCURRENCY) {
        let mut tasks = tokio::task::JoinSet::new();
        for row in chunk {
            let key = row.name.to_ascii_lowercase();
            if row.problem.is_none() && have.live.get(&key) == Some(&false) {
                let name = row.name.clone();
                let (state, session, vault) = (state.clone(), session.clone(), vault.clone());
                tasks.spawn(async move {
                    let versions = api(&state, &session, &vault).versions(&name).await?;
                    let there = versions.first().map(There::of).unwrap_or_default();
                    Ok::<_, AzureError>((key, head_stamp(&versions).map(|s| (s, there))))
                });
            }
        }
        while let Some(result) = tasks.join_next().await {
            match result.unwrap_or(Err(AzureError::Unreadable)) {
                Ok((name, Some(seen))) => {
                    snapshots.insert(name, seen);
                }
                Ok((_, None)) => {}
                Err(e) => {
                    return Err(azure_problem(
                        shell,
                        &e,
                        Need::ManageSecrets,
                        &vault_path(&vault, IMPORT_PATH),
                    ));
                }
            }
        }
    }
    let policy = &state.config.password_policy;
    let mut shown = Vec::with_capacity(rows.len());
    let mut pending = Vec::new();
    let mut skipped = Vec::new();
    for row in rows {
        let key = row.name.to_ascii_lowercase();
        let deleted = have.deleted.as_ref().is_some_and(|d| d.contains(&key));
        let (plan, why) = match (&row.problem, have.live.get(&key)) {
            (Some(m), _) => (Plan::Invalid, m.clone()),
            (None, Some(true)) => (
                Plan::BlockedManaged,
                "This name belongs to a certificate. Change it through the certificate.".into(),
            ),
            (None, Some(false)) if !snapshots.contains_key(&key) => (Plan::Invalid, "The secret changed while preparing the preview. Preview it again.".into()),
            (None, Some(false)) => (Plan::NewVersion, snapshots[&key].1.note()),
            (None, None) if deleted => (
                Plan::BlockedDeleted,
                "A deleted secret with this name can still be recovered. Recover or purge it first, or rename this one.".into(),
            ),
            (None, None) => (Plan::New, String::new()),
        };
        // Every row that would be written is a plain secret (a Keyring
        // content type is a row problem), so its value is a Password and
        // the policy applies. The problem names no rule and nothing about
        // the value: the preview lists every row's problem.
        // With KEYRING_REQUIRE_OWNER on, a row needs an owner unless the
        // secret it goes onto has one, which is kept.
        let writes = matches!(plan, Plan::New | Plan::NewVersion);
        let refused = if writes && policy.check("Value", &row.value).is_some() {
            Some((crate::audit::Refusal::PasswordPolicy, POLICY_PROBLEM))
        } else if writes
            && rules.require
            && crate::owner::owner_of(&row.tags).is_none()
            && !snapshots.get(&key).is_some_and(|(_, there)| there.owned)
        {
            Some((crate::audit::Refusal::OwnerRequired, OWNER_PROBLEM))
        } else {
            None
        };
        let (plan, why) = match refused {
            Some((_, m)) => (Plan::Invalid, m.to_owned()),
            None => (plan, why),
        };
        shown.push(PreviewRow {
            line: row.line,
            original: row.original.clone(),
            name: row.name.clone(),
            plan,
            why: why.clone(),
            content_type: row.content_type.clone().unwrap_or_default(),
            expires: row.expires.map(dates::format_date).unwrap_or_default(),
            tags: crate::owner::without_fields(&row.tags)
                .into_iter()
                .collect(),
            description: crate::description::of(&row.tags)
                .unwrap_or_default()
                .to_owned(),
            owner: crate::owner::Display::of_owner(
                crate::owner::owner_of(&row.tags).unwrap_or_default(),
            ),
            notify: crate::owner::Display::of(
                crate::owner::notify_of(&row.tags).unwrap_or_default(),
            ),
            cut: row.cut && matches!(plan, Plan::New | Plan::NewVersion),
            unread: row.problem.is_some(),
        });
        if matches!(plan, Plan::New | Plan::NewVersion) {
            pending.push(PendingSecret {
                line: row.line,
                original: row.original,
                name: row.name,
                value: row.value,
                content_type: row.content_type,
                expires: row.expires,
                tags: row.tags,
                expected: snapshots.remove(&key).map(|(stamp, _)| stamp),
            });
        } else {
            skipped.push(SkippedSecret {
                line: row.line,
                original: row.original,
                name: row.name,
                reason: why,
                refusal: refused.map(|(r, _)| r),
            });
        }
    }
    let count = |want: Plan| shown.iter().filter(|r| r.plan == want).count();
    let (new, versions) = (count(Plan::New), count(Plan::NewVersion));
    let import_id = random_token(16);
    let kept = session.0.set_pending_import(
        number,
        PendingImport {
            id: import_id.clone(),
            vault: vault.clone(),
            rows: pending,
            skipped,
            created: Instant::now(),
        },
    );
    if !kept {
        return Ok(import_page(
            shell,
            vault,
            FieldErrors::one(
                "file",
                "Keyring forgot this file because the import was started again. Choose the file again.",
            ),
        ));
    }
    Ok(no_store(
        render(&PreviewPage {
            shell,
            vault,
            file_name: p.file_name.clone(),
            skipped: shown.len() - new - versions,
            rows: shown,
            new,
            versions,
            deleted_unknown: have.deleted.is_none(),
            import_id,
            policy: policy.describe(),
        })
        .into_response(),
    ))
}

#[derive(Deserialize)]
pub(crate) struct ConfirmForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    import_id: String,
}

/// Write each row with `write`, [`batch::CONCURRENCY`] at a time, and say how each
/// went, in the same order. A row whose write began writes one `secret.import`
/// event (`cancelled` if Keyring stopped waiting for it). A row that never
/// reached Key Vault, because no write could start before `start`, writes no
/// event and is [`Written::NotStarted`]. Only a write cut off in flight, or
/// one Key Vault gave no clear answer to, is [`Written::Unknown`].
pub(crate) async fn write_rows<F, Fut>(
    rows: Vec<PendingSecret>,
    events: ItemEvents,
    deadlines: Deadlines,
    stopping: &crate::serve::Stopping,
    write: F,
) -> Vec<ResultRow>
where
    F: Fn(PendingSecret) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = Result<String, Failure>> + Send + 'static,
{
    let rows_as_given: Vec<_> = rows
        .iter()
        .map(|r| {
            (
                r.line,
                r.original.clone(),
                r.name.clone(),
                r.expected.is_some(),
            )
        })
        .collect();
    let items = rows.into_iter().map(|r| (r.name.clone(), r)).collect();
    batch::run_each(items, events, deadlines, stopping, write)
        .await
        .into_iter()
        .zip(rows_as_given)
        .map(|(ran, (line, original, name, exists))| {
            let mut version = String::new();
            let (result, why) = match ran {
                Ran::Done(res) => {
                    let outcome = outcome_of(&name, &res, exists);
                    if let Ok(id) = res
                        && crate::azure::secrets::is_valid_version(&id)
                    {
                        version = id;
                    }
                    outcome
                }
                Ran::Unknown => (
                    Written::Unknown,
                    "Keyring stopped waiting for Key Vault. Open the secret to see whether it was written.".into(),
                ),
                Ran::NotStarted => (
                    Written::NotStarted,
                    "Not sent: the import ran out of time, or Keyring is restarting. Import the rest in a smaller file.".into(),
                ),
            };
            ResultRow {
                line,
                original,
                name,
                result,
                why,
                version,
            }
        })
        .collect()
}

/// A fingerprint of the newest version (each one, when several were made in
/// the same second) and its metadata. `None` when there are none.
pub(crate) fn head_stamp(versions: &[crate::azure::secrets::SecretItem]) -> Option<[u8; 32]> {
    let created = versions.first()?.attributes.created;
    let mut head: Vec<_> = versions
        .iter()
        .take_while(|v| v.attributes.created == created)
        .map(|v| {
            (
                v.version(),
                v.attributes.updated,
                &v.attributes,
                &v.tags,
                &v.content_type,
                v.managed,
            )
        })
        .collect();
    head.sort_by(|a, b| a.0.cmp(b.0));
    let bytes = serde_json::to_vec(&head).expect("secret metadata is serializable");
    Some(
        ring::digest::digest(&ring::digest::SHA256, &bytes)
            .as_ref()
            .try_into()
            .expect("SHA-256 length"),
    )
}

/// What writing `name` came to, and what the results page says of it.
fn outcome_of(name: &str, res: &Result<String, Failure>, exists: bool) -> (Written, String) {
    let res = match res {
        Ok(_) => Ok(()),
        Err(Failure::InDoubt) => return (Written::Unknown, batch::in_doubt("secret")),
        Err(Failure::NotDone(e)) => Err(e),
    };
    if let Some(claim) = res.err().and_then(NoClaim::of) {
        return (Written::Failed, claim.says().into());
    }
    match res {
        Ok(()) if exists => (Written::NewVersion, String::new()),
        Ok(()) => (Written::Created, String::new()),
        Err(AzureError::Status { status: 422, code: Some(code), .. })
            if code == "TagLimit" => (
                Written::Failed,
                format!(
                    "Keeping the tags this secret already has would pass Key Vault's {} tags.",
                    crate::routes::secrets::form::MAX_TAGS
                ),
            ),
        Err(AzureError::Status { status: 422, code: Some(code), .. })
            if code == "DatesClash" => (
                Written::Failed,
                crate::routes::secrets::form::DATES_CLASH.into(),
            ),
        Err(AzureError::Status { status: 412, .. }) => (
            Written::Failed,
            "The secret has changed since the preview. Import the file again to see what it would do now.".into(),
        ),
        Err(e @ AzureError::Status { status: 409, .. }) => {
            let why = NotFree::of(e);
            let written = match why {
                NotFree::Deleted => Written::BlockedDeleted,
                _ => Written::Failed,
            };
            (written, why.says(Kind::Secret, name))
        }
        Err(e) if e.blocked_by_network() => {
            (Written::Failed, crate::azure::fanout::FIREWALL.to_owned())
        }
        Err(AzureError::Status {
            status: 401 | 403, ..
        }) => (
            Written::Denied,
            "Azure said you can't change secrets in this vault. That needs the Key Vault Secrets Officer role, or an access policy that allows it.".into(),
        ),
        Err(AzureError::Status { status: 429, .. }) => (
            Written::Failed,
            "Key Vault was too busy. Import the file again later; secrets already written get a new version.".into(),
        ),
        Err(AzureError::Status { status, .. }) => {
            (Written::Failed, format!("Key Vault answered {status}."))
        }
        Err(AzureError::Token(t)) => (Written::Failed, format!("{}.", t.in_short())),
        Err(_) => (Written::Failed, "Keyring couldn't reach Key Vault.".into()),
    }
}

pub(crate) async fn confirm(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
    Form(f): Form<ConfirmForm>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    // The token is checked before the import is taken, so a forged post
    // can't throw away someone's waiting file.
    let shell = check_csrf(&session, &vault, &f.csrf, shell)?;
    let Some(import) = session.0.take_pending_import(&vault, &f.import_id) else {
        // The results reloaded, or gone back to. "Choose the file again" would
        // have it imported twice.
        if session.0.form_is_spent(&f.import_id) {
            let secrets = vault_path(&vault, "/secrets");
            return Err(sent_already(shell, (&secrets, "See the secrets")));
        }
        crate::audit::refuse(crate::audit::Refusal::InvalidRequest);
        return Err(PageError::new(
            shell,
            Problem::new(
                StatusCode::GONE,
                "That import has expired",
                "Keyring keeps one import for up to 10 minutes. Opening Import secrets again, even in another tab or vault, signing out, or restarting Keyring clears the previous file without changing Azure Key Vault. Finish any newer import first. Check what was written before trying again.",
            )
            .returning_to(&vault_path(&vault, IMPORT_PATH)),
        )
        .into());
    };
    session.0.take_form(&import.id);
    let PendingImport { rows, skipped, .. } = import;
    // A row a Keyring-side rule refused gets its own `refused` event,
    // with the fixed reason code and nothing about the value or addresses.
    let events = ItemEvents::for_request(Action::SecretImport, state.audit_sink.clone());
    for s in &skipped {
        if let Some(r) = s.refusal {
            events.refused(&s.name, r);
        }
    }
    let azure = state.azure.clone();
    let session_arc = session.0.clone();
    let vault_url = state.config.vault_url(&vault);
    let mut out = write_rows(
        rows,
        events,
        Deadlines::STANDARD,
        &state.stopping,
        move |row: PendingSecret| {
            let azure = azure.clone();
            let session = session_arc.clone();
            let vault_url = vault_url.clone();
            async move {
                let api = SecretsApi {
                    azure: &azure,
                    session: &session,
                    vault_url,
                };
                // The secret is read again just before the write (properties
                // only), so what the row leaves blank is kept and an import
                // can't clear `keyring-reveal`.
                // Key Vault may answer an unknown name with 404 or with
                // an empty list: either way the name is free.
                let guard = azure
                    .writes
                    .acquire(&api.session.who(), &api.vault_url, &row.name)
                    .await?;
                let current = match api.versions(&row.name).await {
                    Ok(c) => c,
                    Err(AzureError::Status { status: 404, .. }) => Vec::new(),
                    Err(e) => return Err(e.into()),
                };
                if is_managed(&current) || head_stamp(&current) != row.expected {
                    crate::audit::refuse(crate::audit::Refusal::InvalidRequest);
                    if current.is_empty() && api.soft_delete().get(&row.name).await.is_ok() {
                        // What Key Vault would have said to the write.
                        return Err(AzureError::Status {
                            status: 409,
                            code: Some("ObjectIsDeletedButRecoverable".into()),
                            message: None,
                            inner_message: None,
                        }
                        .into());
                    }
                    return Err(AzureError::Status {
                        status: 412,
                        code: None,
                        message: None,
                        inner_message: None,
                    }
                    .into());
                }
                let props = Properties {
                    content_type: row.content_type,
                    attributes: Attributes {
                        expires: row.expires,
                        ..Attributes::default()
                    },
                    tags: row.tags,
                }
                .over(&current, now_ts());
                if props.dates_clash(&current) {
                    crate::audit::refuse(crate::audit::Refusal::InvalidRequest);
                    return Err(AzureError::Status {
                        status: 422,
                        code: Some("DatesClash".into()),
                        message: None,
                        inner_message: None,
                    }
                    .into());
                }
                if props.tags.len() > crate::routes::secrets::form::MAX_TAGS {
                    crate::audit::refuse(crate::audit::Refusal::TagLimit);
                    return Err(AzureError::Status {
                        status: 422,
                        code: Some("TagLimit".into()),
                        message: None,
                        inner_message: None,
                    }
                    .into());
                }
                let body = SetSecret {
                    value: row.value,
                    content_type: props.content_type,
                    attributes: Attributes {
                        enabled: Some(props.attributes.enabled.unwrap_or(true)),
                        ..props.attributes
                    },
                    tags: Some(props.tags),
                };
                guard
                    .write(api.set(&row.name, &body))
                    .await
                    .map(|new| {
                        crate::audit::note_version(new.version());
                        new.version().to_owned()
                    })
                    .map_err(Failure::of_write)
            }
        },
    )
    .await;
    let written = out.iter().filter(|r| r.result.ok()).count();
    let tried = out.len();
    out.extend(skipped.into_iter().map(|s| ResultRow {
        line: s.line,
        original: s.original,
        name: s.name,
        result: Written::Skipped,
        version: String::new(),
        why: s.reason,
    }));
    // What is left to do comes first.
    out.sort_by_key(|r| r.result.ok());

    let unknown = out.iter().filter(|r| r.result == Written::Unknown).count();
    // The request's own event says how the import as a whole went.
    if written < tried {
        let all_denied = out
            .iter()
            .filter(|r| !r.result.ok() && r.result != Written::Skipped)
            .all(|r| r.result == Written::Denied);
        let outcome = if all_denied && written == 0 {
            Outcome::Denied
        } else {
            Outcome::Failed
        };
        // One in doubt may have been, so that isn't none.
        let code = if written + unknown == 0 {
            "none_written"
        } else {
            crate::audit::PARTLY_WRITTEN
        };
        crate::audit::end(outcome, code);
    }

    let not_written = out.len() - written - unknown;
    Ok(no_store(
        render(&ResultsPage {
            shell,
            vault,
            rows: out,
            written,
            not_written,
            unknown,
        })
        .into_response(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routes::batch::CONCURRENCY;
    use std::sync::Arc;
    use std::time::Duration;

    fn row(name: &str) -> PendingSecret {
        PendingSecret {
            line: 1,
            original: name.into(),
            name: name.into(),
            value: crate::secret::Secret::new("v"),
            content_type: None,
            expires: None,
            tags: Default::default(),
            expected: None,
        }
    }

    // Each row's audit event comes from `ItemEvents::run` around its
    // write, so a row whose write was never called writes no event, and
    // one cut off in flight writes `cancelled` (tested in `audit`).
    #[tokio::test]
    async fn rows_queued_past_the_start_deadline_are_not_sent_and_not_unknown() {
        let sent = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let rows: Vec<PendingSecret> = (0..10).map(|i| row(&format!("s{i}"))).collect();
        // Every write hangs, so the four permits are never given back.
        let calls = sent.clone();
        let results = write_rows(
            rows,
            ItemEvents::for_request(Action::SecretImport, None),
            Deadlines {
                start: Duration::from_millis(200),
                stop: Duration::from_millis(500),
            },
            &crate::serve::Stopping::default(),
            move |r: PendingSecret| {
                calls.lock().unwrap().push(r.name.clone());
                async {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    Ok(String::new())
                }
            },
        )
        .await;
        let sent = sent.lock().unwrap().clone();
        assert_eq!(sent.len(), CONCURRENCY, "only four writes began");
        let kinds: Vec<Written> = results.iter().map(|r| r.result).collect();
        assert_eq!(
            kinds.iter().filter(|k| **k == Written::Unknown).count(),
            CONCURRENCY,
            "{kinds:?}"
        );
        assert_eq!(
            kinds.iter().filter(|k| **k == Written::NotStarted).count(),
            10 - CONCURRENCY,
            "{kinds:?}"
        );
        for (i, row) in results.iter().enumerate() {
            let (k, why) = (&row.result, &row.why);
            let name = format!("s{i}");
            assert_eq!(*k == Written::Unknown, sent.contains(&name), "{name}");
            if *k == Written::NotStarted {
                assert!(why.starts_with("Not sent"), "{why}");
            }
        }
    }

    #[tokio::test]
    async fn writes_that_finish_are_reported_in_order() {
        let rows: Vec<PendingSecret> = (0..6).map(|i| row(&format!("s{i}"))).collect();
        let results = write_rows(
            rows,
            ItemEvents::for_request(Action::SecretImport, None),
            Deadlines::STANDARD,
            &crate::serve::Stopping::default(),
            |r: PendingSecret| async move {
                if r.name == "s3" {
                    Err(AzureError::Status {
                        status: 403,
                        code: None,
                        message: None,
                        inner_message: None,
                    }
                    .into())
                } else {
                    Ok(String::new())
                }
            },
        )
        .await;
        let kinds: Vec<Written> = results.iter().map(|r| r.result).collect();
        assert_eq!(
            kinds,
            [
                Written::Created,
                Written::Created,
                Written::Created,
                Written::Denied,
                Written::Created,
                Written::Created
            ]
        );
    }

    /// Each way that one secret can go has its own result and its own words,
    /// and none of them are Azure's.
    #[test]
    fn outcomes() {
        let azure = |status, code: &str| AzureError::Status {
            status,
            code: Some(code.into()),
            message: Some("private detail".into()),
            inner_message: None,
        };
        let token = AzureError::Token(crate::azure::token::TokenError::SignInAgain);
        for (error, written, says) in [
            (
                azure(409, "ObjectIsDeletedButRecoverable"),
                Written::BlockedDeleted,
                "called db is still being kept",
            ),
            (
                azure(409, "ObjectIsBeingRecovered"),
                Written::Failed,
                "called db is being recovered",
            ),
            (
                azure(409, "Conflict"),
                Written::Failed,
                "busy with a secret called db",
            ),
            (
                azure(412, "ChangedSincePreview"),
                Written::Failed,
                "has changed since the preview",
            ),
            (
                azure(422, "TagLimit"),
                Written::Failed,
                "Key Vault's 15 tags",
            ),
            (
                azure(422, "DatesClash"),
                Written::Failed,
                crate::routes::secrets::form::DATES_CLASH,
            ),
            (
                azure(401, "Unauthorized"),
                Written::Denied,
                "Key Vault Secrets Officer",
            ),
            (
                azure(403, "Forbidden"),
                Written::Denied,
                "Key Vault Secrets Officer",
            ),
            // No role gets through a firewall.
            (
                azure(403, "ForbiddenByConnection"),
                Written::Failed,
                "The vault's firewall doesn't let Keyring in",
            ),
            (
                azure(429, "Throttled"),
                Written::Failed,
                "Key Vault was too busy",
            ),
            (
                azure(400, "BadParameter"),
                Written::Failed,
                "Key Vault answered 400",
            ),
            // Clear for a read, or a write that never left.
            (
                azure(500, "InternalError"),
                Written::Failed,
                "Key Vault answered 500",
            ),
            (token, Written::Failed, "Sign in again."),
            (
                AzureError::Network("refused".into()),
                Written::Failed,
                "couldn't reach Key Vault",
            ),
        ] {
            let what = format!("{error:?}");
            let (result, why) = outcome_of("db", &Err(Failure::NotDone(error)), false);
            assert_eq!(result, written, "{what}: {why}");
            assert!(why.contains(says), "{what}: {why}");
            assert!(!why.contains("private detail"), "{what}: {why}");
        }
        for (exists, written) in [(false, Written::Created), (true, Written::NewVersion)] {
            assert_eq!(
                outcome_of("db", &Ok(String::new()), exists),
                (written, String::new())
            );
        }
        // A 500 from the write itself may have been done.
        let of_write = Err(Failure::of_write(azure(500, "InternalError")));
        let (result, why) = outcome_of("db", &of_write, false);
        assert_eq!(result, Written::Unknown);
        assert!(why.contains("before you try again"), "{why}");
        assert!(!why.contains("private detail"), "never Azure's message");
        // A write Azure refused is a plain failure.
        let refused = Err(Failure::of_write(azure(400, "BadParameter")));
        assert_eq!(outcome_of("db", &refused, true).0, Written::Failed);
    }
}
