//! Upload a `.pfx` or `.pem` certificate.
//!
//! The file is read into memory, checked, and shown as a preview. On
//! confirm it's imported into Key Vault and dropped. It's never written to
//! disk, logged or sent back to the browser. Opening the upload page or
//! pressing "Start again" drops any file still waiting.

use std::collections::BTreeMap;
use std::time::Instant;

use askama::Template;
use axum::Form;
use axum::extract::{Multipart, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::AppState;
use crate::auth::CurrentSession;
use crate::auth::crypto::random_token;
use crate::auth::session::PendingUpload;
use crate::azure::AzureError;
use crate::azure::certs::{ImportCert, KeyProps, Policy, SecretProps};
use crate::azure::secrets::{Attributes, now_ts};
use crate::dates;
use crate::pkcs12;
use crate::routes::assets::render;
use crate::routes::error::{Need, NextStep, PageError, PageResult, Problem, rejection_message};
use crate::routes::flash::{self, Flash};
use crate::routes::forms::FieldErrors;
use crate::routes::lifecycle::{Kind, NotFree};
use crate::routes::secrets::form::{MAX_TAGS, with_fields};
use crate::routes::secrets::reveal::no_store;
use crate::routes::shell::Shell;
use crate::routes::tag_rows::{self, TagField, TagPost};
use crate::routes::vault_ctx::{
    azure_problem, check_csrf, is_valid_object_name, vault_path, write_problem,
};
use crate::secret::Secret;
use crate::x509;

use super::{api, current_vault, new_name_problem, not_free};

/// Largest file we accept. Real certificate files are a few KB; chains a
/// little more.
pub(crate) const MAX_FILE_BYTES: usize = 256 * 1024;
/// Request size limit for the upload route (file plus form fields).
pub(crate) const MAX_BODY_BYTES: usize = MAX_FILE_BYTES + 16 * 1024;

pub(crate) const PFX: &str = "application/x-pkcs12";
pub(crate) const PEM: &str = "application/x-pem-file";

/// Fields put back into the form after an error. Never the file or password.
pub(crate) struct UploadView {
    pub name: String,
    pub tags: TagField,
    pub description: String,
    pub owners: crate::owner::Fields,
    pub enabled: bool,
    pub exportable: bool,
    pub from: Option<String>,
}

impl Default for UploadView {
    /// What the form shows when first opened.
    fn default() -> Self {
        Self {
            name: String::new(),
            tags: TagField::default(),
            description: String::new(),
            owners: crate::owner::Fields::default(),
            enabled: true,
            exportable: true,
            from: None,
        }
    }
}

#[derive(Template)]
#[template(path = "certs/upload.html")]
struct UploadPage {
    shell: Shell,
    vault: String,
    form: UploadView,
    errors: FieldErrors,
    max_kb: usize,
    /// Key Vault's own reason, after it refused the import.
    azure_message: Option<String>,
}

impl UploadPage {
    fn cancel_url(&self) -> String {
        if is_valid_object_name(&self.form.name) {
            crate::auth::return_to::append_from(
                &vault_path(&self.vault, &format!("/certificates/{}", self.form.name)),
                self.form.from.as_deref(),
            )
        } else {
            vault_path(&self.vault, "/certificates")
        }
    }
}

pub(crate) struct PreviewCert {
    pub subject: String,
    pub issuer: String,
    pub sans: Vec<String>,
    pub valid_from: String,
    pub valid_to: String,
    pub expired: bool,
    /// It is valid only from a day still to come.
    pub early: bool,
}

impl PreviewCert {
    fn from_summary(s: x509::Summary, now: i64) -> Self {
        Self {
            expired: s.not_after <= now,
            early: s.not_before > now,
            valid_from: dates::format_datetime(s.not_before),
            valid_to: dates::format_datetime(s.not_after),
            subject: s.subject,
            issuer: s.issuer,
            sans: s.sans,
        }
    }
}

/// The rest of the chain in the file, under the main certificate.
pub(crate) struct ChainCert {
    pub subject: String,
    pub valid_from: String,
    pub valid_to: String,
    pub expired: bool,
    /// It is valid only from a day still to come.
    pub early: bool,
}

/// The version, enabled state, dates and tags the check page describes, so a
/// disable or an edit made since then is noticed as well as a new version.
fn seen_stamp(b: &crate::azure::certs::CertBundle) -> String {
    let none = std::collections::BTreeMap::new();
    let tags = b.tags.as_ref().unwrap_or(&none);
    let metadata = crate::azure::secrets::edit_stamp(&b.attributes, tags, None);
    format!("{} {metadata}", b.version())
}

/// The tags after an upload onto a certificate that has `cur`: those given
/// with the file, and the rest as they are, its reveal limit included.
fn merged(
    cur: &BTreeMap<String, String>,
    given: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut tags = cur.clone();
    tags.extend(given.iter().map(|(k, v)| (k.clone(), v.clone())));
    crate::reveal_limit::carry(&tags, cur)
}

/// Must these tags have an owner, and don't? See `KEYRING_REQUIRE_OWNER`.
fn lacks_owner(state: &AppState, tags: &BTreeMap<String, String>) -> bool {
    let lacks = state.config.require_owner && crate::owner::owner_of(tags).is_none();
    if lacks {
        crate::audit::refuse(crate::audit::Refusal::OwnerRequired);
    }
    lacks
}

/// What the certificate has now and won't after the upload, by the name that
/// the page gives it.
fn replaced(
    cur: &BTreeMap<String, String>,
    given: &BTreeMap<String, String>,
) -> Vec<(String, String)> {
    let label = |tag: &str| match tag {
        crate::owner::OWNER_TAG => "owner".to_owned(),
        crate::owner::NOTIFY_TAG => "notify".to_owned(),
        crate::description::TAG => "description".to_owned(),
        other => format!("tag {}", crate::text::one_line(other)),
    };
    given
        .iter()
        .filter_map(|(k, v)| {
            cur.get(k)
                .filter(|was| *was != v && !was.is_empty())
                .map(|was| (label(k), crate::text::one_line(was)))
        })
        .collect()
}

/// The certificate already in Key Vault under the name being uploaded to.
pub(crate) struct ExistingCert {
    /// It has no certificate: it was only asked for.
    pub unissued: bool,
    /// A first issue or renewal is under way. None if the check failed.
    pub pending: Option<bool>,
    /// What the file's owner, description and tags take the place of.
    pub replaced: Vec<(String, String)>,
    pub enabled: bool,
    pub subject: String,
    pub thumbprint: String,
    pub expires: String,
    /// Key Vault renews it by itself. It can't renew what came from a file.
    pub renews: bool,
    /// Its private key can be read out of Key Vault now. `None` when Key
    /// Vault didn't say.
    pub exportable: Option<bool>,
}

#[derive(Template)]
#[template(path = "certs/upload_preview.html")]
struct PreviewPage {
    shell: Shell,
    vault: String,
    name: String,
    kind: &'static str,
    cert: Option<PreviewCert>,
    /// False when Keyring couldn't tell which certificate is the main one.
    leaf_sure: bool,
    chain: Vec<ChainCert>,
    /// Certificates in the file that are not part of the leaf's issuer chain.
    extra_certs: Vec<ChainCert>,
    /// Byte-identical duplicate certificate blocks dropped from a PEM upload.
    duplicates_dropped: usize,
    /// Keyring couldn't read inside the file at all (BER encoding).
    unreadable: bool,
    has_password: bool,
    existing: Option<ExistingCert>,
    /// The name couldn't be looked up, so it may already be in use.
    existing_unknown: bool,
    upload_id: String,
    /// The tags, without the description, owner and notify.
    tags: Vec<(String, String)>,
    description: String,
    owner: crate::owner::Display,
    notify: crate::owner::Display,
    enabled: bool,
    exportable: bool,
    from: Option<String>,
}

impl PreviewPage {
    fn chain_has_expired(&self) -> bool {
        self.chain.iter().any(|c| c.expired)
    }

    fn chain_has_early(&self) -> bool {
        self.chain.iter().any(|c| c.early)
    }
}

/// The form, with tag suggestions from the vault's lists when `reader` is
/// given. Not before the form token is checked.
async fn upload_page(
    reader: Option<(&AppState, &CurrentSession)>,
    shell: Shell,
    vault: String,
    mut form: UploadView,
    errors: FieldErrors,
    azure_message: Option<String>,
) -> axum::response::Response {
    if let Some((state, session)) = reader {
        form.tags.suggest = tag_rows::for_vault(state, session, &vault).await;
    }
    let status = if errors.is_empty() && azure_message.is_none() {
        StatusCode::OK
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    no_store(
        (
            status,
            render(&UploadPage {
                shell,
                vault,
                form,
                errors,
                max_kb: MAX_FILE_BYTES / 1024,
                azure_message,
            }),
        )
            .into_response(),
    )
}

fn too_big_message() -> String {
    format!(
        "That file is over {} KB. Certificate files are usually much smaller; check it's the right one.",
        MAX_FILE_BYTES / 1024
    )
}

/// The certificate that the form was opened from, to fill in its name.
#[derive(Deserialize)]
pub(crate) struct UploadQuery {
    #[serde(default)]
    name: String,
    #[serde(default)]
    from: String,
}

pub(crate) async fn form(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
    Query(q): Query<UploadQuery>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    // A fresh form means any file waiting from before isn't wanted.
    session.0.forget_pending_upload();
    let mut view = UploadView {
        from: crate::auth::return_to::expiry_return(Some(&q.from)),
        ..UploadView::default()
    };
    if is_valid_object_name(&q.name) {
        view.name = q.name;
        as_it_is(&state, &session, &vault, &mut view).await;
    }
    Ok(upload_page(
        Some((&state, &session)),
        shell,
        vault,
        view,
        FieldErrors::new(),
        None,
    )
    .await)
}

/// The next version of a certificate starts as it is now, so that replacing it
/// doesn't turn it on, or let out a private key that can't leave. Unread, the
/// form starts as for any upload, and the next page says what would change.
async fn as_it_is(state: &AppState, session: &CurrentSession, vault: &str, view: &mut UploadView) {
    if let Ok(now) = api(state, session, vault).get_cert(&view.name, None).await {
        view.enabled = now.cer.is_none() || now.attributes.is_enabled();
        let key = now.policy.as_ref().and_then(|p| p.key_props.as_ref());
        view.exportable = key.and_then(|k| k.exportable).unwrap_or(true);
    }
}

/// What "Start again" posts.
#[derive(Deserialize)]
pub(crate) struct StartAgain {
    #[serde(default)]
    cancel_id: String,
    #[serde(default)]
    csrf: String,
    /// The name the preview was for, to fill it in again.
    #[serde(default)]
    name: String,
    #[serde(default)]
    from: String,
}

/// "Start again" on the preview: drop the waiting file and go back.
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
        session.0.forget_pending_upload()
    } else {
        session
            .0
            .take_pending_upload(&vault, &f.cancel_id)
            .is_some()
    };
    if !cleared {
        // Opening the form again would also clear a newer preview.
        return Ok(flash::redirect_success(
            &state,
            &vault_path(&vault, "/certificates"),
            "This upload preview is no longer waiting. Any newer preview is unchanged. If you pressed Upload before this, look for the certificate in the list before trying again.",
        ));
    }
    let said = "Keyring has forgotten that file. Nothing was uploaded.";
    let mut form = vault_path(&vault, "/certificates/-/upload");
    if is_valid_object_name(&f.name) {
        form = format!("{form}?name={}", f.name);
    }
    form = crate::auth::return_to::append_from(&form, Some(&f.from));
    Ok(flash::redirect_success(&state, &form, said))
}

/// The posted form, gathered from multipart fields. The file buffer is wiped
/// when dropped so uploaded `.pfx`/`.pem` private keys don't linger in memory.
#[derive(Default)]
struct Posted {
    csrf: String,
    name: String,
    from: String,
    tag_rows: TagPost,
    description: String,
    owner: Option<String>,
    notify: Option<String>,
    enabled: bool,
    exportable: bool,
    password: Option<Secret>,
    file: Option<zeroize::Zeroizing<Vec<u8>>>,
    file_name: String,
    too_big: bool,
}

/// Why the multipart body couldn't be read.
enum ReadError {
    /// The request went over the route's body limit.
    TooBig,
    Broken,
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

/// Read every field. A file over the limit is drained and dropped, so the
/// fields after it in the body are still read.
async fn read_multipart(mut mp: Multipart, p: &mut Posted) -> Result<(), ReadError> {
    let mut seen_file = false;
    while let Some(mut field) = mp.next_field().await? {
        let name = field.name().unwrap_or_default().to_owned();
        match name.as_str() {
            "file" => {
                if seen_file {
                    return Err(ReadError::Broken);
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
            "password" => {
                let v = field.text().await?;
                if !v.is_empty() {
                    p.password = Some(Secret::new(v));
                }
            }
            "csrf" => p.csrf = field.text().await?,
            "name" => p.name = field.text().await?.trim().to_owned(),
            "from" => p.from = field.text().await?,
            "description" => p.description = field.text().await?,
            "owner" => p.owner = Some(field.text().await?),
            "notify" => p.notify = Some(field.text().await?),
            "enabled" => p.enabled = true,
            "exportable" => p.exportable = true,
            other => {
                if tag_rows::is_tag_field(other) {
                    p.tag_rows.take(other, field.text().await?);
                }
            }
        }
    }
    Ok(())
}

/// What the file turned out to be.
pub(crate) enum Parsed {
    Pfx {
        /// Certificates readable without the password (often none).
        certs: Vec<Vec<u8>>,
    },
    /// Starts like a PFX but in an encoding Keyring can't walk (BER, or
    /// indefinite lengths). Key Vault may still accept it.
    PfxUnreadable,
    Pem {
        certs: Vec<Vec<u8>>,
        /// The unencrypted PKCS #8 key, DER, for matching the certificate.
        key: Option<Zeroizing<Vec<u8>>>,
        /// Byte-identical duplicate certificate blocks removed before preview/upload.
        duplicates_dropped: usize,
    },
}

const TOPK8: &str = "openssl pkcs8 -topk8 -nocrypt -in key.pem -out key.pk8.pem";

/// Check a file is a usable PFX or PEM. Errors are written for people.
pub(crate) fn parse_file(bytes: &[u8], file_name: &str) -> Result<Parsed, String> {
    let lower = file_name.to_ascii_lowercase();
    let looks_pem = bytes.starts_with(b"-----")
        || std::str::from_utf8(bytes).is_ok_and(|s| s.contains("-----BEGIN"));
    if looks_pem {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| "This PEM file has characters Keyring can't read.".to_owned())?;
        if text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") || text.contains("Proc-Type:") {
            return Err("The private key in this PEM file is encrypted. Key Vault needs it unencrypted in a PEM upload. Use a .pfx with a password instead.".into());
        }
        let mut certs = x509::pem_blocks(text, "CERTIFICATE");
        let damaged = || {
            "Keyring can't read the certificate in this PEM file. It may be damaged, or only part of it. Check that the whole certificate is there.".to_owned()
        };
        let begun = text.matches("-----BEGIN CERTIFICATE-----").count();
        certs.retain(|c| x509::summarise(c).is_some());
        let valid_count = certs.len();
        if certs.is_empty() && begun > 0 {
            return Err(damaged());
        }
        if certs.is_empty() {
            return Err("This PEM file has no certificate in it. It needs a -----BEGIN CERTIFICATE----- block.".into());
        }
        // Drop byte-identical duplicate certificate blocks (for example,
        // concatenating cert + chain + fullchain) while keeping first-seen order.
        let mut unique: Vec<Vec<u8>> = Vec::with_capacity(certs.len());
        let mut duplicates_dropped = 0usize;
        for cert in certs {
            if unique.iter().any(|seen| seen == &cert) {
                duplicates_dropped += 1;
            } else {
                unique.push(cert);
            }
        }
        let certs = unique;
        // Key Vault's PEM import wants an unencrypted PKCS #8 key. PKCS #1
        // (`RSA PRIVATE KEY`) and SEC1 (`EC PRIVATE KEY`) pass a quick look
        // but fail at import.
        for (label, kind) in [("RSA PRIVATE KEY", "an RSA"), ("EC PRIVATE KEY", "an EC")] {
            if text.contains(&format!("-----BEGIN {label}-----")) {
                return Err(format!(
                    "The private key is in {kind} key format ({label}). Key Vault needs it as PKCS #8 (BEGIN PRIVATE KEY). Convert it with: {TOPK8}"
                ));
            }
        }
        let mut keys = x509::pem_blocks(text, "PRIVATE KEY");
        if keys.len() > 1 {
            return Err(
                "This PEM file has more than one private key. Put only one private key in the file."
                    .into(),
            );
        }
        let Some(key) = keys.pop() else {
            return Err("This PEM file has a certificate but no private key. Add the key to the same file, or upload a .pfx.".into());
        };
        // When Keyring can tell, the key must belong to one of the
        // certificates.
        let results: Vec<Option<bool>> = certs.iter().map(|c| x509::key_matches(c, &key)).collect();
        if results.iter().all(|r| *r == Some(false)) {
            // The one that it belongs to may be the one that can't be read.
            if begun > valid_count {
                return Err(damaged());
            }
            return Err("The private key in this PEM file doesn't belong to its certificate. Check you've put the right key with it.".into());
        }
        return Ok(Parsed::Pem {
            certs,
            key: Some(Zeroizing::new(key)),
            duplicates_dropped,
        });
    }
    match pkcs12::inspect(bytes) {
        Some(info) if info.has_key || info.has_encrypted_part => Ok(Parsed::Pfx { certs: info.certs }),
        Some(_) => Err("This .pfx file has no private key in it.".into()),
        None if pkcs12::looks_like_pfx(bytes) => Ok(Parsed::PfxUnreadable),
        None if lower.ends_with(".cer") || lower.ends_with(".crt") || x509::summarise(bytes).is_some() => {
            Err("This is a public certificate only. Key Vault needs the private key too, in a .pfx or a PEM with the key.".into())
        }
        None => Err("Keyring can't read this file. Upload a .pfx (or .p12) file, or a .pem with the certificate and private key.".into()),
    }
}

/// Preview description of a parsed certificate bundle: main certificate,
/// whether the leaf choice is unambiguous, the issuer chain, and any extra
/// certificates in the file that did not chain from the leaf.
type Described = (Option<PreviewCert>, bool, Vec<ChainCert>, Vec<ChainCert>);

/// The certificate being uploaded, the rest of its chain, any extra
/// certificates outside its issuer chain, and the indices ordered leaf-first
/// (`[leaf, issuer, ..., root, remaining...]`). For PEM the certificate
/// matching the private key wins; otherwise the one that didn't issue any of
/// the others.
fn describe(certs: &[Vec<u8>], key: Option<&[u8]>, now: i64) -> (Described, Vec<usize>) {
    let mut indexed: Vec<(usize, x509::Summary)> = certs
        .iter()
        .enumerate()
        .filter_map(|(i, c)| x509::summarise(c).map(|s| (i, s)))
        .collect();
    if indexed.is_empty() {
        return ((None, true, Vec::new(), Vec::new()), Vec::new());
    }
    let summaries: Vec<x509::Summary> = indexed.iter().map(|(_, s)| s.clone()).collect();
    let by_key = key.and_then(|k| {
        indexed
            .iter()
            .position(|(orig_i, _)| x509::key_matches(&certs[*orig_i], k) == Some(true))
    });
    let (leaf, sure) = match by_key {
        Some(i) => (i, true),
        None => x509::pick_leaf(&summaries),
    };
    let ordered = x509::order_chain_parts(&summaries, leaf);
    let cert_order: Vec<usize> = ordered.order.iter().map(|&i| indexed[i].0).collect();
    let to_chain = |indices: &[usize]| -> Vec<ChainCert> {
        indices
            .iter()
            .map(|&i| {
                let s = &indexed[i].1;
                let expired = s.not_after <= now;
                let early = s.not_before > now;
                let fmt = |ts| {
                    if expired || early {
                        dates::format_datetime(ts)
                    } else {
                        dates::format_date(ts)
                    }
                };
                ChainCert {
                    subject: s.subject.clone(),
                    valid_from: fmt(s.not_before),
                    valid_to: fmt(s.not_after),
                    expired,
                    early,
                }
            })
            .collect()
    };
    let chain = to_chain(&ordered.order[1..ordered.chain_len]);
    let extra_certs = to_chain(&ordered.order[ordered.chain_len..]);
    let main = Some(PreviewCert::from_summary(
        indexed.swap_remove(ordered.order[0]).1,
        now,
    ));
    ((main, sure, chain, extra_certs), cert_order)
}

pub(crate) async fn preview(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
    multipart: Multipart,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    let number = session.0.start_upload();
    let mut p = Posted::default();
    let read = read_multipart(multipart, &mut p).await;
    // A body cut off at the size limit may end before the form token
    // arrived. Then all Keyring can do is say the file is too big: nothing
    // goes to Key Vault and nothing is kept. Every other path checks the
    // token before anything else.
    if matches!(read, Err(ReadError::TooBig)) && p.csrf.is_empty() {
        let errors = FieldErrors::one("file", too_big_message());
        return Ok(upload_page(None, shell, vault, UploadView::default(), errors, None).await);
    }
    let shell = check_csrf(&session, &vault, &p.csrf, shell)?;
    let owners = crate::owner::Posted {
        owner: p.owner.as_deref(),
        notify: p.notify.as_deref(),
    };
    let from = crate::auth::return_to::expiry_return(Some(&p.from));
    let view = UploadView {
        name: p.name.clone(),
        tags: TagField::posted(&p.tag_rows, &BTreeMap::new()),
        description: p.description.clone(),
        owners: crate::owner::Fields::posted(owners, &BTreeMap::new()),
        enabled: p.enabled,
        exportable: p.exportable,
        from: from.clone(),
    };
    match read {
        Ok(()) => {}
        Err(ReadError::TooBig) => {
            // Fields after the file never arrived, so the tick boxes go back
            // to how the form first opened.
            let mut view = UploadView {
                tags: TagField::posted(&p.tag_rows, &BTreeMap::new()),
                owners: view.owners,
                name: p.name,
                description: p.description,
                from,
                ..UploadView::default()
            };
            if is_valid_object_name(&view.name) {
                as_it_is(&state, &session, &vault, &mut view).await;
            }
            let errors = FieldErrors::one("file", too_big_message());
            return Ok(
                upload_page(Some((&state, &session)), shell, vault, view, errors, None).await,
            );
        }
        Err(ReadError::Broken) => {
            let errors = FieldErrors::one("file", "The upload didn't come through. Try again.");
            return Ok(
                upload_page(Some((&state, &session)), shell, vault, view, errors, None).await,
            );
        }
    }
    let mut errors = FieldErrors::new();
    if let Some(m) = new_name_problem(&p.name) {
        errors.push("name", m);
    }
    let tags = tag_rows::check(&p.tag_rows, &BTreeMap::new(), &mut errors);
    // Whether an owner is missing shows once the certificate that may be there
    // was read: a blank one keeps what it has.
    let rules = crate::owner::Rules {
        require: false,
        ..crate::owner::Rules::of(&state.config)
    };
    let tags = with_fields(
        &tags,
        &BTreeMap::new(),
        &p.description,
        owners,
        rules,
        &mut errors,
    );
    let parsed = if p.too_big {
        errors.push("file", too_big_message());
        None
    } else {
        match &p.file {
            None => {
                // Nothing picked has no name either.
                let said = if p.file_name.is_empty() {
                    "Choose a file to upload."
                } else {
                    crate::routes::forms::EMPTY_FILE
                };
                errors.push("file", said);
                None
            }
            Some(bytes) => match parse_file(bytes, &p.file_name) {
                Ok(parsed) => Some(parsed),
                Err(m) => {
                    errors.push("file", m);
                    None
                }
            },
        }
    };
    let (Some(parsed), true) = (parsed, errors.is_empty()) else {
        return Ok(upload_page(Some((&state, &session)), shell, vault, view, errors, None).await);
    };
    // Importing onto an existing name adds a new current version, so show
    // what's there now next to the new file.
    let mut seen = None;
    // The tags it would end up with, when that can be told.
    let mut after = None;
    let (existing, existing_unknown) = match api(&state, &session, &vault)
        .get_cert(&p.name, None)
        .await
    {
        Ok(b) => {
            // One still being issued has no certificate to hold the upload
            // to: the page says so, and it finishing isn't a change.
            seen = b.cer.is_some().then(|| Some(seen_stamp(&b)));
            let now = now_ts();
            let cur = b.tags.clone().unwrap_or_default();
            after = Some(merged(&cur, &tags));
            // A renewal can be pending while the old version is still current.
            let pending = api(&state, &session, &vault)
                .pending(&p.name)
                .await
                .ok()
                .map(|op| op.is_some_and(|op| !op.terminal()));
            (
                Some(ExistingCert {
                    unissued: b.unissued(),
                    pending,
                    replaced: replaced(&cur, &tags),
                    enabled: b.attributes.is_enabled(),
                    subject: b
                        .der()
                        .and_then(|d| x509::summarise(&d))
                        .map(|s| s.subject)
                        .unwrap_or_default(),
                    thumbprint: crate::azure::certs::thumbprint_hex(b.x5t.as_deref()),
                    expires: b
                        .attributes
                        .expires
                        .map(|e| {
                            format!(
                                "{} ({})",
                                dates::format_date(e),
                                dates::relative_days(e, now)
                            )
                        })
                        .unwrap_or_default(),
                    renews: b.policy.as_ref().is_some_and(Policy::renews_itself),
                    exportable: b
                        .policy
                        .as_ref()
                        .and_then(|p| p.key_props.as_ref())
                        .and_then(|k| k.exportable),
                }),
                false,
            )
        }
        Err(AzureError::Status { status: 404, .. }) => {
            seen = Some(None);
            after = Some(tags.clone());
            (None, false)
        }
        // Don't block the upload on a failed lookup; say so on the page.
        Err(e) => {
            tracing::warn!(vault = %vault, certificate = %p.name, error = %e, "couldn't check whether a certificate name is in use");
            (None, true)
        }
    };
    if let Some(after) = &after {
        if lacks_owner(&state, after) {
            errors.push("owner", crate::owner::OWNER_NEEDED);
        }
        if after.len() > MAX_TAGS {
            crate::audit::refuse(crate::audit::Refusal::TagLimit);
            errors.push(
                "tags",
                format!(
                    "With the tags that {} has already, that makes {}. Key Vault keeps {MAX_TAGS}, a description, owner and notify list included. Remove {} here, or on the certificate first.",
                    p.name,
                    after.len(),
                    after.len() - MAX_TAGS,
                ),
            );
        }
    }
    if !errors.is_empty() {
        return Ok(upload_page(Some((&state, &session)), shell, vault, view, errors, None).await);
    }
    let bytes = p.file.unwrap_or_default();
    let now = now_ts();
    let (kind, content_type, value, described, unreadable, password, duplicates_dropped) =
        match parsed {
            Parsed::Pfx { certs } => (
                ".pfx",
                PFX,
                STANDARD.encode(&bytes),
                describe(&certs, None, now).0,
                false,
                p.password,
                0,
            ),
            Parsed::PfxUnreadable => (
                ".pfx",
                PFX,
                STANDARD.encode(&bytes),
                (None, true, Vec::new(), Vec::new()),
                true,
                p.password,
                0,
            ),
            Parsed::Pem {
                certs,
                key,
                duplicates_dropped,
            } => {
                // Order the chain leaf-first (leaf -> issuer -> ... -> root) and
                // re-encode only the validated certificate blocks and the single
                // validated private key into a pre-sized Zeroizing buffer (never
                // reallocated mid-key) so damaged blocks, comments, or reversed
                // chain order never break Key Vault's PEM import. PEM uploads are
                // unencrypted, so any password typed or autofilled in the shared
                // form is dropped.
                let (described, order) = describe(&certs, key.as_deref().map(Vec::as_slice), now);
                let total_cap = order
                    .iter()
                    .map(|&i| pem_block_len("CERTIFICATE", certs[i].len()))
                    .sum::<usize>()
                    + key
                        .as_ref()
                        .map_or(0, |k| pem_block_len("PRIVATE KEY", k.len()));
                let mut out = Zeroizing::new(String::with_capacity(total_cap));
                for i in order {
                    append_pem_block(&mut out, "CERTIFICATE", &certs[i]);
                }
                if let Some(k) = &key {
                    append_pem_block(&mut out, "PRIVATE KEY", k);
                }
                (
                    ".pem",
                    PEM,
                    std::mem::take(&mut *out),
                    described,
                    false,
                    None,
                    duplicates_dropped,
                )
            }
        };
    let (cert, leaf_sure, chain, extra_certs) = described;
    let has_password = password.is_some();
    let upload_id = random_token(16);
    let waiting = PendingUpload {
        id: upload_id.clone(),
        vault: vault.clone(),
        name: p.name.clone(),
        content_type,
        value: Secret::new(value),
        password,
        tags: tags.clone(),
        enabled: p.enabled,
        exportable: p.exportable,
        seen,
        from: from.clone(),
        created: Instant::now(),
    };
    if !session.0.set_pending_upload(number, waiting) {
        let errors = FieldErrors::one(
            "file",
            "Keyring forgot this file because the upload was started again. Choose the file again.",
        );
        return Ok(upload_page(Some((&state, &session)), shell, vault, view, errors, None).await);
    }
    Ok(no_store(
        render(&PreviewPage {
            shell,
            vault,
            name: p.name,
            kind,
            cert,
            leaf_sure,
            chain,
            extra_certs,
            duplicates_dropped,
            unreadable,
            has_password,
            existing,
            existing_unknown,
            upload_id,
            description: crate::description::of(&tags).unwrap_or_default().to_owned(),
            owner: crate::owner::Display::of_owner(
                crate::owner::owner_of(&tags).unwrap_or_default(),
            ),
            notify: crate::owner::Display::of(crate::owner::notify_of(&tags).unwrap_or_default()),
            tags: crate::owner::without_fields(&tags).into_iter().collect(),
            enabled: p.enabled,
            exportable: p.exportable,
            from,
        })
        .into_response(),
    ))
}

/// Exact byte length written by [`append_pem_block`] so the output buffer
/// never reallocates while holding private-key base64 bytes.
fn pem_block_len(label: &str, der_len: usize) -> usize {
    let b64_len = der_len.div_ceil(3) * 4;
    let lines = b64_len.div_ceil(64);
    // "-----BEGIN <label>-----\n" + b64 + "\n" per line + "-----END <label>-----\n"
    (17 + label.len()) + b64_len + lines + (15 + label.len())
}

/// Encode one validated DER block as standard 64-column PEM, zeroising the
/// temporary base64 buffer so private keys aren't left behind on the heap.
fn append_pem_block(out: &mut Zeroizing<String>, label: &str, der: &[u8]) {
    let encoded = Zeroizing::new(STANDARD.encode(der));
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
}

#[derive(Deserialize)]
pub(crate) struct ConfirmForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    upload_id: String,
}

pub(crate) async fn confirm(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
    Form(f): Form<ConfirmForm>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    // The token is checked before the upload is taken, so a forged post
    // can't throw away someone's waiting file.
    let shell = check_csrf(&session, &vault, &f.csrf, shell)?;
    let expired = || -> crate::routes::error::Halt {
        // Pressed again while the first one is with Key Vault, or since. "Upload
        // it again" would add another version.
        if session.0.form_is_spent(&f.upload_id) {
            let list = vault_path(&vault, "/certificates");
            return crate::routes::forms::sent_already(
                shell.clone(),
                (&list, "See the certificates"),
            );
        }
        PageError::new(
            shell.clone(),
            Problem::new(
                StatusCode::GONE,
                "That upload has expired",
                "Keyring keeps one certificate upload for up to 10 minutes. Opening the upload form again, even in another tab or vault, signing out, or restarting Keyring clears the previous file without changing Azure Key Vault. Finish any newer upload first. Check what was written before trying again.",
            )
            .returning_to(&vault_path(&vault, "/certificates/-/upload")),
        )
        .into()
    };
    let name = session
        .0
        .pending_upload_name(&vault, &f.upload_id)
        .ok_or_else(expired)?;
    crate::audit::note_item(&name);
    let guard = crate::routes::vault_ctx::write_guard(
        &state,
        &session,
        &shell,
        Kind::Certificate,
        &vault,
        &name,
    )
    .await?;
    let up = session
        .0
        .take_pending_upload(&vault, &f.upload_id)
        .ok_or_else(expired)?;
    session.0.take_form(&f.upload_id);
    let is_pfx = up.content_type == PFX;
    let up_from = up.from;
    let view = UploadView {
        name: up.name.clone(),
        tags: TagField::of(&up.tags),
        description: crate::description::of(&up.tags)
            .unwrap_or_default()
            .to_owned(),
        owners: crate::owner::Fields::of(&up.tags),
        enabled: up.enabled,
        exportable: up.exportable,
        from: up_from.clone(),
    };
    let body = ImportCert {
        value: up.value,
        pwd: up.password,
        policy: Policy {
            key_props: Some(KeyProps {
                exportable: Some(up.exportable),
                ..KeyProps::default()
            }),
            secret_props: Some(SecretProps {
                content_type: Some(up.content_type.into()),
            }),
            ..Policy::default()
        },
        attributes: Attributes {
            enabled: Some(up.enabled),
            ..Attributes::default()
        },
        tags: Some(up.tags),
    };
    // Uploading onto an existing certificate adds its new current version.
    // It is read again now: it must still be the one the check page showed,
    // and it keeps the tags the form didn't give, its reveal limit included.
    let mut body = body;
    let changed = |shell: Shell| -> crate::routes::error::Halt {
        crate::audit::refuse(crate::audit::Refusal::InvalidRequest);
        PageError::new(
            shell,
            Problem::new(
                StatusCode::CONFLICT,
                "This certificate changed since you checked it",
                format!("Someone created or changed {name} after Keyring showed you what the upload would do, so nothing was uploaded. Upload the file again to check it against what's there now."),
            )
            .returning_to(&vault_path(&vault, "/certificates/-/upload")),
        )
        .into()
    };
    crate::audit::note_item(&name);
    match api(&state, &session, &vault).get_cert(&name, None).await {
        Ok(b) => {
            if up.seen.is_some_and(|s| s != Some(seen_stamp(&b))) {
                return Err(changed(shell));
            }
            let cur = b.tags.unwrap_or_default();
            let carried = merged(&cur, &body.tags.take().unwrap_or_default());
            if carried.len() > MAX_TAGS {
                crate::audit::refuse(crate::audit::Refusal::TagLimit);
                return Err(PageError::new(
                    shell,
                    Problem::new(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "Too many tags",
                        format!(
                            "Keeping the tags {name} already has would pass Key Vault's {MAX_TAGS} tags. Remove a tag and upload again. Nothing was uploaded."
                        ),
                    )
                    .returning_to(&vault_path(&vault, "/certificates/-/upload")),
                )
                .into());
            }
            body.tags = Some(carried);
        }
        Err(AzureError::Status { status: 404, .. }) => {
            if matches!(up.seen, Some(Some(_))) {
                return Err(changed(shell));
            }
        }
        Err(err) => {
            return Err(azure_problem(
                shell,
                &err,
                Need::ManageCertificates,
                &vault_path(&vault, "/certificates/-/upload"),
            ));
        }
    }
    // Only when the check page couldn't tell.
    if lacks_owner(&state, body.tags.as_ref().unwrap_or(&BTreeMap::new())) {
        let problem = Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "It needs an owner",
            format!("{} Nothing was uploaded.", crate::owner::OWNER_NEEDED),
        );
        let form = vault_path(&vault, "/certificates/-/upload");
        return Err(PageError::new(shell, problem.returning_to(&form)).into());
    }
    match guard
        .write(api(&state, &session, &vault).import(&name, &body))
        .await
    {
        Ok(b) => {
            crate::audit::note_version(b.version());
            let dest =
                up_from.unwrap_or_else(|| vault_path(&vault, &format!("/certificates/{name}")));
            let mut res = Redirect::to(&dest).into_response();
            flash::set(
                &state,
                &mut res,
                &Flash::success(format!("Uploaded {name}.")),
            );
            Ok(res)
        }
        // Key Vault answers 400 when it can't open the file. Say what's
        // likely for this kind of file, keep the form, and show Key Vault's
        // own reason.
        Err(e @ AzureError::Status { status: 400, .. }) => {
            let message = if is_pfx {
                "Key Vault couldn't open the file. The password is probably wrong. It can also be that the certificate has expired, which Key Vault doesn't take in a .pfx, or that the file is damaged. Nothing was uploaded. Choose the file again and type the right password."
            } else {
                "Key Vault couldn't read this PEM file. It needs the certificate and an unencrypted PKCS #8 private key that belongs to it. Nothing was uploaded."
            };
            let errors = FieldErrors::one("file", message);
            Ok(upload_page(
                Some((&state, &session)),
                shell,
                vault,
                view,
                errors,
                rejection_message(&e),
            )
            .await)
        }
        // An existing live certificate doesn't give 409 on import.
        Err(e @ AzureError::Status { status: 409, .. }) => {
            let why = not_free(&api(&state, &session, &vault), &name, &e).await;
            let problem = Problem::new(
                StatusCode::CONFLICT,
                "Nothing was uploaded",
                why.says(Kind::Certificate, &name),
            );
            let form = vault_path(&vault, "/certificates/-/upload");
            Err(PageError::new(
                shell,
                match why {
                    NotFree::Requested => problem
                        .leading_to(
                            &Kind::Certificate.item_url(&vault, &name),
                            "See the certificate",
                        )
                        .with_also(NextStep::Retry(form)),
                    _ => problem.returning_to(&form),
                },
            )
            .into())
        }
        Err(err) => Err(write_problem(
            shell,
            &err,
            Need::ManageCertificates,
            &vault_path(&vault, "/certificates/-/upload"),
            &vault_path(&vault, &format!("/certificates/{name}")),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: &[u8] = include_bytes!("../../../tests/fixtures/test-plain.pfx");
    const ENCRYPTED: &[u8] = include_bytes!("../../../tests/fixtures/test-encrypted.pfx");
    const BUNDLE: &str = include_str!("../../../tests/fixtures/test-bundle.pem");
    const CERT: &str = include_str!("../../../tests/fixtures/test-cert.pem");

    #[test]
    fn accepts_pfx_and_pem_with_key() {
        assert!(
            matches!(parse_file(PLAIN, "a.pfx"), Ok(Parsed::Pfx { certs }) if certs.len() == 1)
        );
        assert!(
            matches!(parse_file(ENCRYPTED, "a.p12"), Ok(Parsed::Pfx { certs }) if certs.is_empty())
        );
        assert!(
            matches!(parse_file(BUNDLE.as_bytes(), "a.pem"), Ok(Parsed::Pem { certs, key: Some(_), duplicates_dropped: 0 }) if certs.len() == 1)
        );
    }

    /// A certificate that is there but can't be read isn't "missing".
    #[test]
    fn a_damaged_pem_certificate_is_not_called_missing() {
        let key = &BUNDLE[BUNDLE.find("-----BEGIN PRIVATE KEY-----").unwrap()..];
        let key = &key[..key.find("-----END PRIVATE KEY-----").unwrap() + 26];
        let short = "-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----\n";
        let cut_off = &CERT[..CERT.len() / 2];
        for (file, says) in [
            (format!("{key}{short}"), "can't read the certificate"),
            (format!("{key}{cut_off}"), "can't read the certificate"),
            (key.to_owned(), "has no certificate in it"),
        ] {
            let e = parse_file(file.as_bytes(), "a.pem").err().unwrap();
            assert!(e.contains(says), "{e}\n{file}");
        }
        // One that can be read is enough.
        let both = format!("{short}{BUNDLE}");
        assert!(parse_file(both.as_bytes(), "a.pem").is_ok());
        // More than one private key is refused rather than guessing which one.
        let two_keys = format!("{BUNDLE}\n{key}\n");
        let e = parse_file(two_keys.as_bytes(), "a.pem").err().unwrap();
        assert!(e.contains("more than one private key"), "{e}");
    }

    #[test]
    fn pem_key_formats_key_vault_refuses() {
        let cert = CERT;
        for (label, expect) in [
            ("RSA PRIVATE KEY", "openssl pkcs8 -topk8"),
            ("EC PRIVATE KEY", "openssl pkcs8 -topk8"),
        ] {
            let pem = format!("{cert}-----BEGIN {label}-----\nAA==\n-----END {label}-----\n");
            let e = parse_file(pem.as_bytes(), "a.pem").err().unwrap();
            assert!(e.contains(expect) && e.contains("PKCS #8"), "{label}: {e}");
        }
        let legacy = format!(
            "{cert}-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAA==\n-----END RSA PRIVATE KEY-----\n"
        );
        assert!(
            parse_file(legacy.as_bytes(), "a.pem")
                .err()
                .unwrap()
                .contains("encrypted")
        );
    }

    #[test]
    fn pem_key_must_match_the_certificate() {
        let key = x509::pem_blocks(BUNDLE, "PRIVATE KEY")[0].clone();
        let mut other = key.clone();
        // Change a byte inside the modulus: still parses, no longer matches.
        other[100] ^= 0x01;
        let pem = format!("{CERT}{}", x509::to_pem("PRIVATE KEY", &other));
        let e = parse_file(pem.as_bytes(), "a.pem").err().unwrap();
        assert!(e.contains("doesn't belong"), "{e}");
    }

    #[test]
    fn ber_pfx_is_allowed_without_a_preview() {
        let ber = crate::pkcs12::tests::ber_pfx();
        assert!(matches!(
            parse_file(&ber, "old.pfx"),
            Ok(Parsed::PfxUnreadable)
        ));
    }

    #[test]
    fn explains_bad_files() {
        let e = parse_file(CERT.as_bytes(), "a.pem").err().unwrap();
        assert!(e.contains("no private key"));
        let der = &x509::pem_blocks(CERT, "CERTIFICATE")[0];
        assert!(
            parse_file(der, "a.cer")
                .err()
                .unwrap()
                .contains("public certificate only")
        );
        assert!(
            parse_file(b"hello", "a.txt")
                .err()
                .unwrap()
                .contains("can't read this file")
        );
        let enc = "-----BEGIN CERTIFICATE-----\n".to_owned()
            + CERT
            + "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAA==\n-----END ENCRYPTED PRIVATE KEY-----\n";
        assert!(
            parse_file(enc.as_bytes(), "a.pem")
                .err()
                .unwrap()
                .contains("encrypted")
        );
        assert!(
            parse_file(
                b"-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----",
                "k.pem"
            )
            .err()
            .unwrap()
            .contains("no certificate")
        );
    }
}
