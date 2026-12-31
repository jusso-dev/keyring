//! Certificate pages: list, detail, versions and downloads.

pub(super) mod create;
pub(super) mod delete;
pub(super) mod download;
pub(super) mod renewal;
pub(super) mod upload;

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use serde::Deserialize;

use crate::AppState;
use crate::auth::CurrentSession;
use crate::azure::AzureError;
use crate::azure::certs::{CertBundle, CertItem, CertsApi, Operation, Policy};
use crate::azure::secrets::{Attributes, now_ts};
use crate::dates;
use crate::routes::assets::render;
use crate::routes::error::{Halt, Need, PageResult};
use crate::routes::hints::Action;
use crate::routes::items::{CommonListFilter, ItemMeta, ShowOption, tag_suggestions};
use crate::routes::keys::section_note;
use crate::routes::lifecycle::{Kind, NotFree};
use crate::routes::paging::{Pager, paginate};
use crate::routes::shell::{Section, Shell};
use crate::routes::vault_ctx::{self, azure_problem, checked_name, vault_path};
use crate::x509;

/// Name checks for a new certificate.
pub(super) fn new_name_problem(name: &str) -> Option<String> {
    crate::routes::forms::name_problem(Kind::Certificate, name)
}

/// Why Key Vault answered 409 to a certificate of this name. What it says
/// can't tell a request in progress from a name in use, so that is looked up.
pub(super) async fn not_free(certs: &CertsApi<'_>, name: &str, err: &AzureError) -> NotFree {
    match NotFree::of(err) {
        NotFree::Busy => match crate::audit::aside(certs.pending(name)).await {
            Ok(Some(op)) if !op.terminal() => NotFree::Requested,
            _ => NotFree::Busy,
        },
        why => why,
    }
}

/// How close a certificate is to expiring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CertExpiry {
    None,
    Ok,
    /// Within 90 days.
    Within90,
    /// Within 30 days.
    Within30,
    Expired,
}

pub(super) fn cert_expiry(expires: Option<i64>, now: i64) -> CertExpiry {
    match expires {
        None => CertExpiry::None,
        Some(e) if e <= now => CertExpiry::Expired,
        Some(e) if dates::within_days(e, now, 30) => CertExpiry::Within30,
        Some(e) if dates::within_days(e, now, 90) => CertExpiry::Within90,
        Some(_) => CertExpiry::Ok,
    }
}

pub(super) struct CertRow {
    pub name: String,
    pub version: String,
    pub enabled: bool,
    /// Its request hasn't come to a certificate yet.
    pub unissued: bool,
    pub thumbprint: String,
    pub expires: String,
    pub expires_note: String,
    /// It is valid only from a day still to come.
    pub not_yet_valid: bool,
    pub expiry: CertExpiry,
    pub created: String,
    pub created_at: Option<i64>,
    /// The "Not changed in over ..." badge, or empty. Set by `mark_stale`.
    pub stale: String,
    /// Tags, without the description, owner and notify.
    pub tags: Vec<(String, String)>,
    /// The note in the `description` tag, or empty.
    pub description: String,
    /// The `owner` and `notify` tags.
    pub owners: crate::owner::OfItem,
    /// The `keyring-reveal` limit: any limit refuses the private key
    /// download.
    pub limit: crate::reveal_limit::Limit,
    /// The tags the tag filter and search box match: every tag but the
    /// description, `owner` and `notify` included.
    pub filter_tags: Vec<(String, String)>,
    pub filter_text: String,
}

impl CertRow {
    /// Set the badge for a value unchanged in more than `after_days`.
    pub(super) fn mark_stale(mut self, after_days: u32, now: i64) -> Self {
        self.stale = crate::age::stale_badge(self.created_at, false, after_days, now);
        self
    }

    pub(super) fn from_item(item: &CertItem, now: i64) -> Self {
        let a = &item.attributes;
        let meta = ItemMeta::from_item(item.name(), item.tags(), "");
        Self {
            name: item.name().to_owned(),
            version: item.version().to_owned(),
            enabled: a.is_enabled(),
            unissued: item.unissued(),
            thumbprint: item.thumbprint(),
            expires: a.expires.map(dates::format_date).unwrap_or_default(),
            expires_note: a
                .expires
                .map(|e| dates::relative_days(e, now))
                .unwrap_or_default(),
            not_yet_valid: a.not_yet_valid(now),
            expiry: cert_expiry(a.expires, now),
            created: a.created.map(dates::format_datetime).unwrap_or_default(),
            created_at: a.created,
            stale: String::new(),
            tags: meta.tags,
            description: meta.description,
            owners: meta.owners,
            limit: crate::reveal_limit::of(item.tags()),
            filter_tags: meta.filter_tags,
            filter_text: meta.filter_text,
        }
    }

    /// Turned off by somebody, and not only waiting to be issued.
    pub(super) fn is_disabled(&self) -> bool {
        !self.enabled && !self.unissued
    }
    pub(super) fn is_expired(&self) -> bool {
        self.expiry == CertExpiry::Expired
    }
    pub(super) fn within30(&self) -> bool {
        self.expiry == CertExpiry::Within30
    }
    pub(super) fn within90(&self) -> bool {
        self.expiry == CertExpiry::Within90
    }
    pub(super) fn short_version(&self) -> String {
        self.version.chars().take(8).collect()
    }
}

pub(super) fn current_vault(
    session: &CurrentSession,
    shell: Shell,
    vault: &str,
) -> Result<(String, Shell), Halt> {
    vault_ctx::path_vault(session, shell, Section::Certificates, vault)
}

pub(super) fn api<'a>(
    state: &'a AppState,
    session: &'a CurrentSession,
    vault: &str,
) -> CertsApi<'a> {
    CertsApi {
        azure: &state.azure,
        session: &session.0,
        vault_url: state.config.vault_url(vault),
    }
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct CertFilter {
    #[serde(flatten)]
    pub common: CommonListFilter,
    /// `expired`, `30`, `90` or `disabled`.
    #[serde(default)]
    pub show: String,
    #[serde(default)]
    pub page: Option<usize>,
}

impl CertFilter {
    pub(super) fn is_empty(&self) -> bool {
        self.common.is_empty() && self.show.is_empty()
    }

    pub(super) fn matches(&self, r: &CertRow, upn: Option<&str>) -> bool {
        if !self.common.matches(
            &r.filter_text,
            &r.filter_tags,
            &r.owners,
            Some(&r.thumbprint),
            upn,
        ) {
            return false;
        }
        match self.show.as_str() {
            "expired" => r.is_expired(),
            "30" => r.is_expired() || r.within30(),
            "90" => r.is_expired() || r.within30() || r.within90(),
            "disabled" => r.is_disabled(),
            "ownerless" => r.owners.is_ownerless(),
            _ => true,
        }
    }

    fn page_url(&self, vault: &str, page: usize) -> String {
        let extra = format!("&show={}", crate::auth::return_to::encode(&self.show));
        self.common.page_url(vault, "/certificates", &extra, page)
    }
}

#[derive(Template)]
#[template(path = "certs/list.html")]
struct ListPage {
    hints: crate::routes::hints::Hints,
    shell: Shell,
    vault: String,
    rows: Vec<CertRow>,
    total: usize,
    /// How many of them the filters let through, on every page, with one on.
    matching: Option<usize>,
    expired: usize,
    within30: usize,
    within90: usize,
    disabled: usize,
    filter: CertFilter,
    show_options: Vec<ShowOption>,
    pager: Pager,
    /// Suggestions for the tag filter, from this vault's certificates.
    tag_options: Vec<String>,
    /// The same, for the bulk change's tag name and value.
    tag_suggest: crate::routes::tag_rows::Suggestions,
}

pub(super) async fn list(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
    Query(filter): Query<CertFilter>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    if let Some(item) =
        vault_ctx::open_by_name(Kind::Certificate, &vault, filter.common.open.as_deref())
    {
        return Ok(item);
    }
    let list_api = api(&state, &session, &vault);
    let (items, hints) = tokio::join!(
        list_api.list_with_pending(),
        crate::routes::hints::for_vault(&state, &session, &vault),
    );
    let items = match items {
        Ok(i) => i,
        Err(err) => {
            return Err(vault_ctx::list_problem(
                shell,
                &err,
                Need::ReadCertificates,
                Kind::Certificate,
                &vault,
                filter.common.open.as_deref(),
            ));
        }
    };
    let now = now_ts();
    let after = state.config.stale_after_days;
    let all: Vec<CertRow> = items
        .iter()
        .map(|i| CertRow::from_item(i, now).mark_stale(after, now))
        .collect();
    let total = all.len();
    let expired = all.iter().filter(|r| r.is_expired()).count();
    let disabled = all.iter().filter(|r| r.is_disabled()).count();
    // As the filters they link to: each takes in the ones before it.
    let at_least = |own: usize, before: usize| if own > 0 { own + before } else { 0 };
    let only30 = all.iter().filter(|r| r.within30()).count();
    let only90 = all.iter().filter(|r| r.within90()).count();
    let within30 = at_least(only30, expired);
    let within90 = at_least(only90, only30 + expired);
    let (tag_suggest, tag_options) = tag_suggestions(
        all.iter()
            .map(|r| (r.tags.as_slice(), r.owners.owner.as_str())),
    );
    let upn = session.0.user.username.clone();
    let matching: Vec<CertRow> = all
        .into_iter()
        .filter(|r| filter.matches(r, upn.as_deref()))
        .collect();
    let matches = (!filter.is_empty()).then_some(matching.len());
    let (rows, pager) = paginate(matching, filter.page, "certificates", |p| {
        filter.page_url(&vault, p)
    });
    let show_options = ShowOption::list(
        &[
            ("", "All certificates"),
            ("expired", "Expired"),
            ("30", "Expired or expiring within 30 days"),
            ("90", "Expired or expiring within 90 days"),
            ("disabled", "Disabled"),
            ("ownerless", "No owner"),
        ],
        &filter.show,
    );
    Ok(render(&ListPage {
        hints,
        pager,
        shell,
        vault,
        rows,
        total,
        matching: matches,
        expired,
        within30,
        within90,
        disabled,
        filter,
        show_options,
        tag_options,
        tag_suggest,
    })
    .into_response())
}

/// What the detail page shows about a certificate version.
pub(super) struct CertView {
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub sans: Vec<String>,
    pub valid_from: String,
    pub valid_to: String,
    /// How far off `valid_to` is, from the certificate as that date is.
    pub ends: String,
    pub self_signed: bool,
}

impl CertView {
    pub(super) fn from_bundle(b: &CertBundle, now: i64) -> Option<Self> {
        let s = x509::summarise(&b.der()?)?;
        Some(Self {
            valid_from: dates::format_datetime(s.not_before),
            valid_to: dates::format_datetime(s.not_after),
            ends: dates::relative_days(s.not_after, now),
            subject: s.subject,
            issuer: s.issuer,
            serial: s.serial,
            sans: s.sans,
            self_signed: s.self_signed,
        })
    }
}

pub(super) struct PolicyView {
    pub issuer: String,
    pub key: String,
    pub exportable: bool,
    pub renewal: String,
    /// The day it was to renew by itself, when that has gone by.
    pub renewal_missed: String,
    pub content_type: String,
    pub validity: String,
}

impl PolicyView {
    pub(super) fn from_policy(p: &Policy, of: &Attributes) -> Self {
        let key = p
            .key_props
            .as_ref()
            .map(|k| {
                let kty = k.kty.clone().unwrap_or_else(|| "RSA".into());
                match (k.key_size, &k.crv) {
                    // The curve first: P-256 and P-256K have the same size.
                    (_, Some(crv)) => format!("{kty} {crv}"),
                    (Some(size), None) => format!("{kty} {size}"),
                    _ => kty,
                }
            })
            .unwrap_or_else(|| "Not set".into());
        Self {
            issuer: match p.issuer_name() {
                "Self" => "Self-signed".into(),
                "Unknown" => "Signed or made outside Key Vault".into(),
                other => crate::text::one_line(other),
            },
            key,
            exportable: p.exportable(),
            renewal: p.renewal(),
            renewal_missed: p
                .renewal_missed(of, now_ts())
                .map(dates::format_date)
                .unwrap_or_default(),
            content_type: if p.content_type() == "application/x-pem-file" {
                "PEM".into()
            } else {
                "PFX (PKCS #12)".into()
            },
            validity: p
                .x509_props
                .as_ref()
                .and_then(|x| x.validity_months)
                .map(|m| crate::text::count(m as usize, "month"))
                .unwrap_or_default(),
        }
    }
}

pub(super) struct PendingView {
    pub status: String,
    pub details: String,
    pub failed: bool,
    /// Failed or cancelled: there is nothing left to stop, only to clear away.
    pub ended: bool,
    /// Self-signed and still being made: usually done in seconds.
    pub creating: bool,
    /// Waiting for somebody to have it signed outside Key Vault.
    pub by_hand: bool,
    /// Which request this is, so that cancelling it can't cancel the next.
    pub id: String,
}

impl PendingView {
    pub(super) fn from_op(op: &Operation) -> Option<Self> {
        let status = op.status.clone().unwrap_or_default();
        if op.completed() {
            return None;
        }
        let failed = op.error.is_some() || status.eq_ignore_ascii_case("failed");
        let self_signed = op.is_self_signed();
        let by_hand = op.is_signed_by_hand();
        let under_way = status.eq_ignore_ascii_case("inProgress") && !failed;
        Some(Self {
            id: op.id().to_owned(),
            creating: self_signed && under_way,
            by_hand: by_hand && under_way,
            status: match status.to_ascii_lowercase().as_str() {
                "inprogress" if self_signed => "Being created".into(),
                "inprogress" if by_hand => "Waiting to be signed".into(),
                "inprogress" => "Waiting for the issuer".into(),
                "failed" => "Failed".into(),
                "cancelled" | "canceled" => "Cancelled".into(),
                _ => crate::text::one_line(&status),
            },
            details: op
                .error
                .as_ref()
                .and_then(|e| e.code.clone())
                .map(|c| format!("The issuer returned {}.", crate::text::one_line(&c)))
                .or_else(|| op.status_details.as_deref().map(crate::text::one_line))
                .unwrap_or_default(),
            failed,
            ended: op.terminal(),
        })
    }
}

#[derive(Template)]
#[template(path = "certs/detail.html")]
struct DetailPage {
    shell: Shell,
    vault: String,
    row: CertRow,
    /// There is a certificate to download, whether or not Keyring can read
    /// what is in it.
    issued: bool,
    cert: Option<CertView>,
    policy: Option<PolicyView>,
    pending: Option<PendingView>,
    /// Set when the pending request couldn't be checked.
    pending_note: Option<String>,
    versions: Vec<CertRow>,
    /// Set when the versions couldn't be read.
    versions_note: Option<String>,
    used_by: crate::routes::used_by::UsedBy,
    access: crate::routes::access::Access,
    hints: crate::routes::hints::Hints,
    /// Optional expiry dashboard URL to return to.
    from: Option<String>,
}

impl DetailPage {
    fn action_href(&self, suffix: impl std::fmt::Display) -> String {
        crate::auth::return_to::append_from(
            &format!("{}{suffix}", self.shell.vault_prefix()),
            self.from.as_deref(),
        )
    }
}

pub(super) async fn detail(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
    Query(q): Query<crate::routes::forms::FromQuery>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    let (name, shell) = checked_name(&name, shell)?;
    let api = api(&state, &session, &vault);
    let path = vault_path(&vault, &format!("/certificates/{name}"));
    let (bundle, versions, pending, used_by, access, hints) = tokio::join!(
        api.get_cert(&name, None),
        api.versions(&name),
        state
            .azure
            .writes
            .observe_certificate(&api.vault_url, &name, api.pending(&name)),
        crate::routes::used_by::for_item(&state, &session, &vault, Kind::Certificate, &name),
        crate::routes::access::for_item(&state, &session, &vault, Kind::Certificate, &name),
        crate::routes::hints::for_item(&state, &session, &vault, Kind::Certificate, &name),
    );
    let bundle = match bundle {
        Ok(b) => b,
        Err(err) => {
            return Err(azure_problem(shell, &err, Need::ReadCertificates, &path));
        }
    };
    let now = now_ts();
    // Each section says why it's empty rather than pretending there's
    // nothing there.
    let role = Need::ReadCertificates.role();
    let (versions, versions_note) = match versions {
        Ok(v) => (v.iter().map(|v| CertRow::from_item(v, now)).collect(), None),
        Err(e) => {
            tracing::warn!(vault = %vault, certificate = %name, error = %e, "couldn't read certificate versions");
            (
                Vec::new(),
                Some(section_note(&e, "this certificate's versions", role)),
            )
        }
    };
    let (pending, pending_note) = match pending {
        Ok(op) => (op.as_ref().and_then(PendingView::from_op), None),
        Err(e) => {
            tracing::warn!(vault = %vault, certificate = %name, error = %e, "couldn't read pending certificate request");
            (
                None,
                Some(section_note(&e, "whether a request is pending", role)),
            )
        }
    };
    let item = CertItem {
        id: bundle.id.clone(),
        attributes: bundle.attributes.clone(),
        tags: bundle.tags.clone(),
        x5t: bundle.x5t.clone(),
    };
    Ok(render(&DetailPage {
        row: CertRow::from_item(&item, now).mark_stale(state.config.stale_after_days, now),
        issued: bundle.der().is_some(),
        cert: CertView::from_bundle(&bundle, now),
        policy: bundle
            .policy
            .as_ref()
            .map(|p| PolicyView::from_policy(p, &bundle.attributes)),
        pending,
        pending_note,
        versions,
        versions_note,
        used_by,
        shell,
        vault,
        access,
        hints,
        from: q.expiry(),
    })
    .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400;

    #[test]
    fn expiry_bands() {
        let now = 1_000_000_000;
        assert_eq!(cert_expiry(None, now), CertExpiry::None);
        assert_eq!(cert_expiry(Some(now), now), CertExpiry::Expired);
        assert_eq!(cert_expiry(Some(now + 10 * DAY), now), CertExpiry::Within30);
        assert_eq!(cert_expiry(Some(now + 60 * DAY), now), CertExpiry::Within90);
        assert_eq!(cert_expiry(Some(now + 200 * DAY), now), CertExpiry::Ok);
    }

    #[test]
    fn pending_wording_depends_on_the_issuer() {
        let op = |status: &str, issuer: &str| Operation {
            status: Some(status.into()),
            issuer: Some(crate::azure::certs::IssuerProps {
                name: Some(issuer.into()),
            }),
            ..Operation::default()
        };
        let p = PendingView::from_op(&op("inProgress", "Self")).unwrap();
        assert_eq!(p.status, "Being created");
        assert!(p.creating);
        let p = PendingView::from_op(&op("inProgress", "DigiCert-OV")).unwrap();
        assert_eq!(p.status, "Waiting for the issuer");
        assert!(!p.creating);
        assert!(PendingView::from_op(&op("completed", "Self")).is_none());
        for spelling in ["cancelled", "canceled"] {
            let p = PendingView::from_op(&op(spelling, "Self")).unwrap();
            assert_eq!((p.status.as_str(), p.creating), ("Cancelled", false));
        }
    }

    /// An error from the issuer is a failure even while Key Vault still says
    /// "in progress", so the page doesn't keep telling people to wait.
    #[test]
    fn a_pending_request_with_an_error_has_failed() {
        let op = |status: &str, code: Option<&str>| Operation {
            status: Some(status.into()),
            issuer: Some(crate::azure::certs::IssuerProps {
                name: Some("Self".into()),
            }),
            error: code.map(|c| crate::azure::certs::OperationError {
                code: Some(c.into()),
            }),
            ..Operation::default()
        };
        for (status, code, failed) in [
            ("inProgress", None, false),
            ("inProgress", Some("IssuerDown"), true),
            ("failed", None, true),
            ("failed", Some("IssuerDown"), true),
        ] {
            let p = PendingView::from_op(&op(status, code)).unwrap();
            assert_eq!(p.failed, failed, "{status} {code:?}");
            assert_eq!(p.creating, !failed, "{status} {code:?}");
            assert_eq!(p.details.contains("IssuerDown"), code.is_some());
        }
    }
}
