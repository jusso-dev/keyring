//! Key pages. Public parts only: nothing here can request or return
//! private key material.

pub(super) mod delete;
pub(super) mod edit;

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde::Deserialize;

use crate::AppState;
use crate::auth::CurrentSession;
use crate::azure::AzureError;
use crate::azure::keys::{KeyBundle, KeyItem, KeysApi, RotateAt, RotationPolicy, iso_words};
use crate::azure::secrets::{ExpiryState, now_ts};
use crate::dates;
use crate::routes::assets::render;
use crate::routes::error::{Halt, Need, NextStep, PageError, PageResult, Problem};
use crate::routes::hints::Action;
use crate::routes::items::{CommonListFilter, ItemMeta, ShowOption, tag_suggestions};
use crate::routes::lifecycle::Kind;
use crate::routes::paging::{Pager, paginate};
use crate::routes::shell::{Section, Shell};
use crate::routes::vault_ctx::{self, azure_problem, checked_name, vault_path};

/// The page for a key that belongs to a certificate. Key Vault makes and
/// changes these keys itself, so Keyring won't change them directly.
pub(super) fn managed_problem(shell: Shell, vault: &str, name: &str) -> Halt {
    crate::audit::refuse(crate::audit::Refusal::ManagedItem);
    PageError::new(
        shell,
        Problem::new(
            StatusCode::FORBIDDEN,
            "This key belongs to a certificate",
            format!("This key belongs to the certificate {name}. Change it from the certificate."),
        )
        .with_next(NextStep::Go {
            url: vault_path(vault, &format!("/certificates/{name}")),
            label: "Open the certificate",
        }),
    )
    .into()
}

/// Read the key and refuse if it belongs to a certificate. A missing key
/// gets the normal not-found page.
pub(crate) async fn unmanaged_key(
    state: &AppState,
    session: &CurrentSession,
    vault: &str,
    name: &str,
    shell: Shell,
) -> Result<(KeyBundle, Shell), Halt> {
    match api(state, session, vault).get(name, None).await {
        Ok(b) if b.managed.unwrap_or(false) => Err(managed_problem(shell, vault, name)),
        Ok(b) => Ok((b, shell)),
        Err(e) => Err(azure_problem(
            shell,
            &e,
            Need::ReadKeys,
            &vault_path(vault, &format!("/keys/{name}")),
        )),
    }
}

/// A part of a page that loads separately: what to say when it couldn't.
pub(super) fn section_note(err: &AzureError, what: &str, role: &str) -> String {
    match err {
        AzureError::Status { status: 403, .. } => {
            format!("You can't see {what}. That needs the {role} role.")
        }
        _ => format!("Couldn't load {what} just now. Refresh the page to try again."),
    }
}

pub(super) fn current_vault(
    session: &CurrentSession,
    shell: Shell,
    vault: &str,
) -> Result<(String, Shell), Halt> {
    vault_ctx::path_vault(session, shell, Section::Keys, vault)
}

pub(super) fn api<'a>(
    state: &'a AppState,
    session: &'a CurrentSession,
    vault: &str,
) -> KeysApi<'a> {
    KeysApi {
        azure: &state.azure,
        session: &session.0,
        vault_url: state.config.vault_url(vault),
    }
}

pub(super) struct KeyRow {
    pub name: String,
    pub version: String,
    pub enabled: bool,
    pub created: String,
    pub created_at: Option<i64>,
    /// The "Not changed in over ..." badge, or empty. Set by `mark_stale`.
    pub stale: String,
    pub expires: String,
    pub expires_note: String,
    pub expiry: ExpiryState,
    /// Its start date, with how far off, when it has one that is still to
    /// come. Until then Key Vault won't sign, encrypt or wrap with it. Set
    /// outside Keyring.
    pub starts: Option<String>,
    /// Tags, without the description, owner and notify.
    pub tags: Vec<(String, String)>,
    /// The note in the `description` tag, or empty.
    pub description: String,
    /// The `owner` and `notify` tags.
    pub owners: crate::owner::OfItem,
    pub managed: bool,
    /// The tags the tag filter and search box match: every tag but the
    /// description, `owner` and `notify` included.
    pub filter_tags: Vec<(String, String)>,
    pub filter_text: String,
}

impl KeyRow {
    /// Set the badge for a value unchanged in more than `after_days`.
    pub(super) fn mark_stale(mut self, after_days: u32, now: i64) -> Self {
        self.stale = crate::age::stale_badge(self.created_at, self.managed, after_days, now);
        self
    }

    pub(super) fn from_item(k: &KeyItem, now: i64) -> Self {
        let a = &k.attributes;
        let meta = ItemMeta::from_item(k.name(), k.tags(), "");
        Self {
            name: k.name().to_owned(),
            version: k.version().to_owned(),
            enabled: a.is_enabled(),
            created: a.created.map(dates::format_datetime).unwrap_or_default(),
            created_at: a.created,
            stale: String::new(),
            expires: a.expires.map(dates::format_date).unwrap_or_default(),
            expires_note: a
                .expires
                .map(|e| dates::relative_days(e, now))
                .unwrap_or_default(),
            expiry: a.expiry_state(now),
            starts: a.not_before.filter(|n| *n > now).map(|n| {
                let left = dates::relative_days(n, now);
                format!("{} ({left})", dates::format_datetime(n))
            }),
            tags: meta.tags,
            description: meta.description,
            owners: meta.owners,
            managed: k.managed.unwrap_or(false),
            filter_tags: meta.filter_tags,
            filter_text: meta.filter_text,
        }
    }

    pub(super) fn is_expired(&self) -> bool {
        self.expiry == ExpiryState::Expired
    }
    pub(super) fn is_expiring(&self) -> bool {
        self.expiry == ExpiryState::Soon
    }
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct KeyFilter {
    #[serde(flatten)]
    pub common: CommonListFilter,
    /// `expiring` (within 30 days, not yet expired), `expired` or
    /// `disabled`.
    #[serde(default)]
    pub show: String,
    #[serde(default)]
    pub page: Option<usize>,
}

impl KeyFilter {
    pub(super) fn matches(&self, r: &KeyRow, upn: Option<&str>) -> bool {
        self.common
            .matches(&r.filter_text, &r.filter_tags, &r.owners, None, upn)
            && match self.show.as_str() {
                "expiring" => r.is_expiring(),
                "expired" => r.is_expired(),
                "disabled" => !r.enabled,
                "ownerless" => r.owners.is_ownerless() && !r.managed,
                _ => true,
            }
    }

    fn page_url(&self, vault: &str, page: usize) -> String {
        let extra = format!("&show={}", crate::auth::return_to::encode(&self.show));
        self.common.page_url(vault, "/keys", &extra, page)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.common.is_empty() && self.show.is_empty()
    }
}

#[derive(Template)]
#[template(path = "keys/list.html")]
struct ListPage {
    hints: crate::routes::hints::Hints,
    shell: Shell,
    vault: String,
    rows: Vec<KeyRow>,
    total: usize,
    /// How many of them the filters let through, on every page, with one on.
    matching: Option<usize>,
    expired: usize,
    expiring: usize,
    disabled: usize,
    managed: usize,
    filter: KeyFilter,
    show_options: Vec<ShowOption>,
    pager: Pager,
    /// Suggestions for the tag filter, from this vault's keys.
    tag_options: Vec<String>,
    /// The same, for the bulk change's tag name and value.
    tag_suggest: crate::routes::tag_rows::Suggestions,
}

pub(super) async fn list(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
    Query(filter): Query<KeyFilter>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    if let Some(item) = vault_ctx::open_by_name(Kind::Key, &vault, filter.common.open.as_deref()) {
        return Ok(item);
    }
    let list_api = api(&state, &session, &vault);
    let (items, hints) = tokio::join!(
        list_api.list(),
        crate::routes::hints::for_vault(&state, &session, &vault),
    );
    let items = match items {
        Ok(i) => i,
        Err(e) => {
            return Err(vault_ctx::list_problem(
                shell,
                &e,
                Need::ReadKeys,
                Kind::Key,
                &vault,
                filter.common.open.as_deref(),
            ));
        }
    };
    let now = now_ts();
    let after = state.config.stale_after_days;
    let all: Vec<KeyRow> = items
        .iter()
        .map(|k| KeyRow::from_item(k, now).mark_stale(after, now))
        .collect();
    let total = all.len();
    let expired = all.iter().filter(|r| r.is_expired()).count();
    let expiring = all.iter().filter(|r| r.is_expiring()).count();
    let disabled = all.iter().filter(|r| !r.enabled).count();
    let managed = all.iter().filter(|r| r.managed).count();
    let (tag_suggest, tag_options) = tag_suggestions(
        all.iter()
            .map(|r| (r.tags.as_slice(), r.owners.owner.as_str())),
    );
    let upn = session.0.user.username.clone();
    let matching: Vec<KeyRow> = all
        .into_iter()
        .filter(|r| filter.matches(r, upn.as_deref()))
        .collect();
    let matches = (!filter.is_empty()).then_some(matching.len());
    let (rows, pager) = paginate(matching, filter.page, "keys", |p| {
        filter.page_url(&vault, p)
    });
    let show_options = ShowOption::list(
        &[
            ("", "All keys"),
            ("expiring", "Expiring within 30 days"),
            ("expired", "Expired"),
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
        expiring,
        disabled,
        managed,
        filter,
        show_options,
        tag_options,
        tag_suggest,
    })
    .into_response())
}

pub(super) struct RotationView {
    pub rotate_after: String,
    pub notify_before: String,
    pub expiry: String,
    pub any: bool,
    /// It goes by an expiry date that the current version doesn't have.
    pub stuck: bool,
}

impl RotationView {
    fn from_policy(p: &RotationPolicy, expires: bool) -> Self {
        let words = |d: Option<&str>| d.map(iso_words).unwrap_or_default();
        let rotate_after = match p.rotate_at() {
            Some(RotateAt::AfterCreate(d)) => {
                format!("{} after each version is made", iso_words(&d))
            }
            Some(RotateAt::BeforeExpiry(d)) => {
                format!("{} before each version expires", iso_words(&d))
            }
            None => String::new(),
        };
        Self {
            any: !p.is_key_vault_default()
                && (!p.lifetime_actions.is_empty() || p.expiry().is_some()),
            notify_before: words(p.notify_before()),
            expiry: words(p.expiry()),
            stuck: !rotate_after.is_empty() && !p.rotates(expires),
            rotate_after,
        }
    }
}

#[derive(Template)]
#[template(path = "keys/detail.html")]
struct DetailPage {
    shell: Shell,
    vault: String,
    row: KeyRow,
    kind: String,
    operations: Vec<&'static str>,
    pem: Option<String>,
    jwk: String,
    versions: Vec<KeyRow>,
    /// Set when the versions couldn't be read.
    versions_note: Option<String>,
    rotation: Option<RotationView>,
    /// Set when the rotation policy couldn't be read.
    rotation_note: Option<String>,
    hsm: bool,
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

/// Plain names for permitted operations.
fn op_label(op: &str) -> &'static str {
    match op {
        "encrypt" => "Encrypt",
        "decrypt" => "Decrypt",
        "sign" => "Sign",
        "verify" => "Verify signatures",
        "wrapKey" => "Wrap other keys",
        "unwrapKey" => "Unwrap other keys",
        "import" => "Import",
        "export" => "Release to a trusted environment",
        _ => "Other",
    }
}

fn bundle_row(b: &KeyBundle, now: i64) -> KeyRow {
    KeyRow::from_item(
        &KeyItem {
            kid: b.kid().to_owned(),
            attributes: b.attributes.clone(),
            tags: b.tags.clone(),
            managed: b.managed,
        },
        now,
    )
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
    let keys = api(&state, &session, &vault);
    let (bundle, versions, rotation, used_by, access, hints) = tokio::join!(
        keys.get(&name, None),
        keys.versions(&name),
        keys.rotation_policy(&name),
        crate::routes::used_by::for_item(&state, &session, &vault, Kind::Key, &name),
        crate::routes::access::for_item(&state, &session, &vault, Kind::Key, &name),
        crate::routes::hints::for_item(&state, &session, &vault, Kind::Key, &name),
    );
    let bundle = match bundle {
        Ok(b) => b,
        Err(e) => {
            return Err(azure_problem(
                shell,
                &e,
                Need::ReadKeys,
                &vault_path(&vault, &format!("/keys/{name}")),
            ));
        }
    };
    let now = now_ts();
    // Each section says why it's empty rather than pretending there's
    // nothing there.
    let (versions, versions_note) = match versions {
        Ok(v) => (v.iter().map(|v| KeyRow::from_item(v, now)).collect(), None),
        Err(e) => {
            tracing::warn!(vault = %vault, key = %name, error = %e, "couldn't read key versions");
            (
                Vec::new(),
                Some(section_note(
                    &e,
                    "this key's versions",
                    Need::ReadKeys.role(),
                )),
            )
        }
    };
    let (rotation, rotation_note) = match rotation {
        Ok(p) => (
            Some(RotationView::from_policy(
                &p,
                bundle.attributes.expires.is_some(),
            )),
            None,
        ),
        Err(AzureError::Status { status: 404, .. }) => (None, None),
        Err(e) => {
            tracing::warn!(vault = %vault, key = %name, error = %e, "couldn't read key rotation policy");
            (
                None,
                Some(section_note(
                    &e,
                    "the rotation policy",
                    Need::ReadKeys.role(),
                )),
            )
        }
    };
    Ok(render(&DetailPage {
        row: bundle_row(&bundle, now).mark_stale(state.config.stale_after_days, now),
        kind: bundle.key.describe(),
        hsm: bundle.key.kty.ends_with("-HSM"),
        operations: bundle.key.key_ops.iter().map(|o| op_label(o)).collect(),
        pem: bundle.key.to_pem(),
        jwk: bundle.key.to_json(),
        versions,
        versions_note,
        rotation,
        rotation_note,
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

    /// A key is active from its start, that second included.
    #[test]
    fn a_key_starts_later_only_until_it_starts() {
        let now = 1_790_000_000;
        let starts = |nbf: i64| {
            let item = serde_json::json!({
                "kid": "https://kv.vault.azure.net/keys/k",
                "attributes": {"enabled": true, "nbf": nbf},
            });
            KeyRow::from_item(&serde_json::from_value(item).unwrap(), now).starts
        };
        assert_eq!(starts(now - 1), None);
        assert_eq!(starts(now), None);
        assert!(starts(now + 1).is_some());
    }
}
