//! Secrets pages: list, search and detail.

pub(super) mod copy;
pub(super) mod delete;
pub(super) mod edit;
pub(super) mod form;
pub(super) mod import;
pub(super) mod import_file;
pub(super) mod reveal;
pub(super) mod versions;

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use serde::Deserialize;

use crate::AppState;
use crate::age;
use crate::auth::CurrentSession;
use crate::azure::secrets::{ExpiryState, SecretItem, SecretsApi, now_ts};
use crate::dates;
use crate::routes::assets::render;
use crate::routes::error::{Halt, Need, PageResult};
use crate::routes::hints::Action;
use crate::routes::items::{CommonListFilter, ItemMeta, ShowOption, tag_suggestions};
use crate::routes::lifecycle::Kind;
use crate::routes::paging::{Pager, paginate};
use crate::routes::shell::{Section, Shell};
use crate::routes::vault_ctx::{self, vault_path};
pub(super) use crate::routes::vault_ctx::{azure_problem, checked_name, write_problem};

/// One row in the list, ready to show.
pub(super) struct SecretRow {
    pub name: String,
    pub enabled: bool,
    pub content_type: String,
    /// When the current version was made: when the value last changed.
    pub changed: String,
    /// "N days ago" for [`Self::changed`].
    pub changed_note: String,
    pub created_at: Option<i64>,
    /// The "Not changed in over ..." badge, or empty. Set by
    /// [`Self::mark_stale`].
    pub stale: String,
    pub expires: String,
    pub expires_note: String,
    pub expiry: ExpiryState,
    pub not_yet_valid: bool,
    /// Tags, without the description, owner and notify.
    pub tags: Vec<(String, String)>,
    /// The note in the `description` tag, or empty.
    pub description: String,
    /// The `owner` and `notify` tags.
    pub owners: crate::owner::OfItem,
    pub managed: bool,
    /// The `keyring-reveal` limit, and the tag as set when Keyring didn't
    /// write it.
    pub limit: crate::reveal_limit::Limit,
    pub limit_odd: Option<String>,
    /// The tags the tag filter and search box match: every tag but the
    /// description, `owner` and `notify` included.
    pub filter_tags: Vec<(String, String)>,
    pub filter_text: String,
}

impl SecretRow {
    pub(super) fn from_item(item: &SecretItem, now: i64) -> Self {
        let a = &item.attributes;
        let meta = ItemMeta::from_item(
            item.name(),
            item.tags(),
            item.content_type.as_deref().unwrap_or_default(),
        );
        Self {
            name: item.name().to_owned(),
            enabled: a.is_enabled(),
            content_type: item.content_type.clone().unwrap_or_default(),
            changed: a.created.map(dates::format_date).unwrap_or_default(),
            changed_note: a
                .created
                .map(|c| dates::relative_days(c, now))
                .unwrap_or_default(),
            created_at: a.created,
            stale: String::new(),
            expires: a.expires.map(dates::format_date).unwrap_or_default(),
            expires_note: a
                .expires
                .map(|e| dates::relative_days(e, now))
                .unwrap_or_default(),
            expiry: a.expiry_state(now),
            not_yet_valid: a.not_yet_valid(now),
            tags: meta.tags,
            description: meta.description,
            owners: meta.owners,
            managed: item.managed.unwrap_or(false),
            limit: crate::reveal_limit::of(item.tags()),
            limit_odd: crate::reveal_limit::Field::of(item.tags()).odd,
            filter_tags: meta.filter_tags,
            filter_text: meta.filter_text,
        }
    }

    /// The content type as the pages show it: a Keyring type's name, from
    /// the content type alone (no value is read), or the content type as
    /// it is.
    pub(super) fn type_shown(&self) -> std::borrow::Cow<'_, str> {
        crate::secret_types::shown(&self.content_type)
    }

    pub(super) fn type_in_list(&self) -> std::borrow::Cow<'_, str> {
        crate::secret_types::in_list(&self.content_type)
    }

    pub(super) fn is_expired(&self) -> bool {
        self.expiry == ExpiryState::Expired
    }

    pub(super) fn is_expiring(&self) -> bool {
        self.expiry == ExpiryState::Soon
    }

    /// Set the badge for a value unchanged in more than `after_days`.
    pub(super) fn mark_stale(mut self, after_days: u32, now: i64) -> Self {
        self.stale = age::stale_badge(self.created_at, self.managed, after_days, now);
        self
    }

    /// The value hasn't changed in more than `days`. Never true for a
    /// certificate's backing secret, which changes with the certificate.
    fn older_than(&self, days: u32, now: i64) -> bool {
        !self.managed && age::is_stale(self.created_at, days, now)
    }
}

/// Most days the "Not changed in over" filter takes: a hundred years.
const MAX_OLDER_DAYS: u32 = 36_500;

/// List filters. All optional.
#[derive(Debug, Default, Clone, Deserialize)]
pub(super) struct SecretFilter {
    #[serde(flatten)]
    pub common: CommonListFilter,
    /// `expiring` (within 30 days, not yet expired), `expired` or
    /// `disabled`.
    #[serde(default)]
    pub show: String,
    /// "Not changed in over N days": a whole number of days, or empty.
    #[serde(default)]
    pub older: String,
    #[serde(default)]
    pub page: Option<usize>,
}

impl SecretFilter {
    pub(super) fn is_empty(&self) -> bool {
        self.common.is_empty() && self.show.is_empty() && self.older.trim().is_empty()
    }

    /// Something is filtered by: not only a number of days that wasn't one.
    fn narrows(&self) -> bool {
        !self.common.is_empty() || !self.show.is_empty() || matches!(self.older_days(), Ok(Some(_)))
    }

    /// The days in the "Not changed in over" filter. `Ok(None)` when it is
    /// empty, `Err(())` when it isn't a whole number from 1 to
    /// [`MAX_OLDER_DAYS`].
    pub(super) fn older_days(&self) -> Result<Option<u32>, ()> {
        let v = self.older.trim();
        if v.is_empty() {
            return Ok(None);
        }
        v.parse::<u32>()
            .ok()
            .filter(|d| (1..=MAX_OLDER_DAYS).contains(d))
            .map(Some)
            .ok_or(())
    }

    pub(super) fn matches(&self, row: &SecretRow, now: i64, upn: Option<&str>) -> bool {
        if let Ok(Some(days)) = self.older_days()
            && !row.older_than(days, now)
        {
            return false;
        }
        if !self
            .common
            .matches(&row.filter_text, &row.filter_tags, &row.owners, None, upn)
        {
            return false;
        }
        match self.show.as_str() {
            "expiring" => row.expiry == ExpiryState::Soon,
            "expired" => row.expiry == ExpiryState::Expired,
            "disabled" => !row.enabled,
            // One that a certificate holds is the certificate's owner's.
            "ownerless" => row.owners.is_ownerless() && !row.managed,
            _ => true,
        }
    }

    fn page_url(&self, vault: &str, page: usize) -> String {
        let enc = crate::auth::return_to::encode;
        let extra = format!("&show={}&older={}", enc(&self.show), enc(self.older.trim()));
        self.common.page_url(vault, "/secrets", &extra, page)
    }
}

#[derive(Template)]
#[template(path = "secrets/list.html")]
struct ListPage {
    hints: crate::routes::hints::Hints,
    shell: Shell,
    vault: String,
    rows: Vec<SecretRow>,
    total: usize,
    /// How many of them the filters let through, on every page, with one on.
    matching: Option<usize>,
    page_counts: bool,
    expired_count: usize,
    expiring_count: usize,
    disabled_count: usize,
    managed_count: usize,
    /// Values unchanged past `KEYRING_STALE_AFTER_DAYS`.
    stale_count: usize,
    stale_after_days: u32,
    /// "over a year", or "over N days".
    stale_phrase: String,
    /// The "Not changed in over" filter isn't a usable number.
    older_error: bool,
    filter: SecretFilter,
    show_options: Vec<ShowOption>,
    pager: Pager,
    /// Suggestions for the tag filter, from this vault's secrets.
    tag_options: Vec<String>,
    /// The same, for the bulk change's tag name and value.
    tag_suggest: crate::routes::tag_rows::Suggestions,
}

/// The chosen vault, or the page to show when there isn't one.
pub(super) fn current_vault(
    session: &CurrentSession,
    shell: Shell,
    vault: &str,
) -> Result<(String, Shell), Halt> {
    vault_ctx::path_vault(session, shell, Section::Secrets, vault)
}

pub(super) fn api<'a>(
    state: &'a AppState,
    session: &'a CurrentSession,
    vault: &str,
) -> SecretsApi<'a> {
    SecretsApi {
        azure: &state.azure,
        session: &session.0,
        vault_url: state.config.vault_url(vault),
    }
}

pub(super) async fn list(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
    Query(filter): Query<SecretFilter>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    if let Some(item) = vault_ctx::open_by_name(Kind::Secret, &vault, filter.common.open.as_deref())
    {
        return Ok(item);
    }
    let list_api = api(&state, &session, &vault);
    let (items, hints) = tokio::join!(
        async {
            if filter.is_empty() {
                let batch = list_api
                    .browse(
                        &vault,
                        filter.page.unwrap_or(1).max(1),
                        crate::routes::paging::PER_PAGE,
                    )
                    .await?;
                Ok((
                    std::sync::Arc::new(batch.items),
                    Some((batch.page, batch.more)),
                ))
            } else {
                Ok((
                    list_api
                        .inventory(&vault, filter.page.unwrap_or(1) > 1)
                        .await?,
                    None,
                ))
            }
        },
        crate::routes::hints::for_vault(&state, &session, &vault),
    );
    let (items, window) = match items {
        Ok(items) => items,
        Err(err) => {
            return Err(vault_ctx::list_problem(
                shell,
                &err,
                Need::ReadSecrets,
                Kind::Secret,
                &vault,
                filter.common.open.as_deref(),
            ));
        }
    };
    if let Some((page, _)) = window
        && page != filter.page.unwrap_or(1)
    {
        let mut response =
            axum::response::Redirect::to(&filter.page_url(&vault, page)).into_response();
        crate::routes::flash::set(
            &state,
            &mut response,
            &crate::routes::flash::Flash::error(format!(
                "That page's saved position is unavailable. Continue from page {page}."
            )),
        );
        return Ok(response);
    }
    let now = now_ts();
    let after = state.config.stale_after_days;
    let all: Vec<SecretRow> = items
        .iter()
        .map(|i| SecretRow::from_item(i, now).mark_stale(after, now))
        .collect();
    let total = all.len();
    let stale_count = all.iter().filter(|r| !r.stale.is_empty()).count();
    let expired_count = all.iter().filter(|r| r.is_expired()).count();
    let expiring_count = all.iter().filter(|r| r.is_expiring()).count();
    let disabled_count = all.iter().filter(|r| !r.enabled).count();
    let managed_count = all.iter().filter(|r| r.managed).count();
    let (tag_suggest, tag_options) = tag_suggestions(
        all.iter()
            .map(|r| (r.tags.as_slice(), r.owners.owner.as_str())),
    );

    let upn = session.0.user.username.clone();
    let matching: Vec<SecretRow> = all
        .into_iter()
        .filter(|r| filter.matches(r, now, upn.as_deref()))
        .collect();
    let matches = filter.narrows().then_some(matching.len());
    let (rows, pager) = if let Some((page, more)) = window {
        let pager = Pager {
            page,
            pages: page + usize::from(more),
            shown_from: 0,
            shown: matching.len(),
            noun: "secrets",
            prev_url: (page > 1).then(|| filter.page_url(&vault, page - 1)),
            next_url: more.then(|| filter.page_url(&vault, page + 1)),
        };
        (matching, pager)
    } else {
        paginate(matching, filter.page, "secrets", |p| {
            filter.page_url(&vault, p)
        })
    };
    let page_counts = window.is_some_and(|(p, more)| p > 1 || more);

    let show_options = ShowOption::list(
        &[
            ("", "All secrets"),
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
        page_counts,
        expired_count,
        expiring_count,
        disabled_count,
        managed_count,
        stale_count,
        stale_after_days: after,
        stale_phrase: age::stale_phrase(after),
        older_error: filter.older_days().is_err(),
        filter,
        show_options,
        tag_options,
        tag_suggest,
    })
    .into_response())
}

#[derive(Template)]
#[template(path = "secrets/detail.html")]
struct DetailPage {
    shell: Shell,
    vault: String,
    row: SecretRow,
    version: String,
    created: String,
    updated: String,
    not_before: String,
    /// What happens if it's deleted, in a sentence.
    recovery: String,
    used_by: crate::routes::used_by::UsedBy,
    /// What the rotation tags claim, if any are set.
    rotation: Option<crate::rotation::Rotation>,
    access: crate::routes::access::Access,
    hints: crate::routes::hints::Hints,
    /// The Shared with panel, with `KEYRING_SHARING` on.
    shared_with: Option<crate::routes::share::SharedWith>,
    /// An older version has a reveal limit, which a share would go round.
    older_limited: bool,
    /// Sibling environments when this vault belongs to an environment group.
    siblings: Option<crate::routes::environments::SiblingsView>,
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
    let secrets = api(&state, &session, &vault);
    let (versions, used_by, access, hints, shared_with, siblings) = tokio::join!(
        secrets.versions(&name),
        crate::routes::used_by::for_item(&state, &session, &vault, Kind::Secret, &name),
        crate::routes::access::for_item(&state, &session, &vault, Kind::Secret, &name),
        crate::routes::hints::for_item(&state, &session, &vault, Kind::Secret, &name),
        crate::routes::share::for_item(&state, &session, &vault, &name),
        crate::routes::environments::siblings_for_secret(&state, &session, &vault, &name),
    );
    let versions = versions.and_then(|v| {
        if v.is_empty() {
            Err(crate::azure::secrets::not_there())
        } else {
            Ok(v)
        }
    });
    let versions = match versions {
        Ok(v) => v,
        Err(err) => {
            let path = vault_path(&vault, &format!("/secrets/{name}"));
            return Err(azure_problem(shell, &err, Need::ReadSecrets, &path));
        }
    };
    let (item, older) = (&versions[0], &versions[1..]);
    let older_limited = older
        .iter()
        .any(|v| crate::routes::share::has_reveal_limit(v.tags()));
    let now = now_ts();
    let a = &item.attributes;
    let row = SecretRow::from_item(item, now).mark_stale(state.config.stale_after_days, now);
    let can_copy = row.enabled && !row.limit.refuses_reveal();
    let siblings = siblings
        .filter(|_| !row.managed)
        .map(|s| s.of_item(&row.content_type, can_copy));
    Ok(render(&DetailPage {
        version: item.version().to_owned(),
        created: a.created.map(dates::format_datetime).unwrap_or_default(),
        updated: a.updated.map(dates::format_datetime).unwrap_or_default(),
        not_before: a.not_before.map(dates::format_datetime).unwrap_or_default(),
        recovery: crate::routes::lifecycle::Recovery::of(a).sentence(Kind::Secret),
        rotation: crate::rotation::Rotation::from_tags(&row.filter_tags),
        row,
        shell,
        vault,
        used_by,
        access,
        hints,
        shared_with,
        older_limited,
        siblings,
        from: q.expiry(),
    })
    .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str, enabled: bool, expiry: ExpiryState, tags: &[(&str, &str)]) -> SecretRow {
        SecretRow {
            name: name.into(),
            enabled,
            content_type: String::new(),
            changed: String::new(),
            changed_note: String::new(),
            created_at: None,
            stale: String::new(),
            expires: String::new(),
            expires_note: String::new(),
            expiry,
            not_yet_valid: false,
            tags: tags
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect(),
            description: String::new(),
            owners: crate::owner::OfItem::default(),
            managed: false,
            limit: crate::reveal_limit::Limit::Open,
            limit_odd: None,
            filter_tags: tags
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect(),
            filter_text: std::iter::once(name.to_lowercase())
                .chain(tags.iter().map(|(k, v)| format!("{k}={v}").to_lowercase()))
                .collect::<Vec<_>>()
                .join(" "),
        }
    }

    fn f(q: &str, tag: &str, show: &str) -> SecretFilter {
        SecretFilter {
            common: CommonListFilter {
                q: q.into(),
                tag: tag.into(),
                mine: String::new(),
                open: None,
            },
            show: show.into(),
            older: String::new(),
            page: None,
        }
    }

    #[test]
    fn types_show_by_name() {
        assert_eq!(
            crate::secret_types::shown("application/vnd.keyring.login+json;v=1"),
            "Login"
        );
        assert_eq!(
            crate::secret_types::shown("application/vnd.keyring.ssh-key+json;v=1"),
            "SSH private key"
        );
        assert_eq!(crate::secret_types::shown("text/plain"), "text/plain");
        // Unknown version: shown as it is.
        assert_eq!(
            crate::secret_types::shown("application/vnd.keyring.login+json;v=9"),
            "application/vnd.keyring.login+json;v=9"
        );
        assert_eq!(crate::secret_types::shown(""), "");
    }

    #[test]
    fn filters() {
        let r = row("db-password", true, ExpiryState::Soon, &[("env", "prod")]);
        assert!(f("DB", "", "").matches(&r, 0, None));
        assert!(!f("api", "", "").matches(&r, 0, None));
        assert!(f("", "env=PROD", "").matches(&r, 0, None));
        assert!(!f("", "env=test", "").matches(&r, 0, None));
        assert!(f("", "", "expiring").matches(&r, 0, None));
        assert!(!f("", "", "expired").matches(&r, 0, None));
        assert!(!f("", "", "disabled").matches(&r, 0, None));
        // The search box matches tags too, as the live filter does.
        assert!(f("prod", "", "").matches(&r, 0, None));
        assert!(f("env=pr", "", "").matches(&r, 0, None));
        assert!(!f("staging", "", "").matches(&r, 0, None));
        let d = row("old", false, ExpiryState::Expired, &[]);
        assert!(f("", "", "disabled").matches(&d, 0, None));
        assert!(f("", "", "expired").matches(&d, 0, None));
        // "Expiring" means soon, not already expired, to match its count.
        assert!(!f("", "", "expiring").matches(&d, 0, None));
    }

    #[test]
    fn owned_by_me_uses_the_session_upn() {
        let mut r = row("db", true, ExpiryState::None, &[]);
        r.owners = crate::owner::OfItem {
            owner: "Team@example.com".into(),
            notify: "sam@example.com, ALEX@example.com".into(),
        };
        let mine = SecretFilter {
            common: CommonListFilter {
                mine: "1".into(),
                ..CommonListFilter::default()
            },
            ..f("", "", "")
        };
        assert!(mine.matches(&r, 0, Some("alex@example.com")));
        assert!(mine.matches(&r, 0, Some("team@EXAMPLE.com")));
        assert!(!mine.matches(&r, 0, Some("pat@example.com")));
        assert!(!mine.matches(&r, 0, None), "no UPN, no match");
        assert!(f("", "", "").matches(&r, 0, None));
        // Combined with other filters, and kept on the next page without
        // the address.
        assert!(
            !SecretFilter {
                show: "disabled".into(),
                ..mine.clone()
            }
            .matches(&r, 0, Some("alex@example.com"))
        );
        let url = mine.page_url("kv", 2);
        assert!(url.contains("mine=1") && !url.contains('@'), "{url}");
        assert!(!mine.is_empty());
    }

    #[test]
    fn not_changed_in_over_n_days() {
        const DAY: i64 = 86_400;
        let now = 1_800_000_000;
        let mut r = row("old", true, ExpiryState::None, &[]);
        r.created_at = Some(now - 100 * DAY);
        let older = |days: &str| SecretFilter {
            older: days.into(),
            ..f("", "", "")
        };
        assert!(older("99").matches(&r, now, None));
        assert!(
            !older("100").matches(&r, now, None),
            "exactly 100 days isn't over"
        );
        assert!(older("").matches(&r, now, None));
        // A bad number filters nothing, and the page says so.
        assert!(older("abc").matches(&r, now, None));
        assert_eq!(older("abc").older_days(), Err(()));
        assert_eq!(older("0").older_days(), Err(()));
        assert_eq!(older("36501").older_days(), Err(()));
        assert_eq!(older(" 30 ").older_days(), Ok(Some(30)));
        // A certificate's backing secret changes with the certificate.
        r.managed = true;
        assert!(!older("99").matches(&r, now, None));
        assert_eq!(r.mark_stale(30, now).stale, "");
        let mut n = row("new", true, ExpiryState::None, &[]);
        n.created_at = Some(now - 400 * DAY);
        assert_eq!(n.mark_stale(365, now).stale, "Not changed in over a year");
    }
}
