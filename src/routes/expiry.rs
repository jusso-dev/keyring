//! Expiry dashboard across vaults, and its CSV export.
//!
//! Vaults are read through [`crate::azure::fanout`], by way of
//! [`super::every_vault`]: a few at a time, each with its own time limit,
//! and the whole read within a deadline, so the page always comes back with
//! what it found. Vaults that can't be read, or weren't reached in time,
//! are listed with the reason. Lists read in the last minute, by this page
//! or by search, are reused.

use askama::Template;
use axum::extract::{Query, State};
use axum::response::IntoResponse;
use serde::Deserialize;

use crate::AppState;
use crate::auth::CurrentSession;
use crate::azure::AzureError;
use crate::azure::fanout::Skipped;
use crate::azure::secrets::now_ts;
use crate::expiry::{self, Group, Item, ItemType};
use crate::rotation::Rotation;
use crate::routes::assets::render;
use crate::routes::error::{Need, PageError, PageResult, Problem};
use crate::routes::every_vault::{self, MAX_VAULTS};
use crate::routes::paging::{Pager, group_rows};
use crate::routes::shell::{Section, Shell};

#[derive(Debug, Default, Deserialize, Clone)]
pub(super) struct ExpiryFilter {
    /// One vault, or empty for all.
    #[serde(default)]
    pub vault: String,
    /// `secret`, `certificate`, `key` or empty.
    #[serde(default, rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub tag: String,
    /// A group slug, or empty for all.
    #[serde(default)]
    pub group: String,
    /// With a group: which page of it. Never in the links [`Self::query`]
    /// makes, so a changed filter starts at the first page.
    #[serde(default)]
    pub page: Option<usize>,
}

/// The types an item filter knows.
pub(super) const KINDS: [&str; 3] = ["secret", "certificate", "key"];

/// Empty `value` unless it is one of `known`. The form would show a filter it
/// doesn't know as not set, while the page came out empty.
pub(super) fn only_known(value: &mut String, known: &[&str]) {
    if !known.contains(&value.as_str()) {
        value.clear();
    }
}

impl ExpiryFilter {
    fn known(mut self) -> Self {
        only_known(&mut self.kind, &KINDS);
        only_known(&mut self.group, &Group::ALL.map(Group::slug));
        self
    }

    fn matches(&self, i: &Item, now: i64) -> bool {
        if !self.kind.is_empty() && i.kind.slug() != self.kind {
            return false;
        }
        if !self.group.is_empty() && i.group(now).slug() != self.group {
            return false;
        }
        i.has_tag(&self.tag)
    }

    fn query(&self) -> String {
        let enc = crate::auth::return_to::encode;
        format!(
            "vault={}&type={}&tag={}&group={}",
            enc(&self.vault),
            enc(&self.kind),
            enc(&self.tag),
            enc(&self.group)
        )
    }

    /// This view's own URL, so an item opened from here can return to it
    /// after saving.
    fn self_url(&self) -> String {
        if self.vault.is_empty()
            && self.kind.is_empty()
            && self.tag.is_empty()
            && self.group.is_empty()
        {
            return "/expiry".into();
        }
        let mut url = format!("/expiry?{}", self.query());
        if let Some(p) = self.page.filter(|p| *p > 1 && !self.group.is_empty()) {
            url.push_str(&format!("&page={p}"));
        }
        url
    }
}

pub(super) struct Loaded {
    pub items: Vec<Item>,
    pub skipped: Vec<Skipped>,
    pub unread: bool,
    pub vault_names: Vec<String>,
    pub capped: bool,
    /// The vault filter names a vault that isn't in the list.
    pub unknown_vault: bool,
}

impl Loaded {
    /// Keep status and reason in the Type and Name columns of both exports.
    pub(super) fn append_coverage(&self, body: &mut String, vault: &str, kind: &str) {
        let cols = body
            .lines()
            .next()
            .expect("inventory header")
            .split(',')
            .count();
        let mut notes = crate::csv::CsvWriter::with_header("", 0);
        if self.unknown_vault {
            notes.not_read(vault, "Not in the list of vaults you can see", cols);
        }
        for gap in &self.skipped {
            if kind.is_empty() && gap.partial() {
                notes.status_row(&gap.vault, "PARTLY READ", &gap.reason, cols);
            } else {
                notes.not_read(&gap.vault, &gap.reason, cols);
            }
        }
        if self.capped {
            let why = format!(
                "Only the first {MAX_VAULTS} of {} vaults by name were selected. Filter by vault to export others",
                self.vault_names.len()
            );
            notes.status_row("", "CUT OFF", &why, cols);
        }
        body.push_str(&notes.into_string());
    }
}

/// Every vault's items, or the one in `vault`, for this page and the age
/// view.
pub(super) async fn load(
    state: &AppState,
    session: &CurrentSession,
    vault: &str,
    kind: &str,
) -> Result<Loaded, AzureError> {
    let chosen = every_vault::choose(state, session, vault).await?;
    let wanted = chosen.wanted.len();
    let mut read = every_vault::read(state, session, chosen.wanted).await;
    let unread = every_vault::inventory_unread(&mut read.skipped, wanted, kind);
    // Secrets and keys that back a certificate expire and change with it,
    // so only the certificate is listed.
    let items = read
        .read
        .iter()
        .flat_map(|(_, v)| v.iter())
        .filter(|i| !i.managed)
        .cloned()
        .collect();
    Ok(Loaded {
        items,
        skipped: read.skipped,
        unread,
        vault_names: chosen.vault_names,
        capped: chosen.capped,
        unknown_vault: chosen.unknown_vault,
    })
}

pub(super) struct GroupView {
    pub group: Group,
    /// Items in the group whatever the group filter, which may leave `rows`
    /// empty.
    pub count: usize,
    /// How many of the group's items here are disabled. Home and the reports
    /// leave those out.
    pub disabled: usize,
    /// This page with only this group.
    pub url: String,
    pub rows: Vec<RowView>,
    /// When this is the only group shown.
    pub pager: Option<Pager>,
}

pub(super) struct RowView {
    pub vault: String,
    pub kind: ItemType,
    pub name: String,
    pub enabled: bool,
    pub expires: String,
    pub note: String,
    /// The `owner` tag as shown. Notify is in the CSV only.
    pub owner: crate::owner::Display,
    pub tags: String,
}

/// A secret whose `rotation-status` tag says `failed`.
pub(super) struct FailedView {
    pub vault: String,
    pub name: String,
    pub rotation: Rotation,
}

#[derive(Template)]
#[template(path = "expiry.html")]
struct ExpiryPage {
    shell: Shell,
    groups: Vec<GroupView>,
    failed: Vec<FailedView>,
    total: usize,
    skipped: Vec<Skipped>,
    unread: bool,
    vault_names: Vec<String>,
    capped: bool,
    unknown_vault: bool,
    /// The page with every group again, when it shows only one.
    all_url: Option<String>,
    filter: ExpiryFilter,
    csv_url: String,
    max_vaults: usize,
    /// Suggestions for the tag filter, from the items read.
    tag_options: Vec<String>,
    /// Current expiry view URL, appended as `from` to item links.
    back_url: String,
}

impl ExpiryPage {
    /// Goes before every count: a vault that couldn't be read in full, or
    /// wasn't asked, may hold more.
    fn least(&self) -> &'static str {
        if self.skipped.is_empty() && !self.capped {
            ""
        } else {
            "\u{2265}"
        }
    }

    fn item_href(&self, vault: &str, kind_path: &str, name: &str) -> String {
        crate::auth::return_to::append_from(
            &format!("/v/{vault}{kind_path}/{name}"),
            Some(&self.back_url),
        )
    }
}

pub(super) async fn page(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Query(filter): Query<ExpiryFilter>,
) -> PageResult {
    let filter = filter.known();
    let shell = shell.at(Section::Expiry);
    let loaded = match load(&state, &session, &filter.vault, &filter.kind).await {
        Ok(l) => l,
        Err(e) => {
            return Err(PageError::new(
                shell,
                Problem::from_azure(&e, Need::ListVaults).returning_to("/expiry"),
            )
            .into());
        }
    };
    let now = now_ts();
    let tag_options = crate::routes::tag_rows::filter_options_of(&loaded.items);
    // Counted before the group filter, so a page for one group doesn't say
    // the others are empty.
    let any_group = ExpiryFilter {
        group: String::new(),
        ..filter.clone()
    };
    let mut items: Vec<Item> = loaded
        .items
        .into_iter()
        .filter(|i| any_group.matches(i, now))
        .collect();
    let counts = expiry::counts(&items, now);
    items.retain(|i| filter.matches(i, now));
    expiry::sort(&mut items);
    let total = items.len();
    // From the tags the list calls already gave: no extra reads.
    let failed = items
        .iter()
        .filter(|i| i.kind == ItemType::Secret)
        .filter_map(|i| {
            let rotation = Rotation::from_tags(&i.tags).filter(Rotation::failed)?;
            Some(FailedView {
                vault: i.vault.clone(),
                name: i.name.clone(),
                rotation,
            })
        })
        .collect();
    let groups = Group::ALL
        .iter()
        .enumerate()
        .map(|(idx, g)| {
            let url = format!(
                "/expiry?{}",
                ExpiryFilter {
                    group: g.slug().to_owned(),
                    ..filter.clone()
                }
                .query()
            );
            let all: Vec<&Item> = items.iter().filter(|i| i.group(now) == *g).collect();
            let disabled = all.iter().filter(|i| !i.enabled).count();
            let (rows, pager) =
                group_rows(all, filter.group == g.slug(), filter.page, "items", |p| {
                    format!("{url}&page={p}")
                });
            GroupView {
                group: *g,
                count: counts[idx],
                disabled,
                rows: rows
                    .into_iter()
                    .map(|i| RowView {
                        vault: i.vault.clone(),
                        kind: i.kind,
                        name: i.name.clone(),
                        enabled: i.enabled,
                        expires: i.expires_text(),
                        note: i.expires_note(now),
                        owner: crate::owner::Display::of_owner(i.owner()),
                        tags: i.tags_text(),
                    })
                    .collect(),
                pager,
                url,
            }
        })
        .collect();
    let back_url = filter.self_url();
    Ok(render(&ExpiryPage {
        csv_url: format!("/expiry.csv?{}", filter.query()),
        all_url: (!filter.group.is_empty()).then(|| format!("/expiry?{}", any_group.query())),
        shell,
        groups,
        failed,
        total,
        skipped: loaded.skipped,
        unread: loaded.unread,
        vault_names: loaded.vault_names,
        capped: loaded.capped,
        unknown_vault: loaded.unknown_vault,
        filter,
        max_vaults: MAX_VAULTS,
        tag_options,
        back_url,
    })
    .into_response())
}

pub(super) async fn csv(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Query(filter): Query<ExpiryFilter>,
) -> PageResult {
    let filter = filter.known();
    let mut loaded = match load(&state, &session, &filter.vault, &filter.kind).await {
        Ok(l) => l,
        Err(e) => {
            return Err(PageError::new(
                shell.at(Section::Expiry),
                Problem::from_azure(&e, Need::ListVaults),
            )
            .into());
        }
    };
    let now = now_ts();
    let mut items: Vec<Item> = std::mem::take(&mut loaded.items)
        .into_iter()
        .filter(|i| filter.matches(i, now))
        .collect();
    expiry::sort(&mut items);
    let mut body = expiry::to_csv(&items, now);
    loaded.append_coverage(&mut body, &filter.vault, &filter.kind);
    Ok(crate::routes::forms::csv_response(
        "keyring-expiry.csv",
        body,
    ))
}

#[cfg(test)]
mod tests {
    use crate::azure::fanout::{DEADLINE, VAULT_TIMEOUT};
    use std::time::Duration;

    #[test]
    fn deadline_sits_well_inside_the_request_limit() {
        assert!(DEADLINE + Duration::from_secs(20) <= crate::routes::headers::REQUEST_TIMEOUT);
        assert!(VAULT_TIMEOUT < DEADLINE);
    }
}
