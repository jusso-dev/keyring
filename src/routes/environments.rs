//! Multi-environment collaboration: compare secrets across environment vaults,
//! export parity reports to CSV, and set distinct per-environment values for a
//! secret in one audited workflow.
//!
//! Nothing is stored outside Azure. Environment labels and groups come from
//! each vault's ARM tags (or standard suffixes such as `-dev`, `-test`,
//! `-prod`). The comparison matrix reads only names and properties via
//! [`super::every_vault`]; values are never read.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::AppState;
use crate::audit::{Action, ItemEvents, Outcome, Refusal};
use crate::auth::CurrentSession;
use crate::azure::AzureError;
use crate::azure::fanout::{self, Limits, Skipped};
use crate::azure::secrets::{Attributes, SecretItem, SecretsApi, SetSecret, is_managed, now_ts};
use crate::azure::vaults::{self, Vault, is_valid_vault_name};
use crate::azure::write_lock::NoClaim;
use crate::dates;
use crate::description;
use crate::environments::{
    self, CellState, EnvGroup, EnvLabel, EnvVault, MAX_COMPARE_VAULTS, Matrix, MatrixColumn,
    MatrixCounts, MatrixRow, Parity, SiblingEnv,
};
use crate::owner;
use crate::reveal_limit::{self, Field as RevealField, Limit};
use crate::routes::assets::render;
use crate::routes::batch;
use crate::routes::error::{Need, PageError, PageResult, Problem};
use crate::routes::every_vault;
use crate::routes::forms::{FieldErrors, name_problem, once_id, spend_once};
use crate::routes::lifecycle::{Kind, NotFree};
use crate::routes::paging::{Pager, paginate};
use crate::routes::reason::ReasonAsked;
use crate::routes::secrets::form::{
    DATES_CLASH, MAX_CONTENT_TYPE, MAX_TAGS, MAX_VALUE_UNITS, Properties, normalise_newlines,
    value_len,
};
use crate::routes::secrets::reveal::no_store;
use crate::routes::shell::{Section, Shell};
use crate::routes::tag_rows::{self, Suggestions, TagField, TagPost};
use crate::routes::used_by::TIME_LIMIT;
use crate::secret::Secret;

/// Query parameters for `/environments` and `/environments.csv`.
#[derive(Debug, Default, Deserialize, Clone)]
pub(super) struct EnvQuery {
    /// A discovered environment group name.
    #[serde(default)]
    pub group: String,
    /// Comma-separated list of vault names (2 to 8). Overrides `group`.
    #[serde(default)]
    pub vaults: String,
    /// Text in the secret's name. (The vault picker's repeated `v=<vault>`
    /// boxes are read from the address by [`repeated_vaults`].)
    #[serde(default)]
    pub q: String,
    #[serde(default)]
    pub tag: String,
    /// `missing`, `attention`, `drift`, `complete` or empty.
    #[serde(default)]
    pub parity: String,
    /// "Owned by me" filter (`1`).
    #[serde(default)]
    pub mine: String,
    #[serde(default)]
    pub page: Option<usize>,
}

impl EnvQuery {
    /// The comparison `asked` for with these filters, and `parity` picked.
    /// Never the page: a changed filter starts at the first.
    fn link(&self, path: &str, asked: &Asked, parity: &str) -> String {
        let enc = crate::auth::return_to::encode;
        let link = asked.link(path);
        let more = if link.contains('?') { '&' } else { '?' };
        format!(
            "{link}{more}q={}&tag={}&parity={}{}",
            enc(&self.q),
            enc(&self.tag),
            enc(parity),
            if self.mine_on() { "&mine=1" } else { "" }
        )
    }

    pub(super) fn mine_on(&self) -> bool {
        owner::mine_on(&self.mine)
    }

    pub(super) fn has_filters(&self) -> bool {
        !self.q.trim().is_empty()
            || !self.tag.trim().is_empty()
            || !self.parity.is_empty()
            || self.mine_on()
    }

    /// The filters but for the parity picked.
    fn matches(&self, row: &MatrixRow, upn: Option<&str>) -> bool {
        if self.mine_on() && !row.owned_by(upn) {
            return false;
        }
        let q = self.q.trim().to_lowercase();
        if !q.is_empty() && !row.filter_text.contains(&q) {
            return false;
        }
        row.has_tag(&self.tag)
    }

    /// Without a parity that no tile has.
    fn known(mut self) -> Self {
        let slugs = Parity::ALL.map(Parity::slug);
        super::expiry::only_known(&mut self.parity, &slugs);
        self
    }

    /// Keep the rows that match, and count them for the tiles before the
    /// parity picked is applied: a tile's link keeps the other filters, so
    /// its number is how many rows it opens.
    fn apply(&self, rows: &mut Vec<MatrixRow>, upn: Option<&str>) -> MatrixCounts {
        rows.retain(|r| self.matches(r, upn));
        let counts = MatrixCounts::of(rows);
        if !self.parity.is_empty() {
            rows.retain(|r| r.parity.slug() == self.parity);
        }
        counts
    }
}

/// Extract repeated `v=...` query parameters from the raw query string
/// (because `serde_urlencoded` doesn't deserialize repeated keys into `Vec`).
fn repeated_vaults(raw_query: Option<&str>) -> Vec<String> {
    let Some(q) = raw_query else {
        return Vec::new();
    };
    url::form_urlencoded::parse(q.as_bytes())
        .filter_map(|(k, v)| (k == "v").then(|| v.trim().to_owned()))
        .filter(|v| !v.is_empty())
        .collect()
}

/// Resolve which vaults to compare, given visible vaults and query params.
struct Selection {
    groups: Vec<EnvGroup>,
    all_vaults: Vec<EnvVault>,
    selected: Vec<EnvVault>,
    active_group: Option<String>,
    /// How to ask for the same comparison again.
    asked: Asked,
    /// Vaults asked for but not in `selected`, and why, so a comparison
    /// never looks whole without them.
    left_out: Vec<(String, &'static str)>,
}

const NOT_VISIBLE: &str = "Not one of the vaults you can see";
const NO_GROUP: &str =
    "No group of this name among the vaults you can see now. A group needs two vaults";
const PAST_THE_CAP: &str = "Past the 8 vaults one comparison holds";

fn select_vaults(
    all: Vec<Vault>,
    group_param: &str,
    vaults_csv: &str,
    picked: &[String],
) -> Selection {
    let groups = environments::discover_groups(&all);
    let mut all_vaults: Vec<EnvVault> = all.into_iter().map(EnvVault::from_vault).collect();
    environments::sort_env_vaults(&mut all_vaults);

    // Explicit vault list (either checkboxes `v=...` or `vaults=a,b,c`).
    let requested: Vec<String> = if !picked.is_empty() {
        picked.to_vec()
    } else if !vaults_csv.trim().is_empty() {
        vaults_csv
            .split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        Vec::new()
    };

    let mut left_out = Vec::new();
    let mut asked = Asked::default();
    let (selected, active_group) = if !requested.is_empty() {
        let mut seen = BTreeSet::new();
        let mut matched = Vec::new();
        asked.param = "vaults";
        for name in requested {
            if !is_valid_vault_name(&name) || !seen.insert(name.to_ascii_lowercase()) {
                continue;
            }
            if !asked.value.is_empty() {
                asked.value.push(',');
            }
            asked.value.push_str(&name);
            match all_vaults
                .iter()
                .find(|v| v.vault.name.eq_ignore_ascii_case(&name))
            {
                Some(ev) => matched.push(ev.clone()),
                None => left_out.push((name, NOT_VISIBLE)),
            }
        }
        (matched, None)
    } else if !group_param.trim().is_empty() {
        if let Some(g) = groups
            .iter()
            .find(|g| g.name.eq_ignore_ascii_case(group_param.trim()))
        {
            asked = Asked {
                param: "group",
                value: g.name.clone(),
            };
            (g.vaults.clone(), Some(g.name.clone()))
        } else {
            left_out.push((group_param.trim().to_owned(), NO_GROUP));
            (Vec::new(), None)
        }
    } else if let Some(first) = groups.first() {
        asked = Asked {
            param: "group",
            value: first.name.clone(),
        };
        (first.vaults.clone(), Some(first.name.clone()))
    } else {
        (all_vaults.clone(), None)
    };

    let (selected, past) = environments::up_to_the_cap(selected, "");
    left_out.extend(past.into_iter().map(|name| (name, PAST_THE_CAP)));
    Selection {
        groups,
        all_vaults,
        selected,
        active_group,
        asked,
        left_out,
    }
}

/// The vaults a comparison was asked for, as a link or form asks for them
/// again: by name, by group, or neither for the first group. It is what was
/// asked, not what is shown, so a page's links and its CSV still say which
/// vaults were left out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Asked {
    param: &'static str,
    value: String,
}

impl Asked {
    /// `path?vaults=a,b`, and `path` alone when nothing was asked.
    fn link(&self, path: &str) -> String {
        if self.param.is_empty() {
            return path.to_owned();
        }
        format!(
            "{path}?{}={}",
            self.param,
            crate::auth::return_to::encode(&self.value)
        )
    }
}

fn vaults_param(selected: &[EnvVault]) -> String {
    selected
        .iter()
        .map(|v| v.vault.name.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

struct GroupTab {
    name: String,
    count: usize,
    active: bool,
    href: String,
}

struct VaultPick {
    name: String,
    env: EnvLabel,
    selected: bool,
}

#[derive(Template)]
#[template(path = "environments/index.html")]
struct MatrixPage {
    shell: Shell,
    generated_utc: String,
    groups: Vec<GroupTab>,
    vault_picks: Vec<VaultPick>,
    columns: Vec<MatrixColumn>,
    rows: Vec<MatrixRow>,
    pager: Pager,
    counts: MatrixCounts,
    /// There is no secret in what was read, whatever the filters.
    none_found: bool,
    query: EnvQuery,
    vaults_csv: String,
    asked: Asked,
    /// Vaults past `MAX_COMPARE_VAULTS`.
    past_the_cap: Vec<String>,
    /// Vaults asked for that the person can't see.
    not_visible: Vec<String>,
    /// The group asked for, when there is none of that name now.
    no_group: Option<String>,
    max_vaults: usize,
    tag_options: Vec<String>,
    csv_url: String,
    set_url: String,
    clear_url: String,
    total_visible_vaults: usize,
    /// See [`Matrix::whole`].
    whole: bool,
}

impl MatrixPage {
    /// There is one vault that could be read, or none, to compare.
    fn read_alone(&self) -> bool {
        self.columns
            .iter()
            .filter(|c| c.read_error.is_none())
            .count()
            < 2
    }

    /// Every vault asked for was read, so an empty comparison is empty.
    fn all_read(&self) -> bool {
        self.columns.iter().all(|c| c.read_error.is_none())
            && self.past_the_cap.is_empty()
            && self.not_visible.is_empty()
    }

    fn filter_url(&self, parity: &str) -> String {
        self.query.link("/environments", &self.asked, parity)
    }

    fn create_href(&self, vault: &str, name: &str, type_slug: &str) -> String {
        let enc = crate::auth::return_to::encode;
        if type_slug.is_empty() {
            format!("/v/{vault}/secrets/-/new?name={}", enc(name))
        } else {
            format!(
                "/v/{vault}/secrets/-/new?name={}&type={}",
                enc(name),
                enc(type_slug)
            )
        }
    }

    /// `vault` by its environment, when no other column has the same one.
    fn short_name<'a>(&'a self, vault: &'a str) -> &'a str {
        let env = |v: &str| {
            let of = self.columns.iter().find(|c| c.vault == v);
            of.map_or("", |c| c.env.name.as_str())
        };
        let name = env(vault);
        let same = self.columns.iter().filter(|c| c.env.name == name).count();
        if name.is_empty() || same > 1 {
            vault
        } else {
            name
        }
    }

    fn copy_href(&self, src_vault: &str, name: &str, to_vault: &str) -> String {
        let enc = crate::auth::return_to::encode;
        format!(
            "/v/{src_vault}/secrets/{name}/copy?to_vault={}&to_name={}",
            enc(to_vault),
            enc(name)
        )
    }

    fn set_secret_href(&self, name: &str) -> String {
        set_url(&self.vaults_csv, name)
    }
}

async fn load_matrix(state: &AppState, session: &CurrentSession, selected: &[EnvVault]) -> Matrix {
    let wanted = selected.iter().map(|v| v.vault.name.clone()).collect();
    let fanned = every_vault::read_secrets(state, session, wanted).await;
    let read = fanned.read.into_iter().map(|(v, i)| (v, (*i).clone()));
    matrix_of(state, selected, read.collect(), fanned.skipped)
}

/// The one row for the secret `name`.
async fn load_row(
    state: &AppState,
    session: &CurrentSession,
    selected: &[EnvVault],
    name: &str,
    limits: Limits,
) -> Matrix {
    let wanted = selected.iter().map(|v| v.vault.name.clone()).collect();
    let fanned = every_vault::read_secret(state, session, wanted, name, limits).await;
    matrix_of(
        state,
        selected,
        fanned.read.into_iter().collect(),
        fanned.skipped,
    )
}

/// For what a page shows beside its own content: no more than `left` of
/// [`TIME_LIMIT`], however long a whole comparison may take.
fn beside_a_page(whole: Limits, left: Duration) -> Limits {
    Limits {
        concurrency: whole.concurrency,
        vault_timeout: whole.vault_timeout.min(left),
        deadline: whole.deadline.min(left),
    }
}

fn matrix_of(
    state: &AppState,
    selected: &[EnvVault],
    items: BTreeMap<String, Vec<crate::expiry::Item>>,
    skipped: Vec<Skipped>,
) -> Matrix {
    let skipped: BTreeMap<String, String> = skipped
        .into_iter()
        .map(|s| (s.vault.to_ascii_lowercase(), s.reason))
        .collect();
    let columns: Vec<MatrixColumn> = selected
        .iter()
        .map(|ev| MatrixColumn {
            vault: ev.vault.name.clone(),
            env: ev.env.clone(),
            read_error: skipped.get(&ev.vault.name.to_ascii_lowercase()).cloned(),
        })
        .collect();
    Matrix::build(columns, &items, now_ts(), state.config.stale_after_days)
}

pub(super) async fn page(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    uri: axum::http::Uri,
    Query(query): Query<EnvQuery>,
) -> PageResult {
    let query = query.known();
    let shell = shell.at(Section::Environments);
    let all =
        match vaults::list_vaults(&state.azure, &session.0, &state.config.management_url).await {
            Ok(v) => v,
            Err(err) => {
                return Err(PageError::new(
                    shell,
                    Problem::from_azure(&err, Need::ListVaults).returning_to("/environments"),
                )
                .into());
            }
        };
    let total_visible_vaults = all.len();
    let picked = repeated_vaults(uri.query());
    let sel = select_vaults(all, &query.group, &query.vaults, &picked);
    let vaults_csv = vaults_param(&sel.selected);
    let mut matrix = if sel.selected.is_empty() {
        Matrix::empty()
    } else {
        load_matrix(&state, &session, &sel.selected).await
    };
    if !sel.left_out.is_empty() {
        matrix.leaves_some_out();
    }

    let tag_options = {
        let mut all_tags = Vec::new();
        for row in &matrix.rows {
            for cell in &row.cells {
                if let CellState::Present(p) = cell {
                    all_tags.push(&p.tags);
                }
            }
        }
        tag_rows::Suggestions::from_sets(
            all_tags
                .into_iter()
                .map(|t| t.iter().map(|(k, v)| (k.as_str(), v.as_str()))),
        )
        .filter_options()
    };

    let none_found = matrix.rows.is_empty();
    let mut rows = matrix.rows;
    let counts = query.apply(&mut rows, session.0.user.username.as_deref());

    let enc = crate::auth::return_to::encode;
    let groups: Vec<GroupTab> = sel
        .groups
        .iter()
        .map(|g| GroupTab {
            name: g.name.clone(),
            count: g.vaults.len(),
            active: sel
                .active_group
                .as_deref()
                .is_some_and(|a| a.eq_ignore_ascii_case(&g.name)),
            href: format!("/environments?group={}", enc(&g.name)),
        })
        .collect();

    let selected_set: BTreeSet<String> = sel
        .selected
        .iter()
        .map(|v| v.vault.name.to_ascii_lowercase())
        .collect();
    let vault_picks: Vec<VaultPick> = sel
        .all_vaults
        .iter()
        .map(|v| VaultPick {
            name: v.vault.name.clone(),
            env: v.env.clone(),
            selected: selected_set.contains(&v.vault.name.to_ascii_lowercase()),
        })
        .collect();

    let csv_url = query.link("/environments.csv", &sel.asked, &query.parity);
    let here = query.link("/environments", &sel.asked, &query.parity);
    let (rows, pager) = paginate(rows, query.page, "secrets", |p| format!("{here}&page={p}"));
    let set_url = if vaults_csv.is_empty() {
        "/environments/set".to_owned()
    } else {
        format!("/environments/set?vaults={}", enc(&vaults_csv))
    };
    let clear_url = sel.asked.link("/environments");

    let left_out = |because: &str| -> Vec<String> {
        let these = sel.left_out.iter().filter(|(_, why)| *why == because);
        these.map(|(name, _)| name.clone()).collect()
    };
    let (no_group, not_visible) = (left_out(NO_GROUP).pop(), left_out(NOT_VISIBLE));
    let past_the_cap = left_out(PAST_THE_CAP);
    Ok(render(&MatrixPage {
        generated_utc: dates::format_datetime(now_ts()),
        shell,
        groups,
        vault_picks,
        columns: matrix.columns,
        rows,
        pager,
        counts,
        none_found,
        query,
        vaults_csv,
        asked: sel.asked,
        past_the_cap,
        not_visible,
        no_group,
        max_vaults: MAX_COMPARE_VAULTS,
        tag_options,
        csv_url,
        set_url,
        clear_url,
        total_visible_vaults,
        whole: matrix.whole,
    })
    .into_response())
}

pub(super) async fn csv(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    uri: axum::http::Uri,
    Query(query): Query<EnvQuery>,
) -> PageResult {
    let query = query.known();
    let shell = shell.at(Section::Environments);
    let all =
        match vaults::list_vaults(&state.azure, &session.0, &state.config.management_url).await {
            Ok(v) => v,
            Err(err) => {
                return Err(PageError::new(
                    shell,
                    Problem::from_azure(&err, Need::ListVaults).returning_to("/environments"),
                )
                .into());
            }
        };
    let picked = repeated_vaults(uri.query());
    let sel = select_vaults(all, &query.group, &query.vaults, &picked);
    let mut matrix = load_matrix(&state, &session, &sel.selected).await;
    if !sel.left_out.is_empty() {
        matrix.leaves_some_out();
    }
    query.apply(&mut matrix.rows, session.0.user.username.as_deref());

    Ok(crate::routes::forms::csv_response(
        "keyring-environments.csv",
        matrix.to_csv(&sel.left_out),
    ))
}

// ---------------------------------------------------------------------------
// Cross-environment sibling panel on a secret's detail page
// ---------------------------------------------------------------------------

/// Summary shown on `/v/{vault}/secrets/{name}` when the vault is part of an
/// environment group (or another vault has a secret of the same name).
pub(crate) struct SiblingsView {
    pub group_name: String,
    pub rows: Vec<SiblingEnv>,
    /// Vaults of the group past `MAX_COMPARE_VAULTS`.
    pub left_out: Vec<String>,
    pub compare_url: String,
    pub set_url: String,
    pub type_slug: String,
    pub can_copy_from_here: bool,
}

impl SiblingsView {
    /// A vault by its environment, or by its name when another has the same
    /// one or it has none.
    pub(crate) fn short_name<'a>(&self, of: &'a SiblingEnv) -> &'a str {
        let same = self.rows.iter().filter(|r| r.env.name == of.env.name);
        if of.env.name.is_empty() || same.count() > 1 {
            &of.vault
        } else {
            &of.env.name
        }
    }

    /// With what the links need to know of the secret itself.
    pub(crate) fn of_item(mut self, content_type: &str, can_copy_from_here: bool) -> Self {
        let content_type = (!content_type.is_empty()).then_some(content_type);
        if let crate::secret_types::ContentKind::Typed(t) =
            crate::secret_types::classify(content_type)
        {
            self.type_slug = t.slug().to_owned();
        }
        self.can_copy_from_here = can_copy_from_here;
        self
    }

    pub(crate) fn create_href(&self, target_vault: &str, name: &str) -> String {
        let enc = crate::auth::return_to::encode;
        if self.type_slug.is_empty() {
            format!("/v/{target_vault}/secrets/-/new?name={}", enc(name))
        } else {
            format!(
                "/v/{target_vault}/secrets/-/new?name={}&type={}",
                enc(name),
                enc(self.type_slug.as_str())
            )
        }
    }

    pub(crate) fn copy_href(&self, src_vault: &str, name: &str, target_vault: &str) -> String {
        let enc = crate::auth::return_to::encode;
        format!(
            "/v/{src_vault}/secrets/{name}/copy?to_vault={}&to_name={}",
            enc(target_vault),
            enc(name)
        )
    }
}

/// Look up sibling environments for `vault` and `name`, within [`TIME_LIMIT`].
/// Never fails the detail page: if vaults can't be listed, returns `None`. Run
/// it beside the page's own reads, then see [`SiblingsView::of_item`].
pub(crate) async fn siblings_for_secret(
    state: &AppState,
    session: &CurrentSession,
    vault: &str,
    name: &str,
) -> Option<SiblingsView> {
    let start = tokio::time::Instant::now();
    let url = &state.config.management_url;
    let all = vaults::recent_vaults(&state.azure, &session.0, url, vault);
    let all = tokio::time::timeout(TIME_LIMIT, all).await.ok()?.ok()?;
    let group = environments::group_for_vault(&all, vault)?;
    if group.vaults.len() < 2 {
        return None;
    }
    let (env_vaults, left_out) = environments::up_to_the_cap(group.vaults, vault);

    let limits = beside_a_page(state.fanout, TIME_LIMIT.saturating_sub(start.elapsed()));
    let matrix = load_row(state, session, &env_vaults, name, limits).await;
    let matched_row = matrix
        .rows
        .iter()
        .find(|r| r.name.eq_ignore_ascii_case(name));

    let mut rows = Vec::with_capacity(matrix.columns.len());
    for (idx, col) in matrix.columns.iter().enumerate() {
        let state = if col.read_error.is_some() {
            CellState::NotRead
        } else if let Some(r) = matched_row {
            r.cells[idx].clone()
        } else if matrix.is_managed(name, idx) {
            CellState::Managed
        } else {
            CellState::Missing
        };
        rows.push(SiblingEnv {
            vault: col.vault.clone(),
            env: col.env.clone(),
            is_current: col.vault.eq_ignore_ascii_case(vault),
            state,
        });
    }

    let enc = crate::auth::return_to::encode;
    let csv = vaults_param(&env_vaults);
    Some(SiblingsView {
        group_name: group.name,
        rows,
        left_out,
        compare_url: format!("/environments?vaults={}&q={}", enc(&csv), enc(name)),
        set_url: format!("/environments/set?vaults={}&name={}", enc(&csv), enc(name)),
        type_slug: String::new(),
        can_copy_from_here: false,
    })
}

// ---------------------------------------------------------------------------
// Multi-environment secret creation / value update (/environments/set)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
pub(super) struct SetQuery {
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub vaults: String,
    #[serde(default)]
    pub name: String,
}

/// Static field IDs for up to [`MAX_COMPARE_VAULTS`] per-environment values,
/// so [`FieldErrors`] can name each environment's input directly.
const ENV_VAL_IDS: [&str; MAX_COMPARE_VAULTS] = [
    "env-val-1",
    "env-val-2",
    "env-val-3",
    "env-val-4",
    "env-val-5",
    "env-val-6",
    "env-val-7",
    "env-val-8",
];

/// Paired hidden vault-name fields binding each `env-val-N` strictly to the
/// vault displayed when the form was rendered.
const ENV_VAULT_IDS: [&str; MAX_COMPARE_VAULTS] = [
    "env-vault-1",
    "env-vault-2",
    "env-vault-3",
    "env-vault-4",
    "env-vault-5",
    "env-vault-6",
    "env-vault-7",
    "env-vault-8",
];

const ENV_SAW_IDS: [&str; MAX_COMPARE_VAULTS] = [
    "env-saw-1",
    "env-saw-2",
    "env-saw-3",
    "env-saw-4",
    "env-saw-5",
    "env-saw-6",
    "env-saw-7",
    "env-saw-8",
];

/// One target vault row shown on the multi-environment set form.
struct EnvTargetRow {
    vault: String,
    env: EnvLabel,
    /// What the vault has under `name`, if known.
    has: Has,
    /// Static input id and name (`env-val-1` .. `env-val-8`).
    field_id: &'static str,
    /// Static hidden vault-name field (`env-vault-1` .. `env-vault-8`).
    vault_field_id: &'static str,
    /// Static hidden field for [`Has::saw`] (`env-saw-1` .. `env-saw-8`).
    saw_field_id: &'static str,
    /// `aria-describedby` help IDs for this environment's input.
    help_ids: String,
}

/// What the form says that one vault has under the name, and the same for the
/// write to check, in the hidden `env-saw-N` field.
#[derive(Default)]
struct Has {
    note: String,
    saw: String,
}

/// What the form showed of one vault's secret when it was opened.
#[derive(PartialEq, Eq)]
enum Saw {
    /// The name was typed on the form.
    Nothing,
    /// The form named the secret but couldn't establish what was there.
    Unread,
    /// A validation error redisplayed the form after the baseline changed.
    Changed,
    NotThere,
    Versions(String),
}

impl Saw {
    /// Version dates can tie or be absent. Compare the set of version IDs,
    /// ignoring response order and edits to the same versions' metadata.
    fn stamp(versions: &[SecretItem]) -> String {
        use base64::Engine;
        let mut ids: Vec<_> = versions
            .iter()
            .map(|v| v.version().to_ascii_lowercase())
            .collect();
        ids.sort_unstable();
        let digest = ring::digest::digest(&ring::digest::SHA256, ids.join(",").as_bytes());
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
    }

    fn of_field(posted: &str) -> Self {
        match posted {
            "" => Self::Unread,
            "changed" => Self::Changed,
            "none" => Self::NotThere,
            stamp => Self::Versions(stamp.to_owned()),
        }
    }

    fn differs(self, now: &[SecretItem]) -> Option<&'static str> {
        match self {
            Self::Changed => Some(
                "The original version could not be confirmed. Reopen the form to check this vault before saving.",
            ),
            Self::NotThere if !now.is_empty() => {
                Some("Somebody created it here after you opened the form, so it was left as it is.")
            }
            Self::Versions(_) if now.is_empty() => {
                Some("It was here when you opened the form, and isn't now. Nothing was written.")
            }
            Self::Versions(stamp) if stamp != Self::stamp(now) => Some(
                "Somebody set a new value here after you opened the form, so it was left as it is.",
            ),
            _ => None,
        }
    }
}

#[derive(Default)]
struct SetFormView {
    name: String,
    content_type: String,
    expires: String,
    not_before: String,
    description: String,
    owners: owner::Fields,
    reveal: RevealField,
    tags: TagField,
    enabled: bool,
    allow_duplicate: bool,
    /// As typed, after the reason gate refused them. Empty otherwise.
    reason: String,
    ticket: String,
}

#[derive(Template)]
#[template(path = "environments/set.html")]
struct SetPage {
    shell: Shell,
    /// See [`once_id`].
    once: String,
    targets: Vec<EnvTargetRow>,
    vaults_csv: String,
    /// The name that the notes on `targets` are about.
    saw_name: String,
    form: SetFormView,
    errors: FieldErrors,
    /// Where the form posts to: its own address, so that it opens on the same
    /// vaults again after a sign-in.
    action: String,
    /// True when a duplicate value was detected so the confirmation checkbox
    /// is shown prominently.
    show_duplicate_confirm: bool,
    back_url: String,
    owner_options: Vec<String>,
}

/// The form's address for these vaults and, when it could be one, this name.
fn set_url(vaults: &str, name: &str) -> String {
    let enc = crate::auth::return_to::encode;
    let mut url = format!("/environments/set?vaults={}", enc(vaults));
    if crate::routes::vault_ctx::is_valid_object_name(name) {
        url = format!("{url}&name={}", enc(name));
    }
    url
}

impl SetPage {
    fn policy_help(&self) -> String {
        if !self.shell.password_policy.is_on() {
            return String::new();
        }
        format!(
            "Keyring's password policy applies to each non-empty value: {}.",
            self.shell.password_policy.describe()
        )
    }
}

fn target_rows(selected: &[EnvVault], mut notes: BTreeMap<String, Has>) -> Vec<EnvTargetRow> {
    selected
        .iter()
        .enumerate()
        .take(MAX_COMPARE_VAULTS)
        .map(|(i, ev)| {
            let field_id = ENV_VAL_IDS[i];
            let vault_field_id = ENV_VAULT_IDS[i];
            let has = notes.remove(&ev.vault.name).unwrap_or_default();
            let help_ids = if has.note.is_empty() {
                "env-values-help".to_owned()
            } else {
                format!("env-values-help {field_id}-note")
            };
            EnvTargetRow {
                field_id,
                vault_field_id,
                saw_field_id: ENV_SAW_IDS[i],
                help_ids,
                has,
                vault: ev.vault.name.clone(),
                env: ev.env.clone(),
            }
        })
        .collect()
}

fn render_set_page(page: SetPage) -> Response {
    let status = if page.errors.is_empty() {
        StatusCode::OK
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    no_store((status, render(&page)).into_response())
}

/// Of the vaults in `writing`, those where `name` would be saved with no
/// owner when the form gives none: it isn't there yet, or has none to keep.
/// A vault that can't be read isn't one of them; its write checks again.
async fn without_owner(
    state: &AppState,
    session: &CurrentSession,
    writing: &[&EnvVault],
    name: &str,
) -> Vec<String> {
    let writing: Vec<EnvVault> = writing.iter().map(|v| (*v).clone()).collect();
    // Before any write, so it can't take the time that those have.
    let limits = beside_a_page(state.fanout, TIME_LIMIT);
    let matrix = load_row(state, session, &writing, name, limits).await;
    let row = matrix
        .rows
        .iter()
        .find(|r| r.name.eq_ignore_ascii_case(name));
    let ownerless = |idx: usize| match row.map(|r| &r.cells[idx]) {
        Some(CellState::Present(p)) => {
            let tags: BTreeMap<String, String> = p.tags.iter().cloned().collect();
            owner::owner_of(&tags).is_none()
        }
        Some(CellState::NotRead | CellState::Managed) => false,
        Some(CellState::Missing) | None => !matrix.is_managed(name, idx),
    };
    matrix
        .columns
        .iter()
        .enumerate()
        .filter(|(idx, col)| col.read_error.is_none() && ownerless(*idx))
        .map(|(_, col)| col.vault.clone())
        .collect()
}

impl Has {
    /// Notes and suggestions come from the same read as the version check.
    fn from_versions(versions: &[SecretItem]) -> (Self, Option<BTreeMap<String, String>>) {
        let mut saw = String::new();
        let mut tags = None;
        let note = match versions.first() {
            None => {
                saw = "none".to_owned();
                "Not in this vault yet (will create)".to_owned()
            }
            Some(_) if is_managed(versions) => {
                "Belongs to a certificate, so it can't be set here. Leave this blank".to_owned()
            }
            Some(item)
                if crate::secret_types::classify(item.content_type.as_deref())
                    != crate::secret_types::ContentKind::Plain =>
            {
                format!(
                    "Exists as a {} secret, which has fields of its own, so it can't be set here. Leave this blank, and use Set a new value in that vault",
                    crate::secret_types::shown(item.content_type.as_deref().unwrap_or_default())
                )
            }
            Some(item) => {
                let p = super::secrets::SecretRow::from_item(item, now_ts());
                tags = item.tags.clone();
                saw = Saw::stamp(versions);
                let mut note = if p.changed.is_empty() {
                    "Exists (will add a new version)".to_owned()
                } else {
                    format!(
                        "Exists, last changed {} (will add a new version)",
                        p.changed
                    )
                };
                if !p.enabled {
                    note.push_str(". Disabled (stays disabled)");
                }
                if p.is_expired() {
                    note.push_str(". Expired (leaving Expires blank drops the old expiry date)");
                } else if p.is_expiring() && !p.expires.is_empty() {
                    note.push_str(&format!(
                        ". Expires {} (leaving Expires blank keeps this date)",
                        p.expires
                    ));
                }
                note
            }
        };
        (Self { note, saw }, tags)
    }
}

/// What each vault has under `name` now, for the note above its value, and
/// tag suggestions from those secrets. Names and properties only, and not from
/// a kept list: the write is held to what this says. Nothing when `name` is
/// empty.
async fn existing_notes(
    state: &AppState,
    session: &CurrentSession,
    selected: &[EnvVault],
    name: &str,
) -> (BTreeMap<String, Has>, Suggestions) {
    let mut notes = BTreeMap::new();
    if name.is_empty() {
        return (notes, Suggestions::default());
    }
    // A list has no version IDs. Read the versions once for the note and
    // the check, keeping only the current properties and the stamp.
    let read = fanout::read_each_within(
        selected.iter().map(|v| v.vault.name.clone()),
        |vault| {
            let (state, session, name) = (state.clone(), session.clone(), name.to_owned());
            async move {
                let api = super::secrets::api(&state, &session, &vault);
                let versions = match api.versions(&name).await {
                    Ok(v) => v,
                    Err(AzureError::Status { status: 404, .. }) => Vec::new(),
                    Err(e) => return (None, Some(fanout::reason(&e))),
                };
                (Some(Has::from_versions(&versions)), None)
            }
        },
        beside_a_page(state.fanout, TIME_LIMIT),
    )
    .await;
    let mut all_tags = Vec::new();
    for (vault, answer) in read.read {
        if let Some((has, tags)) = answer {
            notes.insert(vault, has);
            all_tags.extend(tags);
        }
    }
    for skipped in read.skipped {
        notes.insert(
            skipped.vault,
            Has {
                note: "Couldn't check current state".into(),
                saw: String::new(),
            },
        );
    }
    let suggest = Suggestions::from_sets(
        all_tags
            .iter()
            .map(|t| t.iter().map(|(k, v)| (k.as_str(), v.as_str()))),
    );
    (notes, suggest)
}

pub(super) async fn set_form(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    uri: axum::http::Uri,
    Query(q): Query<SetQuery>,
) -> PageResult {
    let shell = shell.at(Section::Environments);
    let all =
        match vaults::list_vaults(&state.azure, &session.0, &state.config.management_url).await {
            Ok(v) => v,
            Err(err) => {
                return Err(PageError::new(
                    shell,
                    Problem::from_azure(&err, Need::ListVaults).returning_to("/environments"),
                )
                .into());
            }
        };
    let picked = repeated_vaults(uri.query());
    let sel = select_vaults(all, &q.group, &q.vaults, &picked);
    if sel.selected.is_empty() {
        return Err(PageError::new(
            shell,
            Problem::new(
                StatusCode::BAD_REQUEST,
                "No vaults to write to",
                "You can't see any vaults yet. You need Reader on the vaults and Key Vault Secrets Officer on the ones you want to write to.",
            )
            .returning_to("/environments"),
        )
        .into());
    }

    let safe_name = q.name.trim().to_owned();
    let safe_name =
        if !safe_name.is_empty() && crate::routes::vault_ctx::is_valid_object_name(&safe_name) {
            safe_name
        } else {
            String::new()
        };

    let (existing_notes, tag_suggest) =
        existing_notes(&state, &session, &sel.selected, &safe_name).await;
    let targets = target_rows(&sel.selected, existing_notes);

    let vaults_csv = vaults_param(&sel.selected);
    let enc = crate::auth::return_to::encode;
    let back_url = format!("/environments?vaults={}", enc(&vaults_csv));
    let mut tags = TagField::of(&BTreeMap::new());
    tags.suggest = tag_suggest;

    Ok(render_set_page(SetPage {
        shell,
        once: once_id(&session, ""),
        targets,
        action: set_url(&vaults_csv, &safe_name),
        vaults_csv,
        saw_name: safe_name.clone(),
        form: SetFormView {
            name: safe_name,
            enabled: true,
            tags,
            ..SetFormView::default()
        },
        errors: FieldErrors::new(),
        show_duplicate_confirm: false,
        back_url,
        owner_options: Vec::new(),
    }))
}

/// Outcome for one vault in a multi-environment write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EnvWriteStatus {
    Created,
    NewVersion,
    SkippedBlank,
    BlockedManaged,
    BlockedDeleted,
    BlockedTyped,
    /// The named form couldn't read this vault when it opened.
    Unchecked,
    /// Not as the form showed it.
    Changed,
    Denied,
    Failed,
    /// Sent, but Keyring stopped waiting for the answer, or Key Vault gave
    /// no clear one.
    Unknown,
}

struct EnvResultRow {
    vault: String,
    env: EnvLabel,
    status: EnvWriteStatus,
    version: String,
    why: String,
    /// The secret is there, so far as Keyring could see.
    there: bool,
    /// Existing disabled secret stayed disabled even though Enabled was ticked.
    stayed_disabled: bool,
    /// Existing expiry within 30 days kept because Expires was left blank.
    kept_soon_expiry: Option<String>,
}

#[derive(Template)]
#[template(path = "environments/results.html")]
struct ResultsPage {
    shell: Shell,
    name: String,
    rows: Vec<EnvResultRow>,
    written: usize,
    failed: usize,
    /// Vaults that may or may not have been written.
    unknown: usize,
    /// True when at least one written value started or ended with whitespace.
    edge_whitespace: bool,
    /// True when at least one updated secret stayed disabled despite Enabled being ticked.
    any_stayed_disabled: bool,
    /// True when at least one updated secret kept a soon-expiring date because Expires was blank.
    any_kept_soon_expiry: bool,
    compare_url: String,
    /// The form with the vaults that failed and nothing typed, when this one
    /// is spent.
    again_url: Option<String>,
}

/// How one vault's write ended, short of an Azure error.
enum Wrote {
    Version {
        version: String,
        existed: bool,
        stayed_disabled: bool,
        kept_soon_expiry: Option<String>,
    },
    Blocked(EnvWriteStatus, String),
}

/// The step of one vault's write that failed.
enum WriteError {
    Claim(NoClaim),
    /// The existing secret couldn't be read, so nothing was sent.
    Check(AzureError),
    Write {
        e: AzureError,
        /// The secret was there, for a new version.
        there: bool,
    },
}

impl WriteError {
    /// What the results page says of `name`. Never Azure's message.
    fn words(&self, name: &str) -> (EnvWriteStatus, String) {
        let denied = |e: &AzureError| {
            matches!(
                e,
                AzureError::Status {
                    status: 401 | 403,
                    ..
                }
            )
        };
        match self {
            Self::Claim(why) => (EnvWriteStatus::Failed, why.says().to_owned()),
            Self::Check(AzureError::Token(t)) | Self::Write { e: AzureError::Token(t), .. } => {
                (EnvWriteStatus::Failed, format!("{}.", t.in_short()))
            }
            Self::Check(e) | Self::Write { e, .. } if e.blocked_by_network() => {
                (EnvWriteStatus::Failed, fanout::FIREWALL.to_owned())
            }
            Self::Check(e) if denied(e) => (
                EnvWriteStatus::Denied,
                "Needs Key Vault Secrets Officer on this vault, or an access policy that allows it (couldn't verify existing secret metadata).".to_owned(),
            ),
            Self::Check(_) => (
                EnvWriteStatus::Failed,
                "Couldn't verify existing secret metadata in Key Vault, so this vault wasn't written.".to_owned(),
            ),
            Self::Write { e, .. } if e.may_have_applied() => {
                (EnvWriteStatus::Unknown, batch::in_doubt("secret"))
            }
            Self::Write { e, .. } if denied(e) => (
                EnvWriteStatus::Denied,
                "Needs Key Vault Secrets Officer on this vault, or an access policy that allows it.".to_owned(),
            ),
            // It was free when it was looked at, or that couldn't be seen.
            Self::Write { e: e @ AzureError::Status { status: 409, .. }, .. } => {
                let why = NotFree::of(e);
                let status = match why {
                    NotFree::Deleted => EnvWriteStatus::BlockedDeleted,
                    _ => EnvWriteStatus::Failed,
                };
                (status, why.says(Kind::Secret, name))
            }
            Self::Write { e: AzureError::Status { status: 429, .. }, .. } => (
                EnvWriteStatus::Failed,
                "Key Vault was too busy. Set this vault again later.".to_owned(),
            ),
            Self::Write { e: AzureError::Status { status, code, .. }, .. } => (
                EnvWriteStatus::Failed,
                match code.as_deref() {
                    Some(c) if !c.is_empty() => {
                        format!("Key Vault refused it ({}).", crate::audit::safe_code(c))
                    }
                    _ => format!("Key Vault returned HTTP {status}."),
                },
            ),
            Self::Write { .. } => (
                EnvWriteStatus::Failed,
                "Couldn't reach Key Vault.".to_owned(),
            ),
        }
    }
}

/// Set `name` in one vault, inside its own audit event. The secret there is
/// read first (properties only) and the write fails closed: a certificate's
/// secret, a typed secret, a deleted name, or one Keyring can't check is left
/// alone. What the form left blank stays as the secret has it.
async fn write_one(
    state: &AppState,
    api: &SecretsApi<'_>,
    name: &str,
    value: Secret,
    saw: Saw,
    props: Properties,
    require_owner: bool,
) -> Result<Wrote, WriteError> {
    let block = |status, why: Refusal, words: &str| {
        crate::audit::refuse(why);
        Ok(Wrote::Blocked(status, words.to_owned()))
    };
    let guard = state
        .azure
        .writes
        .acquire(&api.session.who(), &api.vault_url, name)
        .await
        .map_err(|e| WriteError::Claim(NoClaim::of(&e).unwrap_or(NoClaim::Unreachable)))?;
    let versions = match api.versions(name).await {
        Ok(v) => v,
        Err(AzureError::Status { status: 404, .. }) => Vec::new(),
        Err(e) => return Err(WriteError::Check(e)),
    };
    if let Some(cur) = versions.first() {
        if is_managed(&versions) {
            return block(
                EnvWriteStatus::BlockedManaged,
                Refusal::ManagedItem,
                "Belongs to a certificate; not overwritten.",
            );
        }
        if crate::secret_types::classify(cur.content_type.as_deref())
            != crate::secret_types::ContentKind::Plain
        {
            return block(
                EnvWriteStatus::BlockedTyped,
                Refusal::InvalidRequest,
                "Uses a structured Keyring secret type; update its fields from the vault's Set a new value form instead.",
            );
        }
    } else {
        crate::audit::set_action(Action::SecretCreate);
        if api.soft_delete().get(name).await.is_ok() {
            return block(
                EnvWriteStatus::BlockedDeleted,
                Refusal::InvalidRequest,
                &NotFree::Deleted.says(Kind::Secret, name),
            );
        }
    }
    if saw == Saw::Unread && !versions.is_empty() {
        return block(
            EnvWriteStatus::Unchecked,
            Refusal::InvalidRequest,
            "Keyring couldn't check this secret when you opened the form. Reopen the form to check this vault before saving.",
        );
    }
    if let Some(words) = saw.differs(&versions) {
        return block(EnvWriteStatus::Changed, Refusal::InvalidRequest, words);
    }
    let now = now_ts();
    let blank_expiry = props.attributes.expires.is_none();
    let wanted_enabled = props.attributes.enabled.unwrap_or(true);
    let props = props.over(&versions, now);
    if props.dates_clash(&versions) {
        return block(EnvWriteStatus::Failed, Refusal::InvalidRequest, DATES_CLASH);
    }
    let stayed_disabled =
        !versions.is_empty() && wanted_enabled && props.attributes.enabled == Some(false);
    let kept_soon_expiry = (blank_expiry && !versions.is_empty())
        .then(|| {
            props
                .attributes
                .expires
                .filter(|&at| {
                    dates::within_days(at, now, crate::azure::secrets::EXPIRING_SOON_DAYS)
                })
                .map(dates::format_date)
        })
        .flatten();
    // The form checked this from the list, which may be a minute old.
    if require_owner && owner::owner_of(&props.tags).is_none() {
        return block(
            EnvWriteStatus::Failed,
            Refusal::OwnerRequired,
            "It has no owner to keep, and Keyring is set to need one. Give an owner and set it again.",
        );
    }
    if props.tags.len() > MAX_TAGS {
        return block(
            EnvWriteStatus::Failed,
            Refusal::TagLimit,
            &format!(
                "Keeping the tags this vault's secret already has would pass Key Vault's {MAX_TAGS} tags."
            ),
        );
    }
    let none = BTreeMap::new();
    let was = versions.first().map_or(&none, |v| v.tags());
    crate::routes::reveal_limit::note_change(was, &props.tags);
    let body = SetSecret {
        value,
        content_type: props.content_type,
        attributes: props.attributes,
        tags: Some(props.tags),
    };
    let item = guard
        .write(api.set(name, &body))
        .await
        .map_err(|e| WriteError::Write {
            e,
            there: !versions.is_empty(),
        })?;
    crate::audit::note_version(item.version());
    Ok(Wrote::Version {
        version: item.version().to_owned(),
        existed: !versions.is_empty(),
        stayed_disabled,
        kept_soon_expiry,
    })
}

/// Parse and apply a multi-environment set request.
pub(super) async fn apply(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    body: Bytes,
) -> PageResult {
    check_and_write(state, session, shell, body, ReasonAsked::default()).await
}

/// The form again, for [`ReasonAsked`]. It
/// always has a problem to show, so it stops before the first write.
pub(super) async fn again(
    state: &AppState,
    session: &CurrentSession,
    shell: Shell,
    body: Bytes,
    mut asked: ReasonAsked,
) -> PageResult {
    if asked.errors.is_empty() {
        asked.errors.push("reason", "Give a reason.");
    }
    check_and_write(state.clone(), session.clone(), shell, body, asked).await
}

async fn check_and_write(
    state: AppState,
    session: CurrentSession,
    shell: Shell,
    body: Bytes,
    asked: ReasonAsked,
) -> PageResult {
    let shell = shell.at(Section::Environments);

    // Parse URL-encoded body manually so per-vault secret values go straight
    // into `Secret` and never sit in a debuggable map.
    let mut csrf = String::new();
    let mut once = String::new();
    let mut vaults_csv = String::new();
    let mut name = String::new();
    let mut content_type = String::new();
    let mut expires = String::new();
    let mut not_before = String::new();
    let mut desc = String::new();
    let mut owner_raw = String::new();
    let mut notify_raw = String::new();
    let mut reveal_raw = String::new();
    let mut enabled = false;
    let mut allow_duplicate = false;
    let mut tag_post = TagPost::default();
    let mut values_by_id: BTreeMap<String, Secret> = BTreeMap::new();
    let mut vaults_by_id: BTreeMap<String, String> = BTreeMap::new();
    let mut saw_name = String::new();
    let mut saw_by_id: BTreeMap<String, Saw> = BTreeMap::new();

    for (k, v) in url::form_urlencoded::parse(&body) {
        let key = k.as_ref();
        if tag_rows::is_tag_field(key) {
            tag_post.take(key, v.into_owned());
            continue;
        }
        match key {
            "csrf" => csrf = v.into_owned(),
            "once" => once = v.into_owned(),
            "vaults" => vaults_csv = v.into_owned(),
            "name" => name = v.into_owned(),
            "content_type" => content_type = v.into_owned(),
            "expires" => expires = v.into_owned(),
            "not_before" => not_before = v.into_owned(),
            "description" => desc = v.into_owned(),
            "owner" => owner_raw = v.into_owned(),
            "notify" => notify_raw = v.into_owned(),
            "reveal" => reveal_raw = v.into_owned(),
            "enabled" => enabled = true,
            "allow_duplicate" => allow_duplicate = true,
            other if ENV_VAL_IDS.contains(&other) => {
                values_by_id.insert(other.to_owned(), Secret::new(normalise_newlines(&v)));
            }
            other if ENV_VAULT_IDS.contains(&other) => {
                vaults_by_id.insert(other.to_owned(), v.trim().to_owned());
            }
            "saw_name" => saw_name = v.into_owned(),
            other if ENV_SAW_IDS.contains(&other) => {
                saw_by_id.insert(other.to_owned(), Saw::of_field(&v));
            }
            _ => {}
        }
    }

    if !session.0.csrf_matches_any(&csrf) {
        crate::audit::refuse(Refusal::Csrf);
        return Err(PageError::new(shell, Problem::stale_form()).into());
    }

    let all =
        match vaults::list_vaults(&state.azure, &session.0, &state.config.management_url).await {
            Ok(v) => v,
            Err(err) => {
                return Err(PageError::new(
                    shell,
                    Problem::from_azure(&err, Need::ListVaults).returning_to("/environments"),
                )
                .into());
            }
        };

    let sel = select_vaults(all, "", &vaults_csv, &[]);
    if sel.selected.is_empty() {
        crate::audit::refuse(Refusal::InvalidRequest);
        return Err(PageError::new(
            shell,
            Problem::new(
                StatusCode::BAD_REQUEST,
                "No valid vaults selected",
                "Pick the vaults to write to from the Environments page and try again.",
            )
            .returning_to("/environments"),
        )
        .into());
    }

    let trimmed_name = name.trim().to_owned();
    let mut errors = asked.errors;
    let mut refusal_code: Option<Refusal> = None;

    // Invalid input stays visible for correction. Keep the last valid name
    // for the per-vault checks until the person chooses another valid name.
    let known = if let Some(msg) = name_problem(Kind::Secret, &trimmed_name) {
        errors.push("name", msg);
        if crate::routes::vault_ctx::is_valid_object_name(&saw_name) {
            saw_name.as_str()
        } else {
            ""
        }
    } else {
        crate::audit::note_item(&trimmed_name);
        trimmed_name.as_str()
    };

    // Content type: optional, max 255, and never Keyring's typed JSON prefix
    // (typed secrets use the structured form on the vault's create page).
    let ct = content_type.trim().to_owned();
    if value_len(&ct) > MAX_CONTENT_TYPE {
        errors.push(
            "content_type",
            format!("Content type can be at most {MAX_CONTENT_TYPE} characters."),
        );
    } else if !matches!(
        crate::secret_types::classify((!ct.is_empty()).then_some(ct.as_str())),
        crate::secret_types::ContentKind::Plain
    ) {
        errors.push(
            "content_type",
            "Keyring's structured content types can't be set here. Use a plain content type or create a typed secret in each vault.",
        );
    }

    // Dates
    let now = now_ts();
    let parsed_nbf = if not_before.trim().is_empty() {
        None
    } else {
        match dates::parse_iso_date(not_before.trim()) {
            Some(ts) => Some(ts),
            None => {
                errors.push("not_before", "Enter a real date as YYYY-MM-DD.");
                None
            }
        }
    };
    let parsed_exp = if expires.trim().is_empty() {
        None
    } else {
        match crate::routes::secrets::form::new_expiry(&expires, now) {
            Ok(ts) => Some(ts),
            Err(msg) => {
                errors.push("expires", msg);
                None
            }
        }
    };
    if let (Some(nbf), Some(exp)) = (parsed_nbf, parsed_exp)
        && exp <= nbf
    {
        errors.push(
            "expires",
            "The expiry date must be after the active from date.",
        );
    }

    // Description, owner, notify, reveal limit, tags
    let mut base_tags = tag_rows::check(&tag_post, &BTreeMap::new(), &mut errors);
    match description::clean(&desc) {
        Ok(Some(clean)) => {
            base_tags.insert(description::TAG.to_owned(), clean);
        }
        Ok(None) => {}
        Err(msg) => errors.push("description", msg),
    }
    let owner_rules = owner::Rules::of(&state.config);
    let mut keep_owners = false;
    match owner::clean_owner(
        &owner_raw,
        owner::Rules {
            require: false,
            ..owner_rules
        },
    ) {
        Ok(Some(o)) => {
            base_tags.insert(owner::OWNER_TAG.to_owned(), o);
        }
        // Each vault's own owner is kept, so this is checked below, once
        // it's known which vaults are being written.
        Ok(None) => keep_owners = true,
        Err(msg) => errors.push("owner", msg),
    }
    match owner::clean_notify(&notify_raw, owner_rules) {
        Ok(Some(n)) => {
            base_tags.insert(owner::NOTIFY_TAG.to_owned(), n);
        }
        Ok(None) => {}
        Err(msg) => errors.push("notify", msg),
    }
    let chosen_limit = match reveal_raw.trim() {
        "" => Limit::Open,
        "copy-only" => Limit::CopyOnly,
        "none" => Limit::NoReveal,
        _ => {
            errors.push("reveal", "Pick a reveal limit from the list.");
            Limit::Open
        }
    };
    let base_tags = reveal_limit::with(&base_tags, chosen_limit);
    if base_tags.len() > MAX_TAGS {
        refusal_code.get_or_insert(Refusal::TagLimit);
        errors.push(
            "tags",
            format!(
                "Key Vault allows at most {MAX_TAGS} tags on a secret (description, owner, notify and reveal limit each count as one). This has {}.",
                base_tags.len()
            ),
        );
    }

    // Bind each non-empty per-vault value strictly to the vault name submitted
    // alongside it (`env-vault-N`), never by position, so a vault disappearing
    // or changing environment labels between GET and POST can never shift a
    // value into a different vault.
    let selected_by_name: BTreeMap<String, (usize, &EnvVault)> = sel
        .selected
        .iter()
        .enumerate()
        .take(MAX_COMPARE_VAULTS)
        .map(|(idx, ev)| (ev.vault.name.to_ascii_lowercase(), (idx, ev)))
        .collect();
    // What the form showed was of the name that it was opened with.
    let same_name = saw_name.eq_ignore_ascii_case(known);
    let mut saw_by_vault: BTreeMap<String, Saw> = BTreeMap::new();
    let mut values_by_vault: BTreeMap<String, Secret> = BTreeMap::new();
    let mut non_empty_vaults: Vec<&EnvVault> = Vec::new();
    for i in 0..MAX_COMPARE_VAULTS {
        let val_id = ENV_VAL_IDS[i];
        let vault_id = ENV_VAULT_IDS[i];
        // Validation clears every value. Keep the original check for blank
        // or invalid fields too, in case a value is entered on the next try.
        if same_name && let Some(vault) = vaults_by_id.get(vault_id) {
            let saw = saw_by_id.remove(ENV_SAW_IDS[i]).unwrap_or(Saw::Unread);
            saw_by_vault.insert(vault.to_ascii_lowercase(), saw);
        }
        let Some(sec) = values_by_id.remove(val_id) else {
            continue;
        };
        if sec.expose().is_empty() {
            continue;
        }
        let Some(posted_vault) = vaults_by_id.get(vault_id).filter(|v| !v.is_empty()) else {
            refusal_code.get_or_insert(Refusal::InvalidRequest);
            errors.push(
                ENV_VAL_IDS[0],
                "The target vault list changed or was incomplete. Reload the form and enter your values again.",
            );
            continue;
        };
        let key = posted_vault.to_ascii_lowercase();
        let Some(&(target_idx, ev)) = selected_by_name.get(&key) else {
            refusal_code.get_or_insert(Refusal::InvalidRequest);
            errors.push(
                ENV_VAL_IDS[0],
                format!(
                    "Vault {posted_vault} is no longer available in your selection. Reload the form so no value is written to the wrong environment."
                ),
            );
            continue;
        };
        if values_by_vault.contains_key(&key) {
            refusal_code.get_or_insert(Refusal::InvalidRequest);
            errors.push(
                ENV_VAL_IDS[target_idx],
                format!("More than one value was submitted for {}.", ev.vault.name),
            );
            continue;
        }
        let err_field = ENV_VAL_IDS[target_idx];
        if value_len(sec.expose()) > MAX_VALUE_UNITS {
            errors.push(
                err_field,
                format!(
                    "Value for {} is over {} characters, which is Key Vault's limit.",
                    ev.vault.name, MAX_VALUE_UNITS
                ),
            );
            continue;
        }
        if let Some(problem) = state
            .config
            .password_policy
            .check(&format!("Value for {}", ev.vault.name), &sec)
        {
            refusal_code.get_or_insert(Refusal::PasswordPolicy);
            errors.push(err_field, problem);
        }
        if crate::secret_types::lost_line_breaks(sec.expose()) {
            refusal_code.get_or_insert(Refusal::InvalidRequest);
            errors.push(
                err_field,
                format!(
                    "The value for {} looks like a PEM key or certificate that lost its line breaks: this box holds one line. Use Create a secret or Set a new value in that vault instead.",
                    ev.vault.name
                ),
            );
        }
        values_by_vault.insert(key, sec);
        non_empty_vaults.push(ev);
    }

    if keep_owners && owner_rules.require && name_problem(Kind::Secret, &trimmed_name).is_none() {
        let none = without_owner(&state, &session, &non_empty_vaults, &trimmed_name).await;
        if !none.is_empty() {
            refusal_code.get_or_insert(Refusal::OwnerRequired);
            errors.push(
                "owner",
                format!(
                    "Give an owner email address. Keyring is set to need an owner on every secret, and {trimmed_name} has none to keep in {}.",
                    none.join(", ")
                ),
            );
        }
    }

    if non_empty_vaults.is_empty() && !ENV_VAL_IDS.iter().any(|id| errors.error_for(id).is_some()) {
        errors.push(
            ENV_VAL_IDS[0],
            "Enter a value for at least one environment.",
        );
    }

    let check_pairs: Vec<(&str, bool, &Secret)> = non_empty_vaults
        .iter()
        .filter_map(|ev| {
            values_by_vault
                .get(&ev.vault.name.to_ascii_lowercase())
                .map(|s| (ev.vault.name.as_str(), ev.env.is_production(), s))
        })
        .collect();
    let dupes = environments::find_duplicate_values(&check_pairs);
    let show_duplicate_confirm = !dupes.is_empty();
    if !dupes.is_empty() && !allow_duplicate {
        refusal_code.get_or_insert(Refusal::InvalidRequest);
        for d in &dupes {
            let joined = d.vaults.join(", ");
            let msg = if d.includes_production {
                format!(
                    "The same value was entered for {joined}, which includes a production environment. Use a separate value for production, or tick \"Allow the same value in more than one environment\" if this credential is intentionally shared."
                )
            } else {
                format!(
                    "The same value was entered for {joined}. Enter a distinct value per environment, or tick \"Allow the same value in more than one environment\" if this credential is intentionally shared."
                )
            };
            errors.push("allow_duplicate", msg);
        }
    }

    let enc = crate::auth::return_to::encode;
    let selected_csv = vaults_param(&sel.selected);
    let back_url = format!("/environments?vaults={}", enc(&selected_csv));

    if !errors.is_empty() {
        crate::audit::refuse(refusal_code.unwrap_or(Refusal::InvalidRequest));
        let (mut notes, suggest) = existing_notes(&state, &session, &sel.selected, known).await;
        if same_name {
            for (vault, has) in &mut notes {
                let original = saw_by_vault.get(&vault.to_ascii_lowercase());
                if original == Some(&Saw::Unread) && !has.saw.is_empty() {
                    has.saw.clear();
                    has.note = "Keyring couldn't check this vault when the form opened. Reopen the form before replacing an existing secret.".into();
                } else if original != Some(&Saw::of_field(&has.saw)) {
                    // Never adopt a new baseline on an error or copy arbitrary
                    // posted text into the next form. Only reopening resets it.
                    has.saw = "changed".into();
                    has.note = "Changed since you opened this form, or Keyring couldn't verify the original version. Leave this blank and reopen the form to check this vault.".into();
                }
            }
        }
        let targets = target_rows(&sel.selected, notes);
        let mut tags = TagField::posted(&tag_post, &BTreeMap::new());
        tags.suggest = suggest;
        return Ok(render_set_page(SetPage {
            shell,
            once: once_id(&session, &once),
            targets,
            action: set_url(&selected_csv, known),
            vaults_csv: selected_csv,
            saw_name: known.to_owned(),
            form: SetFormView {
                name: trimmed_name,
                content_type: ct,
                expires,
                not_before,
                description: desc,
                owners: owner::Fields {
                    owner: owner_raw,
                    notify: notify_raw,
                    owner_odd: false,
                    notify_odd: false,
                },
                reveal: RevealField {
                    selected: reveal_raw,
                    odd: None,
                    limited: false,
                },
                tags,
                enabled,
                allow_duplicate,
                reason: asked.reason,
                ticket: asked.ticket,
            },
            errors,
            show_duplicate_confirm,
            back_url,
            owner_options: Vec::new(),
        }));
    }

    let shell = spend_once(
        &session,
        &once,
        shell,
        (&back_url, "Compare the environments"),
    )?;

    // Write each target vault, each inside its own audit event so Keyring's
    // audit table tracks every vault separately. No vault is started late
    // enough, or waited for long enough, to lose the page of results.
    let started = tokio::time::Instant::now();
    let props = Properties {
        content_type: (!ct.is_empty()).then_some(ct),
        attributes: Attributes {
            enabled: Some(enabled),
            not_before: parsed_nbf,
            expires: parsed_exp,
            ..Attributes::default()
        },
        tags: base_tags,
    };
    let mut rows = Vec::with_capacity(sel.selected.len());
    let mut written = 0usize;
    let mut tried = 0usize;
    let mut all_denied = true;
    let mut edge_whitespace = false;
    let mut any_stayed_disabled = false;
    let mut any_kept_soon_expiry = false;

    for ev in sel.selected.iter().take(MAX_COMPARE_VAULTS) {
        let vault_name = &ev.vault.name;
        if !is_valid_vault_name(vault_name) {
            continue;
        }
        let mut row = EnvResultRow {
            vault: vault_name.clone(),
            env: ev.env.clone(),
            status: EnvWriteStatus::SkippedBlank,
            version: String::new(),
            why: "Left blank".to_owned(),
            there: false,
            stayed_disabled: false,
            kept_soon_expiry: None,
        };
        let Some(value) = values_by_vault.remove(&vault_name.to_ascii_lowercase()) else {
            rows.push(row);
            continue;
        };
        let value_edge_ws = crate::routes::secrets::form::has_edge_whitespace(value.expose());
        let saw = saw_by_vault
            .remove(&vault_name.to_ascii_lowercase())
            .unwrap_or(Saw::Nothing);
        tried += 1;
        if started.elapsed() >= batch::START_DEADLINE || state.stopping.has_begun() {
            all_denied = false;
            row.status = EnvWriteStatus::Failed;
            row.why = "Not sent: Keyring ran out of time, or is restarting. Set this vault again on its own.".into();
            rows.push(row);
            continue;
        }

        session.0.forget_list(vault_name);
        let api = SecretsApi {
            azure: &state.azure,
            session: &session.0,
            vault_url: state.config.vault_url(vault_name),
        };
        let events = ItemEvents::for_request(Action::SecretSet, state.audit_sink.clone())
            .in_vault(vault_name);
        let work = events.run(
            &trimmed_name,
            write_one(
                &state,
                &api,
                &trimmed_name,
                value,
                saw,
                props.clone(),
                owner_rules.require,
            ),
        );
        let ran = tokio::time::timeout_at(started + batch::STOP_DEADLINE, work).await;
        session.0.forget_list(vault_name);

        (row.status, row.why) = match ran {
            Ok(Ok(Wrote::Version {
                version,
                existed,
                stayed_disabled,
                kept_soon_expiry,
            })) => {
                written += 1;
                edge_whitespace |= value_edge_ws;
                any_stayed_disabled |= stayed_disabled;
                any_kept_soon_expiry |= kept_soon_expiry.is_some();
                row.version = version;
                row.stayed_disabled = stayed_disabled;
                row.kept_soon_expiry = kept_soon_expiry;
                let status = if existed {
                    EnvWriteStatus::NewVersion
                } else {
                    EnvWriteStatus::Created
                };
                (status, String::new())
            }
            Ok(Ok(Wrote::Blocked(status, why))) => (status, why),
            Ok(Err(e)) => {
                row.there = matches!(e, WriteError::Write { there: true, .. });
                e.words(&trimmed_name)
            }
            Err(_) => (
                EnvWriteStatus::Unknown,
                "Keyring stopped waiting for Key Vault. Open the secret to see whether it was written."
                    .to_owned(),
            ),
        };
        all_denied &= row.status == EnvWriteStatus::Denied;
        rows.push(row);
    }

    let unknown = rows
        .iter()
        .filter(|r| r.status == EnvWriteStatus::Unknown)
        .count();
    if written < tried {
        let outcome = if written == 0 && all_denied {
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
    if written + unknown == 0 {
        session.0.release_form(&once);
    }

    let failed = tried - written - unknown;
    // These can go again: from a new form when this one is spent, or shows
    // what isn't so any more.
    let reopen = |r: &EnvResultRow| {
        matches!(
            r.status,
            EnvWriteStatus::Changed | EnvWriteStatus::Unchecked
        )
    };
    let again: Vec<&str> = rows
        .iter()
        .filter(|r| r.status == EnvWriteStatus::Failed || reopen(r))
        .map(|r| r.vault.as_str())
        .collect();
    let again_url = (!again.is_empty() && (rows.iter().any(reopen) || written + unknown > 0))
        .then(|| set_url(&again.join(","), &trimmed_name));
    let compare_url = format!(
        "/environments?vaults={}&q={}",
        enc(&selected_csv),
        enc(&trimmed_name)
    );

    let shell = shell.coming_back_to(again_url.clone().unwrap_or_else(|| compare_url.clone()));
    Ok(no_store(
        render(&ResultsPage {
            shell,
            name: trimmed_name,
            rows,
            written,
            failed,
            unknown,
            edge_whitespace,
            any_stayed_disabled,
            any_kept_soon_expiry,
            compare_url,
            again_url,
        })
        .into_response(),
    ))
}
