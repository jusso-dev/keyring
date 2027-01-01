//! Multi-environment grouping, parity matrix and cross-environment helpers.
//!
//! Pure functions over Azure Resource Graph vault metadata and Key Vault item
//! lists (names and properties only, never values). Nothing is stored outside
//! Azure: environment labels and groups come from each vault's ARM tags, with
//! a fallback to common vault name suffixes such as `-dev`, `-test` and
//! `-prod`.

use std::collections::{BTreeMap, BTreeSet};

use crate::age;
use crate::azure::secrets::ExpiryState;
use crate::azure::vaults::Vault;
use crate::csv::CsvWriter;
use crate::dates;
use crate::expiry::{Item, ItemType};
use crate::owner::{self, Display as OwnerDisplay, OfItem};
use crate::reveal_limit::{self, Limit};
use crate::secret::Secret;

/// Most vaults compared side by side on the Environments page or written at
/// once on the multi-environment set form. Keeps the table readable and
/// Azure calls bounded.
pub const MAX_COMPARE_VAULTS: usize = 8;

/// Vault ARM tag names checked for an environment label, in priority order.
const ENV_TAGS: [&str; 4] = ["keyring-env", "env", "environment", "stage"];

/// Vault ARM tag names checked for a workload or application group, in
/// priority order.
const GROUP_TAGS: [&str; 6] = [
    "keyring-group",
    "app",
    "application",
    "service",
    "workload",
    "system",
];

/// Common vault name suffixes mapped to their normalised environment label.
/// The first that fits counts, so what only ends in `-prod` comes before it.
const NAME_SUFFIXES: [(&str, &str); 27] = [
    ("-non-production", "nonprod"),
    ("-nonproduction", "nonprod"),
    ("-non-prod", "nonprod"),
    ("-nonprod", "nonprod"),
    ("-non-prd", "nonprod"),
    ("-nonprd", "nonprod"),
    ("-pre-production", "preprod"),
    ("-preproduction", "preprod"),
    ("-pre-prod", "preprod"),
    ("-pre-prd", "preprod"),
    ("-preprd", "preprod"),
    ("-development", "dev"),
    ("-dev", "dev"),
    ("-testing", "test"),
    ("-test", "test"),
    ("-tst", "test"),
    ("-sit", "sit"),
    ("-qa", "qa"),
    ("-uat", "uat"),
    ("-staging", "staging"),
    ("-stage", "stage"),
    ("-preprod", "preprod"),
    ("-ppd", "preprod"),
    ("-production", "prod"),
    ("-prod", "prod"),
    ("-prd", "prod"),
    ("-dr", "dr"),
];

/// [`EnvLabel::rank`] of production.
const PRODUCTION: u8 = 40;

/// A vault's environment label, from its ARM tags or inferred from its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvLabel {
    /// Display label, such as `dev`, `test`, `prod`, or empty when unknown.
    pub name: String,
    /// True when inferred from the vault name rather than an explicit ARM tag.
    pub inferred: bool,
}

impl EnvLabel {
    /// Read a vault's environment from its ARM tags, or infer it from a
    /// standard suffix on the vault name.
    pub fn of(vault: &Vault) -> Self {
        if let Some(val) = first_tag(&vault.tags, &ENV_TAGS) {
            return Self {
                name: val,
                inferred: false,
            };
        }
        if let Some((_, env)) = split_name_suffix(&vault.name) {
            return Self {
                name: env.to_owned(),
                inferred: true,
            };
        }
        Self {
            name: String::new(),
            inferred: false,
        }
    }

    /// True when the label names a production environment: `prod`, and
    /// `Production AU` or `prod-01` too, but not `non-prod` or `prod test`.
    pub fn is_production(&self) -> bool {
        self.rank() == PRODUCTION
    }

    /// True when no environment tag or standard suffix was found.
    pub fn is_empty(&self) -> bool {
        self.name.is_empty()
    }

    /// Ordering rank so columns read left-to-right from lowest to highest
    /// environment: dev -> test/sit/qa -> uat/staging/preprod -> prod -> dr.
    pub fn rank(&self) -> u8 {
        const OTHER: u8 = 60;
        if self.name.is_empty() {
            return 70;
        }
        let name = self.name.to_ascii_lowercase();
        let mut before = "";
        let mut lowest = OTHER;
        // Of several words the lowest environment counts, so a copy of
        // production for tests is a test vault.
        for word in name.split(|c: char| !c.is_ascii_alphanumeric()) {
            let word = word.trim_end_matches(|c: char| c.is_ascii_digit());
            let rank = match word {
                "" => continue,
                "local" | "sandbox" | "sbx" => 5,
                "dev" | "development" => 10,
                "test" | "tst" | "testing" | "qa" | "sit" => 20,
                "uat" | "stage" | "staging" | "preprod" | "preprd" | "preproduction" | "ppd"
                | "nonprod" | "nonprd" | "nonproduction" => 30,
                "prod" | "prd" | "production" | "live"
                    if matches!(before, "non" | "not" | "no" | "pre") =>
                {
                    30
                }
                "prod" | "prd" | "production" | "live" => PRODUCTION,
                "dr" | "recovery" => 50,
                _ => OTHER,
            };
            lowest = lowest.min(rank);
            before = word;
        }
        lowest
    }

    /// Short display text, or `"Unlabelled"` when none was found.
    pub fn display(&self) -> &str {
        if self.name.is_empty() {
            "Unlabelled"
        } else {
            &self.name
        }
    }
}

/// One vault with its resolved environment label and optional group key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvVault {
    pub vault: Vault,
    pub env: EnvLabel,
    pub group: Option<String>,
}

impl EnvVault {
    pub fn from_vault(vault: Vault) -> Self {
        let env = EnvLabel::of(&vault);
        let group = group_of(&vault);
        Self { vault, env, group }
    }
}

/// A set of vaults belonging to the same workload across environments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvGroup {
    /// Group key (e.g. `payments` or `kv-payments`).
    pub name: String,
    /// True when grouped by an explicit ARM tag (`app`, `service`,
    /// `keyring-group`, etc.); false when grouped by vault name prefix.
    pub tagged: bool,
    /// Vaults in promotion order (dev -> test -> prod), capped to
    /// [`MAX_COMPARE_VAULTS`] only when selected for comparison.
    pub vaults: Vec<EnvVault>,
}

/// Find the first non-empty ARM tag matching any key in `candidates` (ignoring
/// case).
fn first_tag(tags: &BTreeMap<String, String>, candidates: &[&str]) -> Option<String> {
    for want in candidates {
        if let Some((_, v)) = tags.iter().find(|(k, _)| k.eq_ignore_ascii_case(want)) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

/// Split `<prefix>-<env>` on a known environment suffix, ignoring case. The
/// recovery vault of an environment that is named too is that environment's:
/// `kv-pay-prod-dr` holds production's secrets, and `kv-pay-non-prod-dr`
/// doesn't.
fn split_name_suffix(name: &str) -> Option<(&str, &'static str)> {
    fn last(name: &str) -> Option<(&str, &'static str)> {
        let lower = name.to_ascii_lowercase();
        NAME_SUFFIXES
            .iter()
            .find(|(suffix, _)| lower.ends_with(suffix) && name.len() > suffix.len())
            .map(|(suffix, env)| (&name[..name.len() - suffix.len()], *env))
    }
    let (rest, env) = last(name)?;
    let of = if env == "dr" { last(rest) } else { None };
    match of {
        Some((prefix, "prod")) => Some((prefix, "prod dr")),
        Some((prefix, "preprod")) => Some((prefix, "preprod dr")),
        Some((prefix, "nonprod")) => Some((prefix, "nonprod dr")),
        _ => Some((rest, env)),
    }
}

/// Group key for a vault: explicit group tag first, otherwise the prefix
/// before a standard environment suffix.
fn group_of(vault: &Vault) -> Option<String> {
    if let Some(tag) = first_tag(&vault.tags, &GROUP_TAGS) {
        return Some(tag);
    }
    split_name_suffix(&vault.name).map(|(prefix, _)| prefix.to_owned())
}

/// At most [`MAX_COMPARE_VAULTS`] of `all`, in environment order, and the names
/// of the rest. The vault called `current` stays in, then one vault of each
/// environment, production's first, then the rest of production: a comparison
/// says least without production, and nothing with only that.
pub fn up_to_the_cap(mut all: Vec<EnvVault>, current: &str) -> (Vec<EnvVault>, Vec<String>) {
    sort_env_vaults(&mut all);
    if all.len() <= MAX_COMPARE_VAULTS {
        return (all, Vec::new());
    }
    let mut seen = Vec::new();
    let mut ranked: Vec<(u8, EnvVault)> = all
        .into_iter()
        .map(|v| {
            let env = v.env.name.to_ascii_lowercase();
            let first = !seen.contains(&env);
            seen.push(env);
            let rank = match (first, v.env.is_production()) {
                _ if v.vault.name.eq_ignore_ascii_case(current) => 0,
                (true, true) => 1,
                (true, false) => 2,
                (false, true) => 3,
                (false, false) => 4,
            };
            (rank, v)
        })
        .collect();
    // Stable, so those that are alike stay in environment order.
    ranked.sort_by_key(|(rank, _)| *rank);
    let mut all: Vec<EnvVault> = ranked.into_iter().map(|(_, v)| v).collect();
    let mut past = all.split_off(MAX_COMPARE_VAULTS);
    sort_env_vaults(&mut all);
    sort_env_vaults(&mut past);
    (all, past.into_iter().map(|v| v.vault.name).collect())
}

/// Sort vaults in environment promotion order (`dev` -> `test` -> `prod`),
/// breaking ties by environment name then vault name.
pub fn sort_env_vaults(vaults: &mut [EnvVault]) {
    vaults.sort_by(|a, b| {
        a.env
            .rank()
            .cmp(&b.env.rank())
            .then_with(|| {
                a.env
                    .name
                    .to_ascii_lowercase()
                    .cmp(&b.env.name.to_ascii_lowercase())
            })
            .then_with(|| {
                a.vault
                    .name
                    .to_ascii_lowercase()
                    .cmp(&b.vault.name.to_ascii_lowercase())
            })
    });
}

/// Discover environment groups from the vaults the person can see. Only
/// groups with at least two vaults are returned, sorted by group name.
pub fn discover_groups(vaults: &[Vault]) -> Vec<EnvGroup> {
    let mut by_key: BTreeMap<String, (String, bool, Vec<EnvVault>)> = BTreeMap::new();
    for v in vaults {
        let tagged = first_tag(&v.tags, &GROUP_TAGS).is_some();
        let ev = EnvVault::from_vault(v.clone());
        let Some(group) = ev.group.clone() else {
            continue;
        };
        let key = group.to_ascii_lowercase();
        let entry = by_key
            .entry(key)
            .or_insert_with(|| (group, tagged, Vec::new()));
        if tagged {
            entry.1 = true;
        }
        entry.2.push(ev);
    }
    let mut groups: Vec<EnvGroup> = by_key
        .into_values()
        .filter(|(_, _, members)| members.len() >= 2)
        .map(|(name, tagged, mut members)| {
            sort_env_vaults(&mut members);
            EnvGroup {
                name,
                tagged,
                vaults: members,
            }
        })
        .collect();
    groups.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
    });
    groups
}

/// Find the environment group a given vault belongs to, if any.
pub fn group_for_vault(vaults: &[Vault], vault_name: &str) -> Option<EnvGroup> {
    discover_groups(vaults).into_iter().find(|g| {
        g.vaults
            .iter()
            .any(|v| v.vault.name.eq_ignore_ascii_case(vault_name))
    })
}

/// Summary status of one secret across the selected environments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parity {
    /// Present in every readable environment, active, and consistent metadata.
    Complete,
    /// Missing from at least one readable environment.
    Missing,
    /// Expired, expiring within 30 days, disabled, or stale in at least one
    /// environment.
    Attention,
    /// Present in every readable environment and active, but content type,
    /// owner or reveal limit differs between environments.
    Drift,
}

impl Parity {
    pub const ALL: [Self; 4] = [Self::Complete, Self::Missing, Self::Attention, Self::Drift];

    pub fn label(self) -> &'static str {
        match self {
            Self::Complete => "In sync",
            Self::Missing => "Missing in an environment",
            Self::Attention => "Needs attention",
            Self::Drift => "Metadata differs",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Missing => "missing",
            Self::Attention => "attention",
            Self::Drift => "drift",
        }
    }

    pub fn badge_class(self) -> &'static str {
        match self {
            Self::Complete => "badge-ok",
            Self::Missing => "badge-error",
            Self::Attention | Self::Drift => "badge-warn",
        }
    }
}

/// One cell in the cross-environment matrix (one secret in one vault).
#[derive(Debug, Clone)]
pub enum CellState {
    Present(Box<PresentCell>),
    Missing,
    /// A certificate's backing secret holds the name, so it isn't missing
    /// and can't be created or set there.
    Managed,
    /// The vault couldn't be read (e.g. missing Key Vault Reader or firewall).
    NotRead,
}

#[derive(Debug, Clone)]
pub struct PresentCell {
    pub vault: String,
    pub enabled: bool,
    pub expiry: ExpiryState,
    pub not_yet_valid: bool,
    /// When the current version was made, and as a date.
    pub created: Option<i64>,
    pub changed: String,
    pub stale: String,
    pub expires: String,
    pub content_type: String,
    pub type_shown: String,
    pub owners: OfItem,
    pub limit: Limit,
    pub tags: Vec<(String, String)>,
    pub description: String,
}

impl PresentCell {
    pub fn is_expired(&self) -> bool {
        self.expiry == ExpiryState::Expired
    }

    pub fn is_expiring(&self) -> bool {
        self.expiry == ExpiryState::Soon
    }

    pub fn needs_attention(&self) -> bool {
        !self.enabled || self.is_expired() || self.is_expiring() || !self.stale.is_empty()
    }

    /// Everything that is so of it, as the page has a badge for each.
    pub fn status_text(&self) -> String {
        let all: Vec<&str> = [
            (!self.enabled, "Disabled"),
            (self.is_expired(), "Expired"),
            (self.is_expiring(), "Expires within 30 days"),
            (self.not_yet_valid, "Not active yet"),
            (!self.stale.is_empty(), "Stale"),
        ]
        .into_iter()
        .filter_map(|(so, says)| so.then_some(says))
        .collect();
        if all.is_empty() {
            "Active".to_owned()
        } else {
            all.join("; ")
        }
    }
}

/// What is said of a secret with nothing wrong when only one vault was read.
pub const ALONE: &str = "Nothing to compare with";

/// One row of the cross-environment matrix (one secret name across columns).
#[derive(Debug, Clone)]
pub struct MatrixRow {
    pub name: String,
    pub parity: Parity,
    /// Human-readable notes when metadata differs across environments.
    pub drift_notes: Vec<String>,
    /// One cell per selected column vault, in the same order as `columns`.
    pub cells: Vec<CellState>,
    /// First vault that holds an enabled, copyable copy of this secret (not
    /// `keyring-reveal=none`), for quick "Copy from" links on missing cells.
    pub copy_source: Option<String>,
    /// Slug of a Keyring typed secret if any environment has it typed, so
    /// "Create" links pre-select the same type.
    pub type_slug: String,
    /// Lower-case search text covering the secret name, descriptions and tags.
    pub filter_text: String,
    /// See [`Matrix::whole`].
    whole: bool,
}

impl MatrixRow {
    /// Nothing is wrong where it was read, and not every vault was. That
    /// isn't in sync: the one Keyring couldn't read may lack it.
    fn in_sync_so_far(&self) -> bool {
        self.parity == Parity::Complete && !self.whole
    }

    pub fn parity_label(&self) -> &'static str {
        let read = self
            .cells
            .iter()
            .filter(|c| !matches!(c, CellState::NotRead));
        if self.in_sync_so_far() && read.count() < 2 {
            ALONE
        } else if self.in_sync_so_far() {
            "In sync where read"
        } else {
            self.parity.label()
        }
    }

    pub fn drift_summary(&self) -> String {
        self.drift_notes.join("; ")
    }

    pub fn owned_by(&self, upn: Option<&str>) -> bool {
        self.cells.iter().any(|c| match c {
            CellState::Present(p) => p.owners.names(upn),
            _ => false,
        })
    }

    pub fn has_tag(&self, filter: &str) -> bool {
        let filter = filter.trim();
        if filter.is_empty() {
            return true;
        }
        self.cells.iter().any(|c| match c {
            CellState::Present(p) => crate::routes::tag_rows::matches_filter(filter, &p.tags),
            _ => false,
        })
    }
}

/// How many rows there are of each parity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MatrixCounts {
    pub total: usize,
    pub complete: usize,
    pub missing: usize,
    pub attention: usize,
    pub drift: usize,
}

impl MatrixCounts {
    pub fn of(rows: &[MatrixRow]) -> Self {
        let n = |p: Parity| rows.iter().filter(|r| r.parity == p).count();
        Self {
            total: rows.len(),
            complete: n(Parity::Complete),
            missing: n(Parity::Missing),
            attention: n(Parity::Attention),
            drift: n(Parity::Drift),
        }
    }
}

/// One vault column in the matrix.
#[derive(Debug, Clone)]
pub struct MatrixColumn {
    pub vault: String,
    pub env: EnvLabel,
    /// Set when the vault couldn't be read.
    pub read_error: Option<String>,
}

/// The built matrix ready for display or CSV export.
#[derive(Debug, Clone)]
pub struct Matrix {
    pub columns: Vec<MatrixColumn>,
    pub rows: Vec<MatrixRow>,
    /// Names a certificate holds, in lower case, and the columns it holds
    /// them in. A name held only by certificates has no row.
    managed: BTreeMap<String, BTreeSet<usize>>,
    /// Every vault asked for was read, and there is another to compare each
    /// with. Without that nothing is said to be in sync.
    pub whole: bool,
}

fn secret_type_slug(content_type: &str) -> &'static str {
    use crate::secret_types::{ContentKind, classify};
    match classify((!content_type.is_empty()).then_some(content_type)) {
        ContentKind::Typed(t) => t.slug(),
        _ => "",
    }
}

fn limit_label(l: Limit) -> &'static str {
    match l {
        Limit::Open => "none",
        Limit::CopyOnly => "copy-only",
        Limit::NoReveal => "no-reveal",
    }
}

pub(crate) const PAST_THE_CAP: &str = "Past the 8 vaults one comparison holds";

impl Matrix {
    /// Build the cross-environment secret matrix from the selected vaults and
    /// their read item lists. A certificate's backing secret gets no row of
    /// its own, and is [`CellState::Managed`] in a row other vaults have.
    pub(crate) fn build(
        columns: Vec<MatrixColumn>,
        items_by_vault: &BTreeMap<String, Vec<Item>>,
        now: i64,
        stale_after_days: u32,
    ) -> Self {
        // Index secrets by canonical lowercase name while preserving the first
        // seen casing for display.
        let mut by_name: BTreeMap<String, (String, BTreeMap<usize, &Item>)> = BTreeMap::new();
        let mut managed: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
        for (col_idx, col) in columns.iter().enumerate() {
            if col.read_error.is_some() {
                continue;
            }
            let Some(items) = items_by_vault.get(&col.vault) else {
                continue;
            };
            for item in items {
                if item.kind != ItemType::Secret {
                    continue;
                }
                let key = item.name.to_ascii_lowercase();
                if item.managed {
                    managed.entry(key).or_default().insert(col_idx);
                    continue;
                }
                let entry = by_name
                    .entry(key)
                    .or_insert_with(|| (item.name.clone(), BTreeMap::new()));
                entry.1.insert(col_idx, item);
            }
        }

        let whole = columns.len() > 1 && columns.iter().all(|c| c.read_error.is_none());
        let mut rows = Vec::with_capacity(by_name.len());

        for (key, (display_name, present_map)) in by_name {
            let held = managed.get(&key);
            let mut cells = Vec::with_capacity(columns.len());
            let mut has_missing = false;
            let mut has_attention = false;
            let mut copy_source: Option<String> = None;
            let mut type_slug = String::new();
            let mut filter_text = display_name.to_lowercase();

            let mut distinct_types: BTreeSet<String> = BTreeSet::new();
            let mut distinct_owners: BTreeSet<String> = BTreeSet::new();
            let mut distinct_limits: BTreeSet<&'static str> = BTreeSet::new();
            let mut distinct_enabled: BTreeSet<bool> = BTreeSet::new();
            let mut present_count = 0usize;

            for (col_idx, col) in columns.iter().enumerate() {
                if col.read_error.is_some() {
                    cells.push(CellState::NotRead);
                    continue;
                }
                match present_map.get(&col_idx) {
                    None if held.is_some_and(|h| h.contains(&col_idx)) => {
                        cells.push(CellState::Managed);
                    }
                    None => {
                        has_missing = true;
                        cells.push(CellState::Missing);
                    }
                    Some(item) => {
                        present_count += 1;
                        let tag_map: BTreeMap<String, String> = item.tags.iter().cloned().collect();
                        let owners = OfItem::of(&tag_map);
                        let limit = reveal_limit::of(&tag_map);
                        let exp = ExpiryState::of(item.expires, now);
                        let stale = age::stale_badge(item.created, false, stale_after_days, now);
                        let description = crate::text::clean_multiline(item.description());
                        let cell = PresentCell {
                            vault: col.vault.clone(),
                            enabled: item.enabled,
                            expiry: exp,
                            not_yet_valid: item.not_before.is_some_and(|n| n > now),
                            created: item.created,
                            changed: item.created.map(dates::format_date).unwrap_or_default(),
                            stale,
                            expires: item.expires.map(dates::format_date).unwrap_or_default(),
                            content_type: item.content_type.clone(),
                            type_shown: crate::secret_types::shown(&item.content_type).into_owned(),
                            owners: owners.clone(),
                            limit,
                            tags: item
                                .tags
                                .iter()
                                .map(|(k, v)| (crate::text::one_line(k), crate::text::one_line(v)))
                                .collect(),
                            description: description.clone(),
                        };
                        if cell.needs_attention() {
                            has_attention = true;
                        }
                        if copy_source.is_none() && cell.enabled && !cell.limit.refuses_reveal() {
                            copy_source = Some(col.vault.clone());
                        }
                        if type_slug.is_empty() {
                            let s = secret_type_slug(&item.content_type);
                            if !s.is_empty() {
                                type_slug = s.to_owned();
                            }
                        }
                        let tags = item.tags.iter().map(|(k, v)| (k.as_str(), v.as_str()));
                        let text =
                            crate::routes::tag_rows::filter_text("", tags, &item.content_type);
                        // Much the same in each vault, so once will do.
                        if !filter_text.contains(&text) {
                            filter_text.push('\n');
                            filter_text.push_str(&text);
                        }
                        distinct_types.insert(cell.type_shown.to_ascii_lowercase());
                        distinct_owners.insert(owners.owner.to_ascii_lowercase());
                        distinct_limits.insert(limit_label(limit));
                        distinct_enabled.insert(cell.enabled);
                        cells.push(CellState::Present(Box::new(cell)));
                    }
                }
            }

            let mut drift_notes = Vec::new();
            if held.is_some() {
                drift_notes.push("Belongs to a certificate in one or more vaults".to_owned());
            }
            if present_count >= 2 {
                if distinct_types.len() > 1 {
                    drift_notes.push("Content type differs".to_owned());
                }
                if distinct_owners.len() > 1 {
                    drift_notes.push("Owner differs".to_owned());
                }
                if distinct_limits.len() > 1 {
                    drift_notes.push("Reveal limit differs".to_owned());
                }
                if distinct_enabled.len() > 1 {
                    drift_notes.push("Enabled state differs".to_owned());
                }
            }

            let parity = if has_missing {
                Parity::Missing
            } else if has_attention {
                Parity::Attention
            } else if !drift_notes.is_empty() {
                Parity::Drift
            } else {
                Parity::Complete
            };

            rows.push(MatrixRow {
                name: display_name,
                parity,
                drift_notes,
                cells,
                copy_source,
                type_slug,
                filter_text,
                whole,
            });
        }

        // Order: missing first, then attention, then drift, then complete;
        // alphabetical within each group so problems sit at the top.
        rows.sort_by(|a, b| {
            parity_order(a.parity)
                .cmp(&parity_order(b.parity))
                .then_with(|| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                })
        });

        Self {
            columns,
            rows,
            managed,
            whole,
        }
    }

    /// Vaults that were asked for aren't among the columns.
    pub(crate) fn leaves_some_out(&mut self) {
        self.whole = false;
        for r in &mut self.rows {
            r.whole = false;
        }
    }

    /// Nothing to compare: no vaults are picked.
    pub(crate) fn empty() -> Self {
        Self::build(Vec::new(), &BTreeMap::new(), 0, 0)
    }

    /// Does a certificate hold `name` in the vault at column `idx`?
    pub(crate) fn is_managed(&self, name: &str, idx: usize) -> bool {
        self.managed
            .get(&name.to_ascii_lowercase())
            .is_some_and(|h| h.contains(&idx))
    }

    pub(crate) fn read_count(&self) -> usize {
        self.columns
            .iter()
            .filter(|c| c.read_error.is_none())
            .count()
    }

    /// Export the matrix to CSV (names and properties only, never values).
    /// `left_out` is each vault asked for that isn't a column, and why.
    pub fn to_csv(&self, left_out: &[(String, &'static str)]) -> String {
        let total_cols = 3 + self.columns.len() * 4;
        let mut w = CsvWriter::with_header("", self.rows.len() * (total_cols * 16) + 256);
        w.raw("Secret");
        w.raw("Parity");
        w.raw("Drift notes");
        for col in &self.columns {
            let env = if col.env.is_empty() {
                col.vault.clone()
            } else {
                format!("{} ({})", col.vault, col.env.name)
            };
            w.field(&format!("{env} status"));
            w.field(&format!("{env} value changed (UTC)"));
            w.field(&format!("{env} expires (UTC)"));
            w.field(&format!("{env} owner"));
        }
        w.end_row();

        for row in &self.rows {
            w.field(&row.name);
            w.field(row.parity_label());
            w.field(&row.drift_summary());
            for cell in &row.cells {
                match cell {
                    CellState::Present(p) => {
                        w.field(&p.status_text());
                        w.field(&p.changed);
                        w.field(&p.expires);
                        w.field(&crate::text::one_line(&p.owners.owner));
                    }
                    CellState::Missing => {
                        w.raw("Missing");
                        w.raw("");
                        w.raw("");
                        w.raw("");
                    }
                    CellState::Managed => {
                        w.raw("Belongs to a certificate");
                        w.raw("");
                        w.raw("");
                        w.raw("");
                    }
                    CellState::NotRead => {
                        w.raw("NOT READ");
                        w.raw("");
                        w.raw("");
                        w.raw("");
                    }
                }
            }
            w.end_row();
        }

        // Keep coverage even if the filters removed every secret. A missing
        // group has no columns and no known number of vaults.
        let read = self.read_count();
        let requested = self.columns.len() + left_out.len();
        if requested == 0 {
            w.status_row("Coverage", "EMPTY", "No vaults visible", total_cols);
        } else if !self.columns.is_empty() && read < requested {
            let status = if read == 0 { "NOT READ" } else { "PARTLY READ" };
            w.status_row(
                "Coverage",
                status,
                &format!("{read} of {requested} vaults read. Comparisons cover only those vaults"),
                total_cols,
            );
        }
        for col in &self.columns {
            if let Some(why) = &col.read_error {
                w.not_read(&col.vault, why, total_cols);
            }
        }
        for (vault, why) in left_out {
            let status = if *why == PAST_THE_CAP {
                "CUT OFF"
            } else {
                "NOT READ"
            };
            w.status_row(vault, status, why, total_cols);
        }
        w.into_string()
    }
}

fn parity_order(p: Parity) -> u8 {
    match p {
        Parity::Missing => 0,
        Parity::Attention => 1,
        Parity::Drift => 2,
        Parity::Complete => 3,
    }
}

/// One row of the "Across environments" card on a secret's detail page.
#[derive(Debug, Clone)]
pub struct SiblingEnv {
    pub vault: String,
    pub env: EnvLabel,
    pub is_current: bool,
    pub state: CellState,
}

impl SiblingEnv {
    /// The secret is there, so there is a page of it to open.
    pub fn is_present(&self) -> bool {
        matches!(self.state, CellState::Present(_))
    }

    pub fn owner_display(&self) -> OwnerDisplay {
        match &self.state {
            CellState::Present(p) => p.owners.owner_shown(),
            _ => owner::Display::default(),
        }
    }
}

/// Duplicate values detected across environment inputs (names of vaults only,
/// never the values themselves).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateGroup {
    pub vaults: Vec<String>,
    pub includes_production: bool,
}

/// Check non-empty values entered across multiple environments for accidental
/// reuse (especially reusing a dev/test secret value in production). Operates
/// on [`Secret`] in memory and returns only the vault names, never any value.
pub fn find_duplicate_values<'a>(entries: &[(&'a str, bool, &'a Secret)]) -> Vec<DuplicateGroup> {
    let mut visited = vec![false; entries.len()];
    let mut groups = Vec::new();
    for i in 0..entries.len() {
        if visited[i] {
            continue;
        }
        let val_i = entries[i].2.expose();
        if val_i.is_empty() {
            continue;
        }
        let mut group = vec![entries[i].0.to_owned()];
        let mut prod = entries[i].1;
        for j in (i + 1)..entries.len() {
            if !visited[j] && entries[j].2.expose() == val_i {
                visited[j] = true;
                group.push(entries[j].0.to_owned());
                prod |= entries[j].1;
            }
        }
        if group.len() >= 2 {
            visited[i] = true;
            groups.push(DuplicateGroup {
                vaults: group,
                includes_production: prod,
            });
        }
    }
    groups
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::azure::vaults::HealthProps;

    /// Which vaults a comparison of too many keeps.
    #[test]
    fn a_large_group_keeps_every_environment_and_most_of_production() {
        let split = |envs: &[&str], current: &str| {
            let all = envs
                .iter()
                .enumerate()
                .map(|(i, env)| {
                    let name = format!("kv-{}", char::from(b'a' + i as u8));
                    let vault = vault(&name, &[("env", env)]);
                    let env = EnvLabel::of(&vault);
                    EnvVault {
                        env,
                        vault,
                        group: None,
                    }
                })
                .collect();
            let (kept, past) = up_to_the_cap(all, current);
            assert_eq!(kept.len() + past.len(), envs.len());
            let names = kept.iter().map(|v| v.vault.name[3..].to_owned());
            let past = past.iter().map(|name| name[3..].to_owned());
            [
                names.collect::<Vec<_>>().join(" "),
                past.collect::<Vec<_>>().join(" "),
            ]
        };
        let kept = |envs: &[&str], current: &str| split(envs, current)[0].clone();
        let p = "prod";
        // Production in many regions doesn't push the others out.
        assert_eq!(
            kept(&["dev", "test", p, p, p, p, p, p, p, p], ""),
            "a b c d e f g h"
        );
        // Nor do many others push out production.
        let d = "dev";
        assert_eq!(
            kept(&[d, d, d, d, d, d, d, d, "uat", p, p], ""),
            "a b c d e i j k"
        );
        // The vault somebody is in stays, wherever it is.
        assert_eq!(
            kept(&[d, d, d, d, d, d, d, d, d, p], "KV-I"),
            "a b c d e f i j"
        );
        // Up to eight, nothing is left out.
        assert_eq!(kept(&[d, d, p], ""), "a b c");
        // In environment order, whatever order Azure gave, and so are the
        // names of those left out.
        assert_eq!(kept(&[p, "test", d], ""), "c b a");
        assert_eq!(
            split(&[p, p, p, p, p, p, p, p, p, d, d], ""),
            ["j a b c d e f g", "k h i"]
        );
        // An environment is the same one however it is written.
        assert_eq!(
            kept(&[d, d, d, d, d, d, d, d, d, "DEV"], ""),
            "a b c d e f g h"
        );
    }

    fn vault(name: &str, tags: &[(&str, &str)]) -> Vault {
        Vault {
            id: format!(
                "/subscriptions/s/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/{name}"
            ),
            name: name.into(),
            resource_group: "rg".into(),
            subscription_id: "s".into(),
            subscription_name: "Sub".into(),
            location: "australiaeast".into(),
            tags: tags
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect(),
            rbac: true,
            purge_protection: true,
            health: HealthProps::default(),
        }
    }

    fn secret(
        vault: &str,
        name: &str,
        enabled: bool,
        exp: Option<i64>,
        tags: &[(&str, &str)],
    ) -> Item {
        Item {
            vault: vault.into(),
            kind: ItemType::Secret,
            name: name.into(),
            enabled,
            expires: exp,
            not_before: None,
            created: Some(1_790_000_000),
            content_type: "text/plain".into(),
            managed: false,
            tags: tags
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect(),
        }
    }

    /// The last part of a vault's name says its environment, when something
    /// comes before it.
    #[test]
    fn a_name_ends_in_its_environment() {
        for (name, parts) in [
            ("kv-payments-prod", Some(("kv-payments", "prod"))),
            ("KV-Payments-PROD", Some(("KV-Payments", "prod"))),
            ("kv-payments-non-prod", Some(("kv-payments", "nonprod"))),
            ("kv-payments-dr", Some(("kv-payments", "dr"))),
            ("kv-payments-prod-dr", Some(("kv-payments", "prod dr"))),
            ("kv-payments-prd-dr", Some(("kv-payments", "prod dr"))),
            (
                "kv-payments-non-prod-dr",
                Some(("kv-payments", "nonprod dr")),
            ),
            (
                "kv-payments-pre-prod-dr",
                Some(("kv-payments", "preprod dr")),
            ),
            ("kv-payments-dev-dr", Some(("kv-payments-dev", "dr"))),
            ("-prod-dr", Some(("-prod", "dr"))),
            ("a-dr", Some(("a", "dr"))),
            ("-dr", None),
            ("-prod", None),
            ("dr", None),
            ("kv-dr-east", None),
            ("kv-payments", None),
        ] {
            assert_eq!(split_name_suffix(name), parts, "{name}");
        }
    }

    #[test]
    fn env_label_prefers_tags_then_infers_from_name() {
        let tagged = vault("kv-alpha", &[("env", "staging")]);
        assert_eq!(
            EnvLabel::of(&tagged),
            EnvLabel {
                name: "staging".into(),
                inferred: false
            }
        );

        let keyring_env = vault("kv-alpha-dev", &[("keyring-env", "prod"), ("env", "dev")]);
        let l = EnvLabel::of(&keyring_env);
        assert_eq!(l.name, "prod");
        assert!(!l.inferred);
        assert!(l.is_production());

        let inferred = vault("kv-payments-prod", &[]);
        let l = EnvLabel::of(&inferred);
        assert_eq!(l.name, "prod");
        assert!(l.inferred);
        assert!(l.is_production());

        let unknown = vault("kv-shared", &[]);
        assert!(EnvLabel::of(&unknown).is_empty());
    }

    /// `non-prod` and `pre-prod` end in `-prod`, and are not production. Nor
    /// is `kv-app-non` the workload.
    #[test]
    fn a_name_that_only_ends_in_prod_isnt_production() {
        for (name, env, production) in [
            ("kv-app-non-prod", "nonprod", false),
            ("kv-app-nonprod", "nonprod", false),
            ("KV-App-Non-Production", "nonprod", false),
            ("kv-app-non-prd", "nonprod", false),
            ("kv-app-pre-prod", "preprod", false),
            ("kv-app-preprod", "preprod", false),
            ("kv-app-pre-production", "preprod", false),
            ("kv-app-preproduction", "preprod", false),
            ("kv-app-pre-prd", "preprod", false),
            ("kv-app-prod", "prod", true),
            ("kv-app-production", "prod", true),
        ] {
            let v = EnvVault::from_vault(vault(name, &[]));
            assert_eq!(v.env.name, env, "{name}");
            assert_eq!(v.env.is_production(), production, "{name}");
            let group = v.group.unwrap();
            assert!(group.eq_ignore_ascii_case("kv-app"), "{name}: {group}");
        }
        // Together they are one group, in the order things are promoted.
        let names = ["kv-app-prod", "kv-app-non-prod", "kv-app-dev"];
        let groups = discover_groups(&names.map(|n| vault(n, &[])));
        assert_eq!(groups.len(), 1);
        let order: Vec<_> = groups[0].vaults.iter().map(|v| &v.vault.name).collect();
        assert_eq!(order, ["kv-app-dev", "kv-app-non-prod", "kv-app-prod"]);
    }

    /// A label people write in their own words still says which environment
    /// it is, and nothing short of production is taken for it.
    #[test]
    fn labels_in_other_words_are_recognised() {
        let rank = |name: &str| {
            EnvLabel {
                name: name.into(),
                inferred: false,
            }
            .rank()
        };
        for prod in [
            "prod",
            "PRD",
            "Production",
            "live",
            "prod-01",
            "Production AU",
            "au/prod",
            "prod_dr",
            "PROD1",
        ] {
            assert_eq!(rank(prod), PRODUCTION, "{prod}");
        }
        for (name, want) in [
            ("non-prod", 30),
            ("Not Production", 30),
            ("pre prod", 30),
            ("nonproduction", 30),
            ("prod test", 20),
            ("dev copy of production", 10),
            ("dev2", 10),
            ("dr", 50),
            ("productivity", 60),
            ("delivery", 60),
            ("shared", 60),
            ("--", 60),
            ("", 70),
        ] {
            assert_eq!(rank(name), want, "{name:?}");
        }
    }

    #[test]
    fn discovers_groups_in_promotion_order() {
        let vaults = vec![
            vault("kv-payments-prod", &[("app", "payments"), ("env", "prod")]),
            vault("kv-payments-dev", &[("app", "payments"), ("env", "dev")]),
            vault("kv-payments-test", &[("app", "payments"), ("env", "test")]),
            vault("kv-billing-prod", &[]),
            vault("kv-billing-dev", &[]),
            vault("kv-solo", &[]),
        ];
        let groups = discover_groups(&vaults);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].name, "kv-billing");
        assert!(!groups[0].tagged);
        assert_eq!(
            groups[0]
                .vaults
                .iter()
                .map(|v| v.vault.name.as_str())
                .collect::<Vec<_>>(),
            vec!["kv-billing-dev", "kv-billing-prod"]
        );
        assert_eq!(groups[1].name, "payments");
        assert!(groups[1].tagged);
        assert_eq!(
            groups[1]
                .vaults
                .iter()
                .map(|v| v.vault.name.as_str())
                .collect::<Vec<_>>(),
            vec!["kv-payments-dev", "kv-payments-test", "kv-payments-prod"]
        );
    }

    #[test]
    fn matrix_detects_missing_attention_and_drift() {
        let now = 1_790_000_000 + 10 * 86_400;
        let cols = vec![
            MatrixColumn {
                vault: "kv-pay-dev".into(),
                env: EnvLabel {
                    name: "dev".into(),
                    inferred: false,
                },
                read_error: None,
            },
            MatrixColumn {
                vault: "kv-pay-prod".into(),
                env: EnvLabel {
                    name: "prod".into(),
                    inferred: false,
                },
                read_error: None,
            },
        ];
        let mut items = BTreeMap::new();
        items.insert(
            "kv-pay-dev".into(),
            vec![
                secret(
                    "kv-pay-dev",
                    "only-in-dev",
                    true,
                    None,
                    &[("owner", "a@e.com")],
                ),
                secret(
                    "kv-pay-dev",
                    "in-sync",
                    true,
                    Some(now + 100 * 86_400),
                    &[("owner", "a@e.com")],
                ),
                secret(
                    "kv-pay-dev",
                    "owner-drift",
                    true,
                    None,
                    &[("owner", "a@e.com")],
                ),
                secret(
                    "kv-pay-dev",
                    "expiring-prod",
                    true,
                    Some(now + 100 * 86_400),
                    &[],
                ),
            ],
        );
        items.insert(
            "kv-pay-prod".into(),
            vec![
                secret(
                    "kv-pay-prod",
                    "in-sync",
                    true,
                    Some(now + 100 * 86_400),
                    &[("owner", "a@e.com")],
                ),
                secret(
                    "kv-pay-prod",
                    "owner-drift",
                    true,
                    None,
                    &[("owner", "b@e.com")],
                ),
                secret(
                    "kv-pay-prod",
                    "expiring-prod",
                    true,
                    Some(now + 5 * 86_400),
                    &[],
                ),
            ],
        );

        let m = Matrix::build(cols, &items, now, 365);
        let counts = MatrixCounts::of(&m.rows);
        assert_eq!(counts.total, 4);
        assert_eq!(counts.missing, 1);
        assert_eq!(counts.attention, 1);
        assert_eq!(counts.drift, 1);
        assert_eq!(counts.complete, 1);
        // Sorted: missing, attention, drift, complete.
        assert_eq!(m.rows[0].name, "only-in-dev");
        assert_eq!(m.rows[0].parity, Parity::Missing);
        assert_eq!(m.rows[0].copy_source.as_deref(), Some("kv-pay-dev"));
        assert_eq!(m.rows[1].name, "expiring-prod");
        assert_eq!(m.rows[1].parity, Parity::Attention);
        assert_eq!(m.rows[2].name, "owner-drift");
        assert_eq!(m.rows[2].parity, Parity::Drift);
        assert!(m.rows[2].drift_summary().contains("Owner differs"));
        assert_eq!(m.rows[3].name, "in-sync");
        assert_eq!(m.rows[3].parity, Parity::Complete);

        let csv = m.to_csv(&[]);
        assert!(csv.contains("only-in-dev,Missing in an environment"));
        assert!(csv.contains("Missing"));
    }

    /// What a search looks in keeps each vault's fields apart, so words from
    /// the end of one and the start of the next aren't a match.
    #[test]
    fn a_search_never_matches_across_two_vaults() {
        let column = |vault: &str| MatrixColumn {
            vault: vault.into(),
            env: EnvLabel::of(&self::vault(vault, &[])),
            read_error: None,
        };
        let item =
            |vault: &str, tag: (&str, &str)| vec![secret(vault, "api-key", true, None, &[tag])];
        let items = BTreeMap::from([
            ("kv-dev".to_owned(), item("kv-dev", ("team", "red"))),
            ("kv-prod".to_owned(), item("kv-prod", ("cost", "blue"))),
        ]);
        let columns = vec![column("kv-dev"), column("kv-prod")];
        let row = &Matrix::build(columns, &items, 1_790_000_000, 365).rows[0];
        let own = |tag| crate::routes::tag_rows::filter_text("", [tag], "text/plain");
        let (dev, prod) = (own(("team", "red")), own(("cost", "blue")));
        assert_eq!(row.filter_text, format!("api-key\n{dev}\n{prod}"));
    }

    #[test]
    fn duplicate_value_check_flags_shared_secrets_without_leaking_values() {
        let s1 = Secret::new("same-secret-123");
        let s2 = Secret::new("same-secret-123");
        let s3 = Secret::new("unique-secret-456");
        let dupes = find_duplicate_values(&[
            ("kv-pay-dev", false, &s1),
            ("kv-pay-prod", true, &s2),
            ("kv-pay-test", false, &s3),
        ]);
        assert_eq!(dupes.len(), 1);
        assert_eq!(dupes[0].vaults, vec!["kv-pay-dev", "kv-pay-prod"]);
        assert!(dupes[0].includes_production);
    }
}
