//! Organisation-wide security posture metrics, SVG chart geometry and
//! continuous white-label executive client reports.
//!
//! Pure functions over metadata already read from Resource Graph and Key Vault
//! list calls: no secret values, no private keys and no database state.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::azure::fanout::Skipped;
use crate::azure::vaults::Vault;
use crate::config::Thresholds;
use crate::dates;
use crate::defender::{self, Defender, PlanState, SeverityCounts, VaultDefender};
use crate::environments::{self, EnvLabel};
use crate::expiry::{Group, Item, ItemType};
use crate::owner;
use crate::text::{count, days};

/// Maximum characters for white-label report text fields.
const MAX_BRAND_TEXT: usize = 100;

/// Sanitise user-supplied report metadata (client name, title, prepared by,
/// period): strip control and bidirectional formatting characters, collapse
/// whitespace and enforce a hard character cap.
pub fn clean_brand_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut prev_space = true;
    let mut count = 0usize;
    for ch in raw.chars() {
        if crate::reason::is_unsafe(ch) {
            continue;
        }
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
                count += 1;
            }
        } else {
            out.push(ch);
            prev_space = false;
            count += 1;
        }
        if count >= max_chars {
            break;
        }
    }
    out.trim().to_owned()
}

/// Safe lowercase ASCII filename slug for white-label export downloads.
pub fn safe_filename_slug(client: &str, white_label: bool) -> String {
    let mut slug = String::new();
    let mut prev_dash = true;
    for ch in client.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && slug.len() < 48 {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= 48 {
            break;
        }
    }
    let slug = slug.trim_matches('-');
    if !slug.is_empty() {
        slug.to_owned()
    } else if white_label {
        "client".to_owned()
    } else {
        "keyring".to_owned()
    }
}

/// Fixed palette presets for white-label executive reports. Using an enum
/// prevents any untrusted CSS value from reaching the exported report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ReportTheme {
    #[default]
    Cobalt,
    Navy,
    Emerald,
    Slate,
    Burgundy,
    Teal,
}

struct Palette {
    slug: &'static str,
    label: &'static str,
    primary: &'static str,
}

impl ReportTheme {
    pub const ALL: [ReportTheme; 6] = [
        ReportTheme::Cobalt,
        ReportTheme::Navy,
        ReportTheme::Emerald,
        ReportTheme::Slate,
        ReportTheme::Burgundy,
        ReportTheme::Teal,
    ];

    const fn palette(self) -> Palette {
        match self {
            Self::Cobalt => Palette {
                slug: "cobalt",
                label: "Blue",
                primary: "#0e5ae5",
            },
            Self::Navy => Palette {
                slug: "navy",
                label: "Navy",
                primary: "#162d59",
            },
            Self::Emerald => Palette {
                slug: "emerald",
                label: "Green",
                primary: "#0f764a",
            },
            Self::Slate => Palette {
                slug: "slate",
                label: "Grey",
                primary: "#334155",
            },
            Self::Burgundy => Palette {
                slug: "burgundy",
                label: "Burgundy",
                primary: "#881337",
            },
            Self::Teal => Palette {
                slug: "teal",
                label: "Teal",
                primary: "#0f6e7d",
            },
        }
    }

    pub fn from_slug(s: &str) -> Self {
        let s = s.trim();
        Self::ALL
            .into_iter()
            .find(|t| t.slug().eq_ignore_ascii_case(s))
            .unwrap_or(Self::Cobalt)
    }

    pub fn slug(self) -> &'static str {
        self.palette().slug
    }
    pub fn label(self) -> &'static str {
        self.palette().label
    }
    pub fn primary_hex(self) -> &'static str {
        self.palette().primary
    }
}

/// Scope filter for continuous executive reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ReportScope {
    #[default]
    All,
    Production,
    NonProduction,
}

impl ReportScope {
    pub fn from_slug(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "prod" | "production" => Self::Production,
            "nonprod" | "non-prod" | "nonproduction" => Self::NonProduction,
            _ => Self::All,
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Production => "prod",
            Self::NonProduction => "nonprod",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All vaults you can see",
            Self::Production => "Production vaults",
            Self::NonProduction => "Non-production vaults",
        }
    }

    pub fn matches_vault(self, v: &Vault) -> bool {
        let env = EnvLabel::of(v);
        match self {
            Self::All => true,
            Self::Production => env.is_production(),
            Self::NonProduction => !env.is_production(),
        }
    }
}

/// Customisable options for continuous white-label executive client reports.
#[derive(Debug, Clone, Serialize)]
pub struct ReportOptions {
    pub client_name: String,
    pub report_title: String,
    pub prepared_by: String,
    pub period: String,
    /// `period` is the month the report is made in, and not one that somebody
    /// typed.
    #[serde(skip)]
    pub this_month: bool,
    pub theme: ReportTheme,
    pub scope: ReportScope,
    pub white_label: bool,
    pub include_charts: bool,
    pub include_vaults: bool,
    pub include_environments: bool,
    pub include_actions: bool,
}

impl ReportOptions {
    /// What somebody typed, made fit to be in a report. With no title or
    /// period it has the usual one.
    pub fn cleaned(self, default_period: &str) -> Self {
        let title = clean_brand_text(&self.report_title, 120);
        let period_clean = clean_brand_text(&self.period, 60);
        Self {
            client_name: clean_brand_text(&self.client_name, MAX_BRAND_TEXT),
            report_title: if title.is_empty() {
                "Key Vault security report".to_owned()
            } else {
                title
            },
            prepared_by: clean_brand_text(&self.prepared_by, MAX_BRAND_TEXT),
            this_month: period_clean.is_empty() || period_clean == default_period,
            period: if period_clean.is_empty() {
                default_period.to_owned()
            } else {
                period_clean
            },
            ..self
        }
    }

    /// URL query string for bookmarkable continuous reporting links. This
    /// month isn't in it: opened in another, the report is that month's.
    pub fn query_string(&self) -> String {
        let enc = crate::auth::return_to::encode;
        format!(
            "client={}&title={}&prepared_by={}&period={}&theme={}&scope={}&white_label={}&charts={}&vaults={}&envs={}&actions={}",
            enc(&self.client_name),
            enc(&self.report_title),
            enc(&self.prepared_by),
            if self.this_month {
                String::new()
            } else {
                enc(&self.period)
            },
            self.theme.slug(),
            self.scope.slug(),
            if self.white_label { "1" } else { "0" },
            if self.include_charts { "1" } else { "0" },
            if self.include_vaults { "1" } else { "0" },
            if self.include_environments { "1" } else { "0" },
            if self.include_actions { "1" } else { "0" },
        )
    }

    pub fn display_client(&self) -> &str {
        if self.client_name.is_empty() {
            ""
        } else {
            &self.client_name
        }
    }

    /// Who made it for whom, at its foot. With Keyring's name left off and no
    /// other given, it names nobody.
    pub fn made_by(&self) -> String {
        let named = !self.prepared_by.is_empty() || !self.white_label;
        let by = if named {
            format!(" by {}", self.display_issuer())
        } else {
            String::new()
        };
        match (by.is_empty(), self.client_name.is_empty()) {
            (true, true) => self.report_title.clone(),
            (_, true) => format!("Prepared{by}"),
            (_, false) => format!("Prepared{by} for {}", self.client_name),
        }
    }

    pub fn display_issuer(&self) -> &str {
        if !self.prepared_by.is_empty() {
            &self.prepared_by
        } else if self.white_label {
            "Security report"
        } else {
            "Keyring"
        }
    }
}

/// One segment of the credential health SVG donut chart.
#[derive(Debug, Clone, Serialize)]
pub struct DonutSlice {
    pub label: String,
    pub count: usize,
    pub pct: u32,
    pub dash_array: String,
    pub dash_offset: String,
    pub css_class: &'static str,
    pub hex: &'static str,
}

/// One bar in the security posture horizontal bar chart.
#[derive(Debug, Clone, Serialize)]
pub struct ControlBar {
    /// Its name in the CSV and JSON files, as 1.0.0 had it: people look rows
    /// up by it.
    pub label: String,
    /// Its name on a page.
    #[serde(skip)]
    pub shown_as: String,
    pub passed: usize,
    pub total: usize,
    pub pct: u32,
    pub bar_width: u32,
    pub css_class: &'static str,
    pub hex: &'static str,
    /// The `total` is 0 because it couldn't be read, not for having none.
    unread: bool,
    /// Read, but not for every vault.
    partly: bool,
    missing_vaults: usize,
}

impl ControlBar {
    /// Of vaults, some of which Azure may not have given the setting for.
    fn of_vaults(mut self, total_vaults: usize) -> Self {
        self.missing_vaults = total_vaults - self.total;
        self
    }

    pub(crate) fn not_read(&self) -> bool {
        self.unread
    }

    pub(crate) fn shown(&self) -> String {
        match (self.total, self.unread) {
            (0, true) => "Not read".to_owned(),
            (0, false) if self.partly => "None found where read".to_owned(),
            (0, false) => "None to check".to_owned(),
            _ => format!("{}/{} ({}%)", self.passed, self.total, self.pct),
        }
    }

    /// As [`Self::shown`], for a line that has a bar as well.
    pub(crate) fn of(&self) -> String {
        let mut shown = match self.total {
            0 => self.shown(),
            _ => format!("{} of {}", self.passed, self.total),
        };
        if self.partly {
            shown.push_str(&format!(
                " · {} incomplete",
                count(self.missing_vaults, "vault")
            ));
        }
        shown
    }

    /// Of secrets, certificates and keys: with every vault read, none to
    /// check is an answer.
    fn of_items(mut self, skipped_vaults: usize, none_read: bool) -> Self {
        self.unread = none_read;
        self.missing_vaults = skipped_vaults;
        self
    }
}

/// Coverage of a count. Zero is conclusive only after a complete read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ReadStatus {
    Empty,
    Complete,
    Partial,
    Unread,
    Capped,
}

impl ReadStatus {
    fn of(total: usize, unread: bool, partial: bool, capped: bool) -> Self {
        if unread {
            Self::Unread
        } else if capped {
            Self::Capped
        } else if partial {
            Self::Partial
        } else if total == 0 {
            Self::Empty
        } else {
            Self::Complete
        }
    }

    fn show(self, value: impl std::fmt::Display) -> String {
        match self {
            Self::Unread => "None read".into(),
            Self::Partial | Self::Capped => format!("≥{value}"),
            _ => value.to_string(),
        }
    }

    fn csv(self, value: usize) -> String {
        match self {
            Self::Unread => String::new(),
            Self::Partial | Self::Capped => format!(">={value}"),
            _ => value.to_string(),
        }
    }
}

const LISTS: [&str; 3] = ["secrets", "certificates", "keys"];

/// A vault's gaps on one line, with a capital to start it.
fn sentence(gaps: &[&str]) -> String {
    crate::text::upper_first(&gaps.join(", "))
}

/// The gaps that every one of `rows` has, for a page to say once. None for
/// one vault.
pub(crate) fn shared_gaps(rows: &[VaultRiskRow]) -> Vec<String> {
    match rows {
        [first, rest @ ..] if !rest.is_empty() => (first.issues.iter())
            .filter(|i| rest.iter().all(|r| r.issues.contains(i)))
            .cloned()
            .collect(),
        _ => Vec::new(),
    }
}

/// One bucket in the expiry horizon vertical SVG bar chart.
#[derive(Debug, Clone, Serialize)]
pub struct HorizonBar {
    pub label: &'static str,
    pub short_label: &'static str,
    pub count: usize,
    pub x: u32,
    pub y: u32,
    pub height: u32,
    pub label_x: u32,
    pub count_y: u32,
    pub css_class: &'static str,
    pub hex: &'static str,
    pub href: String,
}

/// Distribution across environments (dev, test, staging, prod, unlabelled).
#[derive(Debug, Clone, Serialize)]
pub struct EnvDistribution {
    pub label: String,
    pub is_prod: bool,
    pub vaults: usize,
    pub secrets: usize,
    pub certs: usize,
    pub keys: usize,
    pub total_items: usize,
    pub bar_width: u32,
    items_status: ReadStatus,
    /// Vaults that couldn't be read in full.
    #[serde(rename = "vaults_not_read_in_full")]
    pub(crate) unread: usize,
}

impl EnvDistribution {
    pub(crate) fn shown(&self) -> String {
        let kinds: Vec<String> = [
            (self.secrets, "secret"),
            (self.certs, "cert"),
            (self.keys, "key"),
        ]
        .into_iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, what)| crate::text::count(n, what))
        .collect();
        if self.items_status == ReadStatus::Empty {
            return "Empty".into();
        }
        if kinds.is_empty() {
            return self.items_status.show(0);
        }
        kinds
            .into_iter()
            .map(|kind| self.items_status.show(kind))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Per-vault risk & posture summary row for the Home leaderboard & exec report.
#[derive(Debug, Clone, Serialize)]
pub struct VaultRiskRow {
    pub name: String,
    pub env_label: String,
    pub is_prod: bool,
    pub subscription: String,
    pub location: String,
    pub total_items: usize,
    pub expired: usize,
    pub expiring_30: usize,
    pub stale: usize,
    pub no_expiry: usize,
    pub rbac: bool,
    /// `None` when Azure didn't say.
    pub soft_delete: Option<bool>,
    pub purge_protection: bool,
    /// `None` for a setting Keyring doesn't know.
    pub network_restricted: Option<bool>,
    pub private_endpoint: bool,
    pub has_owners: bool,
    /// Enabled items expiring within the warning window, not yet expired.
    pub expiring_warn: usize,
    /// Open Defender for Key Vault alerts on it, or `None` when they
    /// couldn't be read (see `defender_unread`). Never 0 for "not read".
    pub defender_open: Option<usize>,
    /// Why its Defender alerts couldn't be read, when they couldn't.
    pub defender_unread: Option<String>,
    defender_status: ReadStatus,
    pub read_error: Option<String>,
    items_status: ReadStatus,
    missing_lists: Vec<&'static str>,
    pub risk_score: u32,
    pub risk_label: &'static str,
    pub risk_badge: &'static str,
    pub issues_summary: String,
    /// What `issues_summary` joins.
    #[serde(skip)]
    issues: Vec<String>,
}

impl VaultRiskRow {
    /// Its gaps but for `shared`, which the page says once for every row.
    pub(crate) fn gaps_beyond(&self, shared: &[String]) -> String {
        let own: Vec<&str> = (self.issues.iter().map(String::as_str))
            .filter(|i| !shared.iter().any(|s| s == i))
            .collect();
        match (own.is_empty(), self.issues.is_empty()) {
            (false, _) => sentence(&own),
            (true, true) => "No gaps found".to_owned(),
            (true, false) => "Nothing else".to_owned(),
        }
    }

    pub(crate) fn items(&self) -> String {
        self.items_status.show(self.total_items)
    }
}

/// Prioritised executive remediation item.
#[derive(Debug, Clone, Serialize)]
pub struct ActionItem {
    pub priority: &'static str,
    pub badge_class: &'static str,
    pub title: String,
    pub detail: String,
    pub href: &'static str,
}

/// Defender for Key Vault across the vaults in the snapshot.
#[derive(Debug, Clone, Serialize)]
pub struct DefenderSummary {
    /// Open alerts on the snapshot's vaults, by severity.
    pub open: SeverityCounts,
    /// Vaults whose subscription has the plan on, off, or couldn't be told.
    pub vaults_on: usize,
    pub vaults_off: usize,
    pub vaults_unknown: usize,
    /// Why alerts couldn't be read, when they couldn't.
    pub alerts_error: Option<String>,
    /// Vaults whose alerts couldn't be told: the read failed, or their
    /// subscription has no plan row the person can read and no alert came
    /// back. `open` then counts only what was read: at least, not exactly.
    pub vaults_alerts_unread: usize,
    /// Open alerts that aren't on any of the vaults counted: on one that was
    /// deleted since, or that Defender doesn't name.
    pub open_elsewhere: usize,
    /// There are more vaults than were counted, so those may be on one of them.
    pub omitted_vaults: usize,
    alerts_status: ReadStatus,
    /// The alert limit is global, even for a report filtered by environment.
    global_open_at_least: Option<usize>,
    /// More are open than Keyring reads, which isn't the same as not reading.
    pub too_many: bool,
    /// The most urgent open alerts, for Home.
    pub top: Vec<AlertBrief>,
}

impl DefenderSummary {
    /// No alert came back, and there isn't a vault it could be told for:
    /// to give a count, even "at least 0", would say too much.
    pub(crate) fn nothing_read(&self) -> bool {
        self.alerts_status == ReadStatus::Unread
    }

    pub(crate) fn incomplete(&self) -> bool {
        self.vaults_alerts_unread > 0 || self.omitted_vaults > 0
    }

    pub(crate) fn coverage(&self) -> String {
        let mut gaps = Vec::new();
        if self.vaults_alerts_unread > 0 {
            gaps.push(format!(
                "Alerts unavailable for {}",
                count(self.vaults_alerts_unread, "vault")
            ));
        }
        if self.omitted_vaults > 0 {
            gaps.push(format!(
                "{} beyond the limit",
                count(self.omitted_vaults, "vault")
            ));
        }
        gaps.join(" · ")
    }

    /// Where the alerts are that aren't on a vault counted here.
    pub(crate) fn elsewhere(&self) -> &'static str {
        if self.omitted_vaults > 0 {
            "on vaults not counted here"
        } else {
            "on no vault you can see now"
        }
    }

    /// How many alerts are open, for Home, and never more than was read.
    pub(crate) fn headline(&self) -> String {
        let partly = self.vaults_alerts_unread > 0;
        if self.too_many {
            return format!(
                "At least {} alerts are open on everything you can see, more than Keyring reads at once.",
                defender::MAX_ALERTS
            );
        }
        let here = match self.open.total() {
            _ if self.nothing_read() => "Keyring couldn't read Defender's alerts.".to_owned(),
            0 if partly => "No open alerts, where Keyring could read them.".to_owned(),
            0 if self.omitted_vaults > 0 => "No open alerts on the vaults counted here.".to_owned(),
            0 if self.open_elsewhere > 0 => {
                "No open alerts on the vaults you can see now.".to_owned()
            }
            0 => "No open alerts.".to_owned(),
            n => {
                let least = if self.incomplete() { "At least " } else { "" };
                format!("{least}{n} open: {}.", self.open.breakdown())
            }
        };
        match self.open_elsewhere {
            0 => here,
            1 if self.omitted_vaults > 0 => {
                format!("{here} One open alert is on a vault not counted here.")
            }
            1 => format!("{here} One open alert is on no vault you can see now."),
            n => format!("{here} {n} open alerts are {}.", self.elsewhere()),
        }
    }
}

/// One alert, as Home and the report show it. Text is already cleaned.
#[derive(Debug, Clone, Serialize)]
pub struct AlertBrief {
    pub title: String,
    pub severity: &'static str,
    #[serde(skip)]
    pub severity_css: &'static str,
    pub vault: String,
    pub time: String,
    pub portal_url: Option<String>,
}

/// Summary of one discovered environment group (`dev -> test -> prod`).
#[derive(Debug, Clone, Serialize)]
pub struct EnvGroupSummary {
    pub name: String,
    pub vaults: Vec<String>,
    pub total_items: usize,
    pub expired_or_soon: usize,
    items_status: ReadStatus,
    /// Vaults that couldn't be read in full.
    #[serde(rename = "vaults_not_read_in_full")]
    pub(crate) unread: usize,
}

impl EnvGroupSummary {
    pub(crate) fn items(&self) -> String {
        self.items_status.show(self.total_items)
    }

    pub(crate) fn expiring(&self) -> String {
        self.items_status.show(self.expired_or_soon)
    }

    /// The Environments page for this group.
    pub fn url(&self) -> String {
        let enc = crate::auth::return_to::encode;
        format!("/environments?group={}", enc(&self.name))
    }
}

/// Complete organisation-wide snapshot computed purely from Azure metadata.
#[derive(Debug, Clone, Serialize)]
pub struct OrgSnapshot {
    pub total_vaults: usize,
    pub read_vaults: usize,
    pub skipped_vaults: usize,
    pub partial_vaults: usize,
    pub unread_vaults: usize,
    pub omitted_vaults: usize,
    items_status: ReadStatus,
    /// Number of vaults missing each list, including vaults beyond the cap.
    missing_lists: BTreeMap<&'static str, usize>,
    pub capped: bool,
    /// Vaults in scope, the ones past the limit included.
    pub visible_vaults: usize,
    pub subscriptions: usize,
    pub prod_vaults: usize,
    /// Every vault that isn't labelled production.
    pub non_prod_vaults: usize,
    /// Of those, the ones with no environment label at all.
    pub unlabelled_vaults: usize,
    /// Vaults a report of production vaults leaves out for want of a label.
    pub unlabelled_left_out: usize,
    pub env_groups: Vec<EnvGroupSummary>,

    pub total_items: usize,
    pub secrets_count: usize,
    pub certs_count: usize,
    pub keys_count: usize,

    pub active_healthy: usize,
    pub expired: usize,
    pub expiring_30: usize,
    pub expiring_90: usize,
    pub expiring_180: usize,
    pub expiring_later: usize,
    pub no_expiry: usize,
    pub disabled: usize,
    pub stale: usize,
    /// Stale, with no expiry, or both: each credential once.
    pub neglected: usize,
    pub unowned_items: usize,

    pub posture_score: u32,
    pub posture_label: &'static str,
    pub posture_badge: &'static str,
    pub posture_dash: String,

    pub health_donut: Vec<DonutSlice>,
    pub controls: Vec<ControlBar>,
    pub horizon: Vec<HorizonBar>,
    pub env_distribution: Vec<EnvDistribution>,
    pub vault_rows: Vec<VaultRiskRow>,
    pub top_risks: Vec<VaultRiskRow>,
    pub actions: Vec<ActionItem>,
    pub stale_after_days: u32,
    /// `KEYRING_EXPIRY_WARN_DAYS`.
    pub expiry_warn_days: u32,
    /// Enabled items expiring within `expiry_warn_days`, not yet expired.
    pub expiring_warn: usize,
    pub defender: DefenderSummary,
}

/// What there is of secrets, certificates and keys, in one vault or in all.
/// The secrets and keys behind a certificate aren't counted.
#[derive(Default, Clone, Copy)]
struct ItemCounts {
    secrets: usize,
    certs: usize,
    keys: usize,
    unowned: usize,
    disabled: usize,
    // From here on, only the enabled ones.
    stale: usize,
    /// Stale, with no expiry, or both.
    neglected: usize,
    /// Expiring within `KEYRING_EXPIRY_WARN_DAYS`, not yet expired.
    expiring_warn: usize,
    // Each one is in exactly one of these.
    no_expiry: usize,
    expired: usize,
    within_30: usize,
    within_90: usize,
    within_180: usize,
    later: usize,
    /// Of `within_30`.
    within_7: usize,
}

impl ItemCounts {
    fn add(&mut self, item: &Item, t: Thresholds, now: i64) {
        *match item.kind {
            ItemType::Secret => &mut self.secrets,
            ItemType::Certificate => &mut self.certs,
            ItemType::Key => &mut self.keys,
        } += 1;
        self.unowned += usize::from(item.owner().trim().is_empty());
        if !item.enabled {
            self.disabled += 1;
            return;
        }
        let stale = crate::age::is_stale(item.created, t.stale_after_days, now);
        self.stale += usize::from(stale);
        self.neglected += usize::from(stale || item.expires.is_none());
        let within = |days: u32| {
            item.expires
                .is_some_and(|e| e > now && dates::within_days(e, now, days.into()))
        };
        self.expiring_warn += usize::from(within(t.expiry_warn_days));
        self.within_7 += usize::from(within(7));
        *match item.expires {
            None => &mut self.no_expiry,
            Some(e) if e <= now => &mut self.expired,
            Some(_) if within(30) => &mut self.within_30,
            Some(_) if within(90) => &mut self.within_90,
            Some(_) if within(180) => &mut self.within_180,
            Some(_) => &mut self.later,
        } += 1;
    }

    fn total(&self) -> usize {
        self.secrets + self.certs + self.keys
    }

    fn enabled(&self) -> usize {
        self.total() - self.disabled
    }

    /// Enabled, with more than 90 days left.
    fn healthy(&self) -> usize {
        self.within_180 + self.later
    }
}

/// How many vaults have each setting as it should be. Soft delete, the
/// network and Defender are counted only where Azure gave a known setting.
#[derive(Default)]
struct SettingCounts {
    vaults: usize,
    rbac: usize,
    soft_delete: usize,
    soft_delete_known: usize,
    purge_protection: usize,
    network: usize,
    network_known: usize,
    private_endpoint: usize,
    owners: usize,
    defender_on: usize,
    defender_off: usize,
    defender_unknown: usize,
    alerts_unread: usize,
    /// Vaults whose secrets, certificates and keys weren't read in full.
    items_unread: usize,
    omitted: usize,
    alerts_capped: bool,
}

impl SettingCounts {
    fn add(&mut self, row: &VaultRiskRow, plan: &PlanState) {
        self.vaults += 1;
        self.rbac += usize::from(row.rbac);
        self.soft_delete += usize::from(row.soft_delete == Some(true));
        self.soft_delete_known += usize::from(row.soft_delete.is_some());
        self.purge_protection += usize::from(row.purge_protection);
        self.network += usize::from(row.network_restricted == Some(true));
        self.network_known += usize::from(row.network_restricted.is_some());
        self.private_endpoint += usize::from(row.private_endpoint);
        self.owners += usize::from(row.has_owners);
        *match plan {
            PlanState::On => &mut self.defender_on,
            PlanState::Off => &mut self.defender_off,
            PlanState::Unknown(_) => &mut self.defender_unknown,
        } += 1;
        self.alerts_unread += usize::from(row.defender_unread.is_some());
        self.items_unread += usize::from(row.read_error.is_some());
    }
}

/// A whole percentage. 100 means all of them and 0 none, so one left out of
/// many is 99, never rounded away.
fn pct(part: usize, total: usize) -> u32 {
    if part == 0 || total == 0 {
        return 0;
    }
    if part >= total {
        return 100;
    }
    let rounded = (200 * part + total) / (2 * total);
    rounded.clamp(1, 99) as u32
}

fn control_bar(label: &str, shown_as: &str, passed: usize, total: usize) -> ControlBar {
    let p = pct(passed, total);
    // Nothing passing still shows: an empty bar would look the calmest.
    let least = if total == 0 { 0 } else { 6 };
    let bar_width = (((p as f64 / 100.0) * 220.0).round() as u32).max(least);
    let (css_class, hex) = if total == 0 {
        ("bar-muted", "#94a3b8")
    } else if p >= 85 {
        ("bar-ok", "#64748b")
    } else if p >= 55 {
        ("bar-warn", "#b45309")
    } else {
        ("bar-danger", "#c81e32")
    };
    ControlBar {
        label: label.to_owned(),
        shown_as: shown_as.to_owned(),
        passed,
        total,
        pct: p,
        bar_width,
        css_class,
        hex,
        unread: total == 0,
        partly: false,
        missing_vaults: 0,
    }
}

/// A vault's row: its settings, what is in it and how much it is at risk.
fn vault_row(
    v: &Vault,
    env: &EnvLabel,
    n: ItemCounts,
    defender: VaultDefender,
    skipped: Option<&Skipped>,
    alerts_capped: bool,
) -> VaultRiskRow {
    let is_prod = env.is_production();
    let soft_del = v.health.soft_delete;
    let network = v.health.network_restricted();
    let owners_ok = !owner::vault_owners(&v.tags).is_empty();
    let v_alerts = defender.open.clone().unwrap_or_default();
    let defender_unread = defender.open.err();
    let partial = skipped.is_some_and(Skipped::partial);
    let missing_lists = match skipped {
        None => Vec::new(),
        Some(s) if partial => s.missing_lists.clone(),
        Some(_) => LISTS.to_vec(),
    };

    let mut issues = Vec::new();
    let mut risk: u32 = 0;
    if n.expired > 0 {
        risk = risk.saturating_add((n.expired as u32).saturating_mul(5));
        issues.push(format!("{} expired", n.expired));
    }
    if n.within_30 > 0 {
        risk = risk.saturating_add((n.within_30 as u32).saturating_mul(3));
        issues.push(format!("{} within 30 days", n.within_30));
    }
    if !v.purge_protection {
        risk = risk.saturating_add(if is_prod { 6 } else { 3 });
        issues.push("no purge protection".into());
    }
    match network {
        Some(true) => {}
        Some(false) => {
            risk = risk.saturating_add(if is_prod { 5 } else { 2 });
            issues.push("public network open".into());
        }
        None => issues.push("network setting unknown".into()),
    }
    // Named without a weight: a restricted vault with no private endpoint may
    // be what was meant, and so may a secret with no end.
    if !v.health.has_approved_private_endpoint() {
        issues.push("no private endpoint".into());
    }
    match soft_del {
        Some(true) => {}
        Some(false) => {
            risk = risk.saturating_add(if is_prod { 6 } else { 3 });
            issues.push("soft delete off".into());
        }
        None => issues.push("soft delete unknown".into()),
    }
    if !v.rbac {
        risk = risk.saturating_add(3);
        issues.push("access policies instead of Azure RBAC".into());
    }
    if !owners_ok {
        risk = risk.saturating_add(2);
        issues.push("no named owner".into());
    }
    if n.no_expiry > 0 {
        issues.push(format!("{} with no expiry date", n.no_expiry));
    }
    if n.stale > 0 {
        risk = risk.saturating_add(n.stale as u32);
        issues.push(count(n.stale, "old value"));
    }
    if v_alerts.total() > 0 {
        let alert_risk = (v_alerts.high as u32)
            .saturating_mul(6)
            .saturating_add((v_alerts.medium as u32).saturating_mul(3))
            .saturating_add((v_alerts.low + v_alerts.informational) as u32);
        risk = risk.saturating_add(alert_risk);
        issues.push(count(v_alerts.total(), "Defender alert"));
    }
    if alerts_capped {
        issues.push("Defender alerts cut off".into());
    } else if defender_unread.is_some() {
        issues.push("Defender alerts not read".into());
    }
    if defender.plan == PlanState::Off {
        risk = risk.saturating_add(if is_prod { 3 } else { 1 });
        issues.push("Defender for Key Vault off".into());
    }
    if partial {
        issues.push(format!(
            "vault read in part ({} not read)",
            missing_lists.join(", ")
        ));
    } else if skipped.is_some() {
        issues.push("vault not read".into());
    }

    // Something Keyring couldn't read is never shown as a green Low:
    // a higher risk found stays, and otherwise the row says Unknown.
    let unread =
        defender_unread.is_some() || skipped.is_some() || network.is_none() || soft_del.is_none();
    let (risk_label, risk_badge) = if risk >= 12 {
        ("High", "badge-error")
    } else if risk >= 5 {
        ("Medium", "badge-warn")
    } else if unread {
        ("Unknown", "badge-muted")
    } else {
        ("Low", "badge-ok")
    };

    VaultRiskRow {
        name: v.name.clone(),
        env_label: if env.is_empty() {
            "unlabelled".to_owned()
        } else {
            env.name.clone()
        },
        is_prod,
        subscription: if v.subscription_name.is_empty() {
            v.subscription_id.clone()
        } else {
            v.subscription_name.clone()
        },
        location: v.location.clone(),
        total_items: n.total(),
        expired: n.expired,
        expiring_30: n.within_30,
        stale: n.stale,
        no_expiry: n.no_expiry,
        rbac: v.rbac,
        soft_delete: soft_del,
        purge_protection: v.purge_protection,
        network_restricted: network,
        private_endpoint: v.health.has_approved_private_endpoint(),
        has_owners: owners_ok,
        expiring_warn: n.expiring_warn,
        defender_open: defender_unread.is_none().then(|| v_alerts.total()),
        defender_status: ReadStatus::of(
            v_alerts.total(),
            defender_unread.is_some() && !alerts_capped,
            false,
            alerts_capped,
        ),
        defender_unread,
        read_error: skipped.map(|s| s.reason.clone()),
        items_status: ReadStatus::of(n.total(), skipped.is_some() && !partial, partial, false),
        missing_lists,
        risk_score: risk,
        risk_label,
        risk_badge,
        issues_summary: if issues.is_empty() {
            "No gaps found".to_owned()
        } else {
            sentence(&issues.iter().map(String::as_str).collect::<Vec<_>>())
        },
        issues,
    }
}

/// The security controls, each as how much of what it covers passes.
fn controls(
    n: &ItemCounts,
    s: &SettingCounts,
    none_read: bool,
    stale_after_days: u32,
) -> Vec<ControlBar> {
    let mut all = vec![
        control_bar("Azure RBAC enabled", "Azure RBAC", s.rbac, s.vaults),
        // Vaults Azure didn't give a known setting for aren't counted
        // either way, here and for the network and Defender.
        control_bar(
            "Soft delete enabled",
            "Soft delete",
            s.soft_delete,
            s.soft_delete_known,
        )
        .of_vaults(s.vaults),
        control_bar(
            "Purge protection enabled",
            "Purge protection",
            s.purge_protection,
            s.vaults,
        ),
        control_bar(
            "Network lockdown (deny / private)",
            "Closed to the public internet",
            s.network,
            s.network_known,
        )
        .of_vaults(s.vaults),
        control_bar(
            "Approved private endpoint",
            "Private endpoint",
            s.private_endpoint,
            s.vaults,
        ),
        control_bar("Named vault owners", "Named owners", s.owners, s.vaults),
        control_bar(
            "Defender for Key Vault on",
            "Defender for Key Vault",
            s.defender_on,
            s.defender_on + s.defender_off,
        )
        .of_vaults(s.vaults),
        control_bar(
            "Credentials with valid expiry",
            "Expiry date set, and not passed",
            n.enabled() - n.no_expiry - n.expired,
            n.enabled(),
        )
        .of_items(s.items_unread, none_read),
        control_bar(
            &format!("Rotated within {}", days(stale_after_days)),
            &format!("Changed in the last {}", days(stale_after_days)),
            n.enabled() - n.stale,
            n.enabled(),
        )
        .of_items(s.items_unread, none_read),
    ];
    // In a report on no vaults there is nothing that wasn't read.
    for c in &mut all {
        c.unread &= s.vaults > 0;
        c.missing_vaults += s.omitted;
        c.partly = !c.unread && c.missing_vaults > 0;
    }
    all
}

/// The average of the controls that apply, and how it is shown.
struct Posture {
    score: u32,
    label: &'static str,
    badge: &'static str,
    /// The ring's `stroke-dasharray`.
    dash: String,
}

impl Posture {
    fn of(controls: &[ControlBar], vaults: usize) -> Self {
        let scored: Vec<u32> = controls
            .iter()
            .filter(|c| c.total > 0)
            .map(|c| c.pct)
            .collect();
        let score = if scored.is_empty() {
            0
        } else {
            // Rounded as pct() is: 100 only when every control is.
            let sum: usize = scored.iter().map(|&p| p as usize).sum();
            pct(sum, scored.len() * 100)
        };
        let (label, badge) = if vaults == 0 {
            ("No vaults", "badge-muted")
        } else if score >= 80 && controls.iter().any(|c| c.not_read() || c.partly) {
            // As for a vault's risk: what wasn't read is never a green tick.
            ("Strong where read", "badge-muted")
        } else if score >= 80 {
            ("Strong", "badge-ok")
        } else if score >= 55 {
            ("Moderate", "badge-warn")
        } else {
            ("Needs attention", "badge-error")
        };
        let gauge_circ = 2.0 * std::f64::consts::PI * 44.0;
        let gauge_fill = (f64::from(score) / 100.0) * gauge_circ;
        let dash = format!("{gauge_fill:.2} {:.2}", (gauge_circ - gauge_fill).max(0.0));
        Self {
            score,
            label,
            badge,
            dash,
        }
    }
}

/// The credential health ring (radius 48, so 301.59 round).
fn health_donut(n: &ItemCounts) -> Vec<DonutSlice> {
    let total = n.total();
    let donut_raw: [(&str, usize, &'static str, &'static str); 5] = [
        ("Over 90 days left", n.healthy(), "chart-ok", "#117a49"),
        ("31 to 90 days left", n.within_90, "chart-warn", "#d97706"),
        (
            "Expired or within 30 days",
            n.expired + n.within_30,
            "chart-danger",
            "#c81e32",
        ),
        ("No expiry set", n.no_expiry, "chart-accent", "#0e5ae5"),
        ("Disabled", n.disabled, "chart-muted", "#94a3b8"),
    ];
    let donut_circ = 2.0 * std::f64::consts::PI * 48.0;
    let mut offset = 0.0_f64;
    let mut slices = Vec::new();
    for (label, count, css_class, hex) in donut_raw {
        let p = pct(count, total);
        let seg = if total == 0 {
            0.0
        } else {
            (count as f64 / total as f64) * donut_circ
        };
        let gap = (donut_circ - seg).max(0.0);
        slices.push(DonutSlice {
            label: label.to_owned(),
            count,
            pct: p,
            dash_array: format!("{seg:.2} {gap:.2}"),
            dash_offset: format!("{:.2}", -offset),
            css_class,
            hex,
        });
        offset += seg;
    }
    slices
}

/// The Expiry page's groups as upright bars, in a viewBox of 0 0 420 176.
fn horizon(n: &ItemCounts) -> Vec<HorizonBar> {
    const FULL: f64 = 112.0;
    const BASELINE: u32 = 144;
    let bars = Group::ALL.map(|g| match g {
        Group::Expired => (g, "Expired", n.expired),
        Group::Within7 => (g, "0-7d", n.within_7),
        Group::Within30 => (g, "8-30d", n.within_30 - n.within_7),
        Group::Within90 => (g, "31-90d", n.within_90),
        Group::Later => (g, "90d+", n.healthy()),
        Group::NoExpiry => (g, "None", n.no_expiry),
    });
    let most = bars.iter().map(|b| b.2).max().unwrap_or(1).max(1);
    (0u32..)
        .zip(bars)
        .map(|(i, (group, short_label, count))| {
            // Nothing is a line, and a little is never drawn as nothing.
            let height = match count {
                0 => 3,
                _ => (count as f64 / most as f64 * FULL).round().max(8.0) as u32,
            };
            let (css_class, hex) = match group.css() {
                "badge-error" => ("bar-danger", "#c81e32"),
                "badge-warn" => ("bar-warn", "#d97706"),
                _ => ("bar-muted", "#64748b"),
            };
            let (x, y) = (18 + i * 66, BASELINE.saturating_sub(height));
            HorizonBar {
                label: group.label(),
                short_label,
                count,
                x,
                y,
                height,
                label_x: x + 21,
                count_y: y.saturating_sub(6),
                css_class,
                hex,
                href: format!("/expiry?group={}", group.slug()),
            }
        })
        .collect()
}

/// By rank, name in lower case and whether it is production.
type EnvCounts = BTreeMap<(u8, String, bool), EnvCount>;

/// What an environment has. Its name is as the first vault has it.
#[derive(Default)]
struct EnvCount {
    label: String,
    vaults: usize,
    items: ItemCounts,
    /// How many vaults weren't read in full.
    unread: usize,
    partial: usize,
}

fn env_distribution(envs: EnvCounts, capped: bool) -> Vec<EnvDistribution> {
    let most = envs.values().map(|e| e.items.total()).max();
    let most = most.unwrap_or(1).max(1);
    envs.into_iter()
        .map(|((_, _, is_prod), e)| {
            let total = e.items.total();
            EnvDistribution {
                label: e.label,
                is_prod,
                vaults: e.vaults,
                secrets: e.items.secrets,
                certs: e.items.certs,
                keys: e.items.keys,
                total_items: total,
                bar_width: if total == 0 {
                    4
                } else {
                    ((total as f64 / most as f64) * 200.0).round().max(8.0) as u32
                },
                unread: e.unread,
                items_status: ReadStatus::of(
                    total,
                    e.unread - e.partial == e.vaults,
                    e.unread > 0,
                    capped,
                ),
            }
        })
        .collect()
}

/// The workloads whose vaults share a name but for the environment.
fn env_groups(
    vaults: &[Vault],
    by_vault: &BTreeMap<&str, ItemCounts>,
    unread: &BTreeMap<&str, &Skipped>,
    capped: bool,
) -> Vec<EnvGroupSummary> {
    environments::discover_groups(vaults)
        .into_iter()
        .map(|g| {
            let names: Vec<String> = g.vaults.into_iter().map(|ev| ev.vault.name).collect();
            let of = |f: fn(&ItemCounts) -> usize| {
                let each = names.iter().filter_map(|v| by_vault.get(v.as_str()));
                each.map(f).sum()
            };
            let total_items = of(ItemCounts::total);
            let mut missing = names.iter().filter_map(|v| unread.get(v.as_str()));
            let gaps = missing.clone().count();
            let none_read = gaps == names.len() && missing.all(|s| !s.partial());
            EnvGroupSummary {
                name: g.name,
                total_items,
                items_status: ReadStatus::of(total_items, none_read, gaps > 0, capped),
                expired_or_soon: of(|n| n.expired + n.within_30),
                unread: gaps,
                vaults: names,
            }
        })
        .collect()
}

/// Defender for Key Vault, only for the vaults in this snapshot.
fn defender_summary(d: &Defender, vaults: &[Vault], s: &SettingCounts) -> DefenderSummary {
    let ours: BTreeSet<String> = vaults.iter().map(|v| v.name.to_ascii_lowercase()).collect();
    let mine: Vec<defender::Alert> = d
        .alerts
        .iter()
        .flatten()
        .filter(|a| a.vault.as_ref().is_some_and(|v| ours.contains(v)))
        .cloned()
        .collect();
    let open_elsewhere = (d.alerts.iter().flatten())
        .filter(|a| a.status.is_open())
        .filter(|a| a.vault.as_ref().is_none_or(|v| !ours.contains(v)))
        .count();
    let mut open = SeverityCounts::default();
    for a in mine.iter().filter(|a| a.status.is_open()) {
        open.add(a.severity);
    }
    let top = defender::most_urgent(&mine, 5)
        .into_iter()
        .map(|a| AlertBrief {
            title: a.title,
            severity: a.severity.label(),
            severity_css: a.severity.css(),
            vault: a.vault.unwrap_or_default(),
            time: a.time.short,
            portal_url: a.portal_url,
        })
        .collect();
    let too_many = s.alerts_capped;
    DefenderSummary {
        open,
        vaults_on: s.defender_on,
        vaults_off: s.defender_off,
        vaults_unknown: s.defender_unknown,
        alerts_error: d.alerts.as_ref().err().cloned(),
        too_many,
        omitted_vaults: s.omitted,
        alerts_status: ReadStatus::of(
            open.total(),
            !too_many && (d.alerts.is_err() || (s.vaults > 0 && s.alerts_unread == s.vaults)),
            s.alerts_unread > 0,
            too_many || s.omitted > 0,
        ),
        global_open_at_least: too_many.then_some(defender::MAX_ALERTS),
        vaults_alerts_unread: s.alerts_unread,
        open_elsewhere,
        top,
    }
}

/// What to do about it all, the most pressing first.
fn actions(
    n: &ItemCounts,
    s: &SettingCounts,
    open: SeverityCounts,
    t: Thresholds,
) -> Vec<ActionItem> {
    let (warn, stale) = (days(t.expiry_warn_days), days(t.stale_after_days));
    // As the figures above them say.
    let some = |partly: bool, n: usize, noun: &str| {
        let least = if partly || s.omitted > 0 {
            "at least "
        } else {
            ""
        };
        format!("{least}{}", count(n, noun))
    };
    let items = |n: usize, noun: &str| some(s.items_unread > 0, n, noun);
    let mut actions = Vec::new();
    if s.alerts_capped || open.high + open.medium > 0 {
        let which = if s.alerts_capped {
            let noun = "open Defender for Key Vault alert";
            some(true, defender::MAX_ALERTS, noun) + " on everything you can see"
        } else {
            let noun = "open high or medium Defender for Key Vault alert";
            some(s.alerts_unread > 0, open.high + open.medium, noun)
        };
        actions.push(ActionItem {
            priority: "Critical",
            badge_class: "badge-error",
            title: format!("Investigate {which}"),
            detail: "Defender saw unusual use, such as secrets read in bulk or from a suspicious address. Find out who it was, and replace what they read.".to_owned(),
            href: "/defender",
        });
    }
    if n.expired > 0 {
        actions.push(ActionItem {
            priority: "Critical",
            badge_class: "badge-error",
            title: format!("Replace or disable {}", items(n.expired, "expired credential")),
            detail: "An app that still uses one has stopped working, or will. One that nothing uses can go.".to_owned(),
            href: "/expiry?group=expired",
        });
    }
    if n.expiring_warn > 0 {
        actions.push(ActionItem {
            priority: "High",
            badge_class: "badge-error",
            title: format!(
                "Renew {} expiring within {warn}",
                items(n.expiring_warn, "credential")
            ),
            detail: "Tell each one's owner, and replace the value before its date.".to_owned(),
            // The dashboard's groups are fixed bands (7, 30, 90 days), so no one
            // group holds "within N days": link to all of it, soonest first.
            href: "/expiry",
        });
    }
    let no_soft_delete = s.soft_delete_known - s.soft_delete;
    if no_soft_delete > 0 {
        actions.push(ActionItem {
            priority: "High",
            badge_class: "badge-error",
            title: format!(
                "Turn on soft delete for {}",
                some(s.soft_delete_known < s.vaults, no_soft_delete, "vault")
            ),
            detail: "Without it, a deleted secret, certificate or key is gone at once. Purge protection needs it too.".to_owned(),
            href: "/vault-health",
        });
    }
    let no_purge = s.vaults - s.purge_protection;
    if no_purge > 0 {
        actions.push(ActionItem {
            priority: "High",
            badge_class: "badge-error",
            title: format!("Turn on purge protection for {}", some(false, no_purge, "vault")),
            detail: "Without it, anyone allowed to purge can destroy a deleted secret for good before its retention period ends.".to_owned(),
            href: "/vault-health",
        });
    }
    if s.defender_off > 0 {
        actions.push(ActionItem {
            priority: "High",
            badge_class: "badge-error",
            title: format!(
                "Turn on Defender for Key Vault for {}",
                some(s.defender_unknown > 0, s.defender_off, "vault")
            ),
            detail: "Without it, nothing raises an alert when a vault is used in an unusual way."
                .to_owned(),
            href: "/defender",
        });
    }
    let open_net = s.network_known - s.network;
    if open_net > 0 {
        actions.push(ActionItem {
            priority: "Medium",
            badge_class: "badge-warn",
            title: format!(
                "Close {} to the public internet",
                some(s.network_known < s.vaults, open_net, "vault")
            ),
            detail: "Turn public access off, or set the firewall to deny by default, and reach the vault by a private endpoint.".to_owned(),
            href: "/vault-health",
        });
    }
    let unowned_vaults = s.vaults - s.owners;
    if unowned_vaults > 0 {
        actions.push(ActionItem {
            priority: "Medium",
            badge_class: "badge-warn",
            title: format!("Name an owner for {}", some(false, unowned_vaults, "vault")),
            detail: "Set the vault's keyring-owners tag to their addresses. They are who gets asked for access, and told of deletes.".to_owned(),
            href: "/vault-health",
        });
    }
    if n.stale > 0 {
        actions.push(ActionItem {
            priority: "Medium",
            badge_class: "badge-warn",
            title: format!("Replace {} not changed in over {stale}", items(n.stale, "credential")),
            detail: "The longer a value lives, the more places hold a copy. Move apps to managed identities where you can.".to_owned(),
            href: "/expiry/age",
        });
    }
    if n.no_expiry > 0 {
        actions.push(ActionItem {
            priority: "Standard",
            badge_class: "badge-muted",
            title: format!("Set an expiry date on {}", items(n.no_expiry, "credential")),
            detail: "Without one, nothing reminds anybody to replace it.".to_owned(),
            href: "/expiry?group=none",
        });
    }
    actions
}

impl OrgSnapshot {
    /// No credential list answered, even with an empty list.
    pub(crate) fn items_unread(&self) -> bool {
        self.items_status == ReadStatus::Unread
    }

    /// Goes before every count of secrets, certificates and keys, as some may
    /// be missing.
    pub(crate) fn least(&self) -> &'static str {
        if self.skipped_vaults > 0 || self.capped {
            "\u{2265}"
        } else {
            ""
        }
    }

    /// A headline count of secrets, certificates or keys: at least `n` when
    /// a vault couldn't be read in full, and no number when none could.
    pub(crate) fn tally(&self, n: impl std::borrow::Borrow<usize>) -> String {
        let n = *n.borrow();
        if self.items_unread() {
            "Not read".to_owned()
        } else {
            format!("{}{n}", self.least())
        }
    }

    /// Keep complete lists exact, even if another list failed in every vault.
    fn kinds(&self, csv: bool) -> [String; 3] {
        let counts = [self.secrets_count, self.certs_count, self.keys_count];
        let nouns = ["secret", if csv { "cert" } else { "certificate" }, "key"];
        std::array::from_fn(|i| {
            let missing = self.missing_lists[LISTS[i]];
            if missing > 0 && missing == self.visible_vaults {
                return format!("{} not read", LISTS[i]);
            }
            let value = count(counts[i], nouns[i]);
            match (missing, csv) {
                (0, _) => value,
                (_, true) => format!(">={value}"),
                _ => format!("≥{value}"),
            }
        })
    }

    pub(crate) fn home_counts(&self) -> String {
        crate::text::and(&self.kinds(false))
    }

    pub(crate) fn report_counts(&self) -> String {
        self.kinds(false).join(", ")
    }

    pub(crate) fn coverage(&self) -> String {
        let mut parts = Vec::new();
        if self.partial_vaults > 0 {
            parts.push(format!(
                "{} partly read",
                count(self.partial_vaults, "vault")
            ));
        }
        if self.unread_vaults > 0 {
            parts.push(format!("{} unread", count(self.unread_vaults, "vault")));
        }
        if self.omitted_vaults > 0 {
            parts.push(format!(
                "{} beyond the limit",
                count(self.omitted_vaults, "vault")
            ));
        }
        parts.join(" · ")
    }

    pub(crate) fn build(
        vaults: &[Vault],
        items: &[Item],
        skipped: &[Skipped],
        visible_vaults: usize,
        thresholds: Thresholds,
        defender: &Defender,
        now: i64,
    ) -> Self {
        // Why each vault that couldn't be read in full couldn't.
        let unread: BTreeMap<&str, &Skipped> =
            skipped.iter().map(|s| (s.vault.as_str(), s)).collect();

        let mut n = ItemCounts::default();
        let mut by_vault: BTreeMap<&str, ItemCounts> = BTreeMap::new();
        for item in items.iter().filter(|i| !i.managed) {
            n.add(item, thresholds, now);
            by_vault
                .entry(item.vault.as_str())
                .or_default()
                .add(item, thresholds, now);
        }

        let total_vaults = vaults.len();
        let omitted_vaults = visible_vaults.saturating_sub(total_vaults);
        let capped = omitted_vaults > 0;
        let mut settings = SettingCounts {
            omitted: omitted_vaults,
            alerts_capped: defender.too_many(),
            ..Default::default()
        };
        let mut missing_lists = BTreeMap::from(LISTS.map(|list| (list, omitted_vaults)));
        let mut envs = EnvCounts::new();
        let mut partial_vaults = 0;
        let mut prod_vaults = 0;
        let mut unlabelled_vaults = 0;
        let mut vault_rows = Vec::with_capacity(vaults.len());
        for v in vaults {
            let env = EnvLabel::of(v);
            let skipped = unread.get(v.name.as_str()).copied();
            let in_it = by_vault.get(v.name.as_str()).copied().unwrap_or_default();
            let guard = defender.for_vault(&v.name, &v.subscription_id);
            let plan = guard.plan.clone();
            let row = vault_row(v, &env, in_it, guard, skipped, settings.alerts_capped);
            for &list in &row.missing_lists {
                *missing_lists.entry(list).or_default() += 1;
            }
            settings.add(&row, &plan);
            let partial = usize::from(row.items_status == ReadStatus::Partial);
            partial_vaults += partial;
            prod_vaults += usize::from(row.is_prod);
            unlabelled_vaults += usize::from(env.is_empty());
            let here = envs
                .entry((env.rank(), row.env_label.to_lowercase(), row.is_prod))
                .or_default();
            if here.vaults == 0 {
                here.label.clone_from(&row.env_label);
            }
            here.vaults += 1;
            here.items.secrets += in_it.secrets;
            here.items.certs += in_it.certs;
            here.items.keys += in_it.keys;
            here.unread += usize::from(skipped.is_some());
            here.partial += partial;
            vault_rows.push(row);
        }
        // Highest risk first, then production, then by name.
        vault_rows.sort_by(|a, b| {
            b.risk_score
                .cmp(&a.risk_score)
                .then_with(|| b.is_prod.cmp(&a.is_prod))
                .then_with(|| a.name.cmp(&b.name))
        });

        let skipped_vaults = settings.items_unread;
        let unread_vaults = skipped_vaults - partial_vaults;
        let none_read = total_vaults > 0 && unread_vaults == total_vaults;
        let controls = controls(&n, &settings, none_read, thresholds.stale_after_days);
        let posture = Posture::of(&controls, total_vaults);
        let defender = defender_summary(defender, vaults, &settings);
        let subscriptions: BTreeSet<&str> =
            vaults.iter().map(|v| v.subscription_id.as_str()).collect();

        Self {
            total_vaults,
            read_vaults: total_vaults - skipped_vaults,
            skipped_vaults,
            partial_vaults,
            unread_vaults,
            omitted_vaults,
            items_status: ReadStatus::of(n.total(), none_read, skipped_vaults > 0, capped),
            missing_lists,
            capped,
            visible_vaults,
            subscriptions: subscriptions.len(),
            prod_vaults,
            non_prod_vaults: total_vaults - prod_vaults,
            unlabelled_vaults,
            unlabelled_left_out: 0,
            env_groups: env_groups(vaults, &by_vault, &unread, capped),
            total_items: n.total(),
            secrets_count: n.secrets,
            certs_count: n.certs,
            keys_count: n.keys,
            active_healthy: n.healthy(),
            expired: n.expired,
            expiring_30: n.within_30,
            expiring_90: n.within_90,
            expiring_180: n.within_180,
            expiring_later: n.later,
            no_expiry: n.no_expiry,
            disabled: n.disabled,
            stale: n.stale,
            neglected: n.neglected,
            unowned_items: n.unowned,
            posture_score: posture.score,
            posture_label: posture.label,
            posture_badge: posture.badge,
            posture_dash: posture.dash,
            health_donut: health_donut(&n),
            controls,
            horizon: horizon(&n),
            env_distribution: env_distribution(envs, capped),
            top_risks: vault_rows.iter().take(6).cloned().collect(),
            vault_rows,
            actions: actions(&n, &settings, defender.open, thresholds),
            stale_after_days: thresholds.stale_after_days,
            expiry_warn_days: thresholds.expiry_warn_days,
            expiring_warn: n.expiring_warn,
            defender,
        }
    }

    /// "2 prod, 3 non-prod, 1 not labelled".
    pub(crate) fn vault_mix(&self) -> String {
        let labelled = self.non_prod_vaults - self.unlabelled_vaults;
        let mut s = format!("{} prod, {labelled} non-prod", self.prod_vaults);
        if self.unlabelled_vaults > 0 {
            s.push_str(&format!(", {} not labelled", self.unlabelled_vaults));
        }
        s
    }

    /// What a missing environment label does to this report. `None` when no
    /// vault lacks one.
    pub(crate) fn label_note(&self) -> Option<String> {
        const TAG: &str = "Give each vault an env tag, such as env=prod, to place it.";
        let has = |n: usize| {
            let (has, it) = if n == 1 {
                ("has", "it")
            } else {
                ("have", "they")
            };
            (
                format!("{} {has} no environment label", count(n, "vault")),
                it,
            )
        };
        if self.unlabelled_left_out > 0 {
            let (lead, it) = has(self.unlabelled_left_out);
            let isnt = if it == "it" {
                "it isn't"
            } else {
                "they aren't"
            };
            return Some(format!(
                "{lead}, so {isnt} in this report of production vaults. {TAG}"
            ));
        }
        (self.unlabelled_vaults > 0).then(|| {
            let (lead, it) = has(self.unlabelled_vaults);
            let is = if it == "it" { "it is" } else { "they are" };
            format!("{lead}, so {is} weighed as non-production here. {TAG}")
        })
    }

    /// What the posture score was worked out from: a control that couldn't be
    /// read isn't in it, which can only make it look better.
    pub(crate) fn score_basis(&self) -> String {
        let all = self.controls.len();
        let not_read = self.controls.iter().filter(|c| c.not_read()).count();
        let partly = self.controls.iter().filter(|c| c.partly).count();
        if not_read + partly == 0 {
            return format!("Across {all} security controls");
        }
        let mut s = format!("From {} of {all} security controls", all - not_read);
        if not_read > 0 {
            s.push_str(&format!(", {not_read} not read"));
        }
        if partly > 0 {
            s.push_str(&format!(", {partly} read for some vaults only"));
        }
        if self.capped {
            s.push_str(&format!(
                ", {} beyond the limit",
                count(self.omitted_vaults, "vault")
            ));
        }
        s
    }

    pub fn has_vaults(&self) -> bool {
        self.total_vaults > 0
    }
}

/// Format an RFC-3339 / UTC executive timestamp string (e.g. `21 Nov 2026, 18:45 UTC`).
pub fn format_generated_utc(now: i64) -> String {
    dates::format_datetime(now)
}

/// Default reporting period label (e.g. `Nov 2026`).
pub fn default_period(now: i64) -> String {
    let full = dates::format_date(now); // e.g. "21 Nov 2026"
    let parts: Vec<&str> = full.split_whitespace().collect();
    if parts.len() >= 3 {
        format!("{} {}", parts[1], parts[2])
    } else {
        full
    }
}

/// Export a formula-guarded CSV executive summary & per-vault posture matrix.
pub fn to_csv(snap: &OrgSnapshot, opts: &ReportOptions, generated_utc: &str) -> String {
    let mut w = crate::expiry::CsvWriter::with_header("", 2048 + snap.vault_rows.len() * 192);

    w.row(&[
        "Section",
        "Entity",
        "Environment",
        "Subscription",
        "MetricOrRisk",
        "ValueOrItems",
        "Expired",
        "Expiring30d",
        "Stale",
        "NoExpiry",
        "RBAC",
        "SoftDelete",
        "PurgeProtection",
        "NetworkRestricted",
        "PrivateEndpoint",
        "NamedOwners",
        "Detail",
    ]);

    let generated = format!("Generated {generated_utc}");
    w.row(&[
        "Report",
        opts.display_client(),
        opts.scope.label(),
        &opts.period,
        &opts.report_title,
        opts.display_issuer(),
        "",
        "",
        "",
        "",
        "",
        "",
        "",
        "",
        "",
        "",
        &generated,
    ]);

    let score_str = format!("{}%", snap.posture_score);
    let found = |n| snap.items_status.csv(n);
    let total_i = found(snap.total_items);
    let exp_s = found(snap.expired);
    let exp30_s = found(snap.expiring_30);
    let stale_s = found(snap.stale);
    let noexp_s = found(snap.no_expiry);
    let subs_s = count(snap.subscriptions, "subscription");
    let posture_s = format!("{} ({score_str})", snap.posture_label);
    let mut summary_detail = format!(
        "{} ({} read in full",
        count(snap.visible_vaults, "vault"),
        snap.read_vaults
    );
    if snap.skipped_vaults > 0 || snap.capped {
        summary_detail.push_str(&format!(", {}", snap.coverage()));
    }
    summary_detail.push_str("); ");
    if snap.capped {
        summary_detail.push_str("CUT OFF · ");
    }
    if snap.items_unread() {
        summary_detail.push_str("secrets, certs and keys NOT READ");
    } else {
        if snap.skipped_vaults > 0 {
            summary_detail.push_str("PARTLY READ · ");
        }
        summary_detail.push_str(&snap.kinds(true).join(", "));
    }
    summary_detail.push_str(&format!(
        ". Posture score: {}",
        snap.score_basis().to_lowercase()
    ));
    if let Some(note) = snap.label_note() {
        summary_detail.push_str(&format!(". {note}"));
    }
    w.row(&[
        "Summary",
        "Organisation Estate",
        opts.scope.label(),
        &subs_s,
        &posture_s,
        &total_i,
        &exp_s,
        &exp30_s,
        &stale_s,
        &noexp_s,
        "",
        "",
        "",
        "",
        "",
        "",
        &summary_detail,
    ]);

    let d = &snap.defender;
    let (open_s, mut defender_detail) = if d.too_many {
        let bound = if opts.scope == ReportScope::All {
            format!(">={}", defender::MAX_ALERTS)
        } else {
            String::new()
        };
        (
            bound,
            format!(
                "CUT OFF · at least {} open alerts across all visible subscriptions. Per-vault counts unavailable",
                defender::MAX_ALERTS
            ),
        )
    } else if d.nothing_read() {
        (
            String::new(),
            format!(
                "NOT READ: {}",
                d.alerts_error
                    .as_deref()
                    .unwrap_or("Defender plan unavailable")
            ),
        )
    } else {
        let label = match d.alerts_status {
            ReadStatus::Capped => "CUT OFF · ",
            ReadStatus::Partial => "PARTLY READ · ",
            _ => "",
        };
        let breakdown = if d.open.total() > 0 {
            d.open.breakdown()
        } else {
            "none".to_owned()
        };
        (
            d.alerts_status.csv(d.open.total()),
            format!("{label}Open alerts where read: {breakdown}"),
        )
    };
    if d.incomplete() {
        defender_detail.push_str(&format!(". {}", d.coverage()));
    }
    defender_detail.push_str(&format!(
        ". Plan on for {}, off for {}, unknown for {}",
        count(d.vaults_on, "vault"),
        d.vaults_off,
        d.vaults_unknown
    ));
    if d.open_elsewhere > 0 {
        let where_else = if snap.capped {
            d.elsewhere()
        } else {
            "on no vault that can be seen now"
        };
        defender_detail.push_str(&format!(". {} more open {where_else}", d.open_elsewhere));
    }
    w.row(&[
        "Defender",
        "Defender for Key Vault",
        opts.scope.label(),
        "",
        "OpenAlerts",
        &open_s,
        "",
        "",
        "",
        "",
        "",
        "",
        "",
        "",
        "",
        "",
        &defender_detail,
    ]);

    for c in &snap.controls {
        let passed = c.shown();
        let detail = if c.missing_vaults > 0 {
            let status = if c.unread {
                "NOT READ"
            } else if snap.capped {
                "CUT OFF"
            } else {
                "PARTLY READ"
            };
            format!("{status} · {} incomplete", count(c.missing_vaults, "vault"))
        } else {
            String::new()
        };
        w.row(&[
            "Control", &c.label, "", "", "PassRate", &passed, "", "", "", "", "", "", "", "", "",
            "", &detail,
        ]);
    }

    if snap.capped {
        let mut row = [""; 17];
        let (n, all) = (snap.total_vaults, snap.visible_vaults);
        let why = format!("CUT OFF: only the first {n} of {all} vaults by name are in this report");
        (row[0], row[16]) = ("Vault", &why);
        w.row(&row);
    }

    let yn = |b: bool| if b { "Pass" } else { "Warn" };
    let known = |b: Option<bool>| b.map_or("Unknown", yn);
    for v in &snap.vault_rows {
        let found = |n| v.items_status.csv(n);
        let ti = found(v.total_items);
        let ex = found(v.expired);
        let e30 = found(v.expiring_30);
        let st = found(v.stale);
        let ne = found(v.no_expiry);
        let mut detail = match &v.read_error {
            Some(err) => {
                let label = if v.items_status == ReadStatus::Partial {
                    "PARTLY READ"
                } else {
                    "NOT READ"
                };
                format!("{label}: {err}; {}", v.issues_summary)
            }
            None => v.issues_summary.clone(),
        };
        if let Some(why) = &v.defender_unread {
            let status = if d.too_many { "CUT OFF" } else { "NOT READ" };
            detail.push_str(&format!("; Defender alerts {status}: {why}"));
        }
        w.row(&[
            "Vault",
            &v.name,
            &v.env_label,
            &v.subscription,
            v.risk_label,
            &ti,
            &ex,
            &e30,
            &st,
            &ne,
            yn(v.rbac),
            known(v.soft_delete),
            yn(v.purge_protection),
            known(v.network_restricted),
            yn(v.private_endpoint),
            yn(v.has_owners),
            &detail,
        ]);
    }

    w.into_string()
}

#[derive(Serialize)]
struct JsonReport<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    protective_marking: Option<&'static str>,
    schema_version: u32,
    generated_at_utc: &'a str,
    branding: &'a ReportOptions,
    snapshot: &'a OrgSnapshot,
}

/// Export a structured JSON snapshot for continuous BI, Power BI or portal automation.
pub fn to_json(snap: &OrgSnapshot, opts: &ReportOptions, generated_utc: &str) -> String {
    serde_json::to_string_pretty(&JsonReport {
        protective_marking: crate::marking::label(),
        schema_version: 1,
        generated_at_utc: generated_utc,
        branding: opts,
        snapshot: snap,
    })
    .unwrap_or_else(|_| "{}".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400;
    use crate::azure::vaults::HealthProps;

    fn make_vault(name: &str, env: &str, purge: bool, net_deny: bool, owned: bool) -> Vault {
        let mut tags = BTreeMap::new();
        tags.insert("app".into(), "payments".into());
        tags.insert("env".into(), env.into());
        if owned {
            tags.insert("keyring-owners".into(), "ops@example.com".into());
        }
        Vault {
            id: format!(
                "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/{name}"
            ),
            name: name.into(),
            resource_group: "rg".into(),
            subscription_id: "sub-1".into(),
            subscription_name: "Core Prod".into(),
            location: "australiaeast".into(),
            tags,
            rbac: true,
            purge_protection: purge,
            health: HealthProps {
                soft_delete: Some(true),
                public_access: Some(if net_deny { "Disabled" } else { "Enabled" }.into()),
                default_action: Some(if net_deny { "Deny" } else { "Allow" }.into()),
                private_endpoints: if net_deny {
                    vec!["Approved".into()]
                } else {
                    vec![]
                },
            },
        }
    }

    fn make_item(vault: &str, name: &str, kind: ItemType, exp: Option<i64>, created: i64) -> Item {
        Item {
            vault: vault.into(),
            kind,
            name: name.into(),
            enabled: true,
            expires: exp,
            not_before: None,
            created: Some(created),
            content_type: String::new(),
            managed: false,
            tags: vec![("owner".into(), "team@example.com".into())],
        }
    }

    /// What Azure doesn't say, or says in words Keyring doesn't know, is
    /// neither a pass nor a warning, as on vault health.
    #[test]
    fn unknown_settings_are_not_counted_either_way() {
        let mut odd = make_vault("kv-odd", "prod", true, true, true);
        odd.health.soft_delete = None;
        odd.health.public_access = Some("SomethingNew".into());
        odd.health.default_action = None;
        let fine = make_vault("kv-fine", "prod", true, true, true);
        let snap = OrgSnapshot::build(
            &[odd, fine],
            &[],
            &[],
            2,
            Thresholds::default(),
            &Defender::not_read("Not read"),
            1_760_000_000,
        );
        for label in ["Soft delete", "Closed to the public internet"] {
            let c = snap.controls.iter().find(|c| c.shown_as == label).unwrap();
            assert_eq!((c.passed, c.total), (1, 1), "{label}");
        }
        let row = snap.vault_rows.iter().find(|r| r.name == "kv-odd").unwrap();
        assert_eq!((row.soft_delete, row.network_restricted), (None, None));
        assert_eq!(row.risk_score, 0, "{}", row.issues_summary);
        assert_eq!(row.risk_label, "Unknown");
        assert!(row.issues_summary.contains("Network setting unknown"));
        assert!(!row.issues_summary.contains("Public network open"));
        assert!(!snap.actions.iter().any(|a| a.title.contains("etwork")));
        let opts = plain_options();
        let csv = to_csv(&snap, &opts, "now");
        let line = csv
            .lines()
            .find(|l| l.starts_with("Vault,kv-odd,"))
            .unwrap();
        assert_eq!(line.matches("Unknown").count(), 3, "{line}");
    }

    /// The settings of a report that nobody has set up, before they are
    /// cleaned.
    fn asked() -> ReportOptions {
        ReportOptions {
            client_name: String::new(),
            report_title: String::new(),
            prepared_by: String::new(),
            period: String::new(),
            this_month: false,
            theme: ReportTheme::Cobalt,
            scope: ReportScope::All,
            white_label: false,
            include_charts: true,
            include_vaults: true,
            include_environments: true,
            include_actions: true,
        }
    }

    fn plain_options() -> ReportOptions {
        asked().cleaned("Q4")
    }

    /// Defender on, with nothing open and nothing left unread.
    fn all_read() -> Defender {
        Defender::from_rows(Ok(vec![("sub-1".into(), "Standard".into())]), Ok(vec![]))
    }

    fn snapshot(vaults: &[Vault], items: &[Item], skipped: &[&str], d: &Defender) -> OrgSnapshot {
        let skipped: Vec<Skipped> = skipped
            .iter()
            .map(|v| Skipped {
                vault: (*v).into(),
                reason: "No role".into(),
                missing_lists: vec![],
            })
            .collect();
        let t = Thresholds::default();
        OrgSnapshot::build(vaults, items, &skipped, vaults.len(), t, d, 1_760_000_000)
    }

    /// 100% is every one of them. One credential in hundreds with no expiry
    /// must not round to that, in its own control or in the score.
    #[test]
    fn a_percentage_never_rounds_away_the_last_few() {
        let cases = [
            (0, 0, 0),
            (0, 400, 0),
            (1, 400, 1),
            (1, 3, 33),
            (2, 3, 67),
            // Halves go up: 57.5 exactly.
            (23, 40, 58),
            (460, 800, 58),
            (399, 400, 99),
            (400, 400, 100),
        ];
        for (part, total, p) in cases {
            assert_eq!(pct(part, total), p, "{part} of {total}");
        }
        let now = 1_760_000_000;
        let items: Vec<Item> = (0..400)
            .map(|i| {
                let ends = (i > 0).then_some(now + 200 * DAY);
                make_item("kv-a", &format!("s{i}"), ItemType::Secret, ends, now)
            })
            .collect();
        let vault = make_vault("kv-a", "prod", true, true, true);
        let snap = snapshot(&[vault], &items, &[], &all_read());
        let expiry = snap.controls.iter().find(|c| c.total == 400).unwrap();
        assert_eq!((expiry.passed, expiry.pct), (399, 99), "{}", expiry.label);
        assert_eq!(snap.posture_score, 99);
    }

    /// A vault's risk at the edges of its bands, and one whose alerts
    /// couldn't be read, which is never a green Low.
    #[test]
    fn a_vaults_risk_has_the_right_name() {
        let row = |net_deny, owned, d: &Defender| {
            let v = make_vault("kv-a", "prod", true, net_deny, owned);
            let s = snapshot(&[v], &[], &[], d);
            (s.vault_rows[0].risk_score, s.vault_rows[0].risk_label)
        };
        assert_eq!(row(true, true, &all_read()), (0, "Low"));
        assert_eq!(row(true, false, &all_read()), (2, "Low"));
        // Open to the internet, in production: 5, where Medium begins.
        assert_eq!(row(false, true, &all_read()), (5, "Medium"));
        let not_read = Defender::not_read("No role");
        assert_eq!(row(true, true, &not_read), (0, "Unknown"));
        assert_eq!(row(false, true, &not_read), (5, "Medium"));
    }

    /// A report on production vaults for somebody who has none has nothing to
    /// check. That isn't the same as something that couldn't be read.
    #[test]
    fn a_report_on_no_vaults_says_nothing_wasnt_read() {
        let opts = plain_options();
        let snap = snapshot(&[], &[], &[], &Defender::default());
        assert!(snap.controls.iter().all(|c| c.shown() == "None to check"));
        assert_eq!(snap.score_basis(), "Across 9 security controls");
        let csv = to_csv(&snap, &opts, "now");
        let controls = csv.lines().filter(|l| l.starts_with("Control,"));
        assert_eq!(controls.filter(|l| l.contains("None to check")).count(), 9);
    }

    /// Everything that can be wrong with a vault, at once. Each is named, in
    /// this order, and weighs more in production.
    #[test]
    fn every_weakness_of_a_vault_is_named_and_weighed() {
        let now = 1_760_000_000;
        let items = [
            // Expired from this second on, not from the next.
            make_item("kv-a", "now", ItemType::Secret, Some(now), now),
            make_item("kv-a", "soon", ItemType::Secret, Some(now + DAY), now),
            make_item("kv-a", "old", ItemType::Key, None, now - 400 * DAY),
        ];
        let no_plan = Defender::from_rows(Ok(vec![("sub-1".into(), "Free".into())]), Ok(vec![]));
        for (env, risk) in [
            ("prod", 5 + 3 + 6 + 5 + 6 + 3 + 2 + 1 + 3),
            ("dev", 5 + 3 + 3 + 2 + 3 + 3 + 2 + 1 + 1),
        ] {
            let mut v = make_vault("kv-a", env, false, false, false);
            v.rbac = false;
            v.health.soft_delete = Some(false);
            let row = &snapshot(&[v], &items, &[], &no_plan).vault_rows[0];
            let named: Vec<&str> = row.issues_summary.split(", ").collect();
            assert_eq!(
                named,
                [
                    "1 expired",
                    "1 within 30 days",
                    "no purge protection",
                    "public network open",
                    "no private endpoint",
                    "soft delete off",
                    "access policies instead of Azure RBAC",
                    "no named owner",
                    "1 with no expiry date",
                    "1 old value",
                    "Defender for Key Vault off",
                ]
            );
            assert_eq!((row.risk_score, row.risk_label), (risk, "High"), "{env}");
        }
    }

    /// The environment with the most in it has the longest bar, and the
    /// others are to its scale. A little is never drawn as nothing.
    #[test]
    fn environment_bars_are_to_scale() {
        let now = 1_760_000_000;
        let vaults = ["dev", "test", "uat", "prod"]
            .map(|env| make_vault(&format!("kv-{env}"), env, true, true, true));
        let mut items = Vec::new();
        for (env, n) in [("dev", 50), ("uat", 1), ("prod", 100)] {
            let vault = format!("kv-{env}");
            items.extend(
                (0..n).map(|i| make_item(&vault, &format!("s{i}"), ItemType::Secret, None, now)),
            );
        }
        let snap = snapshot(&vaults, &items, &[], &all_read());
        let bars: Vec<_> = snap
            .env_distribution
            .iter()
            .map(|e| (e.label.as_str(), e.total_items, e.bar_width))
            .collect();
        assert_eq!(
            bars,
            [
                ("dev", 50, 100),
                ("test", 0, 4),
                ("uat", 1, 8),
                ("prod", 100, 200)
            ]
        );
    }

    /// Where each band of the score starts. One control's percentage is the
    /// score.
    #[test]
    fn the_posture_bands_start_where_they_say() {
        let of = |pct, vaults| {
            let bar = ControlBar {
                label: String::new(),
                shown_as: String::new(),
                passed: 0,
                total: 1,
                pct,
                bar_width: 0,
                css_class: "",
                hex: "",
                unread: false,
                partly: false,
                missing_vaults: 0,
            };
            let p = Posture::of(&[bar], vaults);
            assert_eq!(p.score, pct);
            p.label
        };
        for (pct, label) in [
            (0, "Needs attention"),
            (54, "Needs attention"),
            (55, "Moderate"),
            (79, "Moderate"),
            (80, "Strong"),
            (100, "Strong"),
        ] {
            assert_eq!(of(pct, 1), label, "{pct}");
        }
        assert_eq!(of(100, 0), "No vaults");
    }

    /// Where a control stops being fine, and where it is a worry.
    #[test]
    fn a_controls_bar_changes_colour_where_it_should() {
        let of = |passed, total| control_bar("", "", passed, total).css_class;
        assert_eq!([of(85, 100), of(100, 100)], ["bar-ok"; 2]);
        assert_eq!([of(84, 100), of(55, 100)], ["bar-warn"; 2]);
        assert_eq!([of(54, 100), of(0, 100)], ["bar-danger"; 2]);
        assert_eq!(of(0, 0), "bar-muted", "nothing to check");
    }

    /// The tallest bar is the full height, the others are to its scale, and
    /// one with nothing in it is only a line.
    #[test]
    fn expiry_bars_are_to_scale() {
        let now = 1_760_000_000;
        let mut items = Vec::new();
        for (n, days) in [(40, 10), (20, 60), (1, 120)] {
            items.extend((0..n).map(|i| {
                let name = format!("d{days}-{i}");
                let at = Some(now + days * DAY);
                make_item("kv-a", &name, ItemType::Secret, at, now)
            }));
        }
        let v = make_vault("kv-a", "prod", true, true, true);
        let snap = snapshot(&[v], &items, &[], &all_read());
        let bars: Vec<_> = snap.horizon.iter().map(|b| (b.count, b.height)).collect();
        assert_eq!(bars, [(0, 3), (0, 3), (40, 112), (20, 56), (1, 8), (0, 3)]);
    }

    /// Whatever is in the estate, the report's parts add up to each other
    /// and its actions come in the order of their priorities.
    #[test]
    fn the_parts_of_a_report_add_up() {
        let now = 1_760_000_000;
        // A small fixed sequence, so a failure repeats.
        let mut seed = 26_122_026_u64;
        let mut below = |n: u64| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % n
        };
        for case in 0..400 {
            let vaults: Vec<Vault> = (0..below(5))
                .map(|i| {
                    let env = ["prod", "dev", "test", ""][below(4) as usize];
                    let mut v = make_vault(
                        &format!("kv-{i}"),
                        env,
                        below(2) == 0,
                        below(2) == 0,
                        below(2) == 0,
                    );
                    v.rbac = below(3) > 0;
                    v.health.soft_delete = [Some(true), Some(false), None][below(3) as usize];
                    v
                })
                .collect();
            let mut items = Vec::new();
            for v in &vaults {
                for n in 0..below(9) {
                    let kind =
                        [ItemType::Secret, ItemType::Certificate, ItemType::Key][below(3) as usize];
                    let days = below(500) as i64 - 100;
                    let ends = (below(4) > 0).then_some(now + days * DAY);
                    let made = now - below(800) as i64 * DAY;
                    let mut i = make_item(&v.name, &format!("i{n}"), kind, ends, made);
                    i.enabled = below(5) > 0;
                    i.managed = below(6) == 0;
                    let tag = [("owner", "ops@example.com"), ("Owner", "x"), ("owner", " ")]
                        [below(3) as usize];
                    i.tags = vec![(tag.0.into(), tag.1.into())];
                    items.push(i);
                }
            }
            let skipped: Vec<&str> = vaults
                .iter()
                .map(|v| v.name.as_str())
                .filter(|_| below(4) == 0)
                .collect();
            let plan = ["Standard", "Free"][below(2) as usize];
            let plans = [vec![("sub-1".into(), plan.into())], vec![]][below(2) as usize].clone();
            let alerts = (0..below(4))
                .map(|_| crate::defender::RawAlert {
                    subscription_id: "sub-1".into(),
                    display_name: "An unusual caller".into(),
                    severity: ["High", "Medium", "Low"][below(3) as usize].into(),
                    status: ["Active", "Dismissed"][below(2) as usize].into(),
                    time_generated: "2026-11-20T00:00:00Z".into(),
                    compromised_entity: format!("kv-{}", below(6)),
                    ..Default::default()
                })
                .collect();
            let d = match below(5) {
                0 => Defender::not_read("No role"),
                _ => Defender::from_rows(Ok(plans), Ok(alerts)),
            };
            let s = snapshot(&vaults, &items, &skipped, &d);

            let shown = items.iter().filter(|i| !i.managed).count();
            let on = items.iter().filter(|i| !i.managed && i.enabled).count();
            assert_eq!(s.total_items, shown, "case {case}");
            assert_eq!(s.disabled, shown - on, "case {case}");
            // The Owner column's rule: the tag's exact name, and not blank.
            let owned = |i: &&Item| i.tags == [("owner".into(), "ops@example.com".into())];
            let has_one = items.iter().filter(|i| !i.managed).filter(owned).count();
            assert_eq!(s.unowned_items, shown - has_one, "case {case}");
            let sum = |v: Vec<usize>| v.into_iter().sum::<usize>();
            let donut = sum(s.health_donut.iter().map(|x| x.count).collect());
            assert_eq!(donut, shown, "case {case}: the ring");
            // Its slices go once round, each from where the last one ends.
            let round = 2.0 * std::f64::consts::PI * 48.0;
            let mut at = 0.0;
            for x in &s.health_donut {
                let number = |t: &str| t.parse::<f64>().unwrap();
                let (slice, gap) = x.dash_array.split_once(' ').unwrap();
                let (slice, gap) = (number(slice), number(gap));
                assert!(slice >= 0.0 && gap >= 0.0, "case {case}: {}", x.label);
                assert!(
                    (slice + gap - round).abs() < 0.02,
                    "case {case}: {}",
                    x.label
                );
                assert!((number(&x.dash_offset) + at).abs() < 0.05, "case {case}");
                at += slice;
            }
            assert!(shown == 0 || (at - round).abs() < 0.05, "case {case}: {at}");
            let bars = sum(s.horizon.iter().map(|x| x.count).collect());
            assert_eq!(bars, on, "case {case}: the horizon");
            let rows = sum(s.vault_rows.iter().map(|x| x.total_items).collect());
            assert_eq!(rows, shown, "case {case}: the vaults");
            let envs = sum(s.env_distribution.iter().map(|x| x.total_items).collect());
            assert_eq!(envs, shown, "case {case}: the environments");
            assert_eq!(s.vault_rows.len(), vaults.len(), "case {case}");
            assert_eq!(s.prod_vaults + s.non_prod_vaults, vaults.len());

            for c in &s.controls {
                assert!(c.passed <= c.total, "case {case}: {}", c.label);
                let (all, none) = (c.passed == c.total && c.total > 0, c.passed == 0);
                assert_eq!(c.pct == 100, all, "case {case}: {}", c.label);
                assert_eq!(c.pct == 0, none, "case {case}: {}", c.label);
            }
            let perfect = s.controls.iter().all(|c| c.passed == c.total);
            let any = s.controls.iter().any(|c| c.total > 0);
            assert_eq!(s.posture_score == 100, perfect && any, "case {case}");

            for r in &s.vault_rows {
                let unread = skipped.contains(&r.name.as_str()) || r.soft_delete.is_none();
                assert!(!unread || r.risk_label != "Low", "case {case}: {}", r.name);
            }
            let rank = |p: &str| {
                ["Critical", "High", "Medium", "Standard"]
                    .iter()
                    .position(|x| *x == p)
            };
            let order: Vec<_> = s.actions.iter().map(|a| rank(a.priority)).collect();
            assert!(order.iter().all(Option::is_some), "case {case}");
            assert!(order.is_sorted(), "case {case}: {:?}", s.actions);
        }
    }

    /// A control nobody could read isn't in the score, so the score says how
    /// many are, and a high one isn't a green tick.
    #[test]
    fn the_score_says_what_it_leaves_out() {
        let good = |n: &str| make_vault(n, "prod", true, true, true);
        let items = [make_item(
            "kv-a",
            "s",
            ItemType::Secret,
            Some(1_760_000_000 + 200 * DAY),
            1_760_000_000,
        )];
        let of = |s: &OrgSnapshot| (s.posture_score, s.posture_label);

        let whole = snapshot(&[good("kv-a"), good("kv-b")], &items, &[], &all_read());
        assert_eq!(of(&whole), (100, "Strong"));
        assert_eq!(whole.score_basis(), "Across 9 security controls");

        // None to check isn't the same as not read.
        let empty = snapshot(&[good("kv-a")], &[], &[], &all_read());
        assert_eq!(empty.score_basis(), "Across 9 security controls");

        let no_plan = Defender::not_read("No role");
        let blind = snapshot(&[good("kv-a")], &[], &["kv-a"], &no_plan);
        assert_eq!(of(&blind), (100, "Strong where read"));
        // Nothing passing still shows as a sliver, and nothing read as none.
        let bar = |s: &OrgSnapshot, l: &str| {
            let c = s.controls.iter().find(|c| c.label.starts_with(l)).unwrap();
            (c.bar_width, c.css_class)
        };
        assert_eq!(bar(&blind, "Defender"), (0, "bar-muted"));
        let off = Defender::from_rows(Ok(vec![("sub-1".into(), "Free".into())]), Ok(vec![]));
        let off = snapshot(&[good("kv-a")], &[], &[], &off);
        assert_eq!(bar(&off, "Defender"), (6, "bar-danger"));
        assert_eq!(bar(&whole, "Azure RBAC"), (220, "bar-ok"));
        // No vaults at all isn't the same as vaults nobody could read.
        assert!(!snapshot(&[], &[], &[], &all_read()).items_unread());
        assert!(blind.items_unread());
        assert_eq!(
            blind.score_basis(),
            "From 6 of 9 security controls, 3 not read"
        );
        let opts = plain_options();
        let csv = to_csv(&blind, &opts, "now");
        assert!(csv.contains("Control,Defender for Key Vault on,,,PassRate,Not read,"));
        assert!(csv.contains("Posture score: from 6 of 9 security controls, 3 not read"));
        assert!(!csv.contains("0/0"));

        let mut odd = good("kv-b");
        odd.health.soft_delete = None;
        let some = snapshot(&[good("kv-a"), odd], &items, &[], &all_read());
        assert_eq!(of(&some), (100, "Strong where read"));
        assert_eq!(
            some.score_basis(),
            "From 9 of 9 security controls, 1 read for some vaults only"
        );

        // A poor score stays one, however much was read.
        let bad = make_vault("kv-a", "prod", false, false, false);
        let poor = snapshot(&[bad], &[], &["kv-a"], &no_plan);
        assert_eq!(
            poor.posture_label, "Needs attention",
            "{}",
            poor.posture_score
        );
    }

    /// More alerts than Keyring reads is the most urgent answer of all, and
    /// isn't told as a failure to read.
    #[test]
    fn too_many_alerts_are_not_called_unread() {
        let v = make_vault("kv-a", "prod", true, true, true);
        let raw = |i: usize| defender::RawAlert {
            subscription_id: "sub-1".into(),
            alert_type: "KV_X".into(),
            display_name: format!("Alert {i}"),
            severity: "High".into(),
            status: "Active".into(),
            ..Default::default()
        };
        let alerts = (0..defender::MAX_ALERTS).map(raw).collect();
        let many = Defender::from_rows(Ok(vec![("sub-1".into(), "Standard".into())]), Ok(alerts));
        let snap = snapshot(&[v], &[], &[], &many);
        let least = format!("At least {} alerts are open", defender::MAX_ALERTS);
        assert!(snap.defender.headline().starts_with(&least));
        let json = serde_json::to_value(&snap).unwrap();
        assert_eq!(json["defender"]["alerts_status"], "capped");
        assert_eq!(
            json["defender"]["global_open_at_least"],
            defender::MAX_ALERTS
        );
        assert_eq!(json["vault_rows"][0]["defender_status"], "capped");
        let first = &snap.actions[0];
        assert!(
            first.title.contains("open Defender for Key Vault alerts"),
            "{}",
            first.title
        );
        assert_eq!((first.priority, first.href), ("Critical", "/defender"));
        let csv = to_csv(&snap, &plain_options(), "now");
        assert!(
            csv.contains(&format!("OpenAlerts,>={}", defender::MAX_ALERTS)),
            "{csv}"
        );
        let mut prod = plain_options();
        prod.scope = ReportScope::Production;
        let csv = to_csv(&snap, &prod, "now");
        let row = csv.lines().find(|r| r.starts_with("Defender,")).unwrap();
        assert!(
            row.contains(",OpenAlerts,,") && row.contains("CUT OFF"),
            "{row}"
        );
    }

    /// `Prod` and `prod` are one environment, called as the first vault has it.
    #[test]
    fn environments_are_counted_whatever_the_case_of_their_names() {
        let vaults = [
            ("kv-a", "Prod"),
            ("kv-b", "prod"),
            ("kv-c", "PROD"),
            ("kv-d", "dev"),
        ]
        .map(|(name, env)| make_vault(name, env, true, true, true));
        let snap = snapshot(&vaults, &[], &[], &all_read());
        let bars: Vec<_> = snap
            .env_distribution
            .iter()
            .map(|e| (&*e.label, e.vaults))
            .collect();
        assert_eq!(bars, [("dev", 1), ("Prod", 3)]);
    }

    /// What wasn't read can't pass for none in the file either.
    #[test]
    fn the_json_says_what_was_not_read() {
        let v = make_vault("kv-a", "prod", true, true, true);
        let snap = snapshot(&[v], &[], &["kv-a"], &all_read());
        let json = serde_json::to_value(&snap).unwrap();
        assert_eq!(json["items_status"], "unread");
        assert_eq!(
            json["vault_rows"][0]["missing_lists"],
            serde_json::json!(LISTS)
        );
        assert_eq!(json["defender"]["alerts_status"], "empty");
        assert_eq!(json["env_distribution"][0]["vaults_not_read_in_full"], 1);
        let bars = json["controls"].as_array().unwrap();
        assert!(
            bars.iter().any(|b| b["total"] == 0 && b["unread"] == true),
            "{bars:#?}"
        );
        assert!(
            bars.iter().any(|b| b["total"] == 1 && b["unread"] == false),
            "{bars:#?}"
        );
    }

    /// Every vault counts, whatever its plan, before nothing was read.
    #[test]
    fn nothing_read_is_of_every_vault() {
        let of = |unread| {
            defender_summary(
                &all_read(),
                &[],
                &SettingCounts {
                    vaults: 3,
                    defender_on: 1,
                    defender_off: 1,
                    defender_unknown: 1,
                    alerts_unread: unread,
                    ..Default::default()
                },
            )
        };
        // What is elsewhere never hides that some, or all, weren't read.
        for (unread, says) in [
            (0, "No open alerts on the vaults you can see now. One"),
            (1, "No open alerts, where Keyring could read them. One"),
            (3, "Keyring couldn't read Defender's alerts. One"),
        ] {
            let mut d = of(unread);
            d.open_elsewhere = 1;
            let said = d.headline();
            assert!(said.starts_with(says), "{said}");
        }
        // Past the first hundred vaults, it may be on one that can be seen.
        let mut d = of(0);
        (d.open_elsewhere, d.omitted_vaults) = (1, 1);
        assert_eq!(
            d.headline(),
            "No open alerts on the vaults counted here. One open alert is on a vault not counted here."
        );
        d.open_elsewhere = 4;
        assert!(
            d.headline()
                .ends_with(" 4 open alerts are on vaults not counted here.")
        );
        assert!(of(3).nothing_read());
        assert!(!of(1).nothing_read() && !of(2).nothing_read());
    }

    #[test]
    fn a_vault_without_soft_delete_is_a_risk_and_an_action() {
        let mut v = make_vault("kv-a", "prod", true, true, true);
        v.health.soft_delete = Some(false);
        let snap = snapshot(&[v], &[], &[], &all_read());
        let row = &snap.vault_rows[0];
        assert_eq!((row.risk_score, row.risk_label), (6, "Medium"));
        assert_eq!(row.issues_summary, "Soft delete off");
        assert_eq!(snap.actions.len(), 1);
        assert_eq!(snap.actions[0].title, "Turn on soft delete for 1 vault");
    }

    /// Each cell of a vault's line in the CSV is under the heading that says
    /// what it is.
    #[test]
    fn every_cell_of_a_vaults_line_is_under_its_heading() {
        let now = 1_760_000_000;
        let good = make_vault("kv-good", "prod", true, true, true);
        let mut bad = make_vault("kv-bad", "dev", false, false, false);
        bad.rbac = false;
        bad.health.soft_delete = None;
        let item = |name: &str, left: Option<i64>, age: i64| {
            let ends = left.map(|d| now + d * DAY);
            make_item("kv-bad", name, ItemType::Secret, ends, now - age * DAY)
        };
        let items = [
            item("expired", Some(-1), 1),
            item("soon", Some(20), 1),
            item("soon-too", Some(3), 1),
            item("old", Some(300), 500),
            item("old-too", Some(300), 500),
            item("old-three", Some(300), 500),
            item("none", None, 1),
        ];
        let snap = snapshot(&[good, bad], &items, &[], &all_read());
        let opts = plain_options();
        let csv = to_csv(&snap, &opts, "now");
        let heading: Vec<&str> = csv.lines().next().unwrap().split(',').collect();
        assert_eq!((heading[0], heading.len()), ("Section", 17), "{csv}");
        let cells = |vault: &str| -> BTreeMap<&str, &str> {
            let start = format!("Vault,{vault},");
            let line = csv.lines().find(|l| l.starts_with(&start)).unwrap();
            heading.iter().copied().zip(line.split(',')).collect()
        };
        let (good, bad) = (cells("kv-good"), cells("kv-bad"));
        for (name, for_good, for_bad) in [
            ("Environment", "prod", "dev"),
            ("Subscription", "Core Prod", "Core Prod"),
            ("ValueOrItems", "0", "7"),
            ("Expired", "0", "1"),
            ("Expiring30d", "0", "2"),
            ("Stale", "0", "3"),
            ("NoExpiry", "0", "1"),
            ("RBAC", "Pass", "Warn"),
            ("SoftDelete", "Pass", "Unknown"),
            ("PurgeProtection", "Pass", "Warn"),
            ("NetworkRestricted", "Pass", "Warn"),
            ("NamedOwners", "Pass", "Warn"),
        ] {
            assert_eq!(good[name], for_good, "kv-good {name}: {csv}");
            assert_eq!(bad[name], for_bad, "kv-bad {name}: {csv}");
        }
    }

    /// People look the files' rows up by name, so those stay as 1.0.0 had
    /// them whatever a page calls them.
    #[test]
    fn the_files_name_the_controls_as_they_did() {
        let v = make_vault("kv-a", "prod", true, true, true);
        let snap = snapshot(&[v], &[], &[], &all_read());
        let names: Vec<&str> = snap.controls.iter().map(|c| c.label.as_str()).collect();
        assert_eq!(
            names,
            [
                "Azure RBAC enabled",
                "Soft delete enabled",
                "Purge protection enabled",
                "Network lockdown (deny / private)",
                "Approved private endpoint",
                "Named vault owners",
                "Defender for Key Vault on",
                "Credentials with valid expiry",
                "Rotated within 365 days",
            ]
        );
        let json = serde_json::to_value(&snap.controls[0]).unwrap();
        assert_eq!(json["label"], "Azure RBAC enabled");
        assert!(json.get("shown_as").is_none(), "{json}");
    }

    /// A vault nobody labelled isn't quietly taken for a test one.
    #[test]
    fn vaults_with_no_environment_label_are_named_as_such() {
        let vaults = [
            make_vault("kv-a", "prod", true, true, true),
            make_vault("kv-b", "dev", true, true, true),
            make_vault("kv-shared", "", true, true, true),
        ];
        let mut snap = snapshot(&vaults, &[], &[], &all_read());
        assert_eq!(snap.vault_mix(), "1 prod, 1 non-prod, 1 not labelled");
        assert!(
            snap.label_note().unwrap().starts_with(
                "1 vault has no environment label, so it is weighed as non-production"
            )
        );
        snap.unlabelled_left_out = 2;
        assert!(snap.label_note().unwrap().starts_with(
            "2 vaults have no environment label, so they aren't in this report of production"
        ));
        let none = snapshot(&vaults[..2], &[], &[], &all_read());
        assert_eq!(none.label_note(), None);
        assert_eq!(none.vault_mix(), "1 prod, 1 non-prod");
    }

    #[test]
    fn builds_org_snapshot_charts_and_risk_ranking() {
        let now = 1_760_000_000_i64;
        let vaults = vec![
            make_vault("kv-payments-dev", "dev", false, false, false),
            make_vault("kv-payments-prod", "prod", true, true, true),
        ];
        let items = vec![
            make_item(
                "kv-payments-prod",
                "db-pass",
                ItemType::Secret,
                Some(now - DAY),
                now - 10 * DAY,
            ),
            make_item(
                "kv-payments-prod",
                "tls-cert",
                ItemType::Certificate,
                Some(now + 15 * DAY),
                now - 20 * DAY,
            ),
            make_item(
                "kv-payments-dev",
                "api-key",
                ItemType::Secret,
                Some(now + 200 * DAY),
                now - 400 * DAY,
            ),
            make_item(
                "kv-payments-dev",
                "signing-key",
                ItemType::Key,
                None,
                now - 5 * DAY,
            ),
            // Old and with no expiry: one credential to look at, not two.
            make_item(
                "kv-payments-dev",
                "forgotten",
                ItemType::Secret,
                None,
                now - 900 * DAY,
            ),
        ];
        let snap = OrgSnapshot::build(
            &vaults,
            &items,
            &[],
            vaults.len(),
            Thresholds::default(),
            &Defender::not_read("Not read"),
            now,
        );

        assert_eq!(snap.total_vaults, 2);
        assert_eq!(snap.prod_vaults, 1);
        assert_eq!(snap.non_prod_vaults, 1);
        assert_eq!(snap.total_items, 5);
        assert_eq!(snap.secrets_count, 3);
        assert_eq!(snap.certs_count, 1);
        assert_eq!(snap.keys_count, 1);
        assert_eq!(snap.expired, 1);
        assert_eq!(snap.expiring_30, 1);
        assert_eq!(snap.stale, 2);
        assert_eq!(snap.no_expiry, 2);
        assert_eq!(snap.neglected, 3);
        assert_eq!(snap.env_groups.len(), 1);
        assert_eq!(snap.env_groups[0].name, "payments");
        assert!(snap.posture_score > 0 && snap.posture_score < 100);
        assert_eq!(snap.health_donut.len(), 5);
        assert_eq!(snap.horizon.len(), 6);
        assert!(!snap.actions.is_empty());
        assert_eq!(snap.expiring_warn, 1);
        let defender = snap
            .controls
            .iter()
            .find(|c| c.label.starts_with("Defender"))
            .unwrap();
        assert_eq!(defender.total, 0, "an unread plan counts neither way");
        assert_eq!(snap.defender.vaults_unknown, 2);
        // Alerts not read are never "no gaps", 0 or a green Low.
        assert!(snap.vault_rows.iter().all(|r| r.defender_unread.is_some()));
        assert!(snap.vault_rows.iter().all(|r| r.defender_open.is_none()));
        assert!(snap.vault_rows.iter().all(|r| r.risk_badge != "badge-ok"));
        assert_eq!(snap.defender.vaults_alerts_unread, 2);
        assert!(
            snap.vault_rows
                .iter()
                .all(|r| r.issues_summary.contains("Defender alerts not read"))
        );
    }

    /// Each thing that can be wrong asks for one thing to be done, and all of
    /// them together ask in order of how pressing they are.
    #[test]
    fn each_gap_asks_for_its_own_action() {
        type Gap = fn(&mut ItemCounts, &mut SettingCounts, &mut SeverityCounts);
        let gaps: [(Gap, &str, &str, &str); 11] = [
            (
                |_, _, a| a.high = 1,
                "Critical",
                "Investigate 1 open",
                "/defender",
            ),
            (
                |n, _, _| n.expired = 2,
                "Critical",
                "Replace or disable 2 expired credentials",
                "/expiry?group=expired",
            ),
            (
                |n, _, _| n.expiring_warn = 1,
                "High",
                "Renew 1 credential expiring within 30 days",
                "/expiry",
            ),
            (
                |_, s, _| s.soft_delete = 2,
                "High",
                "Turn on soft delete for 1 vault",
                "/vault-health",
            ),
            (
                |_, s, _| s.purge_protection = 0,
                "High",
                "Turn on purge protection for 3 vaults",
                "/vault-health",
            ),
            (
                |_, s, _| s.defender_off = 1,
                "High",
                "Turn on Defender for Key Vault for 1 vault",
                "/defender",
            ),
            (
                |_, s, _| s.network = 1,
                "Medium",
                "Close 2 vaults to the public internet",
                "/vault-health",
            ),
            (
                |_, s, _| s.owners = 2,
                "Medium",
                "Name an owner for 1 vault",
                "/vault-health",
            ),
            (
                |n, _, _| n.stale = 3,
                "Medium",
                "Replace 3 credentials not changed in over 365 days",
                "/expiry/age",
            ),
            (
                |n, _, _| n.no_expiry = 1,
                "Standard",
                "Set an expiry date on 1 credential",
                "/expiry?group=none",
            ),
            (|_, _, a| (a.low, a.informational) = (4, 4), "", "", ""),
        ];
        let asked = |some: &[Gap]| -> Vec<(String, String, String)> {
            let mut n = ItemCounts::default();
            let mut s = SettingCounts {
                vaults: 3,
                soft_delete: 3,
                soft_delete_known: 3,
                purge_protection: 3,
                network: 3,
                network_known: 3,
                owners: 3,
                defender_on: 3,
                ..Default::default()
            };
            let mut open = SeverityCounts::default();
            for gap in some {
                gap(&mut n, &mut s, &mut open);
            }
            let t = Thresholds {
                stale_after_days: 365,
                expiry_warn_days: 30,
            };
            let all = actions(&n, &s, open, t).into_iter();
            all.map(|a| (a.priority.into(), a.title, a.href.into()))
                .collect()
        };
        assert_eq!(asked(&[]), []);
        for (gap, priority, title, href) in gaps {
            let one = asked(&[gap]);
            let Some((p, t, h)) = one.first() else {
                assert_eq!(title, "", "nothing to do about low alerts alone");
                continue;
            };
            assert_eq!(
                (one.len(), p.as_str(), h.as_str()),
                (1, priority, href),
                "{one:?}"
            );
            assert!(t.starts_with(title), "{t}");
        }
        let all = asked(&gaps.map(|g| g.0));
        let order: Vec<&str> = all.iter().map(|a| a.0.as_str()).collect();
        assert_eq!(all.len(), 10);
        let rank = |p: &&str| {
            ["Critical", "High", "Medium", "Standard"]
                .iter()
                .position(|x| x == p)
        };
        assert!(order.is_sorted_by_key(|p| rank(p).unwrap()), "{order:?}");
        // A vault that wasn't read may have more of what was counted, and none
        // of what Azure lists for all of them.
        let partly: Gap = |_, s, _| (s.items_unread, s.alerts_unread) = (1, 1);
        for (gap, _, title, _) in gaps.into_iter().filter(|g| !g.2.is_empty()) {
            let counted = ["credential", "open"].iter().any(|w| title.contains(w));
            let asks = &asked(&[gap, partly])[0].1;
            assert_eq!(asks.contains(" at least "), counted, "{asks}");
        }
        // Nor is a setting that Azure didn't give for some of them.
        let unsaid: Gap = |_, s, _| {
            s.vaults = 4;
            (s.purge_protection, s.owners, s.defender_unknown) = (4, 4, 1);
        };
        for (gap, setting) in [
            (gaps[3].0, "soft delete"),
            (gaps[5].0, "Defender"),
            (gaps[6].0, "Close"),
        ] {
            let asks = &asked(&[unsaid, gap])[0].1;
            assert!(
                asks.contains(setting) && asks.contains(" at least "),
                "{asks}"
            );
        }
        // What Azure didn't say of a vault isn't asked for.
        let unknown: Gap = |_, s, _| {
            (s.soft_delete, s.soft_delete_known) = (0, 0);
            (s.network, s.network_known) = (0, 0);
            s.defender_unknown = 3;
        };
        assert_eq!(asked(&[unknown]), []);
    }

    /// With nothing wrong there is nothing to do, not "0 Key Vaults" to fix.
    /// And one alert is found on its vault however Azure writes the name.
    #[test]
    fn a_sound_estate_has_no_actions() {
        let now = 1_760_000_000;
        let vaults = [make_vault("KV-Sound", "prod", true, true, true)];
        let later = Some(now + 200 * DAY);
        let items = [make_item("KV-Sound", "ok", ItemType::Secret, later, now)];
        let titles = |d: &Defender| -> Vec<String> {
            let snap = snapshot(&vaults, &items, &[], d);
            snap.actions.into_iter().map(|a| a.title).collect()
        };
        assert_eq!(titles(&all_read()), [""; 0]);
        let alert = crate::defender::RawAlert {
            subscription_id: "sub-1".into(),
            severity: "Medium".into(),
            status: "Active".into(),
            compromised_entity: "kv-sound".into(),
            ..Default::default()
        };
        let plans = Ok(vec![("sub-1".into(), "Standard".into())]);
        assert_eq!(
            titles(&Defender::from_rows(plans, Ok(vec![alert]))),
            ["Investigate 1 open high or medium Defender for Key Vault alert"]
        );
    }

    #[test]
    fn defender_alerts_and_plans_raise_risk_and_actions() {
        use crate::defender::RawAlert;
        let now = 1_760_000_000_i64;
        let vaults = vec![
            make_vault("kv-payments-dev", "dev", true, true, true),
            make_vault("kv-payments-prod", "prod", true, true, true),
        ];
        let alert = |vault: &str, sev: &str| RawAlert {
            subscription_id: "sub-1".into(),
            alert_type: "KV_SuspiciousIPAccess".into(),
            display_name: "Access from a suspicious IP address to a key vault".into(),
            severity: sev.into(),
            status: "Active".into(),
            time_generated: "2026-11-20T00:00:00Z".into(),
            compromised_entity: vault.into(),
            ..RawAlert::default()
        };
        let d = Defender::from_rows(
            Ok(vec![("sub-1".into(), "Free".into())]),
            Ok(vec![
                alert("kv-payments-prod", "High"),
                alert("kv-elsewhere", "High"),
            ]),
        );
        let t = Thresholds {
            expiry_warn_days: 60,
            stale_after_days: 365,
        };
        let items = vec![make_item(
            "kv-payments-dev",
            "soon",
            ItemType::Secret,
            Some(now + 45 * DAY),
            now,
        )];
        let snap = OrgSnapshot::build(&vaults, &items, &[], vaults.len(), t, &d, now);
        // A plan row was read, so a vault with no alerts is a real 0.
        let dev = snap
            .vault_rows
            .iter()
            .find(|r| r.name == "kv-payments-dev")
            .unwrap();
        assert_eq!(dev.defender_open, Some(0));
        assert_eq!(dev.defender_unread, None);
        assert_eq!(
            snap.defender.open.high, 1,
            "only alerts on vaults in the snapshot"
        );
        assert_eq!(snap.defender.top.len(), 1);
        assert_eq!(snap.defender.open_elsewhere, 1, "and not lost");
        assert_eq!(snap.defender.vaults_off, 2);
        assert_eq!(snap.expiring_warn, 1, "45 days is inside a 60-day window");
        assert_eq!(
            snap.vault_rows[0].name, "kv-payments-prod",
            "the alert puts it first"
        );
        assert!(
            snap.vault_rows[0]
                .issues_summary
                .contains("1 Defender alert")
        );
        assert!(snap.actions[0].title.starts_with("Investigate 1 open"));
        assert!(
            snap.actions
                .iter()
                .any(|a| a.title.contains("expiring within 60 days"))
        );
        assert!(
            snap.actions
                .iter()
                .any(|a| a.title.starts_with("Turn on Defender"))
        );
        let c = snap
            .controls
            .iter()
            .find(|c| c.label.starts_with("Defender"))
            .unwrap();
        assert_eq!((c.passed, c.total), (0, 2));
        assert_eq!(
            snap.defender.vaults_alerts_unread, 0,
            "both plans were read"
        );

        // Alerts read but no plan rows: every vault is unknown, and the
        // CSV must leave the count blank when no alerts could be read.
        let no_plans = Defender::from_rows(Ok(vec![]), Ok(vec![]));
        let none = OrgSnapshot::build(&[], &[], &[], 0, t, &no_plans, now);
        assert!(!none.defender.nothing_read(), "no vault to read it for");
        let partial = OrgSnapshot::build(&vaults, &items, &[], vaults.len(), t, &no_plans, now);
        assert_eq!(partial.defender.vaults_alerts_unread, 2);
        let opts = plain_options();
        let csv = to_csv(&partial, &opts, "now");
        let row = csv.lines().find(|l| l.starts_with("Defender,")).unwrap();
        assert!(row.contains(",OpenAlerts,,"), "{row}");
        assert!(
            row.contains("NOT READ") && row.contains("2 vaults"),
            "{row}"
        );
    }

    /// A sum over vaults that weren't read is at least that much, and one
    /// over none is no number. "0 expired" would be read as good news.
    #[test]
    fn the_csv_has_no_zero_for_what_wasnt_read() {
        let now = 1_760_000_000_i64;
        let vaults = [
            make_vault("kv-a", "prod", true, true, true),
            make_vault("kv-b", "prod", true, true, true),
        ];
        let gone = make_item("kv-a", "gone", ItemType::Secret, Some(now - DAY), now);
        let unread = |vault: &str| Skipped {
            vault: vault.into(),
            reason: "You don't have a Key Vault role on it".into(),
            missing_lists: vec!["secrets", "certificates", "keys"],
        };
        let opts = plain_options();
        for (skipped, summary, a, b) in [
            (vec![], "1,1,0", "1,1,0", "0,0,0"),
            (vec![unread("kv-b")], ">=1,>=1,>=0", "1,1,0", ",,"),
            (vec![unread("kv-a"), unread("kv-b")], ",,", ",,", ",,"),
        ] {
            let items = if skipped.len() == 2 {
                vec![]
            } else {
                vec![gone.clone()]
            };
            let t = Thresholds::default();
            let snap =
                OrgSnapshot::build(&vaults, &items, &skipped, 2, t, &Defender::default(), now);
            let csv = to_csv(&snap, &opts, "now");
            let cells = |first: &str| {
                let row = csv.lines().find(|l| l.starts_with(first)).expect(first);
                let cells: Vec<&str> = row.split(',').collect();
                cells[5..8].join(",")
            };
            assert_eq!(cells("Summary,"), summary, "{csv}");
            assert_eq!(cells("Vault,kv-a,"), a, "{csv}");
            assert_eq!(cells("Vault,kv-b,"), b, "{csv}");
            assert_eq!(csv.contains("keys NOT READ"), skipped.len() == 2, "{csv}");
        }
    }

    /// The address is for a bookmark. This month's name in it would be on the
    /// cover of every later month's report.
    #[test]
    fn a_reports_address_has_a_period_only_when_one_was_typed() {
        let with = |period: &str| {
            let period = period.to_owned();
            let o = ReportOptions { period, ..asked() }.cleaned("Dec 2026");
            (o.period.clone(), o.query_string())
        };
        for left_alone in ["", "Dec 2026"] {
            let (shown, address) = with(left_alone);
            assert_eq!(shown, "Dec 2026");
            assert!(address.contains("&period=&"), "{address}");
        }
        let (shown, address) = with("Q4 2026");
        assert_eq!(shown, "Q4 2026");
        assert!(address.contains("&period=Q4"), "{address}");
    }

    #[test]
    fn a_reports_foot_names_only_who_was_named() {
        for (by, client, white_label, says) in [
            ("", "", false, "Prepared by Keyring"),
            ("", "Contoso", false, "Prepared by Keyring for Contoso"),
            ("Acme", "Contoso", true, "Prepared by Acme for Contoso"),
            ("Acme", "", true, "Prepared by Acme"),
            ("", "Contoso", true, "Prepared for Contoso"),
            ("", "", true, "Key Vault security report"),
        ] {
            let o = ReportOptions {
                client_name: client.to_owned(),
                prepared_by: by.to_owned(),
                white_label,
                ..asked()
            };
            let o = o.cleaned("Dec 2026");
            assert_eq!(o.made_by(), says);
        }
    }

    #[test]
    fn white_label_csv_and_json_guard_formulas_and_hide_keyring_brand() {
        let now = 1_760_000_000_i64;
        let vaults = vec![make_vault("kv-payments-prod", "prod", true, true, true)];
        let snap = OrgSnapshot::build(
            &vaults,
            &[],
            &[],
            vaults.len(),
            Thresholds::default(),
            &Defender::not_read("Not read"),
            now,
        );
        let opts = ReportOptions {
            client_name: "=HYPERLINK(\"http://evil\")".into(),
            report_title: "Board Security Pack".into(),
            prepared_by: "Acme Advisory".into(),
            theme: ReportTheme::Emerald,
            scope: ReportScope::Production,
            white_label: true,
            ..asked()
        };
        let opts = opts.cleaned("Nov 2026");

        let csv = to_csv(&snap, &opts, "21 Nov 2026, 18:00 UTC");
        assert!(csv.contains("'=HYPERLINK"), "formula guarded: {csv}");
        assert!(!csv.contains("Keyring Privileged Access"), "white-labelled");
        assert!(csv.contains("Acme Advisory"));

        let json = to_json(&snap, &opts, "21 Nov 2026, 18:00 UTC");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["branding"]["white_label"], true);
        assert_eq!(parsed["branding"]["prepared_by"], "Acme Advisory");
        assert_eq!(parsed["snapshot"]["total_vaults"], 1);
    }

    #[test]
    fn clean_brand_text_strips_bidi_and_controls() {
        assert_eq!(
            clean_brand_text("Acme \u{202E}Corp\r\n  Ltd\t", 40),
            "Acme Corp Ltd"
        );
        assert_eq!(
            safe_filename_slug("Acme Financial Group!", true),
            "acme-financial-group"
        );
        assert_eq!(safe_filename_slug("", true), "client");
        assert_eq!(safe_filename_slug("", false), "keyring");
    }

    #[test]
    fn a_report_past_the_vault_limit_says_what_it_leaves_out() {
        let vaults = vec![make_vault("kv-a", "prod", true, true, true)];
        let build = |visible| {
            OrgSnapshot::build(
                &vaults,
                &[],
                &[],
                visible,
                Thresholds::default(),
                &all_read(),
                1_760_000_000,
            )
        };
        let opts = plain_options();
        let csv = |s: &OrgSnapshot| to_csv(s, &opts, "now");
        let cut = build(150);
        assert!(cut.capped);
        assert_eq!(cut.tally(0_usize), "≥0");
        assert_eq!(cut.posture_label, "Strong where read");
        let json = serde_json::to_value(&cut).unwrap();
        assert_eq!(json["items_status"], "capped");
        assert_eq!(json["omitted_vaults"], 149);
        assert_eq!(json["missing_lists"]["keys"], 149);
        assert_eq!(json["defender"]["alerts_status"], "capped");
        assert_eq!(json["defender"]["omitted_vaults"], 149);
        let out = csv(&cut);
        let summary = out.lines().find(|r| r.starts_with("Summary,")).unwrap();
        assert!(summary.contains(",>=0,>=0,>=0,>=0,>=0,"), "{summary}");
        assert!(summary.contains("149 vaults beyond the limit"), "{summary}");
        let alerts = out.lines().find(|r| r.starts_with("Defender,")).unwrap();
        assert!(alerts.contains(",OpenAlerts,>=0,"), "{alerts}");
        assert!(alerts.contains("149 vaults beyond the limit"), "{alerts}");
        assert_eq!(build(1).posture_label, "Strong");
        assert!(
            csv(&cut).contains("CUT OFF: only the first 1 of 150 vaults by name"),
            "{}",
            csv(&cut)
        );
        assert!(!csv(&build(1)).contains("only the first"));
    }

    #[test]
    fn capped_reports_keep_known_values_and_both_kinds_of_missing_coverage() {
        let now = 1_760_000_000;
        let vaults = ["kv-a", "kv-b"].map(|name| make_vault(name, "prod", true, true, true));
        let skipped = [
            Skipped {
                vault: "kv-a".into(),
                reason: "No role".into(),
                missing_lists: vec!["keys", "certificates"],
            },
            Skipped {
                vault: "kv-b".into(),
                reason: "Timed out".into(),
                missing_lists: vec![],
            },
        ];
        let item = make_item("kv-a", "expired", ItemType::Secret, Some(now - DAY), now);
        let snap = OrgSnapshot::build(
            &vaults,
            &[item],
            &skipped,
            3,
            Thresholds::default(),
            &all_read(),
            now,
        );
        assert_eq!(snap.tally(snap.expired), "≥1");
        assert_eq!(
            snap.home_counts(),
            "≥1 secret, certificates not read and keys not read"
        );
        assert_eq!(
            snap.actions[0].title,
            "Replace or disable at least 1 expired credential"
        );
        let json = serde_json::to_value(&snap).unwrap();
        assert_eq!(json["items_status"], "capped");
        assert_eq!(json["partial_vaults"], 1);
        assert_eq!(json["unread_vaults"], 1);
        assert_eq!(json["omitted_vaults"], 1);
        assert_eq!(json["missing_lists"]["secrets"], 2);
        assert_eq!(json["missing_lists"]["keys"], 3);
        assert_eq!(json["vault_rows"][0]["items_status"], "partial");
        assert_eq!(json["vault_rows"][1]["items_status"], "unread");
        let csv = to_csv(&snap, &plain_options(), "now");
        let summary = csv.lines().find(|r| r.starts_with("Summary,")).unwrap();
        assert!(summary.contains(",>=1,>=1,>=0,"), "{summary}");
        assert!(
            summary.contains("CUT OFF") && summary.contains("PARTLY READ"),
            "{summary}"
        );
    }

    #[test]
    fn a_group_name_is_encoded_in_its_link() {
        let g = EnvGroupSummary {
            name: "R&D".into(),
            vaults: Vec::new(),
            total_items: 0,
            expired_or_soon: 0,
            items_status: ReadStatus::Empty,
            unread: 0,
        };
        assert_eq!(g.url(), "/environments?group=R%26D");
    }
}
