//! Vault health: how each vault is set up, as pass, warn or unknown.
//!
//! The checks are plain functions over what was read, so they can be
//! tested without Azure. A check that couldn't be read is Unknown with the
//! reason, never a pass.

use std::collections::BTreeMap;

use crate::azure::audit::AuditSinks;
use crate::azure::vaults::Vault;
use crate::config::Thresholds;
use crate::csv::CsvWriter;
use crate::defender::{PlanState, VaultDefender};
use crate::expiry::Item;

/// The result of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    Pass,
    Warn,
    Unknown,
}

impl Status {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Pass => "Pass",
            Self::Warn => "Warn",
            Self::Unknown => "Unknown",
        }
    }

    /// The badge class (design.md, Badges).
    pub(crate) fn css(self) -> &'static str {
        match self {
            Self::Pass => "badge-ok",
            Self::Warn => "badge-warn",
            Self::Unknown => "badge-muted",
        }
    }
}

/// The checks, in the order they're shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    AuditLogs,
    Rbac,
    SoftDelete,
    PurgeProtection,
    Network,
    PrivateEndpoint,
    SecretExpiry,
    CertRenewal,
    KeyRotation,
    Owners,
    ExpiringSoon,
    NotCycled,
    Defender,
}

impl Kind {
    /// Needs a call per item, so it is checked for one vault at a time.
    pub(crate) fn one_vault_only(self) -> bool {
        matches!(self, Kind::CertRenewal | Kind::KeyRotation)
    }

    pub(crate) const ALL: [Kind; 13] = [
        Kind::AuditLogs,
        Kind::Rbac,
        Kind::SoftDelete,
        Kind::PurgeProtection,
        Kind::Network,
        Kind::PrivateEndpoint,
        Kind::SecretExpiry,
        Kind::CertRenewal,
        Kind::KeyRotation,
        Kind::Owners,
        Kind::ExpiringSoon,
        Kind::NotCycled,
        Kind::Defender,
    ];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::AuditLogs => "Audit logs",
            Self::Rbac => "Azure RBAC",
            Self::SoftDelete => "Soft delete",
            Self::PurgeProtection => "Purge protection",
            Self::Network => "Network access",
            Self::PrivateEndpoint => "Private endpoint",
            Self::SecretExpiry => "Secret expiry",
            Self::CertRenewal => "Certificate renewal",
            Self::KeyRotation => "Key rotation",
            Self::Owners => "Owners",
            Self::ExpiringSoon => "Expiring soon",
            Self::NotCycled => "Old values",
            Self::Defender => "Defender for Key Vault",
        }
    }

    /// True for the checks read from the vault itself or its diagnostic
    /// settings, rather than from Resource Graph.
    pub(crate) fn needs_read(self) -> bool {
        matches!(
            self,
            Self::AuditLogs
                | Self::SecretExpiry
                | Self::CertRenewal
                | Self::KeyRotation
                | Self::ExpiringSoon
                | Self::NotCycled
        )
    }

    /// Microsoft's guide for the setting.
    pub(crate) fn guide(self) -> &'static str {
        match self {
            Self::AuditLogs => "https://learn.microsoft.com/azure/key-vault/general/logging",
            Self::Rbac => "https://learn.microsoft.com/azure/key-vault/general/rbac-migration",
            Self::SoftDelete => {
                "https://learn.microsoft.com/azure/key-vault/general/soft-delete-overview"
            }
            Self::PurgeProtection => {
                "https://learn.microsoft.com/azure/key-vault/general/soft-delete-overview#purge-protection"
            }
            Self::Network => "https://learn.microsoft.com/azure/key-vault/general/network-security",
            Self::PrivateEndpoint => {
                "https://learn.microsoft.com/azure/key-vault/general/private-link-service"
            }
            Self::SecretExpiry => {
                "https://learn.microsoft.com/azure/key-vault/secrets/secrets-best-practices"
            }
            Self::CertRenewal => {
                "https://learn.microsoft.com/azure/key-vault/certificates/overview-renew-certificate"
            }
            Self::KeyRotation => {
                "https://learn.microsoft.com/azure/key-vault/keys/how-to-configure-key-rotation"
            }
            Self::Owners => {
                "https://learn.microsoft.com/azure/azure-resource-manager/management/tag-resources"
            }
            Self::ExpiringSoon => {
                "https://learn.microsoft.com/azure/key-vault/general/event-grid-overview"
            }
            Self::NotCycled => {
                "https://learn.microsoft.com/azure/key-vault/secrets/tutorial-rotation"
            }
            Self::Defender => {
                "https://learn.microsoft.com/azure/defender-for-cloud/defender-for-key-vault-introduction"
            }
        }
    }
}

/// One check on one vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Finding {
    pub(crate) kind: Kind,
    pub(crate) status: Status,
    /// For a warning: why it matters and what to do, in one sentence. For
    /// unknown: why it couldn't be checked. Empty for a pass.
    pub(crate) detail: String,
    /// A per-item check left for the one-vault view. Unknown, but not
    /// listed as something to look into.
    pub(crate) deferred: bool,
    /// A known problem can coexist with gaps in the same check.
    pub(crate) partial_warning: bool,
}

impl Finding {
    /// A warning's two halves: what is wrong, and what to do about it. What
    /// couldn't be checked has only the first.
    pub(crate) fn halves(&self) -> (&str, &str) {
        match self.status {
            Status::Warn => self.detail.rsplit_once(": ").unwrap_or((&self.detail, "")),
            _ => (&self.detail, ""),
        }
    }

    fn pass(kind: Kind) -> Self {
        Self {
            kind,
            status: Status::Pass,
            detail: String::new(),
            deferred: false,
            partial_warning: false,
        }
    }
    fn warn(kind: Kind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            status: Status::Warn,
            detail: detail.into(),
            deferred: false,
            partial_warning: false,
        }
    }
    fn with_partial_read(mut self, partial: bool) -> Self {
        self.partial_warning = partial && self.status == Status::Warn;
        self
    }

    fn unknown(kind: Kind, why: impl Into<String>) -> Self {
        Self {
            kind,
            status: Status::Unknown,
            detail: why.into(),
            deferred: false,
            partial_warning: false,
        }
    }
}

/// How many items in a vault fail a check, or why they couldn't be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Count {
    /// All items were checked. The number is how many fail.
    Complete(usize),
    /// Only checked items can pass or fail. The rest either failed to
    /// return a policy or were never requested because of the limit.
    Partial {
        failing: usize,
        checked: usize,
        unread: BTreeMap<String, usize>,
        past_cap: usize,
    },
    /// Couldn't be read, with the reason in plain words.
    Failed(String),
    /// Left for the one-vault view.
    Deferred,
}

/// What was read from one vault, besides Resource Graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reads {
    /// Where audit logs go, or why the settings couldn't be read.
    pub(crate) audit: Result<AuditSinks, String>,
    pub(crate) secrets_without_expiry: Count,
    pub(crate) certs_not_renewing: Count,
    pub(crate) keys_without_rotation: Count,
    /// Expired, expiring and long-unchanged items, or why the vault's
    /// lists couldn't be read.
    pub(crate) lifecycle: Result<Lifecycle, String>,
    /// What Defender for Key Vault says about it.
    pub(crate) defender: VaultDefender,
    /// The vault wasn't read at all (too slow, out of time). The checks
    /// that need a read are Unknown with this reason as it stands.
    pub(crate) not_read: Option<String>,
}

impl Reads {
    /// Nothing beyond Resource Graph was read, for this reason.
    pub(crate) fn none(why: &str) -> Self {
        Self {
            audit: Err(why.to_owned()),
            secrets_without_expiry: Count::Failed(why.to_owned()),
            certs_not_renewing: Count::Failed(why.to_owned()),
            keys_without_rotation: Count::Failed(why.to_owned()),
            lifecycle: Err(why.to_owned()),
            defender: VaultDefender::default(),
            not_read: Some(why.to_owned()),
        }
    }
}

/// The lifecycle counts for one vault's enabled items, other than the
/// secrets and keys a certificate manages (they change with it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Lifecycle {
    pub(crate) expired: usize,
    /// Expire within `thresholds.expiry_warn_days`, not yet expired.
    pub(crate) expiring: usize,
    /// No new value in more than `thresholds.stale_after_days`.
    pub(crate) stale: usize,
    pub(crate) thresholds: Thresholds,
    /// Some of its lists couldn't be read, in plain words, when that is so.
    pub(crate) partly: Option<String>,
}

impl Lifecycle {
    /// Count `items` as of `now`.
    pub(crate) fn of(items: &[Item], t: Thresholds, partly: Option<String>, now: i64) -> Self {
        let warn = i64::from(t.expiry_warn_days);
        let mut out = Self {
            expired: 0,
            expiring: 0,
            stale: 0,
            thresholds: t,
            partly,
        };
        for i in items.iter().filter(|i| i.enabled && !i.managed) {
            match i.expires {
                Some(e) if e <= now => out.expired += 1,
                Some(e) if crate::dates::within_days(e, now, warn) => out.expiring += 1,
                _ => {}
            }
            if crate::age::is_stale(i.created, t.stale_after_days, now) {
                out.stale += 1;
            }
        }
        out
    }
}

/// "1 item", "3 items".
fn items(n: usize) -> String {
    if n == 1 {
        "1 item".into()
    } else {
        format!("{n} items")
    }
}

fn lifecycle_findings(l: &Result<Lifecycle, String>) -> [Finding; 2] {
    let l = match l {
        Ok(l) => l,
        Err(why) => {
            let f = |k| {
                Finding::unknown(
                    k,
                    format!("Couldn't list what's in it: {}", lower_first(why)),
                )
            };
            return [f(Kind::ExpiringSoon), f(Kind::NotCycled)];
        }
    };
    let partly = l
        .partly
        .as_deref()
        .map(|p| format!(" ({})", lower_first(p)))
        .unwrap_or_default();
    let days = crate::text::days(l.thresholds.expiry_warn_days);
    let expiring = if l.expired + l.expiring > 0 {
        let what = match (l.expired, l.expiring) {
            (0, n) => format!(
                "{} {} within {days}",
                items(n),
                if n == 1 { "expires" } else { "expire" }
            ),
            (n, 0) => format!(
                "{} {} expired",
                items(n),
                if n == 1 { "has" } else { "have" }
            ),
            (x, n) => format!(
                "{} expired and {n} more {} within {days}",
                items(x),
                if n == 1 { "expires" } else { "expire" }
            ),
        };
        Finding::warn(
            Kind::ExpiringSoon,
            format!("{what}{partly}: renew or replace each one before the apps that use it fail"),
        )
    } else if let Some(p) = &l.partly {
        Finding::unknown(
            Kind::ExpiringSoon,
            format!("{p}. No issues found in the lists read"),
        )
    } else {
        Finding::pass(Kind::ExpiringSoon)
    };
    let cycled = if l.stale > 0 {
        Finding::warn(
            Kind::NotCycled,
            format!(
                "{} {} had a new value in {}{partly}: rotate each one, or move the apps that use it to managed identities",
                items(l.stale),
                if l.stale == 1 { "hasn't" } else { "haven't" },
                crate::age::stale_phrase(l.thresholds.stale_after_days),
            ),
        )
    } else if let Some(p) = &l.partly {
        Finding::unknown(
            Kind::NotCycled,
            format!("{p}. No issues found in the lists read"),
        )
    } else {
        Finding::pass(Kind::NotCycled)
    };
    [expiring, cycled].map(|finding| finding.with_partial_read(l.partly.is_some()))
}

fn defender(d: &VaultDefender) -> Finding {
    const FIX_PLAN: &str =
        "turn on the Key Vault plan in Microsoft Defender for Cloud for its subscription";
    if let Ok(c) = &d.open
        && c.total() > 0
    {
        let n = c.total();
        let (missing, partial) = match &d.plan {
            PlanState::Unknown(why) => (format!(", plan unknown ({})", lower_first(why)), true),
            PlanState::Off => (
                format!(", and Defender for Key Vault is off: {FIX_PLAN}"),
                false,
            ),
            PlanState::On => (String::new(), false),
        };
        return Finding::warn(
            Kind::Defender,
            format!(
                "Defender has {n} open alert{} on it ({}{missing}): look into each one on the Defender alerts page",
                if n == 1 { "" } else { "s" },
                c.breakdown(),
            ),
        )
        .with_partial_read(partial);
    }
    match (&d.plan, &d.open) {
        (PlanState::Off, Err(why)) => Finding::warn(
            Kind::Defender,
            format!(
                "Defender for Key Vault is off and its alerts couldn't be read ({}): {FIX_PLAN}",
                lower_first(why)
            ),
        )
        .with_partial_read(true),
        (PlanState::Off, Ok(_)) => Finding::warn(
            Kind::Defender,
            format!(
                "Defender for Key Vault is off, so unusual access such as secrets being listed and read in bulk goes unnoticed: {FIX_PLAN}"
            ),
        ),
        (PlanState::On, Ok(_)) => Finding::pass(Kind::Defender),
        (PlanState::On, Err(why)) => Finding::unknown(
            Kind::Defender,
            format!(
                "Defender for Key Vault is on, but its alerts couldn't be read: {}",
                lower_first(why)
            ),
        ),
        (PlanState::Unknown(why), Err(alerts)) if alerts != why => Finding::unknown(
            Kind::Defender,
            format!(
                "Couldn't tell whether Defender for Key Vault is on: {}. Alerts couldn't be read: {}",
                lower_first(why),
                lower_first(alerts)
            ),
        ),
        (PlanState::Unknown(why), _) => Finding::unknown(
            Kind::Defender,
            format!(
                "Couldn't tell whether Defender for Key Vault is on: {}",
                lower_first(why)
            ),
        ),
    }
}

/// Words for a count check.
struct Words {
    /// "certificate", "certificates": what was listed.
    noun: (&'static str, &'static str),
    /// "1 key won't rotate", "3 keys won't rotate".
    failing: fn(usize) -> String,
    /// Why it matters and what to do, after a colon.
    fix: &'static str,
}

/// Why one kind of item, or some of them, couldn't be read. Somebody with a
/// role on the vault may have none for these.
fn why_not(why: &str) -> String {
    if why == crate::azure::fanout::NO_ROLE {
        crate::azure::fanout::NOT_FOR_THEM.to_owned()
    } else {
        lower_first(why)
    }
}

fn count_check(kind: Kind, c: &Count, w: &Words, deferred_why: &str) -> Finding {
    match c {
        Count::Deferred => Finding {
            deferred: true,
            ..Finding::unknown(kind, deferred_why)
        },
        Count::Failed(why) => Finding::unknown(
            kind,
            format!("Couldn't list its {}: {}", w.noun.1, why_not(why)),
        ),
        Count::Complete(0) => Finding::pass(kind),
        Count::Complete(n) => Finding::warn(kind, format!("{}: {}", (w.failing)(*n), w.fix)),
        Count::Partial {
            failing,
            checked,
            unread,
            past_cap,
        } => {
            let attempted = checked + unread.values().sum::<usize>();
            let total = attempted + past_cap;
            let mut coverage = format!("{checked} of {total} checked");
            for (why, n) in unread {
                let noun = if *n == 1 { w.noun.0 } else { w.noun.1 };
                coverage.push_str(&format!(
                    ", {n} {noun} couldn't be checked: {}",
                    why_not(why)
                ));
            }
            if *past_cap > 0 {
                coverage.push_str(&format!(", {past_cap} past the limit of {attempted}"));
            }
            if *failing > 0 {
                Finding::warn(
                    kind,
                    format!("{} ({coverage}): {}", (w.failing)(*failing), w.fix),
                )
                .with_partial_read(true)
            } else {
                Finding::unknown(kind, coverage)
            }
        }
    }
}

/// "You don't have..." becomes "you don't have...", for a reason that
/// follows a colon. Names ("Azure", "Key Vault") keep their capital.
pub(crate) fn lower_first(s: &str) -> String {
    if [
        "Azure",
        "Key ",
        "Keyring",
        "Resource Graph",
        "Log Analytics",
        "Defender",
        "Microsoft",
    ]
    .iter()
    .any(|name| s.starts_with(name))
    {
        return s.to_owned();
    }
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_lowercase().chain(c).collect(),
        None => String::new(),
    }
}

/// Every check for one vault.
pub(crate) fn assess(v: &Vault, r: &Reads) -> Vec<Finding> {
    let h = &v.health;
    let mut out = Vec::with_capacity(Kind::ALL.len());

    out.push(match &r.audit {
        Ok(s) if s.any == 0 => Finding::warn(
            Kind::AuditLogs,
            "No diagnostic setting sends its audit logs anywhere, so nobody can see who read or changed what: add one that sends the audit category to a Log Analytics workspace",
        ),
        Ok(_) => Finding::pass(Kind::AuditLogs),
        Err(why) => Finding::unknown(
            Kind::AuditLogs,
            format!("Couldn't read its diagnostic settings: {}", lower_first(why)),
        ),
    });

    out.push(if v.rbac {
        Finding::pass(Kind::Rbac)
    } else {
        Finding::warn(
            Kind::Rbac,
            "It uses access policies, which can't be scoped to one secret and are managed apart from your other Azure roles: move it to Azure RBAC",
        )
    });

    out.push(match h.soft_delete {
        Some(true) => Finding::pass(Kind::SoftDelete),
        Some(false) => Finding::warn(
            Kind::SoftDelete,
            "A deleted secret, certificate or key is gone at once and can't be recovered: turn soft delete on",
        ),
        None => Finding::unknown(
            Kind::SoftDelete,
            "Azure didn't say whether soft delete is on: check the vault's properties in the portal",
        ),
    });

    // Azure leaves enablePurgeProtection out until it's turned on, and it
    // can't be turned off, so missing means off.
    out.push(if v.purge_protection {
        Finding::pass(Kind::PurgeProtection)
    } else {
        Finding::warn(
            Kind::PurgeProtection,
            "Anyone allowed to purge can destroy a deleted item before its retention period ends: turn purge protection on (it can't be turned off again)",
        )
    });

    out.push(network(h));
    out.push(private_endpoint(h));

    out.push(count_check(
        Kind::SecretExpiry,
        &r.secrets_without_expiry,
        &Words {
            noun: ("secret", "secrets"),
            failing: |n| {
                if n == 1 {
                    "1 enabled secret has no expiry date".into()
                } else {
                    format!("{n} enabled secrets have no expiry date")
                }
            },
            fix: "without one nothing prompts a change, so set an expiry",
        },
        "",
    ));
    out.push(count_check(
        Kind::CertRenewal,
        &r.certs_not_renewing,
        &Words {
            noun: ("certificate", "certificates"),
            failing: |n| {
                if n == 1 {
                    "1 certificate doesn't renew automatically".into()
                } else {
                    format!("{n} certificates don't renew automatically")
                }
            },
            fix: "a certificate lapses unless it is renewed or replaced, so turn renewal on or plan its replacement",
        },
        "Needs a call per certificate, so it's checked when you pick this vault on its own",
    ));
    out.push(count_check(
        Kind::KeyRotation,
        &r.keys_without_rotation,
        &Words {
            noun: ("key", "keys"),
            failing: |n| {
                if n == 1 {
                    "1 key has no rotation policy that works".into()
                } else {
                    format!("{n} keys have no rotation policy that works")
                }
            },
            fix: "without one a key changes only when someone rotates it (one that goes by the expiry date does nothing for a key with none), so set a policy",
        },
        "Needs a call per key, so it's checked when you pick this vault on its own",
    ));
    out.push(owners(&v.tags));
    out.extend(lifecycle_findings(&r.lifecycle));
    out.push(defender(&r.defender));
    if let Some(why) = &r.not_read {
        // One left for the vault's own page was never tried.
        for f in out
            .iter_mut()
            .filter(|f| f.kind.needs_read() && !f.deferred)
        {
            *f = Finding::unknown(f.kind, why.clone());
        }
    }
    out
}

/// The vault's `keyring-owners` ARM tag names at least one address.
/// Keyring never sets it: it needs ARM write access Keyring doesn't ask for.
fn owners(tags: &std::collections::BTreeMap<String, String>) -> Finding {
    const WHERE: &str = "set the keyring-owners tag to their addresses, separated by commas, in the vault's Tags blade in the portal or with az tag update";
    match crate::owner::vault_tag(tags) {
        None => Finding::warn(
            Kind::Owners,
            format!(
                "It has no keyring-owners tag, so nobody is named to look after it or to ask for access: {WHERE}"
            ),
        ),
        Some(t) if t.trim().is_empty() => Finding::warn(
            Kind::Owners,
            format!(
                "Its keyring-owners tag is empty, so nobody is named to look after it or to ask for access: {WHERE}"
            ),
        ),
        Some(_) if crate::owner::vault_owners(tags).is_empty() => Finding::warn(
            Kind::Owners,
            format!(
                "Its keyring-owners tag holds no plain email address, so Keyring can't tell anyone about it: {WHERE}"
            ),
        ),
        Some(_) => Finding::pass(Kind::Owners),
    }
}

/// Public network access off, or the firewall denying by default, passes.
fn network(h: &crate::azure::vaults::HealthProps) -> Finding {
    match h.network_restricted() {
        Some(true) => return Finding::pass(Kind::Network),
        Some(false) => {
            return Finding::warn(
                Kind::Network,
                "Anyone on the internet can reach it, so only sign-in and roles stand in the way (Keyring doesn't read network security perimeters): turn public network access off or set the firewall to deny by default",
            );
        }
        None => {}
    }
    let shown = [h.public_access.as_deref(), h.default_action.as_deref()]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(", ");
    Finding::unknown(
        Kind::Network,
        format!("Its network setting ({shown}) isn't one Keyring knows: check it in the portal"),
    )
}

fn private_endpoint(h: &crate::azure::vaults::HealthProps) -> Finding {
    if h.has_approved_private_endpoint() {
        return Finding::pass(Kind::PrivateEndpoint);
    }
    let statuses = &h.private_endpoints;
    if statuses.is_empty() && h.public_access_off() {
        return Finding::warn(
            Kind::PrivateEndpoint,
            "It has no private endpoint and its public access is off, so only the Azure services that its firewall trusts can reach it: add a private endpoint for your own apps",
        );
    }
    if statuses.is_empty() {
        return Finding::warn(
            Kind::PrivateEndpoint,
            "It has no private endpoint, so apps in your Azure networks reach it over its public address: add a private endpoint",
        );
    }
    let shown: Vec<&str> = statuses
        .iter()
        .map(|s| {
            if s.is_empty() {
                "no status"
            } else {
                s.as_str()
            }
        })
        .collect();
    Finding::warn(
        Kind::PrivateEndpoint,
        format!(
            "None of its private endpoints is approved ({}), so none carries traffic: approve one or remove them",
            shown.join(", ")
        ),
    )
}

/// One vault's row: its name and where it lives, then each check.
#[derive(Debug, Clone)]
pub(crate) struct Row {
    pub(crate) vault: String,
    pub(crate) subscription: String,
    pub(crate) resource_group: String,
    /// The `keyring-owners` ARM tag, for the page.
    pub(crate) owners: crate::owner::Display,
    pub(crate) findings: Vec<Finding>,
}

impl Row {
    /// What to look at in this vault: what warns, and what couldn't be read.
    pub(crate) fn issues(&self) -> Vec<&Finding> {
        self.findings
            .iter()
            .filter(|f| f.status != Status::Pass && !f.deferred)
            .collect()
    }

    pub(crate) fn new(v: &Vault, r: &Reads) -> Self {
        Self {
            vault: v.name.clone(),
            subscription: v.subscription_name.clone(),
            resource_group: v.resource_group.clone(),
            owners: crate::owner::vault_display(&v.tags),
            findings: assess(v, r),
        }
    }
}

/// CSV, one line per vault and check. Every text field is formula-guarded.
pub(crate) fn to_csv(rows: &[Row]) -> String {
    let mut w = crate::expiry::CsvWriter::with_header(
        "Vault,Subscription,Resource group,Owners,Check,Result,Detail,Guide\r\n",
        rows.len() * 13 * 128,
    );
    for r in rows {
        let owners = owners_text(r);
        for f in &r.findings {
            w.field(&r.vault);
            w.field(&r.subscription);
            w.field(&r.resource_group);
            w.field(&owners);
            w.raw(f.kind.label());
            w.raw(f.status.label());
            if f.partial_warning {
                w.field(&format!("PARTLY READ. {}", f.detail));
            } else {
                w.field(&f.detail);
            }
            w.raw(if f.status == Status::Pass {
                ""
            } else {
                f.kind.guide()
            });
            w.end_row();
        }
    }
    w.into_string()
}

/// A vault's named owners for the CSV: every entry, separated by "; ".
fn owners_text(r: &Row) -> String {
    r.owners
        .entries
        .iter()
        .map(|e| e.text())
        .collect::<Vec<_>>()
        .join("; ")
}

/// A line for something the export leaves out, so it can't pass for a
/// full report. The status sits in the Result column.
pub(crate) fn coverage_row(vault: &str, status: &'static str, reason: &str) -> String {
    let mut w = CsvWriter::with_header("", vault.len() + reason.len() + 24);
    w.field(vault);
    for _ in 0..4 {
        w.raw("");
    }
    w.raw(status);
    w.field(reason);
    w.raw("");
    w.end_row();
    w.into_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400;
    use crate::azure::vaults::HealthProps;
    use crate::defender::SeverityCounts;
    use crate::expiry::ItemType;

    fn vault() -> Vault {
        Vault {
            id: "/subscriptions/s/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv".into(),
            name: "kv".into(),
            resource_group: "rg".into(),
            subscription_id: "s".into(),
            subscription_name: "Prod".into(),
            location: "australiaeast".into(),
            tags: [("keyring-owners".to_owned(), "ops@example.com".to_owned())].into(),
            rbac: true,
            purge_protection: true,
            health: HealthProps {
                soft_delete: Some(true),
                public_access: Some("Disabled".into()),
                default_action: Some("Deny".into()),
                private_endpoints: vec!["Approved".into()],
            },
        }
    }

    const SINKS: AuditSinks = AuditSinks {
        any: 1,
        workspaces: 0,
    };
    const NO_SINKS: AuditSinks = AuditSinks {
        any: 0,
        workspaces: 0,
    };

    fn reads() -> Reads {
        Reads {
            audit: Ok(SINKS),
            secrets_without_expiry: Count::Complete(0),
            certs_not_renewing: Count::Complete(0),
            keys_without_rotation: Count::Complete(0),
            lifecycle: Ok(Lifecycle {
                expired: 0,
                expiring: 0,
                stale: 0,
                thresholds: Thresholds::default(),
                partly: None,
            }),
            defender: VaultDefender {
                plan: PlanState::On,
                open: Ok(SeverityCounts::default()),
            },
            not_read: None,
        }
    }

    fn get(v: &Vault, r: &Reads, k: Kind) -> Finding {
        assess(v, r).into_iter().find(|f| f.kind == k).unwrap()
    }

    #[test]
    fn a_well_set_vault_passes_everything() {
        let f = assess(&vault(), &reads());
        assert_eq!(f.len(), Kind::ALL.len());
        assert!(f.iter().all(|f| f.status == Status::Pass), "{f:?}");
    }

    /// Vault health gives advice once for many vaults, so a warning has to
    /// come apart into what is wrong and what to do.
    #[test]
    fn every_warning_says_what_is_wrong_then_what_to_do() {
        let mut v = vault();
        v.tags.clear();
        (v.rbac, v.purge_protection) = (false, false);
        v.health = HealthProps {
            soft_delete: Some(false),
            private_endpoints: vec!["Pending".into()],
            ..Default::default()
        };
        let some = || Count::Partial {
            failing: 2,
            checked: 3,
            unread: BTreeMap::from([("You don't have a role: ask for one".into(), 1)]),
            past_cap: 0,
        };
        let mut r = reads();
        r.audit = Ok(NO_SINKS);
        r.secrets_without_expiry = some();
        r.certs_not_renewing = some();
        r.keys_without_rotation = some();
        r.lifecycle = Ok(Lifecycle {
            expired: 1,
            expiring: 2,
            stale: 3,
            thresholds: Thresholds::default(),
            partly: Some("Its keys: not listed".into()),
        });
        r.defender.plan = PlanState::Off;
        let all = assess(&v, &r);
        assert_eq!(all.len(), Kind::ALL.len());
        for f in &all {
            assert_eq!(f.status, Status::Warn, "{f:?}");
            let (wrong, what) = f.halves();
            assert!(wrong.starts_with(|c: char| !c.is_lowercase()), "{wrong}");
            assert!(what.starts_with(char::is_lowercase), "{what}");
            assert!(!what.contains("ask for one"), "{what}");
            assert_eq!(f.detail, format!("{wrong}: {what}"));
        }
        // One that couldn't be checked has a reason and no advice.
        r.audit = Err("You need Reader on it: ask".into());
        let f = get(&v, &r, Kind::AuditLogs);
        assert_eq!(f.halves(), (f.detail.as_str(), ""));
    }

    #[test]
    fn audit_logs() {
        let mut r = reads();
        r.audit = Ok(NO_SINKS);
        let f = get(&vault(), &r, Kind::AuditLogs);
        assert_eq!(f.status, Status::Warn);
        assert!(f.detail.contains("audit category"));
        r.audit = Err("You need Reader on the vault".into());
        let f = get(&vault(), &r, Kind::AuditLogs);
        assert_eq!(f.status, Status::Unknown);
        assert_eq!(
            f.detail,
            "Couldn't read its diagnostic settings: you need Reader on the vault"
        );
    }

    #[test]
    fn access_model_soft_delete_and_purge_protection() {
        let mut v = vault();
        v.rbac = false;
        v.purge_protection = false;
        v.health.soft_delete = Some(false);
        assert_eq!(get(&v, &reads(), Kind::Rbac).status, Status::Warn);
        assert_eq!(
            get(&v, &reads(), Kind::PurgeProtection).status,
            Status::Warn
        );
        assert_eq!(get(&v, &reads(), Kind::SoftDelete).status, Status::Warn);
        v.health.soft_delete = None;
        assert_eq!(
            get(&v, &reads(), Kind::SoftDelete).status,
            Status::Unknown,
            "never a guessed pass"
        );
    }

    #[test]
    fn network_access() {
        let hp = |p: Option<&str>, d: Option<&str>| crate::azure::vaults::HealthProps {
            public_access: p.map(str::to_owned),
            default_action: d.map(str::to_owned),
            ..Default::default()
        };
        let s = |p: Option<&str>, d: Option<&str>| network(&hp(p, d)).status;
        assert_eq!(s(Some("Disabled"), None), Status::Pass);
        assert_eq!(s(Some("Enabled"), Some("Deny")), Status::Pass);
        assert_eq!(s(None, Some("deny")), Status::Pass);
        assert_eq!(s(Some("Enabled"), Some("Allow")), Status::Warn);
        assert_eq!(s(None, None), Status::Warn, "Azure's default is open");
        assert_eq!(s(Some("SecuredByPerimeter"), None), Status::Pass);
        assert_eq!(s(Some("SomethingNew"), None), Status::Unknown);
        assert!(
            network(&hp(Some("SomethingNew"), None))
                .detail
                .contains("SomethingNew")
        );
    }

    #[test]
    fn private_endpoints() {
        let hp = |v: &[&str]| crate::azure::vaults::HealthProps {
            private_endpoints: v.iter().map(|s| (*s).to_owned()).collect(),
            ..Default::default()
        };
        let s = |v: &[&str]| private_endpoint(&hp(v)).status;
        assert_eq!(s(&["Pending", "Approved"]), Status::Pass);
        assert_eq!(s(&[]), Status::Warn);
        assert_eq!(s(&["Pending", ""]), Status::Warn);
        assert!(
            private_endpoint(&hp(&["Rejected"]))
                .detail
                .contains("Rejected")
        );
    }

    #[test]
    fn content_counts() {
        let mut r = reads();
        r.secrets_without_expiry = Count::Complete(1);
        r.certs_not_renewing = Count::Complete(3);
        r.keys_without_rotation = Count::Failed(crate::azure::fanout::NO_ROLE.into());
        let f = assess(&vault(), &r);
        let by = |k: Kind| f.iter().find(|x| x.kind == k).unwrap();
        assert_eq!(by(Kind::SecretExpiry).status, Status::Warn);
        assert!(
            by(Kind::SecretExpiry)
                .detail
                .starts_with("1 enabled secret has")
        );
        assert!(
            by(Kind::CertRenewal)
                .detail
                .starts_with("3 certificates don't")
        );
        let k = by(Kind::KeyRotation);
        assert_eq!(k.status, Status::Unknown);
        assert_eq!(
            k.detail,
            "Couldn't list its keys: you don't have a Key Vault role or access policy for them"
        );
    }

    #[test]
    fn partly_read_counts_are_never_a_pass() {
        let mut r = reads();
        let partial = |failing| Count::Partial {
            failing,
            checked: 198,
            unread: BTreeMap::from([("Took too long to answer".into(), 2)]),
            past_cap: 3,
        };
        r.keys_without_rotation = partial(0);
        let f = get(&vault(), &r, Kind::KeyRotation);
        assert_eq!(f.status, Status::Unknown);
        let coverage = "198 of 203 checked, 2 keys couldn't be checked: took too long to answer, 3 past the limit of 200";
        assert_eq!(f.detail, coverage);
        r.keys_without_rotation = partial(1);
        let f = get(&vault(), &r, Kind::KeyRotation);
        assert_eq!(f.status, Status::Warn);
        assert!(f.partial_warning && f.halves().0.contains(coverage));
        let csv = to_csv(&[Row::new(&vault(), &r)]);
        assert!(csv.contains("PARTLY READ. 1 key") && csv.contains(coverage));
    }

    #[test]
    fn deferred_checks_are_unknown_and_marked() {
        let mut r = reads();
        r.certs_not_renewing = Count::Deferred;
        let f = get(&vault(), &r, Kind::CertRenewal);
        assert_eq!(f.status, Status::Unknown);
        assert!(f.deferred);
        assert!(f.detail.contains("pick this vault"));
        // Not something to look at in this vault: what warns is, and what
        // couldn't be read, and neither what passes nor what was put off.
        r.secrets_without_expiry = Count::Failed("No".into());
        let row = Row::new(&vault(), &r);
        for f in &row.findings {
            let listed = row.issues().iter().any(|i| i.kind == f.kind);
            let wanted = !f.deferred && f.status != Status::Pass;
            assert_eq!(listed, wanted, "{:?} {:?}", f.kind, f.status);
        }
        assert!(row.findings.iter().any(|f| f.status == Status::Pass));
        assert!(row.issues().iter().any(|f| f.status == Status::Unknown));
    }

    #[test]
    fn nothing_read_leaves_the_resource_graph_checks() {
        let mut r = Reads::none("Took too long to answer");
        // Defender comes from Resource Graph, so the route fills it in
        // for a vault that wasn't read.
        r.defender = reads().defender;
        let f = assess(&vault(), &r);
        for x in &f {
            if x.kind.needs_read() {
                assert_eq!(x.status, Status::Unknown, "{:?}", x.kind);
                assert_eq!(x.detail, "Took too long to answer");
                assert!(!x.deferred);
            } else {
                assert_eq!(x.status, Status::Pass, "{:?}", x.kind);
            }
        }
    }

    #[test]
    fn csv_guards_formulas_and_links_guides() {
        let mut v = vault();
        v.name = "=cmd".into();
        v.resource_group = "+rg".into();
        v.rbac = false;
        let csv = to_csv(&[Row::new(&v, &reads())]);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(
            lines[0],
            "Vault,Subscription,Resource group,Owners,Check,Result,Detail,Guide"
        );
        assert_eq!(lines.len(), 1 + Kind::ALL.len());
        assert!(lines[1].starts_with("'=cmd,Prod,'+rg,"), "{}", lines[1]);
        assert!(lines[1].contains(",Audit logs,Pass,,"), "{}", lines[1]);
        let rbac = lines.iter().find(|l| l.contains(",Azure RBAC,")).unwrap();
        assert!(rbac.contains(",Warn,"));
        assert!(rbac.ends_with(Kind::Rbac.guide()));
        assert_eq!(
            coverage_row("-x", "NOT READ", "a, b"),
            "'-x,,,,,NOT READ,\"a, b\",\r\n"
        );
    }

    #[test]
    fn vault_owners_tag() {
        let mut v = vault();
        let r = reads();
        v.tags.clear();
        let f = get(&v, &r, Kind::Owners);
        assert_eq!(f.status, Status::Warn);
        assert!(f.detail.contains("no keyring-owners tag") && f.detail.contains("az tag update"));
        v.tags.insert("keyring-owners".into(), "  ".into());
        assert!(get(&v, &r, Kind::Owners).detail.contains("is empty"));
        v.tags
            .insert("keyring-owners".into(), "Platform team".into());
        assert!(get(&v, &r, Kind::Owners).detail.contains("no plain email"));
        v.tags.insert(
            "keyring-owners".into(),
            "Platform team, ops@example.com".into(),
        );
        assert_eq!(get(&v, &r, Kind::Owners).status, Status::Pass);
        // ARM tag names ignore case.
        v.tags.clear();
        v.tags
            .insert("Keyring-Owners".into(), "ops@example.com".into());
        assert_eq!(get(&v, &r, Kind::Owners).status, Status::Pass);
        // Read from Resource Graph, so a vault not read still has it.
        assert_eq!(
            get(&v, &Reads::none("slow"), Kind::Owners).status,
            Status::Pass
        );
    }

    fn item(expires: Option<i64>, created: Option<i64>, enabled: bool, managed: bool) -> Item {
        Item {
            vault: "kv".into(),
            kind: ItemType::Secret,
            name: "x".into(),
            enabled,
            expires,
            not_before: None,
            created,
            content_type: String::new(),
            managed,
            tags: Vec::new(),
        }
    }

    #[test]
    fn lifecycle_counts_follow_the_thresholds() {
        let now = 1_800_000_000;
        let t = Thresholds {
            expiry_warn_days: 14,
            stale_after_days: 90,
        };
        let list = [
            item(Some(now - 1), Some(now), true, false),
            item(Some(now + 10 * DAY), Some(now - 100 * DAY), true, false),
            item(Some(now + 20 * DAY), None, true, false),
            item(Some(now - 1), Some(now - 400 * DAY), false, false),
            item(Some(now - 1), Some(now - 400 * DAY), true, true),
        ];
        let l = Lifecycle::of(&list, t, None, now);
        assert_eq!((l.expired, l.expiring, l.stale), (1, 1, 1));
        let [e, c] = lifecycle_findings(&Ok(l));
        assert_eq!(e.status, Status::Warn);
        assert!(
            e.detail
                .starts_with("1 item expired and 1 more expires within 14 days"),
            "{}",
            e.detail
        );
        assert_eq!(c.status, Status::Warn);
        assert!(
            c.detail
                .starts_with("1 item hasn't had a new value in over 90 days"),
            "{}",
            c.detail
        );

        let clean = Lifecycle::of(&[], t, None, now);
        let [e, c] = lifecycle_findings(&Ok(clean.clone()));
        assert_eq!((e.status, c.status), (Status::Pass, Status::Pass));
        let partly = Lifecycle {
            partly: Some("Its certificates couldn't be read".into()),
            ..clean
        };
        let [e, _] = lifecycle_findings(&Ok(partly));
        assert_eq!(e.status, Status::Unknown, "never a pass on a partial read");
        let [e, _] = lifecycle_findings(&Err("Blocked by the vault's firewall".into()));
        assert_eq!(
            e.detail,
            "Couldn't list what's in it: blocked by the vault's firewall"
        );
    }

    #[test]
    fn defender_plan_and_alerts() {
        let mut counts = SeverityCounts::default();
        counts.add(crate::defender::Severity::High);
        let d = |plan, open| defender(&VaultDefender { plan, open });
        assert_eq!(
            d(PlanState::On, Ok(SeverityCounts::default())).status,
            Status::Pass
        );
        let f = d(PlanState::On, Ok(counts));
        assert_eq!(f.status, Status::Warn);
        assert!(
            f.detail
                .starts_with("Defender has 1 open alert on it (1 high)"),
            "{}",
            f.detail
        );
        let f = d(PlanState::Off, Ok(SeverityCounts::default()));
        assert_eq!(f.status, Status::Warn);
        assert!(f.detail.contains("Defender for Key Vault is off"));
        let f = d(
            PlanState::Unknown("You don't have Security Reader".into()),
            Ok(SeverityCounts::default()),
        );
        assert_eq!(f.status, Status::Unknown);
        assert!(f.detail.ends_with("you don't have Security Reader"));
        assert_eq!(d(PlanState::On, Err("x".into())).status, Status::Unknown);
        let f = d(PlanState::Unknown("Plan unavailable".into()), Ok(counts));
        assert_eq!(
            f.status,
            Status::Warn,
            "an open alert warns whatever the plan read"
        );
        assert!(f.partial_warning && f.detail.contains("plan unavailable"));
        let f = d(PlanState::Off, Err("Alerts unavailable".into()));
        assert_eq!(f.status, Status::Warn);
        assert!(f.partial_warning && f.detail.contains("alerts unavailable"));
    }

    #[test]
    fn defender_warns_about_both_open_alerts_and_plan_off() {
        let mut counts = SeverityCounts::default();
        counts.add(crate::defender::Severity::High);
        let f = defender(&VaultDefender {
            plan: PlanState::Off,
            open: Ok(counts),
        });
        assert_eq!(f.status, Status::Warn);
        assert!(!f.partial_warning, "both reads succeeded: {}", f.detail);
        assert!(
            f.detail.contains("1 open alert"),
            "must mention open alerts: {}",
            f.detail
        );
        assert!(
            f.detail.contains("Defender for Key Vault is off"),
            "must mention plan is off: {}",
            f.detail
        );
        assert!(!f.detail.contains('\u{2014}'), "{}", f.detail);
        assert!(!f.detail.contains(". "), "one sentence: {}", f.detail);
    }

    #[test]
    fn warnings_are_one_sentence_without_em_dashes() {
        let mut v = vault();
        v.rbac = false;
        v.purge_protection = false;
        v.tags.clear();
        v.health = HealthProps {
            soft_delete: Some(false),
            ..HealthProps::default()
        };
        let r = Reads {
            audit: Ok(NO_SINKS),
            secrets_without_expiry: Count::Complete(2),
            certs_not_renewing: Count::Complete(2),
            keys_without_rotation: Count::Complete(2),
            lifecycle: Ok(Lifecycle {
                expired: 1,
                expiring: 2,
                stale: 3,
                thresholds: Thresholds::default(),
                partly: Some("Its keys couldn't be read".into()),
            }),
            defender: VaultDefender {
                plan: PlanState::Off,
                open: Ok(SeverityCounts::default()),
            },
            not_read: None,
        };
        let f = assess(&v, &r);
        assert!(f.iter().all(|x| x.status == Status::Warn), "{f:?}");
        for x in f {
            assert!(!x.detail.contains('\u{2014}'), "{}", x.detail);
            assert!(!x.detail.contains(". "), "one sentence: {}", x.detail);
            assert!(x.kind.guide().starts_with("https://learn.microsoft.com/"));
        }
    }
}
