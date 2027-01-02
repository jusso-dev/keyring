//! Vault health: how every vault the person can see is set up, and its CSV.
//!
//! Resource Graph gives the access model, soft delete, purge protection and
//! network settings. Each vault's diagnostic settings (ARM, Reader) and its
//! secrets list (Key Vault Reader) are read through
//! [`crate::azure::fanout`]. Each vault's three lists are read once, for
//! the expiry, expiring-soon and not-cycled checks. Defender for Key Vault
//! is one Resource Graph read for every vault on the page. Certificate
//! renewal and key rotation need a call per item, so they're only read
//! when one vault is picked.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use askama::Template;
use axum::extract::{Query, State};
use axum::response::IntoResponse;
use serde::Deserialize;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::AppState;
use crate::auth::CurrentSession;
use crate::auth::session::Session;
use crate::azure::audit::{self, AuditSinks};
use crate::azure::certs::CertsApi;
use crate::azure::defender as azure_defender;
use crate::azure::fanout::{self, reason};
use crate::azure::keys::KeysApi;
use crate::azure::secrets::now_ts;
use crate::azure::vaults::{self, Vault, is_valid_vault_name};
use crate::azure::{AzureClient, AzureError};
use crate::config::Thresholds;
use crate::defender::VaultDefender;
use crate::health::{self, Count, Finding, Kind, Lifecycle, Reads, Row, Status};
use crate::routes::assets::render;
use crate::routes::error::{Need, PageError, PageResult, Problem};
use crate::routes::every_vault;
use crate::routes::shell::{Section, Shell};

/// Most vaults checked on one page. More than this, and you pick.
pub(super) const MAX_VAULTS: usize = super::every_vault::MAX_VAULTS;
/// Most certificates, and most keys, given a call each in one vault.
pub(crate) const MAX_ITEM_CHECKS: usize = 200;
/// Per-item calls at once within the one vault.
const ITEM_CONCURRENCY: usize = 6;
/// When the per-item calls stop, from when the vault's read began. Inside
/// the fan-out's limit for the vault however long its lists took, so slow
/// calls leave those two checks unknown and never the whole vault.
const ITEM_DEADLINE: Duration = Duration::from_secs(15);

const ITEMS_OUT_OF_TIME: &str = "Not checked in time";

#[derive(Debug, Default, Deserialize, Clone)]
pub(super) struct HealthFilter {
    /// One vault, or empty for all.
    #[serde(default)]
    pub vault: String,
    /// `1` bypasses the session's 60-second item list cache and reads live
    /// from Key Vault (for checking fixes made in the Azure portal right away).
    #[serde(default)]
    pub fresh: String,
}

impl HealthFilter {
    fn is_fresh(&self) -> bool {
        self.fresh == "1"
    }
}

/// Plain words for an ARM error on the diagnostic settings read. A 403
/// here is the Reader role, not a Key Vault role.
fn arm_reason(e: &AzureError) -> String {
    match e {
        AzureError::Status { status: 403, .. } => {
            "You don't have Reader on it, which is needed to see its diagnostic settings".into()
        }
        AzureError::Unreadable => "Its resource ID isn't one Keyring will use".into(),
        other => reason(other),
    }
}

/// Run `check` on each name, a few at a time, until `deadline`.
/// Group failed reads by reason, separately from items beyond the limit.
async fn per_item<F, Fut>(names: Vec<String>, deadline: Instant, check: F) -> Count
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Result<bool, AzureError>> + Send + 'static,
{
    let total = names.len();
    let past_cap = total.saturating_sub(MAX_ITEM_CHECKS);
    let permits = Arc::new(Semaphore::new(ITEM_CONCURRENCY));
    let mut set = JoinSet::new();
    for name in names.into_iter().take(MAX_ITEM_CHECKS) {
        let work = check(name);
        let permits = permits.clone();
        set.spawn(async move {
            let _permit = permits.acquire_owned().await;
            work.await
        });
    }
    let mut failing = 0;
    let mut unread = BTreeMap::<String, usize>::new();
    loop {
        match tokio::time::timeout_at(deadline, set.join_next()).await {
            Ok(Some(Ok(Ok(true)))) => failing += 1,
            Ok(Some(Ok(Ok(false)))) => {}
            Ok(Some(Ok(Err(e)))) => *unread.entry(reason(&e)).or_default() += 1,
            Ok(Some(Err(_))) => *unread.entry(fanout::TASK_FAILED.into()).or_default() += 1,
            Ok(None) => break,
            Err(_) => {
                *unread.entry(ITEMS_OUT_OF_TIME.into()).or_default() += set.len();
                set.abort_all();
                break;
            }
        }
    }
    if unread.is_empty() && past_cap == 0 {
        return Count::Complete(failing);
    }
    Count::Partial {
        failing,
        checked: total - past_cap - unread.values().sum::<usize>(),
        unread,
        past_cap,
    }
}

/// Everything read from one vault besides Resource Graph. Failures are
/// kept in the result as reasons, so the fan-out only skips a vault that
/// ran out of time. The vault's three lists are read once and used for
/// every check that needs them.
#[allow(clippy::too_many_arguments)]
async fn read_vault(
    azure: AzureClient,
    session: Arc<Session>,
    vault: String,
    urls: (String, String, String),
    per_item_checks: bool,
    fresh: bool,
    thresholds: Thresholds,
    longest: Duration,
) -> ((Reads, Option<Duration>), Option<String>) {
    let deadline = Instant::now() + ITEM_DEADLINE;
    let (management_url, vault_url, vault_id) = urls;
    let generation = session.list_generation();
    let cached = (!fresh)
        .then(|| session.cached_list_with_age(&vault))
        .flatten();
    let cache_age = cached.as_ref().map(|(_, age)| *age);
    let settings = audit::audit_sinks(&azure, &session, &management_url, &vault_id);
    let (sinks, lists) = if cached.is_some() {
        (settings.await, None)
    } else {
        // The lists have less time than the vault does, so that a slow one
        // doesn't take the answer about its audit logs with it. They go on
        // being read when this page stops waiting, and the next one has them.
        let (azure, session, vault) = (azure.clone(), session.clone(), vault.clone());
        let vault_url = vault_url.clone();
        let read = tokio::spawn(tokio::time::timeout(longest * 2, async move {
            let lists = every_vault::read_lists(&azure, &session, vault_url).await;
            let (items, failed) = every_vault::items_of(&vault, &lists);
            if failed.is_empty() {
                session.keep_list_arc(
                    &vault,
                    Arc::new(items),
                    std::time::Instant::now(),
                    generation,
                );
            }
            lists
        }));
        let (sinks, lists) = tokio::join!(settings, tokio::time::timeout(longest * 9 / 10, read));
        (sinks, lists.ok().and_then(Result::ok).and_then(Result::ok))
    };
    let audit = sinks.map_err(|e| arm_reason(&e));
    let (secrets_without_expiry, lifecycle, cert_names, key_names) =
        if let Some((items, _)) = cached {
            let no_exp = items
                .iter()
                .filter(|i| {
                    i.kind == crate::expiry::ItemType::Secret
                        && !i.managed
                        && i.enabled
                        && i.expires.is_none()
                })
                .count();
            let lifecycle = Ok(Lifecycle::of(&items, thresholds, None, now_ts()));
            let certs = Ok(items
                .iter()
                .filter(|i| i.kind == crate::expiry::ItemType::Certificate && i.enabled)
                .map(|i| i.name.clone())
                .filter(|n| crate::routes::vault_ctx::is_valid_object_name(n))
                .collect::<Vec<_>>());
            let keys = Ok(items
                .iter()
                .filter(|i| i.kind == crate::expiry::ItemType::Key && !i.managed && i.enabled)
                .map(|i| (i.name.clone(), i.expires.is_some()))
                .filter(|(n, _)| crate::routes::vault_ctx::is_valid_object_name(n))
                .collect::<HashMap<_, _>>());
            (Count::Complete(no_exp), lifecycle, certs, keys)
        } else if let Some(lists) = lists {
            let secrets_without_expiry = match &lists.secrets {
                Ok(list) => Count::Complete(
                    list.iter()
                        .filter(|s| !s.managed.unwrap_or(false))
                        .filter(|s| s.attributes.is_enabled() && s.attributes.expires.is_none())
                        .count(),
                ),
                Err(e) => Count::Failed(reason(e)),
            };
            let (items, failed) = every_vault::items_of(&vault, &lists);
            let lifecycle = if failed.len() == 3 {
                Err(reason(failed[0].1))
            } else {
                let partly = (!failed.is_empty())
                    .then(|| every_vault::partly_read(&failed, |why| format!(": {why}")));
                Ok(Lifecycle::of(&items, thresholds, partly, now_ts()))
            };
            let cert_names = lists
                .certs
                .as_ref()
                .map(|list| {
                    list.iter()
                        .filter(|c| c.attributes.is_enabled())
                        .map(|c| c.name().to_owned())
                        .filter(|n| crate::routes::vault_ctx::is_valid_object_name(n))
                        .collect::<Vec<_>>()
                })
                .map_err(reason);
            let key_names = lists
                .keys
                .as_ref()
                .map(|list| {
                    list.iter()
                        .filter(|k| !k.managed.unwrap_or(false) && k.attributes.is_enabled())
                        .map(|k| (k.name().to_owned(), k.attributes.expires.is_some()))
                        .filter(|(n, _)| crate::routes::vault_ctx::is_valid_object_name(n))
                        .collect::<HashMap<_, _>>()
                })
                .map_err(reason);
            (secrets_without_expiry, lifecycle, cert_names, key_names)
        } else {
            let slow = || fanout::TOO_SLOW.to_owned();
            (Count::Failed(slow()), Err(slow()), Err(slow()), Err(slow()))
        };
    let (certs_not_renewing, keys_without_rotation) = if per_item_checks {
        tokio::join!(
            certs_not_renewing(
                azure.clone(),
                session.clone(),
                vault_url.clone(),
                cert_names,
                deadline,
            ),
            keys_without_rotation(
                azure.clone(),
                session.clone(),
                vault_url,
                key_names,
                deadline,
            ),
        )
    } else {
        (Count::Deferred, Count::Deferred)
    };
    (
        (
            Reads {
                audit,
                secrets_without_expiry,
                certs_not_renewing,
                keys_without_rotation,
                lifecycle,
                // Filled in from the one Resource Graph read for every vault.
                defender: VaultDefender::default(),
                not_read: None,
            },
            cache_age,
        ),
        None,
    )
}

/// Enabled certificates whose policy has no AutoRenew action.
async fn certs_not_renewing(
    azure: AzureClient,
    session: Arc<Session>,
    vault_url: String,
    names: Result<Vec<String>, String>,
    deadline: Instant,
) -> Count {
    let names = match names {
        Ok(n) => n,
        Err(why) => return Count::Failed(why),
    };
    per_item(names, deadline, |name| {
        let (azure, session, vault_url) = (azure.clone(), session.clone(), vault_url.clone());
        async move {
            let api = CertsApi {
                azure: &azure,
                session: &session,
                vault_url,
            };
            let policy = api.policy(&name).await?;
            Ok(!policy.renews_itself())
        }
    })
    .await
}

/// Enabled keys, other than a certificate's own, that nothing will rotate:
/// with no Rotate action, or one that goes by an expiry date the key doesn't
/// have. `keys` says of each whether it has one.
async fn keys_without_rotation(
    azure: AzureClient,
    session: Arc<Session>,
    vault_url: String,
    keys: Result<HashMap<String, bool>, String>,
    deadline: Instant,
) -> Count {
    let keys = match keys {
        Ok(k) => k,
        Err(why) => return Count::Failed(why),
    };
    let mut names: Vec<String> = keys.keys().cloned().collect();
    names.sort_unstable();
    per_item(names, deadline, |name| {
        let (azure, session, vault_url) = (azure.clone(), session.clone(), vault_url.clone());
        let expires = keys.get(&name).copied().unwrap_or_default();
        async move {
            let api = KeysApi {
                azure: &azure,
                session: &session,
                vault_url,
            };
            let policy = api.rotation_policy(&name).await?;
            Ok(!policy.rotates(expires))
        }
    })
    .await
}

struct Loaded {
    rows: Vec<Row>,
    vault_names: Vec<String>,
    capped: bool,
    unknown_vault: bool,
    per_item_checks: bool,
    cached_vaults: usize,
    oldest_cache_secs: Option<u64>,
}

enum LoadError {
    Azure(AzureError),
    RefreshBusy(u64),
}

async fn load(
    state: &AppState,
    session: &CurrentSession,
    filter: &HealthFilter,
) -> Result<Loaded, LoadError> {
    let fresh = filter.is_fresh();
    let _fresh_guard = if fresh {
        Some(
            state
                .sessions
                .try_start_fresh_health(&session.0.user, &filter.vault)
                .map_err(LoadError::RefreshBusy)?,
        )
    } else {
        None
    };
    let all = vaults::list_vaults(&state.azure, &session.0, &state.config.management_url)
        .await
        .map_err(LoadError::Azure)?;
    // Vault names are unique across Azure; keep the first of any repeat.
    let mut by_name: HashMap<String, Vault> = HashMap::new();
    for v in all {
        if is_valid_vault_name(&v.name) {
            by_name.entry(v.name.clone()).or_insert(v);
        }
    }
    let mut vault_names: Vec<String> = by_name.keys().cloned().collect();
    vault_names.sort();
    let wanted: Vec<String> = if filter.vault.is_empty() {
        vault_names.iter().take(MAX_VAULTS).cloned().collect()
    } else {
        vault_names
            .iter()
            .filter(|n| n.eq_ignore_ascii_case(&filter.vault))
            .cloned()
            .collect()
    };
    let capped = filter.vault.is_empty() && vault_names.len() > MAX_VAULTS;
    let unknown_vault = !filter.vault.is_empty() && wanted.is_empty();
    let per_item_checks = !filter.vault.is_empty();
    let ids: HashMap<String, String> = wanted
        .iter()
        .map(|n| (n.clone(), by_name[n].id.clone()))
        .collect();
    let thresholds = state.config.thresholds();
    // Drop stale cached item lists for all wanted vaults once BEFORE the
    // fan-out starts so a partial failure, 403, or timeout on refresh never
    // leaves pre-refresh cached data behind for subsequent loads or CSVs,
    // without bumping list_generation mid-fanout.
    if fresh {
        for v in &wanted {
            session.0.forget_list(v);
        }
    }
    let (read, defender) = tokio::join!(
        fanout::read_each_within(
            wanted.clone(),
            |vault| {
                let urls = (
                    state.config.management_url.clone(),
                    state.config.vault_url(&vault),
                    ids.get(&vault).cloned().unwrap_or_default(),
                );
                read_vault(
                    state.azure.clone(),
                    session.0.clone(),
                    vault,
                    urls,
                    per_item_checks,
                    fresh,
                    thresholds,
                    state.fanout.vault_timeout,
                )
            },
            state.fanout,
        ),
        azure_defender::read(&state.azure, &session.0, &state.config.management_url),
    );
    let mut cached_vaults = 0usize;
    let mut oldest_cache: Option<Duration> = None;
    let mut reads: HashMap<String, Reads> = read
        .read
        .into_iter()
        .map(|(vault, (r, age))| {
            if let Some(a) = age {
                cached_vaults += 1;
                oldest_cache = Some(oldest_cache.map_or(a, |prev| prev.max(a)));
            }
            (vault, r)
        })
        .collect();
    for s in read.skipped {
        reads.insert(s.vault.clone(), Reads::none(&s.reason));
    }
    if !per_item_checks {
        // Whatever became of a vault's own read, these weren't asked for.
        for r in reads.values_mut() {
            (r.certs_not_renewing, r.keys_without_rotation) = (Count::Deferred, Count::Deferred);
        }
    }
    let rows = wanted
        .iter()
        .map(|n| {
            let v = &by_name[n];
            let mut r = reads
                .remove(n)
                .unwrap_or_else(|| Reads::none(fanout::TASK_FAILED));
            r.defender = defender.for_vault(&v.name, &v.subscription_id);
            Row::new(v, &r)
        })
        .collect();
    Ok(Loaded {
        rows,
        vault_names,
        capped,
        unknown_vault,
        per_item_checks,
        cached_vaults,
        oldest_cache_secs: oldest_cache.map(|d| d.as_secs()),
    })
}

#[derive(Template)]
#[template(path = "vault_health.html")]
struct HealthPage {
    shell: Shell,
    rows: Vec<Row>,
    kinds: [Kind; 13],
    warnings: usize,
    partial_warnings: usize,
    unknowns: usize,
    vault_names: Vec<String>,
    capped: bool,
    unknown_vault: bool,
    per_item_checks: bool,
    filter: HealthFilter,
    csv_url: String,
    refresh_url: String,
    max_vaults: usize,
    max_item_checks: usize,
    expiry_warn_days: u32,
    stale_after_days: u32,
    cached_vaults: usize,
    oldest_cache_secs: Option<u64>,
}

/// What to do about one check.
struct ToDo<'a> {
    kind: Kind,
    /// In how many vaults.
    vaults: usize,
    advice: Vec<Advice<'a>>,
}

/// One piece of advice, and each thing it is for with the vaults that have it.
struct Advice<'a> {
    what: &'a str,
    wrong: Vec<(&'a str, Vec<&'a str>)>,
}

impl<'a> Advice<'a> {
    /// The one thing wrong, when it is the same wherever it is.
    fn only(&self) -> Option<(&'a str, &[&'a str])> {
        match self.wrong.as_slice() {
            [(wrong, vaults)] => Some((wrong, vaults)),
            _ => None,
        }
    }
}

/// Checks that couldn't be made, for one reason, in the same vaults.
struct Unchecked<'a> {
    kinds: Vec<Kind>,
    why: &'a str,
    vaults: Vec<&'a str>,
}

impl Unchecked<'_> {
    fn labels(&self) -> String {
        let labels: Vec<&str> = self.kinds.iter().map(|k| k.label()).collect();
        labels.join(", ")
    }
}

/// The entry of `list` that `key` picks out, added at the end if there isn't
/// one: a grouping that keeps the order things came in.
fn entry<T>(list: &mut Vec<T>, key: impl Fn(&T) -> bool, new: impl FnOnce() -> T) -> &mut T {
    let at = list.iter().position(key).unwrap_or_else(|| {
        list.push(new());
        list.len() - 1
    });
    &mut list[at]
}

impl HealthPage {
    /// What to do, a check at a time, so that advice is given once however
    /// many vaults it is for.
    fn to_do(&self) -> Vec<ToDo<'_>> {
        let mut out: Vec<ToDo<'_>> = Vec::new();
        for (at, kind) in self.kinds.into_iter().enumerate() {
            let warned = self.rows.iter().filter_map(|r| {
                let f = &r.findings[at];
                (f.status == Status::Warn).then_some((r.vault.as_str(), f.halves()))
            });
            let mut advice: Vec<Advice<'_>> = Vec::new();
            let mut vaults = 0;
            for (vault, (wrong, what)) in warned {
                vaults += 1;
                let new = || Advice {
                    what,
                    wrong: Vec::new(),
                };
                let a = entry(&mut advice, |a| a.what == what, new);
                let is = entry(&mut a.wrong, |w| w.0 == wrong, || (wrong, Vec::new()));
                is.1.push(vault);
            }
            if vaults > 0 {
                out.push(ToDo {
                    kind,
                    vaults,
                    advice,
                });
            }
        }
        out
    }

    /// What couldn't be checked. A vault that refuses everything has one
    /// reason for several checks, and several vaults often have the same.
    fn unchecked(&self) -> Vec<Unchecked<'_>> {
        let mut out: Vec<Unchecked<'_>> = Vec::new();
        for r in &self.rows {
            let mut here: Vec<(&str, Vec<Kind>)> = Vec::new();
            let unknown = |f: &&Finding| f.status == Status::Unknown && !f.deferred;
            for f in r.findings.iter().filter(unknown) {
                let why = f.detail.as_str();
                entry(&mut here, |h| h.0 == why, || (why, Vec::new()))
                    .1
                    .push(f.kind);
            }
            for (why, kinds) in here {
                let same = |u: &Unchecked<'_>| u.why == why && u.kinds == kinds;
                let new = || Unchecked {
                    kinds: kinds.clone(),
                    why,
                    vaults: Vec::new(),
                };
                entry(&mut out, same, new).vaults.push(&r.vault);
            }
        }
        out
    }

    /// True when that is all the vaults on a page that has several.
    fn is_all(&self, vaults: impl std::borrow::Borrow<usize>) -> bool {
        let vaults = *vaults.borrow();
        !self.capped && vaults > 1 && vaults == self.rows.len()
    }

    fn cache_age_phrase(&self) -> String {
        match self.oldest_cache_secs {
            Some(0) => "just now".to_owned(),
            Some(s) => format!("{} ago", crate::text::count(s as usize, "second")),
            None => String::new(),
        }
    }
}

fn csv_url(filter: &HealthFilter) -> String {
    format!(
        "/vault-health.csv?vault={}",
        crate::auth::return_to::encode(&filter.vault)
    )
}

fn refresh_url(filter: &HealthFilter) -> String {
    if filter.vault.is_empty() {
        "/vault-health?fresh=1".to_owned()
    } else {
        format!(
            "/vault-health?vault={}&fresh=1",
            crate::auth::return_to::encode(&filter.vault)
        )
    }
}

fn normal_url(filter: &HealthFilter) -> String {
    if filter.vault.is_empty() {
        "/vault-health".to_owned()
    } else {
        format!(
            "/vault-health?vault={}",
            crate::auth::return_to::encode(&filter.vault)
        )
    }
}

fn refresh_busy(shell: Shell, filter: &HealthFilter, wait: u64) -> axum::response::Response {
    crate::audit::set_action(crate::audit::Action::RequestRefused);
    crate::audit::refuse(crate::audit::Refusal::RateLimited);
    let wait = wait.max(1);
    let wait_words = crate::text::count(wait as usize, "second");
    let problem = Problem::new(
        axum::http::StatusCode::TOO_MANY_REQUESTS,
        "Wait a moment before refreshing again",
        format!(
            "Vault health is already refreshing, or was refreshed a moment ago. Wait up to {wait_words} before asking Azure again, or open the page without refreshing to view cached item lists."
        ),
    )
    .leading_to(&normal_url(filter), "Open Vault health");
    let mut res = PageError::new(shell, problem).into_response();
    if let Ok(v) = axum::http::HeaderValue::from_str(&wait.to_string()) {
        res.headers_mut().insert(axum::http::header::RETRY_AFTER, v);
    }
    res
}

pub(super) async fn page(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Query(filter): Query<HealthFilter>,
) -> PageResult {
    let shell = shell.at(Section::Health);
    let loaded = match load(&state, &session, &filter).await {
        Ok(l) => l,
        Err(LoadError::RefreshBusy(wait)) => return Ok(refresh_busy(shell, &filter, wait)),
        Err(LoadError::Azure(e)) => {
            return Err(PageError::new(
                shell,
                Problem::from_azure(&e, Need::ListVaults).returning_to("/vault-health"),
            )
            .into());
        }
    };
    let count = |s: Status| {
        let all = loaded.rows.iter().flat_map(|r| r.issues());
        all.filter(|f| f.status == s).count()
    };
    Ok(render(&HealthPage {
        warnings: count(Status::Warn),
        partial_warnings: loaded
            .rows
            .iter()
            .flat_map(|r| &r.findings)
            .filter(|f| f.partial_warning)
            .count(),
        unknowns: count(Status::Unknown),
        csv_url: csv_url(&filter),
        refresh_url: refresh_url(&filter),
        shell,
        rows: loaded.rows,
        kinds: Kind::ALL,
        vault_names: loaded.vault_names,
        capped: loaded.capped,
        unknown_vault: loaded.unknown_vault,
        per_item_checks: loaded.per_item_checks,
        filter,
        max_vaults: MAX_VAULTS,
        max_item_checks: MAX_ITEM_CHECKS,
        expiry_warn_days: state.config.expiry_warn_days,
        stale_after_days: state.config.stale_after_days,
        cached_vaults: loaded.cached_vaults,
        oldest_cache_secs: loaded.oldest_cache_secs,
    })
    .into_response())
}

pub(super) async fn csv(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Query(filter): Query<HealthFilter>,
) -> PageResult {
    let loaded = match load(&state, &session, &filter).await {
        Ok(l) => l,
        Err(LoadError::RefreshBusy(wait)) => {
            return Ok(refresh_busy(shell.at(Section::Health), &filter, wait));
        }
        Err(LoadError::Azure(e)) => {
            return Err(PageError::new(
                shell.at(Section::Health),
                Problem::from_azure(&e, Need::ListVaults),
            )
            .into());
        }
    };
    let mut body = health::to_csv(&loaded.rows);
    // The export says what it leaves out, so it can't pass for a full report.
    if loaded.unknown_vault {
        body.push_str(&health::coverage_row(
            &filter.vault,
            "NOT READ",
            "Not in the list of vaults you can see",
        ));
    }
    if loaded.capped {
        body.push_str(&health::coverage_row(
            "", "CUT OFF",
            &format!(
                "Only the first {MAX_VAULTS} of {} vaults by name were checked. {} past the limit. Filter by vault to export others",
                loaded.vault_names.len(), loaded.vault_names.len() - MAX_VAULTS
            ),
        ));
    }
    Ok(crate::routes::forms::csv_response(
        "keyring-vault-health.csv",
        body,
    ))
}

/// The audit log column on the vault list: read the diagnostic settings of
/// the vaults on the page, with a short deadline so the list stays quick.
/// A vault missing from the result wasn't checked.
pub(super) async fn audit_status(
    state: &AppState,
    session: &CurrentSession,
    shown: &[Vault],
) -> HashMap<String, Result<AuditSinks, String>> {
    let ids: HashMap<String, String> = shown
        .iter()
        .map(|v| (v.name.clone(), v.id.clone()))
        .collect();
    let limits = fanout::Limits {
        vault_timeout: LIST_AUDIT_TIMEOUT,
        deadline: LIST_AUDIT_DEADLINE,
        ..fanout::Limits::STANDARD
    };
    let read = fanout::read_each_within(
        shown.iter().map(|v| v.name.clone()),
        |vault| {
            let azure = state.azure.clone();
            let sess = session.0.clone();
            let url = state.config.management_url.clone();
            let id = ids.get(&vault).cloned().unwrap_or_default();
            async move {
                let r = audit::audit_sinks(&azure, &sess, &url, &id)
                    .await
                    .map_err(|e| arm_reason(&e));
                (r, None)
            }
        },
        limits,
    )
    .await;
    read.read.into_iter().collect()
}

/// Each diagnostic settings read on the vault list.
pub(super) const LIST_AUDIT_TIMEOUT: Duration = Duration::from_secs(5);
/// All of them. Vaults not read by then show "Not checked".
pub(super) const LIST_AUDIT_DEADLINE: Duration = Duration::from_secs(10);

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn policy_cap_does_not_hide_refusals_or_timeouts() {
        let names = (0..MAX_ITEM_CHECKS + 3).map(|i| i.to_string()).collect();
        let check = |name: String| async move {
            match name.as_str() {
                "0" => Err(AzureError::Status {
                    status: 403,
                    code: None,
                    message: None,
                    inner_message: None,
                }),
                "1" => std::future::pending().await,
                _ => Ok(name == "2"),
            }
        };
        let deadline = Instant::now() + Duration::from_millis(250);
        let Count::Partial {
            failing,
            checked,
            unread,
            past_cap,
        } = per_item(names, deadline, check).await
        else {
            panic!("incomplete policy coverage");
        };
        assert_eq!((failing, checked, past_cap), (1, MAX_ITEM_CHECKS - 2, 3));
        assert_eq!(unread[fanout::NO_ROLE], 1);
        assert_eq!(unread[ITEMS_OUT_OF_TIME], 1);
    }

    /// The lists used up the time: the calls not made are unknown, with
    /// why, and what did finish still counts.
    #[tokio::test]
    async fn per_item_checks_stop_at_the_deadline_they_are_given() {
        let names = |n: usize| (0..n).map(|i| format!("c{i}")).collect::<Vec<_>>();
        let check = |name: String| async move {
            if name != "c0" {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            Ok(true)
        };
        let soon = Instant::now() + Duration::from_millis(100);
        match per_item(names(4), soon, check).await {
            Count::Partial {
                failing,
                checked,
                unread,
                past_cap,
            } => {
                assert_eq!((failing, checked, past_cap), (1, 1, 0));
                assert_eq!(unread[ITEMS_OUT_OF_TIME], 3);
            }
            other => panic!("{other:?}"),
        }
        assert!(
            Instant::now() < soon + Duration::from_millis(150),
            "stopped"
        );
        // With time left, every one is read.
        let later = Instant::now() + Duration::from_secs(15);
        assert!(matches!(
            per_item(names(4), later, check).await,
            Count::Complete(4)
        ));
    }
}
