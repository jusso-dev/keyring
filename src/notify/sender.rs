//! The email sender: a bounded queue and one task that sends each email
//! through Azure Communication Services' Email REST API as Keyring's
//! managed identity, then polls for its result.
//!
//! - **Who sends.** Every request carries a token for [`ACS_RESOURCE`]
//!   from Keyring's one configured managed identity. Never a person's
//!   token, an access key or a connection string.
//! - **Sending.** `POST {endpoint}/emails:send?api-version=`[`API_VERSION`]
//!   with `Repeatability-Request-Id` (a new UUID) and
//!   `Repeatability-First-Sent` (when it was first tried). Once a try may
//!   have got through, each one after it has the same ID, first-sent time
//!   and body, so ACS can tell it from a new email. ACS remembers a request
//!   for five minutes, so once an email is [`Tuning::give_up_after`] old the
//!   sender stops trying it. A new ID then could send it twice.
//!   After a 4xx nothing was sent, and ACS would answer the same ID with the
//!   same 4xx for as long as it remembers it, so the next try has a new one:
//!   <https://learn.microsoft.com/rest/api/communication/repeatable-requests>
//! - **Answers.** 202 is accepted. 429, 408 and 5xx are retried, honouring
//!   `Retry-After`. 409 means the first try is still being processed, and
//!   is retried the same way. 412 means the first try is too old to match,
//!   so the sender gives up. 401 and 403 drop the cached token and retry.
//!   Any other answer (including a redirect) is refused for good.
//! - **Result.** The 202's `Operation-Location` is checked to be on the
//!   same scheme, host and port as the endpoint, under
//!   `/emails/operations/`, before it is fetched with the token, so a
//!   wrong or hostile answer can't send the token anywhere else. It is
//!   polled at most [`MAX_POLLS`] times, beside the sender (up to
//!   [`MAX_POLLING`] at once), so a slow answer doesn't hold up the emails
//!   queued behind it. Each email is then counted as
//!   delivered, failed or unknown, and gets one audit event, `notify.sent`
//!   or `notify.failed`.
//! - **Never logged.** Recipient addresses, bodies, tokens and Azure's
//!   error messages. A failed result's message is never read into a
//!   string: only its status is parsed.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::{Notify, oneshot, watch};
use url::Url;

use super::rate::{Allowed, RateLimit};
use super::{
    Address, EmailBody, EmailContext, Enqueued, ItemRef, MAX_BODY_BYTES, MAX_RECIPIENTS,
    Notification, NotifyType, subject,
};
use crate::audit::sink::AuditSink;
use crate::audit::{Action, AuditEvent, Outcome};
use crate::auth::assertion::ManagedIdentityTokens;
use crate::lock;

/// The resource the managed identity's token is asked for. The bearer
/// token's scope is `https://communication.azure.com/.default`.
pub const ACS_RESOURCE: &str = "https://communication.azure.com";

/// Email REST API version, for both Send and Get Send Result. The current
/// non-preview version.
pub const API_VERSION: &str = "2025-09-01";

/// Most times a result is polled before it is counted as unknown.
pub const MAX_POLLS: u32 = 3;

/// Accepted emails whose result is checked at once. The checks run beside
/// the sender, so one slow answer doesn't hold up the emails behind it.
pub const MAX_POLLING: usize = 8;

/// Most consecutive priority alerts sent before one waiting routine notice
/// gets a turn, so a steady stream of critical alerts cannot starve expiry
/// warnings indefinitely.
pub const MAX_CONSECUTIVE_PRIORITY: usize = 8;

/// Timings and sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tuning {
    /// Most emails waiting. Past this, new ones are refused.
    pub queue_capacity: usize,
    /// How long after its first try an email is given up. ACS remembers a
    /// repeatable request for five minutes.
    pub give_up_after: Duration,
    /// How long after its first try an email is given up when ACS has only
    /// said that its limit is reached. Nothing is with ACS then, so there is
    /// nothing for it to remember, and its limits are by the hour.
    pub limited_for: Duration,
    /// First wait before a retry. Doubles each time, up to `backoff_max`.
    pub backoff_first: Duration,
    pub backoff_max: Duration,
    /// Longest wait between polls, whatever `Retry-After` says.
    pub poll_wait_max: Duration,
    /// Wait between polls when ACS doesn't say.
    pub poll_wait_default: Duration,
    /// Longest `Retry-After` believed on a send. As long as `give_up_after`
    /// by default: an email ACS wants later than that is given up without
    /// asking again inside the wait.
    pub retry_after_max: Duration,
    /// How long sending must have been failing to count as degraded.
    pub degraded_after: Duration,
    /// How long after the last failure sending stops counting as degraded.
    /// With nothing to send there is no success to clear it.
    pub degraded_for: Duration,
    /// How long shutdown waits to send what is queued.
    pub shutdown_grace: Duration,
    /// The per-recipient rate limit's window. One hour outside tests.
    pub rate_window: Duration,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            queue_capacity: 1_000,
            give_up_after: Duration::from_secs(300),
            limited_for: Duration::from_secs(65 * 60),
            backoff_first: Duration::from_secs(1),
            backoff_max: Duration::from_secs(30),
            poll_wait_max: Duration::from_secs(30),
            poll_wait_default: Duration::from_secs(5),
            retry_after_max: Duration::from_secs(300),
            degraded_after: Duration::from_secs(60),
            degraded_for: Duration::from_secs(3600),
            shutdown_grace: Duration::from_secs(10),
            rate_window: Duration::from_secs(3600),
        }
    }
}

/// What the notifier needs to run. Built from the configuration.
#[derive(Debug, Clone)]
pub struct Settings {
    pub marking: Option<crate::marking::Marking>,
    /// `{endpoint}/emails:send?api-version=...`.
    pub send_url: String,
    pub sender: Address,
    pub admins: Vec<Address>,
    /// `None` lets any domain through.
    pub allowed_domains: Option<Vec<String>>,
    pub types: Vec<NotifyType>,
    pub audit_recipients: bool,
    pub per_hour: u32,
    /// `APP_BASE_URL`, for links to items.
    pub base_url: String,
    pub tuning: Tuning,
}

/// What an email's audit event needs: its type, item and recipients.
type JobRef = (NotifyType, Option<ItemRef>, Vec<Address>);

/// One email waiting to be sent.
struct Job {
    kind: NotifyType,
    item: Option<ItemRef>,
    to: Vec<Address>,
    body: Vec<u8>,
    /// Told whether ACS took it, for whoever waits to know. Dropped unused
    /// when Keyring shuts down first.
    taken: Option<oneshot::Sender<bool>>,
    /// When this job was first tried on ACS, preserved if it yields on a 429
    /// for a higher-priority alert so its total `limited_for` window is bounded.
    first_try: Option<Instant>,
}

/// Counts since start, for `/healthz/notify`.
#[derive(Debug, Default)]
struct Counts {
    delivered: AtomicU64,
    failed: AtomicU64,
    unknown: AtomicU64,
    dropped_queue_full: AtomicU64,
    dropped_at_shutdown: AtomicU64,
    rate_limited: AtomicU64,
    not_allowed: AtomicU64,
    invalid: AtomicU64,
    failed_attempts: AtomicU64,
}

/// What `/healthz/notify` shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Health {
    pub degraded: bool,
    pub queued: usize,
    pub delivered: u64,
    pub failed: u64,
    pub unknown: u64,
    pub dropped_queue_full: u64,
    pub dropped_at_shutdown: u64,
    pub rate_limited: u64,
    pub not_allowed: u64,
    pub invalid: u64,
    pub failed_attempts: u64,
}

/// Sending has failed with no success since.
#[derive(Debug, Clone, Copy)]
struct Failing {
    since: Instant,
    last: Instant,
}

/// How an email ACS refused for good ended. An earlier try may still have
/// reached it (see [`Ending::GaveUpMaybeSent`]).
fn rejected(maybe_sent: bool) -> Ending {
    if maybe_sent {
        Ending::GaveUpMaybeSent
    } else {
        Ending::Rejected
    }
}

/// How one email ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
    /// ACS said `Succeeded`.
    Delivered,
    /// ACS accepted it, but its result wasn't known after the polls.
    AcceptedUnknown,
    /// ACS said `Failed`.
    DeliveryFailed,
    /// ACS said `Canceled`.
    Canceled,
    /// ACS refused the request for good: nothing was sent.
    Rejected,
    /// Given up, or refused for good, after a try that may have reached ACS
    /// (a network error, 5xx, 409 or 412, or Keyring shut down before the
    /// answer came): it may have been sent.
    GaveUpMaybeSent,
    /// Given up before ACS accepted it, and no try reached it.
    GaveUp,
    /// Keyring shut down before any try reached ACS.
    Shutdown,
}

impl Ending {
    fn action(self) -> Action {
        match self {
            Self::Delivered | Self::AcceptedUnknown => Action::NotifySent,
            _ => Action::NotifyFailed,
        }
    }

    fn outcome(self) -> Outcome {
        match self {
            Self::Delivered | Self::AcceptedUnknown => Outcome::Success,
            _ => Outcome::Failed,
        }
    }

    /// `reason_code` on the event. `None` for a delivered email.
    fn code(self) -> Option<&'static str> {
        match self {
            Self::Delivered => None,
            Self::AcceptedUnknown => Some("status_unknown"),
            Self::DeliveryFailed => Some("delivery_failed"),
            Self::Canceled => Some("delivery_canceled"),
            Self::Rejected => Some("rejected"),
            Self::GaveUpMaybeSent => Some("gave_up_maybe_sent"),
            Self::GaveUp => Some("gave_up"),
            Self::Shutdown => Some("shutdown"),
        }
    }
}

/// Why the notifier queue cannot accept a routine notice right now, without
/// inspecting any recipient list or per-recipient rate limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueUnavailable {
    Closed,
    Full,
}

/// Queued notifications and whether the sender has stopped taking new ones.
/// Security-critical alerts (`high`) drain ahead of routine notices (`normal`)
/// with bounded fairness ([`MAX_CONSECUTIVE_PRIORITY`]) so routine expiry
/// warnings cannot be starved indefinitely, and can evict a routine notice
/// (preferring non-expiry notices first) when full.
#[derive(Default)]
struct Queue {
    high: VecDeque<Job>,
    normal: VecDeque<Job>,
    closed: bool,
}

impl Queue {
    fn len(&self) -> usize {
        self.high.len() + self.normal.len()
    }

    /// Evict one routine notice when a full queue needs room for a priority
    /// alert: drop noisy notices (`WatchedReads`, `Shares`) first, then
    /// Event Grid-retriable `Expiry` notices, and `AccessRequests` only last
    /// (since no caller automatically retries an access request).
    fn evict_normal(&mut self) -> Option<Job> {
        let pos = self
            .normal
            .iter()
            .position(|j| matches!(j.kind, NotifyType::WatchedReads | NotifyType::Shares))
            .or_else(|| {
                self.normal
                    .iter()
                    .position(|j| j.kind == NotifyType::Expiry)
            })
            .unwrap_or(0);
        self.normal.remove(pos)
    }

    /// Pick the next routine notice for a fairness turn: prefer `Expiry` and
    /// `AccessRequests` in FIFO order so neither starves the other behind a
    /// flood of `WatchedReads` or `Shares`.
    fn pop_fair_normal(&mut self) -> Option<Job> {
        let pos = self
            .normal
            .iter()
            .position(|j| matches!(j.kind, NotifyType::Expiry | NotifyType::AccessRequests))
            .unwrap_or(0);
        self.normal.remove(pos)
    }
}

/// Outcome of one [`Notifier::submit`] turn.
enum SubmitOutcome {
    Accepted(Option<(String, Duration)>),
    Failed(Ending),
    /// A routine notice backed off on ACS 429 yielded so a waiting priority
    /// alert can be attempted first.
    Yielded,
}

/// The running notifier. Shared by the app state.
pub struct Notifier {
    settings: Settings,
    identity: Arc<ManagedIdentityTokens>,
    http: reqwest::Client,
    audit: Option<Arc<AuditSink>>,
    rate: RateLimit,
    /// Scheme, host and port of the send URL. Poll URLs must match it.
    origin: (String, String, Option<u16>),
    queue: Mutex<Queue>,
    wake: Notify,
    counts: Counts,
    failing: Mutex<Option<Failing>>,
    /// The job being sent, so shutdown can count it.
    in_flight: Mutex<Option<JobRef>>,
    /// Whether a try at that job may have reached ACS.
    maybe_sent: AtomicBool,
    /// Accepted jobs whose result is still being checked, by a number of
    /// their own, so shutdown can count them.
    polling: Mutex<Vec<(u64, JobRef)>>,
    next_poll_id: AtomicU64,
    stop: watch::Sender<bool>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl std::fmt::Debug for Notifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Notifier")
            .field("health", &self.health())
            .finish_non_exhaustive()
    }
}

/// Queue a notification on `notifier`, or [`Enqueued::Off`] when email is
/// off. For callers holding `state.notifier.as_deref()`.
pub fn enqueue<B: EmailBody>(notifier: Option<&Notifier>, n: Notification<B>) -> Enqueued {
    match notifier {
        Some(x) => x.enqueue(n),
        None => Enqueued::Off,
    }
}

impl Notifier {
    /// Start the sender task. Needs a Tokio runtime. `http` must be the
    /// main client: HTTPS only outside tests, no redirects.
    pub fn start(
        settings: Settings,
        identity: Arc<ManagedIdentityTokens>,
        http: reqwest::Client,
        audit: Option<Arc<AuditSink>>,
    ) -> Arc<Self> {
        let url =
            Url::parse(&settings.send_url).expect("the send URL was built from checked parts");
        let origin = (
            url.scheme().to_owned(),
            url.host_str().unwrap_or_default().to_ascii_lowercase(),
            url.port(),
        );
        let (stop, stop_rx) = watch::channel(false);
        let n = Arc::new(Self {
            rate: RateLimit::new(
                settings.per_hour,
                settings.tuning.rate_window,
                crate::notify::rate::DEFAULT_MAX_ENTRIES,
            ),
            settings,
            identity,
            http,
            audit,
            origin,
            queue: Mutex::new(Queue::default()),
            wake: Notify::new(),
            counts: Counts::default(),
            failing: Mutex::new(None),
            in_flight: Mutex::new(None),
            maybe_sent: AtomicBool::new(false),
            polling: Mutex::new(Vec::new()),
            next_poll_id: AtomicU64::new(0),
            stop,
            task: Mutex::new(None),
        });
        let task = tokio::spawn(n.clone().run(stop_rx));
        *lock(&n.task) = Some(task);
        n
    }

    /// Returns `Some(Closed)` when shutting down or `Some(Full)` when the
    /// queue has no free slots for a routine notice, without inspecting any
    /// recipients or per-recipient rate limits.
    pub fn queue_unavailable(&self) -> Option<QueueUnavailable> {
        let q = lock(&self.queue);
        if q.closed {
            Some(QueueUnavailable::Closed)
        } else if q.len() >= self.settings.tuning.queue_capacity {
            Some(QueueUnavailable::Full)
        } else {
            None
        }
    }

    /// True when this type is in `KEYRING_NOTIFY_TYPES`.
    pub fn is_on(&self, kind: NotifyType) -> bool {
        self.settings.types.contains(&kind)
    }

    /// True when `KEYRING_NOTIFY_ALLOWED_DOMAINS` is set, so every
    /// recipient is in a domain the operator chose.
    pub fn restricts_domains(&self) -> bool {
        self.settings.allowed_domains.is_some()
    }

    /// `KEYRING_NOTIFY_ADMINS`, for health and fallback notices.
    pub fn admins(&self) -> &[Address] {
        &self.settings.admins
    }

    /// Queue a notification. Returns at once, never blocks on the network
    /// and never fails the caller. See [`Enqueued`] for what happened.
    /// Recipients outside `KEYRING_NOTIFY_ALLOWED_DOMAINS` or over their
    /// rate limit are left out; the rest get one email together, and that
    /// counts as queued. With nobody left, [`Enqueued::RateLimited`] when
    /// the rate limit left out at least one recipient who could otherwise
    /// be sent to, otherwise [`Enqueued::NoRecipients`] (nobody given, or
    /// nobody allowed).
    pub fn enqueue<B: EmailBody>(&self, n: Notification<B>) -> Enqueued {
        self.put(n, None)
    }

    /// The same, for a caller that has to know what became of the email. When
    /// it is queued, the receiver gives `true` once ACS took it, and `false`
    /// once Keyring gave up on it, even if ACS may have it all the same. An
    /// error is Keyring shutting down before either.
    pub fn enqueue_and_tell<B: EmailBody>(
        &self,
        n: Notification<B>,
    ) -> (Enqueued, oneshot::Receiver<bool>) {
        let (tell, taken) = oneshot::channel();
        (self.put(n, Some(tell)), taken)
    }

    fn put<B: EmailBody>(
        &self,
        n: Notification<B>,
        taken: Option<oneshot::Sender<bool>>,
    ) -> Enqueued {
        if !self.is_on(n.kind) {
            return Enqueued::Off;
        }
        // Rendered before any rate limit is used, so a body that can't be
        // sent costs nobody their count.
        let link = n.item.as_ref().map(|i| i.link(&self.settings.base_url));
        let mut ctx = EmailContext {
            marking: self.settings.marking,
            kind: n.kind,
            item: n.item.as_ref(),
            link: link.as_deref(),
            last_of: None,
        };
        let mut rendered = match n.data.render(&ctx) {
            Ok(r) if r.text.len() + r.html.len() <= MAX_BODY_BYTES => r,
            _ => {
                self.counts.invalid.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    notify_type = n.kind.as_str(),
                    "notify: email body couldn't be rendered or was too large; not queued"
                );
                return Enqueued::Invalid;
            }
        };
        // For access requests, fail early on global queue unavailability
        // before inspecting recipients or per-recipient rate limits so a
        // TOCTOU race between pre-check and enqueue can never turn 503 into
        // an owner-existence or owner-rate-limit oracle.
        if n.kind == NotifyType::AccessRequests {
            let q = lock(&self.queue);
            if q.closed {
                drop(q);
                return Enqueued::ShuttingDown;
            }
            if q.len() >= self.settings.tuning.queue_capacity {
                drop(q);
                self.counts
                    .dropped_queue_full
                    .fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    notify_type = n.kind.as_str(),
                    "notify: queue full; email not queued"
                );
                return Enqueued::QueueFull;
            }
        }
        let mut allowed: Vec<Address> = Vec::new();
        for a in n.to {
            // One mailbox once, however its address is written.
            let key = a.mailbox_key();
            if allowed.iter().any(|t| t.mailbox_key() == key) {
                continue;
            }
            if !self.allowed(&a) || allowed.len() >= MAX_RECIPIENTS {
                self.counts.not_allowed.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            allowed.push(a);
        }
        if allowed.is_empty() {
            tracing::info!(
                notify_type = n.kind.as_str(),
                "notify: no recipient left after the allow-list"
            );
            return Enqueued::NoRecipients;
        }
        if lock(&self.queue).closed {
            self.finish(n.kind, n.item.as_ref(), &allowed, Ending::Shutdown);
            return Enqueued::ShuttingDown;
        }
        let mut to: Vec<Address> = Vec::new();
        // Was anyone left out only by the rate limit? Then a later try can
        // reach them, whoever else can never be sent to.
        let mut limited = false;
        // Said once an hour in the audit log, or anyone could keep somebody
        // from hearing of one thing by sending them plenty of another.
        let mut newly_limited = Vec::new();
        for a in allowed {
            match self.rate.allow(n.kind, &a) {
                Allowed::Yes => {}
                Allowed::Last => ctx.last_of = Some(self.rate.most()),
                Allowed::No { first } => {
                    self.counts.rate_limited.fetch_add(1, Ordering::Relaxed);
                    limited = true;
                    if first {
                        newly_limited.push(a);
                    }
                    continue;
                }
            }
            to.push(a);
        }
        if !newly_limited.is_empty() {
            self.audit_event(
                n.kind,
                n.item.as_ref(),
                &newly_limited,
                Ending::GaveUp,
                Some("recipient_rate_limited"),
            );
        }
        if ctx.last_of.is_some()
            && let Ok(r) = n.data.render(&ctx)
        {
            rendered = r;
        }
        if to.is_empty() {
            tracing::info!(
                notify_type = n.kind.as_str(),
                "notify: no recipient left after the allow-list and rate limit"
            );
            // Someone was over their limit: a later try can reach them.
            // Nobody given, or nobody allowed: a retry changes nothing.
            return if limited {
                Enqueued::RateLimited
            } else {
                Enqueued::NoRecipients
            };
        }
        let mut body = json!({
            "senderAddress": self.settings.sender.as_str(),
            "recipients": {
                "to": to.iter().map(|a| json!({ "address": a.as_str() })).collect::<Vec<_>>(),
            },
            "content": {
                "subject": subject(n.kind, n.item.as_ref()),
                "plainText": rendered.text,
                "html": rendered.html,
            },
            "userEngagementTrackingDisabled": true,
        });
        if let Some(marking) = self.settings.marking {
            body["headers"] =
                json!({"X-Protective-Marking": marking.header(&self.settings.sender)});
        }
        let body = serde_json::to_vec(&body).unwrap_or_default();
        let recipients = to.len();
        let evicted = {
            let mut q = lock(&self.queue);
            if q.closed {
                drop(q);
                for a in &to {
                    self.rate.give_back(n.kind, a);
                }
                self.finish(n.kind, n.item.as_ref(), &to, Ending::Shutdown);
                return Enqueued::ShuttingDown;
            }
            let cap = self.settings.tuning.queue_capacity;
            let mut evicted = None;
            if q.len() >= cap {
                if n.kind.is_priority() && cap > 0 && !q.normal.is_empty() {
                    evicted = q.evict_normal();
                } else {
                    drop(q);
                    // Never sent, so it costs nobody their count.
                    for a in &to {
                        self.rate.give_back(n.kind, a);
                    }
                    self.counts
                        .dropped_queue_full
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        notify_type = n.kind.as_str(),
                        "notify: queue full; email not queued"
                    );
                    self.audit_event(
                        n.kind,
                        n.item.as_ref(),
                        &to,
                        Ending::GaveUp,
                        Some("queue_full"),
                    );
                    return Enqueued::QueueFull;
                }
            }
            let job = Job {
                kind: n.kind,
                item: n.item,
                to,
                body,
                taken,
                first_try: None,
            };
            if n.kind.is_priority() {
                q.high.push_back(job);
            } else {
                q.normal.push_back(job);
            }
            evicted
        };
        if let Some(evicted) = evicted {
            self.drop_evicted(evicted);
        }
        self.wake.notify_one();
        Enqueued::Queued { recipients }
    }

    /// Account for a routine notice dropped to make room for a priority alert.
    fn drop_evicted(&self, mut evicted: Job) {
        for a in &evicted.to {
            self.rate.give_back(evicted.kind, a);
        }
        if let Some(tell) = evicted.taken.take() {
            let _ = tell.send(false);
        }
        self.counts
            .dropped_queue_full
            .fetch_add(1, Ordering::Relaxed);
        tracing::warn!(
            notify_type = evicted.kind.as_str(),
            "notify: queue full; routine email dropped to make room for a priority alert"
        );
        self.audit_event(
            evicted.kind,
            evicted.item.as_ref(),
            &evicted.to,
            Ending::GaveUp,
            Some("queue_full"),
        );
    }

    /// True when `KEYRING_NOTIFY_ALLOWED_DOMAINS` lets mail go to `a`.
    pub fn allows(&self, a: &Address) -> bool {
        self.allowed(a)
    }

    fn allowed(&self, a: &Address) -> bool {
        match &self.settings.allowed_domains {
            None => true,
            Some(list) => list.iter().any(|d| d == a.domain()),
        }
    }

    /// True once sending has failed for longer than
    /// [`Tuning::degraded_after`] with no success since, until there has
    /// been no failure for [`Tuning::degraded_for`].
    pub fn degraded(&self) -> bool {
        let t = &self.settings.tuning;
        lock(&self.failing).is_some_and(|f| {
            f.since.elapsed() >= t.degraded_after && f.last.elapsed() < t.degraded_for
        })
    }

    pub fn health(&self) -> Health {
        let c = &self.counts;
        let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
        Health {
            degraded: self.degraded(),
            queued: lock(&self.queue).len(),
            delivered: l(&c.delivered),
            failed: l(&c.failed),
            unknown: l(&c.unknown),
            dropped_queue_full: l(&c.dropped_queue_full),
            dropped_at_shutdown: l(&c.dropped_at_shutdown),
            rate_limited: l(&c.rate_limited),
            not_allowed: l(&c.not_allowed),
            invalid: l(&c.invalid),
            failed_attempts: l(&c.failed_attempts),
        }
    }

    /// Send one standalone final health notice after both [`Self::shutdown`]
    /// and [`AuditSink::shutdown`] have finished (for example, when sink
    /// shutdown dropped protected audit records), bounded to `limit` (typically
    /// 5 seconds) so it is never queued behind stuck mail and stays within the
    /// platform stop budget. Its own `notify.*` audit row is written to
    /// standard output only because the audit sink has already closed.
    pub async fn send_final_health<B: EmailBody>(&self, n: Notification<B>, limit: Duration) {
        if !self.settings.types.contains(&n.kind) {
            tracing::warn!(
                notify_type = n.kind.as_str(),
                "notify: final shutdown health alarm not sent because this notice type is disabled"
            );
            return;
        }
        let ctx = EmailContext {
            marking: self.settings.marking,
            kind: n.kind,
            item: n.item.as_ref(),
            link: None,
            last_of: None,
        };
        let Ok(rendered) = n.data.render(&ctx) else {
            tracing::warn!(
                notify_type = n.kind.as_str(),
                "notify: final shutdown health alarm could not be rendered; nobody was emailed"
            );
            return;
        };
        let mut seen = std::collections::HashSet::new();
        let mut to: Vec<Address> = Vec::new();
        for a in n.to {
            if !seen.insert(a.mailbox_key()) {
                continue;
            }
            if !self.allowed(&a) {
                self.counts.not_allowed.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            to.push(a);
        }
        if to.is_empty() {
            tracing::warn!(
                notify_type = n.kind.as_str(),
                "notify: final shutdown health alarm not sent because no allowed admin recipient is configured (check KEYRING_NOTIFY_ADMINS and KEYRING_NOTIFY_ALLOWED_DOMAINS)"
            );
            return;
        }
        let mut body = json!({
            "senderAddress": self.settings.sender.as_str(),
            "recipients": {
                "to": to.iter().map(|a| json!({ "address": a.as_str() })).collect::<Vec<_>>(),
            },
            "content": {
                "subject": subject(n.kind, n.item.as_ref()),
                "plainText": rendered.text,
                "html": rendered.html,
            },
            "userEngagementTrackingDisabled": true,
        });
        if let Some(marking) = self.settings.marking {
            body["headers"] =
                json!({"X-Protective-Marking": marking.header(&self.settings.sender)});
        }
        let mut job = Job {
            kind: n.kind,
            item: n.item.clone(),
            to: to.clone(),
            body: serde_json::to_vec(&body).unwrap_or_default(),
            taken: None,
            first_try: None,
        };
        let ending = match tokio::time::timeout(limit, self.submit(&mut job)).await {
            Ok(SubmitOutcome::Accepted(_)) => Ending::AcceptedUnknown,
            Ok(SubmitOutcome::Failed(e)) => e,
            Ok(SubmitOutcome::Yielded) | Err(_) => {
                if self.maybe_sent.load(Ordering::Relaxed) {
                    Ending::GaveUpMaybeSent
                } else {
                    Ending::Shutdown
                }
            }
        };
        let mut ev = AuditEvent::new(ending.action(), ending.outcome());
        ev.reason_code = ending.code().map(str::to_owned);
        ev.notify_type = Some(n.kind.as_str());
        ev.notify_recipient_count = Some(to.len() as u64);
        if self.settings.audit_recipients {
            ev.notify_recipients =
                Some(to.iter().map(Address::as_str).collect::<Vec<_>>().join(","));
        }
        // The audit sink is already closed: record to stdout only so the
        // closed sink does not count this post-shutdown row as dropped.
        crate::audit::record(ev, None);
    }

    /// Send what is queued, for up to [`Tuning::shutdown_grace`], then stop.
    /// Whatever is left is counted and gets a `notify.failed` event.
    pub async fn shutdown(&self) {
        let _ = self.stop.send(true);
        let task = lock(&self.task).take();
        let Some(mut task) = task else { return };
        let timed_out = tokio::time::timeout(self.settings.tuning.shutdown_grace, &mut task)
            .await
            .is_err();
        if timed_out {
            task.abort();
            // Wait until it has stopped, so nothing is registered after the
            // lists below are taken.
            let _ = task.await;
        }
        let mut left: Vec<JobRef> = {
            let mut q = lock(&self.queue);
            q.closed = true;
            std::mem::take(&mut q.high)
                .into_iter()
                .chain(std::mem::take(&mut q.normal))
                .map(|j| (j.kind, j.item, j.to))
                .collect()
        };
        if timed_out {
            if let Some(j) = lock(&self.in_flight).take() {
                if self.maybe_sent.load(Ordering::Relaxed) {
                    self.finish(j.0, j.1.as_ref(), &j.2, Ending::GaveUpMaybeSent);
                } else {
                    left.push(j);
                }
            }
            // Accepted by ACS, so probably sent; only the result is unknown.
            let checking = std::mem::take(&mut *lock(&self.polling));
            for (_, (kind, item, to)) in &checking {
                self.finish(*kind, item.as_ref(), to, Ending::AcceptedUnknown);
            }
        }
        if !left.is_empty() {
            for (kind, item, to) in &left {
                self.finish(*kind, item.as_ref(), to, Ending::Shutdown);
            }
            tracing::warn!(
                dropped = left.len(),
                "notify: shutdown grace ran out; emails still queued were not sent"
            );
        }
    }

    async fn run(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        // Dropped with this task, which aborts the checks still running.
        let mut checks = tokio::task::JoinSet::new();
        let mut consecutive_priority: usize = 0;
        loop {
            while checks.try_join_next().is_some() {}
            let job = {
                let mut q = lock(&self.queue);
                let next =
                    if consecutive_priority >= MAX_CONSECUTIVE_PRIORITY && !q.normal.is_empty() {
                        consecutive_priority = 0;
                        q.pop_fair_normal()
                    } else if let Some(j) = q.high.pop_front() {
                        consecutive_priority += 1;
                        Some(j)
                    } else {
                        consecutive_priority = 0;
                        q.normal.pop_front()
                    };
                match next {
                    Some(j) => Some(j),
                    None if *stop.borrow() => {
                        q.closed = true;
                        None
                    }
                    None => None,
                }
            };
            let Some(mut job) = job else {
                if *stop.borrow() {
                    while checks.join_next().await.is_some() {}
                    return;
                }
                tokio::select! {
                    () = self.wake.notified() => {}
                    _ = stop.wait_for(|s| *s) => {}
                }
                continue;
            };
            *lock(&self.in_flight) = Some((job.kind, job.item.clone(), job.to.clone()));
            let sent = self.submit(&mut job).await;
            lock(&self.in_flight).take();
            let sent = match sent {
                SubmitOutcome::Accepted(op) => Ok(op),
                SubmitOutcome::Failed(ending) => Err(ending),
                SubmitOutcome::Yielded => {
                    enum AfterYield {
                        Requeued,
                        Evicted(Job),
                        DropShutdown(Job),
                        DropFull(Job),
                    }
                    let outcome = {
                        let mut q = lock(&self.queue);
                        if q.closed {
                            AfterYield::DropShutdown(job)
                        } else if q.len() >= self.settings.tuning.queue_capacity {
                            // Keep a yielded AccessRequests or Expiry notice if a lower-priority
                            // routine notice can be evicted to make room for it.
                            let evict_pos = match job.kind {
                                NotifyType::AccessRequests => q
                                    .normal
                                    .iter()
                                    .position(|j| {
                                        matches!(
                                            j.kind,
                                            NotifyType::WatchedReads | NotifyType::Shares
                                        )
                                    })
                                    .or_else(|| {
                                        q.normal.iter().position(|j| j.kind == NotifyType::Expiry)
                                    }),
                                NotifyType::Expiry => q.normal.iter().position(|j| {
                                    matches!(j.kind, NotifyType::WatchedReads | NotifyType::Shares)
                                }),
                                _ => None,
                            };
                            if let Some(pos) = evict_pos {
                                let evicted = q.normal.remove(pos).expect("position in bounds");
                                q.normal.push_front(job);
                                AfterYield::Evicted(evicted)
                            } else {
                                AfterYield::DropFull(job)
                            }
                        } else {
                            q.normal.push_front(job);
                            AfterYield::Requeued
                        }
                    };
                    match outcome {
                        AfterYield::Requeued => {}
                        AfterYield::Evicted(evicted) => self.drop_evicted(evicted),
                        AfterYield::DropShutdown(job) => {
                            self.finish(job.kind, job.item.as_ref(), &job.to, Ending::Shutdown);
                        }
                        AfterYield::DropFull(job) => self.drop_evicted(job),
                    }
                    continue;
                }
            };
            let not_sent = matches!(sent, Err(Ending::Rejected | Ending::GaveUp));
            if let Some(tell) = job.taken.take() {
                if not_sent {
                    // It is asked for again, and that try has its own count.
                    for a in &job.to {
                        self.rate.give_back(job.kind, a);
                    }
                }
                let _ = tell.send(sent.is_ok());
            }
            let (poll_url, wait) = match sent {
                Err(ending) => {
                    self.finish(job.kind, job.item.as_ref(), &job.to, ending);
                    continue;
                }
                Ok(None) => {
                    self.finish(
                        job.kind,
                        job.item.as_ref(),
                        &job.to,
                        Ending::AcceptedUnknown,
                    );
                    continue;
                }
                Ok(Some(op)) => op,
            };
            // Listed before waiting for a free slot, so shutdown counts it
            // even while it waits.
            let id = self.next_poll_id.fetch_add(1, Ordering::Relaxed);
            lock(&self.polling).push((id, (job.kind, job.item.clone(), job.to.clone())));
            // Stopping, what is still queued matters more than how many
            // results are asked for at once.
            while checks.len() >= MAX_POLLING && !*stop.borrow() {
                tokio::select! {
                    _ = checks.join_next() => {}
                    _ = stop.wait_for(|s| *s) => {}
                }
            }
            let me = self.clone();
            checks.spawn(async move {
                let ending = me.result(&poll_url, wait).await;
                // Gone already if shutdown counted it.
                let mine = {
                    let mut p = lock(&me.polling);
                    p.iter()
                        .position(|(i, _)| *i == id)
                        .map(|at| p.swap_remove(at))
                };
                if mine.is_some() {
                    me.finish(job.kind, job.item.as_ref(), &job.to, ending);
                }
            });
        }
    }

    /// Count an ending, log it without any address, and write its event.
    fn finish(&self, kind: NotifyType, item: Option<&ItemRef>, to: &[Address], e: Ending) {
        let c = &self.counts;
        let counter = match e {
            Ending::Delivered => &c.delivered,
            Ending::AcceptedUnknown | Ending::GaveUpMaybeSent => &c.unknown,
            Ending::Shutdown => &c.dropped_at_shutdown,
            _ => &c.failed,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        tracing::info!(
            notify_type = kind.as_str(),
            recipients = to.len(),
            result = e.code().unwrap_or("delivered"),
            "notify: email finished"
        );
        self.audit_event(kind, item, to, e, None);
    }

    fn audit_event(
        &self,
        kind: NotifyType,
        item: Option<&ItemRef>,
        to: &[Address],
        e: Ending,
        code: Option<&'static str>,
    ) {
        let mut ev = AuditEvent::new(e.action(), e.outcome());
        ev.reason_code = code.or(e.code()).map(str::to_owned);
        ev.notify_type = Some(kind.as_str());
        ev.notify_recipient_count = Some(to.len() as u64);
        if self.settings.audit_recipients {
            ev.notify_recipients =
                Some(to.iter().map(Address::as_str).collect::<Vec<_>>().join(","));
        }
        if let Some(i) = item {
            ev.vault = Some(i.vault().to_owned());
            ev.item_kind = Some(i.kind().as_str());
            ev.item_name = Some(i.name().to_owned());
        }
        crate::audit::record(ev, self.audit.as_deref());
    }

    fn note_failure(&self) {
        self.counts.failed_attempts.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        let mut failing = lock(&self.failing);
        let since = failing
            .filter(|f| f.last.elapsed() < self.settings.tuning.degraded_for)
            .map_or(now, |f| f.since);
        *failing = Some(Failing { since, last: now });
    }

    /// Send one email until ACS accepts or refuses it. Returns
    /// [`SubmitOutcome::Accepted`] with the poll URL and first wait when its
    /// result can be checked, [`SubmitOutcome::Failed`] when given up, or
    /// [`SubmitOutcome::Yielded`] when a routine notice hit ACS 429 and a
    /// higher-priority alert is waiting.
    async fn submit(&self, job: &mut Job) -> SubmitOutcome {
        let t = self.settings.tuning;
        let first = *job.first_try.get_or_insert_with(Instant::now);
        let mut started = Instant::now();
        let new_id = || (crate::audit::new_uuid(), imf_fixdate(SystemTime::now()));
        let (mut request_id, mut first_sent) = new_id();
        let mut backoff = t.backoff_first;
        // Did a try possibly reach ACS and get processed?
        let mut maybe_sent = false;
        self.maybe_sent.store(false, Ordering::Relaxed);
        // A refused identity gets one more try with a new token. Refused
        // again, a role is missing: waiting out the five-minute window for
        // every queued email would only hold up the rest.
        let mut refused = false;
        let op = loop {
            let left = t.give_up_after.saturating_sub(started.elapsed());
            if left.is_zero() {
                return SubmitOutcome::Failed(self.gave_up(maybe_sent));
            }
            let mut limited = false;
            let wait = match self.send(job, &request_id, &first_sent).await {
                Send::Accepted(op) => {
                    *lock(&self.failing) = None;
                    break op;
                }
                Send::Rejected => {
                    self.note_failure();
                    return SubmitOutcome::Failed(rejected(maybe_sent));
                }
                Send::TooOld => {
                    self.note_failure();
                    return SubmitOutcome::Failed(Ending::GaveUpMaybeSent);
                }
                Send::Refused if refused => {
                    self.note_failure();
                    return SubmitOutcome::Failed(rejected(maybe_sent));
                }
                Send::Refused => {
                    self.note_failure();
                    refused = true;
                    let w = backoff;
                    backoff = (backoff * 2).min(t.backoff_max);
                    w
                }
                Send::Retry {
                    after,
                    reached,
                    at_limit,
                } => {
                    self.note_failure();
                    maybe_sent |= reached;
                    limited = at_limit && !maybe_sent;
                    let most = if limited {
                        t.limited_for
                    } else {
                        t.retry_after_max
                    };
                    let w = if after.is_zero() {
                        backoff
                    } else {
                        after.min(most)
                    };
                    backoff = (backoff * 2).min(t.backoff_max);
                    w
                }
            };
            self.maybe_sent.store(maybe_sent, Ordering::Relaxed);
            // Never wait past the window: the next try would only get 412.
            let left = if limited {
                t.limited_for.saturating_sub(first.elapsed())
            } else {
                t.give_up_after.saturating_sub(started.elapsed())
            };
            if wait >= left {
                tokio::time::sleep(left).await;
                return SubmitOutcome::Failed(self.gave_up(maybe_sent));
            }
            tokio::time::sleep(wait).await;
            if limited && !job.kind.is_priority() && !lock(&self.queue).high.is_empty() {
                return SubmitOutcome::Yielded;
            }
            if !maybe_sent {
                (request_id, first_sent) = new_id();
            }
            if limited {
                started = Instant::now();
            }
        };
        SubmitOutcome::Accepted(op)
    }

    /// Check an accepted email's result, at most [`MAX_POLLS`] times.
    async fn result(&self, poll_url: &str, mut wait: Duration) -> Ending {
        let t = self.settings.tuning;
        for _ in 0..MAX_POLLS {
            tokio::time::sleep(wait.min(t.poll_wait_max)).await;
            match self.poll(poll_url).await {
                Poll::Final(e) => return e,
                Poll::Pending(after) => {
                    wait = if after.is_zero() {
                        t.poll_wait_default
                    } else {
                        after
                    };
                }
            }
        }
        Ending::AcceptedUnknown
    }

    fn gave_up(&self, maybe_sent: bool) -> Ending {
        tracing::warn!(
            "notify: ACS still hadn't accepted an email after as long as Keyring waits; given up, not retried under a new ID"
        );
        if maybe_sent {
            Ending::GaveUpMaybeSent
        } else {
            Ending::GaveUp
        }
    }

    async fn send(&self, job: &Job, request_id: &str, first_sent: &str) -> Send {
        let token = match self.identity.token(ACS_RESOURCE).await {
            Ok(t) => t,
            // Already logged by the token source, without the token.
            Err(_) => {
                return Send::Retry {
                    after: Duration::ZERO,
                    reached: false,
                    at_limit: false,
                };
            }
        };
        // Until there is an answer, it may have been sent.
        self.maybe_sent.store(true, Ordering::Relaxed);
        let res = self
            .http
            .post(&self.settings.send_url)
            .header(AUTHORIZATION, format!("Bearer {}", token.expose()))
            .header(CONTENT_TYPE, "application/json")
            .header("Repeatability-Request-Id", request_id)
            .header("Repeatability-First-Sent", first_sent)
            .body(job.body.clone())
            .send()
            .await;
        let res = match res {
            Ok(r) => r,
            Err(e) => {
                let e = crate::http::HttpError::from(e);
                tracing::warn!(error = %e, "notify: ACS endpoint unreachable; will retry");
                // The request may have got there before the connection
                // broke.
                return Send::Retry {
                    after: Duration::ZERO,
                    reached: true,
                    at_limit: false,
                };
            }
        };
        let status = res.status().as_u16();
        // The body is never read or logged: it may hold Azure's message.
        match status {
            202 => {
                let op = self.operation(res.headers());
                if op.is_none() {
                    tracing::warn!(
                        "notify: ACS accepted an email without a usable Operation-Location; its result won't be known"
                    );
                }
                Send::Accepted(op)
            }
            401 | 403 => {
                tracing::warn!(
                    status,
                    "notify: ACS refused Keyring's managed identity. Check its role on the Communication Services resource"
                );
                self.identity.forget(ACS_RESOURCE);
                Send::Refused
            }
            409 => {
                tracing::info!("notify: ACS is still processing the first try; will check again");
                Send::Retry {
                    after: retry_after(res.headers()),
                    reached: true,
                    at_limit: false,
                }
            }
            412 => {
                tracing::warn!(
                    "notify: ACS no longer remembers the first try (412); given up, not retried under a new ID"
                );
                Send::TooOld
            }
            408 | 429 | 500..=599 => {
                let at_limit = status == 429;
                if at_limit {
                    tracing::warn!(
                        "notify: ACS's own limit on emails is reached; this one and those behind it wait"
                    );
                } else {
                    tracing::warn!(status, "notify: ACS busy or failing; will retry");
                }
                Send::Retry {
                    after: retry_after(res.headers()),
                    reached: !at_limit,
                    at_limit,
                }
            }
            _ => {
                tracing::warn!(status, "notify: ACS refused an email; dropped");
                Send::Rejected
            }
        }
    }

    /// The poll URL and first wait from a 202, if the URL is safe to send
    /// the token to.
    fn operation(&self, h: &reqwest::header::HeaderMap) -> Option<(String, Duration)> {
        let raw = h.get("operation-location")?.to_str().ok()?;
        let url = checked_poll_url(raw, &self.origin)?;
        Some((url, retry_after(h)))
    }

    async fn poll(&self, url: &str) -> Poll {
        let pending = Poll::Pending(Duration::ZERO);
        let Ok(token) = self.identity.token(ACS_RESOURCE).await else {
            return pending;
        };
        let res = self
            .http
            .get(url)
            .header(AUTHORIZATION, format!("Bearer {}", token.expose()))
            .send()
            .await;
        let res = match res {
            Ok(r) => r,
            Err(e) => {
                let e = crate::http::HttpError::from(e);
                tracing::warn!(error = %e, "notify: ACS result check unreachable");
                return pending;
            }
        };
        let status = res.status().as_u16();
        if status != 200 {
            tracing::warn!(status, "notify: ACS result check refused");
            if matches!(status, 401 | 403) {
                self.identity.forget(ACS_RESOURCE);
            }
            return Poll::Pending(retry_after(res.headers()));
        }
        let after = retry_after(res.headers());
        let body = match crate::http::read_capped(res, crate::http::MAX_METADATA_BYTES).await {
            Ok(Some(body)) => body,
            Ok(None) => {
                tracing::warn!(
                    limit = crate::http::MAX_METADATA_BYTES,
                    "notify: ACS result check response exceeded size limit"
                );
                return Poll::Pending(after);
            }
            Err(_) => return Poll::Pending(after),
        };
        // Only `status` is read. `error`, which holds Azure's message, is
        // never parsed into a string.
        #[derive(Deserialize)]
        struct OpStatus {
            status: String,
        }
        match serde_json::from_slice::<OpStatus>(&body).map(|s| s.status) {
            Ok(s) if s == "Succeeded" => Poll::Final(Ending::Delivered),
            Ok(s) if s == "Failed" => Poll::Final(Ending::DeliveryFailed),
            Ok(s) if s == "Canceled" => Poll::Final(Ending::Canceled),
            _ => Poll::Pending(after),
        }
    }
}

enum Send {
    /// 202, with the poll URL and first wait when usable.
    Accepted(Option<(String, Duration)>),
    /// Try again after this long (zero: use the backoff). `reached` when
    /// the try may have been processed by ACS. `at_limit` when it has had too
    /// many emails lately.
    Retry {
        after: Duration,
        reached: bool,
        at_limit: bool,
    },
    /// 412: ACS no longer matches this request.
    TooOld,
    /// 401 or 403: Keyring's identity was refused. The token is dropped,
    /// so one more try gets a new one.
    Refused,
    /// Refused for good.
    Rejected,
}

enum Poll {
    Final(Ending),
    Pending(Duration),
}

/// Check an `Operation-Location` is on the same scheme, host and port as
/// the endpoint, with no user name or fragment, and a path of
/// `/emails/operations/<id>`. Only then is the token sent to it.
pub fn checked_poll_url(raw: &str, origin: &(String, String, Option<u16>)) -> Option<String> {
    let url = Url::parse(raw.trim()).ok()?;
    let same = url.scheme() == origin.0
        && url.host_str().map(str::to_ascii_lowercase).as_deref() == Some(origin.1.as_str())
        && url.port() == origin.2;
    let id = url.path().strip_prefix("/emails/operations/")?;
    let id_ok = (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    (same
        && id_ok
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none())
    .then(|| url.to_string())
}

/// `Retry-After` in seconds. Zero when absent or unreadable.
fn retry_after(h: &reqwest::header::HeaderMap) -> Duration {
    crate::http::parse_retry_after(h, Duration::from_secs(3600)).unwrap_or_default()
}

/// RFC 7231 IMF-fixdate, `Tue, 17 Nov 2026 09:30:05 GMT`.
pub fn imf_fixdate(t: SystemTime) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let (y, m, d) = crate::dates::civil_from_days(days);
    let s = secs.rem_euclid(86_400);
    format!(
        "{}, {d:02} {} {y:04} {:02}:{:02}:{:02} GMT",
        DAYS[days.rem_euclid(7) as usize],
        MONTHS[(m as usize).saturating_sub(1).min(11)],
        s / 3600,
        (s % 3600) / 60,
        s % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imf_fixdate_is_right() {
        let t = SystemTime::UNIX_EPOCH + Duration::from_secs(1_794_907_805);
        assert_eq!(imf_fixdate(t), "Tue, 17 Nov 2026 09:30:05 GMT");
        assert_eq!(
            imf_fixdate(SystemTime::UNIX_EPOCH),
            "Thu, 01 Jan 1970 00:00:00 GMT"
        );
    }

    #[test]
    fn poll_urls_must_stay_on_the_endpoint() {
        let o = (
            "https".to_owned(),
            "kr.australia.communication.azure.com".to_owned(),
            None,
        );
        let ok = "https://kr.australia.communication.azure.com/emails/operations/abc-123?api-version=2025-09-01";
        assert!(checked_poll_url(ok, &o).is_some());
        assert!(
            checked_poll_url(
                "https://KR.australia.communication.azure.com/emails/operations/abc",
                &o
            )
            .is_some()
        );
        for bad in [
            "http://kr.australia.communication.azure.com/emails/operations/abc",
            "https://evil.example.com/emails/operations/abc",
            "https://kr.australia.communication.azure.com.evil.com/emails/operations/abc",
            "https://other.australia.communication.azure.com/emails/operations/abc",
            "https://kr.australia.communication.azure.com:8443/emails/operations/abc",
            "https://user@kr.australia.communication.azure.com/emails/operations/abc",
            "https://kr.australia.communication.azure.com/emails/operations/",
            "https://kr.australia.communication.azure.com/emails/operations/a/b",
            "https://kr.australia.communication.azure.com/elsewhere/abc",
            "https://kr.australia.communication.azure.com/emails/operations/../../x",
            "https://kr.australia.communication.azure.com/emails/operations/abc#x",
            "/emails/operations/abc",
            "",
        ] {
            assert!(checked_poll_url(bad, &o).is_none(), "{bad}");
        }
    }
}
