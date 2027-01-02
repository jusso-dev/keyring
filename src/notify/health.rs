//! Health notices: email `KEYRING_NOTIFY_ADMINS` when Keyring itself is in
//! trouble, with `health` in `KEYRING_NOTIFY_TYPES`.
//!
//! - **Audit sink degraded** for more than [`Tuning::sink_after`] (five
//!   minutes): one email when the incident starts and one when it ends,
//!   with drop counts, nothing in between.
//! - **Dropped protected audit records:** immediate email (without waiting
//!   five minutes, even if the sink is not degraded) on the first drop of a
//!   reserved or sensitive audit record (reveal, private key download, copy,
//!   share, revoke, reveal-limit change or purge), then at most once an hour
//!   with the running total (plus one final email at shutdown if shutdown
//!   dropped additional protected records).
//! - **Refusal burst:** more than `KEYRING_NOTIFY_BURST_THRESHOLD` (default
//!   20) `refused` or `denied` audit events from one person, or, with no
//!   person on the event, from one client IP, in [`Tuning::burst_window`]
//!   (15 minutes). One email per person or IP per incident. The incident
//!   ends once that person or IP has had no refusal for a whole window.
//! - **Keyring's client secret near expiry** (`KEYRING_CLIENT_SECRET_EXPIRES`):
//!   one email at each of 30, 14, 7 and 1 days left, then one once it has
//!   expired. Nothing is stored, so after a restart the current step is
//!   emailed once more.
//! - **Email itself failing:** logged at `warn` once per incident and shown
//!   on `/healthz/notify`. No email, since it couldn't be sent.
//!
//! Refusals are counted in memory as events are recorded, through
//! [`crate::audit::Observe`], so they are counted with the audit sink off.
//! Only recorded `refused` and `denied` outcomes count. Sign-in redirects
//! and `notify.*` events are excluded.
//! The map of people and IPs is bounded: when full, new keys aren't
//! tracked and a `warn` line says so, so made-up IPs or names can't grow
//! memory or send a flood of email. Burst emails are also capped at
//! [`Tuning::max_burst_emails_per_hour`] across all keys.
//!
//! Every check takes its time from a [`Clock`], so tests use a fixed one.
//! Emails hold fixed text, counts, dates, reason codes, a person's sign-in
//! name (or "an unnamed caller") or a parsed IP, and a link Keyring built.
//! Never a value, token, Azure message or reason text.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use tokio::sync::watch;

use super::sender::Notifier;
use super::{Address, Notice, Notification, NotifyType};
use crate::audit::sink::{AuditSink, Health as SinkHealth};
use crate::audit::{Action, AuditEvent, Observe, Outcome};
use crate::lock;

const HEALTH_FOOTER: &str = "Sent by Keyring (health notices) to KEYRING_NOTIFY_ADMINS. Keyring never puts a secret value in an email.";

/// Default `KEYRING_NOTIFY_BURST_THRESHOLD`.
pub const DEFAULT_BURST_THRESHOLD: u32 = 20;

/// Largest `KEYRING_NOTIFY_BURST_THRESHOLD`.
pub const MAX_BURST_THRESHOLD: u32 = 1000;

/// Days before the client secret expires that an email is sent. The setting
/// has a date and no time, so on the day itself it hasn't expired yet for all
/// Keyring knows.
pub const SECRET_STEPS: [i64; 5] = [30, 14, 7, 1, 0];

/// How many requests one person's or address's events are told apart for: more
/// than anybody has under way at once.
const MAX_REQUESTS: usize = 32;

/// Most reason codes kept for one burst.
const MAX_CODES: usize = 8;

/// The time, for every check. [`SystemClock`] outside tests.
pub trait Clock: Send + Sync + std::fmt::Debug {
    fn now(&self) -> SystemTime;
}

/// The real time.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// A clock that only moves when told. For tests.
#[derive(Debug)]
pub struct ManualClock(Mutex<SystemTime>);

impl ManualClock {
    pub fn new(at: SystemTime) -> Self {
        Self(Mutex::new(at))
    }

    pub fn advance(&self, by: Duration) {
        *lock(&self.0) += by;
    }

    pub fn set(&self, at: SystemTime) {
        *lock(&self.0) = at;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> SystemTime {
        *lock(&self.0)
    }
}

/// How long from `earlier` to `later`, zero if `later` is before it.
fn since(later: SystemTime, earlier: SystemTime) -> Duration {
    later.duration_since(earlier).unwrap_or_default()
}

fn unix(at: SystemTime) -> i64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Timings and sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tuning {
    /// How often the sink, the sender and the secret's date are checked.
    pub tick: Duration,
    /// How long the audit sink must be degraded before an email.
    pub sink_after: Duration,
    /// The window refusals are counted over.
    pub burst_window: Duration,
    /// Most people and IPs tracked at once.
    pub max_keys: usize,
    /// Most burst emails an hour about people, whoever they are.
    pub max_burst_emails_per_hour: usize,
    /// The same about addresses, with nobody signed in. Counted by itself, so
    /// that somebody with no account can't use up the others, and lower, so
    /// that the two leave an admin room for the other health notices.
    pub max_address_emails_per_hour: usize,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            tick: Duration::from_secs(30),
            sink_after: Duration::from_secs(5 * 60),
            burst_window: Duration::from_secs(15 * 60),
            max_keys: 10_000,
            max_burst_emails_per_hour: 10,
            max_address_emails_per_hour: 5,
        }
    }
}

/// What the watcher needs. Built from the configuration.
#[derive(Debug, Clone)]
pub struct Settings {
    /// More refusals than this in a window is a burst.
    pub burst_threshold: u32,
    /// `KEYRING_CLIENT_SECRET_EXPIRES`, as Unix seconds at midnight UTC.
    pub secret_expires: Option<i64>,
    /// `APP_BASE_URL`, for the link to the audit report.
    pub base_url: String,
    pub tuning: Tuning,
}

/// Who a burst is from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Key {
    /// A person, by object ID or, without one, sign-in name in lower case.
    Person(String),
    Ip(IpAddr),
}

/// One person's or IP's refusals in the window.
#[derive(Debug)]
struct Burst {
    /// Times of the latest refusals, at most threshold + 1.
    times: VecDeque<SystemTime>,
    /// The latest requests counted, so that none is counted twice.
    requests: VecDeque<u64>,
    /// Refusals in this incident, for the email.
    count: u64,
    codes: BTreeSet<String>,
    /// A sign-in name that looks like one, for the email.
    upn: Option<String>,
    /// Emailed for this incident.
    alerted: bool,
}

#[derive(Debug, Default)]
struct Bursts {
    map: HashMap<Key, Burst>,
    people: Emails,
    addresses: Emails,
    /// The map is full and a `warn` line has said so.
    full_warned: bool,
}

/// Burst emails of one kind.
#[derive(Debug, Default)]
struct Emails {
    /// When each in the last hour went.
    sent: VecDeque<SystemTime>,
    /// The cap was met and a `warn` line has said so.
    cap_warned: bool,
}

impl Emails {
    /// Room for one more this hour? `Some(true)` for the last there is.
    fn take(&mut self, now: SystemTime, most: usize) -> Option<bool> {
        let hour = Duration::from_secs(3600);
        while self.sent.front().is_some_and(|x| since(now, *x) >= hour) {
            self.sent.pop_front();
        }
        if self.sent.len() >= most {
            return None;
        }
        self.cap_warned = false;
        self.sent.push_back(now);
        Some(self.sent.len() == most)
    }
}

/// The audit sink's incident.
#[derive(Debug, Default, Clone, Copy)]
struct SinkIncident {
    /// When the watcher first saw the sink degraded.
    since: Option<SystemTime>,
    /// How many were dropped by the last look that found it well. The sink is
    /// only called degraded some time after its first failure, so what went
    /// before that is the incident's too.
    dropped_before: u64,
    /// The "started" email has gone.
    alerted: bool,
    /// It wasn't accepted, and isn't tried again before this.
    again_at: Option<SystemTime>,
}

/// What a sink check decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SinkStep {
    Started { dropped: u64 },
    Recovered { dropped: u64, minutes: u64 },
}

fn dropped(h: &SinkHealth) -> u64 {
    h.dropped_queue_full + h.dropped_rejected + h.dropped_at_shutdown
}

impl SinkIncident {
    fn step(&mut self, h: SinkHealth, now: SystemTime, after: Duration) -> Option<SinkStep> {
        let dropped = dropped(&h).saturating_sub(self.dropped_before);
        if h.degraded {
            let start = *self.since.get_or_insert(now);
            let due = self.again_at.is_none_or(|at| now >= at);
            if !self.alerted && due && since(now, start) >= after {
                self.alerted = true;
                return Some(SinkStep::Started { dropped });
            }
            return None;
        }
        let was = std::mem::take(self);
        self.dropped_before = was.dropped_before + dropped;
        match was.since {
            // Told of, or tried to: then this is the first that anybody hears.
            Some(start) if was.alerted || was.again_at.is_some() => Some(SinkStep::Recovered {
                dropped,
                minutes: since(now, start).as_secs() / 60,
            }),
            _ => None,
        }
    }

    /// The email asked for at `at` wasn't accepted. The incident goes on, and
    /// nobody has heard of it.
    fn untold(&mut self, at: SystemTime) {
        self.alerted = false;
        self.again_at = Some(at + AGAIN);
    }
}

/// An email that was asked for: when, and whether it is accepted.
struct Asked {
    at: SystemTime,
    taken: tokio::sync::oneshot::Receiver<bool>,
}

impl Asked {
    /// Whether it was accepted, once that is known.
    fn answer(&mut self) -> Option<bool> {
        use tokio::sync::oneshot::error::TryRecvError;
        match self.taken.try_recv() {
            Ok(taken) => Some(taken),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Closed) => Some(false),
        }
    }
}

/// A step of the client secret's expiry: days left at most this, or
/// expired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SecretStep {
    /// At most this many days left, from [`SECRET_STEPS`].
    Within(i64),
    Expired,
}

/// The step for `days_left` whole days before the expiry date, if any.
pub fn secret_step(days_left: i64) -> Option<SecretStep> {
    if days_left < 0 {
        return Some(SecretStep::Expired);
    }
    SECRET_STEPS
        .iter()
        .rev()
        .find(|s| days_left <= **s)
        .map(|s| SecretStep::Within(*s))
}

impl SecretStep {
    /// Higher is more urgent.
    fn urgency(self) -> i64 {
        match self {
            Self::Within(d) => -d,
            Self::Expired => 1,
        }
    }
}

/// How long after an email about something that goes on wasn't accepted it is
/// tried again.
const AGAIN: Duration = Duration::from_secs(3600);

/// Tracks protected audit drops already alerted to admins: fires immediately
/// on the first drop (without waiting for `Tuning::sink_after`), then at most
/// once per [`AGAIN`] (one hour) with the running total so repeated drops
/// cannot exhaust `KEYRING_NOTIFY_RATE_PER_HOUR`.
#[derive(Default)]
struct ProtectedDropAlert {
    alerted: u64,
    asked: Option<(Asked, u64)>,
    again_at: Option<SystemTime>,
}

impl ProtectedDropAlert {
    #[cfg(test)]
    fn take_due(&mut self, current: u64, now: SystemTime) -> Option<(u64, u64)> {
        self.take_due_with_force(current, now, false)
    }

    fn take_due_with_force(
        &mut self,
        current: u64,
        now: SystemTime,
        force: bool,
    ) -> Option<(u64, u64)> {
        if let Some((mut asked, before)) = self.asked.take() {
            match asked.answer() {
                Some(true) => {}
                None => self.asked = Some((asked, before)),
                Some(false) => {
                    self.alerted = before;
                    self.again_at = Some(asked.at + AGAIN);
                }
            }
        }
        if current > self.alerted && (force || self.again_at.is_none_or(|at| now >= at)) {
            let newly = current - self.alerted;
            self.alerted = current;
            self.again_at = Some(now + AGAIN);
            return Some((newly, current));
        }
        None
    }
}

/// What has been emailed about the client secret's date.
#[derive(Default)]
struct SecretNotice {
    /// The last step emailed by this process.
    sent: Option<SecretStep>,
    /// The one whose answer isn't known yet, and the step emailed before it.
    asked: Option<(Asked, Option<SecretStep>)>,
    /// Not before this, after one that wasn't accepted.
    again_at: Option<SystemTime>,
}

impl SecretNotice {
    /// Should `step` be emailed now?
    fn is_due(&mut self, step: SecretStep, now: SystemTime) -> bool {
        if let Some((mut asked, before)) = self.asked.take() {
            match asked.answer() {
                Some(true) => {}
                None => self.asked = Some((asked, before)),
                Some(false) => {
                    self.sent = before;
                    self.again_at = Some(asked.at + AGAIN);
                }
            }
        }
        self.sent.is_none_or(|s| s.urgency() < step.urgency())
            && self.again_at.is_none_or(|at| now >= at)
    }
}

/// Watches the audit sink, the email sender, refusals and the client
/// secret's date, and emails the admins. Shared by the app state.
pub struct HealthWatch {
    settings: Settings,
    clock: Arc<dyn Clock>,
    notifier: Arc<Notifier>,
    sink: Option<Arc<AuditSink>>,
    bursts: Mutex<Bursts>,
    sink_incident: Mutex<SinkIncident>,
    /// Its "started" email, while nobody knows whether it was accepted.
    sink_asked: Mutex<Option<Asked>>,
    /// Protected audit drops already alerted to admins, plus any in-flight
    /// alert delivery and retry-after time if enqueueing failed.
    protected_drops: Mutex<ProtectedDropAlert>,
    /// Email sending is degraded and a `warn` line has said so.
    notify_degraded: Mutex<bool>,
    secret: Mutex<SecretNotice>,
    stop: watch::Sender<bool>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl std::fmt::Debug for HealthWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HealthWatch")
            .field("tracked", &self.tracked())
            .finish_non_exhaustive()
    }
}

impl HealthWatch {
    /// A watcher with no timer. Call [`HealthWatch::start`] to run one, or
    /// [`HealthWatch::tick`] by hand in tests.
    pub fn new(
        settings: Settings,
        clock: Arc<dyn Clock>,
        notifier: Arc<Notifier>,
        sink: Option<Arc<AuditSink>>,
    ) -> Arc<Self> {
        let (stop, _) = watch::channel(false);
        Arc::new(Self {
            settings,
            clock,
            notifier,
            sink,
            bursts: Mutex::new(Bursts::default()),
            sink_incident: Mutex::new(SinkIncident::default()),
            sink_asked: Mutex::new(None),
            protected_drops: Mutex::new(ProtectedDropAlert::default()),
            notify_degraded: Mutex::new(false),
            secret: Mutex::default(),
            stop,
            task: Mutex::new(None),
        })
    }

    /// Run [`HealthWatch::tick`] every [`Tuning::tick`] until shutdown.
    /// Needs a Tokio runtime. The task holds no credential and handles no
    /// value.
    pub fn start(self: &Arc<Self>) {
        let me = self.clone();
        let mut stop = self.stop.subscribe();
        let every = self.settings.tuning.tick;
        let task = tokio::spawn(async move {
            let mut t = tokio::time::interval(every);
            t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = t.tick() => me.tick(),
                    _ = stop.wait_for(|s| *s) => return,
                }
            }
        });
        *lock(&self.task) = Some(task);
    }

    /// Stop the timer.
    pub async fn shutdown(&self) {
        let _ = self.stop.send(true);
        let task = lock(&self.task).take();
        if let Some(task) = task {
            let _ = task.await;
        }
    }

    /// People and IPs tracked now.
    pub fn tracked(&self) -> usize {
        lock(&self.bursts).map.len()
    }

    /// One round of the timed checks: the sink, the sender, the secret's
    /// date, and clearing bursts that have ended.
    pub fn tick(&self) {
        let now = self.clock.now();
        self.check_sink(now);
        self.check_notify();
        self.check_secret(now);
        self.prune(now);
    }

    /// Final check run during graceful shutdown after both [`Notifier::shutdown`]
    /// and [`AuditSink::shutdown`] have finished. If sink shutdown dropped any
    /// protected audit records, sends one separate final admin alarm bounded to
    /// 5 seconds (never behind stuck mail; its own `notify.*` row is written to
    /// standard output only).
    pub async fn flush_protected_drop_alert(&self) {
        let Some(sink) = &self.sink else { return };
        let h = sink.health();
        let now = self.clock.now();
        let Some((newly_dropped, total_protected)) =
            lock(&self.protected_drops).take_due_with_force(h.dropped_protected, now, true)
        else {
            return;
        };
        tracing::error!(
            newly_dropped,
            total_protected,
            "health: protected audit record(s) dropped during shutdown; sending final alarm to the admins"
        );
        let n = self.protected_drop_notice(newly_dropped, total_protected);
        self.notifier
            .send_final_health(self.to_admins(n), Duration::from_secs(5))
            .await;
    }

    /// Alert administrators immediately when the configured emergency account
    /// (`KEYRING_EMERGENCY_ACCOUNT_OID`) signs in.
    pub fn emergency_sign_in(&self, at: SystemTime) {
        let when = crate::audit::rfc3339_millis(at);
        tracing::warn!(
            time = %when,
            "health: configured emergency account signed in; emailing the admins"
        );
        let n = Notice::plain("Emergency account signed in to Keyring")
            .footer(HEALTH_FOOTER)
            .line("The Entra ID account configured in KEYRING_EMERGENCY_ACCOUNT_OID signed in to Keyring.")
            .line("Confirm the sign-in was authorised for an active incident. Review Keyring, Entra ID and Key Vault audit logs, rotate the emergency account credentials after use and restart Keyring when the incident closes.")
            .link(
                format!("{}/status", self.settings.base_url),
                "Open Status in Keyring",
            );
        let _ = self.notifier.enqueue(self.to_admins(n));
    }

    fn check_sink(&self, now: SystemTime) {
        let Some(sink) = &self.sink else { return };
        let h = sink.health();
        self.check_protected_drops(h, now, false);
        let mut asked = lock(&self.sink_asked);
        let answer = asked.as_mut().and_then(|a| Some((a.at, a.answer()?)));
        if let Some((at, taken)) = answer {
            *asked = None;
            if !taken {
                lock(&self.sink_incident).untold(at);
            }
        }
        let step = lock(&self.sink_incident).step(h, now, self.settings.tuning.sink_after);
        let started = matches!(step, Some(SinkStep::Started { .. }));
        let n = match step {
            None => return,
            Some(SinkStep::Started { dropped }) => {
                tracing::warn!(
                    dropped,
                    "health: the audit sink has been degraded for over five minutes; emailing the admins"
                );
                Notice::plain("Keyring's audit sink is failing")
                    .footer(HEALTH_FOOTER)
                    .line("Keyring hasn't been able to send its audit events to Log Analytics for over five minutes. They are still written to standard output, and are queued to be sent while there is room.")
                    .line("Check that Keyring's managed identity still has Monitoring Metrics Publisher on the data collection rule, and that the ingestion endpoint can be reached. /healthz/audit shows the current state. With KEYRING_AUDIT_REQUIRED on, reveals, private key downloads, copies to another vault, shares, revokes, reveal-limit loosening and permanent deletes are refused until it recovers.")
                    .line("You will get one more email when it recovers.")
                    .fact("Dropped so far", dropped.to_string())
                    .fact("Waiting to be sent", h.queued.to_string())
            }
            Some(SinkStep::Recovered { dropped, minutes }) => {
                tracing::info!(dropped, minutes, "health: the audit sink has recovered");
                Notice::plain("Keyring's audit sink has recovered")
                    .footer(HEALTH_FOOTER)
                    .line("Keyring is sending its audit events to Log Analytics again.")
                    .line(if dropped == 0 {
                        "None were dropped while it was failing."
                    } else {
                        "Events dropped while it was failing are not in KeyringAudit_CL. They are still in Keyring's standard output log for that time."
                    })
                    .fact("Failing for about", format!("{minutes} minutes"))
                    .fact("Dropped in this incident", dropped.to_string())
            }
        };
        let (put, taken) = self.notifier.enqueue_and_tell(self.to_admins(n));
        *asked = (started && put.may_go_later()).then_some(Asked { at: now, taken });
    }

    fn protected_drop_notice(&self, newly_dropped: u64, total_protected: u64) -> Notice {
        Notice::plain("Protected audit records were dropped from Keyring's audit sink")
            .footer(HEALTH_FOOTER)
            .line("One or more high-value audit records (reveals, private key downloads, copies, shares, revokes, reveal-limit changes or purges) could not be delivered to Log Analytics and were dropped.")
            .line("Reconcile the missing event(s) against Keyring's standard output console log immediately and inspect /status and /healthz/audit.")
            .fact("Newly dropped protected records", newly_dropped.to_string())
            .fact(
                "Total protected records dropped since start",
                total_protected.to_string(),
            )
            .link(
                format!("{}/status", self.settings.base_url),
                "Open Status in Keyring",
            )
    }

    fn check_protected_drops(&self, h: SinkHealth, now: SystemTime, force: bool) {
        let Some((newly_dropped, total_protected)) =
            lock(&self.protected_drops).take_due_with_force(h.dropped_protected, now, force)
        else {
            return;
        };
        tracing::error!(
            newly_dropped,
            total_protected,
            "health: protected audit record(s) dropped from the audit sink; emailing the admins"
        );
        let n = self.protected_drop_notice(newly_dropped, total_protected);
        let (put, taken) = self.notifier.enqueue_and_tell(self.to_admins(n));
        let mut st = lock(&self.protected_drops);
        if put.may_go_later() {
            st.asked = Some((Asked { at: now, taken }, total_protected - newly_dropped));
        } else {
            // Roll back so the next tick retries after AGAIN.
            st.alerted = total_protected - newly_dropped;
            st.again_at = Some(now + AGAIN);
        }
    }

    fn check_notify(&self) {
        let degraded = self.notifier.degraded();
        match notify_change(&mut lock(&self.notify_degraded), degraded) {
            Some(true) => tracing::warn!(
                "health: email can't be sent through Azure Communication Services; health notices are not reaching the admins. /healthz/notify shows the current state"
            ),
            Some(false) => tracing::info!(
                "health: email is no longer failing: one was accepted, or none has failed for an hour"
            ),
            None => {}
        }
    }

    fn check_secret(&self, now: SystemTime) {
        let Some(expires) = self.settings.secret_expires else {
            return;
        };
        let now_secs = unix(now);
        let days_left = expires.div_euclid(86_400) - now_secs.div_euclid(86_400);
        let Some(step) = secret_step(days_left) else {
            return;
        };
        if !lock(&self.secret).is_due(step, now) {
            return;
        }
        let date = crate::dates::format_date(expires);
        let n = match step {
            SecretStep::Expired => {
                tracing::warn!(date = %date, "health: Keyring's client secret has expired");
                Notice::plain("Keyring's client secret has expired")
                    .line("The client secret Keyring signs in to Entra with has passed the date in KEYRING_CLIENT_SECRET_EXPIRES. Sign-in and every vault page will fail until it is replaced.")
            }
            SecretStep::Within(_) => {
                tracing::warn!(days_left, date = %date, "health: Keyring's client secret expires soon");
                Notice::plain("Keyring's client secret expires soon")
                    .line(&format!(
                        "The client secret Keyring signs in to Entra with expires {}.",
                        if days_left == 0 {
                            "today. Sign-in and every vault page will fail from the moment it does".to_owned()
                        } else {
                            format!("in {}", crate::text::days(u32::try_from(days_left).unwrap_or(0)))
                        }
                    ))
            }
        }
        .footer(HEALTH_FOOTER)
        .line("Add a new client secret to Keyring's app registration, set ENTRA_CLIENT_SECRET to it and KEYRING_CLIENT_SECRET_EXPIRES to its date, then restart Keyring. Or use the managed identity as the credential, which has no secret to expire.")
        .fact("Expiry date", date);
        let (put, taken) = self.notifier.enqueue_and_tell(self.to_admins(n));
        let mut s = lock(&self.secret);
        let before = s.sent;
        s.asked = put
            .may_go_later()
            .then_some((Asked { at: now, taken }, before));
        s.sent = Some(step);
    }

    fn prune(&self, now: SystemTime) {
        let window = self.settings.tuning.burst_window;
        let mut b = lock(&self.bursts);
        b.map
            .retain(|_, v| v.times.back().is_some_and(|t| since(now, *t) < window));
        if b.map.len() < self.settings.tuning.max_keys {
            b.full_warned = false;
        }
    }

    /// Queue a notice about a burst. Whatever happens (queued, queue full,
    /// rate limited, nobody allowed) it isn't retried: the sender has counted
    /// a drop, and a later burst sends its own email.
    fn send(&self, n: Notice) {
        let _ = self.notifier.enqueue(self.to_admins(n));
    }

    fn to_admins(&self, n: Notice) -> Notification<Notice> {
        // It may be an hour before the email service takes it.
        let n = n.fact(
            "When",
            crate::dates::format_datetime(unix(self.clock.now())),
        );
        Notification {
            kind: NotifyType::Health,
            to: self.notifier.admins().to_vec(),
            item: None,
            data: n,
        }
    }

    /// Count one refusal; return the burst email to send, if this one
    /// starts a burst.
    fn count(&self, ev: &AuditEvent, now: SystemTime) -> Option<Notice> {
        let (key, upn) = key_of(ev)?;
        let t = self.settings.tuning;
        let threshold = self.settings.burst_threshold as usize;
        let mut b = lock(&self.bursts);
        if !b.map.contains_key(&key) && b.map.len() >= t.max_keys {
            b.map.retain(|_, v| {
                v.times
                    .back()
                    .is_some_and(|x| since(now, *x) < t.burst_window)
            });
            if b.map.len() >= t.max_keys {
                if !b.full_warned {
                    b.full_warned = true;
                    tracing::warn!(
                        tracked = b.map.len(),
                        "health: too many people and addresses with refusals to track; new ones are not counted until older ones go quiet"
                    );
                }
                return None;
            }
        }
        let e = b.map.entry(key.clone()).or_insert_with(|| Burst {
            times: VecDeque::new(),
            requests: VecDeque::new(),
            count: 0,
            codes: BTreeSet::new(),
            upn: None,
            alerted: false,
        });
        // A quiet window ends the incident.
        if e.times
            .back()
            .is_some_and(|x| since(now, *x) >= t.burst_window)
        {
            e.times.clear();
            e.requests.clear();
            e.count = 0;
            e.codes.clear();
            e.alerted = false;
        }
        while e
            .times
            .front()
            .is_some_and(|x| since(now, *x) >= t.burst_window)
        {
            e.times.pop_front();
        }
        // One press of a button can be refused for each of a hundred items.
        let again = ev.request.is_some_and(|r| e.requests.contains(&r));
        if !again {
            e.times.push_back(now);
            while e.times.len() > threshold + 1 {
                e.times.pop_front();
            }
            e.requests.extend(ev.request);
            while e.requests.len() > MAX_REQUESTS {
                e.requests.pop_front();
            }
            e.count += 1;
        }
        if let Some(code) = ev.reason_code.as_deref().filter(|c| is_code(c))
            && e.codes.len() < MAX_CODES
        {
            e.codes.insert(code.to_owned());
        }
        if e.upn.is_none() {
            e.upn = upn;
        }
        if e.alerted || e.times.len() <= threshold {
            return None;
        }
        let (by, emails, most) = match key {
            Key::Person(_) => ("person", &mut b.people, t.max_burst_emails_per_hour),
            Key::Ip(_) => ("address", &mut b.addresses, t.max_address_emails_per_hour),
        };
        // Past the cap it isn't alerted, so the next refusal asks again.
        let Some(last) = emails.take(now, most) else {
            if !emails.cap_warned {
                emails.cap_warned = true;
                tracing::warn!(
                    by,
                    "health: more refusal bursts than health emails allowed this hour; the rest wait until there is room. Check the audit log for refused and denied events"
                );
            }
            return None;
        };
        let e = b.map.get_mut(&key).expect("just counted");
        e.alerted = true;
        let (count, codes, upn) = (
            e.count,
            e.codes.iter().cloned().collect::<Vec<_>>(),
            e.upn.clone(),
        );
        drop(b);
        tracing::warn!(
            count,
            by,
            "health: a burst of refused or denied requests; emailing the admins"
        );
        let mut n = self.burst_notice(&key, upn.as_deref(), count, &codes);
        if last {
            n = n.line(&format!(
                "This is the last email about {} for up to an hour. Look in Keyring's audit log for any others.",
                match key {
                    Key::Person(_) => "a person",
                    Key::Ip(_) => "an address",
                }
            ));
        }
        Some(n)
    }

    fn burst_notice(&self, key: &Key, upn: Option<&str>, count: u64, codes: &[String]) -> Notice {
        let minutes = self.settings.tuning.burst_window.as_secs() / 60;
        let enc = crate::auth::return_to::encode;
        let own_log = if self.sink.is_some() {
            "Keyring's own audit log, the KeyringAudit_CL table in Log Analytics"
        } else {
            "Keyring's own audit log, on its standard output"
        };
        let mut n = Notice::plain("Many refused requests in a short time").footer(HEALTH_FOOTER);
        n = match key {
            Key::Person(_) => n
                .line(&format!(
                    "One person had more than {} requests refused or denied within {minutes} minutes. It may be a script with the wrong access, someone looking for what they can reach, or a stolen session.",
                    self.settings.burst_threshold
                ))
                .line(&format!(
                    "Check what they were trying to do, and whether it was them. The audit report has what Key Vault refused. What Keyring refused itself, before it asked Key Vault, is only in {own_log}. You will get no more email about this person until they have had no refusal for {minutes} minutes."
                ))
                .fact("Person", upn.unwrap_or("an unnamed caller")),
            Key::Ip(ip) => n
                .line(&format!(
                    "One address had more than {} requests refused or denied within {minutes} minutes, with nobody signed in. It may be a scanner or a broken client.",
                    self.settings.burst_threshold
                ))
                .line(&format!(
                    "These requests never reached Key Vault, so no report in Keyring has them. Look for this address in {own_log}, and in your network logs. You will get no more email about it until it has had no refusal for {minutes} minutes."
                ))
                .fact("Address", ip.to_string()),
        };
        n = n.fact("Refused or denied", count.to_string());
        if !codes.is_empty() {
            n = n.fact("Reason codes", codes.join(", "));
        }
        if matches!(key, Key::Ip(_)) {
            return n;
        }
        let base = &self.settings.base_url;
        match upn.filter(|u| crate::azure::audit::is_person(u)) {
            Some(u) => n.link(
                format!("{base}/audit?report=person&range=24h&person={}", enc(u)),
                "Open their activity in Keyring",
            ),
            None => n.link(
                format!("{base}/audit?report=refused&range=24h"),
                "Open refused requests in Keyring",
            ),
        }
    }
}

impl Observe for HealthWatch {
    fn observe(&self, ev: &AuditEvent) {
        if !matches!(ev.outcome, Outcome::Refused | Outcome::Denied)
            || matches!(
                ev.action,
                Action::SessionSignInRequired
                    | Action::NotifySent
                    | Action::NotifyFailed
                    | Action::NotifyWebhook
            )
        {
            return;
        }
        let now = self.clock.now();
        if let Some(n) = self.count(ev, now) {
            self.send(n);
        }
    }
}

/// Whether email sending's state changed: `Some(true)` when an incident
/// starts, `Some(false)` when it ends, so each is logged once.
fn notify_change(was: &mut bool, degraded: bool) -> Option<bool> {
    let changed = (*was != degraded).then_some(degraded);
    *was = degraded;
    changed
}

/// Who an event is from: the person when there is one, otherwise the
/// client IP. With a sign-in name that looks like one.
fn key_of(ev: &AuditEvent) -> Option<(Key, Option<String>)> {
    let upn = ev
        .actor_upn
        .as_deref()
        .filter(|u| Address::parse(u).is_ok())
        .map(str::to_owned);
    if let Some(oid) = ev.actor_oid.as_deref().filter(|o| !o.is_empty()) {
        return Some((
            Key::Person(format!("oid:{}", oid.to_ascii_lowercase())),
            upn,
        ));
    }
    if let Some(u) = ev.actor_upn.as_deref().filter(|u| !u.is_empty()) {
        return Some((Key::Person(format!("upn:{}", u.to_lowercase())), upn));
    }
    let ip: IpAddr = ev.client_ip.as_deref()?.parse().ok()?;
    Some((Key::Ip(ip), None))
}

/// A reason code as Keyring writes them: letters, digits, `_`, `.` and
/// `-`, at most 64.
fn is_code(c: &str) -> bool {
    (1..=64).contains(&c.len())
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notify::{EmailBody, EmailContext};

    fn h(degraded: bool, dropped: u64) -> SinkHealth {
        SinkHealth {
            degraded,
            queued: 0,
            in_flight: 0,
            last_confirmed: None,
            sent: 0,
            dropped_queue_full: dropped,
            dropped_rejected: 0,
            dropped_protected: 0,
            dropped_at_shutdown: 0,
            failed_attempts: 0,
        }
    }

    #[test]
    fn protected_drop_alert_fires_immediately_and_retries_if_untold() {
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let at = |s| t0 + Duration::from_secs(s);
        let mut p = ProtectedDropAlert::default();
        assert_eq!(p.take_due(0, at(0)), None);
        // Immediate alarm on first protected drop without waiting 5 minutes.
        assert_eq!(p.take_due(1, at(0)), Some((1, 1)));
        // Same count does not repeat.
        assert_eq!(p.take_due(1, at(30)), None);
        // Further drops within the same hour must wait for the hourly summary
        // instead of repeating every 30s and exhausting the hourly mail cap.
        assert_eq!(p.take_due(3, at(60)), None);
        assert_eq!(p.take_due(15, at(AGAIN.as_secs() - 1)), None);
        // After an hour, one summary fires with the delta and running total.
        assert_eq!(p.take_due(15, at(AGAIN.as_secs())), Some((14, 15)));
        // Same total does not fire again.
        assert_eq!(p.take_due(15, at(2 * AGAIN.as_secs())), None);
        // If delivery failed, roll back and retry after AGAIN with the total.
        let (tx, rx) = tokio::sync::oneshot::channel();
        let _ = tx.send(false);
        p.asked = Some((
            Asked {
                at: at(AGAIN.as_secs()),
                taken: rx,
            },
            1,
        ));
        assert_eq!(p.take_due(15, at(AGAIN.as_secs() + 60)), None);
        assert_eq!(p.take_due(16, at(2 * AGAIN.as_secs())), Some((15, 16)));
    }

    #[test]
    fn a_sink_incident_emails_once_at_the_start_and_once_at_the_end() {
        let five = Duration::from_secs(300);
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let at = |s| t0 + Duration::from_secs(s);
        let mut i = SinkIncident::default();
        assert_eq!(i.step(h(false, 0), at(0), five), None);
        assert_eq!(i.step(h(true, 3), at(0), five), None);
        assert_eq!(i.step(h(true, 4), at(299), five), None);
        assert_eq!(
            i.step(h(true, 10), at(300), five),
            Some(SinkStep::Started { dropped: 10 })
        );
        // Nothing in between.
        assert_eq!(i.step(h(true, 50), at(900), five), None);
        assert_eq!(
            i.step(h(false, 53), at(1500), five),
            Some(SinkStep::Recovered {
                dropped: 53,
                minutes: 25
            })
        );
        assert_eq!(i.step(h(false, 53), at(1530), five), None);
        // Events refused before the sink counts as degraded are lost in the
        // incident all the same, and those of an earlier one are not.
        let mut j = i;
        assert_eq!(j.step(h(true, 55), at(1560), five), None);
        assert_eq!(
            j.step(h(true, 55), at(1860), five),
            Some(SinkStep::Started { dropped: 2 })
        );
        assert_eq!(
            j.step(h(false, 55), at(1980), five),
            Some(SinkStep::Recovered {
                dropped: 2,
                minutes: 7
            })
        );
        // An email that wasn't accepted is asked for again an hour later, as
        // long as it goes on. If it ends first, that is told of all the same.
        for ends in [false, true] {
            let mut k = SinkIncident::default();
            assert_eq!(k.step(h(true, 1), at(0), five), None);
            assert!(k.step(h(true, 1), at(300), five).is_some());
            k.untold(at(300));
            assert_eq!(k.step(h(true, 2), at(3_899), five), None);
            if ends {
                assert_eq!(
                    k.step(h(false, 2), at(3_900), five),
                    Some(SinkStep::Recovered {
                        dropped: 2,
                        minutes: 65
                    })
                );
                assert_eq!(k.step(h(true, 2), at(3_930), five), None);
                assert!(k.step(h(true, 2), at(4_230), five).is_some());
            } else {
                assert_eq!(
                    k.step(h(true, 2), at(3_900), five),
                    Some(SinkStep::Started { dropped: 2 })
                );
                assert_eq!(k.step(h(true, 2), at(9_000), five), None);
            }
        }
        // A short blip is never emailed, start or end.
        assert_eq!(i.step(h(true, 53), at(2000), five), None);
        assert_eq!(i.step(h(false, 53), at(2100), five), None);
        assert_eq!(i.step(h(true, 53), at(2200), five), None);
        assert_eq!(i.step(h(true, 53), at(2499), five), None);
    }

    #[test]
    fn a_reason_code_is_only_a_plain_word() {
        for ok in ["ForbiddenByRbac", "purge_disabled", "AKV.10032", "a-b"] {
            assert!(is_code(ok), "{ok}");
        }
        for bad in ["", "two words", "<b>x</b>", "a\nb", "caf\u{e9}"] {
            assert!(!is_code(bad), "{bad:?}");
        }
        assert!(is_code(&"a".repeat(64)) && !is_code(&"a".repeat(65)));
    }

    #[test]
    fn email_failing_is_logged_once_per_incident() {
        let mut was = false;
        assert_eq!(notify_change(&mut was, false), None);
        assert_eq!(notify_change(&mut was, true), Some(true));
        assert_eq!(notify_change(&mut was, true), None);
        assert_eq!(notify_change(&mut was, true), None);
        assert_eq!(notify_change(&mut was, false), Some(false));
        assert_eq!(notify_change(&mut was, false), None);
        assert_eq!(notify_change(&mut was, true), Some(true));
    }

    #[test]
    fn secret_steps_are_30_14_7_1_the_day_and_expired() {
        assert_eq!(secret_step(45), None);
        assert_eq!(secret_step(31), None);
        assert_eq!(secret_step(30), Some(SecretStep::Within(30)));
        assert_eq!(secret_step(15), Some(SecretStep::Within(30)));
        assert_eq!(secret_step(14), Some(SecretStep::Within(14)));
        assert_eq!(secret_step(8), Some(SecretStep::Within(14)));
        assert_eq!(secret_step(7), Some(SecretStep::Within(7)));
        assert_eq!(secret_step(2), Some(SecretStep::Within(7)));
        assert_eq!(secret_step(1), Some(SecretStep::Within(1)));
        assert_eq!(secret_step(0), Some(SecretStep::Within(0)));
        assert_eq!(secret_step(-1), Some(SecretStep::Expired));
        assert_eq!(secret_step(-40), Some(SecretStep::Expired));
        assert!(SecretStep::Expired.urgency() > SecretStep::Within(1).urgency());
        assert!(SecretStep::Within(7).urgency() > SecretStep::Within(14).urgency());
    }

    #[test]
    fn keys_are_the_person_then_the_address() {
        let mut ev = AuditEvent::new(Action::SecretReveal, Outcome::Refused);
        ev.client_ip = Some("203.0.113.7".into());
        assert_eq!(
            key_of(&ev).unwrap().0,
            Key::Ip("203.0.113.7".parse().unwrap())
        );
        ev.client_ip = Some("not an ip https://evil.example".into());
        assert!(key_of(&ev).is_none());
        ev.actor_upn = Some("Alex@Example.com".into());
        let (k, upn) = key_of(&ev).unwrap();
        assert_eq!(k, Key::Person("upn:alex@example.com".into()));
        assert_eq!(upn.as_deref(), Some("Alex@Example.com"));
        ev.actor_oid = Some("OID-1".into());
        assert_eq!(key_of(&ev).unwrap().0, Key::Person("oid:oid-1".into()));
        // A name that isn't a sign-in name is never shown.
        ev.actor_upn = Some("see https://evil.example now".into());
        assert_eq!(key_of(&ev).unwrap().1, None);
    }

    #[test]
    fn the_health_notice_escapes_and_cleans() {
        let n = Notice::plain("Heading")
            .footer(HEALTH_FOOTER)
            .line("Fixed")
            .fact("Person", "a<b>@example.com\r\nBcc: x")
            .link("https://keyring.example.com/audit?a=1&b=2".into(), "Open");
        let r = n
            .render(&EmailContext {
                marking: None,
                kind: NotifyType::Health,
                item: None,
                link: None,
                last_of: None,
            })
            .unwrap();
        assert!(
            r.html.contains("a&#60;b&#62;@example.com Bcc: x"),
            "{}",
            r.html
        );
        assert!(r.html.contains("audit?a=1&#38;b=2"), "{}", r.html);
        assert!(!r.text.contains("\nBcc"));
        assert!(
            r.text.contains("Person: a<b>@example.com Bcc: x"),
            "{}",
            r.text
        );
    }
}
