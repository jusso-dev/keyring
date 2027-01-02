//! The audit sink: Keyring's own audit events, also sent to a custom table
//! in Log Analytics through the Azure Monitor Logs Ingestion API.
//!
//! Not to be confused with Key Vault's audit log, which the audit pages
//! read as the signed-in person. The sink only writes Keyring's own events.
//!
//! - **Who writes.** Every request carries a token for
//!   [`MONITOR_RESOURCE`] from Keyring's one configured managed identity,
//!   and nothing else. Never a person's token, never a client secret.
//! - **Who acted.** Each row's actor columns come from the event, which
//!   [`super::record`] got from the verified session at the moment of the
//!   action. The sender never looks up or guesses an actor.
//! - **Batching.** One sender task flushes every few seconds, or sooner
//!   once a batch is full, and keeps each call under the API's 1 MB limit.
//!   Bodies are gzipped.
//! - **Failure.** 429 and 5xx are retried with backoff, honouring
//!   `Retry-After`. A 401 or 403 drops the cached token and is retried. A
//!   batch any other 4xx refuses (or a redirect) is dropped and counted.
//!   The sink is degraded once retries have gone on for
//!   [`Tuning::degraded_after`] with no success. The queue is
//!   bounded. Reserved rows survive queue pressure; ordinary rows may be evicted. Every event has already
//!   gone to standard output, so the platform's console log still has it.
//! - **Shutdown.** [`AuditSink::shutdown`] sends what is queued, for up to
//!   [`Tuning::shutdown_grace`].
//!
//! Never logs a row, a body or a token: only status codes and counts.

use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use reqwest::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE};
use tokio::sync::{Notify, watch};

use super::{AuditEvent, KEYRING_VERSION, SCHEMA_VERSION, instance};
use crate::auth::assertion::ManagedIdentityTokens;
use crate::lock;

/// The resource the managed identity's token is asked for. The bearer
/// token's scope is `https://monitor.azure.com/.default`.
pub const MONITOR_RESOURCE: &str = "https://monitor.azure.com";

/// Logs Ingestion API version.
pub const API_VERSION: &str = "2023-01-01";

/// Batching, retry and failure timings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tuning {
    /// Maximum queued rows and outstanding protected reservations.
    pub queue_capacity: usize,
    /// Most events in one call.
    pub batch_max: usize,
    /// How often the queue is flushed when it isn't full.
    pub flush_every: Duration,
    /// Largest JSON body in one call, before gzip. The API takes 1 MB.
    pub max_body_bytes: usize,
    /// How long the sink must have been failing to count as degraded.
    pub degraded_after: Duration,
    /// How long shutdown waits to send what is queued.
    pub shutdown_grace: Duration,
    /// First wait before a retry. Doubles each time, up to `backoff_max`.
    pub backoff_first: Duration,
    pub backoff_max: Duration,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            queue_capacity: 10_000,
            batch_max: 500,
            flush_every: Duration::from_secs(5),
            // Under 1 MB (1,048,576 bytes) with room for the brackets.
            max_body_bytes: 1_000_000,
            degraded_after: Duration::from_secs(60),
            shutdown_grace: Duration::from_secs(10),
            backoff_first: Duration::from_secs(1),
            backoff_max: Duration::from_secs(60),
        }
    }
}

/// Longest `Retry-After` believed.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(300);

/// One column of the `KeyringAudit_CL` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Column {
    /// The table's column, as in `infra/modules/audit-sink.bicep`.
    pub name: &'static str,
    /// The same column in the stream Keyring sends. Only `time` differs:
    /// the rule's transform makes it `TimeGenerated`.
    pub stream: &'static str,
    /// Its Log Analytics type.
    pub kind: &'static str,
    /// The schema version 1 field it holds, or [`WRITER`].
    pub field: &'static str,
}

/// The `field` of the writer column, which isn't an event field.
pub const WRITER: &str = "writer";

const fn col(name: &'static str, kind: &'static str, field: &'static str) -> Column {
    Column {
        name,
        stream: name,
        kind,
        field,
    }
}

/// Every column, in order. The one source of truth for the table: the
/// Bicep module's stream and table columns and the event's field names are
/// all checked against this (`tests/audit_events.rs`). `TimeGenerated` is
/// the event's `time`, sent as `time` and renamed by the rule's transform. The actor columns name the person who acted and are empty only
/// for events with nobody signed in. The writer columns name Keyring.
pub const COLUMNS: &[Column] = &[
    Column {
        name: "TimeGenerated",
        stream: "time",
        kind: "datetime",
        field: "time",
    },
    col("EventId", "string", "event_id"),
    col("SchemaVersion", "int", "schema_version"),
    col("Action", "string", "action"),
    col("Outcome", "string", "outcome"),
    col("ReasonCode", "string", "reason_code"),
    col("ActorObjectId", "string", "actor_oid"),
    col("ActorTenantId", "string", "actor_tid"),
    col("ActorUpn", "string", "actor_upn"),
    col("SessionRef", "string", "session_ref"),
    col("ClientIp", "string", "client_ip"),
    col("UserAgent", "string", "user_agent"),
    col("Vault", "string", "vault"),
    col("ItemKind", "string", "item_kind"),
    col("ItemName", "string", "item_name"),
    col("ItemVersion", "string", "item_version"),
    col("KvRequestId", "string", "kv_request_id"),
    col("Reason", "string", "reason"),
    col("Ticket", "string", "ticket"),
    col("Role", "string", "role"),
    col("RoleScope", "string", "role_scope"),
    col("RoleDuration", "string", "role_duration"),
    col("NotifyType", "string", "notify_type"),
    col("NotifyRecipientCount", "int", "notify_recipient_count"),
    col("NotifyRecipients", "string", "notify_recipients"),
    col("NotifyEventCount", "int", "notify_event_count"),
    col("RevealLimitFrom", "string", "reveal_limit_from"),
    col("RevealLimitTo", "string", "reveal_limit_to"),
    col("SharePrincipalId", "string", "share_principal_id"),
    col("SharePrincipalType", "string", "share_principal_type"),
    col("ShareUntil", "string", "share_until"),
    col("SharePath", "string", "share_path"),
    col("WriterIdentityClientId", "string", WRITER),
    col("KeyringInstance", "string", "instance"),
    col("KeyringVersion", "string", "keyring_version"),
    col("EventSequence", "long", "event_sequence"),
    col("CorrelationId", "string", "correlation_id"),
    col("ActorKind", "string", "actor_kind"),
    col("AuditTarget", "string", "audit_target"),
];

struct StreamRow<'a> {
    ev: &'a AuditEvent,
    writer: &'a str,
    minimise: bool,
}

impl serde::Serialize for StreamRow<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let ev = self.ev;
        let mut m = serializer.serialize_map(None)?;
        macro_rules! opt {
            ($k:literal, $v:expr) => {
                if let Some(v) = $v {
                    m.serialize_entry($k, &v)?;
                }
            };
        }
        m.serialize_entry("time", &ev.time)?;
        m.serialize_entry("EventId", &ev.event_id)?;
        m.serialize_entry("SchemaVersion", &SCHEMA_VERSION)?;
        m.serialize_entry("Action", ev.action.as_str())?;
        m.serialize_entry("Outcome", ev.outcome.as_str())?;
        m.serialize_entry("EventSequence", &ev.sequence)?;
        m.serialize_entry("CorrelationId", &ev.correlation_id())?;
        m.serialize_entry("ActorKind", ev.actor_kind())?;
        m.serialize_entry("AuditTarget", ev.target())?;
        opt!("ReasonCode", ev.reason_code.as_deref());
        opt!("ActorTenantId", ev.actor_tid.as_deref());
        opt!("SessionRef", ev.session_ref.as_deref());
        opt!("ClientIp", ev.client_ip.as_deref());
        opt!("ItemKind", ev.item_kind);
        opt!("KvRequestId", ev.kv_request_id.as_deref());
        opt!("NotifyType", ev.notify_type);
        opt!("NotifyRecipientCount", ev.notify_recipient_count);
        opt!("NotifyEventCount", ev.notify_event_count);
        opt!("RevealLimitFrom", ev.reveal_limit_from);
        opt!("RevealLimitTo", ev.reveal_limit_to);
        opt!("SharePrincipalType", ev.share_principal_type);
        opt!("SharePath", ev.share_path);
        // No full personal identifiers, user input, names or file contents in the
        // reduced stream. This also covers rows sent through a reserved slot.
        if !self.minimise {
            opt!("ActorObjectId", ev.actor_oid.as_deref());
            opt!("ActorUpn", ev.actor_upn.as_deref());
            opt!("UserAgent", ev.user_agent.as_deref());
            opt!("Vault", ev.vault.as_deref());
            opt!("ItemName", ev.item_name.as_deref());
            opt!("ItemVersion", ev.item_version.as_deref());
            opt!("Reason", ev.reason.as_deref());
            opt!("Ticket", ev.ticket.as_deref());
            opt!("Role", ev.role.as_deref());
            opt!("RoleScope", ev.role_scope.as_deref());
            opt!("RoleDuration", ev.role_duration.as_deref());
            opt!("NotifyRecipients", ev.notify_recipients.as_deref());
            opt!("SharePrincipalId", ev.share_principal_id.as_deref());
            opt!("ShareUntil", ev.share_until.as_deref());
        }
        m.serialize_entry("WriterIdentityClientId", self.writer)?;
        m.serialize_entry("KeyringInstance", instance())?;
        m.serialize_entry("KeyringVersion", KEYRING_VERSION)?;
        m.end()
    }
}

/// One event as a row of the stream, JSON (serialized directly without an
/// intermediate `serde_json::Map`).
pub fn row(ev: &AuditEvent, writer: &str) -> Vec<u8> {
    encode(ev, writer, false)
}

fn encode(ev: &AuditEvent, writer: &str, minimise: bool) -> Vec<u8> {
    serde_json::to_vec(&StreamRow {
        ev,
        writer,
        minimise,
    })
    .unwrap_or_default()
}

/// Counts since start, for `/healthz/audit`.
#[derive(Debug, Default)]
struct Counts {
    sent: AtomicU64,
    dropped_queue_full: AtomicU64,
    dropped_rejected: AtomicU64,
    dropped_at_shutdown: AtomicU64,
    failed_attempts: AtomicU64,
}

/// What `/healthz/audit` shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Health {
    pub degraded: bool,
    pub queued: usize,
    pub in_flight: usize,
    pub last_confirmed: Option<SystemTime>,
    pub sent: u64,
    pub dropped_queue_full: u64,
    pub dropped_rejected: u64,
    pub dropped_at_shutdown: u64,
    pub failed_attempts: u64,
}

/// The running sink. Shared by the app state and the session store.
#[derive(Default)]
struct Queue {
    // Protected events keep their slot until the sender takes them.
    rows: VecDeque<(bool, Vec<u8>)>,
    reservations: usize,
    in_flight: usize,
    last_confirmed: Option<SystemTime>,
    /// Wake the sender early (used on startup to probe the sink right away).
    flush_soon: bool,
    /// True from startup `flush_now()` until the first delivery resolves
    /// (confirmed by 204 or recorded as a failure). Keeps `reserve()`,
    /// `degraded()` and `/healthz/audit` in lockstep with no lock-gap race.
    probe_pending: bool,
    /// Copy of the startup `settings.applied` row kept until the first HTTP
    /// 204 confirms the sink, so cold-start 400/404 rejections automatically
    /// re-probe on backoff and recover once the DCR/table is fixed.
    startup_probe: Option<Vec<u8>>,
    /// The sender has ended.
    closed: bool,
}

#[derive(Debug)]
pub(crate) struct Reservation {
    sink: Option<Arc<AuditSink>>,
}

impl Reservation {
    pub(crate) fn commit(mut self, ev: &AuditEvent) {
        let sink = self.sink.take().expect("uncommitted audit reservation");
        let row = encode(ev, sink.identity.client_id(), sink.minimise);
        let mut q = lock(&sink.queue);
        q.reservations -= 1;
        // As in [`AuditSink::enqueue`]: nobody will send it now.
        if q.closed {
            sink.count_shutdown_drop(1);
            return;
        }
        q.rows.push_back((true, row));
        if q.rows.len() >= sink.tuning.batch_max {
            sink.wake.notify_one();
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if let Some(sink) = &self.sink {
            lock(&sink.queue).reservations -= 1;
        }
    }
}

/// When sending started failing and when the last failure happened.
#[derive(Clone, Copy)]
struct Failing {
    since: Instant,
    last: Instant,
    /// True while a batch is actively retrying (not idle after an isolated
    /// rejected batch).
    retrying: bool,
}

pub struct AuditSink {
    url: String,
    tuning: Tuning,
    identity: Arc<ManagedIdentityTokens>,
    http: reqwest::Client,
    queue: Mutex<Queue>,
    /// Wakes the sender when a batch is full.
    wake: Notify,
    counts: Counts,
    /// Failure state, cleared by the next accepted batch.
    failing: Mutex<Option<Failing>>,
    pub(super) minimise: bool,
    stop: watch::Sender<bool>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl std::fmt::Debug for AuditSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditSink")
            .field("health", &self.health())
            .finish_non_exhaustive()
    }
}

/// How one call ended.
enum Sent {
    Ok,
    /// Try again after this long.
    Retry(Duration),
    /// The batch was refused for good.
    Rejected,
}

impl AuditSink {
    /// Start the sender task. Needs a Tokio runtime. `http` must be the
    /// main client: HTTPS only, no redirects.
    pub fn start(
        url: String,
        tuning: Tuning,
        identity: Arc<ManagedIdentityTokens>,
        http: reqwest::Client,
    ) -> Arc<Self> {
        Self::start_with_privacy(url, tuning, identity, http, false)
    }

    pub(crate) fn start_with_privacy(
        url: String,
        tuning: Tuning,
        identity: Arc<ManagedIdentityTokens>,
        http: reqwest::Client,
        minimise: bool,
    ) -> Arc<Self> {
        let (stop, stop_rx) = watch::channel(false);
        let sink = Arc::new(Self {
            url,
            tuning,
            identity,
            http,
            queue: Mutex::new(Queue::default()),
            wake: Notify::new(),
            counts: Counts::default(),
            failing: Mutex::new(None),
            minimise,
            stop,
            task: Mutex::new(None),
        });
        let task = tokio::spawn(sink.clone().run(stop_rx));
        *lock(&sink.task) = Some(task);
        sink
    }

    /// Ask the background sender to flush what is queued without waiting for
    /// `flush_every` (used at startup so `settings.applied` probes the endpoint
    /// immediately).
    pub fn flush_now(&self) {
        let mut q = lock(&self.queue);
        if !q.closed && !q.rows.is_empty() {
            q.flush_soon = true;
            if q.last_confirmed.is_none() {
                q.probe_pending = true;
                if q.startup_probe.is_none() {
                    q.startup_probe = q.rows.front().map(|(_, row)| row.clone());
                }
            }
            drop(q);
            self.wake.notify_one();
        }
    }

    fn is_degraded_locked(&self, q: &Queue) -> bool {
        let ever_confirmed = q.last_confirmed.is_some();
        q.rows.len() + q.reservations >= self.tuning.queue_capacity
            || (!ever_confirmed && q.probe_pending)
            || self.degraded_sender(ever_confirmed)
    }

    pub(crate) fn reserve(self: &Arc<Self>) -> Option<Reservation> {
        let mut q = lock(&self.queue);
        if self.is_degraded_locked(&q) || *self.stop.borrow() || self.stop.is_closed() {
            return None;
        }
        q.reservations += 1;
        Some(Reservation {
            sink: Some(self.clone()),
        })
    }

    /// Queue an event. Never blocks on the network. When the queue is full
    /// the oldest unprotected row or the incoming event is dropped and counted.
    ///
    /// An event with no session (a refused request nobody signed in for, a
    /// failed sign-in) can't take the last tenth of the queue: past that it
    /// is dropped and counted itself, so a flood of anonymous requests while
    /// Log Analytics is slow can't push out people's reveals and changes.
    pub fn enqueue(&self, ev: &AuditEvent) {
        let row = encode(ev, self.identity.client_id(), self.minimise);
        let anonymous = ev.session_ref.is_none();
        let len = {
            let mut q = lock(&self.queue);
            // The sender has ended, so this one is only on standard output.
            if q.closed {
                self.count_shutdown_drop(1);
                return;
            }
            let cap = self.tuning.queue_capacity;
            let occupied = q.rows.len() + q.reservations;
            if anonymous && occupied >= cap - cap / 10 {
                self.counts
                    .dropped_queue_full
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
            if occupied >= cap {
                self.counts
                    .dropped_queue_full
                    .fetch_add(1, Ordering::Relaxed);
                // Preserve FIFO and keep the admission path constant-time when
                // a long run of protected records is waiting at the front.
                if q.rows.front().is_none_or(|(protected, _)| *protected) {
                    return;
                }
                q.rows.pop_front();
            }
            q.rows.push_back((false, row));
            q.rows.len()
        };
        if len >= self.tuning.batch_max {
            self.wake.notify_one();
        }
    }

    /// True once sending has failed for longer than
    /// [`Tuning::degraded_after`] with no success since, while a cold-started
    /// sink's initial probe is unresolved or has failed (any status, including
    /// 400/404), or when the queue is full.
    pub fn degraded(&self) -> bool {
        let q = lock(&self.queue);
        self.is_degraded_locked(&q)
    }

    fn degraded_for(&self) -> Duration {
        self.tuning
            .degraded_after
            .saturating_mul(10)
            .max(Duration::from_secs(600))
    }

    fn degraded_sender(&self, ever_confirmed: bool) -> bool {
        let degraded_for = self.degraded_for();
        lock(&self.failing).is_some_and(|f| {
            let cold_start_failing = !ever_confirmed;
            let retrying_too_long = f.retrying && f.since.elapsed() >= self.tuning.degraded_after;
            let repeated_rejects = f.last.saturating_duration_since(f.since)
                >= self.tuning.degraded_after
                && f.last.elapsed() < degraded_for;
            cold_start_failing || retrying_too_long || repeated_rejects
        })
    }

    pub fn health(&self) -> Health {
        let c = &self.counts;
        let q = lock(&self.queue);
        Health {
            degraded: self.is_degraded_locked(&q),
            queued: q.rows.len(),
            in_flight: q.in_flight,
            last_confirmed: q.last_confirmed,
            sent: c.sent.load(Ordering::Relaxed),
            dropped_queue_full: c.dropped_queue_full.load(Ordering::Relaxed),
            dropped_rejected: c.dropped_rejected.load(Ordering::Relaxed),
            dropped_at_shutdown: c.dropped_at_shutdown.load(Ordering::Relaxed),
            failed_attempts: c.failed_attempts.load(Ordering::Relaxed),
        }
    }

    /// Send what is queued, for up to [`Tuning::shutdown_grace`], then stop
    /// the sender. Whatever is left is counted as dropped.
    pub async fn shutdown(&self) {
        let _ = self.stop.send(true);
        let task = lock(&self.task).take();
        let Some(mut task) = task else { return };
        let dropped = || self.counts.dropped_at_shutdown.load(Ordering::Relaxed);
        let before = dropped();
        if tokio::time::timeout(self.tuning.shutdown_grace, &mut task)
            .await
            .is_err()
        {
            task.abort();
            // Wait until it has stopped, so nothing is counted twice.
            let _ = task.await;
            // The batch being sent when the task was stopped is lost too.
            let left = self.close();
            self.count_shutdown_drop(left);
            tracing::warn!(
                dropped = dropped() - before,
                "audit sink: shutdown grace ran out; events still queued were only written to standard output"
            );
            return;
        }
        // Those of a request that went on after the sender's last look.
        let left = self.close();
        self.count_shutdown_drop(left);
        if dropped() > before {
            tracing::warn!(
                dropped = dropped() - before,
                "audit sink: stopped before every event was accepted; the rest were only written to standard output"
            );
        }
    }

    /// Take no more events. Gives how many were waiting.
    fn close(&self) -> usize {
        let mut q = lock(&self.queue);
        q.closed = true;
        q.probe_pending = false;
        q.startup_probe = None;
        std::mem::take(&mut q.rows).len() + std::mem::take(&mut q.in_flight)
    }

    async fn run(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        let mut retry_not_before: Option<Instant> = None;
        let mut next_probe: Option<Instant> = None;
        let mut probe_backoff = self.tuning.backoff_first;
        'outer: loop {
            // On the timer, send everything. When woken by a full batch,
            // send only full batches and leave the rest for the timer.
            let sleep_for = next_probe.map_or(self.tuning.flush_every, |at| {
                self.tuning
                    .flush_every
                    .min(at.saturating_duration_since(Instant::now()))
            });
            let timed = tokio::select! {
                () = tokio::time::sleep(sleep_for) => true,
                () = self.wake.notified() => false,
                _ = stop.wait_for(|s| *s) => break,
            };
            let flush_soon = std::mem::take(&mut lock(&self.queue).flush_soon);
            let flush_all = timed || flush_soon;
            let mut delivered_any = false;
            loop {
                if !flush_all && lock(&self.queue).rows.len() < self.tuning.batch_max {
                    break;
                }
                let Some(batch) = self.next_batch() else {
                    break;
                };
                delivered_any = true;
                if let Err(until) = self.deliver(batch, None, &mut stop).await {
                    retry_not_before = until;
                    break 'outer;
                }
            }
            if *stop.borrow() {
                break;
            }
            // If the cold-start probe was rejected (400/404) and no batch has
            // been confirmed yet, periodically re-probe with the startup row
            // so the sink recovers automatically once the DCR/table is fixed.
            let needs_probe = {
                let q = lock(&self.queue);
                q.last_confirmed.is_none() && q.startup_probe.is_some()
            };
            if !needs_probe {
                next_probe = None;
            } else if delivered_any && next_probe.is_none() {
                next_probe = Some(Instant::now() + probe_backoff);
                probe_backoff = (probe_backoff * 2).min(self.tuning.backoff_max);
            } else if next_probe.is_some_and(|at| Instant::now() >= at) {
                let probe_row = {
                    let mut q = lock(&self.queue);
                    if q.last_confirmed.is_none() {
                        q.startup_probe.clone().inspect(|_| {
                            q.in_flight = 1;
                        })
                    } else {
                        None
                    }
                };
                if let Some(row) = probe_row {
                    if let Err(until) = self.deliver(vec![row], None, &mut stop).await {
                        retry_not_before = until;
                        break 'outer;
                    }
                    if lock(&self.queue).last_confirmed.is_some() {
                        next_probe = None;
                    } else {
                        next_probe = Some(Instant::now() + probe_backoff);
                        probe_backoff = (probe_backoff * 2).min(self.tuning.backoff_max);
                    }
                } else {
                    next_probe = None;
                }
            }
            if *stop.borrow() {
                break;
            }
        }
        // Shutdown: send what is left, within the grace period, honoring any
        // active Retry-After window from the interrupted send.
        let deadline = Instant::now() + self.tuning.shutdown_grace;
        if let Some(until) = retry_not_before {
            if until >= deadline {
                let left = std::mem::take(&mut lock(&self.queue).rows).len();
                self.count_shutdown_drop(left);
                return;
            }
            let wait = until.saturating_duration_since(Instant::now());
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
            }
        }
        while let Some(batch) = self.next_batch() {
            if Instant::now() >= deadline {
                self.drop_in_flight(&self.counts.dropped_at_shutdown);
                continue;
            }
            if self
                .deliver(batch, Some(deadline), &mut stop)
                .await
                .is_err()
            {
                // This batch could not be delivered before the deadline (e.g.
                // Retry-After or timeout). Stop immediately so later batches
                // are never sent out of order or inside a Retry-After window.
                let left = std::mem::take(&mut lock(&self.queue).rows).len();
                self.count_shutdown_drop(left);
                break;
            }
        }
    }

    fn count_shutdown_drop(&self, n: usize) {
        self.counts
            .dropped_at_shutdown
            .fetch_add(n as u64, Ordering::Relaxed);
    }

    /// Take the next batch off the queue: at most `batch_max` rows and
    /// `max_body_bytes` of JSON. A row too big to ever send is dropped.
    fn next_batch(&self) -> Option<Vec<Vec<u8>>> {
        let mut q = lock(&self.queue);
        let mut batch = Vec::new();
        // `[` and `]`.
        let mut size = 2;
        while let Some((_, row)) = q.rows.front() {
            if row.len() + 2 > self.tuning.max_body_bytes {
                q.rows.pop_front();
                self.counts.dropped_rejected.fetch_add(1, Ordering::Relaxed);
                tracing::warn!("audit sink: an event too large to send was dropped");
                continue;
            }
            let add = row.len() + usize::from(!batch.is_empty());
            if batch.len() >= self.tuning.batch_max || size + add > self.tuning.max_body_bytes {
                break;
            }
            size += add;
            batch.push(q.rows.pop_front().expect("row at front").1);
        }
        q.in_flight = batch.len();
        (!batch.is_empty()).then_some(batch)
    }

    // A status snapshot must never show a batch both waiting and lost.
    fn drop_in_flight(&self, counter: &AtomicU64) {
        let mut q = lock(&self.queue);
        counter.fetch_add(std::mem::take(&mut q.in_flight) as u64, Ordering::Relaxed);
    }

    /// Send one batch until it is accepted or refused for good. Before
    /// shutdown, retries until it works; after, only until `deadline`.
    /// Returns `Err(Some(until))` if shutdown began while waiting to retry:
    /// the end of a `Retry-After` the endpoint asked for, or now when the
    /// wait was Keyring's own backoff, since there may be no later.
    async fn deliver(
        &self,
        batch: Vec<Vec<u8>>,
        deadline: Option<Instant>,
        stop: &mut watch::Receiver<bool>,
    ) -> Result<(), Option<Instant>> {
        let (batch, body) = match tokio::task::spawn_blocking(move || {
            let res = gzip_array(&batch);
            (batch, res)
        })
        .await
        {
            Ok((batch, Ok(b))) => (batch, b),
            _ => {
                tracing::warn!("audit sink: could not compress a batch");
                self.drop_in_flight(&self.counts.dropped_rejected);
                return Ok(());
            }
        };
        let mut backoff = self.tuning.backoff_first;
        loop {
            let sent = match deadline {
                None => self.send(&body).await,
                Some(d) => {
                    let left = d.saturating_duration_since(Instant::now());
                    match tokio::time::timeout(left, self.send(&body)).await {
                        Ok(sent) => sent,
                        Err(_) => {
                            self.drop_in_flight(&self.counts.dropped_at_shutdown);
                            return Err(None);
                        }
                    }
                }
            };
            match sent {
                Sent::Ok => {
                    *lock(&self.failing) = None;
                    let mut q = lock(&self.queue);
                    q.last_confirmed = Some(SystemTime::now());
                    q.in_flight = 0;
                    q.probe_pending = false;
                    q.startup_probe = None;
                    self.counts
                        .sent
                        .fetch_add(batch.len() as u64, Ordering::Relaxed);
                    return Ok(());
                }
                Sent::Rejected => {
                    // Track rejected batches without letting a single isolated
                    // refusal permanently degrade an idle sink once established:
                    // on cold start (before any batch is confirmed) any refusal
                    // degrades immediately; afterwards repeated rejections
                    // spanning `degraded_after` degrade it, and the next
                    // accepted batch clears the state.
                    self.note_failure(false);
                    {
                        let mut q = lock(&self.queue);
                        q.probe_pending = false;
                        let dropped = std::mem::take(&mut q.in_flight);
                        self.counts
                            .dropped_rejected
                            .fetch_add(dropped as u64, Ordering::Relaxed);
                    }
                    return Ok(());
                }
                Sent::Retry(after) => {
                    self.note_failure(true);
                    let wait = if after.is_zero() { backoff } else { after };
                    backoff = (backoff * 2).min(self.tuning.backoff_max);
                    match deadline {
                        Some(d) => {
                            if d.saturating_duration_since(Instant::now()) <= wait {
                                self.drop_in_flight(&self.counts.dropped_at_shutdown);
                                return Err(None);
                            }
                            tokio::time::sleep(wait).await;
                        }
                        None => {
                            let wait_until = Instant::now().checked_add(after);
                            tokio::select! {
                                () = tokio::time::sleep(wait) => {}
                                _ = stop.wait_for(|s| *s) => {
                                    // Put it back at the front for the
                                    // shutdown flush, carrying the Retry-After
                                    // deadline so shutdown never retries
                                    // before the endpoint said to.
                                    let mut q = lock(&self.queue);
                                    q.in_flight = 0;
                                    for row in batch.into_iter().rev() {
                                        q.rows.push_front((true, row));
                                    }
                                    return Err(wait_until);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn note_failure(&self, retrying: bool) {
        self.counts.failed_attempts.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        let degraded_for = self.degraded_for();
        let mut f = lock(&self.failing);
        match f.as_mut() {
            Some(state) => {
                if !state.retrying && now.saturating_duration_since(state.last) >= degraded_for {
                    state.since = now;
                }
                state.last = now;
                state.retrying = retrying;
            }
            None => {
                *f = Some(Failing {
                    since: now,
                    last: now,
                    retrying,
                });
            }
        }
    }

    async fn send(&self, body: &[u8]) -> Sent {
        let token = match self.identity.token(MONITOR_RESOURCE).await {
            Ok(t) => t,
            // Already logged by the token source, without the token.
            Err(_) => return Sent::Retry(Duration::ZERO),
        };
        let res = self
            .http
            .post(&self.url)
            .header(AUTHORIZATION, format!("Bearer {}", token.expose()))
            .header(CONTENT_TYPE, "application/json")
            .header(CONTENT_ENCODING, "gzip")
            .body(body.to_vec())
            .send()
            .await;
        let res = match res {
            Ok(r) => r,
            Err(e) => {
                let e = crate::http::HttpError::from(e);
                tracing::warn!(error = %e, "audit sink: ingestion endpoint unreachable");
                return Sent::Retry(Duration::ZERO);
            }
        };
        let status = res.status().as_u16();
        // The body is never read or logged.
        match status {
            // Azure answers 204. Anything in between that answers for it
            // hasn't kept the rows, so they are sent again.
            204 if !crate::http::is_a_web_page(res.headers()) => Sent::Ok,
            200..=299 => {
                tracing::warn!(
                    status,
                    "audit sink: ingestion did not confirm the batch with 204; will retry"
                );
                Sent::Retry(Duration::ZERO)
            }
            401 | 403 => {
                tracing::warn!(
                    status,
                    "audit sink: ingestion refused Keyring's managed identity. Check it has Monitoring Metrics Publisher on the audit data collection rule"
                );
                self.identity.forget(MONITOR_RESOURCE);
                Sent::Retry(Duration::ZERO)
            }
            408 | 429 | 500..=599 => {
                tracing::warn!(status, "audit sink: ingestion busy or failing; will retry");
                Sent::Retry(
                    crate::http::parse_retry_after(res.headers(), MAX_RETRY_AFTER)
                        .unwrap_or_default(),
                )
            }
            _ => {
                tracing::warn!(status, "audit sink: ingestion refused a batch; dropped");
                Sent::Rejected
            }
        }
    }
}

/// The rows as one gzipped JSON array.
fn gzip_array(rows: &[Vec<u8>]) -> std::io::Result<Vec<u8>> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(b"[")?;
    for (i, r) in rows.iter().enumerate() {
        if i > 0 {
            gz.write_all(b",")?;
        }
        gz.write_all(r)?;
    }
    gz.write_all(b"]")?;
    gz.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{Action, Outcome};
    use serde_json::Value;

    fn full_event() -> AuditEvent {
        let mut ev = AuditEvent::new(Action::SecretReveal, Outcome::Success);
        for f in [
            &mut ev.reason_code,
            &mut ev.actor_oid,
            &mut ev.actor_tid,
            &mut ev.actor_upn,
            &mut ev.session_ref,
            &mut ev.client_ip,
            &mut ev.user_agent,
            &mut ev.vault,
            &mut ev.item_name,
            &mut ev.item_version,
            &mut ev.kv_request_id,
            &mut ev.reason,
            &mut ev.ticket,
            &mut ev.role,
            &mut ev.role_scope,
            &mut ev.role_duration,
            &mut ev.notify_recipients,
            &mut ev.share_principal_id,
            &mut ev.share_until,
        ] {
            *f = Some("x".into());
        }
        ev.share_principal_type = Some("user");
        ev.share_path = Some("pim");
        ev.notify_type = Some("expiry");
        ev.notify_recipient_count = Some(1);
        ev.notify_event_count = Some(2);
        ev.reveal_limit_from = Some("unset");
        ev.reveal_limit_to = Some("none");
        ev
    }

    #[tokio::test]
    async fn outstanding_reservations_share_capacity_with_queued_events() {
        let http = crate::http::local_client().unwrap();
        let identity = Arc::new(ManagedIdentityTokens::new_imds(
            String::new(),
            "fixture".into(),
            http.clone(),
        ));
        let sink = AuditSink::start(
            String::new(),
            Tuning {
                queue_capacity: 3,
                ..Default::default()
            },
            identity,
            http,
        );
        let in_flight = sink.reserve().unwrap();
        let unused = sink.reserve().unwrap();
        let mut ev = full_event();
        sink.enqueue(&ev);
        sink.enqueue(&ev);
        assert_eq!(sink.health().queued, 1);
        assert!(sink.reserve().is_none());
        drop(unused);
        let restored = sink
            .reserve()
            .expect("dropping a reservation frees its slot");
        assert!(sink.reserve().is_none());
        drop(restored);
        ev.item_name = Some("protected".into());
        in_flight.commit(&ev);
        let batch = sink.next_batch().unwrap();
        assert_eq!(batch.len(), 2);
        let protected: Value = serde_json::from_slice(&batch[1]).unwrap();
        assert_eq!(protected["ItemName"], "protected");
        sink.shutdown().await;
    }

    #[test]
    fn published_samples_match_the_reduced_stream() {
        let samples: Vec<Value> =
            serde_json::from_str(include_str!("../../docs/audit-samples.json")).unwrap();
        let cases = [
            (Action::SessionSignIn, "/auth/callback", None),
            (
                Action::SessionSignInFailed,
                "/auth/callback",
                Some("stale_sign_in"),
            ),
            (Action::VaultSelect, "/vaults/select", None),
            (Action::ShareGrant, "/v/{vault}/secrets/{name}/share", None),
            (Action::ExportCsv, "/expiry.csv", None),
            (
                Action::SecretReveal,
                "/v/{vault}/secrets/{name}/reveal",
                Some("reveal_limited"),
            ),
        ];
        assert_eq!(samples.len(), cases.len());
        for (i, (action, route, code)) in cases.into_iter().enumerate() {
            let n = i as u64 + 1;
            let mut ev = AuditEvent::new(
                action,
                if code.is_some() {
                    Outcome::Refused
                } else {
                    Outcome::Success
                },
            );
            ev.time = format!("2027-01-01T00:00:0{n}.000Z");
            ev.event_id = format!("00000000-0000-4000-8000-{n:012}");
            ev.sequence = n;
            ev.request = Some(n + 50);
            ev.reason_code = code.map(str::to_owned);
            ev.target = Some(route.into());
            ev.client_ip = Some("192.0.2.42".into());
            if action != Action::SessionSignInFailed {
                ev.actor_tid = Some("00000000-0000-4000-8000-000000000012".into());
                ev.session_ref = Some("example-session-ref".into());
                ev.actor_oid = Some("private-person".into());
                ev.actor_upn = Some("someone@example.com".into());
            }
            if action == Action::ShareGrant {
                ev.share_principal_type = Some("group");
                ev.share_path = Some("plain");
                ev.share_principal_id = Some("private-recipient".into());
            }
            ev.reason = Some("private reason".into());
            ev.ticket = Some("private ticket".into());
            ev.item_name = Some("private name".into());
            ev.notify_recipients = Some("recipient@example.com".into());
            let raw = encode(&ev, "00000000-0000-4000-8000-000000000010", true);
            let mut actual: Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(actual["KeyringInstance"], instance());
            assert_eq!(actual["KeyringVersion"], KEYRING_VERSION);
            actual["KeyringInstance"] = "00000000-0000-4000-8000-000000000011".into();
            actual["KeyringVersion"] = "1.0.0".into();
            assert_eq!(actual, samples[i]);
        }
    }

    #[test]
    fn every_column_has_a_value_and_names_are_unique() {
        let ev = full_event();
        let row: Value = serde_json::from_slice(&row(&ev, "w")).unwrap();
        let obj = row.as_object().unwrap();
        assert_eq!(obj.len(), COLUMNS.len());
        assert_eq!(obj["time"], ev.time.as_str());
        assert_eq!(obj["SchemaVersion"], SCHEMA_VERSION);
        assert_eq!(obj["WriterIdentityClientId"], "w");
        assert_eq!(obj["Action"], "secret.reveal");
        for c in COLUMNS {
            assert!(
                matches!(c.kind, "string" | "int" | "long" | "datetime"),
                "{c:?}"
            );
        }
    }

    #[test]
    fn absent_fields_are_left_out() {
        let ev = AuditEvent::new(Action::SessionSignInFailed, Outcome::Refused);
        let row: Value = serde_json::from_slice(&row(&ev, "w")).unwrap();
        assert!(row.get("ActorObjectId").is_none());
        assert!(row.get("ActorUpn").is_none());
        assert_eq!(row["WriterIdentityClientId"], "w");
    }

    #[test]
    fn retry_after_is_read_and_capped() {
        use reqwest::header::RETRY_AFTER;
        let parse = |h: &reqwest::header::HeaderMap| {
            crate::http::parse_retry_after(h, MAX_RETRY_AFTER).unwrap_or_default()
        };
        let mut h = reqwest::header::HeaderMap::new();
        assert_eq!(parse(&h), Duration::ZERO);
        h.insert(RETRY_AFTER, "7".parse().unwrap());
        assert_eq!(parse(&h), Duration::from_secs(7));
        h.insert(RETRY_AFTER, "99999".parse().unwrap());
        assert_eq!(parse(&h), MAX_RETRY_AFTER);
        h.insert(
            RETRY_AFTER,
            "Wed, 21 Oct 2026 07:28:00 GMT".parse().unwrap(),
        );
        assert_eq!(parse(&h), Duration::ZERO);
    }

    #[test]
    fn gzip_round_trips() {
        use std::io::Read;
        let gz = gzip_array(&[b"{\"a\":1}".to_vec(), b"{\"b\":2}".to_vec()]).unwrap();
        let mut out = String::new();
        flate2::read::GzDecoder::new(&gz[..])
            .read_to_string(&mut out)
            .unwrap();
        assert_eq!(out, r#"[{"a":1},{"b":2}]"#);
    }
}
