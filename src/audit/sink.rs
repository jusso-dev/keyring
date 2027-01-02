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
//!   `Retry-After`. A 401 or 403 drops the cached token and is retried. When
//!   any other 4xx (such as 400, 404 or 413) or a redirect refuses a batch,
//!   the whole batch is put back on the queue: Keyring probes with the first
//!   row, then sends the rest while halving any sub-batch refused again. A
//!   single row is dropped and counted only if it is refused alone repeatedly,
//!   a full-schema `audit.sink_probe` row (filling every column of `COLUMNS`,
//!   taking no sequence number) is accepted with HTTP 204, and the row is then
//!   refused alone immediately with no retry wait in between (never judged by
//!   `rows[1]`). `failing` stays set until the refused batch is settled. Dropping a reserved or
//!   sensitive record increments `dropped_protected`, logs at `error` and
//!   triggers an immediate health email. The sink is degraded once failures
//!   have gone on for [`Tuning::degraded_after`] with no settlement. The queue
//!   is bounded. Reserved rows survive queue pressure; ordinary rows may be
//!   evicted. Every event has already gone to standard output, so the
//!   platform's console log still has it.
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

/// Consecutive single-row refusals before sending a reveal-shaped
/// `audit.sink_probe` row to tell a poison row apart from a broken collection
/// rule.
const SINGLE_ROW_RETRIES: u32 = 2;

/// High-value audit actions whose loss from the sink raises an immediate alarm
/// (`dropped_protected` counter, `ERROR` log line, and priority health email)
/// even when `KEYRING_AUDIT_REQUIRED` is off.
fn is_sensitive_action(action: super::Action) -> bool {
    use super::Action;
    matches!(
        action,
        Action::SecretReveal
            | Action::CertificateDownloadPrivateKey
            | Action::SecretCopyRead
            | Action::SecretCopyWrite
            | Action::ShareGrant
            | Action::ShareRevoke
            | Action::SecretPurge
            | Action::CertificatePurge
            | Action::KeyPurge
    )
}

/// Counts since start, for `/healthz/audit`.
#[derive(Debug, Default)]
struct Counts {
    sent: AtomicU64,
    dropped_queue_full: AtomicU64,
    dropped_rejected: AtomicU64,
    dropped_protected: AtomicU64,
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
    pub dropped_protected: u64,
    pub dropped_at_shutdown: u64,
    pub failed_attempts: u64,
}

struct QueuedRow {
    /// Committed via [`Reservation::commit`]; never evicted by queue pressure.
    reserved: bool,
    /// High-value record (reserved or sensitive action); dropping it raises an
    /// immediate alarm.
    alarm_on_drop: bool,
    bytes: Vec<u8>,
}

/// Stage of single-row poison isolation during rejection recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeStage {
    /// Normal recovery / halving: send `rows[0..send_limit]`.
    Normal,
    /// `rows[0]` was refused alone `SINGLE_ROW_RETRIES` times; next call sends
    /// a reveal-shaped `audit.sink_probe` row to check whether the rule accepts
    /// reveal-shaped rows.
    CheckEndpoint,
    /// The reveal-shaped probe got HTTP 204; send `rows[0]` alone once more
    /// immediately before concluding it is poisonous, so an outage that ended
    /// during the check never drops a good row.
    RetestFront,
}

/// State while settling a refused batch without throwing away good rows.
#[derive(Debug, Clone, Copy)]
struct RejectionRecovery {
    /// Rows at the front of `Queue::rows` belonging to the refused batch that
    /// must be accepted (or isolated & dropped alone) before `failing` clears.
    unsettled: usize,
    /// Maximum batch size for the next recovery send (`1` for the initial probe
    /// after a refusal, then `halved_size`, halving again on any multi-row
    /// refusal).
    send_limit: usize,
    /// Halved batch size to try once a single-row probe succeeds.
    halved_size: usize,
    /// Consecutive refusals of the current front row when sent alone.
    single_refusals: u32,
    /// Poison-isolation probe stage for `rows[0]`.
    stage: ProbeStage,
}

/// The running sink. Shared by the app state and the session store.
#[derive(Default)]
struct Queue {
    rows: VecDeque<QueuedRow>,
    reservations: usize,
    in_flight: usize,
    /// Number of protected (`alarm_on_drop`) rows in the currently in-flight
    /// batch, so an aborted/hung shutdown counts them in `dropped_protected`.
    in_flight_protected: usize,
    last_confirmed: Option<SystemTime>,
    /// Wake the sender early (used on startup to probe the sink right away).
    flush_soon: bool,
    /// True from startup `flush_now()` until the first delivery resolves
    /// (confirmed by 204 or recorded as a failure). Keeps `reserve()`,
    /// `degraded()` and `/healthz/audit` in lockstep with no lock-gap race.
    probe_pending: bool,
    /// Active recovery state while settling a refused batch.
    recovery: Option<RejectionRecovery>,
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
        let bytes = encode(ev, sink.identity.client_id(), sink.minimise);
        let row = QueuedRow {
            reserved: true,
            alarm_on_drop: true,
            bytes,
        };
        let mut q = lock(&sink.queue);
        q.reservations -= 1;
        // As in [`AuditSink::enqueue`]: nobody will send it now.
        if q.closed {
            sink.count_shutdown_drop(1);
            sink.note_protected_drops(1, "shutdown");
            return;
        }
        q.rows.push_back(row);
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

/// When sending started failing; cleared only by the next HTTP 204.
#[derive(Clone, Copy)]
struct Failing {
    since: Instant,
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

/// How [`AuditSink::deliver`] finished one batch.
enum Delivery {
    Ok,
    /// A multi-row batch was refused and halved; try the smaller batch immediately.
    Halved,
    /// A single row was refused `SINGLE_ROW_RETRIES` times; run an endpoint
    /// check immediately to separate a poison row from a broken rule.
    ProbeEndpoint,
    /// Refused and backed off before retrying.
    Rejected,
}

/// What kind of batch [`AuditSink::next_batch`] popped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BatchKind {
    Normal,
    Recovery,
    /// Probing endpoint health with a reveal-shaped `audit.sink_probe` row
    /// while `Queue::rows[0]` is suspected poison (never `rows[1]`).
    EndpointCheck,
    /// Re-trying `Queue::rows[0]` alone once more right after `EndpointCheck`
    /// got HTTP 204, so an outage that ended during the check never drops a
    /// good row.
    RetestFront,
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
        let bytes = encode(ev, self.identity.client_id(), self.minimise);
        let anonymous = ev.session_ref.is_none();
        let alarm_on_drop = is_sensitive_action(ev.action);
        let len = {
            let mut q = lock(&self.queue);
            // The sender has ended, so this one is only on standard output.
            if q.closed {
                self.count_shutdown_drop(1);
                if alarm_on_drop {
                    self.note_protected_drops(1, "shutdown");
                }
                return;
            }
            let cap = self.tuning.queue_capacity;
            let occupied = q.rows.len() + q.reservations;
            if anonymous && occupied >= cap - cap / 10 {
                self.counts
                    .dropped_queue_full
                    .fetch_add(1, Ordering::Relaxed);
                if alarm_on_drop {
                    self.note_protected_drops(1, "queue_full");
                }
                return;
            }
            if occupied >= cap {
                self.counts
                    .dropped_queue_full
                    .fetch_add(1, Ordering::Relaxed);
                // Preserve FIFO and keep the admission path constant-time when
                // a long run of reserved records or a recovery batch is at the
                // front.
                if q.recovery.is_some() || q.rows.front().is_none_or(|r| r.reserved) {
                    if alarm_on_drop {
                        self.note_protected_drops(1, "queue_full");
                    }
                    return;
                }
                if let Some(evicted) = q.rows.pop_front()
                    && evicted.alarm_on_drop
                {
                    self.note_protected_drops(1, "queue_full");
                }
            }
            q.rows.push_back(QueuedRow {
                reserved: false,
                alarm_on_drop,
                bytes,
            });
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

    fn degraded_sender(&self, ever_confirmed: bool) -> bool {
        lock(&self.failing)
            .is_some_and(|f| !ever_confirmed || f.since.elapsed() >= self.tuning.degraded_after)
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
            dropped_protected: c.dropped_protected.load(Ordering::Relaxed),
            dropped_at_shutdown: c.dropped_at_shutdown.load(Ordering::Relaxed),
            failed_attempts: c.failed_attempts.load(Ordering::Relaxed),
        }
    }

    fn note_protected_drops(&self, n: u64, reason: &'static str) {
        if n == 0 {
            return;
        }
        let total = self
            .counts
            .dropped_protected
            .fetch_add(n, Ordering::Relaxed)
            + n;
        tracing::error!(
            dropped = n,
            dropped_protected_total = total,
            reason,
            "audit sink: protected audit record(s) (reveal or sensitive action) were dropped; reconcile against standard output logs immediately"
        );
    }

    /// Build a fresh harmless `audit.sink_probe` row that fills every column of
    /// [`COLUMNS`] (respecting `self.minimise`) without consuming a process
    /// sequence number (`EventSequence == 0`), so any outdated collection rule
    /// refusing reveal, share, role, notify or reveal-limit columns also
    /// refuses the probe rather than dropping real records.
    fn fresh_probe_row(&self) -> QueuedRow {
        let mut ev =
            AuditEvent::new_unsequenced(super::Action::AuditSinkProbe, super::Outcome::Success);
        ev.target = Some("audit.sink_probe".into());
        ev.reason_code = Some("audit_sink_probe".into());
        ev.actor_oid = Some("00000000-0000-0000-0000-000000000000".into());
        ev.actor_tid = Some("00000000-0000-0000-0000-000000000000".into());
        ev.actor_upn = Some("audit-sink-probe@invalid".into());
        ev.session_ref = Some("audit-sink-probe".into());
        ev.client_ip = Some("0.0.0.0".into());
        ev.user_agent = Some("keyring-audit-sink-probe".into());
        ev.vault = Some("audit-sink-probe".into());
        ev.item_kind = Some("secret");
        ev.item_name = Some("audit-sink-probe".into());
        ev.item_version = Some("00000000000000000000000000000000".into());
        ev.kv_request_id = Some("00000000-0000-0000-0000-000000000000".into());
        ev.reason = Some("audit sink probe".into());
        ev.ticket = Some("PROBE-0".into());
        ev.role = Some("00000000-0000-0000-0000-000000000000".into());
        ev.role_scope = Some("/subscriptions/00000000-0000-0000-0000-000000000000".into());
        ev.role_duration = Some("PT0S".into());
        ev.notify_type = Some("health");
        ev.notify_recipient_count = Some(0);
        ev.notify_recipients = Some("audit-sink-probe@invalid".into());
        ev.notify_event_count = Some(0);
        ev.reveal_limit_from = Some("unset");
        ev.reveal_limit_to = Some("unset");
        ev.share_principal_id = Some("00000000-0000-0000-0000-000000000000".into());
        ev.share_principal_type = Some("user");
        ev.share_until = Some("2000-01-01".into());
        ev.share_path = Some("plain");
        QueuedRow {
            reserved: false,
            alarm_on_drop: false,
            bytes: encode(&ev, self.identity.client_id(), self.minimise),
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
        q.recovery = None;
        let rows = std::mem::take(&mut q.rows);
        let in_flight_protected = std::mem::take(&mut q.in_flight_protected) as u64;
        let protected =
            rows.iter().filter(|r| r.alarm_on_drop).count() as u64 + in_flight_protected;
        self.note_protected_drops(protected, "shutdown");
        rows.len() + std::mem::take(&mut q.in_flight)
    }

    async fn run(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        let mut retry_not_before: Option<Instant> = None;
        let mut next_probe: Option<Instant> = None;
        let mut probe_backoff = self.tuning.backoff_first;
        'outer: loop {
            // While backing off after a rejection, wait until the probe timer
            // fires (or shutdown) so bursts of events don't hammer a broken
            // rule. Otherwise flush on `flush_every` or when woken by a full
            // batch / startup probe.
            let timed = if let Some(at) = next_probe {
                let wait = at.saturating_duration_since(Instant::now());
                tokio::select! {
                    () = tokio::time::sleep(wait) => true,
                    _ = stop.wait_for(|s| *s) => break,
                }
            } else {
                tokio::select! {
                    () = tokio::time::sleep(self.tuning.flush_every) => true,
                    () = self.wake.notified() => false,
                    _ = stop.wait_for(|s| *s) => break,
                }
            };
            next_probe = None;
            let flush_soon = std::mem::take(&mut lock(&self.queue).flush_soon);
            let mut flush_all = timed || flush_soon;
            loop {
                let (in_recovery, more_soon, queued_len) = {
                    let mut q = lock(&self.queue);
                    (
                        q.recovery.is_some(),
                        std::mem::take(&mut q.flush_soon),
                        q.rows.len(),
                    )
                };
                flush_all |= more_soon;
                if !flush_all && !in_recovery && queued_len < self.tuning.batch_max {
                    break;
                }
                let Some((batch, kind)) = self.next_batch() else {
                    break;
                };
                match self.deliver(batch, kind, None, &mut stop).await {
                    Ok(Delivery::Ok) => {
                        probe_backoff = self.tuning.backoff_first;
                    }
                    Ok(Delivery::Halved | Delivery::ProbeEndpoint) => {
                        // Continue immediately without sleeping so batch
                        // halving and poison-row endpoint checks settle fast.
                    }
                    Ok(Delivery::Rejected) => {
                        next_probe = Some(Instant::now() + probe_backoff);
                        probe_backoff = (probe_backoff * 2).min(self.tuning.backoff_max);
                        break;
                    }
                    Err(until) => {
                        retry_not_before = until;
                        break 'outer;
                    }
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
                let rows = std::mem::take(&mut lock(&self.queue).rows);
                let protected = rows.iter().filter(|r| r.alarm_on_drop).count() as u64;
                self.note_protected_drops(protected, "shutdown");
                self.count_shutdown_drop(rows.len());
                return;
            }
            let wait = until.saturating_duration_since(Instant::now());
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
            }
        }
        let mut shutdown_backoff = self.tuning.backoff_first;
        while let Some((batch, kind)) = self.next_batch() {
            if Instant::now() >= deadline {
                let mut q = lock(&self.queue);
                let mut rows = std::mem::take(&mut q.rows);
                q.in_flight = 0;
                q.in_flight_protected = 0;
                drop(q);
                let batch_real = !matches!(kind, BatchKind::EndpointCheck);
                let mut dropped_n = rows.len();
                let mut protected = rows.iter().filter(|r| r.alarm_on_drop).count() as u64;
                if batch_real {
                    dropped_n += batch.len();
                    protected += batch.iter().filter(|r| r.alarm_on_drop).count() as u64;
                }
                rows.clear();
                self.note_protected_drops(protected, "shutdown");
                self.count_shutdown_drop(dropped_n);
                break;
            }
            match self.deliver(batch, kind, Some(deadline), &mut stop).await {
                Ok(Delivery::Ok) => {
                    shutdown_backoff = self.tuning.backoff_first;
                }
                Ok(Delivery::Halved) => {
                    // Continue halving immediately until settled or deadline.
                }
                Ok(Delivery::ProbeEndpoint) => {
                    // Reset shutdown backoff whenever we progress through a
                    // probe or drop a poison row after an accepted probe so
                    // consecutive bad rows cannot starve good rows behind them.
                    shutdown_backoff = self.tuning.backoff_first;
                }
                Ok(Delivery::Rejected) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left <= shutdown_backoff {
                        let rows = std::mem::take(&mut lock(&self.queue).rows);
                        let dropped = rows.len();
                        let protected = rows.iter().filter(|r| r.alarm_on_drop).count() as u64;
                        self.note_protected_drops(protected, "rejected_at_shutdown");
                        self.counts
                            .dropped_rejected
                            .fetch_add(dropped as u64, Ordering::Relaxed);
                        if dropped > 0 {
                            tracing::warn!(
                                dropped,
                                "audit sink: shutdown grace ran out while ingestion was refusing batches; remaining events were only written to standard output"
                            );
                        }
                        break;
                    }
                    tokio::time::sleep(shutdown_backoff).await;
                    shutdown_backoff = (shutdown_backoff * 2).min(self.tuning.backoff_max);
                }
                Err(_) => {
                    // This batch could not be delivered before the deadline (e.g.
                    // Retry-After or timeout). Stop immediately so later batches
                    // are never sent out of order or inside a Retry-After window.
                    let rows = std::mem::take(&mut lock(&self.queue).rows);
                    let protected = rows.iter().filter(|r| r.alarm_on_drop).count() as u64;
                    self.note_protected_drops(protected, "shutdown");
                    self.count_shutdown_drop(rows.len());
                    break;
                }
            }
        }
    }

    fn count_shutdown_drop(&self, n: usize) {
        self.counts
            .dropped_at_shutdown
            .fetch_add(n as u64, Ordering::Relaxed);
    }

    /// Take the next batch off the queue: at most `batch_max` rows and
    /// `max_body_bytes` of JSON. While settling a refused batch, honours
    /// `RejectionRecovery::send_limit` (halving) and runs an endpoint check
    /// after `SINGLE_ROW_RETRIES` single-row refusals. A row too big to ever
    /// send is dropped and counted once.
    fn next_batch(&self) -> Option<(Vec<QueuedRow>, BatchKind)> {
        let mut q = lock(&self.queue);
        if let Some(rec) = q.recovery {
            match rec.stage {
                ProbeStage::CheckEndpoint => {
                    if !q.rows.is_empty() {
                        let probe = self.fresh_probe_row();
                        // Synthetic probe is not a real queued audit row: keep
                        // in_flight at 0 so a hung shutdown never counts it as
                        // a lost audit event.
                        q.in_flight = 0;
                        q.in_flight_protected = 0;
                        return Some((vec![probe], BatchKind::EndpointCheck));
                    }
                    q.recovery = None;
                }
                ProbeStage::RetestFront => {
                    if q.rows.is_empty() {
                        q.recovery = None;
                    }
                }
                ProbeStage::Normal => {}
            }
        }

        let (kind, limit) = if let Some(rec) = q.recovery {
            if rec.stage == ProbeStage::RetestFront {
                (BatchKind::RetestFront, 1)
            } else {
                (
                    BatchKind::Recovery,
                    rec.send_limit.min(rec.unsettled.max(1)).max(1),
                )
            }
        } else {
            (BatchKind::Normal, self.tuning.batch_max)
        };

        let mut batch = Vec::new();
        // `[` and `]`.
        let mut size = 2;
        while let Some(front) = q.rows.front() {
            if front.bytes.len() + 2 > self.tuning.max_body_bytes {
                let dropped = q.rows.pop_front().expect("row at front");
                self.counts.dropped_rejected.fetch_add(1, Ordering::Relaxed);
                if dropped.alarm_on_drop {
                    self.note_protected_drops(1, "oversized");
                }
                if let Some(rec) = q.recovery.as_mut() {
                    rec.unsettled = rec.unsettled.saturating_sub(1);
                    if rec.unsettled == 0 {
                        q.recovery = None;
                    }
                }
                tracing::warn!("audit sink: an event too large to send was dropped");
                continue;
            }
            let add = front.bytes.len() + usize::from(!batch.is_empty());
            if batch.len() >= limit || size + add > self.tuning.max_body_bytes {
                break;
            }
            size += add;
            batch.push(q.rows.pop_front().expect("row at front"));
        }
        q.in_flight = batch.len();
        q.in_flight_protected = batch.iter().filter(|r| r.alarm_on_drop).count();
        (!batch.is_empty()).then_some((batch, kind))
    }

    // A status snapshot must never show a batch both waiting and lost.
    fn drop_in_flight(&self, counter: &AtomicU64) {
        let mut q = lock(&self.queue);
        q.in_flight_protected = 0;
        counter.fetch_add(std::mem::take(&mut q.in_flight) as u64, Ordering::Relaxed);
    }

    /// Send one batch until it is accepted or refused for good. Before
    /// shutdown, retries until it works; after, only until `deadline`.
    /// Returns `Err(Some(until))` if shutdown began while waiting to retry:
    /// the end of a `Retry-After` the endpoint asked for, or now when the
    /// wait was Keyring's own backoff, since there may be no later.
    async fn deliver(
        &self,
        batch: Vec<QueuedRow>,
        kind: BatchKind,
        deadline: Option<Instant>,
        stop: &mut watch::Receiver<bool>,
    ) -> Result<Delivery, Option<Instant>> {
        let (batch, body) = match tokio::task::spawn_blocking(move || {
            let slices: Vec<&[u8]> = batch.iter().map(|r| r.bytes.as_slice()).collect();
            let res = gzip_slices(&slices);
            (batch, res)
        })
        .await
        {
            Ok((batch, Ok(b))) => (batch, b),
            _ => {
                tracing::warn!("audit sink: could not compress a batch");
                let protected = lock(&self.queue).in_flight_protected as u64;
                self.note_protected_drops(protected, "compression_error");
                self.drop_in_flight(&self.counts.dropped_rejected);
                return Ok(Delivery::Rejected);
            }
        };
        let mut backoff = self.tuning.backoff_first;
        let mut retried = false;
        loop {
            let sent = match deadline {
                None => self.send(&body).await,
                Some(d) => {
                    let left = d.saturating_duration_since(Instant::now());
                    match tokio::time::timeout(left, self.send(&body)).await {
                        Ok(sent) => sent,
                        Err(_) => {
                            let protected = batch.iter().filter(|r| r.alarm_on_drop).count() as u64;
                            self.note_protected_drops(protected, "shutdown");
                            self.drop_in_flight(&self.counts.dropped_at_shutdown);
                            return Err(None);
                        }
                    }
                }
            };
            match sent {
                Sent::Ok => {
                    let mut clear_failing = false;
                    {
                        let mut q = lock(&self.queue);
                        q.last_confirmed = Some(SystemTime::now());
                        q.in_flight = 0;
                        q.in_flight_protected = 0;
                        q.probe_pending = false;
                        match kind {
                            BatchKind::Normal => {
                                self.counts
                                    .sent
                                    .fetch_add(batch.len() as u64, Ordering::Relaxed);
                                clear_failing = q.recovery.is_none();
                            }
                            BatchKind::Recovery | BatchKind::RetestFront => {
                                let delivered = batch.len();
                                self.counts
                                    .sent
                                    .fetch_add(delivered as u64, Ordering::Relaxed);
                                if let Some(rec) = q.recovery.as_mut() {
                                    rec.unsettled = rec.unsettled.saturating_sub(delivered);
                                    rec.single_refusals = 0;
                                    rec.stage = ProbeStage::Normal;
                                    if rec.unsettled == 0 {
                                        q.recovery = None;
                                        clear_failing = true;
                                    } else if delivered == 1
                                        && rec.send_limit == 1
                                        && rec.halved_size > 1
                                    {
                                        // First-row probe or retest succeeded:
                                        // advance to the halved batch size for
                                        // the rest.
                                        rec.send_limit = rec.halved_size;
                                    } else {
                                        // Grow batch size back by doubling on
                                        // each accepted batch so one poison row
                                        // does not drain the rest one by one.
                                        let next = rec
                                            .send_limit
                                            .saturating_mul(2)
                                            .min(self.tuning.batch_max)
                                            .max(1);
                                        rec.send_limit = next;
                                        rec.halved_size = next;
                                    }
                                } else {
                                    clear_failing = true;
                                }
                            }
                            BatchKind::EndpointCheck => {
                                // The reveal-shaped probe succeeded: re-try
                                // rows[0] alone once more immediately before
                                // dropping it, so an outage that ended during
                                // the check never drops a good row.
                                if q.rows.is_empty() {
                                    q.recovery = None;
                                    clear_failing = true;
                                } else if let Some(rec) = q.recovery.as_mut() {
                                    rec.stage = ProbeStage::RetestFront;
                                    rec.send_limit = 1;
                                } else {
                                    clear_failing = true;
                                }
                            }
                        }
                    }
                    if clear_failing {
                        *lock(&self.failing) = None;
                    }
                    if matches!(kind, BatchKind::EndpointCheck) && !clear_failing {
                        return Ok(Delivery::ProbeEndpoint);
                    }
                    return Ok(Delivery::Ok);
                }
                Sent::Rejected => {
                    // Never drop good rows from a refused batch: put the whole
                    // batch back, probe its first row, and halve any sub-batch
                    // refused again. Only a single row refused alone both
                    // before and immediately after an accepted reveal-shaped
                    // `audit.sink_probe` is isolated and dropped.
                    self.note_failure();
                    let mut clear_failing = false;
                    let outcome = {
                        let mut q = lock(&self.queue);
                        q.probe_pending = false;
                        q.in_flight = 0;
                        q.in_flight_protected = 0;
                        match kind {
                            BatchKind::EndpointCheck => {
                                // Even the full-schema probe was refused:
                                // the endpoint or collection rule is broken,
                                // not rows[0]. Drop nothing and stay failing.
                                if let Some(rec) = q.recovery.as_mut() {
                                    rec.single_refusals = 0;
                                    rec.stage = ProbeStage::Normal;
                                    rec.send_limit = 1;
                                }
                                Delivery::Rejected
                            }
                            BatchKind::RetestFront => {
                                if retried {
                                    // The retest met a transient wait (e.g.
                                    // 503/429) since the probe succeeded:
                                    // treat this refusal as an ordinary
                                    // single-row refusal and count from zero.
                                    let n = batch.len();
                                    for row in batch.into_iter().rev() {
                                        q.rows.push_front(row);
                                    }
                                    let rec = q.recovery.get_or_insert(RejectionRecovery {
                                        unsettled: n,
                                        send_limit: 1,
                                        halved_size: (n / 2).max(1),
                                        single_refusals: 0,
                                        stage: ProbeStage::Normal,
                                    });
                                    rec.send_limit = 1;
                                    rec.single_refusals = 0;
                                    rec.stage = ProbeStage::Normal;
                                    Delivery::Rejected
                                } else {
                                    // Endpoint just accepted a full-schema
                                    // probe AND refused this row alone
                                    // immediately with no retry wait:
                                    // drop it once and send the rest at once.
                                    for poison in batch {
                                        self.counts
                                            .dropped_rejected
                                            .fetch_add(1, Ordering::Relaxed);
                                        if poison.alarm_on_drop {
                                            self.note_protected_drops(1, "rejected_alone");
                                        } else {
                                            tracing::warn!(
                                                "audit sink: dropped one permanently refused audit event after full-schema probe succeeded and immediate retest failed"
                                            );
                                        }
                                    }
                                    if !q.rows.is_empty() {
                                        q.flush_soon = true;
                                    }
                                    if let Some(rec) = q.recovery.as_mut() {
                                        rec.unsettled = rec.unsettled.saturating_sub(1);
                                        rec.single_refusals = 0;
                                        rec.stage = ProbeStage::Normal;
                                        if rec.unsettled == 0 {
                                            q.recovery = None;
                                            clear_failing = true;
                                        } else {
                                            rec.send_limit = rec.halved_size.max(1);
                                        }
                                    } else {
                                        clear_failing = true;
                                    }
                                    Delivery::ProbeEndpoint
                                }
                            }
                            BatchKind::Normal => {
                                let n = batch.len();
                                for row in batch.into_iter().rev() {
                                    q.rows.push_front(row);
                                }
                                q.recovery = Some(RejectionRecovery {
                                    unsettled: n,
                                    send_limit: 1,
                                    halved_size: (n / 2).max(1),
                                    single_refusals: u32::from(n == 1),
                                    stage: ProbeStage::Normal,
                                });
                                // During shutdown, start probing and halving
                                // immediately instead of sleeping between the
                                // first and second refusal of a single row.
                                if deadline.is_some() {
                                    if n > 1 {
                                        Delivery::Halved
                                    } else {
                                        Delivery::ProbeEndpoint
                                    }
                                } else {
                                    Delivery::Rejected
                                }
                            }
                            BatchKind::Recovery => {
                                let n = batch.len();
                                for row in batch.into_iter().rev() {
                                    q.rows.push_front(row);
                                }
                                let rec = q.recovery.get_or_insert(RejectionRecovery {
                                    unsettled: n,
                                    send_limit: 1,
                                    halved_size: (n / 2).max(1),
                                    single_refusals: 0,
                                    stage: ProbeStage::Normal,
                                });
                                if n > 1 {
                                    let halved = (n / 2).max(1);
                                    rec.halved_size = halved;
                                    rec.send_limit = halved;
                                    rec.single_refusals = 0;
                                    rec.stage = ProbeStage::Normal;
                                    Delivery::Halved
                                } else if retried {
                                    // After a retry wait (429/5xx), start
                                    // counting single-row refusals from zero.
                                    rec.send_limit = 1;
                                    rec.single_refusals = 0;
                                    rec.stage = ProbeStage::Normal;
                                    Delivery::Rejected
                                } else {
                                    rec.send_limit = 1;
                                    rec.single_refusals = rec.single_refusals.saturating_add(1);
                                    if rec.single_refusals >= SINGLE_ROW_RETRIES {
                                        rec.stage = ProbeStage::CheckEndpoint;
                                        Delivery::ProbeEndpoint
                                    } else if deadline.is_some() {
                                        // During shutdown, don't sleep between
                                        // the 1st and 2nd refusal of one row.
                                        Delivery::ProbeEndpoint
                                    } else {
                                        Delivery::Rejected
                                    }
                                }
                            }
                        }
                    };
                    if clear_failing {
                        *lock(&self.failing) = None;
                    }
                    return Ok(outcome);
                }
                Sent::Retry(after) => {
                    retried = true;
                    self.note_failure();
                    let wait = if after.is_zero() { backoff } else { after };
                    backoff = (backoff * 2).min(self.tuning.backoff_max);
                    match deadline {
                        Some(d) => {
                            if d.saturating_duration_since(Instant::now()) <= wait {
                                let protected =
                                    batch.iter().filter(|r| r.alarm_on_drop).count() as u64;
                                self.note_protected_drops(protected, "shutdown");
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
                                    // Put real rows back at the front for the
                                    // shutdown flush, carrying the Retry-After
                                    // deadline so shutdown never retries
                                    // before the endpoint said to.
                                    let mut q = lock(&self.queue);
                                    q.in_flight = 0;
                                    q.in_flight_protected = 0;
                                    match kind {
                                        BatchKind::EndpointCheck => {}
                                        BatchKind::Normal
                                        | BatchKind::Recovery
                                        | BatchKind::RetestFront => {
                                            for row in batch.into_iter().rev() {
                                                q.rows.push_front(row);
                                            }
                                        }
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

    fn note_failure(&self) {
        self.counts.failed_attempts.fetch_add(1, Ordering::Relaxed);
        let mut f = lock(&self.failing);
        f.get_or_insert(Failing {
            since: Instant::now(),
        });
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
                tracing::warn!(
                    status,
                    "audit sink: ingestion refused a batch; will probe and isolate"
                );
                Sent::Rejected
            }
        }
    }
}

/// The rows as one gzipped JSON array.
fn gzip_slices(rows: &[&[u8]]) -> std::io::Result<Vec<u8>> {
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
fn gzip_array(rows: &[Vec<u8>]) -> std::io::Result<Vec<u8>> {
    let slices: Vec<&[u8]> = rows.iter().map(Vec::as_slice).collect();
    gzip_slices(&slices)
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
        let (batch, kind) = sink.next_batch().unwrap();
        assert_eq!(kind, BatchKind::Normal);
        assert_eq!(batch.len(), 2);
        let protected: Value = serde_json::from_slice(&batch[1].bytes).unwrap();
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

    #[tokio::test]
    async fn rejected_sink_stays_degraded_past_eleven_minutes_without_204() {
        let http = crate::http::local_client().unwrap();
        let identity = Arc::new(ManagedIdentityTokens::new_imds(
            String::new(),
            "fixture".into(),
            http.clone(),
        ));
        let sink = AuditSink::start(
            String::new(),
            Tuning {
                flush_every: Duration::from_secs(3600),
                degraded_after: Duration::from_secs(60),
                ..Default::default()
            },
            identity,
            http,
        );
        // Simulate an established sink (one prior 204) whose first rejection
        // happened 11 minutes ago.
        lock(&sink.queue).last_confirmed = Some(SystemTime::now());
        let eleven_min_ago = Instant::now() - Duration::from_secs(11 * 60);
        *lock(&sink.failing) = Some(Failing {
            since: eleven_min_ago,
        });

        // Busy-then-silent for 11 minutes: must stay degraded and refuse reserve().
        assert!(sink.degraded());
        assert!(sink.health().degraded);
        assert!(sink.reserve().is_none());

        // Quiet site getting another failure 11 minutes later: `since` must NOT
        // reset, so it stays degraded until a genuine 204 clears `failing`.
        sink.note_failure();
        assert_eq!(lock(&sink.failing).unwrap().since, eleven_min_ago);
        assert!(sink.degraded());
        assert!(sink.reserve().is_none());

        // Only a 204 (clearing `failing`) reopens the sink.
        *lock(&sink.failing) = None;
        assert!(!sink.degraded());
        assert!(sink.reserve().is_some());
        sink.shutdown().await;
    }

    #[tokio::test]
    async fn probe_row_uses_dedicated_action_fills_every_column_and_takes_no_sequence() {
        use std::collections::BTreeSet;
        let http = crate::http::local_client().unwrap();
        let identity = Arc::new(ManagedIdentityTokens::new_imds(
            String::new(),
            "fixture".into(),
            http.clone(),
        ));
        let sink = AuditSink::start(
            String::new(),
            Tuning::default(),
            identity.clone(),
            http.clone(),
        );
        let before = AuditEvent::new(Action::SecretReveal, Outcome::Success).sequence;
        let probe: Value = serde_json::from_slice(&sink.fresh_probe_row().bytes).unwrap();
        for _ in 0..200 {
            let p: Value = serde_json::from_slice(&sink.fresh_probe_row().bytes).unwrap();
            assert_eq!(p["EventSequence"], 0);
        }
        let after = AuditEvent::new(Action::SecretReveal, Outcome::Success).sequence;
        assert!(
            after - before < 200,
            "fresh_probe_row must not consume EventSequence numbers (before={before}, after={after})"
        );
        assert_eq!(probe["Action"], "audit.sink_probe");
        assert_eq!(probe["ActorKind"], "service");
        assert_eq!(probe["EventSequence"], 0);
        let expected: BTreeSet<&str> = COLUMNS.iter().map(|c| c.stream).collect();
        let actual: BTreeSet<&str> = probe
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            actual, expected,
            "fresh_probe_row must fill every column in COLUMNS"
        );
        sink.shutdown().await;

        let min_sink =
            AuditSink::start_with_privacy(String::new(), Tuning::default(), identity, http, true);
        let min_probe: Value = serde_json::from_slice(&min_sink.fresh_probe_row().bytes).unwrap();
        assert_eq!(min_probe["Action"], "audit.sink_probe");
        assert_eq!(min_probe["EventSequence"], 0);
        assert!(min_probe.get("ActorObjectId").is_none());
        assert!(min_probe.get("Vault").is_none());
        assert!(min_probe.get("SharePrincipalId").is_none());
        assert!(min_probe.get("ItemKind").is_some());
        assert!(min_probe.get("KvRequestId").is_some());
        assert!(min_probe.get("RevealLimitFrom").is_some());
        assert!(min_probe.get("SharePrincipalType").is_some());
        assert!(min_probe.get("SharePath").is_some());
        min_sink.shutdown().await;
    }
}
