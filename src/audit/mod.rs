//! Keyring's own audit events: one structured record for each thing a
//! person does through Keyring, including refusals and failures.
//!
//! Not to be confused with Key Vault's audit log (`crate::azure::audit` and
//! the audit pages), which Key Vault writes for every call it receives.
//! Keyring's events add what only Keyring knows: which browser asked, why
//! Keyring refused, and the `x-ms-client-request-id` that joins an event to
//! Key Vault's own row.
//!
//! Every event goes through [`record`], which writes it to standard output
//! and, when the audit sink ([`sink`]) is set, queues it to be sent to Log
//! Analytics as well. During a request, [`layer`] keeps a
//! draft that the route, the guards (form token, origin, typed name, purge
//! off, managed item) and the Azure client add to. When the request
//! finishes, the layer writes exactly one event if the request was for an
//! audited action, subject to the anonymous failure limit. Session expiry
//! happens outside a request and calls
//! [`record`] directly.
//!
//! The field names are fixed by [`SCHEMA_VERSION`]. Renaming or removing
//! one, or changing its meaning or type, needs a version bump and a
//! CHANGELOG line. Adding an optional field, left out when not set, keeps
//! the version (`tests/audit_events.rs` pins the names and lists the
//! additions).
//! Never put a value, token, password, query string or Azure's error
//! message in an event.

pub mod sink;

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime};

use crate::lock;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::HeaderMap;
use axum::middleware::Next;
use axum::response::Response;

use crate::AppState;
use crate::auth::session::Session;
use crate::azure::AzureError;
use crate::azure::token::TokenError;

/// Version of the event's field names and meanings.
pub const SCHEMA_VERSION: u64 = 1;

/// The `tracing` target audit events are written under.
pub const TARGET: &str = "keyring::audit";

/// Longest user agent kept, in characters.
pub const MAX_USER_AGENT: usize = 256;

macro_rules! define_actions {
    ($( $(#[$meta:meta])* $var:ident => ($name:literal, $label:literal) ),+ $(,)?) => {
        /// What was done. Written as a dotted name, such as `secret.reveal`.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Action {
            $( $(#[$meta])* $var, )+
        }

        impl Action {
            /// Every action, for tests and docs.
            pub const ALL: [Action; [ $( Self::$var, )+ ].len()] = [ $( Self::$var, )+ ];

            pub fn as_str(self) -> &'static str {
                match self { $( Self::$var => $name, )+ }
            }

            /// What the audit pages call it, in plain words. The dotted name stays
            /// in the event, the filter's options and Log Analytics.
            pub fn label(self) -> &'static str {
                match self { $( Self::$var => $label, )+ }
            }

            /// The plain label for a dotted name read back from the log, or `None`
            /// for a name this version doesn't know.
            pub fn label_for(name: &str) -> Option<&'static str> {
                Self::ALL
                    .iter()
                    .find(|a| a.as_str() == name)
                    .map(|a| a.label())
            }

            /// `secret`, `certificate` or `key` for actions on an item. A share is
            /// always of one secret.
            pub fn item_kind(self) -> Option<&'static str> {
                let name = self.as_str();
                if name.starts_with("share.") {
                    return Some("secret");
                }
                ["secret", "certificate", "key"]
                    .into_iter()
                    .find(|k| name.strip_prefix(k).is_some_and(|r| r.starts_with('.')))
            }
        }
    };
}

define_actions! {
    SecretReveal => ("secret.reveal", "Show secret value"),
    SecretCreate => ("secret.create", "Create secret"),
    SecretSet => ("secret.set", "Set new secret value"),
    SecretUpdate => ("secret.update", "Edit secret details"),
    SecretEnabledSet => ("secret.enabled.set", "Turn secret on or off"),
    SecretRollback => ("secret.rollback", "Roll back secret"),
    SecretDelete => ("secret.delete", "Delete secret"),
    SecretRecover => ("secret.recover", "Recover secret"),
    SecretPurge => ("secret.purge", "Purge secret"),
    SecretImport => ("secret.import", "Import secrets"),
    SecretBulkUpdate => ("secret.bulk_update", "Bulk change secrets"),
    SecretCopyRead => ("secret.copy.read", "Copy to another vault"),
    SecretCopyWrite => ("secret.copy.write", "Copy from another vault"),
    SecretMultiEnvSet => ("secret.multi_env_set", "Set secret across environments"),
    CertificateDownloadPrivateKey => ("certificate.download_private_key", "Download private key"),
    CertificateUpload => ("certificate.upload", "Upload certificate"),
    CertificateCreate => ("certificate.create", "Create certificate"),
    CertificatePendingCancel => ("certificate.pending.cancel", "Cancel certificate request"),
    CertificateRenewalSet => ("certificate.renewal.set", "Change renewal settings"),
    CertificateEnabledSet => ("certificate.enabled.set", "Turn certificate on or off"),
    CertificateUpdate => ("certificate.update", "Edit certificate details"),
    CertificateDelete => ("certificate.delete", "Delete certificate"),
    CertificateRecover => ("certificate.recover", "Recover certificate"),
    CertificatePurge => ("certificate.purge", "Purge certificate"),
    CertificateBulkUpdate => ("certificate.bulk_update", "Bulk change certificates"),
    KeyCreate => ("key.create", "Create key"),
    KeyRotate => ("key.rotate", "Rotate key"),
    KeyRotationPolicySet => ("key.rotation_policy.set", "Change rotation policy"),
    KeyEnabledSet => ("key.enabled.set", "Turn key on or off"),
    KeyUpdate => ("key.update", "Edit key details"),
    KeyDelete => ("key.delete", "Delete key"),
    KeyRecover => ("key.recover", "Recover key"),
    KeyPurge => ("key.purge", "Purge key"),
    KeyBulkUpdate => ("key.bulk_update", "Bulk change keys"),
    RoleActivate => ("role.activate", "Turn on role"),
    RoleDeactivate => ("role.deactivate", "Turn off role"),
    AccessRequest => ("access.request", "Request access"),
    ShareGrant => ("share.grant", "Share secret"),
    ShareRevoke => ("share.revoke", "Revoke share"),
    SessionSignIn => ("session.sign_in", "Sign in"),
    SessionEmergencySignIn => ("session.emergency_sign_in", "Emergency account sign in"),
    SessionSignInFailed => ("session.sign_in_failed", "Sign in (refused)"),
    SessionSignInRequired => ("session.sign_in_required", "Sign-in required"),
    SessionSignOut => ("session.sign_out", "Sign out"),
    SessionExpired => ("session.expired", "Session timeout"),
    RequestRefused => ("request.refused", "Request refused"),
    ExportCsv => ("export.csv", "Download CSV"),
    VaultSelect => ("settings.vault.set", "Select a vault"),
    SettingsApplied => ("settings.applied", "Apply installation settings"),
    AuditSinkProbe => ("audit.sink_probe", "Audit sink probe"),
    NotifySent => ("notify.sent", "Send email"),
    NotifyFailed => ("notify.failed", "Send email (not sent)"),
    NotifyWebhook => ("notify.webhook", "Event Grid delivery"),
}

impl Action {
    /// True when the action's form carries secret material (`value`, typed
    /// secret fields, etc.). The reason gate refuses to echo those fields back
    /// into a prompt page and sends the person back to the form instead.
    /// Exhaustive on purpose so adding a new `Action` forces an explicit choice.
    pub fn holds_secret_material(self) -> bool {
        match self {
            Self::SecretCreate | Self::SecretSet | Self::SecretMultiEnvSet => true,
            Self::SecretReveal
            | Self::SecretUpdate
            | Self::SecretEnabledSet
            | Self::SecretRollback
            | Self::SecretDelete
            | Self::SecretRecover
            | Self::SecretPurge
            | Self::SecretImport
            | Self::SecretBulkUpdate
            | Self::SecretCopyRead
            | Self::SecretCopyWrite
            | Self::CertificateDownloadPrivateKey
            | Self::CertificateUpload
            | Self::CertificateCreate
            | Self::CertificatePendingCancel
            | Self::CertificateRenewalSet
            | Self::CertificateEnabledSet
            | Self::CertificateUpdate
            | Self::CertificateDelete
            | Self::CertificateRecover
            | Self::CertificatePurge
            | Self::CertificateBulkUpdate
            | Self::KeyCreate
            | Self::KeyRotate
            | Self::KeyRotationPolicySet
            | Self::KeyEnabledSet
            | Self::KeyUpdate
            | Self::KeyDelete
            | Self::KeyRecover
            | Self::KeyPurge
            | Self::KeyBulkUpdate
            | Self::RoleActivate
            | Self::RoleDeactivate
            | Self::AccessRequest
            | Self::ShareGrant
            | Self::ShareRevoke
            | Self::SessionSignIn
            | Self::SessionEmergencySignIn
            | Self::SessionSignInFailed
            | Self::SessionSignInRequired
            | Self::SessionSignOut
            | Self::SessionExpired
            | Self::ExportCsv
            | Self::VaultSelect
            | Self::SettingsApplied
            | Self::AuditSinkProbe
            | Self::RequestRefused
            | Self::NotifySent
            | Self::NotifyFailed
            | Self::NotifyWebhook => false,
        }
    }
}

impl std::fmt::Display for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Success,
    /// Azure said no: a 401 or 403, or PIM's 400 for the same
    /// ([`crate::azure::pim::not_allowed`]).
    Denied,
    /// Keyring's own check said no. See [`Refusal`].
    Refused,
    /// Anything else went wrong.
    Failed,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Denied => "denied",
            Self::Refused => "refused",
            Self::Failed => "failed",
        }
    }
}

macro_rules! define_refusals {
    ($( $var:ident => $code:literal ),+ $(,)?) => {
        /// Why Keyring refused. A fixed set, written as `reason_code`.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Refusal {
            $( $var, )+
        }

        impl Refusal {
            /// Every refusal, for tests and docs.
            pub const ALL: [Refusal; [ $( Self::$var, )+ ].len()] = [ $( Self::$var, )+ ];

            pub fn as_str(self) -> &'static str {
                match self { $( Self::$var => $code, )+ }
            }
        }
    };
}

define_refusals! {
    Csrf => "csrf",
    CrossSite => "cross_site",
    TypedNameMismatch => "typed_name_mismatch",
    PurgeDisabled => "purge_disabled",
    ManagedItem => "managed_item",
    TagLimit => "tag_limit",
    NoSession => "no_session",
    InvalidRequest => "invalid_request",
    StaleSignIn => "stale_sign_in",
    IdTokenRejected => "id_token_rejected",
    AuditUnavailable => "audit_unavailable",
    StepUpRequired => "step_up_required",
    StepUpNotMet => "step_up_not_met",
    ReasonRequired => "reason_required",
    PasswordPolicy => "password_policy",
    OwnerRequired => "owner_required",
    RevealLimited => "reveal_limited",
    RateLimited => "rate_limited",
    ShareToSelf => "share_to_self",
    ShareDate => "share_date",
    SharePrincipal => "share_principal",
    ShareNotAllowed => "share_not_allowed",
}

/// One audit event, schema version 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    /// UTC, RFC 3339 with milliseconds.
    pub time: String,
    pub event_id: String,
    /// Creation order within this process. Retries reuse the original row.
    pub sequence: u64,
    /// A route pattern or a snapshot of allowlisted installation settings.
    pub target: Option<String>,
    pub action: Action,
    pub outcome: Outcome,
    /// Azure's error code or a [`Refusal`]. Never Azure's message.
    pub reason_code: Option<String>,
    pub actor_oid: Option<String>,
    pub actor_tid: Option<String>,
    pub actor_upn: Option<String>,
    /// A keyed hash of the session ID, so one person's events join up
    /// without the log holding the cookie value.
    pub session_ref: Option<String>,
    pub client_ip: Option<String>,
    pub user_agent: Option<String>,
    pub vault: Option<String>,
    pub item_kind: Option<&'static str>,
    pub item_name: Option<String>,
    pub item_version: Option<String>,
    /// The `x-ms-client-request-id` Keyring sent on its last Key Vault call
    /// for this request.
    pub kv_request_id: Option<String>,
    /// Why the person did it, when `KEYRING_REQUIRE_REASON` asked, or the
    /// PIM justification on `role.activate`. Cleaned by [`crate::reason`]:
    /// no control or invisible characters, 5 to 200 characters.
    pub reason: Option<String>,
    /// A change or incident ticket, when `KEYRING_REASON_TICKET_PATTERN`
    /// asked and it matched, or the PIM ticket system and number.
    pub ticket: Option<String>,
    /// The role definition GUID turned on or off (`role.*` only).
    pub role: Option<String>,
    /// The ARM scope the role was turned on or off at (`role.*` only).
    pub role_scope: Option<String>,
    /// How long it was asked for, ISO 8601 (`PT8H`), on `role.activate`.
    pub role_duration: Option<String>,
    /// The notification type (`notify.*` only), such as `expiry`.
    pub notify_type: Option<&'static str>,
    /// How many recipients the email had (`notify.*` only).
    pub notify_recipient_count: Option<u64>,
    /// The recipients' addresses, separated by commas (`notify.*` only).
    /// Personal data: set only with `KEYRING_NOTIFY_AUDIT_RECIPIENTS=true`.
    pub notify_recipients: Option<String>,
    /// How many events an Event Grid delivery held (`notify.webhook`
    /// only), when it could be read.
    pub notify_event_count: Option<u64>,
    /// A reveal limit changed (`keyring-reveal`): what it was and what it
    /// became, each `unset`, `copy-only`, `none` or `other`.
    pub reveal_limit_from: Option<&'static str>,
    pub reveal_limit_to: Option<&'static str>,
    /// The object ID a secret was shared with or revoked from (`share.*`
    /// only), checked to be a GUID.
    pub share_principal_id: Option<String>,
    /// `user`, `guest` or `group` (`share.*` only).
    pub share_principal_type: Option<&'static str>,
    /// The share's end date, `YYYY-MM-DD` UTC (`share.grant` only).
    pub share_until: Option<String>,
    /// How the share was made: `pim` (Azure removes it at the end date) or
    /// `plain` (a role assignment that stays until removed).
    pub share_path: Option<&'static str>,
    /// All events of one request share this process-local correlation number.
    pub request: Option<u64>,
}

impl AuditEvent {
    /// A new event, timed now, with a fresh ID and nothing else set.
    pub fn new(action: Action, outcome: Outcome) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let mut ev = Self::new_unsequenced(action, outcome);
        ev.sequence = NEXT.fetch_add(1, Ordering::Relaxed);
        ev
    }

    /// A new synthetic event that does not consume a process sequence number
    /// (`sequence == 0`), used for internal sink probes so real events on
    /// stdout and in `KeyringAudit_CL` never show sequence gaps.
    pub(crate) fn new_unsequenced(action: Action, outcome: Outcome) -> Self {
        Self {
            time: rfc3339_millis(SystemTime::now()),
            event_id: new_uuid(),
            sequence: 0,
            target: None,
            action,
            outcome,
            reason_code: None,
            actor_oid: None,
            actor_tid: None,
            actor_upn: None,
            session_ref: None,
            client_ip: None,
            user_agent: None,
            vault: None,
            item_kind: action.item_kind(),
            item_name: None,
            item_version: None,
            kv_request_id: None,
            reason: None,
            ticket: None,
            role: None,
            role_scope: None,
            role_duration: None,
            notify_type: None,
            notify_recipient_count: None,
            notify_recipients: None,
            notify_event_count: None,
            reveal_limit_from: None,
            reveal_limit_to: None,
            share_principal_id: None,
            share_principal_type: None,
            share_until: None,
            share_path: None,
            request: None,
        }
    }

    pub fn actor_kind(&self) -> &'static str {
        match self.action {
            Action::SettingsApplied
            | Action::AuditSinkProbe
            | Action::NotifySent
            | Action::NotifyFailed => "service",
            Action::NotifyWebhook if self.outcome == Outcome::Success => "service",
            _ if self.actor_oid.is_some() || self.session_ref.is_some() => "user",
            _ => "unknown",
        }
    }

    pub fn correlation_id(&self) -> String {
        self.request
            .map_or_else(|| self.event_id.clone(), |n| n.to_string())
    }

    pub fn target(&self) -> &str {
        self.target
            .as_deref()
            .unwrap_or_else(|| self.action.as_str())
    }

    /// Name the person and session.
    pub fn by(mut self, session: &Session) -> Self {
        let id = &session.user.subject;
        self.actor_oid = id.oid.clone();
        self.actor_tid = id.tid.clone();
        self.actor_upn = session.user.username.clone();
        self.session_ref = Some(session.audit_ref.clone());
        self
    }
}

/// Add the browser details of the request in progress, if there is one.
/// Only for an event about that browser's own session.
pub fn from_this_browser(mut ev: AuditEvent) -> AuditEvent {
    let _ = CTX.try_with(|d| {
        let d = lock(d);
        ev.client_ip.clone_from(&d.ctx.client_ip);
        ev.user_agent.clone_from(&d.ctx.user_agent);
        ev.request = d.ctx.request;
    });
    ev
}

/// Deployment inputs are immutable. Record effective policy on each start,
/// without claiming a change or guessing which administrator made it.
pub fn settings_applied(state: &AppState) {
    let c = &state.config;
    let mut event = AuditEvent::new(Action::SettingsApplied, Outcome::Success);
    event.target = Some(format!(
        "idle_minutes={} max_minutes={} audit_sink={} audit_required={} audit_minimise={} purge={} sharing={} owner_required={} step_up={} trusted_proxy_hops={} reason={:?} ticket_required={} password_policy={} share_max_days={} notify={} protective_marking={} emergency_account={}",
        c.session_idle.as_secs() / 60,
        c.session_max.as_secs() / 60,
        c.audit_sink.is_some(),
        c.audit_required,
        c.audit_sink.as_ref().is_some_and(|s| s.minimise),
        c.allow_purge,
        c.sharing,
        c.require_owner,
        c.step_up.is_on(),
        c.trusted_proxy_hops,
        c.reason.require,
        c.reason.ticket.is_some(),
        c.password_policy.is_on(),
        c.share_max_days,
        c.notify.is_some(),
        c.marking.map_or("off", |m| m.label()),
        c.emergency_account_oid.is_some(),
    ));
    record(event, state.audit_sink.as_deref());
    if let Some(sink) = &state.audit_sink {
        sink.flush_now();
    }
}

/// The Keyring build, written on every event.
pub const KEYRING_VERSION: &str = env!("CARGO_PKG_VERSION");

/// A random ID for this process, so events from several copies of Keyring
/// can be told apart.
pub fn instance() -> &'static str {
    static INSTANCE: LazyLock<String> = LazyLock::new(new_uuid);
    &INSTANCE
}

fn opt(v: &Option<String>) -> Option<tracing::field::DisplayValue<&str>> {
    v.as_deref().map(tracing::field::display)
}

/// Something that watches audit events as they are recorded, in memory,
/// such as the health watcher's refusal count. Called after the event is
/// written, with the event only. It must return at once: no network, no
/// await, no lock held for longer than a few map operations. A panic in
/// it is caught, so it can never fail [`record_to`].
pub trait Observe: Send + Sync + std::fmt::Debug {
    fn observe(&self, ev: &AuditEvent);

    /// [`Observe::observe`] for a request's own event, with what the
    /// request noted beside it that is never written on the event: the
    /// session, a watched item's recipients and the names a bulk change
    /// changed. Same rules: return at once, no network on this thread.
    fn observe_request(&self, ev: &AuditEvent, _facts: &Facts<'_>) {
        self.observe(ev);
    }
}

/// What a request noted for observers, beside its event. Never written to
/// a log or the sink.
#[derive(Debug, Default, Clone, Copy)]
pub struct Facts<'a> {
    /// The verified session the request ran in.
    pub session: Option<&'a Arc<Session>>,
    /// The recipients of a watched item the request read.
    pub watched: Option<&'a crate::notify::activity::Watched>,
    /// Item names a bulk change changed, each already a checked name.
    pub changed: &'a [String],
    /// Those it may have changed: Key Vault gave no clear answer.
    pub unsure: &'a [String],
}

/// Several observers, each called in turn.
#[derive(Debug)]
pub struct Fanout(pub Vec<Arc<dyn Observe>>);

impl Observe for Fanout {
    fn observe(&self, ev: &AuditEvent) {
        for o in &self.0 {
            o.observe(ev);
        }
    }

    fn observe_request(&self, ev: &AuditEvent, facts: &Facts<'_>) {
        for o in &self.0 {
            o.observe_request(ev, facts);
        }
    }
}

/// Write one audit event to standard output and, with the audit sink set,
/// queue it for Log Analytics. The actor is already on the event, from the
/// verified session. Not observed: for events Keyring writes about itself
/// (session expiry, email), which must never count as something a person
/// did. Requests use [`record_to`].
pub fn record(ev: AuditEvent, sink: Option<&sink::AuditSink>) {
    record_to(ev, sink, None);
}

/// [`record`], then hand the event to `observer`, if any. The only way an
/// event is written.
fn record_to(ev: AuditEvent, sink: Option<&sink::AuditSink>, observer: Option<&dyn Observe>) {
    record_with(None, ev, sink, observer, &Facts::default());
}

/// [`record_to`] for a request's own event, with its [`Facts`].
fn record_with(
    reservation: Option<sink::Reservation>,
    ev: AuditEvent,
    sink: Option<&sink::AuditSink>,
    observer: Option<&dyn Observe>,
    facts: &Facts<'_>,
) {
    // Retain the original event for internal observers (e.g. notification logic).
    let detailed = !sink.is_some_and(|s| s.minimise);
    // Fields from Keyring or checked on the way in are written as they are.
    // The user agent, UPN, reason and ticket are written as plain strings,
    // which the text format quotes and escapes and JSON escapes, so a
    // crafted value can't forge a line. The reason and ticket also had
    // every control character taken out before they got here.
    tracing::info!(
        target: TARGET,
        kind = tracing::field::display("audit"),
        schema_version = SCHEMA_VERSION,
        time = tracing::field::display(&ev.time),
        event_id = tracing::field::display(&ev.event_id),
        event_sequence = ev.sequence,
        actor_kind = ev.actor_kind(),
        correlation_id = tracing::field::display(ev.correlation_id()),
        audit_target = ev.target(),
        action = tracing::field::display(ev.action.as_str()),
        outcome = tracing::field::display(ev.outcome.as_str()),
        reason_code = opt(&ev.reason_code),
        actor_oid = opt(&ev.actor_oid).filter(|_| detailed),
        actor_tid = opt(&ev.actor_tid),
        actor_upn = ev.actor_upn.as_deref().filter(|_| detailed),
        session_ref = opt(&ev.session_ref),
        client_ip = opt(&ev.client_ip),
        vault = opt(&ev.vault).filter(|_| detailed),
        item_kind = ev.item_kind.map(tracing::field::display),
        item_name = opt(&ev.item_name).filter(|_| detailed),
        item_version = opt(&ev.item_version).filter(|_| detailed),
        kv_request_id = opt(&ev.kv_request_id),
        role = opt(&ev.role).filter(|_| detailed),
        role_scope = opt(&ev.role_scope).filter(|_| detailed),
        role_duration = opt(&ev.role_duration).filter(|_| detailed),
        notify_type = ev.notify_type.map(tracing::field::display),
        notify_recipient_count = ev.notify_recipient_count,
        notify_recipients = opt(&ev.notify_recipients).filter(|_| detailed),
        notify_event_count = ev.notify_event_count,
        reveal_limit_from = ev.reveal_limit_from.map(tracing::field::display),
        reveal_limit_to = ev.reveal_limit_to.map(tracing::field::display),
        share_principal_id = opt(&ev.share_principal_id).filter(|_| detailed),
        share_principal_type = ev.share_principal_type.map(tracing::field::display),
        share_until = opt(&ev.share_until).filter(|_| detailed),
        share_path = ev.share_path.map(tracing::field::display),
        keyring_version = tracing::field::display(KEYRING_VERSION),
        instance = tracing::field::display(instance()),
        // Last, so in the text format nothing the browser or a person sent
        // can come before a real field.
        user_agent = ev.user_agent.as_deref().filter(|_| detailed),
        ticket = ev.ticket.as_deref().filter(|_| detailed),
        reason = ev.reason.as_deref().filter(|_| detailed),
        "audit"
    );
    if let Some(slot) = reservation {
        slot.commit(&ev);
    } else if let Some(sink) = sink {
        sink.enqueue(&ev);
    }
    if let Some(o) = observer {
        // Never let an observer fail the request that wrote the event.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            o.observe_request(&ev, facts);
        }));
    }
}

// ---------------------------------------------------------------------
// The per-request draft
// ---------------------------------------------------------------------

/// One fixed window per process, shared by all unverified callers. A
/// separate counter keeps deliberate omissions distinct from delivery loss.
#[derive(Debug, Default)]
pub(crate) struct AnonymousBudget {
    start: Option<Instant>,
    recorded: u32,
    omitted: u64,
    pub(crate) total_omitted: u64,
}

impl AnonymousBudget {
    fn report(&mut self) {
        let omitted = std::mem::take(&mut self.omitted);
        if omitted > 0 {
            tracing::warn!(omitted, "anonymous audit events over the per-minute limit");
        }
    }

    fn admit(&mut self, now: Instant) -> bool {
        if now.duration_since(*self.start.get_or_insert(now)) >= Duration::from_secs(60) {
            self.report();
            self.start = Some(now);
            self.recorded = 0;
        }
        if self.recorded >= 60 {
            self.omitted = self.omitted.saturating_add(1);
            self.total_omitted = self.total_omitted.saturating_add(1);
            return false;
        }
        self.recorded += 1;
        true
    }
}

impl Drop for AnonymousBudget {
    fn drop(&mut self) {
        self.report();
    }
}

/// Shared request identity carried from a request's [`Draft`] into each
/// per-item event in [`ItemEvents`].
#[derive(Debug, Clone, Default)]
struct DraftContext {
    anonymous: Option<Arc<Mutex<AnonymousBudget>>>,
    actor_oid: Option<String>,
    actor_tid: Option<String>,
    actor_upn: Option<String>,
    session_ref: Option<String>,
    client_ip: Option<String>,
    user_agent: Option<String>,
    vault: Option<String>,
    reason: Option<String>,
    ticket: Option<String>,
    route: Option<axum::extract::MatchedPath>,
    /// See [`AuditEvent::request`].
    request: Option<u64>,
    /// Watches the request's events, when the health watcher is on.
    observer: Option<Arc<dyn Observe>>,
}

/// What a request has learned about its action so far.
#[derive(Debug, Default)]
struct Draft {
    reservation: Option<sink::Reservation>,
    action: Option<Action>,
    /// Set by a guard or handler that knows how it ended. First one wins.
    outcome: Option<(Outcome, String)>,
    /// The last failed Azure call, used if nothing else says how it ended.
    azure: Option<(Outcome, String)>,
    /// A change was sent that got no clear answer, by this request or by an
    /// item's own part of it. For the page, not the event.
    in_doubt: bool,
    /// Azure took the change that this request was for. What comes after it
    /// can only be about the page.
    made: bool,
    ctx: DraftContext,
    item_name: Option<String>,
    /// The item's kind, for an action that isn't on one kind of item
    /// (`access.request`).
    item_kind: Option<&'static str>,
    item_version: Option<String>,
    kv_request_id: Option<String>,
    /// See [`keep_kv_request`].
    kv_request_kept: bool,
    role: Option<String>,
    role_scope: Option<String>,
    role_duration: Option<String>,
    notify_type: Option<&'static str>,
    notify_event_count: Option<u64>,
    reveal_limit_from: Option<&'static str>,
    reveal_limit_to: Option<&'static str>,
    share_principal_id: Option<String>,
    share_principal_type: Option<&'static str>,
    share_until: Option<String>,
    share_path: Option<&'static str>,
    /// The verified session, for observers only. Never on the event.
    session: Option<Arc<Session>>,
    /// A watched item's recipients, for observers only.
    watched: Option<crate::notify::activity::Watched>,
    /// Names a bulk change changed, and those it may have, for observers
    /// only.
    changed: Vec<String>,
    unsure: Vec<String>,
}

tokio::task_local! {
    static CTX: Arc<Mutex<Draft>>;
}

/// Change the draft, if this is inside a request.
fn note(f: impl FnOnce(&mut Draft)) {
    let _ = CTX.try_with(|d| f(&mut lock(d)));
}

/// Origin checks precede session middleware. A verified cookie exempts
/// this refusal from the anonymous limit without blaming its owner for a
/// cross-site request or extending the session.
pub(crate) fn cross_site(state: &AppState, headers: &HeaderMap) {
    let name = state.cookies.name(crate::auth::SESSION_COOKIE);
    if crate::auth::cookies::get(headers, &name)
        .and_then(|id| state.sessions.get(id))
        .is_some()
    {
        note(|d| d.ctx.anonymous = None);
    }
    set_action(Action::RequestRefused);
    refuse(Refusal::CrossSite);
}

/// Say what this request does. Set by the router for audited routes, and
/// by the sign-in callback.
pub fn set_action(action: Action) {
    note(|d| d.action = Some(action));
}

/// Keyring's own check refused the request.
pub fn refuse(why: Refusal) {
    note(|d| {
        d.outcome
            .get_or_insert((Outcome::Refused, why.as_str().to_owned()));
    });
}

/// Say the request's own action went through, whatever the response.
/// For a copy, whose request event is the read: when the write that
/// follows fails, the read still succeeded. First one wins.
pub fn succeed() {
    note(|d| {
        d.outcome.get_or_insert((Outcome::Success, String::new()));
    });
}

/// Say how the request ended, with a reason code. First one wins.
pub fn end(outcome: Outcome, reason_code: &str) {
    note(|d| {
        d.outcome.get_or_insert((outcome, safe_code(reason_code)));
    });
}

/// The notification type and how many events a webhook delivery held.
/// Also drops the user agent the layer took from the request: on the
/// webhook it is a header sent by whoever called, not a person's browser,
/// and request headers there are never logged.
pub fn note_notify(kind: &'static str, events: Option<u64>) {
    note(|d| {
        d.notify_type = Some(kind);
        d.notify_event_count = events;
        d.ctx.user_agent = None;
    });
}

/// The signed-in person and session.
pub fn note_session(session: &Session) {
    note(|d| {
        let id = &session.user.subject;
        d.ctx.actor_oid.clone_from(&id.oid);
        d.ctx.actor_tid.clone_from(&id.tid);
        d.ctx.actor_upn.clone_from(&session.user.username);
        d.ctx.session_ref = Some(session.audit_ref.clone());
    });
}

/// Keep the verified session beside the draft, for observers. It is never
/// written on the event.
pub fn keep_session(session: Arc<Session>) {
    note(|d| d.session = Some(session));
}

/// The recipients of a watched item this request read. Used only if the
/// request's event ends as a success. See [`crate::notify::activity`].
pub fn note_watched(w: crate::notify::activity::Watched) {
    note(|d| d.watched = Some(w));
}

/// The item names a bulk change changed, and those it may have. Each must
/// be a checked name.
pub fn note_changed(names: Vec<String>, unsure: Vec<String>) {
    note(|d| (d.changed, d.unsure) = (names, unsure));
}

/// The person from a verified ID token, before any session is made for
/// them. Used when a sign-in is refused after the token passed its checks.
pub fn note_user(user: &crate::auth::session::User) {
    note(|d| {
        d.ctx.actor_oid.clone_from(&user.subject.oid);
        d.ctx.actor_tid.clone_from(&user.subject.tid);
        d.ctx.actor_upn.clone_from(&user.username);
    });
}

/// The vault acted on. Must already be a checked vault name.
pub fn note_vault(vault: &str) {
    note(|d| d.ctx.vault = Some(vault.to_owned()));
}

/// The item acted on. Must already be a checked item name.
pub fn note_item(name: &str) {
    note(|d| d.item_name = Some(name.to_owned()));
}

/// A reveal limit changed, from one fixed word to another
/// ([`crate::reveal_limit::word`]).
pub fn note_reveal_limit(from: &'static str, to: &'static str) {
    note(|d| {
        d.reveal_limit_from = Some(from);
        d.reveal_limit_to = Some(to);
    });
}

/// The item version read, written or restored. Ignored if empty or malformed
/// so an unexpected Azure response can't inject whitespace or control bytes.
pub fn note_version(version: &str) {
    if !version.is_empty()
        && version.len() <= 64
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        note(|d| d.item_version = Some(version.to_owned()));
    }
}

/// Reserve space for the current request before releasing protected material.
pub(crate) fn reserve_required(sink: &Arc<sink::AuditSink>) -> bool {
    CTX.try_with(|draft| {
        let mut d = lock(draft);
        if d.reservation.is_none() {
            d.reservation = sink.reserve();
        }
        d.reservation.is_some()
    })
    .unwrap_or(false)
}

/// The `x-ms-client-request-id` of a Key Vault call just sent.
pub fn note_kv_request(id: &str) {
    note(|d| {
        if !d.kv_request_kept {
            d.kv_request_id = Some(id.to_owned());
        }
    });
}

/// The Key Vault call just answered is the one the event is about: the read
/// of the value that is shown or downloaded. What Keyring checks after it
/// keeps its own ID out of the event, so the event joins to the read in Key
/// Vault's log.
pub fn keep_kv_request() {
    note(|d| d.kv_request_kept = true);
}

/// A PIM role request: the role GUID, the scope and, for an activation,
/// the duration, justification and ticket. All must already be checked:
/// the GUID and scope against ARM's rules, the text with
/// [`crate::azure::pim::clean_line`].
pub fn note_role_request(
    role: &str,
    scope: &str,
    duration: Option<&str>,
    reason: Option<&str>,
    ticket: Option<&str>,
) {
    note(|d| {
        d.role = Some(role.to_owned());
        d.role_scope = Some(scope.to_owned());
        d.role_duration = duration.map(str::to_owned);
        d.ctx.reason = reason.map(str::to_owned);
        d.ctx.ticket = ticket.map(str::to_owned);
    });
}

/// A share (#286): the role, the secret's scope, the principal, and for a
/// grant the end date and how it was made. All must already be checked:
/// the scope built by `crate::azure::share::secret_scope`, the principal
/// ID a GUID, the date `YYYY-MM-DD`.
pub fn note_share(
    scope: &str,
    principal_id: &str,
    principal_type: Option<&'static str>,
    until: Option<&str>,
    path: Option<&'static str>,
) {
    note(|d| {
        d.role = Some(crate::azure::share::SECRETS_USER.to_owned());
        d.role_scope = Some(scope.to_owned());
        d.share_principal_id = Some(principal_id.to_owned());
        if principal_type.is_some() {
            d.share_principal_type = principal_type;
        }
        if until.is_some() {
            d.share_until = until.map(str::to_owned);
        }
        if path.is_some() {
            d.share_path = path;
        }
    });
}

/// An access request (`access.request`): the role GUID, the ARM scope
/// asked for when the vault's resource ID was read, the item's kind when
/// the request is for one item, and the reason and ticket, already checked
/// by [`crate::reason`].
pub fn note_access_request(
    role: &str,
    scope: Option<&str>,
    item_kind: Option<&'static str>,
    given: Option<&crate::reason::Given>,
) {
    note(|d| {
        d.role = Some(role.to_owned());
        d.role_scope = scope.map(str::to_owned);
        d.item_kind = item_kind;
        if let Some(g) = given {
            d.ctx.reason = Some(g.reason.clone());
            d.ctx.ticket.clone_from(&g.ticket);
        }
    });
}

/// The reason and ticket the person gave, already cleaned and checked by
/// [`crate::reason`].
pub fn note_reason(given: &crate::reason::Given) {
    note(|d| {
        d.ctx.reason = Some(given.reason.clone());
        d.ctx.ticket.clone_from(&given.ticket);
    });
}

/// A failed Azure call. Only the status and code are kept.
pub fn note_azure_error(err: &AzureError) {
    let (outcome, code) = of_azure_error(err);
    note(|d| d.azure = Some((outcome, safe_code(&code))));
}

/// Do `work` without a word of it in the event: a look-up made after the call
/// that the event is about, only to word the answer better. Restores the
/// earlier event metadata on drop too, so a timeout or cancellation inside
/// `work` never leaks the look-up's `kv_request_id` or error.
pub(crate) async fn aside<T>(work: impl Future<Output = T>) -> T {
    struct Saved {
        azure: Option<(Outcome, String)>,
        id: Option<String>,
        kept: bool,
    }
    struct Restore(Option<Saved>);
    impl Drop for Restore {
        fn drop(&mut self) {
            if let Some(s) = self.0.take() {
                note(|d| (d.azure, d.kv_request_id, d.kv_request_kept) = (s.azure, s.id, s.kept));
            }
        }
    }
    let mut before = None;
    note(|d| {
        before = Some(Saved {
            azure: d.azure.clone(),
            id: d.kv_request_id.clone(),
            kept: d.kv_request_kept,
        });
    });
    let _restore = Restore(before);
    work.await
}

/// How a call that ended so is recorded: `denied` when Azure or Entra said no,
/// and `failed` for anything else, with their code, never their message.
pub(crate) fn of_azure_error(err: &AzureError) -> (Outcome, String) {
    match err {
        AzureError::Status { status, code, .. } => (
            if matches!(status, 401 | 403) || crate::azure::pim::not_allowed(err) {
                Outcome::Denied
            } else {
                Outcome::Failed
            },
            code.clone().unwrap_or_else(|| format!("http_{status}")),
        ),
        AzureError::Token(TokenError::SignInAgain) => (Outcome::Failed, "sign_in_again".into()),
        AzureError::Token(TokenError::WantsMore { code }) => (Outcome::Denied, code.clone()),
        AzureError::Token(TokenError::MfaStillNeeded { .. }) => {
            (Outcome::Denied, "mfa_still_needed".into())
        }
        AzureError::Token(TokenError::ConsentNeeded) => (Outcome::Denied, "consent_needed".into()),
        AzureError::Token(TokenError::PolicyNotMet { code } | TokenError::Refused { code }) => {
            (Outcome::Denied, entra_code(code))
        }
        AzureError::Token(TokenError::Unreachable(_)) => {
            (Outcome::Failed, "entra_unreachable".into())
        }
        AzureError::Token(TokenError::OwnIdentity(_)) => (Outcome::Failed, OWN_IDENTITY.into()),
        AzureError::Network(_) => (Outcome::Failed, "network".into()),
        AzureError::Unreadable => (Outcome::Failed, "unreadable".into()),
    }
}

/// Entra's own number out of `invalid_grant (AADSTS53003)`, which is the part
/// that says why, and the error's name when it has none. As the page shows it,
/// the whole isn't a reason code.
fn entra_code(shown: &str) -> String {
    let number = shown.split_once('(').and_then(|(_, n)| n.split_once(')'));
    number.map_or(shown, |(n, _)| n).to_owned()
}

/// The reason code of a change that may have been made: it was sent, and
/// Azure gave no clear answer.
pub const OUTCOME_UNKNOWN: &str = "outcome_unknown";

/// The change just sent may have been made (see
/// [`AzureError::may_have_applied`]). Takes the place of what
/// [`note_azure_error`] noted for it, so the event doesn't read like one for
/// a change that certainly wasn't.
pub fn note_outcome_unknown() {
    note(|d| {
        d.azure = Some((Outcome::Failed, OUTCOME_UNKNOWN.to_owned()));
        d.in_doubt = true;
    });
}

/// Ask Azure for a change with `ask`. Cut off before the answer, by a limit or
/// by Keyring stopping, it is in doubt: Azure may be making it.
pub async fn in_doubt_if_cut_off<T>(ask: impl std::future::Future<Output = T>) -> T {
    /// Dropped, and not forgotten, when it was cut off.
    struct Asked;
    impl Drop for Asked {
        fn drop(&mut self) {
            note_outcome_unknown();
        }
    }
    let asked = Asked;
    let answer = ask.await;
    std::mem::forget(asked);
    answer
}

/// Azure took the change. Cut off after this, by the time limit or by Keyring
/// stopping, the request didn't fail.
pub fn note_made() {
    note(|d| d.made = true);
}

/// Do `work` as an audited request would, cut it off after `limit`, and say
/// whether the change was made by then.
#[cfg(test)]
pub(crate) async fn made_within(
    limit: std::time::Duration,
    work: impl Future<Output = ()>,
) -> bool {
    CTX.scope(Arc::default(), async {
        let _ = tokio::time::timeout(limit, work).await;
        is_made()
    })
    .await
}

/// Whether [`note_made`] was said of this request, and nothing since is in
/// doubt.
pub fn is_made() -> bool {
    CTX.try_with(|d| {
        let d = lock(d);
        d.made && !d.in_doubt
    })
    .unwrap_or(false)
}

/// Whether [`note_outcome_unknown`] was said of this request, or of an item
/// whose own part of it ([`ItemEvents::run`]) was cut off with it.
pub fn is_outcome_unknown() -> bool {
    CTX.try_with(|d| lock(d).in_doubt).unwrap_or(false)
}

/// The reason code of a request that ended before Keyring could answer it.
/// Anything it had sent may have been done.
pub const CANCELLED: &str = "cancelled";

/// The reason code when Keyring's own credential, from its managed identity,
/// couldn't be had. Entra ID wasn't asked.
pub const OWN_IDENTITY: &str = "own_identity";

/// The reason code of a change that wasn't sent, because another change to
/// the item was in progress, or the shared claims couldn't be reached.
pub const ITEM_BUSY: &str = "item_busy";

/// The reason code of a success that had nothing to do: the item, or the
/// role, was already as asked.
pub const NO_CHANGE: &str = "no_change";

/// The reason codes of a request for many items, or vaults, of which some were
/// written or changed, or may have been.
pub const PARTLY_WRITTEN: &str = "partly_written";
pub const PARTLY_CHANGED: &str = "partly_changed";

/// See [`ITEM_BUSY`].
pub fn note_item_busy() {
    note(|d| d.azure = Some((Outcome::Failed, ITEM_BUSY.to_owned())));
}

/// Who and where the request in progress came from, kept so a request
/// that changes many items can write an event for each one. Taken inside
/// the request, then usable from tasks spawned by it (which don't see the
/// request's own draft).
#[derive(Debug, Clone)]
pub struct ItemEvents {
    action: Action,
    ctx: DraftContext,
    /// The audit sink, so each item's event is sent as the request's is.
    sink: Option<Arc<sink::AuditSink>>,
}

impl ItemEvents {
    /// The person, session, browser and vault of the request in progress.
    /// `sink` is the app's audit sink, if one is set.
    pub fn for_request(action: Action, sink: Option<Arc<sink::AuditSink>>) -> Self {
        let mut ctx = DraftContext::default();
        note(|d| ctx.clone_from(&d.ctx));
        Self { action, ctx, sink }
    }

    /// Write the events for another vault than the request's, such as the
    /// target of a copy. `vault` must be a checked vault name.
    #[must_use]
    pub fn in_vault(mut self, vault: &str) -> Self {
        self.ctx.vault = Some(vault.to_owned());
        self
    }

    /// Run `work` on one item and write one event for it: `success` if it
    /// returns `Ok`, otherwise what its failed Azure call said. The event
    /// carries the item name, and the `kv_request_id` of `work`'s own last
    /// Key Vault call. If `work` is dropped before it finishes, the event
    /// says `failed` with `cancelled`. `item` must be a checked name.
    pub async fn run<T, E>(
        &self,
        item: &str,
        work: impl std::future::Future<Output = Result<T, E>>,
    ) -> Result<T, E> {
        self.run_with(None, item, work).await
    }

    /// The same, with the event's place in the queue taken beforehand.
    pub(crate) async fn run_with<T, E>(
        &self,
        reservation: Option<sink::Reservation>,
        item: &str,
        work: impl std::future::Future<Output = Result<T, E>>,
    ) -> Result<T, E> {
        let draft = Arc::new(Mutex::new(Draft {
            reservation,
            action: Some(self.action),
            ctx: self.ctx.clone(),
            item_name: Some(item.to_owned()),
            ..Draft::default()
        }));
        let mut pending = Pending {
            draft: draft.clone(),
            sink: self.sink.clone(),
            done: false,
        };
        let res = CTX.scope(draft.clone(), work).await;
        pending.done = true;
        let mut d = std::mem::take(&mut *lock(&draft));
        let observer = d.ctx.observer.take();
        let status = if res.is_ok() {
            axum::http::StatusCode::OK
        } else {
            // A failure that wasn't an Azure call (none today) still counts.
            d.azure
                .get_or_insert((Outcome::Failed, "failed".to_owned()));
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        };
        let reservation = d.reservation.take();
        if let Some(ev) = finish(d, status) {
            record_with(
                reservation,
                ev,
                self.sink.as_deref(),
                observer.as_deref(),
                &Facts::default(),
            );
        }
        res
    }

    /// Write one `refused` event for an item Keyring didn't send to Key
    /// Vault, with the fixed reason code only.
    pub fn refused(&self, item: &str, why: Refusal) {
        let mut ctx = self.ctx.clone();
        let observer = ctx.observer.take();
        let draft = Draft {
            action: Some(self.action),
            outcome: Some((Outcome::Refused, why.as_str().to_owned())),
            ctx,
            item_name: Some(item.to_owned()),
            ..Draft::default()
        };
        if let Some(ev) = finish(draft, axum::http::StatusCode::OK) {
            record_to(ev, self.sink.as_deref(), observer.as_deref());
        }
    }
}

/// A number no other request in this process has.
fn next_request() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Middleware, outside everything but the request log: hold a draft for
/// the request and write its event when the request finishes, if the
/// request was for an audited action.
pub async fn layer(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    // Only router-defined patterns may reach the event, never the URI or query.
    let route = req
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .cloned();
    let get = req.method() == axum::http::Method::GET;
    let csv = get && route.as_ref().is_some_and(|r| r.as_str().ends_with(".csv"));
    let webhook = req.uri().path() == crate::notify::expiry::HOOK_PATH;
    let draft = Draft {
        action: csv.then_some(Action::ExportCsv),
        ctx: DraftContext {
            route,
            anonymous: Some(state.anonymous_audit.clone()),
            client_ip: client_ip(req.headers(), peer, state.config.trusted_proxy_hops)
                .map(|ip| ip.to_string()),
            user_agent: user_agent(req.headers()),
            request: Some(next_request()),
            observer: state.audit_observer(),
            ..DraftContext::default()
        },
        ..Draft::default()
    };
    let draft = Arc::new(Mutex::new(draft));
    let mut pending = Pending {
        draft: draft.clone(),
        sink: state.audit_sink.clone(),
        done: false,
    };
    let res = CTX.scope(draft.clone(), next.run(req)).await;
    pending.done = true;
    let mut d = std::mem::take(&mut *lock(&draft));
    // A redirect to a page or a rendered error is not a download.
    if d.action == Some(Action::ExportCsv)
        && (res.status().is_success() || res.status().is_redirection())
        && !res
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .is_some_and(|v| v.as_bytes().starts_with(b"text/csv"))
    {
        d.outcome
            .get_or_insert((Outcome::Refused, Refusal::InvalidRequest.as_str().into()));
    }
    // Keep the webhook's own cap on bad tokens. A business action already
    // identifies its own refusal, so never emit a second event for it.
    if !webhook
        && d.action.is_none()
        && (matches!(
            res.status().as_u16(),
            400 | 401 | 403 | 405 | 413 | 415 | 422 | 429
        ) || matches!(d.outcome, Some((Outcome::Refused, _))))
    {
        d.action = Some(Action::RequestRefused);
    }
    let observer = d.ctx.observer.take();
    let session = d.session.take();
    let watched = d.watched.take();
    let changed = std::mem::take(&mut d.changed);
    let unsure = std::mem::take(&mut d.unsure);
    let reservation = d.reservation.take();
    if let Some(ev) = finish(d, res.status()) {
        let facts = Facts {
            session: session.as_ref(),
            watched: watched.as_ref(),
            changed: &changed,
            unsure: &unsure,
        };
        record_with(
            reservation,
            ev,
            state.audit_sink.as_deref(),
            observer.as_deref(),
            &facts,
        );
    }
    res
}

/// Writes the event for a request that was dropped before it answered,
/// such as when the browser closed the connection. Key Vault may already
/// have been called by then, so the request still gets its event.
struct Pending {
    draft: Arc<Mutex<Draft>>,
    sink: Option<Arc<sink::AuditSink>>,
    done: bool,
}

impl Drop for Pending {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let mut d = std::mem::take(&mut *lock(&self.draft));
        // The draft here is the item's; the request's own is around it.
        if d.in_doubt {
            note(|request| request.in_doubt = true);
        }
        // A copy's write is all that its request was for. One item of many
        // isn't.
        if d.made && d.action == Some(Action::SecretCopyWrite) {
            note_made();
        }
        let observer = d.ctx.observer.take();
        let reservation = d.reservation.take();
        if let Some(ev) = finish_cancelled(d) {
            record_with(
                reservation,
                ev,
                self.sink.as_deref(),
                observer.as_deref(),
                &Facts::default(),
            );
        }
    }
}

/// The event for a request dropped before it answered: `failed` with
/// `cancelled`, unless a guard had already said how it ended.
fn finish_cancelled(mut d: Draft) -> Option<AuditEvent> {
    let how = if d.made && !d.in_doubt {
        (Outcome::Success, String::new())
    } else {
        (Outcome::Failed, CANCELLED.to_owned())
    };
    d.outcome.get_or_insert(how);
    finish(d, axum::http::StatusCode::INTERNAL_SERVER_ERROR)
}

/// Turn a finished request's draft into its event. `None` if the request
/// wasn't for an audited action.
fn finish(d: Draft, status: axum::http::StatusCode) -> Option<AuditEvent> {
    let action = d.action?;
    let (outcome, reason_code) = match (d.outcome, d.azure) {
        (Some((o, r)), _) => (o, (!r.is_empty()).then_some(r)),
        _ if status.is_success() || status.is_redirection() => (Outcome::Success, None),
        // Sent, and cut off before the answer: it may have been done.
        (None, Some((o, r))) if r == OUTCOME_UNKNOWN => (o, Some(r)),
        // Out of time once it was done.
        _ if status == axum::http::StatusCode::GATEWAY_TIMEOUT && d.made => {
            (Outcome::Success, None)
        }
        // Out of time, whatever a call before that had said.
        _ if status == axum::http::StatusCode::GATEWAY_TIMEOUT => {
            (Outcome::Failed, Some("timeout".into()))
        }
        (None, Some((o, r))) => (o, Some(r)),
        (None, None) if status.is_server_error() => (Outcome::Failed, Some("server_error".into())),
        (None, None) => (
            Outcome::Refused,
            Some(Refusal::InvalidRequest.as_str().into()),
        ),
    };
    // Applies before either output and on cancellation. Event Grid uses its
    // own independent budget. A submitted cookie alone proves nothing.
    if outcome != Outcome::Success
        && action != Action::NotifyWebhook
        && d.ctx.session_ref.is_none()
        && d.ctx.actor_oid.is_none()
        && let Some(budget) = &d.ctx.anonymous
        && !lock(budget).admit(Instant::now())
    {
        return None;
    }
    let mut ev = AuditEvent::new(action, outcome);
    ev.reason_code = reason_code;
    ev.actor_oid = d.ctx.actor_oid;
    ev.actor_tid = d.ctx.actor_tid;
    ev.actor_upn = d.ctx.actor_upn;
    ev.session_ref = d.ctx.session_ref;
    ev.client_ip = d.ctx.client_ip;
    ev.user_agent = d.ctx.user_agent;
    ev.vault = d.ctx.vault;
    ev.item_name = d.item_name;
    if d.item_kind.is_some() {
        ev.item_kind = d.item_kind;
    }
    ev.item_version = d.item_version;
    ev.kv_request_id = d.kv_request_id;
    ev.reason = d.ctx.reason;
    ev.ticket = d.ctx.ticket;
    ev.role = d.role;
    ev.role_scope = d.role_scope;
    ev.role_duration = d.role_duration;
    ev.notify_type = d.notify_type;
    ev.notify_event_count = d.notify_event_count;
    ev.reveal_limit_from = d.reveal_limit_from;
    ev.reveal_limit_to = d.reveal_limit_to;
    ev.share_principal_id = d.share_principal_id;
    ev.share_principal_type = d.share_principal_type;
    ev.share_until = d.share_until;
    ev.share_path = d.share_path;
    ev.request = d.ctx.request;
    ev.target = d.ctx.route.map(|p| p.as_str().to_owned());
    Some(ev)
}

/// The browser's address. With `hops` set, the address that many entries
/// from the right of `X-Forwarded-For`, which the proxies in front of
/// Keyring added. Otherwise, or if that entry isn't an address, the socket
/// peer (the proxy itself, behind one). An entry the browser sent keeps its
/// place whatever bytes are in it, so it can't hide the ones after it.
pub fn client_ip(headers: &HeaderMap, peer: Option<IpAddr>, hops: u8) -> Option<IpAddr> {
    if hops == 0 {
        return peer;
    }
    let entries: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b','))
        .map(|e| std::str::from_utf8(e).unwrap_or_default().trim())
        .collect();
    let hops = usize::from(hops);
    entries
        .len()
        .checked_sub(hops)
        .and_then(|i| parse_forwarded(entries[i]))
        .or(peer)
}

/// An address from `X-Forwarded-For`, with or without a port. App Service
/// adds the port (`203.0.113.7:51234`).
fn parse_forwarded(s: &str) -> Option<IpAddr> {
    s.parse::<IpAddr>()
        .ok()
        .or_else(|| s.parse::<SocketAddr>().ok().map(|a| a.ip()))
}

/// The user agent, cut to [`MAX_USER_AGENT`] characters.
fn user_agent(headers: &HeaderMap) -> Option<String> {
    let ua = headers.get(axum::http::header::USER_AGENT)?;
    let ua = String::from_utf8_lossy(ua.as_bytes());
    Some(ua.chars().take(MAX_USER_AGENT).collect())
}

/// A reason code as written: letters, digits, `_`, `.` and `-`, at most 64
/// characters. Anything else becomes `unrecognised`.
pub fn safe_code(raw: &str) -> String {
    if (1..=64).contains(&raw.len())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        raw.to_owned()
    } else {
        "unrecognised".to_owned()
    }
}

/// Format 16 random bytes as a lowercase v4 UUID using a stack buffer (1 allocation).
pub(crate) fn format_uuid_v4(mut b: [u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let mut buf = [0u8; 36];
    let mut out = 0;
    for (i, &byte) in b.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            buf[out] = b'-';
            out += 1;
        }
        buf[out] = HEX[(byte >> 4) as usize];
        buf[out + 1] = HEX[(byte & 0x0f) as usize];
        out += 2;
    }
    String::from_utf8(buf.to_vec()).expect("ASCII hex UUID")
}

/// A random (version 4) UUID.
pub fn new_uuid() -> String {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .expect("the operating system random number generator failed");
    format_uuid_v4(b)
}

/// `2026-11-17T09:30:05.123Z`.
pub fn rfc3339_millis(t: SystemTime) -> String {
    let d = t.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    let secs = i64::try_from(d.as_secs()).unwrap_or(0);
    let (y, m, day) = crate::dates::civil_from_days(secs.div_euclid(86_400));
    let s = secs.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        s / 3600,
        (s % 3600) / 60,
        s % 60,
        d.subsec_millis()
    )
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderValue, StatusCode};

    use super::*;

    #[test]
    fn anonymous_audit_window_reopens_without_forgetting_omissions() {
        let mut budget = AnonymousBudget::default();
        let now = Instant::now();
        for minute in 0..3 {
            let start = now + Duration::from_secs(60 * minute);
            for _ in 0..60 {
                assert!(budget.admit(start));
            }
            assert!(!budget.admit(start + Duration::from_millis(59_999)));
            assert_eq!(budget.total_omitted, minute + 1);
            assert_eq!(budget.omitted, 1);
        }
    }

    /// Outside a request there is no change it could be about.
    /// The page shows `invalid_grant (AADSTS53003)`. The log keeps the part
    /// that tells a policy from a broken app registration.
    #[test]
    fn entras_refusals_are_logged_by_their_number() {
        for (shown, logged) in [
            ("invalid_grant (AADSTS53003)", "AADSTS53003"),
            ("invalid_client (AADSTS7000215)", "AADSTS7000215"),
            ("invalid_resource", "invalid_resource"),
        ] {
            for e in [
                TokenError::PolicyNotMet { code: shown.into() },
                TokenError::Refused { code: shown.into() },
            ] {
                let (outcome, code) = of_azure_error(&AzureError::Token(e));
                assert_eq!(outcome, Outcome::Denied);
                assert_eq!(safe_code(&code), logged);
            }
        }
    }

    #[test]
    fn no_request_has_no_unknown_outcome() {
        note_outcome_unknown();
        assert!(!is_outcome_unknown());
    }

    #[test]
    fn action_names_are_dotted_and_unique() {
        let names: std::collections::BTreeSet<&str> =
            Action::ALL.iter().map(|a| a.as_str()).collect();
        assert_eq!(names.len(), Action::ALL.len());
        for n in names {
            assert!(
                n.bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'.' || b == b'_'),
                "{n}"
            );
            assert!(n.contains('.'), "{n}");
        }
        assert_eq!(Action::SecretReveal.item_kind(), Some("secret"));
        assert_eq!(
            Action::CertificateDownloadPrivateKey.item_kind(),
            Some("certificate")
        );
        assert_eq!(Action::KeyRotationPolicySet.item_kind(), Some("key"));
        assert_eq!(Action::SessionSignOut.item_kind(), None);
        assert_eq!(Action::ShareGrant.item_kind(), Some("secret"));
        assert_eq!(Action::ShareRevoke.item_kind(), Some("secret"));
        assert_eq!(Action::RequestRefused.item_kind(), None);
    }

    #[test]
    fn uuids_look_right() {
        let a = new_uuid();
        assert_eq!(a.len(), 36);
        assert_eq!(&a[14..15], "4");
        assert!(matches!(&a[19..20], "8" | "9" | "a" | "b"));
        assert_ne!(a, new_uuid());
    }

    #[test]
    fn time_is_rfc3339_with_millis() {
        let t = SystemTime::UNIX_EPOCH + std::time::Duration::from_millis(1_794_233_100_042);
        assert_eq!(rfc3339_millis(t), "2026-11-09T14:05:00.042Z");
    }

    fn xff(v: &'static str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", HeaderValue::from_static(v));
        h
    }

    #[test]
    fn client_ip_rules() {
        let peer = Some("10.0.0.9".parse().unwrap());
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        // With no trusted proxies, the header is ignored.
        assert_eq!(client_ip(&xff("203.0.113.7"), peer, 0), peer);
        // One proxy: the entry it added, on the right.
        assert_eq!(
            client_ip(&xff("198.51.100.1, 203.0.113.7"), peer, 1),
            ip("203.0.113.7")
        );
        assert_eq!(
            client_ip(&xff("198.51.100.1, 203.0.113.7"), peer, 2),
            ip("198.51.100.1")
        );
        // App Service adds the port.
        assert_eq!(
            client_ip(&xff("203.0.113.7:51234"), peer, 1),
            ip("203.0.113.7")
        );
        assert_eq!(
            client_ip(&xff("[2001:db8::1]:443"), peer, 1),
            ip("2001:db8::1")
        );
        // Too few entries, or junk: the socket peer.
        assert_eq!(client_ip(&xff("203.0.113.7"), peer, 2), peer);
        assert_eq!(client_ip(&xff("not-an-ip"), peer, 1), peer);
        assert_eq!(client_ip(&HeaderMap::new(), peer, 1), peer);
    }

    /// Whatever the browser sends, the address is the one the outermost of
    /// Keyring's own proxies saw. Each proxy adds the address it was called
    /// from, to the header it got or as one more.
    #[test]
    fn nothing_a_browser_sends_changes_its_address() {
        let peer = Some("10.0.0.9".parse().unwrap());
        for seed in 0..2_000 {
            let mut rng = crate::test_rng::Rng(seed);
            let mut headers: Vec<Vec<u8>> = (0..rng.next(3))
                .map(|_| match rng.next(3) {
                    0 => rng.bytes(12),
                    1 => rng
                        .text(&["1.2.3.4", ",", " ", "é", ":", "\"", "[::1]"], 6)
                        .into(),
                    _ => b"\xff".to_vec(),
                })
                .map(|v| v.into_iter().filter(|b| *b >= 32 && *b != 127).collect())
                .collect();
            let hops = 1 + rng.next(3);
            let browser = format!("203.0.113.{}", rng.next(256));
            for hop in 0..hops {
                let from = if hop == 0 {
                    browser.clone()
                } else {
                    format!("10.1.0.{hop}")
                };
                match headers.last_mut() {
                    Some(last) if rng.next(4) > 0 => {
                        last.extend_from_slice(format!(", {from}").as_bytes());
                    }
                    _ => headers.push(from.into_bytes()),
                }
            }
            let mut h = HeaderMap::new();
            for v in &headers {
                h.append("x-forwarded-for", HeaderValue::from_bytes(v).unwrap());
            }
            assert_eq!(
                client_ip(&h, peer, hops as u8),
                browser.parse().ok(),
                "seed {seed}: {h:?}"
            );
        }
    }

    #[test]
    fn user_agent_is_cut() {
        let mut h = HeaderMap::new();
        h.insert(
            axum::http::header::USER_AGENT,
            HeaderValue::from_str(&"a".repeat(1000)).unwrap(),
        );
        assert_eq!(user_agent(&h).unwrap().len(), MAX_USER_AGENT);
    }

    #[test]
    fn reason_codes_are_safe() {
        assert_eq!(safe_code("ForbiddenByRbac"), "ForbiddenByRbac");
        assert_eq!(safe_code("bad code\nx"), "unrecognised");
        assert_eq!(safe_code(""), "unrecognised");
        assert_eq!(safe_code(&"a".repeat(65)), "unrecognised");
    }

    fn draft(action: Option<Action>) -> Draft {
        Draft {
            action,
            ..Draft::default()
        }
    }

    #[test]
    fn outcome_rules() {
        assert!(finish(draft(None), StatusCode::OK).is_none());
        let ok = finish(draft(Some(Action::SecretReveal)), StatusCode::OK).unwrap();
        assert_eq!((ok.outcome, ok.reason_code), (Outcome::Success, None));
        // A refusal wins over the status.
        let mut d = draft(Some(Action::SecretDelete));
        d.outcome = Some((Outcome::Refused, "typed_name_mismatch".into()));
        let ev = finish(d, StatusCode::UNPROCESSABLE_ENTITY).unwrap();
        assert_eq!(ev.outcome, Outcome::Refused);
        assert_eq!(ev.reason_code.as_deref(), Some("typed_name_mismatch"));
        // Out of time is what ended it, not a call that had failed before.
        let mut d = draft(Some(Action::SecretCopyRead));
        d.azure = Some((Outcome::Failed, "SecretNotFound".into()));
        let ev = finish(d, StatusCode::GATEWAY_TIMEOUT).unwrap();
        assert_eq!(ev.reason_code.as_deref(), Some("timeout"));
        // Unless a change was with Azure at the time.
        let mut d = draft(Some(Action::SecretDelete));
        d.azure = Some((Outcome::Failed, OUTCOME_UNKNOWN.into()));
        let ev = finish(d, StatusCode::GATEWAY_TIMEOUT).unwrap();
        assert_eq!(ev.reason_code.as_deref(), Some(OUTCOME_UNKNOWN));
        // A failed Azure call the handler got past doesn't count.
        let mut d = draft(Some(Action::SecretCreate));
        d.azure = Some((Outcome::Failed, "SecretNotFound".into()));
        assert_eq!(
            finish(d, StatusCode::SEE_OTHER).unwrap().outcome,
            Outcome::Success
        );
        // One it didn't does.
        let mut d = draft(Some(Action::SecretReveal));
        d.azure = Some((Outcome::Denied, "ForbiddenByRbac".into()));
        let ev = finish(d, StatusCode::FORBIDDEN).unwrap();
        assert_eq!(ev.outcome, Outcome::Denied);
        assert_eq!(ev.reason_code.as_deref(), Some("ForbiddenByRbac"));
        let ev = finish(draft(Some(Action::KeyRotate)), StatusCode::GATEWAY_TIMEOUT).unwrap();
        assert_eq!(
            (ev.outcome, ev.reason_code.as_deref()),
            (Outcome::Failed, Some("timeout"))
        );
        // Dropped before it answered: still an event, and a refusal a
        // guard had already made is kept.
        assert!(finish_cancelled(draft(None)).is_none());
        let ev = finish_cancelled(draft(Some(Action::SecretDelete))).unwrap();
        assert_eq!(
            (ev.outcome, ev.reason_code.as_deref()),
            (Outcome::Failed, Some("cancelled"))
        );
        let mut d = draft(Some(Action::SecretDelete));
        d.outcome = Some((Outcome::Refused, "csrf".into()));
        assert_eq!(finish_cancelled(d).unwrap().outcome, Outcome::Refused);
        // Cut off once Azure had made the change, it is what was made. With
        // more sent since, nobody can tell.
        for doubt in [false, true] {
            let made = || {
                let mut d = draft(Some(Action::SecretDelete));
                (d.made, d.in_doubt) = (true, doubt);
                if doubt {
                    d.azure = Some((Outcome::Failed, OUTCOME_UNKNOWN.into()));
                }
                d
            };
            let want = if doubt {
                Outcome::Failed
            } else {
                Outcome::Success
            };
            assert_eq!(finish_cancelled(made()).unwrap().outcome, want);
            let late = finish(made(), StatusCode::GATEWAY_TIMEOUT).unwrap();
            assert_eq!(late.outcome, want);
        }
        let ev = finish(draft(Some(Action::KeyRotate)), StatusCode::BAD_REQUEST).unwrap();
        assert_eq!(
            (ev.outcome, ev.reason_code.as_deref()),
            (Outcome::Refused, Some("invalid_request"))
        );
    }
}
