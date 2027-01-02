//! Keyring: a plain-English web front end for Azure Key Vault.
//!
//! User vault operations use the signed-in person's delegated token.
//! A managed identity can handle infrastructure calls. Sessions and pending
//! work live in memory. The server writes no secret values to disk.

pub(crate) mod age;
pub mod audit;
pub mod auth;
pub mod azure;
pub mod config;
pub(crate) mod csv;
pub mod dates;
pub mod defender;
pub mod description;
pub mod environments;
pub mod executive;
pub(crate) mod expiry;
pub(crate) mod generator;
pub(crate) mod health;
pub mod http;
pub mod marking;
pub mod notify;
pub mod owner;
pub mod password_policy;
pub(crate) mod pkcs12;
pub mod reason;
pub mod reveal_limit;
pub(crate) mod rotation;
pub mod routes;
pub mod secret;
pub(crate) mod secret_types;
pub mod serve;
pub mod settings;
pub mod telemetry;
#[cfg(test)]
mod test_rng;
pub(crate) mod text;
pub mod x509;

use std::sync::{Arc, Mutex, MutexGuard};

use axum::Router;
use axum::http::HeaderValue;

/// Acquire a mutex, recovering if a previous holder panicked while unwind-catching.
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

use crate::audit::sink::AuditSink;
use crate::auth::assertion::{Credential, ManagedIdentityTokens};
use crate::auth::cookies::CookieOptions;
use crate::auth::crypto::Sealer;
use crate::auth::oidc::Oidc;
use crate::auth::session::SessionStore;
use crate::azure::{AzureClient, TokenBroker};
use crate::config::Config;
use crate::notify::activity::{self as activity_notify, ActivityWatch};
use crate::notify::expiry::ExpiryHook;
use crate::notify::health::{self as health_notify, HealthWatch, SystemClock};
use crate::notify::sender::{self as notify_sender, Notifier};

/// Shared state handed to every request handler.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub sessions: Arc<SessionStore>,
    pub oidc: Arc<Oidc>,
    /// Seals the short-lived login cookie (state, nonce and PKCE verifier).
    pub sealer: Arc<Sealer>,
    /// Seals flash cookies. A separate key from login cookies, so neither
    /// can be passed off as the other.
    pub flash_sealer: Arc<Sealer>,
    pub cookies: CookieOptions,
    pub azure: AzureClient,
    /// Limits for reading every vault. Always [`Limits::STANDARD`] outside
    /// tests.
    ///
    /// [`Limits::STANDARD`]: crate::azure::fanout::Limits::STANDARD
    pub fanout: azure::fanout::Limits,
    /// Longest any request may take. Always `routes::headers`' own limit
    /// outside tests.
    pub request_limit: std::time::Duration,
    /// Set by `main` once it is asked to stop.
    pub stopping: serve::Stopping,
    /// Sends Keyring's own audit events to Log Analytics, when set.
    pub audit_sink: Option<Arc<AuditSink>>,
    pub(crate) anonymous_audit: Arc<Mutex<audit::AnonymousBudget>>,
    /// Sends email through Azure Communication Services, when set.
    pub notifier: Option<Arc<Notifier>>,
    /// The Event Grid webhook's state, when email is on with `expiry`.
    pub expiry_hook: Option<Arc<ExpiryHook>>,
    /// Emails the admins about Keyring's own health, with email on and
    /// `health` in `KEYRING_NOTIFY_TYPES`. Watches audit events as they
    /// are recorded. Its timer is started by `main`.
    pub health: Option<Arc<HealthWatch>>,
    /// One access request per person, vault and role an hour (#258).
    pub access_requests: Arc<notify::access::RequestLimit>,
    /// Emails about watched reads, deletes and bulk changes, and role use,
    /// with any of those types on. Watches audit events as they are
    /// recorded.
    pub activity: Option<Arc<ActivityWatch>>,
    /// Precomputed `Content-Security-Policy` header value (immutable after startup).
    pub(crate) csp: Option<HeaderValue>,
    /// Precomputed observer fan-out for audit events (immutable after startup).
    audit_observer: Option<Arc<dyn audit::Observe>>,
    /// Per-session rate limit for the share people picker.
    pub(crate) picker_limits: Arc<Mutex<notify::rate::BoundedWindowMap<String, u32>>>,
    /// Last recorded sign-in of `KEYRING_EMERGENCY_ACCOUNT_OID` since start
    /// (UTC timestamp and count), held in memory only.
    emergency_used: Arc<Mutex<Option<(std::time::SystemTime, u64)>>>,
}

impl AppState {
    /// Build the state, panicking if the HTTP client can't be built. For
    /// tests; `main` uses [`AppState::try_new`] so start-up can report it.
    pub fn new(config: Config) -> Self {
        Self::try_new(config).expect("HTTP client settings are valid")
    }

    /// Build the state. Fails if the outbound HTTP client can't be built,
    /// for example because the TLS trust store can't be read. With the
    /// audit sink set, starts its sender task, so needs a Tokio runtime.
    pub fn try_new(config: Config) -> Result<Self, http::HttpError> {
        let http = http::client(config.outbound_https_only())?;
        // One managed identity token source, shared by the credential and
        // the audit sink, so each resource's token is cached once.
        let identity = config
            .managed_identity
            .as_ref()
            .map(ManagedIdentityTokens::for_identity)
            .transpose()?
            .map(Arc::new);
        let credential = Credential::with_identity(&config, identity.clone());
        let oidc = Oidc::new(&config, http.clone(), credential.clone());
        let broker = Arc::new(TokenBroker::new(&config, http.clone(), credential));
        // The sink writes with the managed identity only. Config refuses the
        // sink settings without one.
        let audit_sink = match (
            config.audit_ingestion_url(),
            &config.audit_sink,
            identity.clone(),
        ) {
            (Some(url), Some(settings), Some(identity)) => Some(AuditSink::start_with_privacy(
                url,
                settings.tuning,
                identity,
                http.clone(),
                settings.minimise,
            )),
            _ => None,
        };
        // Email is sent as the managed identity only. Config refuses the
        // email settings without one.
        let notifier = match (config.notify_send_url(), &config.notify, identity.clone()) {
            (Some(send_url), Some(n), Some(identity)) => Some(Notifier::start(
                notify_sender::Settings {
                    marking: config.marking,
                    send_url,
                    sender: n.sender.clone(),
                    admins: n.admins.clone(),
                    allowed_domains: n.allowed_domains.clone(),
                    types: n.types.clone(),
                    audit_recipients: n.audit_recipients,
                    per_hour: n.per_hour,
                    base_url: config.base_url.clone(),
                    tuning: n.tuning,
                },
                identity,
                http.clone(),
                audit_sink.clone(),
            )),
            _ => None,
        };
        // The webhook only exists with email on and `expiry` in the types.
        let expiry_hook = config
            .notify
            .as_ref()
            .filter(|n| n.types.contains(&crate::notify::NotifyType::Expiry))
            .map(|n| {
                Arc::new(ExpiryHook::new(
                    config.eventgrid_expect(),
                    n.eventgrid_subscriptions.clone(),
                    n.hook_tuning,
                    config.base_url.clone(),
                ))
            });
        let health = match (&notifier, &config.notify) {
            (Some(n), Some(c)) if n.is_on(notify::NotifyType::Health) => Some(HealthWatch::new(
                health_notify::Settings {
                    burst_threshold: c.burst_threshold,
                    secret_expires: config.client_secret_expires,
                    base_url: config.base_url.clone(),
                    tuning: c.health_tuning,
                },
                Arc::new(SystemClock),
                n.clone(),
                audit_sink.clone(),
            )),
            _ => None,
        };
        let mut azure = AzureClient::new(http.clone(), broker);
        if let (Some(account), Some(identity)) = (&config.write_lock_account, identity) {
            azure.writes = Arc::new(azure::write_lock::WriteLocks::shared(
                account, identity, http,
            ));
        }
        let activity = match (&notifier, &config.notify) {
            (Some(n), Some(c))
                if [
                    notify::NotifyType::WatchedReads,
                    notify::NotifyType::Destructive,
                    notify::NotifyType::RoleUse,
                ]
                .into_iter()
                .any(|t| n.is_on(t)) =>
            {
                Some(ActivityWatch::new(
                    activity_notify::Settings {
                        base_url: config.base_url.clone(),
                        management_url: config.management_url.clone(),
                        owner_on_read: c.owner_on_read,
                        ticket: config.reason.ticket.clone(),
                        keyring_view: config.activity_workspace().is_some(),
                    },
                    Arc::new(SystemClock),
                    n.clone(),
                    azure.clone(),
                ))
            }
            _ => None,
        };
        let sessions = Arc::new(
            SessionStore::with_audit_sink(&config.session_secret, audit_sink.clone())
                .with_limits(config.session_idle, config.session_max),
        );
        let csp = HeaderValue::from_str(&routes::headers::csp(&config.authority_host)).ok();
        let mut observers: Vec<Arc<dyn audit::Observe>> = Vec::new();
        if let Some(h) = &health {
            observers.push(h.clone());
        }
        if let Some(a) = &activity {
            observers.push(Arc::new(notify::activity::Observer(a.clone())));
        }
        let audit_observer: Option<Arc<dyn audit::Observe>> = match observers.len() {
            0 => None,
            1 => observers.pop(),
            _ => Some(Arc::new(audit::Fanout(observers))),
        };
        Ok(Self {
            access_requests: Arc::new(notify::access::RequestLimit::default()),
            expiry_hook,
            health,
            activity,
            notifier,
            audit_sink,
            anonymous_audit: Default::default(),
            sessions,
            oidc: Arc::new(oidc),
            azure,
            fanout: azure::fanout::Limits::STANDARD,
            request_limit: routes::headers::REQUEST_TIMEOUT,
            sealer: Arc::new(Sealer::new(&config.session_secret, "login")),
            flash_sealer: Arc::new(Sealer::new(&config.session_secret, "flash")),
            cookies: CookieOptions {
                secure: config.is_https(),
            },
            csp,
            stopping: serve::Stopping::default(),
            audit_observer,
            picker_limits: Arc::new(Mutex::new(notify::rate::BoundedWindowMap::new(
                routes::share::PICKER_MAX_SESSIONS,
            ))),
            emergency_used: Arc::new(Mutex::new(None)),
            config: Arc::new(config),
        })
    }
}

impl AppState {
    /// What watches each request's audit events, if anything does.
    pub fn audit_observer(&self) -> Option<Arc<dyn audit::Observe>> {
        self.audit_observer.clone()
    }

    /// The on-behalf-of token broker.
    pub fn azure_broker(&self) -> &TokenBroker {
        self.azure.broker()
    }

    /// Record a sign-in by `KEYRING_EMERGENCY_ACCOUNT_OID` for this process.
    pub fn note_emergency_sign_in(&self, at: std::time::SystemTime) {
        let mut slot = lock(&self.emergency_used);
        let count = slot.map_or(1, |(_, n)| n.saturating_add(1));
        *slot = Some((at, count));
    }

    /// Last sign-in time and count for `KEYRING_EMERGENCY_ACCOUNT_OID` since
    /// this process started, if any.
    pub fn emergency_usage(&self) -> Option<(std::time::SystemTime, u64)> {
        *lock(&self.emergency_used)
    }
}

/// Build the full application router.
pub fn app(state: AppState) -> Router {
    routes::router(state.clone()).with_state(state)
}

/// Shut down background tasks in order after the HTTP listener stops:
/// 1. Stop the periodic health timer (keeping `HealthWatch` for a final check).
/// 2. Finish vault-owner lookups so activity emails are queued (up to 10 s).
/// 3. Run the full `Notifier::shutdown()` while the audit sink is still open so
///    every `notify.sent`, `notify.failed` and `status_unknown` audit row
///    reaches Log Analytics (up to 10 s).
/// 4. Flush the audit sink (halving refused batches until `shutdown_grace`, up
///    to 10 s).
/// 5. If sink shutdown dropped any protected audit record, send one separate
///    final admin alarm with a short 5-second timeout (never behind a stuck
///    mail; its own `notify.*` row is written to standard output only).
pub async fn shutdown_background(
    health: Option<Arc<notify::health::HealthWatch>>,
    activity: Option<Arc<notify::activity::ActivityWatch>>,
    notifier: Option<Arc<notify::sender::Notifier>>,
    audit_sink: Option<Arc<audit::sink::AuditSink>>,
) {
    if let Some(h) = &health {
        h.shutdown().await;
    }
    if let Some(a) = activity {
        a.shutdown().await;
    }
    if let Some(n) = notifier {
        n.shutdown().await;
    }
    if let Some(sink) = audit_sink {
        sink.shutdown().await;
    }
    if let Some(h) = &health {
        h.flush_protected_drop_alert().await;
    }
}
