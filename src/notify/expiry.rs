//! Expiry notices pushed by Event Grid to `POST /hooks/eventgrid`.
//!
//! Key Vault raises `*NearExpiry` and `*Expired` events, and an Event Grid
//! subscription (`infra/alerts` with `notifyVia = 'keyring'`) delivers them
//! to Keyring with an Entra token ([`crate::auth::eventgrid`]). Each event
//! carries the vault, object type, name, version and expiry time, which is
//! all a notice needs, so Keyring never reads a vault here. Keyring's
//! identity has no vault access.
//!
//! - **What reaches an email.** Only the vault and item names after
//!   [`ItemRef::new`] accepts them, the object type from a fixed list, the
//!   event type from the fixed list of six, the version (32 hex digits) and
//!   the expiry time, parsed as a number and formatted by Keyring. Nothing
//!   else from the event, and no free text.
//! - **Dedupe.** Per item, version and event type, for 24 hours, in a map
//!   of at most [`HookTuning::dedupe_capacity`] entries. When it is full,
//!   expired entries are cleared, and if it is still full a new entry is
//!   refused: the event isn't sent and the delivery is answered 503, so
//!   Event Grid tries again later. Old entries are never dropped early, so
//!   filling the map can't make a repeat go out. A restart forgets the
//!   map, so one repeat can follow a restart.
//! - **Topic.** Each event's `topic`, which Event Grid stamps itself and
//!   a publisher can't write, must be a Key Vault resource ID whose vault
//!   is the event's `VaultName` ([`checked_topic`]). An event from a custom
//!   topic, or any other source, refuses the delivery. With
//!   `KEYRING_EVENTGRID_SUBSCRIPTIONS` set, the vault's subscription must
//!   also be in that list, or the delivery is refused with
//!   `subscription_not_allowed`. Nothing from `topic` is logged or put in
//!   an email.
//! - **Freshness.** Each event's `eventTime` must be RFC 3339 within
//!   [`MAX_EVENT_AGE_SECS`] in the past (matching Event Grid's 24-hour retry
//!   window and the dedupe map, plus 5 minutes of clock skew) and at most
//!   [`MAX_EVENT_FUTURE_SECS`] in the future, or the delivery is refused with
//!   400 (`stale_event`). Replaying dead-lettered or old deliveries after the
//!   dedupe window expires cannot trigger bogus emails.
//! - **Rate limits.** Two fixed one-minute windows, each one counter, so
//!   neither can grow. The token is checked first. A delivery whose token
//!   passed takes from [`HookTuning::per_minute`]; one whose token failed
//!   takes from [`HookTuning::unauth_per_minute`] instead, so a flood of
//!   bad tokens can't use up Event Grid's budget. Over the unauthenticated
//!   counter, a request is answered 429 with no audit event; how many
//!   were dropped is logged in one `warn` line by the first bad token of
//!   a later window. The request log still has one line per request, as
//!   on every route.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::Value;

use super::{ItemKind, ItemRef};
use crate::auth::eventgrid::Expect;

/// The route Event Grid delivers to. The one path the Origin check skips.
pub const HOOK_PATH: &str = "/hooks/eventgrid";

/// Largest delivery, in bytes, refused before it is read.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Most events in one delivery.
pub const MAX_EVENTS: usize = 50;

/// Most addresses the `keyring-notify` delivery header may name.
pub const MAX_HEADER_RECIPIENTS: usize = 10;

/// The static delivery header the subscription sets with recipients.
pub const RECIPIENT_HEADER: &str = "keyring-notify";

/// The handshake Event Grid sends when a subscription is made.
pub const VALIDATION_EVENT: &str = "Microsoft.EventGrid.SubscriptionValidationEvent";

/// Oldest `eventTime` accepted: 24 hours (Event Grid's retry window and the
/// dedupe window) plus 5 minutes for clock skew.
pub const MAX_EVENT_AGE_SECS: i64 = 24 * 60 * 60 + 300;

/// Furthest in the future `eventTime` may be: 5 minutes for clock skew.
pub const MAX_EVENT_FUTURE_SECS: i64 = 300;

/// Timings and sizes. Always the defaults outside tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookTuning {
    /// Deliveries a minute with a token that passed, before 429.
    pub per_minute: u32,
    /// Requests a minute with a token that failed, before 429. Those under
    /// it are answered 401 and audited; those over it get 429 and are only
    /// counted.
    pub unauth_per_minute: u32,
    /// Both counters' window. One minute outside tests.
    pub rate_window: Duration,
    /// Most (item, version, event type) entries remembered.
    pub dedupe_capacity: usize,
    /// How long an entry is remembered.
    pub dedupe_for: Duration,
    /// Fewest time between signing key refetches for an unknown `kid`.
    pub refetch_every: Duration,
    /// How long a delivery waits to hear that its emails were taken. Event
    /// Grid waits 30 seconds for an answer.
    /// <https://learn.microsoft.com/azure/event-grid/delivery-and-retry>
    pub wait_for_email: Duration,
}

impl Default for HookTuning {
    fn default() -> Self {
        Self {
            per_minute: 120,
            unauth_per_minute: 60,
            rate_window: Duration::from_secs(60),
            dedupe_capacity: 10_000,
            dedupe_for: Duration::from_secs(24 * 60 * 60),
            refetch_every: crate::auth::eventgrid::REFETCH_EVERY,
            wait_for_email: Duration::from_secs(20),
        }
    }
}

/// One of the six Key Vault expiry events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExpiryEventType {
    SecretNearExpiry,
    SecretExpired,
    CertificateNearExpiry,
    CertificateExpired,
    KeyNearExpiry,
    KeyExpired,
}

impl ExpiryEventType {
    pub const ALL: [Self; 6] = [
        Self::SecretNearExpiry,
        Self::SecretExpired,
        Self::CertificateNearExpiry,
        Self::CertificateExpired,
        Self::KeyNearExpiry,
        Self::KeyExpired,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SecretNearExpiry => "Microsoft.KeyVault.SecretNearExpiry",
            Self::SecretExpired => "Microsoft.KeyVault.SecretExpired",
            Self::CertificateNearExpiry => "Microsoft.KeyVault.CertificateNearExpiry",
            Self::CertificateExpired => "Microsoft.KeyVault.CertificateExpired",
            Self::KeyNearExpiry => "Microsoft.KeyVault.KeyNearExpiry",
            Self::KeyExpired => "Microsoft.KeyVault.KeyExpired",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.as_str() == s)
    }

    pub fn kind(self) -> ItemKind {
        match self {
            Self::SecretNearExpiry | Self::SecretExpired => ItemKind::Secret,
            Self::CertificateNearExpiry | Self::CertificateExpired => ItemKind::Certificate,
            Self::KeyNearExpiry | Self::KeyExpired => ItemKind::Key,
        }
    }

    /// The `ObjectType` Key Vault writes for this event.
    fn object_type(self) -> &'static str {
        match self.kind() {
            ItemKind::Secret => "Secret",
            ItemKind::Certificate => "Certificate",
            ItemKind::Key => "Key",
        }
    }

    /// The email's headline. `passed` is whether the item's expiry time
    /// has already gone by. The tense comes from that alone, whatever the
    /// event type, so the headline always agrees with the body (#292): a
    /// NearExpiry event can arrive after expiry, and an Expired one a
    /// moment before by Keyring's clock.
    fn heading(self, passed: bool) -> &'static str {
        match (self.kind(), passed) {
            (ItemKind::Secret, false) => "A secret expires soon",
            (ItemKind::Secret, true) => "A secret has expired",
            (ItemKind::Certificate, false) => "A certificate expires soon",
            (ItemKind::Certificate, true) => "A certificate has expired",
            (ItemKind::Key, false) => "A key expires soon",
            (ItemKind::Key, true) => "A key has expired",
        }
    }
}

/// Latest expiry time taken: the end of year 9999.
const MAX_EXP: i64 = 253_402_300_799;

/// One expiry event, every field checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiryEvent {
    pub event_type: ExpiryEventType,
    pub item: ItemRef,
    /// 32 hex digits, lower case.
    pub version: String,
    /// Unix seconds.
    pub expires: i64,
    /// `eventTime` as Unix seconds.
    pub event_time: i64,
}

/// What a delivery holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// The subscription handshake, with its checked code.
    Validation(String),
    Events(Vec<ExpiryEvent>),
}

/// Why a delivery was refused with 400. Only the code is logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadDelivery {
    /// Not a JSON array of objects, or empty.
    NotEvents,
    /// More than [`MAX_EVENTS`].
    TooMany,
    /// The handshake with a bad code, or not alone.
    BadValidation,
    /// An event that isn't one of the six, or with a field missing or
    /// malformed.
    BadEvent,
    /// An event whose `topic` isn't the Key Vault named in its data: from
    /// a custom topic, another source, or missing.
    BadTopic,
    /// An event from a Key Vault in a subscription that isn't in
    /// `KEYRING_EVENTGRID_SUBSCRIPTIONS`.
    SubscriptionNotAllowed,
    /// An event whose `eventTime` is older than [`MAX_EVENT_AGE_SECS`] or
    /// further in the future than [`MAX_EVENT_FUTURE_SECS`].
    StaleEvent,
}

impl BadDelivery {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotEvents => "not_events",
            Self::TooMany => "too_many_events",
            Self::BadValidation => "bad_validation",
            Self::BadEvent => "bad_event",
            Self::BadTopic => "bad_topic",
            Self::SubscriptionNotAllowed => "subscription_not_allowed",
            Self::StaleEvent => "stale_event",
        }
    }
}

/// A validation code: 1 to 64 letters, digits and hyphens. Event Grid
/// sends a GUID.
fn checked_code(v: &Value) -> Option<String> {
    let s = v.as_str()?;
    ((1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        .then(|| s.to_owned())
}

/// `EXP`: a whole number of seconds, as a JSON number or a string of
/// digits (Microsoft's example writes it as a string).
fn checked_exp(v: &Value) -> Option<i64> {
    let n = match v {
        Value::Number(n) => n.as_i64()?,
        Value::String(s)
            if (1..=12).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()) =>
        {
            s.parse().ok()?
        }
        _ => return None,
    };
    (0..=MAX_EXP).contains(&n).then_some(n)
}

/// A subscription ID: a GUID, 8-4-4-4-12 hex digits.
fn is_guid(s: &str) -> bool {
    crate::azure::authz::is_guid(s)
}

/// A resource group name as Azure allows it: 1 to 90 letters, digits,
/// `-`, `_`, `.`, `(` and `)`, not ending in `.`.
fn is_resource_group(s: &str) -> bool {
    (1..=90).contains(&s.chars().count())
        && !s.ends_with('.')
        && s.chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | '(' | ')'))
}

/// Is `topic` the resource ID of Key Vault `vault`, that is
/// `/subscriptions/<guid>/resourceGroups/<name>/providers/Microsoft.KeyVault/vaults/<vault>`?
/// Event Grid sets `topic` on a system topic's events to the source
/// resource's ID, and a publisher can't write it; a custom topic's events
/// carry the custom topic's own ID. Compared without regard to case (Azure
/// resource IDs aren't case-sensitive), every segment checked: no extra or
/// empty segments.
pub fn checked_topic(topic: &str, vault: &str) -> bool {
    topic_subscription(topic, vault).is_some()
}

/// The subscription ID in `topic` when [`checked_topic`] accepts it.
fn topic_subscription<'a>(topic: &'a str, vault: &str) -> Option<&'a str> {
    let parts: Vec<&str> = topic.split('/').collect();
    let ["", subs, sub, rgs, rg, providers, namespace, vaults, name] = parts.as_slice() else {
        return None;
    };
    (subs.eq_ignore_ascii_case("subscriptions")
        && is_guid(sub)
        && rgs.eq_ignore_ascii_case("resourceGroups")
        && is_resource_group(rg)
        && providers.eq_ignore_ascii_case("providers")
        && namespace.eq_ignore_ascii_case("Microsoft.KeyVault")
        && vaults.eq_ignore_ascii_case("vaults")
        && name.eq_ignore_ascii_case(vault))
    .then_some(*sub)
}

/// Check one event. With `allowed` set, the topic's subscription ID must
/// be in it, compared without regard to case. A topic that isn't a Key
/// Vault ID is `BadTopic` whatever the list says. `eventTime` must be within
/// `[now - MAX_EVENT_AGE_SECS, now + MAX_EVENT_FUTURE_SECS]`.
fn checked_event(
    v: &Value,
    allowed: Option<&[String]>,
    now: i64,
) -> Result<ExpiryEvent, BadDelivery> {
    let e = checked_fields(v).ok_or(BadDelivery::BadEvent)?;
    let topic = v.get("topic").and_then(Value::as_str);
    let Some(sub) = topic.and_then(|t| topic_subscription(t, e.item.vault())) else {
        return Err(BadDelivery::BadTopic);
    };
    if allowed.is_some_and(|list| !list.iter().any(|s| s.eq_ignore_ascii_case(sub))) {
        return Err(BadDelivery::SubscriptionNotAllowed);
    }
    if e.event_time < now.saturating_sub(MAX_EVENT_AGE_SECS)
        || e.event_time > now.saturating_add(MAX_EVENT_FUTURE_SECS)
    {
        return Err(BadDelivery::StaleEvent);
    }
    Ok(e)
}

fn checked_fields(v: &Value) -> Option<ExpiryEvent> {
    let o = v.as_object()?;
    let event_type = ExpiryEventType::parse(o.get("eventType")?.as_str()?)?;
    let event_time = crate::dates::parse_rfc3339(o.get("eventTime")?.as_str()?, false)?;
    let data = o.get("data")?.as_object()?;
    let field = |name: &str| data.get(name).and_then(Value::as_str);
    if field("ObjectType")? != event_type.object_type() {
        return None;
    }
    let item = ItemRef::new(field("VaultName")?, event_type.kind(), field("ObjectName")?)?;
    let version = field("Version")?;
    if !crate::azure::secrets::is_valid_version(version) {
        return None;
    }
    let expires = checked_exp(data.get("EXP")?)?;
    Some(ExpiryEvent {
        event_type,
        item,
        version: version.to_ascii_lowercase(),
        expires,
        event_time,
    })
}

/// Parse a delivery in the Event Grid schema: a JSON array of 1 to
/// [`MAX_EVENTS`] events. All or nothing: one bad event refuses the lot.
/// `allowed` is `KEYRING_EVENTGRID_SUBSCRIPTIONS`, lower case; `None`
/// allows any subscription. `now` is Unix seconds used to reject stale or
/// far-future `eventTime` values.
pub fn parse_delivery(
    body: &[u8],
    allowed: Option<&[String]>,
    now: i64,
) -> Result<Delivery, BadDelivery> {
    let events: Vec<Value> = serde_json::from_slice(body).map_err(|_| BadDelivery::NotEvents)?;
    if events.is_empty() {
        return Err(BadDelivery::NotEvents);
    }
    if events.len() > MAX_EVENTS {
        return Err(BadDelivery::TooMany);
    }
    let is_validation =
        |e: &Value| e.get("eventType").and_then(Value::as_str) == Some(VALIDATION_EVENT);
    if events.iter().any(is_validation) {
        let [only] = events.as_slice() else {
            return Err(BadDelivery::BadValidation);
        };
        return only
            .get("data")
            .and_then(|d| d.get("validationCode"))
            .and_then(checked_code)
            .map(Delivery::Validation)
            .ok_or(BadDelivery::BadValidation);
    }
    events
        .iter()
        .map(|e| checked_event(e, allowed, now))
        .collect::<Result<Vec<_>, _>>()
        .map(Delivery::Events)
}

const EXPIRY_FOOTER: &str = "Sent by Keyring (expiry notices), from a Key Vault event. Keyring never puts a secret value in an email.";

/// What to do about it, for an owner who only has the email.
fn what_to_do(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Secret => {
            "To replace it, open it below with your work account and choose Set a new value."
        }
        ItemKind::Certificate => {
            "To replace it, open it below with your work account and choose Upload a new version."
        }
        ItemKind::Key => "To replace it, open it below with your work account and rotate it.",
    }
}

/// Build an expiry email from checked parts and Keyring's own text.
pub fn notice(e: &ExpiryEvent, now: i64, base_url: &str) -> super::Notice {
    let date = crate::dates::format_date(e.expires);
    let rel = crate::dates::relative_days(e.expires, now);
    let passed = e.expires <= now;
    let verb = if passed { "expired on" } else { "expires on" };
    super::Notice::new(e.event_type.heading(passed))
        .line(&format!(
            "{} in {} {verb} {date} ({rel}).",
            e.item.name(),
            e.item.vault()
        ))
        .line(what_to_do(e.item.kind()))
        .fact("Version", &e.version)
        .fact("Expires", crate::dates::format_datetime(e.expires))
        .link(format!("{base_url}/expiry"), "Expiry dashboard")
        .footer(EXPIRY_FOOTER)
}

/// What the dedupe map said about an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    /// Not seen in the last 24 hours: now reserved.
    New,
    /// Already sent.
    Repeat,
    /// Its email is still on its way, and may yet fail.
    Sending,
    /// The map is full of live entries: not reserved, don't send.
    Full,
}

type DedupeKey = (String, &'static str, String, String, ExpiryEventType);

fn key(e: &ExpiryEvent) -> DedupeKey {
    (
        e.item.vault().to_owned(),
        e.item.kind().as_str(),
        e.item.name().to_ascii_lowercase(),
        e.version.clone(),
        e.event_type,
    )
}

/// What the unauthenticated counter said about a refused token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unauth {
    /// Under the limit: answer 401 and audit it.
    Counted,
    /// Over the limit: answer 429 and write no audit event.
    Dropped,
}

/// The unauthenticated counter's window.
#[derive(Debug)]
struct UnauthWindow {
    start: Instant,
    count: u32,
    /// Refused tokens over the limit in this window, logged once when the
    /// next window starts.
    dropped: u64,
}

/// The webhook's own state: what tokens must say, the route's two rate
/// limits, the dedupe map and when the signing keys were last refetched.
pub struct ExpiryHook {
    pub expect: Expect,
    /// `KEYRING_EVENTGRID_SUBSCRIPTIONS`, lower case. `None` allows any.
    pub subscriptions: Option<Vec<String>>,
    pub tuning: HookTuning,
    pub base_url: String,
    window: Mutex<(Instant, u32)>,
    unauth: Mutex<UnauthWindow>,
    last_refetch: Mutex<Option<Instant>>,
    /// The events of the last day, and whether each one's email is still on
    /// its way.
    seen: Mutex<super::rate::BoundedWindowMap<DedupeKey, bool>>,
}

impl std::fmt::Debug for ExpiryHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExpiryHook")
            .field("tuning", &self.tuning)
            .finish_non_exhaustive()
    }
}

use crate::lock;

impl ExpiryHook {
    pub fn new(
        expect: Expect,
        subscriptions: Option<Vec<String>>,
        tuning: HookTuning,
        base_url: String,
    ) -> Self {
        Self {
            expect,
            subscriptions,
            tuning,
            base_url,
            window: Mutex::new((Instant::now(), 0)),
            unauth: Mutex::new(UnauthWindow {
                start: Instant::now(),
                count: 0,
                dropped: 0,
            }),
            last_refetch: Mutex::new(None),
            seen: Mutex::new(super::rate::BoundedWindowMap::new(tuning.dedupe_capacity)),
        }
    }

    /// Take one delivery whose token passed from the authenticated budget.
    /// False when over it. Never called for a token that failed.
    pub fn take_rate(&self) -> bool {
        self.take_rate_at(Instant::now())
    }

    fn take_rate_at(&self, now: Instant) -> bool {
        let mut w = lock(&self.window);
        if now.duration_since(w.0) >= self.tuning.rate_window {
            *w = (now, 0);
        }
        if w.1 >= self.tuning.per_minute {
            return false;
        }
        w.1 += 1;
        true
    }

    /// Count one request whose token failed, on its own counter, which
    /// never touches the authenticated budget.
    pub fn take_unauth(&self) -> Unauth {
        self.take_unauth_at(Instant::now())
    }

    fn take_unauth_at(&self, now: Instant) -> Unauth {
        let mut w = lock(&self.unauth);
        if now.duration_since(w.start) >= self.tuning.rate_window {
            let dropped = w.dropped;
            *w = UnauthWindow {
                start: now,
                count: 0,
                dropped: 0,
            };
            if dropped > 0 {
                tracing::warn!(
                    dropped,
                    "eventgrid: requests with a refused token over the limit; answered 429, not audited"
                );
            }
        }
        if w.count >= self.tuning.unauth_per_minute {
            w.dropped = w.dropped.saturating_add(1);
            return Unauth::Dropped;
        }
        w.count += 1;
        Unauth::Counted
    }

    /// May the signing keys be refetched for an unknown `kid` now? At most
    /// once each [`HookTuning::refetch_every`].
    pub fn may_refetch(&self) -> bool {
        let mut last = lock(&self.last_refetch);
        let now = Instant::now();
        if last.is_some_and(|t| now.duration_since(t) < self.tuning.refetch_every) {
            return false;
        }
        *last = Some(now);
        true
    }

    /// Look up and, if new, reserve an event in the dedupe map.
    pub fn reserve(&self, e: &ExpiryEvent) -> Seen {
        self.reserve_at(e, Instant::now())
    }

    fn reserve_at(&self, e: &ExpiryEvent, now: Instant) -> Seen {
        let mut seen = lock(&self.seen);
        seen.expire(now, self.tuning.dedupe_for, |_, _| {});
        let k = key(e);
        if let Some((_, sending)) = seen.get(&k) {
            return if *sending {
                Seen::Sending
            } else {
                Seen::Repeat
            };
        }
        if seen.is_full() {
            return Seen::Full;
        }
        seen.insert(k, now, true);
        Seen::New
    }

    /// Its email was taken, or there is nobody to send it to: another copy of
    /// the event is a repeat from now on.
    pub fn done(&self, e: &ExpiryEvent) {
        if let Some((_, sending)) = lock(&self.seen).get_mut(&key(e)) {
            *sending = false;
        }
    }

    /// Its email was taken, in the last day.
    pub fn is_done(&self, e: &ExpiryEvent) -> bool {
        lock(&self.seen)
            .get(&key(e))
            .is_some_and(|(_, sending)| !*sending)
    }

    /// Forget a reservation for an event that couldn't be queued or sent, so
    /// Event Grid's retry sends it.
    pub fn release(&self, e: &ExpiryEvent) {
        lock(&self.seen).remove(&key(e));
    }

    /// Entries held, for tests.
    pub fn dedupe_len(&self) -> usize {
        lock(&self.seen).len()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::notify::{EmailBody, EmailContext, NotifyType};

    const V: &str = "0123456789abcdef0123456789abcdef";
    /// `2026-11-17T00:00:00Z`.
    const NOW: i64 = 1_794_873_600;

    fn ev(t: &str, obj: &str, name: &str) -> Value {
        json!({
            "id": "1",
            "topic": "/subscriptions/0a1b2c3d-4e5f-6789-abcd-ef0123456789/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv-test",
            "subject": name,
            "eventType": t,
            "eventTime": "2026-11-17T00:00:00Z",
            "data": {
                "Id": format!("https://kv-test.vault.azure.net/secrets/{name}/{V}"),
                "VaultName": "kv-test",
                "ObjectType": obj,
                "ObjectName": name,
                "Version": V,
                "NBF": 1_700_000_000,
                "EXP": "1797465600"
            },
            "dataVersion": "1",
            "metadataVersion": "1"
        })
    }

    fn body(v: Value) -> Vec<u8> {
        v.to_string().into_bytes()
    }

    /// With no subscription list, as when the setting is unset.
    fn parse(b: &[u8]) -> Result<Delivery, BadDelivery> {
        parse_delivery(b, None, NOW)
    }

    #[test]
    fn the_six_events_parse() {
        for t in ExpiryEventType::ALL {
            let d = parse(&body(json!([ev(
                t.as_str(),
                t.object_type(),
                "db-password"
            )])))
            .unwrap();
            let Delivery::Events(e) = d else { panic!() };
            assert_eq!(e[0].event_type, t);
            assert_eq!(e[0].item.kind(), t.kind());
            assert_eq!(e[0].expires, 1_797_465_600);
        }
    }

    /// A delivery with bytes changed, dropped or repeated anywhere. It is
    /// refused, or every part that goes into an email or an address is still
    /// what the checks promise.
    #[test]
    fn a_damaged_delivery_is_refused_or_still_safe() {
        let types = ExpiryEventType::ALL;
        let (mut taken, mut refused) = (0, 0);
        for seed in 0..20_000 {
            let mut rng = crate::test_rng::Rng(seed);
            let t = types[rng.next(types.len())];
            let good = body(json!([ev(t.as_str(), t.object_type(), "db-password")]));
            let events = match parse(&rng.damaged(&good)) {
                Ok(Delivery::Events(e)) => e,
                Ok(Delivery::Validation(_)) => panic!("seed {seed}: no handshake was sent"),
                Err(_) => {
                    refused += 1;
                    continue;
                }
            };
            taken += 1;
            for e in events {
                let (vault, name) = (e.item.vault(), e.item.name());
                assert!(
                    crate::azure::vaults::is_valid_vault_name(vault)
                        && vault == vault.to_ascii_lowercase(),
                    "seed {seed}: {vault}"
                );
                assert!(
                    crate::routes::vault_ctx::is_valid_object_name(name),
                    "seed {seed}: {name}"
                );
                assert!(
                    e.version.len() == 32
                        && e.version
                            .bytes()
                            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                    "seed {seed}: {}",
                    e.version
                );
                assert!((0..=MAX_EXP).contains(&e.expires), "seed {seed}");
                assert!(
                    (NOW - MAX_EVENT_AGE_SECS..=NOW + MAX_EVENT_FUTURE_SECS)
                        .contains(&e.event_time),
                    "seed {seed}: {}",
                    e.event_time
                );
                // Whatever it says, it makes an email.
                let _ = notice(&e, 1_790_000_000, "https://keyring.example.com");
            }
        }
        assert!(taken > 100 && refused > 1_000, "{taken} {refused}");
    }

    #[test]
    fn anything_malformed_refuses_the_lot() {
        let good = ev(
            "Microsoft.KeyVault.SecretNearExpiry",
            "Secret",
            "db-password",
        );
        let mut bad = Vec::new();
        let edit = |f: &dyn Fn(&mut Value)| {
            let mut e = good.clone();
            f(&mut e);
            e
        };
        bad.push(edit(&|e| {
            e["eventType"] = json!("Microsoft.KeyVault.SecretNewVersionCreated")
        }));
        bad.push(edit(&|e| e["eventType"] = json!(1)));
        bad.push(edit(&|e| e["data"]["ObjectType"] = json!("Key")));
        bad.push(edit(&|e| {
            e["data"]["ObjectName"] = json!("https://evil.example/x")
        }));
        bad.push(edit(&|e| e["data"]["ObjectName"] = json!("db password")));
        bad.push(edit(&|e| e["data"]["VaultName"] = json!("kv.evil.example")));
        bad.push(edit(&|e| e["data"]["Version"] = json!("not-a-version")));
        bad.push(edit(&|e| e["data"]["EXP"] = json!("soon")));
        bad.push(edit(&|e| e["data"]["EXP"] = json!(-1)));
        bad.push(edit(&|e| e["data"]["EXP"] = json!(1.5)));
        bad.push(edit(&|e| e["data"]["EXP"] = json!("99999999999999")));
        bad.push(edit(&|e| {
            e["data"].as_object_mut().unwrap().remove("EXP");
        }));
        bad.push(edit(&|e| e["data"] = json!("x")));
        for b in bad {
            assert_eq!(
                parse(&body(json!([good.clone(), b.clone()]))),
                Err(BadDelivery::BadEvent),
                "{b}"
            );
        }
        assert_eq!(parse(b"[]"), Err(BadDelivery::NotEvents));
        assert_eq!(parse(b"{}"), Err(BadDelivery::NotEvents));
        assert_eq!(parse(b"not json"), Err(BadDelivery::NotEvents));
        let many: Vec<Value> = (0..=MAX_EVENTS).map(|_| good.clone()).collect();
        assert_eq!(parse(&body(Value::Array(many))), Err(BadDelivery::TooMany));
    }

    #[test]
    fn the_handshake_code_is_checked() {
        let v = |code: Value| json!({"eventType": VALIDATION_EVENT, "data": {"validationCode": code, "validationUrl": "https://evil.example/"}});
        assert_eq!(
            parse(&body(json!([v(json!(
                "512d38b6-c7b8-40c8-89fe-f46f9e9622b6"
            ))]))),
            Ok(Delivery::Validation(
                "512d38b6-c7b8-40c8-89fe-f46f9e9622b6".into()
            ))
        );
        for bad in [
            json!(""),
            json!("a b"),
            json!("<script>"),
            json!("x".repeat(65)),
            json!(5),
        ] {
            assert_eq!(
                parse(&body(json!([v(bad.clone())]))),
                Err(BadDelivery::BadValidation),
                "{bad}"
            );
        }
        let good = ev(
            "Microsoft.KeyVault.SecretNearExpiry",
            "Secret",
            "db-password",
        );
        assert_eq!(
            parse(&body(json!([v(json!("abc")), good]))),
            Err(BadDelivery::BadValidation)
        );
    }

    fn hook(cap: usize) -> ExpiryHook {
        ExpiryHook::new(
            Expect {
                tenant: String::new(),
                issuer_v1: String::new(),
                issuer_v2: String::new(),
                audience: String::new(),
            },
            None,
            HookTuning {
                per_minute: 2,
                unauth_per_minute: 3,
                dedupe_capacity: cap,
                ..HookTuning::default()
            },
            "https://keyring.example.com".into(),
        )
    }

    fn event(name: &str) -> ExpiryEvent {
        ExpiryEvent {
            event_type: ExpiryEventType::SecretNearExpiry,
            item: ItemRef::new("kv-test", ItemKind::Secret, name).unwrap(),
            version: V.into(),
            expires: 1_797_465_600,
            event_time: NOW,
        }
    }

    #[test]
    fn dedupe_is_bounded_and_refuses_when_full() {
        let h = hook(2);
        let t0 = Instant::now();
        assert!(!h.is_done(&event("a")));
        assert_eq!(h.reserve_at(&event("a"), t0), Seen::New);
        assert_eq!(h.reserve_at(&event("a"), t0), Seen::Sending);
        assert!(!h.is_done(&event("a")), "its email may yet fail");
        h.done(&event("a"));
        assert!(h.is_done(&event("a")));
        assert_eq!(h.reserve_at(&event("a"), t0), Seen::Repeat);
        assert_eq!(
            h.reserve_at(&event("A"), t0),
            Seen::Repeat,
            "names are case-insensitive"
        );
        assert_eq!(h.reserve_at(&event("b"), t0), Seen::New);
        // Full of live entries: a new one is refused, and the old ones
        // still dedupe (nothing was dropped to make room).
        assert_eq!(h.reserve_at(&event("c"), t0), Seen::Full);
        assert_eq!(h.reserve_at(&event("a"), t0), Seen::Repeat);
        assert_eq!(h.dedupe_len(), 2);
        // A day later the entries have expired: room again, and a repeat
        // is new.
        let later = t0 + Duration::from_secs(24 * 3600);
        assert_eq!(h.reserve_at(&event("c"), later), Seen::New);
        assert_eq!(h.reserve_at(&event("a"), later), Seen::New);
        h.release(&event("a"));
        assert_eq!(h.reserve_at(&event("a"), later), Seen::New);
    }

    #[test]
    fn the_route_rate_is_one_counter() {
        let h = hook(2);
        let t0 = Instant::now();
        assert!(h.take_rate_at(t0));
        assert!(h.take_rate_at(t0));
        assert!(!h.take_rate_at(t0));
        assert!(h.take_rate_at(t0 + Duration::from_secs(60)));
    }

    #[test]
    fn the_unauthenticated_counter_caps_resets_and_is_separate() {
        let h = hook(2);
        let t0 = Instant::now();
        for _ in 0..3 {
            assert_eq!(h.take_unauth_at(t0), Unauth::Counted);
        }
        for _ in 0..100 {
            assert_eq!(h.take_unauth_at(t0), Unauth::Dropped);
        }
        assert_eq!(lock(&h.unauth).dropped, 100);
        // The authenticated budget is untouched.
        assert!(h.take_rate_at(t0));
        assert!(h.take_rate_at(t0));
        // A new window: counted again, and the drop count starts over.
        let t1 = t0 + Duration::from_secs(60);
        assert_eq!(h.take_unauth_at(t1), Unauth::Counted);
        assert_eq!(lock(&h.unauth).dropped, 0);
        assert_eq!(lock(&h.unauth).count, 1);
    }

    const TOPIC: &str = "/subscriptions/0a1b2c3d-4e5f-6789-abcd-ef0123456789/resourceGroups/rg-keys_1(prod).a/providers/Microsoft.KeyVault/vaults/kv-test";

    #[test]
    fn the_topic_must_be_the_events_key_vault() {
        assert!(checked_topic(TOPIC, "kv-test"));
        // Resource IDs aren't case-sensitive.
        assert!(checked_topic(&TOPIC.to_ascii_uppercase(), "kv-test"));
        assert!(checked_topic(&TOPIC.to_ascii_lowercase(), "KV-TEST"));
        let sub = "/subscriptions/0a1b2c3d-4e5f-6789-abcd-ef0123456789";
        for bad in [
            // A custom topic's own ID.
            format!("{sub}/resourceGroups/rg/providers/Microsoft.EventGrid/topics/kv-test"),
            // Another vault.
            format!("{sub}/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv-other"),
            // The system topic's ID.
            format!("{sub}/resourceGroups/rg/providers/Microsoft.EventGrid/systemTopics/kv-test"),
            format!("{TOPIC}/secrets/x"),
            format!("{TOPIC}/"),
            format!("/{TOPIC}"),
            TOPIC.trim_start_matches('/').to_owned(),
            TOPIC.replace("/resourceGroups/", "/resourceGroups//"),
            TOPIC.replace("0a1b2c3d-4e5f-6789-abcd-ef0123456789", "x"),
            TOPIC.replace(
                "0a1b2c3d-4e5f-6789-abcd-ef0123456789",
                "0a1b2c3d4e5f6789abcdef0123456789",
            ),
            TOPIC.replace(
                "0a1b2c3d-4e5f-6789-abcd-ef0123456789",
                "0a1b2c3d-4e5f-6789-abcd-ef012345678g",
            ),
            TOPIC.replace("rg-keys_1(prod).a", "rg."),
            TOPIC.replace("rg-keys_1(prod).a", "rg/x"),
            TOPIC.replace("rg-keys_1(prod).a", "rg x"),
            TOPIC.replace("rg-keys_1(prod).a", &"r".repeat(91)),
            TOPIC.replace("Microsoft.KeyVault", "Microsoft.KeyVaultX"),
            TOPIC.replace("/vaults/", "/managedHSMs/"),
            String::new(),
            sub.to_owned(),
        ] {
            assert!(!checked_topic(&bad, "kv-test"), "{bad}");
        }
    }

    #[test]
    fn an_event_from_another_topic_refuses_the_delivery() {
        let good = ev(
            "Microsoft.KeyVault.SecretNearExpiry",
            "Secret",
            "db-password",
        );
        assert!(parse(&body(json!([good.clone()]))).is_ok());
        let mut bad = Vec::new();
        let edit = |f: &dyn Fn(&mut Value)| {
            let mut e = good.clone();
            f(&mut e);
            e
        };
        bad.push(edit(&|e| {
            e["topic"] = json!("/subscriptions/0a1b2c3d-4e5f-6789-abcd-ef0123456789/resourceGroups/rg/providers/Microsoft.EventGrid/topics/fake")
        }));
        bad.push(edit(&|e| e["data"]["VaultName"] = json!("kv-other")));
        bad.push(edit(&|e| {
            e.as_object_mut().unwrap().remove("topic");
        }));
        bad.push(edit(&|e| e["topic"] = json!(5)));
        for b in bad {
            assert_eq!(
                parse(&body(json!([good.clone(), b.clone()]))),
                Err(BadDelivery::BadTopic),
                "{b}"
            );
        }
    }

    #[test]
    fn the_subscription_must_be_listed_when_a_list_is_set() {
        let good = ev(
            "Microsoft.KeyVault.SecretNearExpiry",
            "Secret",
            "db-password",
        );
        let listed = vec!["0a1b2c3d-4e5f-6789-abcd-ef0123456789".to_owned()];
        let other = vec!["11111111-2222-3333-4444-555555555555".to_owned()];
        let one = body(json!([good.clone()]));
        assert!(parse_delivery(&one, Some(&listed), NOW).is_ok());
        assert!(parse_delivery(&one, None, NOW).is_ok());
        assert_eq!(
            parse_delivery(&one, Some(&other), NOW),
            Err(BadDelivery::SubscriptionNotAllowed)
        );
        // An upper-case GUID in the topic still matches.
        let mut upper = good.clone();
        upper["topic"] = json!(upper["topic"].as_str().unwrap().to_ascii_uppercase());
        assert!(parse_delivery(&body(json!([upper])), Some(&listed), NOW).is_ok());
        // One event from an unlisted subscription refuses the lot.
        let mut stray = good.clone();
        stray["topic"] = json!(good["topic"].as_str().unwrap().replace(
            "0a1b2c3d-4e5f-6789-abcd-ef0123456789",
            "11111111-2222-3333-4444-555555555555"
        ));
        assert_eq!(
            parse_delivery(&body(json!([good.clone(), stray])), Some(&listed), NOW),
            Err(BadDelivery::SubscriptionNotAllowed)
        );
        // A topic that isn't a Key Vault ID is bad_topic, listed or not.
        let mut custom = good.clone();
        custom["topic"] = json!(
            "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg/providers/Microsoft.EventGrid/topics/kv-test"
        );
        assert_eq!(
            parse_delivery(&body(json!([custom])), Some(&listed), NOW),
            Err(BadDelivery::BadTopic)
        );
    }

    #[test]
    fn stale_and_future_event_times_are_refused() {
        let base = ev(
            "Microsoft.KeyVault.SecretNearExpiry",
            "Secret",
            "db-password",
        );
        let at = |ts: i64| {
            let mut e = base.clone();
            e["eventTime"] = json!(crate::dates::rfc3339(ts));
            body(json!([e]))
        };
        // Exact boundaries accepted.
        assert!(parse(&at(NOW - MAX_EVENT_AGE_SECS)).is_ok());
        assert!(parse(&at(NOW + MAX_EVENT_FUTURE_SECS)).is_ok());
        // One second past either boundary refused.
        assert_eq!(
            parse(&at(NOW - MAX_EVENT_AGE_SECS - 1)),
            Err(BadDelivery::StaleEvent)
        );
        assert_eq!(
            parse(&at(NOW + MAX_EVENT_FUTURE_SECS + 1)),
            Err(BadDelivery::StaleEvent)
        );
        // Timezone offset is resolved before checking freshness.
        let mut offset = base.clone();
        offset["eventTime"] = json!("2026-11-17T10:00:00+10:00");
        assert!(parse(&body(json!([offset]))).is_ok());
        // Missing or unparseable eventTime is BadEvent.
        let mut missing = base.clone();
        missing.as_object_mut().unwrap().remove("eventTime");
        assert_eq!(parse(&body(json!([missing]))), Err(BadDelivery::BadEvent));
        let mut malformed = base;
        malformed["eventTime"] = json!("2026-11-17T00:00:00");
        assert_eq!(parse(&body(json!([malformed]))), Err(BadDelivery::BadEvent));
    }

    #[test]
    fn the_notice_has_only_checked_parts() {
        let e = event("db-password");
        let n = notice(
            &e,
            1_797_465_600 - 3 * 86_400,
            "https://keyring.example.com",
        );
        let link = e.item.link("https://keyring.example.com");
        let r = n
            .render(&EmailContext {
                marking: None,
                kind: NotifyType::Expiry,
                item: Some(&e.item),
                link: Some(&link),
                last_of: None,
            })
            .unwrap();
        for b in [&r.text, &r.html] {
            assert!(
                b.contains("db-password in kv-test expires on 17 Dec 2026 (in 3 days)."),
                "{b}"
            );
            assert!(b.contains("https://keyring.example.com/expiry"), "{b}");
            assert!(b.contains(&link));
            assert!(b.contains(V));
        }
        let n = notice(&e, 1_797_465_600 + 2 * 86_400, "https://k");
        assert!(
            n.lines[0].contains("expired on 17 Dec 2026 (2 days ago)"),
            "{}",
            n.lines[0]
        );
    }

    #[test]
    fn a_near_expiry_event_after_the_expiry_time_says_expired() {
        // #292: the NearExpiry event arrived after EXP had passed.
        let e = event("e2e-expiring");
        assert_eq!(e.event_type, ExpiryEventType::SecretNearExpiry);
        let n = notice(&e, e.expires + 9 * 60, "https://k");
        assert_eq!(n.heading, "A secret has expired");
        assert!(n.lines[0].contains("expired on"), "{}", n.lines[0]);
        let r = n
            .render(&EmailContext {
                marking: None,
                kind: NotifyType::Expiry,
                item: Some(&e.item),
                link: None,
                last_of: None,
            })
            .unwrap();
        for b in [&r.text, &r.html] {
            assert!(b.contains("A secret has expired"), "{b}");
            assert!(!b.contains("expires soon"), "{b}");
        }
        // Before EXP it still says soon.
        let n = notice(&e, e.expires - 86_400, "https://k");
        assert_eq!(n.heading, "A secret expires soon");
        // The tense follows EXP alone, for both event types.
        for t in ExpiryEventType::ALL {
            assert!(t.heading(false).ends_with("expires soon"), "{t:?}");
            assert!(t.heading(true).ends_with("has expired"), "{t:?}");
        }
        let expired = ExpiryEvent {
            event_type: ExpiryEventType::SecretExpired,
            ..e.clone()
        };
        let n = notice(&expired, expired.expires - 1, "https://k");
        assert_eq!(n.heading, "A secret expires soon");
        assert!(n.lines[0].contains("expires on"), "{}", n.lines[0]);
        let n = notice(&expired, expired.expires, "https://k");
        assert_eq!(n.heading, "A secret has expired");
    }
}
