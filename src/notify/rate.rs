//! The rate limit: at most N emails an hour to one recipient for one
//! notification type, so an alert storm or a misused tag can't mail-bomb
//! anyone.
//!
//! In memory, so a restart resets it. The map is bounded: when it is full,
//! entries whose window has passed are cleared first, and if it is still
//! full a new recipient is refused (counted as limited) rather than an old
//! one forgotten, so filling the map can't reset someone's limit.

use std::borrow::Borrow;
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::{Address, NotifyType};

/// Default emails an hour to one recipient for one type.
pub const DEFAULT_PER_HOUR: u32 = 20;

/// Most recipient and type pairs tracked at once.
pub const DEFAULT_MAX_ENTRIES: usize = 10_000;

/// Bounded fixed-window TTL map with amortized O(1) expiration via a FIFO queue.
///
/// Since every entry shares the same window duration `W`, timestamps enter
/// `order` in non-decreasing order: once the front is unexpired, no remaining
/// entry can be expired, avoiding O(M) full-map scans under load.
#[derive(Debug)]
pub(crate) struct BoundedWindowMap<K, V> {
    map: HashMap<K, (Instant, V)>,
    order: VecDeque<(Instant, K)>,
    max_entries: usize,
}

impl<K: Eq + Hash + Clone, V> BoundedWindowMap<K, V> {
    pub(crate) fn new(max_entries: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(1),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    pub(crate) fn is_full(&self) -> bool {
        self.map.len() >= self.max_entries
    }

    pub(crate) fn get<Q: ?Sized + Eq + Hash>(&self, key: &Q) -> Option<&(Instant, V)>
    where
        K: Borrow<Q>,
    {
        self.map.get(key)
    }

    pub(crate) fn get_mut<Q: ?Sized + Eq + Hash>(&mut self, key: &Q) -> Option<&mut (Instant, V)>
    where
        K: Borrow<Q>,
    {
        self.map.get_mut(key)
    }

    /// Evict all expired entries from the front of the FIFO queue. O(1) when
    /// nothing is expired; O(1) amortized across insertions.
    pub(crate) fn expire(
        &mut self,
        now: Instant,
        window: Duration,
        mut on_remove: impl FnMut(&K, V),
    ) {
        while let Some((ts, _)) = self.order.front() {
            if now.saturating_duration_since(*ts) < window {
                break;
            }
            let (ts, key) = self.order.pop_front().unwrap();
            if self.map.get(&key).is_some_and(|(cur, _)| *cur == ts)
                && let Some((_, val)) = self.map.remove(&key)
            {
                on_remove(&key, val);
            }
        }
    }

    /// Insert or replace `key` with timestamp `now`.
    pub(crate) fn insert(&mut self, key: K, now: Instant, val: V) {
        self.order.push_back((now, key.clone()));
        self.map.insert(key, (now, val));
        let limit = self.max_entries.saturating_mul(4).max(64);
        if self.order.len() > limit {
            let map = &self.map;
            self.order
                .retain(|(ts, k)| map.get(k).is_some_and(|(cur, _)| cur == ts));
        }
    }

    pub(crate) fn remove<Q: ?Sized + Eq + Hash>(&mut self, key: &Q) -> Option<(Instant, V)>
    where
        K: Borrow<Q>,
    {
        self.map.remove(key)
    }
}

impl<K: Eq + Hash + Clone> BoundedWindowMap<K, u32> {
    /// Take one unit from a fixed-window limit for `key`. Returns `false` if
    /// `limit == 0`, the key is already at `limit` within `window`, or the map
    /// is full after evicting expired entries.
    pub(crate) fn take(&mut self, key: K, now: Instant, window: Duration, limit: u32) -> bool {
        if limit == 0 {
            return false;
        }
        self.expire(now, window, |_, _| {});
        if let Some(entry) = self.get_mut(&key) {
            if entry.1 >= limit {
                return false;
            }
            entry.1 += 1;
            return true;
        }
        if self.is_full() {
            return false;
        }
        self.insert(key, now, 1);
        true
    }
}

/// Whether a mailbox can have another email of a type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Allowed {
    Yes,
    /// Yes, and no more after it within the window.
    Last,
    /// `first`: the first one refused within the window.
    No {
        first: bool,
    },
}

impl Allowed {
    pub fn sent(self) -> bool {
        !matches!(self, Self::No { .. })
    }
}

/// A fixed one-hour window per recipient and type.
///
/// Priority notices ([`NotifyType::is_priority`]) keep their own bounded map
/// so a flood of routine recipients cannot fill the map and block critical
/// `Health`, `Destructive` or `RoleUse` alerts.
pub struct RateLimit {
    per_window: u32,
    window: Duration,
    /// Keyed by [`Address::mailbox_key`], so a change of case or a `+tag`
    /// doesn't get a mailbox a second limit or a second place in the map.
    priority: Mutex<BoundedWindowMap<(NotifyType, String), u32>>,
    normal: Mutex<BoundedWindowMap<(NotifyType, String), u32>>,
}

impl std::fmt::Debug for RateLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimit")
            .field("per_window", &self.per_window)
            .field("window", &self.window)
            .finish_non_exhaustive()
    }
}

impl RateLimit {
    pub fn new(per_window: u32, window: Duration, max_entries: usize) -> Self {
        Self {
            per_window,
            window,
            priority: Mutex::new(BoundedWindowMap::new(max_entries)),
            normal: Mutex::new(BoundedWindowMap::new(max_entries)),
        }
    }

    fn bucket(&self, kind: NotifyType) -> &Mutex<BoundedWindowMap<(NotifyType, String), u32>> {
        if kind.is_priority() {
            &self.priority
        } else {
            &self.normal
        }
    }

    /// Most emails of one type to one mailbox in a window.
    pub fn most(&self) -> u32 {
        self.per_window
    }

    /// Take one send for `to` and `kind`, if there is one left.
    pub fn allow(&self, kind: NotifyType, to: &Address) -> Allowed {
        self.allow_at(kind, to, Instant::now())
    }

    fn allow_at(&self, kind: NotifyType, to: &Address, now: Instant) -> Allowed {
        let key = (kind, to.mailbox_key());
        let mut seen = crate::lock(self.bucket(kind));
        let taken = seen.take(key.clone(), now, self.window, self.per_window);
        match (taken, seen.get_mut(&key)) {
            (true, Some((_, n))) if *n == self.per_window => Allowed::Last,
            (true, _) => Allowed::Yes,
            // One past the limit means that the first refusal was told of.
            (false, Some((_, n))) if *n == self.per_window => {
                *n += 1;
                Allowed::No { first: true }
            }
            (false, _) => Allowed::No { first: false },
        }
    }

    /// Return a send taken by [`allow`](Self::allow) for an email that was
    /// then not queued, so it doesn't count against `to`. A window that has
    /// since started again is left alone.
    pub fn give_back(&self, kind: NotifyType, to: &Address) {
        let mut seen = crate::lock(self.bucket(kind));
        if let Some(entry) = seen.get_mut(&(kind, to.mailbox_key()))
            && Instant::now().saturating_duration_since(entry.0) < self.window
        {
            // One past the limit is still the limit's worth of sends.
            entry.1 = entry.1.min(self.per_window).saturating_sub(1);
        }
    }

    /// Pairs tracked now across both priority and routine maps.
    pub fn tracked(&self) -> usize {
        let p = crate::lock(&self.priority).len();
        p + crate::lock(&self.normal).len()
    }

    #[cfg(test)]
    fn tracked_for(&self, kind: NotifyType) -> usize {
        crate::lock(self.bucket(kind)).len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Against the plain rule: so many in an hour from the first, for each
    /// mailbox and type, and nobody new once that priority tier's map is full.
    /// An address in other capitals or with a `+tag` is the same mailbox.
    #[test]
    fn prop_matches_the_rule_written_plainly() {
        let window = Duration::from_secs(60);
        let (per_window, most) = (3, 4);
        let mut decided: HashMap<&str, usize> = HashMap::new();
        for seed in 0..40 {
            let r = &mut crate::test_rng::Rng(seed);
            let limit = RateLimit::new(per_window, window, most);
            let mut model: HashMap<(NotifyType, usize), (Instant, u32)> = HashMap::new();
            let mut now = Instant::now();
            for _ in 0..300 {
                now += Duration::from_secs(if r.next(40) == 0 {
                    60
                } else {
                    r.next(4) as u64
                });
                let who = r.next(6);
                let to = [
                    format!("user{who}@example.com"),
                    format!("User{who}@EXAMPLE.com"),
                    format!("user{who}+x{}@example.com", r.next(9)),
                ];
                let to = Address::parse(&to[r.next(3)]).unwrap();
                let kind = [NotifyType::Expiry, NotifyType::Health][r.next(2)];
                model.retain(|_, (first, _)| now.duration_since(*first) < window);
                let full = model
                    .keys()
                    .filter(|(k, _)| k.is_priority() == kind.is_priority())
                    .count()
                    >= most;
                let why = match model.get_mut(&(kind, who)) {
                    Some((_, n)) if *n >= per_window => "over",
                    Some((_, n)) => {
                        *n += 1;
                        "another"
                    }
                    None if full => "full",
                    None => {
                        model.insert((kind, who), (now, 1));
                        "first"
                    }
                };
                *decided.entry(why).or_default() += 1;
                let sent = matches!(why, "first" | "another");
                assert_eq!(
                    limit.allow_at(kind, &to, now).sent(),
                    sent,
                    "seed {seed}: {why}"
                );
                let tier_len = model
                    .keys()
                    .filter(|(k, _)| k.is_priority() == kind.is_priority())
                    .count();
                assert_eq!(limit.tracked_for(kind), tier_len, "seed {seed}");
            }
        }
        for why in ["over", "another", "full", "first"] {
            assert!(decided.get(why) > Some(&50), "{why}: {decided:?}");
        }
    }

    fn a(s: &str) -> Address {
        Address::parse(s).unwrap()
    }

    #[test]
    fn limits_each_recipient_and_type_and_resets_after_the_window() {
        let r = RateLimit::new(2, Duration::from_secs(3600), 100);
        let t0 = Instant::now();
        let alex = a("alex@example.com");
        assert!(r.allow_at(NotifyType::Expiry, &alex, t0).sent());
        assert!(r.allow_at(NotifyType::Expiry, &alex, t0).sent());
        assert!(!r.allow_at(NotifyType::Expiry, &alex, t0).sent());
        // Another type and another person have their own count.
        assert!(r.allow_at(NotifyType::Health, &alex, t0).sent());
        assert!(
            r.allow_at(NotifyType::Expiry, &a("sam@example.com"), t0)
                .sent()
        );
        let later = t0 + Duration::from_secs(3600);
        assert!(r.allow_at(NotifyType::Expiry, &alex, later).sent());
    }

    #[test]
    fn case_and_plus_tags_share_one_limit_and_one_entry() {
        let r = RateLimit::new(2, Duration::from_secs(3600), 100);
        let t0 = Instant::now();
        assert!(
            r.allow_at(NotifyType::Expiry, &a("alex@example.com"), t0)
                .sent()
        );
        assert!(
            r.allow_at(NotifyType::Expiry, &a("Alex@Example.com"), t0)
                .sent()
        );
        for same in [
            "ALEX@example.com",
            "alex+1@example.com",
            "Alex+x+y@example.com",
        ] {
            assert!(
                !r.allow_at(NotifyType::Expiry, &a(same), t0).sent(),
                "{same}"
            );
        }
        assert_eq!(r.tracked(), 1);
        // A different mailbox is still its own.
        assert!(
            r.allow_at(NotifyType::Expiry, &a("alexa@example.com"), t0)
                .sent()
        );
    }

    #[test]
    fn a_send_given_back_can_be_taken_again() {
        let r = RateLimit::new(1, Duration::from_secs(3600), 100);
        let alex = a("alex@example.com");
        assert!(r.allow(NotifyType::Expiry, &alex).sent());
        assert!(!r.allow(NotifyType::Expiry, &alex).sent());
        r.give_back(NotifyType::Expiry, &a("Alex+x@example.com"));
        assert!(r.allow(NotifyType::Expiry, &alex).sent());
        // Nothing to give back for a pair never taken, and never below zero.
        r.give_back(NotifyType::Health, &alex);
        r.give_back(NotifyType::Health, &alex);
        assert!(r.allow(NotifyType::Health, &alex).sent());
        assert!(!r.allow(NotifyType::Health, &alex).sent());
    }

    #[test]
    fn the_map_is_bounded_and_full_refuses_new_pairs() {
        let r = RateLimit::new(5, Duration::from_secs(3600), 3);
        let t0 = Instant::now();
        for n in 0..3 {
            assert!(
                r.allow_at(NotifyType::Expiry, &a(&format!("u{n}@example.com")), t0)
                    .sent()
            );
        }
        assert!(
            !r.allow_at(NotifyType::Expiry, &a("new@example.com"), t0)
                .sent()
        );
        assert_eq!(r.tracked(), 3);
        // A known pair still works.
        assert!(
            r.allow_at(NotifyType::Expiry, &a("u0@example.com"), t0)
                .sent()
        );
        // Once the old windows pass, room is made.
        let later = t0 + Duration::from_secs(3601);
        assert!(
            r.allow_at(NotifyType::Expiry, &a("new@example.com"), later)
                .sent()
        );
        assert_eq!(r.tracked(), 1);
    }

    /// Flooding the rate-limit map with routine notifications must not block
    /// new recipients for security-critical alerts (Health, Destructive, RoleUse).
    #[test]
    fn normal_flood_cannot_exhaust_priority_rate_limit_map() {
        let r = RateLimit::new(5, Duration::from_secs(3600), 3);
        let t0 = Instant::now();
        for n in 0..3 {
            assert!(
                r.allow_at(
                    NotifyType::WatchedReads,
                    &a(&format!("flood{n}@example.com")),
                    t0,
                )
                .sent()
            );
        }
        // Routine map is now full: another routine recipient is refused.
        assert!(
            !r.allow_at(NotifyType::AccessRequests, &a("extra@example.com"), t0)
                .sent()
        );
        // Priority alerts still get through for brand-new recipients.
        assert!(
            r.allow_at(NotifyType::Health, &a("admin@example.com"), t0)
                .sent()
        );
        assert!(
            r.allow_at(NotifyType::Destructive, &a("owner@example.com"), t0)
                .sent()
        );
        assert!(
            r.allow_at(NotifyType::RoleUse, &a("secops@example.com"), t0)
                .sent()
        );
    }
}
