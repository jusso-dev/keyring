//! Property-based regression suite turning every historical bug class fixed
//! across Keyring's git history — plus every counterexample discovered during
//! formal invariant auditing — into randomized, shrinkable property tests.
//!
//! Zero external crates (honours `deny.toml` and `cargo test --locked`).
//! Override iteration count or seed via `PROPTEST_CASES` / `PROPTEST_SEED`.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant, SystemTime};

use axum::http::{HeaderMap, HeaderValue, header::COOKIE};

use keyring::auth::cookies;
use keyring::auth::crypto::Sealer;
use keyring::auth::return_to;
use keyring::auth::session::{MAX_SESSIONS_PER_USER, SessionStore, User, UserId, UserTokens};
use keyring::auth::step_up::StepUpPolicy;
use keyring::azure::audit::Outcome as VaultAuditOutcome;
use keyring::azure::authz::{action_matches, applies_at};
use keyring::azure::paging::{id_part, same_vault};
use keyring::azure::share::{marker, read_marker};
use keyring::config::{
    checked_acs_endpoint, checked_audience, checked_ingestion_endpoint, checked_subscriptions,
};
use keyring::dates;
use keyring::defender::{Defender, RawAlert};
use keyring::executive::clean_brand_text;
use keyring::notify::access::{MAX_PER_PERSON, RequestLimit, Taken};
use keyring::notify::rate::RateLimit;
use keyring::notify::{Address, NotifyType};
use keyring::password_policy::PasswordPolicy;
use keyring::reason::{TicketPattern, clean_reason};
use keyring::reveal_limit::{self, Limit};
use keyring::secret::Secret;
use keyring::x509;

// ---------------------------------------------------------------------------
// Deterministic zero-dep property testing harness (SplitMix64 + shrinking)
// ---------------------------------------------------------------------------

pub(crate) struct Rng(u64);

impl Rng {
    pub(crate) fn from_env(default_seed: u64) -> Self {
        let seed = std::env::var("PROPTEST_SEED")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(default_seed);
        Self(seed)
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub(crate) fn usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    pub(crate) fn i64(&mut self) -> i64 {
        self.next_u64() as i64
    }

    pub(crate) fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.usize(items.len())]
    }

    pub(crate) fn utf8_string(&mut self, max_chars: usize) -> String {
        const INTERESTING: &[char] = &[
            'a', 'Z', '0', '9', '-', '_', '.', '/', '\\', '?', '#', '&', '=', '+', '@', ':', ';',
            ' ', '\t', '\r', '\n', '\0', '\x1f', '\x7f', '\u{00a0}', 'é', 'ü', 'İ', '日', '🔑',
            '\u{200b}', '\u{202e}', '\u{feff}', '"', '\'', '|', '*', '%',
        ];
        let len = self.usize(max_chars + 1);
        let mut s = String::with_capacity(len * 2);
        for _ in 0..len {
            if self.usize(4) == 0 {
                let code = match self.usize(4) {
                    0 => self.usize(128) as u32,
                    1 => 0x80 + self.usize(0x700) as u32,
                    2 => 0x2000 + self.usize(0x1000) as u32,
                    _ => 0x1F300 + self.usize(0x400) as u32,
                };
                if let Some(c) = char::from_u32(code) {
                    s.push(c);
                }
            } else {
                s.push(*self.pick(INTERESTING));
            }
        }
        s
    }

    pub(crate) fn ascii_alnum(&mut self, min: usize, max: usize) -> String {
        const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let len = min + self.usize(max - min + 1);
        (0..len).map(|_| *self.pick(CHARS) as char).collect()
    }

    pub(crate) fn guid(&mut self) -> String {
        format!(
            "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
            self.next_u64() as u32,
            self.next_u64() as u16,
            self.next_u64() as u16,
            self.next_u64() as u16,
            self.next_u64() & 0xffff_ffff_ffff
        )
    }
}

pub(crate) fn cases() -> usize {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(250)
}

/// Shrink a failing string to a minimal counterexample.
fn shrink_string(mut s: String, fails: impl Fn(&str) -> bool) -> String {
    loop {
        let mut shrunk = false;
        let indices: Vec<usize> = s.char_indices().map(|(i, _)| i).collect();
        for &idx in &indices {
            let mut cand = s.clone();
            cand.remove(idx);
            if fails(&cand) {
                s = cand;
                shrunk = true;
                break;
            }
        }
        if !shrunk {
            return s;
        }
    }
}

fn prop_string(name: &str, seed: u64, max_chars: usize, check: impl Fn(&str) -> bool) {
    let mut rng = Rng::from_env(seed);
    for case in 0..cases() {
        let input = rng.utf8_string(max_chars);
        if !check(&input) {
            let minimal = shrink_string(input.clone(), |s| !check(s));
            panic!(
                "property `{name}` failed on case {case} (seed {seed}): minimal counterexample = {minimal:?} (original = {input:?})"
            );
        }
    }
}

fn make_user(oid: String) -> User {
    User {
        name: "Test User".into(),
        username: Some("user@example.com".into()),
        subject: UserId {
            sub: format!("sub-{oid}"),
            oid: Some(oid),
            tid: Some("11111111-1111-1111-1111-111111111111".into()),
        },
    }
}

fn make_tokens() -> UserTokens {
    UserTokens {
        access_token: Secret::new("tok"),
        expires_at: SystemTime::now() + Duration::from_secs(3600),
        refresh_token: None,
    }
}

// ---------------------------------------------------------------------------
// Property 1: return_to::sanitise (commits dff0218 #63, 10e5489 #66, CEX #2)
// ---------------------------------------------------------------------------
#[test]
fn prop_return_to_is_always_local_and_valid_http_header() {
    prop_string("return_to_safe", 0x1001, 128, |raw| {
        let out = return_to::sanitise(Some(raw));
        let valid_header = HeaderValue::try_from(out.as_str()).is_ok();
        out.starts_with('/')
            && !out.starts_with("//")
            && !out.contains('\\')
            && !out.starts_with("/auth/")
            && valid_header
    });
    // Explicitly test the non-ASCII CEX #2 regression
    assert_eq!(return_to::sanitise(Some("/café")), "/");
    assert_eq!(return_to::sanitise(Some("/path\u{00a0}x")), "/");
}

// ---------------------------------------------------------------------------
// Property 2: share::read_marker (commit 2a8a5b4 #289, CEX #1)
// ---------------------------------------------------------------------------
#[test]
fn prop_share_marker_never_panics_and_round_trips() {
    // Arbitrary UTF-8 never panics (including 10-byte multi-byte UTF-8 dates)
    prop_string("share_read_marker_total", 0x1002, 120, |raw| {
        let _ = read_marker(raw);
        true
    });
    assert_eq!(
        read_marker("Shared by Keyring by aaaaaaaa-0000-0000-0000-000000000001 until ééééé"),
        None
    );

    let mut rng = Rng::from_env(0x1003);
    for _ in 0..cases() {
        let oid = rng.guid();
        // Valid days from 1970-01-01 to 9999-12-31
        let day = (rng.usize(2_932_897) as i64) * 86_400;
        let text = marker(&oid, day);
        let parsed = read_marker(&text);
        assert_eq!(parsed, Some((oid.to_ascii_lowercase(), day)));
    }
}

// ---------------------------------------------------------------------------
// Property 3: paging::same_vault & id_part (commits 33057fb #67, a4e8c38 #70, 0e5d00d #183, CEX #3)
// ---------------------------------------------------------------------------
#[test]
fn prop_same_vault_agrees_with_whatwg_url_and_blocks_traversal() {
    let base = "https://kv-prod.vault.azure.net";
    let base_with_path = "http://127.0.0.1:5000/kv-test";
    let mut rng = Rng::from_env(0x1004);

    // Explicit CEX #3 regressions
    assert!(!same_vault(
        base_with_path,
        "http://127.0.0.1:5000/kv-test/..\\kv-other/secrets"
    ));
    assert!(!same_vault(
        base_with_path,
        "http://127.0.0.1:5000/kv-test/.\t./kv-other/secrets"
    ));

    for _ in 0..cases() {
        let tail = rng.utf8_string(40);
        let candidate = format!("{base_with_path}/{tail}");
        if same_vault(base_with_path, &candidate) {
            let u_base = url::Url::parse(base_with_path).unwrap();
            let u_link = url::Url::parse(&candidate).unwrap();
            assert_eq!(u_base.origin(), u_link.origin());
            assert!(
                u_link.path().starts_with("/kv-test/"),
                "same_vault bypassed for {candidate:?} -> resolved path {}",
                u_link.path()
            );
        }
        // Valid :443 / case variations always accepted
        let seg = rng.ascii_alnum(1, 20);
        let valid = format!("HTTPS://KV-PROD.VAULT.AZURE.NET:443/secrets/{seg}?api-version=7.4");
        assert!(same_vault(base, &valid));

        // id_part extracts exact name & version
        let ver = rng.ascii_alnum(8, 32);
        let id = format!("{base}/secrets/{seg}/{ver}");
        assert_eq!(id_part(&id, "secrets", 0), seg);
        assert_eq!(id_part(&id, "secrets", 1), ver);
    }

    // id_part never panics on arbitrary UTF-8
    prop_string("id_part_total", 0x1005, 100, |raw| {
        let _ = id_part(raw, "secrets", 0);
        let _ = id_part(raw, "secrets", 1);
        true
    });
}

// ---------------------------------------------------------------------------
// Property 4: authz::action_matches & applies_at (commit 10e5489 #66, CEX #7)
// ---------------------------------------------------------------------------
fn reference_glob(pattern: &[u8], text: &[u8]) -> bool {
    let n = text.len();
    let mut dp = vec![false; n + 1];
    dp[0] = true;
    for &p in pattern {
        if p == b'*' {
            for j in 1..=n {
                dp[j] = dp[j] || dp[j - 1];
            }
        } else {
            let mut next = vec![false; n + 1];
            for j in 1..=n {
                if dp[j - 1] && p.eq_ignore_ascii_case(&text[j - 1]) {
                    next[j] = true;
                }
            }
            dp = next;
        }
    }
    dp[n]
}

#[test]
fn prop_authz_action_matches_equals_nfa_and_applies_at_rejects_empty() {
    let mut rng = Rng::from_env(0x1006);
    const ALPH: &[u8] = b"abAB/*";
    for _ in 0..cases() * 4 {
        let plen = rng.usize(10);
        let alen = rng.usize(10);
        let pat: String = (0..plen).map(|_| *rng.pick(ALPH) as char).collect();
        let act: String = (0..alen).map(|_| *rng.pick(&ALPH[..5]) as char).collect();
        let got = action_matches(&pat, &act);
        let want = reference_glob(pat.trim().as_bytes(), act.trim().as_bytes());
        assert_eq!(got, want, "mismatch for pattern={pat:?}, action={act:?}");
    }

    // CEX #7: empty assigned scope must NEVER match any vault
    for _ in 0..cases() {
        let sub = rng.guid();
        let target = format!(
            "/subscriptions/{sub}/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv"
        );
        assert!(!applies_at("", &target));
        assert!(applies_at("/", &target));
        assert!(applies_at(&target, &target));
        assert!(applies_at(&format!("/subscriptions/{sub}"), &target));
        assert!(!applies_at(&format!("/subscriptions/{sub}x"), &target));
    }
}

// ---------------------------------------------------------------------------
// Property 5: dates round-trip, strict ISO parsing, overflow safety (55e246c #296, CEX #11, #12)
// ---------------------------------------------------------------------------
#[test]
fn prop_dates_bijection_strict_parse_and_no_overflow() {
    let mut rng = Rng::from_env(0x1007);
    for _ in 0..cases() * 2 {
        // Bijection for all days in [1970-01-01 .. 9999-12-31]
        let day = rng.usize(2_932_897) as i64;
        let ts = day * 86_400;
        let iso = dates::iso_date(ts);
        assert_eq!(
            dates::parse_iso_date(&iso),
            Some(ts),
            "round-trip failed for {iso}"
        );

        // relative_days never panics for arbitrary i64 pairs
        let a = rng.i64();
        let b = rng.i64();
        let rel = dates::relative_days(a, b);
        assert!(!rel.is_empty());
    }
    // Extreme overflow boundaries (CEX #12)
    let _ = dates::relative_days(i64::MAX, i64::MIN);
    let _ = dates::relative_days(i64::MIN, i64::MAX);
    let _ = dates::relative_days(i64::MAX, -1);

    // Malformed ISO dates rejected (CEX #11)
    for bad in [
        "+2026-+1-+1",
        "+2026-01-01",
        "2026-1-1",
        "2026-01-1",
        " 2026-1-1 ",
        "2026-02-29",
    ] {
        assert_eq!(dates::parse_iso_date(bad), None, "should reject {bad:?}");
    }
    assert_eq!(dates::log_time("+2026-01-1T05:22:09Z").iso, None);
    assert_eq!(dates::log_time(" 2026-1-1 T05:22:09Z").iso, None);

    // Arbitrary UTF-8 log_time: if iso is Some, it must be valid RFC 3339 UTC
    prop_string("log_time_strict", 0x1008, 40, |raw| {
        let lt = dates::log_time(raw);
        match lt.iso {
            None => lt.short == raw,
            Some(iso) => iso.ends_with('Z') && iso.is_ascii() && !iso.contains(' '),
        }
    });
}

// ---------------------------------------------------------------------------
// Property 6: Sealer AAD binding & freshness (commit 71da24a #181, 0e5d00d #183)
// ---------------------------------------------------------------------------
#[test]
fn prop_sealer_round_trip_aad_binding_and_tamper_rejection() {
    let secret = Secret::new("0123456789abcdef0123456789abcdef0123456789abcdef");
    let login_sealer = Sealer::new(&secret, "login");
    let flash_sealer = Sealer::new(&secret, "flash");
    let mut rng = Rng::from_env(0x1009);

    for _ in 0..cases() {
        let payload = rng.utf8_string(64);
        let cookie_name = format!("c_{}", rng.ascii_alnum(1, 12));
        let other_name = format!("o_{}", rng.ascii_alnum(1, 12));
        let sealed = login_sealer.seal(&cookie_name, payload.as_bytes());
        // Round-trip works
        assert_eq!(
            login_sealer.open(&cookie_name, &sealed),
            Some(payload.as_bytes().to_vec())
        );
        // Cross-cookie AAD replay rejected
        assert_eq!(login_sealer.open(&other_name, &sealed), None);
        // Cross-sealer domain separation rejected (0e5d00d)
        assert_eq!(flash_sealer.open(&cookie_name, &sealed), None);
        // Single character flip rejected
        let mut bytes = sealed.into_bytes();
        let pos = rng.usize(bytes.len());
        bytes[pos] = if bytes[pos] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(bytes).unwrap();
        assert_eq!(login_sealer.open(&cookie_name, &tampered), None);
    }
}

// ---------------------------------------------------------------------------
// Property 7: SessionStore caps, CSRF vault-binding, select_vault, case-insensitive list cache
// (commits dcd2184 #316, 71da24a #181, CEX #4, CEX #14)
// ---------------------------------------------------------------------------
#[test]
fn prop_session_store_caps_and_invariants() {
    let store = SessionStore::new(&Secret::new("0123456789abcdef0123456789abcdef"));
    let t0 = Instant::now();
    let mut rng = Rng::from_env(0x100a);
    let users: Vec<String> = (0..5)
        .map(|i| format!("00000000-0000-0000-0000-{i:012}"))
        .collect();
    let mut live_by_user: HashMap<String, Vec<String>> = HashMap::new();

    for step in 0..300 {
        let now = t0 + Duration::from_secs(step);
        let u = rng.pick(&users).clone();
        let id = store.create_at(make_user(u.clone()), make_tokens(), now);
        live_by_user.entry(u.clone()).or_default().push(id.clone());

        // Count still-live sessions for this user in the store
        let active_count = live_by_user[&u]
            .iter()
            .filter(|sid| store.get_at(sid, now).is_some())
            .count();
        assert!(
            active_count <= MAX_SESSIONS_PER_USER,
            "user exceeded cap: {active_count} > {MAX_SESSIONS_PER_USER}"
        );

        // CSRF token bound strictly to its vault & select_vault clears vault_id
        let sess = store.get_at(&id, now).unwrap();
        let v1 = format!("kv-{}", rng.ascii_alnum(1, 8));
        let v2 = format!("other-{}", rng.ascii_alnum(1, 8));
        sess.select_vault_with_id(v1.clone(), format!("/subs/s/rg/r/vaults/{v1}"));
        assert!(sess.vault_id_for(&v1).is_some());
        let tok = sess.csrf_for(Some(&v1));
        assert!(sess.csrf_matches_vault(&tok, &v1));
        assert!(!sess.csrf_matches_vault(&tok, &v2));
        // CEX #4: switching vault clears old ARM ID
        sess.select_vault(v2.clone());
        assert_eq!(sess.vault_id_for(&v2), None);
        assert_eq!(sess.vault_id_for(&v1), None);
    }
}

// ---------------------------------------------------------------------------
// Property 8: StepUpPolicy::claims never drops acrs (CEX #5)
// ---------------------------------------------------------------------------
#[test]
fn prop_step_up_claims_always_contains_acrs() {
    let policy = StepUpPolicy {
        auth_context: Some("c1".into()),
        max_age: None,
    };
    let tricky_challenges = [
        None,
        Some(r#"{"id_token":null}"#),
        Some(r#"{"id_token":[]}"#),
        Some(r#"{"id_token":"not-an-object"}"#),
        Some(r#"{"id_token":42}"#),
        Some(r#"{"id_token":{"amr":{"essential":true}}}"#),
        Some("not-even-json"),
    ];
    for ch in tricky_challenges {
        let out = policy.claims(ch).expect("claims must be Some");
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            parsed["id_token"]["acrs"]["value"],
            serde_json::json!("c1"),
            "acrs dropped for challenge {ch:?}: got {out}"
        );
        assert_eq!(
            parsed["id_token"]["acrs"]["essential"],
            serde_json::json!(true)
        );
    }
}

// ---------------------------------------------------------------------------
// Property 9: RateLimit & RequestLimit O(1) FIFO model equivalence
// (commits eec3eb5 #312, 16a1df1 #282)
// ---------------------------------------------------------------------------
#[test]
fn prop_request_limit_matches_reference_model() {
    // RateLimit with per_window == 0 never allows and never fills map. (The
    // rest of RateLimit is checked against a model in src/notify/rate.rs,
    // where a test can set the time.)
    let window = Duration::from_secs(60);
    let zero_rl = RateLimit::new(0, window, 2);
    for i in 0..5 {
        let a = Address::parse(&format!("u{i}@example.com")).unwrap();
        assert!(!zero_rl.allow(NotifyType::Expiry, &a).sent());
    }
    assert_eq!(zero_rl.tracked(), 0);

    // RequestLimit reference model equivalence: the plain rules over a map
    // of when each request was taken. How often each rule decided is
    // counted, so the walk is known to reach all of them.
    let mut rng = Rng::from_env(0x100b);
    let max_entries = MAX_PER_PERSON + 5;
    let lim = RequestLimit::new(window, max_entries);
    let mut ref_map: HashMap<String, Instant> = HashMap::new();
    let mut now = Instant::now();
    let mut decided: HashMap<&str, usize> = HashMap::new();
    for _ in 0..4_000 {
        // Quiet spells let the window pass; bursts fill it.
        now += Duration::from_secs(if rng.usize(60) == 0 {
            61
        } else {
            rng.usize(4) as u64
        });
        // One busy person, so their own limit is met before the map fills.
        let person = if rng.usize(8) == 0 { "p1" } else { "p0" };
        let key = format!("{person}|v{}|r{}", rng.usize(6), rng.usize(4));
        if rng.usize(8) == 0 {
            lim.release(&key);
            ref_map.remove(&key);
            continue;
        }
        ref_map.retain(|_, t| now.duration_since(*t) < window);
        let theirs = ref_map
            .keys()
            .filter(|k| k.split_once('|').is_some_and(|(p, _)| p == person))
            .count();
        let why = if ref_map.contains_key(&key) {
            "asked already"
        } else if ref_map.len() >= max_entries {
            "full"
        } else if theirs >= MAX_PER_PERSON {
            "their most"
        } else {
            ref_map.insert(key.clone(), now);
            "taken"
        };
        *decided.entry(why).or_default() += 1;
        // The page says which it was, so each has to be told apart.
        let want = match why {
            "taken" => Taken::Yes,
            "asked already" => Taken::Already,
            "full" => Taken::Full,
            _ => Taken::TooMany,
        };
        assert_eq!(lim.take_at(&key, now), want, "{why}: {key}");
    }
    for why in ["asked already", "full", "their most", "taken"] {
        assert!(decided.get(why) > Some(&20), "{why}: {decided:?}");
    }
}

// ---------------------------------------------------------------------------
// Property 10: Audit Outcome::of (commit 0b1a57c #265)
// ---------------------------------------------------------------------------
#[test]
fn prop_audit_outcome_202_never_refused_and_401_403_always_refused() {
    let mut rng = Rng::from_env(0x100c);
    let sigs = [
        "",
        "OK",
        "Accepted",
        "Forbidden",
        "Unauthorized",
        "Conflict",
        "Weird",
    ];
    let types = ["", "Success", "Failure"];
    for _ in 0..cases() {
        let sig = *rng.pick(&sigs);
        let rtype = *rng.pick(&types);
        assert_eq!(
            VaultAuditOutcome::of(Some(202), sig, rtype),
            VaultAuditOutcome::Accepted
        );
        assert_eq!(
            VaultAuditOutcome::of(Some(401), sig, rtype),
            VaultAuditOutcome::Refused
        );
        assert_eq!(
            VaultAuditOutcome::of(Some(403), sig, rtype),
            VaultAuditOutcome::Refused
        );
        let ok2xx = 200 + (rng.usize(100) as u16);
        if ok2xx != 202 {
            assert_eq!(
                VaultAuditOutcome::of(Some(ok2xx), sig, rtype),
                VaultAuditOutcome::Allowed
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Property 11: RevealLimit join-semilattice laws (commit b76c19a #285)
// ---------------------------------------------------------------------------
#[test]
fn prop_reveal_limit_lattice_laws() {
    let mut rng = Rng::from_env(0x100d);
    let all = [Limit::Open, Limit::CopyOnly, Limit::NoReveal];
    for _ in 0..cases() {
        let mut t1 = BTreeMap::new();
        let mut t2 = BTreeMap::new();
        for _ in 0..rng.usize(5) {
            t1.insert(rng.ascii_alnum(1, 10), rng.ascii_alnum(0, 10));
            t2.insert(rng.ascii_alnum(1, 10), rng.ascii_alnum(0, 10));
        }
        let a = *rng.pick(&all);
        let b = *rng.pick(&all);
        let t1 = reveal_limit::with(&t1, a);
        assert_eq!(reveal_limit::of(&t1), a);

        let t_ab = reveal_limit::at_least(&t1, b);
        assert_eq!(reveal_limit::of(&t_ab), a.max(b));

        // Carry never weakens the stricter limit
        let t_dest = reveal_limit::with(&t2, b);
        let carried = reveal_limit::carry(&t_dest, &t1);
        assert_eq!(reveal_limit::of(&carried), a.max(b));
    }
}

// ---------------------------------------------------------------------------
// Property 12: PasswordPolicy never leaks secret & invisible chars don't count (810ccd2 #275)
// ---------------------------------------------------------------------------
#[test]
fn prop_password_policy_never_leaks_and_ignores_invisibles() {
    let policy =
        PasswordPolicy::parse("min=12,upper,lower,digit,symbol,max-repeat=3,common").unwrap();
    let mut rng = Rng::from_env(0x100e);
    for _ in 0..cases() {
        let raw = format!("SecretToken_{}", rng.ascii_alnum(4, 24));
        let s = Secret::new(raw.clone());
        if let Some(msg) = policy.check("Password", &s) {
            assert!(!msg.contains(&raw), "policy message leaked password value");
        }
        // Padding a weak password with zero-width / bidi characters never satisfies min length
        let padded = Secret::new(format!(
            "ab\u{200b}\u{202e}\u{feff}{}",
            "\u{200c}".repeat(30)
        ));
        assert!(policy.check("Password", &padded).is_some());
    }
}

// ---------------------------------------------------------------------------
// Property 13: reason::clean & TicketPattern safety (commit 6f8dd70 #242)
// ---------------------------------------------------------------------------
#[test]
fn prop_reason_clean_shrinks_and_strips_controls() {
    prop_string("reason_clean_safe", 0x100f, 128, |raw| {
        match clean_reason(raw) {
            None => true,
            Some(c) => c.len() <= raw.len() && !c.chars().any(|ch| {
                ch.is_control()
                    || matches!(ch, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{feff}')
            }),
        }
    });
    // Group breakout attempts rejected
    assert!(TicketPattern::new("foo)|(bar").is_err());
    assert!(TicketPattern::new("(?m)^abc$").is_ok());
}

// ---------------------------------------------------------------------------
// Property 14: Address::mailbox_key & cookies::get (commits c9771a5 #266, 71da24a #181, CEX #13, #19.1)
// ---------------------------------------------------------------------------
#[test]
fn prop_mailbox_key_and_cookie_shadowing() {
    // CEX #19.1: leading `+` mailboxes don't collide
    let p1 = Address::parse("+foo@example.com").unwrap();
    let p2 = Address::parse("+bar@example.com").unwrap();
    assert_ne!(p1.mailbox_key(), p2.mailbox_key());

    // Normal +tags still share a mailbox key
    let mut rng = Rng::from_env(0x1010);
    for _ in 0..cases() {
        let local = rng.ascii_alnum(1, 10);
        let tag = rng.ascii_alnum(1, 8);
        let a1 = Address::parse(&format!("{local}@Example.COM")).unwrap();
        let a2 = Address::parse(&format!("{local}+{tag}@example.com")).unwrap();
        assert_eq!(a1.mailbox_key(), a2.mailbox_key());
    }

    // CEX #13: earlier empty cookie never shadows valid non-empty cookie
    let mut headers = HeaderMap::new();
    headers.insert(
        COOKIE,
        HeaderValue::from_static("keyring_session=; keyring_session=valid_tok_123"),
    );
    assert_eq!(
        cookies::get(&headers, "keyring_session"),
        Some("valid_tok_123")
    );
}

// ---------------------------------------------------------------------------
// Property 15: Defender O(1) index equivalence & clean_brand_text (commit 16d3b55 #304)
// ---------------------------------------------------------------------------
#[test]
fn prop_defender_index_matches_linear_scan_and_brand_text_bounded() {
    let mut rng = Rng::from_env(0x1011);
    let severities = ["High", "Medium", "Low", "Informational"];
    let statuses = ["Active", "InProgress", "Resolved", "Dismissed"];
    let vaults = ["kv-Alpha", "kv-beta", "KV-GAMMA", "kv-delta"];

    let alerts: Vec<RawAlert> = (0..200)
        .map(|i| RawAlert {
            subscription_id: format!("sub-{}", i % 3),
            alert_type: "KeyVault.Alert".into(),
            display_name: rng.utf8_string(60),
            severity: (*rng.pick(&severities)).into(),
            status: (*rng.pick(&statuses)).into(),
            time_generated: "2026-11-20T10:00:00Z".into(),
            intent: "Access".into(),
            compromised_entity: (*rng.pick(&vaults)).into(),
            alert_uri: "https://portal.azure.com/#alert".into(),
            resource_identifiers: None,
        })
        .collect();

    let plans: Vec<(String, String)> = (0..3)
        .map(|i| (format!("sub-{i}"), "Standard".into()))
        .collect();
    let def = Defender::from_rows(Ok(plans), Ok(alerts));
    let parsed_alerts = def.alerts.as_ref().unwrap();

    for v in vaults {
        let got = def.open_for(v).unwrap();
        let mut expected_total = 0usize;
        for a in parsed_alerts {
            if a.status.is_open()
                && a.vault
                    .as_deref()
                    .is_some_and(|av| av.eq_ignore_ascii_case(v))
            {
                expected_total += 1;
            }
        }
        assert_eq!(
            got.total(),
            expected_total,
            "Defender index mismatch for {v}"
        );
    }

    prop_string("clean_brand_text_bounded", 0x1012, 120, |raw| {
        let cleaned = clean_brand_text(raw, 25);
        cleaned.chars().count() <= 25 && !cleaned.chars().any(char::is_control)
    });
}

// ---------------------------------------------------------------------------
// Property 16: Config endpoint & subscription validators (commits f538946 #280, ff9c194 #291, 71da24a #181)
// ---------------------------------------------------------------------------
#[test]
fn prop_config_validators_strict() {
    let mut rng = Rng::from_env(0x1013);
    for _ in 0..cases() {
        let g = rng.guid();
        assert_eq!(
            checked_subscriptions(&format!(" {g} , {} ", g.to_uppercase())).unwrap(),
            vec![g.to_ascii_lowercase()]
        );
        assert!(checked_subscriptions(&format!("{g},")).is_err());
        assert!(checked_audience(&g).is_ok());
        assert!(checked_audience(&format!("api://{g}")).is_ok());
        assert!(checked_audience(&format!("http://{g}")).is_err());

        let name = rng.ascii_alnum(3, 12).to_ascii_lowercase();
        let acs = format!("https://{name}.australia.communication.azure.com");
        assert!(checked_acs_endpoint(&acs).is_ok());
        assert!(checked_acs_endpoint(&format!("{acs}:8443")).is_err());
        assert!(checked_acs_endpoint(&format!("{acs}/extra")).is_err());

        let ing = format!("https://{name}.australiaeast-1.ingest.monitor.azure.com");
        assert!(checked_ingestion_endpoint(&ing).is_ok());
        assert!(checked_ingestion_endpoint(&format!("{ing}/path")).is_err());
    }
}

// ---------------------------------------------------------------------------
// Property 17: X.509 PEM block recovery & fuzz totality (commits d1aaf99 #180, CEX #17)
// ---------------------------------------------------------------------------
#[test]
fn prop_x509_pem_blocks_never_panics_and_recovers_after_unclosed_begin() {
    prop_string("x509_pem_total", 0x1014, 200, |raw| {
        let _ = x509::pem_blocks(raw, "CERTIFICATE");
        true
    });
    // CEX #17.3: unclosed BEGIN before a valid PEM block still decodes the valid block
    let doc = "-----BEGIN CERTIFICATE-----\nnot closed\n-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n";
    let blocks = x509::pem_blocks(doc, "CERTIFICATE");
    assert_eq!(blocks, vec![vec![1, 2, 3, 4]]);
}

// ---------------------------------------------------------------------------
// Property 18: Defender CSV formula-injection guard (commits 34e8543 #179, CEX #15)
// ---------------------------------------------------------------------------
#[test]
fn prop_csv_formula_injection_guard_covers_all_triggers() {
    let mut rng = Rng::from_env(0x1015);
    let triggers = [
        "=CMD()",
        "+1+1",
        "-1+1",
        "@SUM(A1)",
        "\t=1",
        "\r=1",
        "\n=1",
        " =HYPERLINK()",
        "|calc",
    ];
    for t in triggers {
        let raw = RawAlert {
            subscription_id: "sub-1".into(),
            alert_type: "Test".into(),
            display_name: "Safe".into(),
            severity: "High".into(),
            status: "Active".into(),
            time_generated: "2026-11-20T10:00:00Z".into(),
            intent: "Access".into(),
            compromised_entity: "kv".into(),
            alert_uri: String::new(),
            resource_identifiers: None,
        };
        let mut def = Defender::from_rows(Ok(vec![]), Ok(vec![raw]));
        if let Ok(list) = &mut def.alerts {
            list[0].title = t.to_owned();
            let csv = keyring::defender::to_csv(list, &HashMap::new());
            let data_line = csv.lines().nth(1).unwrap();
            assert!(
                data_line.contains(&format!("'{t}")) || data_line.contains("\"'"),
                "formula trigger {t:?} was not guarded in CSV line: {data_line:?}"
            );
        }
        let _ = rng.next_u64();
    }
}

// ---------------------------------------------------------------------------
// Property 19: RBAC scope boundaries & wildcard data-action detection
// ---------------------------------------------------------------------------
#[test]
fn prop_rbac_scope_boundaries_and_wildcard_roles() {
    use keyring::azure::authz::{PermissionSet, Permissions, RoleDefinition};

    let mut rng = Rng::from_env(0x1016);
    for _ in 0..cases() {
        let sub = rng.guid();
        let rg = rng.ascii_alnum(1, 12);
        let vault_name = rng.ascii_alnum(3, 12);
        let item_name = rng.ascii_alnum(1, 12);
        let sub_scope = format!("/subscriptions/{sub}");
        let rg_scope = format!("{sub_scope}/resourceGroups/{rg}");
        let vault_scope = format!("{rg_scope}/providers/Microsoft.KeyVault/vaults/{vault_name}");
        let item_scope = format!("{vault_scope}/secrets/{item_name}");

        // Empty target or malformed multi-slash root NEVER matches.
        assert!(!applies_at("/", ""));
        assert!(!applies_at(&sub_scope, ""));
        assert!(!applies_at("///", &vault_scope));
        assert!(!applies_at("////", &item_scope));

        // Reflexivity & ancestor inheritance hold, while child -> parent and
        // sibling-prefix attacks are always rejected.
        assert!(applies_at("/", &vault_scope));
        assert!(applies_at(&sub_scope, &vault_scope));
        assert!(applies_at(&rg_scope, &item_scope));
        assert!(applies_at(&vault_scope, &item_scope));
        assert!(!applies_at(&item_scope, &vault_scope));
        assert!(!applies_at(&format!("{vault_scope}x"), &item_scope));
        assert!(!applies_at(&format!("{rg_scope}x"), &vault_scope));

        // Permissions union monotonicity: adding a role never removes access.
        let action = "Microsoft.KeyVault/vaults/secrets/getSecret/action";
        let set_a = PermissionSet {
            data_actions: vec!["Microsoft.KeyVault/vaults/secrets/*".into()],
            not_data_actions: if rng.usize(2) == 0 {
                vec![action.into()]
            } else {
                vec![]
            },
            ..Default::default()
        };
        let set_b = PermissionSet {
            data_actions: if rng.usize(2) == 0 {
                vec![action.into()]
            } else {
                vec!["Microsoft.KeyVault/vaults/keys/*".into()]
            },
            ..Default::default()
        };
        let p_a = Permissions {
            sets: vec![set_a.clone()],
        };
        let p_ab = Permissions {
            sets: vec![set_a, set_b.clone()],
        };
        if p_a.allows_data_action(action) || set_b.allows_data_action(action) {
            assert!(p_ab.allows_data_action(action));
        } else {
            assert!(!p_ab.allows_data_action(action));
        }
    }

    // Any wildcard that matches a Key Vault secret/key/cert data action is
    // flagged by RoleDefinition::has_key_vault_data_actions, unless completely
    // excluded by not_data_actions.
    for pat in [
        "*",
        "*/*",
        "Microsoft.KeyVault*",
        "*/vaults/secrets/*",
        "*/vaults/keys/read",
        "*/vaults/keys/sign/action",
        "*/vaults/certificates/read",
    ] {
        let def = RoleDefinition {
            name: "00000000-0000-0000-0000-000000000001".into(),
            role_name: "Wild".into(),
            sets: vec![PermissionSet {
                data_actions: vec![pat.into()],
                ..PermissionSet::default()
            }],
        };
        assert!(def.has_key_vault_data_actions(), "missed {pat:?}");
    }
    let excluded = RoleDefinition {
        name: "00000000-0000-0000-0000-000000000002".into(),
        role_name: "Excluded".into(),
        sets: vec![PermissionSet {
            data_actions: vec!["*/vaults/keys/read".into()],
            not_data_actions: vec!["Microsoft.KeyVault/vaults/keys/read".into()],
            ..PermissionSet::default()
        }],
    };
    assert!(!excluded.has_key_vault_data_actions());
}

// ---------------------------------------------------------------------------
// Property 20: AuditSink anonymous flood protection & capacity conservation
// ---------------------------------------------------------------------------
#[tokio::test]
async fn prop_audit_sink_anonymous_flood_never_evicts_protected_band() {
    use keyring::audit::sink::{AuditSink, Tuning};
    use keyring::audit::{Action, AuditEvent, Outcome};
    use keyring::auth::assertion::ManagedIdentityTokens;
    use std::sync::Arc;

    let mut rng = Rng::from_env(0x1017);
    let http = keyring::http::local_client().unwrap();
    let identity = Arc::new(ManagedIdentityTokens::new_imds(
        String::new(),
        "fixture".into(),
        http.clone(),
    ));

    for _ in 0..20 {
        let cap = 10 + rng.usize(30);
        let sink = AuditSink::start(
            String::new(),
            Tuning {
                queue_capacity: cap,
                batch_max: cap * 4,
                flush_every: Duration::from_secs(3600),
                shutdown_grace: Duration::from_millis(10),
                ..Default::default()
            },
            identity.clone(),
            http.clone(),
        );
        let anon_limit = cap - cap / 10;
        let mut expected_queued = 0usize;
        let mut expected_dropped = 0u64;

        for step in 0..cap * 3 {
            let is_anon = rng.usize(3) != 0;
            let mut ev = AuditEvent::new(Action::SecretReveal, Outcome::Success);
            ev.item_name = Some(format!("ev-{step}"));
            if !is_anon {
                ev.session_ref = Some(format!("s-{step}"));
            }
            sink.enqueue(&ev);
            if (is_anon && expected_queued >= anon_limit) || expected_queued >= cap {
                expected_dropped += 1;
            } else {
                expected_queued += 1;
            }
            let h = sink.health();
            assert!(h.queued <= cap, "queue exceeded cap: {} > {cap}", h.queued);
            assert_eq!(h.queued, expected_queued, "queued mismatch at step {step}");
            assert_eq!(
                h.dropped_queue_full, expected_dropped,
                "drop mismatch at step {step}"
            );
        }
        sink.shutdown().await;
    }

    // Deterministic content verification: at cap=10 (anon_limit=9), enqueueing
    // a signed-in event first followed by 15 anonymous events must keep the
    // signed-in event intact and drop the incoming anonymous events past slot 9.
    let delivered = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let delivered_c = delivered.clone();
    let app = axum::Router::new()
        .route(
            "/token",
            axum::routing::get(|| async {
                (
                    axum::http::StatusCode::OK,
                    [("content-type", "application/json")],
                    r#"{"access_token":"tok","expires_on":"4102444800"}"#,
                )
            }),
        )
        .route(
            "/ingest",
            axum::routing::post(move |body: axum::body::Bytes| {
                let delivered = delivered_c.clone();
                async move {
                    let mut dec = flate2::read::GzDecoder::new(body.as_ref());
                    let mut json_str = String::new();
                    std::io::Read::read_to_string(&mut dec, &mut json_str).unwrap();
                    let rows: Vec<serde_json::Value> = serde_json::from_str(&json_str).unwrap();
                    let mut out = delivered.lock().unwrap();
                    for r in rows {
                        if let Some(n) = r.get("ItemName").and_then(|v| v.as_str()) {
                            out.push(n.to_owned());
                        }
                    }
                    axum::http::StatusCode::NO_CONTENT
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let real_id = Arc::new(ManagedIdentityTokens::new(
        format!("http://{addr}/token"),
        keyring::secret::Secret::new("hdr"),
        "cid".into(),
        http.clone(),
    ));
    let sink = AuditSink::start(
        format!("http://{addr}/ingest"),
        Tuning {
            queue_capacity: 10,
            batch_max: 50,
            flush_every: Duration::from_secs(3600),
            shutdown_grace: Duration::from_secs(2),
            ..Default::default()
        },
        real_id,
        http,
    );
    let mut signed = AuditEvent::new(Action::SecretReveal, Outcome::Success);
    signed.session_ref = Some("sess-keep".into());
    signed.item_name = Some("signed-in-front".into());
    sink.enqueue(&signed);
    for i in 0..15 {
        let mut anon = AuditEvent::new(Action::SecretReveal, Outcome::Success);
        anon.item_name = Some(format!("anon-{i}"));
        sink.enqueue(&anon);
    }
    sink.shutdown().await;
    srv.abort();
    let rows = delivered.lock().unwrap().clone();
    assert_eq!(rows.len(), 9);
    assert_eq!(rows[0], "signed-in-front");
    assert!(
        !rows.iter().any(|n| n == "anon-8" || n == "anon-14"),
        "overflowing anonymous events must be dropped, not evict earlier rows: {rows:?}"
    );
}
