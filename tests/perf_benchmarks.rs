//! Release-mode microbenchmarks for Keyring's hot paths.
//! Run with: `cargo test --release --test perf_benchmarks -- --ignored --nocapture`

use std::hint::black_box;
use std::time::{Duration, Instant, SystemTime};

use keyring::auth::session::{SessionStore, User, UserId, UserTokens};
use keyring::azure::authz::action_matches;
use keyring::azure::paging::id_part;
use keyring::defender::{Defender, RawAlert};
use keyring::notify::access::{RequestLimit, Taken};
use keyring::notify::rate::RateLimit;
use keyring::notify::{Address, NotifyType};
use keyring::password_policy::PasswordPolicy;
use keyring::secret::Secret;

fn bench<F: FnMut()>(name: &str, iters: u32, mut f: F) {
    f();
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let total = start.elapsed();
    let per_us = total.as_secs_f64() * 1e6 / f64::from(iters);
    println!("{name:<45} | {iters:>6} iters | {per_us:>11.2} us/iter | total {total:?}");
}

fn make_user(i: usize) -> User {
    User {
        name: format!("User {i}"),
        username: Some(format!("u{i}@example.com")),
        subject: UserId {
            sub: format!("sub-{i}"),
            oid: Some(format!("00000000-0000-0000-0000-{i:012}")),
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

#[test]
#[ignore]
fn run_all_benchmarks() {
    println!("\n=== KEYRING HOT-PATH BENCHMARKS ===");

    // 1. RateLimit under full-map load (10,000 active entries, 2,000 new keys)
    {
        let rl = RateLimit::new(20, Duration::from_secs(3600), 10_000);
        for i in 0..10_000 {
            let addr = Address::parse(&format!("u{i}@example.com")).unwrap();
            assert!(rl.allow(NotifyType::Expiry, &addr).sent());
        }
        let probes: Vec<Address> = (0..2_000)
            .map(|i| Address::parse(&format!("flood{i}@example.com")).unwrap())
            .collect();
        bench("1. rate_limit_full_map_2000_new_keys", 5, || {
            let mut denied = 0usize;
            for addr in &probes {
                if !rl.allow(NotifyType::Expiry, addr).sent() {
                    denied += 1;
                }
            }
            black_box(denied);
        });
    }

    // 2. RequestLimit under load (filling 4,000 distinct keys)
    {
        let t0 = Instant::now();
        let keys: Vec<String> = (0..4_000)
            .map(|i| format!("person{i}|vault1|role1"))
            .collect();
        bench("2. request_limit_fill_4000_entries", 3, || {
            let lim = RequestLimit::new(Duration::from_secs(3600), 10_000);
            let mut ok = 0usize;
            for k in &keys {
                if lim.take_at(k, t0) == Taken::Yes {
                    ok += 1;
                }
            }
            black_box(ok);
        });
    }

    // 3. RequestLimit when full (10,000 entries, 2,000 new keys)
    {
        let lim = RequestLimit::new(Duration::from_secs(3600), 10_000);
        let t0 = Instant::now();
        for i in 0..10_000 {
            assert_eq!(lim.take_at(&format!("p{i}|v1|r1"), t0), Taken::Yes);
        }
        let keys: Vec<String> = (0..2_000).map(|i| format!("overflow{i}|v1|r1")).collect();
        bench("3. request_limit_full_map_2000_new_keys", 5, || {
            let mut denied = 0usize;
            for k in &keys {
                if lim.take_at(k, t0) != Taken::Yes {
                    denied += 1;
                }
            }
            black_box(denied);
        });
    }

    // 4. PasswordPolicy::check on 500 strong 64-char ASCII passwords
    {
        let policy =
            PasswordPolicy::parse("min=14,upper,lower,digit,symbol,max-repeat=3,common").unwrap();
        let samples: Vec<Secret> = (0..500)
            .map(|i| {
                Secret::new(format!(
                    "StrongPass!2026#KeyringVaultSecretValue_{i:04}_AbCdEfGhIjKlMnOpQrSt"
                ))
            })
            .collect();
        bench("4. password_policy_500_x_64char_ascii", 20, || {
            let mut ok = 0usize;
            for s in &samples {
                if policy.check("Password", s).is_none() {
                    ok += 1;
                }
            }
            black_box(ok);
        });
    }

    // 5. Defender::for_vault across 300 vaults x 999 open alerts
    {
        let plans: Vec<(String, String)> = (0..20)
            .map(|i| (format!("sub-{i:04}"), "Standard".into()))
            .collect();
        let alerts: Vec<RawAlert> = (0..999)
            .map(|i| RawAlert {
                subscription_id: format!("sub-{:04}", i % 20),
                alert_type: "KeyVault.UnusualAccess".into(),
                display_name: "Unusual access pattern".into(),
                severity: match i % 3 {
                    0 => "High",
                    1 => "Medium",
                    _ => "Low",
                }
                .into(),
                status: "Active".into(),
                time_generated: "2026-11-20T10:00:00Z".into(),
                intent: "CredentialAccess".into(),
                compromised_entity: format!("kv-prod-{:03}", i % 300),
                alert_uri: "https://portal.azure.com/#blade/alert".into(),
                resource_identifiers: None,
            })
            .collect();
        let defender = Defender::from_rows(Ok(plans), Ok(alerts));
        let vaults: Vec<(String, String)> = (0..300)
            .map(|i| (format!("kv-prod-{i:03}"), format!("sub-{:04}", i % 20)))
            .collect();
        bench("5. defender_for_vault_300v_x_999a", 100, || {
            let mut total = 0usize;
            for (v, s) in &vaults {
                let vd = defender.for_vault(v, s);
                if let Ok(c) = vd.open {
                    total += c.total();
                }
            }
            black_box(total);
        });
    }

    // 6. SessionStore create_at + get_at at 2,000 sessions
    {
        let store = SessionStore::new(&Secret::new("0123456789abcdef0123456789abcdef"));
        let t0 = Instant::now();
        for i in 0..2_000 {
            store.create_at(make_user(i), make_tokens(), t0);
        }
        bench("6. session_store_create_at_2000_sessions", 50, || {
            let id = store.create_at(make_user(1), make_tokens(), t0 + Duration::from_secs(1));
            let s = store.get_at(&id, t0 + Duration::from_secs(2));
            black_box(s.is_some());
            store.remove(&id);
        });
    }

    // 7. paging::id_part across 25,000 secret IDs
    {
        let ids: Vec<String> = (0..25_000)
            .map(|i| {
                format!(
                    "https://kv-prod.vault.azure.net/secrets/secret-name-{i:05}/abcdef0123456789"
                )
            })
            .collect();
        bench("7. paging_id_part_25000_ids", 50, || {
            let mut sum = 0usize;
            for id in &ids {
                sum += id_part(id, "secrets", 0).len() + id_part(id, "secrets", 1).len();
            }
            black_box(sum);
        });
    }

    // 8. authz::action_matches 20,000 wildcard checks
    {
        let patterns = [
            "Microsoft.KeyVault/vaults/secrets/*",
            "Microsoft.KeyVault/vaults/*/read",
            "Microsoft.KeyVault/vaults/secrets/getSecret/action",
            "*",
            "Microsoft.KeyVault/*/certificates/update/action",
        ];
        let actions = [
            "Microsoft.KeyVault/vaults/secrets/getSecret/action",
            "Microsoft.KeyVault/vaults/certificates/read",
            "Microsoft.KeyVault/vaults/keys/delete",
            "Microsoft.KeyVault/vaults/secrets/setSecret/action",
        ];
        bench("8. authz_action_matches_20000_checks", 50, || {
            let mut hits = 0usize;
            for _ in 0..1_000 {
                for p in patterns {
                    for a in actions {
                        if action_matches(p, a) {
                            hits += 1;
                        }
                    }
                }
            }
            black_box(hits);
        });
    }

    // 9. Session::csrf_token + verify_csrf 10,000 checks
    {
        let store = SessionStore::new(&Secret::new("0123456789abcdef0123456789abcdef"));
        let id = store.create(make_user(0), make_tokens());
        let sess = store.get(&id).unwrap();
        let tok = sess.csrf_for(Some("kv-prod"));
        bench("9. session_csrf_token_verify_10000", 10, || {
            let mut ok = 0usize;
            for _ in 0..10_000 {
                if sess.csrf_matches_vault(&tok, "kv-prod") {
                    ok += 1;
                }
            }
            black_box(ok);
        });
    }

    // 10. audit::AuditEvent::new (UUID generation) 10,000 events
    {
        bench("10. audit_event_new_10000_uuids", 10, || {
            let mut sum = 0usize;
            for _ in 0..10_000 {
                let ev = keyring::audit::AuditEvent::new(
                    keyring::audit::Action::SecretReveal,
                    keyring::audit::Outcome::Success,
                );
                sum += ev.event_id.len();
            }
            black_box(sum);
        });
    }
}
