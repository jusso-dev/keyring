//! What the audit log says about a change is what happened to it. Every form
//! that changes something is posted with Key Vault well, refusing, failing,
//! or answering so badly that nobody can tell, and the one event it leaves
//! is compared with Key Vault itself.

use std::time::Duration;

use crate::audit_sink::sink_settings;
use crate::bug_history_props::Rng;
use crate::route_sweep::{fill, routes, shown_by};
use crate::support;
use keyring::audit::OUTCOME_UNKNOWN;
use support::fault::{Broken, Fault};
use support::ingestion::{self, MockIngestion};

/// Wait for every event so far to arrive, and return those after `skip`.
async fn events(
    w: &support::World,
    ingest: &MockIngestion,
    skip: usize,
    at_least: usize,
) -> Vec<serde_json::Value> {
    let sink = w.state.audit_sink.as_ref().unwrap();
    for _ in 0..400 {
        let health = sink.health();
        let arrived = ingest.state.rows().len();
        if health.queued == 0 && health.sent as usize == arrived && arrived >= skip + at_least {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    ingest.state.rows()[skip..].to_vec()
}

#[tokio::test]
async fn the_event_for_a_change_says_what_happened_to_it() {
    let mut covered = 0;
    for (pattern, get, post) in routes() {
        // Changes to items in Key Vault. Roles and shares have their own.
        if !post || !pattern.starts_with("/v/") || pattern.contains("/my-access/") {
            continue;
        }
        for how in [
            None,
            Some(Broken::Status(403)),
            Some(Broken::Status(500)),
            Some(Broken::CutShort),
        ] {
            let ingest = ingestion::start().await;
            let identity = support::start_identity().await;
            let mut settings = sink_settings(&ingest, &identity);
            settings.push(("KEYRING_ALLOW_PURGE", "true".into()));
            settings.push(("KEYRING_SHARING", "true".into()));
            let w = support::world_configured(settings, |c| {
                c.audit_sink.as_mut().unwrap().tuning.flush_every = Duration::from_millis(5);
            })
            .await;
            let w = crate::hardening::seed(w).await;
            let path = fill(&mut Rng::from_env(1), &pattern, true);
            let mut form = crate::hardening::fields_for(path.trim_start_matches("/v/kv-test"));
            if get {
                form.extend(shown_by(&w, &path).await);
            }
            let fields: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
            // Setting up deleted a certificate and a key.
            let skip = events(&w, &ingest, 0, 2).await.len();
            let before = crate::hardening::kv_snapshot(&w);
            *w.kv.state.fault.lock().unwrap() = how.map(|how| Fault {
                how,
                writes_only: true,
            });
            let status = w.post(&path, &fields).await.status();
            let changed = before != crate::hardening::kv_snapshot(&w);
            if how.is_none() {
                if !changed {
                    // Not a change, or a form this doesn't fill in.
                    break;
                }
                covered += 1;
            }
            let rows = events(&w, &ingest, skip, 1).await;
            let what = format!("{pattern} with {how:?} ({status}): {rows:#?}");
            assert_eq!(rows.len(), 1, "one event: {what}");
            let row = &rows[0];
            // A purge answers with nothing, so there is nothing to cut off.
            let how = how.filter(|h| !(pattern.ends_with("/purge") && *h == Broken::CutShort));
            let want = match how {
                None => ("success", ""),
                Some(Broken::Status(403)) => ("denied", "MockFault"),
                _ => ("failed", OUTCOME_UNKNOWN),
            };
            let code = row["ReasonCode"].as_str().unwrap_or_default();
            assert_eq!((row["Outcome"].as_str().unwrap(), code), want, "{what}");
            // Enough to find the call in Key Vault's own log, and who made it.
            for column in ["KvRequestId", "ActorObjectId", "ItemName", "SessionRef"] {
                let value = row[column].as_str().unwrap_or_default();
                assert!(!value.is_empty(), "no {column}: {what}");
            }
            assert_eq!(row["Vault"], "kv-test", "{what}");
            if want.0 == "success" {
                assert!(changed && status.is_redirection(), "{what}");
            }
        }
    }
    assert!(covered >= 15, "only {covered} changes were checked");
}
