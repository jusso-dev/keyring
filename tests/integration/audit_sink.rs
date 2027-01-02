//! The audit sink (`src/audit/sink.rs`): Keyring's own audit events, also
//! sent to Log Analytics through the Logs Ingestion API with Keyring's
//! managed identity, each row naming the person who acted.
//!
//! Not Key Vault's audit log (`tests/integration/audit.rs`), and not the events
//! themselves (`tests/audit_events.rs`).
//!
//! Every test checks the mock ingestion endpoint saw no request with any
//! token but the mock managed identity's.

use crate::support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use keyring::audit::sink::{AuditSink, Tuning};
use keyring::audit::{Action, AuditEvent, Outcome};
use keyring::auth::assertion::ManagedIdentityTokens;
use keyring::secret::Secret;
use serde_json::Value;
use support::ingestion::{self, DCR_ID, MockIngestion, STREAM};
use support::{IDENTITY_CLIENT_ID, IDENTITY_HEADER, MockIdentity};
use tower::ServiceExt;

/// Quick timings, so tests don't wait out the real ones.
fn quick() -> Tuning {
    Tuning {
        queue_capacity: 1000,
        batch_max: 500,
        flush_every: Duration::from_millis(100),
        max_body_bytes: 1_000_000,
        degraded_after: Duration::from_millis(300),
        shutdown_grace: Duration::from_secs(2),
        backoff_first: Duration::from_millis(20),
        backoff_max: Duration::from_millis(100),
    }
}

struct Rig {
    sink: Arc<AuditSink>,
    ingest: MockIngestion,
    identity: MockIdentity,
}

impl Drop for Rig {
    fn drop(&mut self) {
        // Every request carried the identity's token and nothing else.
        let v = self.ingest.state.violations();
        if !std::thread::panicking() {
            assert!(v.is_empty(), "ingestion rule broken: {v:?}");
        }
    }
}

/// A sink on its own, against the mocks.
async fn rig(tuning: Tuning) -> Rig {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let tokens = Arc::new(ManagedIdentityTokens::new(
        identity.endpoint(),
        Secret::new(IDENTITY_HEADER),
        IDENTITY_CLIENT_ID.into(),
        keyring::http::local_client().unwrap(),
    ));
    let url = format!(
        "{}/dataCollectionRules/{DCR_ID}/streams/{STREAM}?api-version=2023-01-01",
        ingest.url()
    );
    let sink = AuditSink::start(url, tuning, tokens, keyring::http::client(false).unwrap());
    Rig {
        sink,
        ingest,
        identity,
    }
}

fn event(n: usize) -> AuditEvent {
    let mut ev = AuditEvent::new(Action::SecretReveal, Outcome::Success);
    ev.item_name = Some(format!("item-{n}"));
    ev
}

fn item_names(r: &Rig) -> Vec<String> {
    r.ingest
        .state
        .rows()
        .iter()
        .map(|row| row["ItemName"].as_str().unwrap().to_owned())
        .collect()
}

/// Wait until `f` is true, or fail after a few seconds.
async fn until(what: &str, f: impl Fn() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn a_full_batch_goes_at_once_and_the_rest_on_the_timer() {
    let r = rig(Tuning {
        batch_max: 3,
        flush_every: Duration::from_millis(400),
        ..quick()
    })
    .await;
    let started = Instant::now();
    for n in 0..4 {
        r.sink.enqueue(&event(n));
    }
    until("the full batch", || {
        r.ingest.state.accepted.lock().unwrap().len() == 1
    })
    .await;
    assert!(
        started.elapsed() < Duration::from_millis(300),
        "a full batch waited for the timer"
    );
    assert_eq!(r.ingest.state.accepted.lock().unwrap()[0].rows.len(), 3);
    until("the timer", || {
        r.ingest.state.accepted.lock().unwrap().len() == 2
    })
    .await;
    assert!(started.elapsed() >= Duration::from_millis(350));
    let calls = r.ingest.state.accepted.lock().unwrap().clone();
    assert_eq!(calls[1].rows.len(), 1);
    assert!(calls.iter().all(|c| c.gzipped), "bodies are gzipped");
    assert_eq!(
        item_names(&r),
        ["item-0", "item-1", "item-2", "item-3"],
        "in order"
    );
    // The mock records a batch before the sink counts it as sent.
    until("the count", || r.sink.health().sent == 4).await;
    // One identity token, for the monitor resource, reused.
    assert_eq!(
        *r.identity.state.resources.lock().unwrap(),
        ["https://monitor.azure.com"]
    );
}

#[tokio::test]
async fn batches_stay_under_one_megabyte() {
    let r = rig(Tuning {
        flush_every: Duration::from_millis(50),
        ..quick()
    })
    .await;
    // 400 events of about 4 KB each: about 1.6 MB, under the 500 a batch.
    for n in 0..400 {
        let mut ev = event(n);
        ev.user_agent = Some("a".repeat(4000));
        r.sink.enqueue(&ev);
    }
    until("all 400", || r.ingest.state.rows().len() == 400).await;
    let calls = r.ingest.state.accepted.lock().unwrap().clone();
    assert!(calls.len() >= 2, "split into {} calls", calls.len());
    for c in &calls {
        assert!(c.raw_len <= 1_000_000, "{}", c.raw_len);
    }
}

/// One event too big to ever send is dropped and counted, and those around
/// it still go.
#[tokio::test]
async fn an_event_too_large_to_send_holds_up_no_other() {
    let r = rig(Tuning {
        max_body_bytes: 4_000,
        ..quick()
    })
    .await;
    for n in 0..5 {
        let mut ev = event(n);
        if n % 2 == 1 {
            ev.item_name = Some("x".repeat(4_000));
        }
        r.sink.enqueue(&ev);
    }
    until("the others", || r.sink.health().sent == 3).await;
    assert_eq!(item_names(&r), ["item-0", "item-2", "item-4"]);
    let h = r.sink.health();
    assert_eq!((h.dropped_rejected, h.queued), (2, 0));
}

#[tokio::test]
async fn a_429_waits_for_retry_after() {
    let r = rig(quick()).await;
    r.ingest
        .state
        .script
        .lock()
        .unwrap()
        .push_back((429, Some(1)));
    let started = Instant::now();
    r.sink.enqueue(&event(0));
    until("the retry", || r.ingest.state.rows().len() == 1).await;
    assert!(
        started.elapsed() >= Duration::from_secs(1),
        "retried before Retry-After: {:?}",
        started.elapsed()
    );
    assert_eq!(*r.ingest.state.attempts.lock().unwrap(), 2);
    // The mock records a batch before the sink counts it as sent.
    until("the count", || r.sink.health().sent == 1).await;
    let h = r.sink.health();
    assert_eq!((h.sent, h.failed_attempts, h.dropped_rejected), (1, 1, 0));
}

#[tokio::test]
async fn a_5xx_is_retried_with_backoff() {
    let r = rig(quick()).await;
    {
        let mut s = r.ingest.state.script.lock().unwrap();
        s.push_back((500, None));
        s.push_back((503, None));
    }
    r.sink.enqueue(&event(0));
    until("the retry", || r.ingest.state.rows().len() == 1).await;
    assert_eq!(*r.ingest.state.attempts.lock().unwrap(), 3);
    until("the count", || r.sink.health().sent == 1).await;
    let h = r.sink.health();
    assert_eq!((h.sent, h.failed_attempts), (1, 2));
    assert!(!h.degraded, "recovered");
}

/// A page from something in between, even with a 200, hasn't kept the rows:
/// they're sent again, and the sink counts as failing until they are.
#[tokio::test]
async fn a_web_page_is_not_taken_for_an_answer() {
    let r = rig(quick()).await;
    r.ingest.state.script.lock().unwrap().extend([
        (support::ingestion::WEB_PAGE, None),
        (support::ingestion::WEB_PAGE, None),
        (200, None),
        (202, None),
    ]);
    r.sink.enqueue(&event(1));
    until("the row to arrive", || r.ingest.state.rows().len() == 1).await;
    assert_eq!(*r.ingest.state.attempts.lock().unwrap(), 5);
    until("it to be counted", || r.sink.health().sent == 1).await;
    assert_eq!(r.sink.health().failed_attempts, 4);
}

/// One short 400 on a multi-row batch puts the whole batch back, probes with
/// the first row, and delivers every row with zero loss — never dropping the
/// rest of the batch.
#[tokio::test]
async fn a_400_drops_the_batch_and_counts_it() {
    let r = rig(quick()).await;
    // Establish the sink first so we verify a single transient 400 recovers
    // through the probe without degrading, without dropping any row, and
    // without waiting for any extra user event.
    r.sink.enqueue(&event(99));
    until("baseline", || r.sink.health().sent == 1).await;

    r.ingest.state.script.lock().unwrap().push_back((400, None));
    r.sink.enqueue(&event(0));
    r.sink.enqueue(&event(1));
    // Both rows survive the transient 400 and arrive in order.
    until("both rows recovered", || r.sink.health().sent == 3).await;
    assert_eq!(r.sink.health().dropped_rejected, 0);
    assert_eq!(r.sink.health().dropped_protected, 0);
    assert_eq!(item_names(&r), ["item-99", "item-0", "item-1"]);
    assert!(!r.sink.degraded());

    // Subsequent events continue normally.
    r.sink.enqueue(&event(2));
    until("the next", || r.sink.health().sent == 4).await;
    assert_eq!(item_names(&r), ["item-99", "item-0", "item-1", "item-2"]);
    assert_eq!(r.sink.health().dropped_rejected, 0);
    assert!(!r.sink.degraded());
}

/// After a confirmed 204, a deleted rule (404) keeps all queued rows intact
/// (the endpoint check also fails with 404, so nothing is dropped), degrades
/// after `degraded_after`, stays degraded across silence and slow trickle
/// events until a genuine 204 arrives, and recovers automatically with every
/// row delivered.
#[tokio::test]
async fn batches_refused_one_after_another_mean_degraded() {
    let r = rig(quick()).await;
    r.sink.enqueue(&event(99));
    until("baseline confirmed", || r.sink.health().sent == 1).await;

    *r.ingest.state.always.lock().unwrap() = Some(404);
    r.sink.enqueue(&event(0));
    // Multiple probes fail while the kept row retries; neither the row nor the
    // endpoint check is counted as dropped because the endpoint itself is 404.
    until("degraded after repeated probes", || {
        r.sink.degraded() && r.sink.health().failed_attempts >= 3
    })
    .await;
    assert_eq!(r.sink.health().dropped_rejected, 0);

    // Enqueueing a later event keeps both rows queued and keeps the sink
    // degraded without resetting the failure clock or dropping either row.
    r.sink.enqueue(&event(1));
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(r.sink.degraded());
    assert_eq!(r.sink.health().dropped_rejected, 0);

    // Restoring the rule lets the sink recover automatically and deliver both
    // queued rows without any further user traffic.
    *r.ingest.state.always.lock().unwrap() = None;
    until("recovered automatically", || {
        !r.sink.degraded() && r.sink.health().sent == 3
    })
    .await;
    assert_eq!(r.sink.health().dropped_rejected, 0);
    assert_eq!(item_names(&r), ["item-99", "item-0", "item-1"]);
}

#[tokio::test]
async fn a_full_queue_drops_the_oldest() {
    let r = rig(Tuning {
        queue_capacity: 3,
        flush_every: Duration::from_millis(300),
        ..quick()
    })
    .await;
    // Signed-in people's events: the oldest goes. (Events with no session
    // are dropped themselves instead; see the next test.)
    for n in 0..5 {
        let mut ev = event(n);
        ev.session_ref = Some(format!("ref-{n}"));
        r.sink.enqueue(&ev);
    }
    assert_eq!(r.sink.health().dropped_queue_full, 2);
    assert_eq!(r.sink.health().queued, 3);
    until("the flush", || r.ingest.state.rows().len() == 3).await;
    assert_eq!(item_names(&r), ["item-2", "item-3", "item-4"]);
}

#[tokio::test]
async fn events_with_no_session_cant_push_out_peoples_events() {
    let r = rig(Tuning {
        queue_capacity: 10,
        flush_every: Duration::from_secs(3600),
        batch_max: 100,
        ..quick()
    })
    .await;
    let signed_in = |n: usize| {
        let mut ev = event(n);
        ev.session_ref = Some(format!("ref-{n}"));
        ev
    };
    r.sink.enqueue(&signed_in(0));
    // A flood of refusals with no session stops at nine tenths.
    for n in 100..200 {
        r.sink.enqueue(&event(n));
    }
    assert_eq!(r.sink.health().queued, 9);
    assert_eq!(r.sink.health().dropped_queue_full, 92);
    // A signed-in person's event still gets in, and the first is kept.
    r.sink.enqueue(&signed_in(1));
    assert_eq!(r.sink.health().queued, 10);
    r.sink.shutdown().await;
    let names = item_names(&r);
    assert!(
        names.contains(&"item-0".to_owned()) && names.contains(&"item-1".to_owned()),
        "{names:?}"
    );
}

#[tokio::test]
async fn shutdown_sends_what_is_queued() {
    let r = rig(Tuning {
        flush_every: Duration::from_secs(3600),
        ..quick()
    })
    .await;
    for n in 0..3 {
        r.sink.enqueue(&event(n));
    }
    assert!(r.ingest.state.rows().is_empty());
    r.sink.shutdown().await;
    assert_eq!(r.ingest.state.rows().len(), 3);
    assert_eq!(r.sink.health().dropped_at_shutdown, 0);
}

/// A request that outlives the sender has its event on standard output only,
/// and that is counted.
#[tokio::test]
async fn an_event_after_shutdown_is_counted() {
    let r = rig(quick()).await;
    r.sink.enqueue(&event(0));
    r.sink.shutdown().await;
    assert_eq!(r.sink.health().dropped_at_shutdown, 0);
    r.sink.enqueue(&event(1));
    let h = r.sink.health();
    assert_eq!((h.queued, h.dropped_at_shutdown), (0, 1));
}

#[tokio::test]
async fn shutdown_gives_up_after_its_grace() {
    let r = rig(Tuning {
        flush_every: Duration::from_secs(3600),
        shutdown_grace: Duration::from_millis(300),
        ..quick()
    })
    .await;
    *r.ingest.state.always.lock().unwrap() = Some(503);
    r.sink.enqueue(&event(0));
    let started = Instant::now();
    r.sink.shutdown().await;
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(r.sink.health().dropped_at_shutdown, 1);
}

#[tokio::test]
async fn a_refused_identity_degrades_the_sink_until_it_recovers() {
    let r = rig(quick()).await;
    // The role was taken away: the endpoint refuses the identity.
    *r.ingest.state.always.lock().unwrap() = Some(403);
    r.sink.enqueue(&event(0));
    // A fresh token is asked for after each refusal.
    until("degraded after retry", || {
        r.sink.degraded() && r.identity.state.resources.lock().unwrap().len() >= 2
    })
    .await;
    *r.ingest.state.always.lock().unwrap() = None;
    until("recovered", || !r.sink.degraded()).await;
    assert_eq!(r.ingest.state.rows().len(), 1);
}

#[tokio::test]
async fn the_ingestion_client_refuses_plain_http_and_redirects() {
    // The main client, as Keyring builds it outside tests.
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let tokens = Arc::new(ManagedIdentityTokens::new(
        identity.endpoint(),
        Secret::new(IDENTITY_HEADER),
        IDENTITY_CLIENT_ID.into(),
        keyring::http::local_client().unwrap(),
    ));
    let url = format!(
        "{}/dataCollectionRules/{DCR_ID}/streams/{STREAM}?api-version=2023-01-01",
        ingest.url()
    );
    let sink = AuditSink::start(
        url,
        quick(),
        tokens.clone(),
        keyring::http::client(true).unwrap(),
    );
    sink.enqueue(&event(0));
    until("degraded", || sink.degraded()).await;
    assert_eq!(*ingest.state.attempts.lock().unwrap(), 0, "plain HTTP sent");

    // A redirect is not followed: the batch is dropped, never re-sent
    // somewhere else with the token.
    let followed = Arc::new(std::sync::Mutex::new(0usize));
    let f = followed.clone();
    let app = axum::Router::new()
        .route(
            "/elsewhere",
            axum::routing::post(move || {
                *f.lock().unwrap() += 1;
                async { StatusCode::NO_CONTENT }
            }),
        )
        .fallback(|| async { (StatusCode::TEMPORARY_REDIRECT, [("location", "/elsewhere")]) });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let sink = AuditSink::start(
        format!("http://{addr}/dataCollectionRules/{DCR_ID}/streams/{STREAM}"),
        quick(),
        tokens,
        keyring::http::client(false).unwrap(),
    );
    sink.enqueue(&event(0));
    until("refused without following redirect", || {
        sink.health().failed_attempts >= 1 && sink.degraded()
    })
    .await;
    sink.shutdown().await;
    assert_eq!(sink.health().dropped_rejected, 1);
    assert_eq!(*followed.lock().unwrap(), 0, "a redirect was followed");
}

// ---------------------------------------------------------------------
// Through the app
// ---------------------------------------------------------------------

/// A signed-in world with the sink on, writing as the mock identity.
async fn sink_world(
    ingest: &MockIngestion,
    identity: &MockIdentity,
    required: bool,
) -> support::World {
    let mut extra = sink_settings(ingest, identity);
    extra.push(("KEYRING_SHARING", "true".to_owned()));
    if required {
        extra.push(("KEYRING_AUDIT_REQUIRED", "true".to_owned()));
    }
    sink_world_with(extra).await
}

pub(crate) fn sink_settings(
    ingest: &MockIngestion,
    identity: &MockIdentity,
) -> Vec<(&'static str, String)> {
    vec![
        (
            "KEYRING_MANAGED_IDENTITY_CLIENT_ID",
            IDENTITY_CLIENT_ID.to_owned(),
        ),
        ("IDENTITY_ENDPOINT", identity.endpoint()),
        ("IDENTITY_HEADER", IDENTITY_HEADER.to_owned()),
        (
            "KEYRING_AUDIT_INGESTION_ENDPOINT",
            "https://keyring-audit.australiaeast-1.ingest.monitor.azure.com".to_owned(),
        ),
        ("KEYRING_AUDIT_DCR_ID", DCR_ID.to_owned()),
        ("KEYRING_TEST_AUDIT_INGESTION_URL", ingest.url()),
    ]
}

async fn sink_world_with(extra: Vec<(&'static str, String)>) -> support::World {
    support::world_configured(extra, |c| {
        c.audit_sink.as_mut().unwrap().tuning = quick();
    })
    .await
}

async fn get(app: &axum::Router, path: &str, cookie: Option<&str>) -> axum::response::Response {
    let mut req = Request::get(path);
    if let Some(c) = cookie {
        req = req.header("cookie", c);
    }
    app.clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

/// Sign in through the mock IdP as `oid`/`upn` and return the session
/// cookie and its form token.
async fn sign_in_as(w: &support::World, oid: &'static str, upn: &'static str) -> (String, String) {
    *w.idp.state.user.lock().unwrap() = Some((oid, upn));
    let res = get(&w.app, "/auth/start?return_to=%2F", None).await;
    let url = url::Url::parse(&support::location(&res)).unwrap();
    let login = cookie_from(&res, "keyring_login=");
    let q = |k: &str| {
        url.query_pairs()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.into_owned())
            .unwrap()
    };
    *w.idp.state.nonce.lock().unwrap() = Some(q("nonce"));
    let res = get(
        &w.app,
        &format!("/auth/callback?code=abc&state={}", q("state")),
        Some(&login),
    )
    .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let cookie = cookie_from(&res, "keyring_session=");
    let id = cookie.split('=').nth(1).unwrap();
    let session = w.state.sessions.get(id).unwrap();
    session.select_vault("kv-test".into());
    (cookie, session.csrf_token())
}

fn cookie_from(res: &axum::response::Response, prefix: &str) -> String {
    res.headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
        .find(|c| c.starts_with(prefix))
        .unwrap()
}

async fn reveal(w: &support::World, cookie: &str, csrf: &str) -> StatusCode {
    let body = format!(
        "csrf={}",
        url::form_urlencoded::byte_serialize(csrf.as_bytes()).collect::<String>()
    );
    let req = Request::post("/v/kv-test/secrets/db-password/reveal")
        .header("origin", "http://localhost:3000")
        .header("cookie", cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap();
    let res = w.app.clone().oneshot(req).await.unwrap();
    res.status()
}

const OID_A: &str = "aaaaaaaa-0000-0000-0000-00000000000a";
const OID_B: &str = "bbbbbbbb-0000-0000-0000-00000000000b";

#[tokio::test]
async fn every_row_names_the_person_and_the_writer() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let w = sink_world(&ingest, &identity, false).await;
    w.kv.state.put("db-password", "v");

    let (a, a_csrf) = sign_in_as(&w, OID_A, "ana@example.com").await;
    let (b, b_csrf) = sign_in_as(&w, OID_B, "ben@example.com").await;
    assert_eq!(reveal(&w, &a, &a_csrf).await, StatusCode::OK);
    assert_eq!(reveal(&w, &b, &b_csrf).await, StatusCode::OK);
    // A failed sign-in: nobody to name.
    let res = get(&w.app, "/auth/callback?code=abc&state=forged", None).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    let sink = w.state.audit_sink.clone().unwrap();
    sink.shutdown().await;
    let rows = ingest.state.rows();
    let by = |action: &str, oid: &str| -> Vec<Value> {
        rows.iter()
            .filter(|r| r["Action"] == action && r["ActorObjectId"] == oid)
            .cloned()
            .collect()
    };
    for (oid, upn) in [(OID_A, "ana@example.com"), (OID_B, "ben@example.com")] {
        let signed_in = by("session.sign_in", oid);
        assert_eq!(signed_in.len(), 1, "{oid}: {rows:#?}");
        let revealed = by("secret.reveal", oid);
        assert_eq!(revealed.len(), 1, "{oid}: {rows:#?}");
        let r = &revealed[0];
        assert_eq!(r["ActorUpn"], upn);
        assert_eq!(r["ActorTenantId"], support::TENANT);
        assert_eq!(r["Outcome"], "success");
        assert_eq!(r["Vault"], "kv-test");
        assert_eq!(r["ItemName"], "db-password");
        assert!(r["time"].is_string());
    }
    let failed: Vec<&Value> = rows
        .iter()
        .filter(|r| r["Action"] == "session.sign_in_failed")
        .collect();
    assert_eq!(failed.len(), 1);
    for col in ["ActorObjectId", "ActorTenantId", "ActorUpn"] {
        assert!(failed[0].get(col).is_none(), "{col} on a failed sign-in");
    }
    // The writer is always Keyring's identity, never the person.
    for r in &rows {
        assert_eq!(r["WriterIdentityClientId"], IDENTITY_CLIENT_ID);
        assert_eq!(r["KeyringVersion"], env!("CARGO_PKG_VERSION"));
        assert!(r["KeyringInstance"].is_string());
    }
    assert!(
        ingest.state.violations().is_empty(),
        "{:?}",
        ingest.state.violations()
    );
    // The only identity tokens asked for: the monitor resource. The
    // federated credential wasn't asked for, since a client secret is set
    // alongside the identity in this world.
    assert!(
        identity
            .state
            .resources
            .lock()
            .unwrap()
            .iter()
            .all(|r| r == "https://monitor.azure.com")
    );
}

#[tokio::test]
async fn audit_required_refuses_a_reveal_while_degraded() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let w = sink_world(&ingest, &identity, true).await;
    w.kv.state.put("db-password", "Sup3r-value");
    let sink = w.state.audit_sink.clone().unwrap();

    // Healthy: the reveal goes ahead.
    assert_eq!(
        w.post("/v/kv-test/secrets/db-password/reveal", &[])
            .await
            .status(),
        StatusCode::OK
    );
    let (status, body) = health(&w).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.starts_with("status=ok\n"), "{body}");

    // Ingestion fails for longer than the limit.
    *ingest.state.always.lock().unwrap() = Some(503);
    // An event queued after the failure starts, in case the reveal's own
    // event had already gone out.
    sink.enqueue(&event(99));
    until("degraded", || sink.degraded()).await;
    let res = w.post("/v/kv-test/secrets/db-password/reveal", &[]).await;
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let page = support::body_text(res).await;
    assert!(page.contains("Auditing is unavailable"));
    assert!(!page.contains("Sup3r-value"));
    let (status, body) = health(&w).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.starts_with("status=degraded\n"), "{body}");
    assert!(body.contains("failed_attempts="), "{body}");

    // A private key download too, before Key Vault is asked anything.
    let res = w
        .post(
            "/v/kv-test/certificates/web-tls/download-key",
            &[("confirm_name", "web-tls")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);

    // A copy to another vault reads a value too: refused, nothing read.
    let calls = w.kv.state.log.lock().unwrap().len();
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/copy",
            &[("to_vault", "kv-test"), ("to_name", "db-copy")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!support::body_text(res).await.contains("Sup3r-value"));
    assert_eq!(
        w.kv.state.log.lock().unwrap().len(),
        calls,
        "no Key Vault call"
    );
    assert!(w.kv.state.current("db-copy").is_none());

    // So are sharing and taking a share back, before Azure is asked.
    for (path, fields) in [
        (
            "/v/kv-test/secrets/db-password/share",
            &[("principal", support::USER_OID), ("until", "2099-01-01")][..],
        ),
        (
            "/v/kv-test/secrets/db-password/share/revoke",
            &[
                ("principal", support::USER_OID),
                ("confirm_name", "db-password"),
            ],
        ),
    ] {
        let res = w.post(path, fields).await;
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        let html = support::body_text(res).await;
        assert!(html.contains("Auditing is unavailable"), "{path}: {html}");
    }
    assert!(w.arm.state.share.lock().unwrap().writes.is_empty());

    // A rollback shows the old value to nobody, so it goes ahead.
    let old = w.kv.state.current("db-password").unwrap().version;
    w.kv.state.put("db-password", "newer");
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/rollback",
            &[("version", &old)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);

    // Recovered: allowed again.
    *ingest.state.always.lock().unwrap() = None;
    until("recovered", || !sink.degraded()).await;
    assert_eq!(
        w.post("/v/kv-test/secrets/db-password/reveal", &[])
            .await
            .status(),
        StatusCode::OK
    );

    sink.shutdown().await;
    let refused: Vec<Value> = ingest
        .state
        .rows()
        .into_iter()
        .filter(|r| r["ReasonCode"] == "audit_unavailable")
        .collect();
    assert_eq!(refused.len(), 5, "every refusal recorded once it recovered");
    assert!(refused.iter().any(|r| r["Action"] == "secret.copy.read"));
    assert_eq!(refused[0]["Outcome"], "refused");
    assert!(ingest.state.violations().is_empty());
}

#[tokio::test]
async fn degraded_without_audit_required_still_reveals() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let w = sink_world(&ingest, &identity, false).await;
    w.kv.state.put("db-password", "v");
    let sink = w.state.audit_sink.clone().unwrap();
    *ingest.state.always.lock().unwrap() = Some(503);
    w.post("/v/kv-test/secrets/db-password/reveal", &[]).await;
    until("degraded", || sink.degraded()).await;
    assert_eq!(
        w.post("/v/kv-test/secrets/db-password/reveal", &[])
            .await
            .status(),
        StatusCode::OK
    );
}

async fn health(w: &support::World) -> (StatusCode, String) {
    let res = get(&w.app, "/healthz/audit", None).await;
    let status = res.status();
    assert_eq!(res.headers().get("cache-control").unwrap(), "no-store");
    (status, support::body_text(res).await)
}

#[tokio::test]
async fn healthz_audit_is_off_without_the_sink() {
    let w = support::world().await;
    let res = get(&w.app, "/healthz/audit", None).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(support::body_text(res).await, "status=off\n");
    assert!(w.state.audit_sink.is_none());
}

/// Long, telling values: a row's session reference is random text, and two
/// or three letters turn up in one by chance.
const TWO_SECRETS: &[u8] = b"ONE=imported-value-1\nTWO=imported-value-2\n";

fn assert_no_value(rows: &[Value]) {
    assert!(
        !format!("{rows:?}").contains("imported-value"),
        "a value in the audit rows"
    );
}

#[tokio::test]
async fn an_import_sends_one_row_for_each_secret_it_writes() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let w = sink_world(&ingest, &identity, false).await;
    let res = w
        .post_multipart(
            "/v/kv-test/secrets/-/import",
            &[support::Part::File("file", ".env", TWO_SECRETS)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = support::body_text(res).await;
    let id = support::hidden_value(&html, "import_id").expect("import id on the preview");
    let res = w
        .post("/v/kv-test/secrets/-/import/confirm", &[("import_id", &id)])
        .await;
    assert_eq!(res.status(), StatusCode::OK);

    let sink = w.state.audit_sink.clone().unwrap();
    sink.shutdown().await;
    let rows = ingest.state.rows();
    let mut names: Vec<String> = rows
        .iter()
        .filter(|r| r["Action"] == "secret.import" && r["ItemName"].is_string())
        .map(|r| r["ItemName"].as_str().unwrap().to_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["ONE", "TWO"], "{rows:#?}");
    assert_no_value(&rows);
}

#[tokio::test]
async fn an_import_with_a_reason_puts_it_on_each_secrets_row() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let mut extra = sink_settings(&ingest, &identity);
    extra.push(("KEYRING_REQUIRE_REASON", "all".to_owned()));
    let w = sink_world_with(extra).await;
    let res = w
        .post_multipart(
            "/v/kv-test/secrets/-/import",
            &[support::Part::File("file", ".env", TWO_SECRETS)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = support::body_text(res).await;
    // The preview's own form asks for the reason.
    assert!(html.contains("name=\"reason\""), "{html}");
    let id = support::hidden_value(&html, "import_id").expect("import id on the preview");

    // Without one, nothing is written.
    let res = w
        .post("/v/kv-test/secrets/-/import/confirm", &[("import_id", &id)])
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let writes = |w: &support::World| {
        w.kv.state
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.starts_with("PUT"))
            .count()
    };
    assert_eq!(writes(&w), 0);

    let res = w
        .post(
            "/v/kv-test/secrets/-/import/confirm",
            &[("import_id", &id), ("reason", "Moving the app's settings")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(writes(&w), 2);

    let sink = w.state.audit_sink.clone().unwrap();
    sink.shutdown().await;
    let rows = ingest.state.rows();
    // Audit rows hold names and the typed reason, never a value.
    let item_rows: Vec<&Value> = rows
        .iter()
        .filter(|r| {
            r["Action"] == "secret.import" && r["ItemName"].is_string() && r["Outcome"] == "success"
        })
        .collect();
    assert_eq!(item_rows.len(), 2);
    for r in item_rows {
        assert_eq!(r["Reason"], "Moving the app's settings");
    }
    assert_no_value(&rows);
}

#[tokio::test]
async fn an_import_row_the_password_policy_refuses_has_its_own_refused_row() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let mut extra = sink_settings(&ingest, &identity);
    extra.push(("KEYRING_PASSWORD_POLICY", "min=14,common".to_owned()));
    let w = sink_world_with(extra).await;
    let res = w
        .post_multipart(
            "/v/kv-test/secrets/-/import",
            &[support::Part::File(
                "file",
                ".env",
                b"WEAK=PolLeakShort\nGOOD=PolLeak-Long-Enough-Value\n",
            )],
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = support::body_text(res).await;
    let id = support::hidden_value(&html, "import_id").expect("import id on the preview");
    let res = w
        .post("/v/kv-test/secrets/-/import/confirm", &[("import_id", &id)])
        .await;
    assert_eq!(res.status(), StatusCode::OK);

    let sink = w.state.audit_sink.clone().unwrap();
    sink.shutdown().await;
    let rows = ingest.state.rows();
    let item = |name: &str| {
        rows.iter()
            .find(|r| r["Action"] == "secret.import" && r["ItemName"] == name)
            .unwrap_or_else(|| panic!("no row for {name}: {rows:#?}"))
    };
    let weak = item("WEAK");
    assert_eq!(weak["Outcome"], "refused");
    assert_eq!(weak["ReasonCode"], "password_policy");
    assert!(weak["KvRequestId"].is_null(), "never sent to Key Vault");
    let good = item("GOOD");
    assert_eq!(good["Outcome"], "success");
    let all = format!("{rows:?}");
    assert!(!all.contains("PolLeak"), "a value in the audit rows");
    // Only the fixed code: no rule, length or anything about the value.
    let keys: Vec<&str> = weak
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    for k in ["Reason", "Ticket", "ItemVersion"] {
        assert!(!keys.contains(&k), "{k} on {weak}");
    }
    for word in ["characters", "common", "length"] {
        assert!(!weak.to_string().contains(word), "{word} in {weak}");
    }
    assert!(w.kv.state.current("WEAK").is_none());
}

#[tokio::test]
async fn required_reveal_is_reserved_and_survives_queue_pressure() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let mut settings = sink_settings(&ingest, &identity);
    settings.push(("KEYRING_AUDIT_REQUIRED", "true".into()));
    let w = support::world_configured(settings, |c| {
        c.audit_sink.as_mut().unwrap().tuning = Tuning {
            queue_capacity: 8,
            batch_max: 50,
            flush_every: Duration::from_secs(120),
            ..quick()
        };
    })
    .await;
    w.kv.state.put("db-password", "fixture");
    let sink = w.state.audit_sink.as_ref().unwrap();
    let path = "/v/kv-test/secrets/db-password/reveal";
    assert_eq!(w.post(path, &[]).await.status(), StatusCode::OK);
    for i in 0..20 {
        let mut ordinary = event(i);
        ordinary.session_ref = Some("signed-in".into());
        sink.enqueue(&ordinary);
    }
    let reads = w.kv.state.value_reads().len();
    assert_eq!(
        w.post(path, &[]).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(w.kv.state.value_reads().len(), reads);
    sink.shutdown().await;
    assert!(
        ingest
            .state
            .rows()
            .iter()
            .any(|r| r["ItemName"] == "db-password" && r["Outcome"] == "success")
    );
}

/// A copy writes two events, and only the second says where the secret went.
/// Both have their places before anything is read, whatever else is queued
/// while it runs.
#[tokio::test]
async fn both_events_of_a_required_copy_survive_queue_pressure() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let mut settings = sink_settings(&ingest, &identity);
    settings.push(("KEYRING_AUDIT_REQUIRED", "true".into()));
    let w = support::world_configured(settings, |c| {
        c.audit_sink.as_mut().unwrap().tuning = Tuning {
            queue_capacity: 8,
            batch_max: 50,
            flush_every: Duration::from_secs(120),
            ..quick()
        };
    })
    .await;
    w.kv.state.put("db-password", "fixture");
    let sink = w.state.audit_sink.as_ref().unwrap();
    let vaults = vec![support::vault_row("kv-test", "sub-a", true)];
    *w.arm.state.vaults.lock().unwrap() = vaults;
    let flood = || {
        for n in 0..20 {
            let mut ordinary = event(n);
            ordinary.session_ref = Some("signed-in".into());
            sink.enqueue(&ordinary);
        }
    };
    let path = "/v/kv-test/secrets/db-password/copy";
    let copy = |to: &'static str| [("to_vault", "kv-test"), ("to_name", to), ("tags", "on")];
    let fields = copy("db-copy");
    *w.kv.state.delay.lock().unwrap() = Duration::from_millis(100);
    let while_it_runs = async {
        until("the read", || !w.kv.state.value_reads().is_empty()).await;
        flood();
    };
    let (res, ()) = tokio::join!(w.post(path, &fields), while_it_runs);
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    // With no room for two, the next one is refused before it reads.
    *w.kv.state.delay.lock().unwrap() = Duration::ZERO;
    let reads = w.kv.state.value_reads().len();
    let status = w.post(path, &copy("db-other")).await.status();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(w.kv.state.value_reads().len(), reads);
    assert!(w.kv.state.current("db-other").is_none());
    sink.shutdown().await;
    let rows = ingest.state.rows();
    for (action, item) in [
        ("secret.copy.read", "db-password"),
        ("secret.copy.write", "db-copy"),
    ] {
        let found = rows
            .iter()
            .find(|r| r["Action"] == action && r["Outcome"] == "success");
        let row = found.unwrap_or_else(|| panic!("no {action}: {rows:#?}"));
        assert_eq!(row["ItemName"], item);
    }
}

/// Keyring's own backoff doesn't hold up the last send: the endpoint may
/// be back, and there is no later.
#[tokio::test]
async fn shutdown_tries_again_at_once_after_its_own_backoff() {
    let r = rig(Tuning {
        backoff_first: Duration::from_secs(60),
        backoff_max: Duration::from_secs(60),
        ..quick()
    })
    .await;
    r.ingest.state.script.lock().unwrap().push_back((503, None));
    for n in 0..3 {
        r.sink.enqueue(&event(n));
    }
    let started = Instant::now();
    while r.sink.health().failed_attempts == 0 {
        assert!(started.elapsed() < Duration::from_secs(5));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    r.sink.shutdown().await;
    assert_eq!(r.ingest.state.rows().len(), 3);
    assert_eq!(r.sink.health().dropped_at_shutdown, 0);
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// With `KEYRING_AUDIT_REQUIRED=true` and the audit sink degraded, loosening a
/// reveal limit (on a secret or certificate) and permanently purging a deleted
/// item are refused before Key Vault is called, while tightening a reveal limit
/// still goes ahead.
#[tokio::test]
async fn audit_required_refuses_loosening_and_purge_while_degraded() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let mut extra = sink_settings(&ingest, &identity);
    extra.push(("KEYRING_AUDIT_REQUIRED", "true".into()));
    extra.push(("KEYRING_ALLOW_PURGE", "true".into()));
    let w = sink_world_with(extra).await;
    let sink = w.state.audit_sink.clone().unwrap();

    // Seed a no-reveal secret, a no-reveal certificate, and a deleted secret.
    w.kv.state.put_with("locked-secret", "SuperSecret-1", |v| {
        v.tags.insert("keyring-reveal".into(), "none".into());
    });
    w.kv.state.put("plain-secret", "OpenSecret-1");
    w.kv.state.put("doomed-secret", "OldSecret-1");
    w.kv.state.soft_delete("doomed-secret");
    w.kv.state.add_cert_version(
        "locked-cert",
        support::pem_first_cert(support::TEST_CERT_PEM),
        support::certs::default_policy(true, false),
        |c| {
            c.tags.insert("keyring-reveal".into(), "none".into());
        },
    );

    let (_, sec_edit) = w.page("/v/kv-test/secrets/locked-secret/edit").await;
    let sec_ver = support::hidden_value(&sec_edit, "version").unwrap();
    let sec_upd = support::hidden_value(&sec_edit, "updated").unwrap();
    let (_, cert_edit) = w.page("/v/kv-test/certificates/locked-cert/details").await;
    let cert_ver = support::hidden_value(&cert_edit, "version").unwrap();
    let cert_upd = support::hidden_value(&cert_edit, "updated").unwrap();
    let (_, plain_edit) = w.page("/v/kv-test/secrets/plain-secret/edit").await;
    let plain_ver = support::hidden_value(&plain_edit, "version").unwrap();
    let plain_upd = support::hidden_value(&plain_edit, "updated").unwrap();
    let (_, purge_pg) = w
        .page("/v/kv-test/secrets/-/deleted/doomed-secret/purge")
        .await;
    let purge_seen = support::hidden_value(&purge_pg, "seen").unwrap();

    // Degrade the audit sink.
    *ingest.state.always.lock().unwrap() = Some(503);
    sink.enqueue(&event(42));
    until("degraded", || sink.degraded()).await;

    // 1. Loosening reveal limit via secret Edit details -> 503, tag unchanged.
    let res = w
        .post(
            "/v/kv-test/secrets/locked-secret/edit",
            &[
                ("version", &sec_ver),
                ("updated", &sec_upd),
                ("reveal", ""),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        support::body_text(res)
            .await
            .contains("Auditing is unavailable")
    );
    assert_eq!(
        w.kv.state
            .current("locked-secret")
            .unwrap()
            .tags
            .get("keyring-reveal")
            .map(String::as_str),
        Some("none")
    );

    // 2. Loosening reveal limit via secret Set a new value -> 503, not written.
    let res = w
        .post(
            "/v/kv-test/secrets/locked-secret/value",
            &[
                ("version", &sec_ver),
                ("updated", &sec_upd),
                ("value", "ShouldNotBeWritten"),
                ("reveal", ""),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        support::body_text(res)
            .await
            .contains("Auditing is unavailable")
    );
    assert_eq!(
        w.kv.state.current("locked-secret").unwrap().value,
        "SuperSecret-1"
    );

    // 3. Loosening reveal limit via certificate Edit details -> 503, tag unchanged.
    let res = w
        .post(
            "/v/kv-test/certificates/locked-cert/details",
            &[
                ("version", &cert_ver),
                ("updated", &cert_upd),
                ("reveal", ""),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        support::body_text(res)
            .await
            .contains("Auditing is unavailable")
    );
    assert_eq!(
        w.kv.state
            .certs
            .lock()
            .unwrap()
            .get("locked-cert")
            .and_then(|c| c.versions.last())
            .unwrap()
            .tags
            .get("keyring-reveal")
            .map(String::as_str),
        Some("none")
    );

    // 4. Permanent purge of a deleted secret -> 503, deleted secret remains.
    let res = w
        .post(
            "/v/kv-test/secrets/-/deleted/doomed-secret/purge",
            &[("confirm_name", "doomed-secret"), ("seen", &purge_seen)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        support::body_text(res)
            .await
            .contains("Auditing is unavailable")
    );
    assert!(
        w.kv.state
            .deleted
            .lock()
            .unwrap()
            .contains_key("doomed-secret")
    );

    // 5. Tightening a reveal limit (open -> none) still goes ahead while degraded.
    let res = w
        .post(
            "/v/kv-test/secrets/plain-secret/edit",
            &[
                ("version", &plain_ver),
                ("updated", &plain_upd),
                ("reveal", "none"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        w.kv.state
            .current("plain-secret")
            .unwrap()
            .tags
            .get("keyring-reveal")
            .map(String::as_str),
        Some("none")
    );

    // 6. Once the audit sink recovers, loosening and purging succeed again.
    *ingest.state.always.lock().unwrap() = None;
    until("recovered", || !sink.degraded()).await;
    let res = w
        .post(
            "/v/kv-test/secrets/locked-secret/edit",
            &[
                ("version", &sec_ver),
                ("updated", &sec_upd),
                ("reveal", ""),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert!(
        !w.kv
            .state
            .current("locked-secret")
            .unwrap()
            .tags
            .contains_key("keyring-reveal")
    );
    let res = w
        .post(
            "/v/kv-test/secrets/-/deleted/doomed-secret/purge",
            &[("confirm_name", "doomed-secret"), ("seen", &purge_seen)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert!(
        !w.kv
            .state
            .deleted
            .lock()
            .unwrap()
            .contains_key("doomed-secret")
    );

    sink.shutdown().await;
    let refused: Vec<Value> = ingest
        .state
        .rows()
        .into_iter()
        .filter(|r| r["ReasonCode"] == "audit_unavailable")
        .collect();
    assert_eq!(
        refused.len(),
        4,
        "all 4 audit-unavailable refusals recorded"
    );
}

#[tokio::test]
async fn agency_audit_exports_settings_and_refusals_have_no_personal_text() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let mut settings = sink_settings(&ingest, &identity);
    settings.push(("KEYRING_AUDIT_MINIMISE", "true".into()));
    settings.push(("KEYRING_AUDIT_WORKSPACE_ID", "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law-sentinel".into()));
    settings.push(("KEYRING_AUDIT_REQUIRED", "true".into()));
    let w = sink_world_with(settings).await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    assert!(w.state.config.activity_workspace().is_none());
    assert!(w.page("/status").await.1.contains("Reduced audit records"));
    w.kv.state.put("db-password", "never-retain-value");
    let (session, csrf) = sign_in_as(&w, OID_A, "ana@example.com").await;
    assert_eq!(reveal(&w, &session, &csrf).await, StatusCode::OK);
    let res = w.post("/vaults/select", &[("name", "kv-test")]).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    for path in [
        "/expiry.csv",
        "/reports/executive/export?format=csv&client_name=private-label",
    ] {
        let res = get(&w.app, path, Some(&session)).await;
        assert!(
            res.headers()["content-type"]
                .to_str()
                .unwrap()
                .starts_with("text/csv")
        );
    }
    let res = get(&w.app, "/expiry.csv?name=private-label", None).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let res = w.get("/auth/keepalive").await;
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let res = w
        .app
        .clone()
        .oneshot(
            Request::get("/auth/keepalive")
                .header("cookie", &session)
                .header("x-keyring-check", "private-proof")
                .header("user-agent", "private-agent")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    w.state.audit_sink.as_ref().unwrap().shutdown().await;
    let rows = ingest.state.rows();
    let actions: Vec<_> = rows.iter().map(|r| r["Action"].as_str().unwrap()).collect();
    assert_eq!(
        actions,
        [
            "session.sign_in",
            "secret.reveal",
            "settings.vault.set",
            "export.csv",
            "export.csv",
            "session.sign_in_required",
            "request.refused"
        ]
    );
    assert_eq!(rows[3]["AuditTarget"], "/expiry.csv");
    assert_eq!(rows[4]["AuditTarget"], "/reports/executive/export");
    assert_eq!(rows[5]["ReasonCode"], "no_session");
    assert_eq!(rows[6]["Outcome"], "refused");
    assert_eq!(rows[0]["SessionRef"], rows[1]["SessionRef"]);
    assert!(rows[0]["SessionRef"].is_string());
    assert_eq!(rows[0]["ActorKind"], "user");
    assert_eq!(rows[5]["ActorKind"], "unknown");
    for row in &rows {
        assert!(row["EventSequence"].is_u64() && row["CorrelationId"].is_string());
        assert!(row.get("ActorObjectId").is_none() && row.get("ActorUpn").is_none());
    }
    let text = serde_json::to_string(&rows).unwrap();
    for forbidden in [
        OID_A,
        support::USER_OID,
        "@example.com",
        "never-retain-value",
        "private-agent",
        "private-proof",
        "private-label",
        "db-password",
        &csrf,
    ] {
        assert!(!text.contains(forbidden));
    }
    assert!(ingest.state.violations().is_empty());
}

#[tokio::test]
async fn agency_audit_status_tracks_retries_loss_acknowledgement_and_restart() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let w = sink_world(&ingest, &identity, false).await;
    let sink = w.state.audit_sink.as_ref().unwrap();
    let status = || async { w.page("/status").await.1 };
    assert!(
        status()
            .await
            .contains("Last confirmed delivery</dt><dd>Unknown")
    );
    *ingest.state.always.lock().unwrap() = Some(503);
    sink.enqueue(&event(1));
    until("retrying", || sink.health().failed_attempts > 0).await;
    let retry = status().await;
    assert!(retry.contains("Waiting for confirmation</dt><dd>1"));
    assert!(retry.contains("Lost since start</dt><dd>0"));
    assert!(retry.contains("Last confirmed delivery</dt><dd>Unknown"));
    // Reject only item-1 while accepting item-2 so item-1 is isolated and
    // dropped once while item-2 confirms delivery.
    *ingest.state.always.lock().unwrap() = None;
    *ingest.state.reject_if.lock().unwrap() = Some(Box::new(|rows| {
        rows.iter()
            .any(|row| row["ItemName"] == "item-1")
            .then_some(400)
    }));
    sink.enqueue(&event(2));
    until("dropped and accepted", || {
        sink.health().dropped_rejected == 1 && sink.health().sent == 1
    })
    .await;
    let sent = status().await;
    assert!(sent.contains("Last confirmed delivery</dt><dd>20"));
    assert!(sent.contains("Waiting for confirmation</dt><dd>0"));
    assert!(sent.contains("Lost since start</dt><dd>1"));
    sink.shutdown().await;
    let fresh = sink_world(&ingest, &identity, false).await;
    let html = fresh.page("/status").await.1;
    assert!(html.contains("Last confirmed delivery</dt><dd>Unknown"));
    assert!(html.contains("Earlier losses are unknown"));
    assert!(
        support::world()
            .await
            .page("/status")
            .await
            .1
            .contains("Audit delivery is off")
    );
}

#[tokio::test]
async fn agency_audit_one_event_per_csv_route_and_none_for_head_or_json() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let w = sink_world(&ingest, &identity, false).await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    let mut expected = Vec::new();
    for (pattern, get_route, _) in crate::route_sweep::routes() {
        if get_route && pattern.ends_with(".csv") {
            let res = w.get(&pattern.replace("{vault}", "kv-test")).await;
            let download = res
                .headers()
                .get("content-type")
                .is_some_and(|v| v.as_bytes().starts_with(b"text/csv"));
            expected.push((pattern, download));
        }
    }
    assert_eq!(expected.len(), 10);
    for path in ["/expiry.csv", "/reports/executive/export?format=csv"] {
        let head = w
            .app
            .clone()
            .oneshot(
                Request::head(path)
                    .header("cookie", &w.cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(head.status().is_success());
    }
    assert!(
        w.get("/reports/executive/export?format=json")
            .await
            .status()
            .is_success()
    );
    w.state.audit_sink.as_ref().unwrap().shutdown().await;
    let rows = ingest.state.rows();
    assert_eq!(rows.len(), expected.len());
    for (row, (route, download)) in rows.iter().zip(expected) {
        assert_eq!(row["Action"], "export.csv", "{route}");
        assert_eq!(row["AuditTarget"], route);
        assert_eq!(row["Outcome"] == "success", download, "{route}");
    }
}

#[tokio::test]
async fn page_denials_do_not_count_as_denied_operations() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let w = sink_world(&ingest, &identity, false).await;
    *w.kv.state.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    for vault in ["kv-one", "kv-two", "kv-three", "kv-one", "kv-two"] {
        let path = format!("/v/{vault}/secrets/db-password");
        assert_eq!(w.get(&path).await.status(), StatusCode::FORBIDDEN);
    }
    assert_eq!(reveal(&w, &w.cookie, &w.csrf).await, StatusCode::FORBIDDEN);
    w.state.audit_sink.as_ref().unwrap().shutdown().await;
    let rows = ingest.state.rows();
    assert_eq!(rows.len(), 6);
    let rule = include_str!("../../infra/sentinel/rules/denied-probing.kql");
    let mut actions = Vec::new();
    for row in rows {
        assert_eq!(row["ReasonCode"], "ForbiddenByRbac");
        assert_eq!(row["Outcome"], "denied");
        assert!(row["Vault"].is_string());
        let action = row["Action"].as_str().unwrap();
        if !rule
            .lines()
            .any(|line| line == format!("| where Action != \"{action}\""))
        {
            actions.push(action.to_owned());
        }
    }
    assert_eq!(actions, ["secret.reveal"]);
}

#[tokio::test]
async fn anonymous_refusals_are_bounded_and_signed_in_requests_still_work() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let w = sink_world(&ingest, &identity, true).await;
    w.kv.state.put("db-password", "made-up");
    for i in 0..90 {
        let path = if i % 2 == 0 { "/vaults" } else { "/expiry.csv" };
        assert_eq!(
            get(&w.app, path, None).await.status(),
            StatusCode::SEE_OTHER
        );
    }
    let sink = w.state.audit_sink.as_ref().unwrap();
    assert!(!sink.degraded());
    assert_eq!(reveal(&w, &w.cookie, "wrong").await, StatusCode::FORBIDDEN);
    assert_eq!(reveal(&w, &w.cookie, &w.csrf).await, StatusCode::OK);
    // The origin check runs before require_session. Only a live session
    // cookie keeps this refusal outside the anonymous budget.
    for cookie in ["keyring_session=missing", &w.cookie] {
        let res = w
            .app
            .clone()
            .oneshot(
                Request::post("/vaults/select")
                    .header("cookie", cookie)
                    .header("origin", "https://other.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }
    sink.shutdown().await;
    let rows = ingest.state.rows();
    assert_eq!(rows.len(), 63);
    assert!(rows[..60].iter().all(|r| r["ReasonCode"] == "no_session"));
    assert_eq!(rows[60]["ReasonCode"], "csrf");
    assert_eq!(rows[61]["Outcome"], "success");
    assert_eq!(rows[62]["ReasonCode"], "cross_site");
    assert!(
        w.page("/status")
            .await
            .1
            .contains("Anonymous events omitted since start</dt><dd>31")
    );
}

#[tokio::test]
async fn sign_in_links_are_separate_from_refused_form_posts() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let w = sink_world(&ingest, &identity, false).await;
    for req in [
        Request::get("/vaults"),
        Request::head("/expiry"),
        Request::post("/vaults/select"),
    ] {
        let res = w
            .app
            .clone()
            .oneshot(
                req.header("origin", "http://localhost:3000")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
    }
    w.state.audit_sink.as_ref().unwrap().shutdown().await;
    let rows = ingest.state.rows();
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|r| r["ReasonCode"] == "no_session"));
    assert_eq!(rows[0]["Action"], "session.sign_in_required");
    assert_eq!(rows[1]["Action"], rows[0]["Action"]);
    assert_eq!(rows[2]["Action"], "request.refused");
    let workbook: Value =
        serde_json::from_str(include_str!("../../infra/sentinel/workbook.json")).unwrap();
    let panel = workbook["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "denied-refused")
        .unwrap();
    for query in [
        panel["content"]["query"].as_str().unwrap(),
        include_str!("../../infra/sentinel/hunting/refused-and-denied.kql"),
    ] {
        assert!(query.contains("| where Action != \"session.sign_in_required\""));
        assert!(!query.contains("no_session"));
    }
}

#[tokio::test]
async fn healthz_audit_reports_in_flight_and_last_confirmed() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let w = sink_world(&ingest, &identity, false).await;
    let sink = w.state.audit_sink.clone().unwrap();

    let (status, before) = health(&w).await;
    assert_eq!(status, StatusCode::OK);
    assert!(before.contains("in_flight=0\n"), "{before}");
    assert!(before.contains("last_confirmed=unknown\n"), "{before}");

    *ingest.state.always.lock().unwrap() = Some(503);
    sink.enqueue(&event(1));
    until("retrying in flight", || sink.health().failed_attempts > 0).await;
    let (_, retrying) = health(&w).await;
    assert!(retrying.contains("in_flight=1\n"), "{retrying}");
    assert!(retrying.contains("last_confirmed=unknown\n"), "{retrying}");

    *ingest.state.always.lock().unwrap() = None;
    until("confirmed", || sink.health().sent == 1).await;
    let (status, confirmed) = health(&w).await;
    assert_eq!(status, StatusCode::OK);
    assert!(confirmed.contains("in_flight=0\n"), "{confirmed}");
    assert!(confirmed.contains("last_confirmed=20"), "{confirmed}");
    assert!(!confirmed.contains("last_confirmed=unknown"), "{confirmed}");
    sink.shutdown().await;
}

#[tokio::test]
async fn settings_applied_includes_protective_marking_and_emergency_account() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let mut extra = sink_settings(&ingest, &identity);
    extra.push(("KEYRING_PROTECTIVE_MARKING", "OFFICIAL".to_owned()));
    extra.push((
        "KEYRING_EMERGENCY_ACCOUNT_OID",
        "eeeeeeee-0000-0000-0000-000000000002".to_owned(),
    ));
    let w = sink_world_with(extra).await;
    keyring::audit::settings_applied(&w.state);
    w.state.audit_sink.as_ref().unwrap().shutdown().await;
    let rows = ingest.state.rows();
    let applied = rows
        .iter()
        .find(|r| r["Action"] == "settings.applied")
        .expect("settings.applied row");
    let target = applied["AuditTarget"].as_str().unwrap();
    assert!(target.contains("protective_marking=OFFICIAL"), "{target}");
    assert!(target.contains("emergency_account=true"), "{target}");

    let ingest2 = ingestion::start().await;
    let w2 = sink_world(&ingest2, &identity, false).await;
    keyring::audit::settings_applied(&w2.state);
    w2.state.audit_sink.as_ref().unwrap().shutdown().await;
    let rows2 = ingest2.state.rows();
    let applied2 = rows2
        .iter()
        .find(|r| r["Action"] == "settings.applied")
        .expect("settings.applied row");
    let target2 = applied2["AuditTarget"].as_str().unwrap();
    assert!(target2.contains("protective_marking=off"), "{target2}");
    assert!(target2.contains("emergency_account=false"), "{target2}");
}

/// On a cold start with `KEYRING_AUDIT_REQUIRED=true` and default 5s flush /
/// 60s degradation timings, a broken DCR (`403`) must fail closed immediately
/// rather than allowing sensitive reads during a 65-second window.
#[tokio::test]
async fn audit_required_fails_closed_immediately_on_cold_start_403() {
    let ingest = ingestion::start().await;
    *ingest.state.always.lock().unwrap() = Some(403);
    let identity = support::start_identity().await;
    let mut settings = sink_settings(&ingest, &identity);
    settings.push(("KEYRING_AUDIT_REQUIRED", "true".into()));
    let w = support::world_configured(settings, |c| {
        c.audit_sink.as_mut().unwrap().tuning = Tuning {
            flush_every: Duration::from_secs(5),
            degraded_after: Duration::from_secs(60),
            backoff_first: Duration::from_millis(50),
            backoff_max: Duration::from_millis(100),
            ..Tuning::default()
        };
    })
    .await;
    w.kv.state.put("db-password", "cold-start-secret");

    let started = Instant::now();
    keyring::audit::settings_applied(&w.state);
    let sink = w.state.audit_sink.as_ref().unwrap();
    until("degraded on cold start", || sink.degraded()).await;
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "cold-start failure took {:?} to degrade",
        started.elapsed()
    );

    let (h_status, h_body) = health(&w).await;
    assert_eq!(h_status, StatusCode::SERVICE_UNAVAILABLE, "{h_body}");
    assert!(h_body.starts_with("status=degraded\n"), "{h_body}");

    let res = w.post("/v/kv-test/secrets/db-password/reveal", &[]).await;
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let html = support::body_text(res).await;
    assert!(html.contains("Auditing is unavailable"), "{html}");
    assert!(!html.contains("cold-start-secret"), "{html}");
    assert!(w.kv.state.value_reads().is_empty());

    // Once the DCR role is fixed, the startup event confirms and reveals work.
    *ingest.state.always.lock().unwrap() = None;
    until("recovered", || !sink.degraded() && sink.health().sent >= 1).await;
    let (h_status, h_body) = health(&w).await;
    assert_eq!(h_status, StatusCode::OK, "{h_body}");
    assert!(h_body.starts_with("status=ok\n"), "{h_body}");
    let ok = w.post("/v/kv-test/secrets/db-password/reveal", &[]).await;
    assert_eq!(ok.status(), StatusCode::OK);
    sink.shutdown().await;
}

/// On a cold start with `KEYRING_AUDIT_REQUIRED=true`, a permanent rejection
/// (`400` bad schema/stream or `404` missing DCR) must immediately mark
/// `/healthz/audit` degraded (503) and refuse reveals, and must automatically
/// re-probe and recover on its own once the DCR is fixed even with no traffic.
#[tokio::test]
async fn audit_required_fails_closed_on_cold_start_400_and_404_and_recovers_automatically() {
    for bad_status in [400u16, 404u16] {
        let ingest = ingestion::start().await;
        *ingest.state.always.lock().unwrap() = Some(bad_status);
        let identity = support::start_identity().await;
        let mut settings = sink_settings(&ingest, &identity);
        settings.push(("KEYRING_AUDIT_REQUIRED", "true".into()));
        let w = support::world_configured(settings, |c| {
            c.audit_sink.as_mut().unwrap().tuning = Tuning {
                flush_every: Duration::from_secs(5),
                degraded_after: Duration::from_secs(60),
                backoff_first: Duration::from_millis(40),
                backoff_max: Duration::from_millis(80),
                ..Tuning::default()
            };
        })
        .await;
        w.kv.state.put("db-password", "cold-start-rejected-secret");

        keyring::audit::settings_applied(&w.state);
        let sink = w.state.audit_sink.as_ref().unwrap();
        until("rejected on cold start", || {
            sink.health().failed_attempts >= 2
        })
        .await;

        assert_eq!(
            sink.health().dropped_rejected,
            0,
            "retrying the kept startup row must not inflate dropped_rejected"
        );
        assert!(
            sink.degraded(),
            "status {bad_status} must degrade cold start"
        );
        let (h_status, h_body) = health(&w).await;
        assert_eq!(
            h_status,
            StatusCode::SERVICE_UNAVAILABLE,
            "status {bad_status}: {h_body}"
        );
        assert!(
            h_body.starts_with("status=degraded\n"),
            "status {bad_status}: {h_body}"
        );

        let res = w.post("/v/kv-test/secrets/db-password/reveal", &[]).await;
        assert_eq!(
            res.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{bad_status}"
        );
        let html = support::body_text(res).await;
        assert!(html.contains("Auditing is unavailable"), "{html}");
        assert!(!html.contains("cold-start-rejected-secret"), "{html}");
        assert!(w.kv.state.value_reads().is_empty());

        // Fix the DCR without sending any user traffic: the background startup
        // re-probe must recover the sink automatically and deliver settings.applied
        // without counting it as lost.
        *ingest.state.always.lock().unwrap() = None;
        until("auto-recovered without traffic", || {
            !sink.degraded() && sink.health().sent >= 1
        })
        .await;
        assert!(
            ingest
                .state
                .rows()
                .iter()
                .any(|r| r["Action"] == "settings.applied"),
            "startup row must be delivered once the DCR recovers"
        );
        let (h_status, h_body) = health(&w).await;
        assert_eq!(h_status, StatusCode::OK, "status {bad_status}: {h_body}");
        assert!(
            h_body.starts_with("status=ok\n"),
            "status {bad_status}: {h_body}"
        );
        let ok = w.post("/v/kv-test/secrets/db-password/reveal", &[]).await;
        assert_eq!(ok.status(), StatusCode::OK, "{bad_status}");
        sink.shutdown().await;
    }
}

/// If the startup `settings.applied` row is rejected once on cold start and
/// another event arrives before the next probe succeeds, `settings.applied` is
/// still at the front of the queue and both rows are delivered in order.
#[tokio::test]
async fn cold_start_startup_row_is_not_lost_when_another_event_arrives_before_probe() {
    let ingest = ingestion::start().await;
    ingest.state.script.lock().unwrap().push_back((404, None));
    let identity = support::start_identity().await;
    let settings = sink_settings(&ingest, &identity);
    let w = support::world_configured(settings, |c| {
        c.audit_sink.as_mut().unwrap().tuning = Tuning {
            flush_every: Duration::from_secs(5),
            degraded_after: Duration::from_secs(60),
            backoff_first: Duration::from_millis(80),
            backoff_max: Duration::from_millis(160),
            ..Tuning::default()
        };
    })
    .await;

    keyring::audit::settings_applied(&w.state);
    let sink = w.state.audit_sink.as_ref().unwrap();
    until("first probe failed", || sink.health().failed_attempts == 1).await;
    // Queue another event while the startup row is waiting for its probe retry.
    sink.enqueue(&event(7));
    until("both delivered", || sink.health().sent == 2).await;
    assert_eq!(sink.health().dropped_rejected, 0);
    let rows = ingest.state.rows();
    assert_eq!(rows[0]["Action"], "settings.applied", "{rows:#?}");
    assert_eq!(rows[1]["ItemName"], "item-7", "{rows:#?}");
    sink.shutdown().await;
}

/// While the first startup probe is still in flight, `/healthz/audit` and
/// `reserve()` agree: health reports `503 status=degraded` and sensitive reads
/// fail closed until the first HTTP 204 arrives.
#[tokio::test]
async fn startup_probe_pending_marks_healthz_degraded_and_refuses_reserve() {
    let ingest = ingestion::start().await;
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    *ingest.state.pause.lock().unwrap() = Some((entered_tx, release_rx));

    let identity = support::start_identity().await;
    let mut settings = sink_settings(&ingest, &identity);
    settings.push(("KEYRING_AUDIT_REQUIRED", "true".into()));
    let w = support::world_configured(settings, |c| {
        c.audit_sink.as_mut().unwrap().tuning = Tuning {
            flush_every: Duration::from_secs(5),
            degraded_after: Duration::from_secs(60),
            ..Tuning::default()
        };
    })
    .await;
    w.kv.state.put("db-password", "pending-probe-secret");

    keyring::audit::settings_applied(&w.state);
    tokio::time::timeout(Duration::from_secs(5), entered_rx)
        .await
        .expect("startup probe entered ingestion")
        .unwrap();

    let sink = w.state.audit_sink.as_ref().unwrap();
    assert!(
        sink.degraded(),
        "pending startup probe must report degraded"
    );
    let (h_status, h_body) = health(&w).await;
    assert_eq!(h_status, StatusCode::SERVICE_UNAVAILABLE, "{h_body}");
    assert!(h_body.starts_with("status=degraded\n"), "{h_body}");
    let res = w.post("/v/kv-test/secrets/db-password/reveal", &[]).await;
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(w.kv.state.value_reads().is_empty());

    // Release the 204 response: both health and reveals flip to ok.
    let _ = release_tx.send(());
    until("confirmed", || !sink.degraded() && sink.health().sent >= 1).await;
    let (h_status, h_body) = health(&w).await;
    assert_eq!(h_status, StatusCode::OK, "{h_body}");
    assert!(h_body.starts_with("status=ok\n"), "{h_body}");
    assert_eq!(
        w.post("/v/kv-test/secrets/db-password/reveal", &[])
            .await
            .status(),
        StatusCode::OK
    );
    sink.shutdown().await;
}

/// A short 400/413 on a 20-row batch must NOT drop the other 19 rows: put the
/// whole batch back, probe with the first row, then halve any sub-batch refused
/// again (for example a proxy body limit) so every row is delivered with zero
/// loss.
#[tokio::test]
async fn short_refusal_and_proxy_batch_limit_deliver_every_row_without_loss() {
    // 1. One transient 400 on a batch of 20 delivers all 20 rows with 0 lost.
    let r = rig(Tuning {
        flush_every: Duration::from_millis(80),
        batch_max: 20,
        ..quick()
    })
    .await;
    r.sink.enqueue(&event(999));
    until("baseline", || r.sink.health().sent == 1).await;

    r.ingest.state.script.lock().unwrap().push_back((400, None));
    for n in 0..20 {
        r.sink.enqueue(&event(n));
    }
    until("all 20 delivered", || r.sink.health().sent == 21).await;
    assert_eq!(r.sink.health().dropped_rejected, 0);
    assert!(!r.sink.degraded());
    r.sink.shutdown().await;

    // 2. Proxy body limit: any batch of > 2 rows gets 413, <= 2 gets 204.
    // Every row must still arrive via batch halving with zero loss.
    let r = rig(Tuning {
        flush_every: Duration::from_millis(80),
        batch_max: 20,
        ..quick()
    })
    .await;
    r.sink.enqueue(&event(999));
    until("baseline", || r.sink.health().sent == 1).await;

    *r.ingest.state.reject_if.lock().unwrap() =
        Some(Box::new(|rows| (rows.len() > 2).then_some(413)));
    for n in 0..20 {
        r.sink.enqueue(&event(n));
    }
    until("all 20 halved and delivered", || r.sink.health().sent == 21).await;
    assert_eq!(r.sink.health().dropped_rejected, 0);
    assert!(!r.sink.degraded());
    r.sink.shutdown().await;
}

/// One permanently refused poison row mixed with good rows (or alone on an
/// idle healthy site) is isolated and dropped ONCE while all good rows arrive,
/// without closing the idle healthy site for 60 seconds.
#[tokio::test]
async fn one_poison_row_is_isolated_and_dropped_once_on_busy_and_idle_sites() {
    let is_poison = |rows: &[serde_json::Value]| {
        rows.iter()
            .any(|row| row["ItemName"] == "poison-secret")
            .then_some(400)
    };

    // 1. Busy site: 1 poison row inside a batch of 5. The 4 good rows must
    // arrive immediately after isolating and dropping the poison row once.
    let r = rig(Tuning {
        flush_every: Duration::from_millis(80),
        batch_max: 5,
        degraded_after: Duration::from_secs(60),
        ..quick()
    })
    .await;
    r.sink.enqueue(&event(999));
    until("baseline", || r.sink.health().sent == 1).await;
    *r.ingest.state.reject_if.lock().unwrap() = Some(Box::new(is_poison));

    for n in 0..5 {
        let mut ev = event(n);
        if n == 2 {
            ev.item_name = Some("poison-secret".into());
        }
        r.sink.enqueue(&ev);
    }
    until("4 good rows delivered and 1 poison dropped", || {
        r.sink.health().sent == 5 && r.sink.health().dropped_rejected == 1 && !r.sink.degraded()
    })
    .await;
    let names = item_names(&r);
    for good in ["item-0", "item-1", "item-3", "item-4"] {
        assert!(names.contains(&good.to_owned()), "{names:?}");
    }
    assert!(!names.contains(&"poison-secret".to_owned()), "{names:?}");
    r.sink.shutdown().await;

    // 2. Idle healthy site: ONLY the poison row arrives, with no further user
    // traffic. After a few refusals, the sink probes with a fresh harmless row,
    // drops the poison row once, and stays healthy without degrading.
    let r = rig(Tuning {
        flush_every: Duration::from_secs(5),
        degraded_after: Duration::from_millis(400),
        backoff_first: Duration::from_millis(30),
        backoff_max: Duration::from_millis(60),
        ..quick()
    })
    .await;
    r.sink.enqueue(&event(999));
    r.sink.flush_now();
    until("baseline", || r.sink.health().sent == 1).await;
    *r.ingest.state.reject_if.lock().unwrap() = Some(Box::new(is_poison));

    let mut poison = event(1);
    poison.item_name = Some("poison-secret".into());
    r.sink.enqueue(&poison);
    r.sink.flush_now();
    until("poison dropped via idle endpoint probe", || {
        r.sink.health().dropped_rejected == 1 && !r.sink.degraded()
    })
    .await;
    // Wait past degraded_after to prove the idle site stays healthy.
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert!(!r.sink.degraded(), "idle healthy site must not close");
    assert_eq!(r.sink.health().dropped_rejected, 1);
    r.sink.shutdown().await;
}

/// 1. `failing` (and therefore `degraded` once past `degraded_after`) must NOT
///    clear on the first single-row probe 204 — it stays set until the entire
///    refused batch is settled.
/// 2. Dropping a reveal record increments `dropped_protected`, prints
///    `dropped_protected=1` on `/healthz/audit`, and immediately emails
///    `KEYRING_NOTIFY_ADMINS` via `HealthWatch` without waiting 5 minutes even
///    when the sink is not degraded.
#[tokio::test]
async fn failing_waits_for_full_batch_settlement_and_dropped_reveal_alarms_immediately() {
    // Part 1: failing stays set until all 4 rows of the refused batch settle.
    let r = rig(Tuning {
        flush_every: Duration::from_millis(50),
        batch_max: 4,
        degraded_after: Duration::from_millis(120),
        backoff_first: Duration::from_millis(40),
        backoff_max: Duration::from_millis(60),
        ..quick()
    })
    .await;
    r.sink.enqueue(&event(999));
    until("baseline", || r.sink.health().sent == 1).await;

    // Refuse the 4-row batch and keep refusing long enough to cross degraded_after.
    *r.ingest.state.always.lock().unwrap() = Some(400);
    for n in 0..4 {
        r.sink.enqueue(&event(n));
    }
    until("degraded on refused 4-row batch", || r.sink.degraded()).await;

    // Now allow the 1-row probe (item-0) to succeed, and pause the very next
    // request (the halved sub-batch for item-1..item-2) BEFORE it returns 204.
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let pause_holder = Arc::new(std::sync::Mutex::new(Some((entered_tx, release_rx))));
    let ingest_state = r.ingest.state.clone();
    *r.ingest.state.always.lock().unwrap() = None;
    *r.ingest.state.reject_if.lock().unwrap() = Some(Box::new(move |rows| {
        if rows.len() == 1 && rows[0]["ItemName"] == "item-0" {
            // Arm the pause for the next request (sub-batch after probe).
            if let Some(p) = pause_holder.lock().unwrap().take() {
                *ingest_state.pause.lock().unwrap() = Some(p);
            }
        }
        None
    }));

    tokio::time::timeout(Duration::from_secs(5), entered_rx)
        .await
        .expect("sub-batch entered ingestion after first-row probe")
        .unwrap();
    // Row 0 succeeded (sent == 2), yet the refused 4-row batch is NOT settled:
    // the sink MUST still be degraded!
    assert!(r.sink.health().sent >= 2);
    assert!(
        r.sink.degraded(),
        "first-row probe 204 must not clear failing before the refused batch is settled"
    );

    let _ = release_tx.send(());
    until("entire 4-row batch settled", || {
        r.sink.health().sent == 5 && !r.sink.degraded()
    })
    .await;
    assert_eq!(r.sink.health().dropped_rejected, 0);
    r.sink.shutdown().await;

    // Part 2: dropping a reveal record increments dropped_protected, appears
    // on /healthz/audit, and immediately triggers a HealthWatch admin email
    // without waiting 5 minutes even when degraded == false.
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let acs = support::acs::start().await;
    let mut extra = sink_settings(&ingest, &identity);
    extra.extend([
        (
            "KEYRING_NOTIFY_ACS_ENDPOINT",
            "https://keyring-test.australia.communication.azure.com".to_owned(),
        ),
        (
            "KEYRING_NOTIFY_SENDER",
            "DoNotReply@mail.example.com".to_owned(),
        ),
        ("KEYRING_NOTIFY_ADMINS", "ops@example.com".to_owned()),
        ("KEYRING_NOTIFY_TYPES", "health".to_owned()),
        ("KEYRING_TEST_NOTIFY_ACS_URL", acs.url()),
    ]);
    let w = sink_world_with(extra).await;
    let sink = w.state.audit_sink.clone().unwrap();

    sink.enqueue(&event(999));
    until("baseline confirmed", || sink.health().sent == 1).await;

    *ingest.state.reject_if.lock().unwrap() = Some(Box::new(|rows| {
        rows.iter()
            .any(|row| row["ItemName"] == "poison-reveal")
            .then_some(400)
    }));
    let mut poison_reveal = AuditEvent::new(Action::SecretReveal, Outcome::Success);
    poison_reveal.item_name = Some("poison-reveal".into());
    sink.enqueue(&poison_reveal);
    sink.enqueue(&event(2));

    until("poison reveal isolated and dropped once", || {
        sink.health().dropped_protected == 1
            && sink.health().dropped_rejected == 1
            && sink.health().sent == 2
            && !sink.degraded()
    })
    .await;

    let (status, body) = health(&w).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("dropped_protected=1\n"), "{body}");

    // One immediate HealthWatch tick (no 5-minute wait, sink not degraded)
    // must email KEYRING_NOTIFY_ADMINS immediately.
    let health_watch = w
        .state
        .health
        .as_ref()
        .expect("health watch enabled with health notify type");
    health_watch.tick();
    until("protected-drop alarm email delivered", || {
        !acs.state.attempts().is_empty()
    })
    .await;
    let sent = acs.state.attempts();
    assert_eq!(sent.len(), 1);
    let body_text = sent[0].body["content"]["plainText"]
        .as_str()
        .unwrap_or_default();
    assert!(
        body_text.contains("Protected audit records were dropped from Keyring's audit sink"),
        "{body_text}"
    );
    assert!(acs.state.violations().is_empty());
    sink.shutdown().await;
    w.state.notifier.as_ref().unwrap().shutdown().await;
}

/// A collection rule that refuses only rows carrying reveal columns (while
/// accepting sign-in rows or nearly empty rows) must NOT treat the reveal as
/// poisonous: the endpoint check uses a reveal-shaped `audit.sink_probe` row,
/// so the broken rule refuses the probe too, drops nothing, degrades, and
/// closes `KEYRING_AUDIT_REQUIRED=true` reveals until fixed.
#[tokio::test]
async fn rule_refusing_only_reveal_columns_closes_audit_required_without_dropping() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let w = sink_world(&ingest, &identity, true).await;
    w.kv.state.put("db-password", "reveal-rule-secret");
    let sink = w.state.audit_sink.clone().unwrap();

    // Establish the sink with a non-reveal event first.
    let mut baseline = AuditEvent::new(Action::SessionSignIn, Outcome::Success);
    baseline.actor_oid = Some(OID_A.into());
    sink.enqueue(&baseline);
    until("baseline confirmed", || sink.health().sent == 1).await;

    // Broken / outdated DCR: refuses any row carrying reveal-specific columns
    // (Vault / ItemName / ItemVersion / KvRequestId / Reason / Ticket), while
    // accepting plain sign-in rows or nearly empty rows.
    *ingest.state.reject_if.lock().unwrap() = Some(Box::new(|rows| {
        rows.iter()
            .any(|row| {
                row.get("Vault").is_some()
                    || row.get("ItemName").is_some()
                    || row.get("ItemVersion").is_some()
                    || row.get("KvRequestId").is_some()
                    || row.get("Reason").is_some()
                    || row.get("Ticket").is_some()
            })
            .then_some(400)
    }));

    // Enqueue a full reveal row followed by a plain sign-in row (rows[1]).
    let mut rev = AuditEvent::new(Action::SecretReveal, Outcome::Success);
    rev.actor_oid = Some(OID_A.into());
    rev.actor_tid = Some(support::TENANT.into());
    rev.actor_upn = Some("ana@example.com".into());
    rev.session_ref = Some("sess-1".into());
    rev.client_ip = Some("192.0.2.10".into());
    rev.user_agent = Some("test-browser".into());
    rev.vault = Some("kv-test".into());
    rev.item_kind = Some("secret");
    rev.item_name = Some("db-password".into());
    rev.item_version = Some("v1".into());
    rev.kv_request_id = Some("00000000-0000-4000-8000-0000000000aa".into());
    rev.reason = Some("incident check".into());
    rev.ticket = Some("INC-42".into());
    let mut sign_in = AuditEvent::new(Action::SessionSignIn, Outcome::Success);
    sign_in.actor_oid = Some(OID_B.into());
    sink.enqueue(&rev);
    sink.enqueue(&sign_in);

    // Must degrade and close required auditing with ZERO drops.
    until("degraded without dropping reveal", || {
        sink.degraded() || sink.health().dropped_rejected > 0
    })
    .await;
    assert_eq!(
        sink.health().dropped_rejected,
        0,
        "reveal must not be dropped when rule refuses reveal columns"
    );
    assert_eq!(sink.health().dropped_protected, 0);
    assert!(sink.degraded());

    let blocked = w.post("/v/kv-test/secrets/db-password/reveal", &[]).await;
    assert_eq!(blocked.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(w.kv.state.value_reads().is_empty());

    // Once the rule is fixed, every queued event arrives cleanly.
    *ingest.state.reject_if.lock().unwrap() = None;
    until("all queued rows delivered after rule fix", || {
        !sink.degraded() && sink.health().sent >= 4
    })
    .await;
    assert_eq!(sink.health().dropped_rejected, 0);
    assert_eq!(sink.health().dropped_protected, 0);
    assert!(
        ingest
            .state
            .rows()
            .iter()
            .any(|row| row["Action"] == "secret.reveal" && row["ItemName"] == "db-password")
    );
    sink.shutdown().await;
}

/// If a short outage ends while the endpoint check is retrying (400, 400, 503,
/// then 204), the sink must re-try `rows[0]` alone once more before dropping
/// it, so a good reveal is never lost.
#[tokio::test]
async fn outage_ending_during_endpoint_check_does_not_drop_a_good_reveal() {
    let r = rig(quick()).await;
    r.sink.enqueue(&event(999));
    until("baseline confirmed", || r.sink.health().sent == 1).await;

    r.ingest
        .state
        .script
        .lock()
        .unwrap()
        .extend([(400, None), (400, None), (503, None)]);
    r.sink.enqueue(&event(0));
    until("row settled", || {
        r.sink.health().sent == 2 || r.sink.health().dropped_rejected > 0
    })
    .await;
    assert_eq!(
        r.sink.health().dropped_rejected,
        0,
        "good reveal must not be dropped when outage ended during endpoint check"
    );
    assert_eq!(r.sink.health().dropped_protected, 0);
    assert_eq!(r.sink.health().sent, 2);
    assert!(
        r.ingest
            .state
            .rows()
            .iter()
            .any(|row| row["Action"] == "secret.reveal" && row["ItemName"] == "item-0")
    );
    assert!(
        r.ingest
            .state
            .rows()
            .iter()
            .any(|row| row["Action"] == "audit.sink_probe"),
        "endpoint probe must use its own audit.sink_probe action name"
    );
    assert!(
        !r.ingest
            .state
            .rows()
            .iter()
            .any(|row| row["Action"] == "settings.applied"),
        "endpoint probe must not masquerade as settings.applied"
    );
    r.sink.shutdown().await;
}

/// A collection rule that refuses only rows carrying share / role / reveal-limit
/// columns (while accepting plain reveals) must also refuse the full-schema
/// `audit.sink_probe` row, drop nothing, and close `KEYRING_AUDIT_REQUIRED=true`.
#[tokio::test]
async fn rule_refusing_only_share_columns_closes_audit_required_without_dropping() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let w = sink_world(&ingest, &identity, true).await;
    w.kv.state.put("db-password", "share-rule-secret");
    let sink = w.state.audit_sink.clone().unwrap();

    // Establish the sink first.
    sink.enqueue(&event(999));
    until("baseline confirmed", || sink.health().sent == 1).await;

    // Broken / outdated DCR: refuses only rows carrying share columns
    // (SharePrincipalId / SharePrincipalType / ShareUntil / SharePath).
    *ingest.state.reject_if.lock().unwrap() = Some(Box::new(|rows| {
        rows.iter()
            .any(|row| {
                row.get("SharePrincipalId").is_some()
                    || row.get("SharePrincipalType").is_some()
                    || row.get("ShareUntil").is_some()
                    || row.get("SharePath").is_some()
            })
            .then_some(400)
    }));

    let mut share = AuditEvent::new(Action::ShareGrant, Outcome::Success);
    share.actor_oid = Some(OID_A.into());
    share.vault = Some("kv-test".into());
    share.item_name = Some("db-password".into());
    share.role = Some("4633458b-17de-408a-b874-0445c86b69e6".into());
    share.role_scope = Some("/subscriptions/sub/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv-test/secrets/db-password".into());
    share.share_principal_id = Some(OID_B.into());
    share.share_principal_type = Some("user");
    share.share_until = Some("2099-01-01".into());
    share.share_path = Some("plain");
    sink.enqueue(&share);

    until("degraded without dropping share grant", || {
        sink.degraded() || sink.health().dropped_rejected > 0
    })
    .await;
    assert_eq!(
        sink.health().dropped_rejected,
        0,
        "share grant must not be dropped when rule refuses share columns"
    );
    assert_eq!(sink.health().dropped_protected, 0);
    assert!(sink.degraded());

    let blocked = w.post("/v/kv-test/secrets/db-password/reveal", &[]).await;
    assert_eq!(blocked.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(w.kv.state.value_reads().is_empty());

    // Once the rule is fixed, the queued share grant arrives with zero loss.
    *ingest.state.reject_if.lock().unwrap() = None;
    until("share grant delivered after rule fix", || {
        !sink.degraded() && sink.health().sent >= 2
    })
    .await;
    assert_eq!(sink.health().dropped_rejected, 0);
    assert_eq!(sink.health().dropped_protected, 0);
    assert!(
        ingest
            .state
            .rows()
            .iter()
            .any(|row| row["Action"] == "share.grant" && row["SharePrincipalId"] == OID_B)
    );
    sink.shutdown().await;
}

/// Sequence: 400, 400, probe 204, retest 503 (waits inside deliver), then a
/// short 400, then accepted: after any retry wait during retest, the sink must
/// put the row back and start counting from zero rather than dropping a good
/// reveal.
#[tokio::test]
async fn retest_after_retry_wait_resets_count_and_does_not_drop_good_reveal() {
    let r = rig(quick()).await;
    r.sink.enqueue(&event(999));
    until("baseline confirmed", || r.sink.health().sent == 1).await;

    r.ingest.state.script.lock().unwrap().extend([
        (400, None), // rows[0] refusal 1
        (400, None), // rows[0] refusal 2 -> CheckEndpoint
        (204, None), // probe accepted -> RetestFront
        (503, None), // retest hits transient outage and waits
        (400, None), // short 400 right after wait -> must NOT drop!
    ]);
    r.sink.enqueue(&event(0));
    until("row settled", || {
        r.sink.health().sent == 2 || r.sink.health().dropped_rejected > 0
    })
    .await;
    assert_eq!(
        r.sink.health().dropped_rejected,
        0,
        "good reveal must not be dropped when retest had to wait on 503 before a 400"
    );
    assert_eq!(r.sink.health().dropped_protected, 0);
    assert_eq!(r.sink.health().sent, 2);
    assert!(
        r.ingest
            .state
            .rows()
            .iter()
            .any(|row| row["Action"] == "secret.reveal" && row["ItemName"] == "item-0")
    );
    r.sink.shutdown().await;
}

/// During shutdown, a refused multi-row batch (e.g. a proxy 413 body limit)
/// must be halved and delivered within `shutdown_grace` rather than dropped
/// whole.
#[tokio::test]
async fn shutdown_halves_refused_batch_instead_of_dropping_whole() {
    let r = rig(Tuning {
        flush_every: Duration::from_secs(3600),
        batch_max: 20,
        backoff_first: Duration::from_secs(60),
        backoff_max: Duration::from_secs(60),
        shutdown_grace: Duration::from_secs(3),
        ..quick()
    })
    .await;
    *r.ingest.state.reject_if.lock().unwrap() =
        Some(Box::new(|rows| (rows.len() > 2).then_some(413)));
    for n in 0..20 {
        r.sink.enqueue(&event(n));
    }
    r.sink.shutdown().await;
    let h = r.sink.health();
    assert_eq!(
        h.dropped_rejected, 0,
        "shutdown must halve refused batch: {h:?}"
    );
    assert_eq!(h.dropped_protected, 0, "{h:?}");
    assert_eq!(h.dropped_at_shutdown, 0, "{h:?}");
    assert_eq!(h.sent, 20, "{h:?}");
    assert_eq!(r.ingest.state.rows().len(), 20);
}

/// After isolating and dropping one poison row from a large batch, the recovery
/// batch size must double on each accepted batch instead of draining the rest
/// of the queue one by one while `failing` is set.
#[tokio::test]
async fn batch_size_grows_back_after_isolating_poison_row() {
    let r = rig(Tuning {
        flush_every: Duration::from_millis(50),
        batch_max: 64,
        degraded_after: Duration::from_secs(60),
        ..quick()
    })
    .await;
    r.sink.enqueue(&event(999));
    until("baseline confirmed", || r.sink.health().sent == 1).await;

    *r.ingest.state.reject_if.lock().unwrap() = Some(Box::new(|rows| {
        rows.iter()
            .any(|row| row["ItemName"] == "poison-secret")
            .then_some(400)
    }));

    for n in 0..64 {
        let mut ev = event(n);
        if n == 10 {
            ev.item_name = Some("poison-secret".into());
        }
        r.sink.enqueue(&ev);
    }

    until("all 63 good rows delivered and 1 poison dropped", || {
        r.sink.health().sent == 64 && r.sink.health().dropped_rejected == 1 && !r.sink.degraded()
    })
    .await;
    let accepted_calls = r.ingest.state.accepted.lock().unwrap().len();
    assert!(
        accepted_calls <= 20,
        "batch size must grow back by doubling after poison isolation; took {accepted_calls} accepted calls for 63 good rows"
    );
    r.sink.shutdown().await;
}

/// A protected audit record that is in flight on a hung ingestion request when
/// `shutdown_grace` expires must be counted in `dropped_protected` (and raise
/// an alarm), not only as an ordinary shutdown drop.
#[tokio::test]
async fn in_flight_protected_row_at_hung_shutdown_counts_as_dropped_protected() {
    let r = rig(Tuning {
        flush_every: Duration::from_millis(30),
        shutdown_grace: Duration::from_millis(200),
        ..quick()
    })
    .await;
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (_release_tx, release_rx) = tokio::sync::oneshot::channel();
    *r.ingest.state.pause.lock().unwrap() = Some((entered_tx, release_rx));

    r.sink.enqueue(&event(1));
    tokio::time::timeout(Duration::from_secs(5), entered_rx)
        .await
        .expect("reveal entered ingestion")
        .unwrap();
    assert_eq!(r.sink.health().in_flight, 1);
    assert_eq!(r.sink.health().queued, 0);

    r.sink.shutdown().await;
    let h = r.sink.health();
    assert_eq!(h.dropped_at_shutdown, 1, "{h:?}");
    assert_eq!(
        h.dropped_protected, 1,
        "in-flight protected row lost on hung shutdown must increment dropped_protected: {h:?}"
    );
}

/// If `audit_sink.shutdown()` drops a protected audit record (for example
/// because ingestion is unreachable or hung past `shutdown_grace`),
/// `shutdown_background` still delivers the protected-drop health email to
/// `KEYRING_NOTIFY_ADMINS` before closing the notifier.
#[tokio::test]
async fn shutdown_background_emails_admins_when_sink_drops_protected_row_at_shutdown() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let acs = support::acs::start().await;
    let mut extra = sink_settings(&ingest, &identity);
    extra.extend([
        (
            "KEYRING_NOTIFY_ACS_ENDPOINT",
            "https://keyring-test.australia.communication.azure.com".to_owned(),
        ),
        (
            "KEYRING_NOTIFY_SENDER",
            "DoNotReply@mail.example.com".to_owned(),
        ),
        ("KEYRING_NOTIFY_ADMINS", "ops@example.com".to_owned()),
        ("KEYRING_NOTIFY_TYPES", "health".to_owned()),
        ("KEYRING_TEST_NOTIFY_ACS_URL", acs.url()),
    ]);
    let w = support::world_configured(extra, |c| {
        c.audit_sink.as_mut().unwrap().tuning = Tuning {
            flush_every: Duration::from_secs(3600),
            shutdown_grace: Duration::from_millis(200),
            ..quick()
        };
    })
    .await;
    let sink = w.state.audit_sink.clone().unwrap();
    *ingest.state.always.lock().unwrap() = Some(503);
    sink.enqueue(&event(1));

    keyring::shutdown_background(
        w.state.health.clone(),
        w.state.activity.clone(),
        w.state.notifier.clone(),
        w.state.audit_sink.clone(),
    )
    .await;

    assert_eq!(sink.health().dropped_protected, 1);
    let sent = acs.state.attempts();
    assert_eq!(sent.len(), 1, "shutdown protected drop must email admins");
    let body_text = sent[0].body["content"]["plainText"]
        .as_str()
        .unwrap_or_default();
    assert!(
        body_text.contains("Protected audit records were dropped from Keyring's audit sink"),
        "{body_text}"
    );
    assert!(acs.state.violations().is_empty());
}

/// During `shutdown_background`, `Notifier::shutdown()` must finish BEFORE
/// `AuditSink::shutdown()` closes the sink so `notify.sent` (`status_unknown`
/// on a pending poll) and `notify.failed` (on a 503-failing mail service)
/// arrive at Log Analytics ingestion rather than being lost to stdout only.
#[tokio::test]
async fn shutdown_background_delivers_notify_audit_rows_on_pending_poll_and_503_mail() {
    // Case A: healthy mail service with a result poll still pending at shutdown.
    {
        let ingest = ingestion::start().await;
        let identity = support::start_identity().await;
        let acs = support::acs::start().await;
        *acs.state.poll_after.lock().unwrap() = 5;
        acs.state
            .statuses
            .lock()
            .unwrap()
            .extend(["Running", "Running", "Running"]);

        let mut extra = sink_settings(&ingest, &identity);
        extra.extend([
            (
                "KEYRING_NOTIFY_ACS_ENDPOINT",
                "https://keyring-test.australia.communication.azure.com".to_owned(),
            ),
            (
                "KEYRING_NOTIFY_SENDER",
                "DoNotReply@mail.example.com".to_owned(),
            ),
            ("KEYRING_NOTIFY_ADMINS", "ops@example.com".to_owned()),
            ("KEYRING_NOTIFY_TYPES", "health".to_owned()),
            ("KEYRING_TEST_NOTIFY_ACS_URL", acs.url()),
        ]);
        let w = support::world_configured(extra, |c| {
            c.audit_sink.as_mut().unwrap().tuning = quick();
            c.notify.as_mut().unwrap().tuning.shutdown_grace = Duration::from_secs(1);
            c.notify.as_mut().unwrap().tuning.poll_wait_max = Duration::from_secs(5);
            c.notify.as_mut().unwrap().tuning.poll_wait_default = Duration::from_secs(5);
        })
        .await;
        w.state
            .health
            .as_ref()
            .unwrap()
            .emergency_sign_in(std::time::SystemTime::now());
        until("ACS accepted email", || !acs.state.attempts().is_empty()).await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        keyring::shutdown_background(
            w.state.health.clone(),
            w.state.activity.clone(),
            w.state.notifier.clone(),
            w.state.audit_sink.clone(),
        )
        .await;

        let rows = ingest.state.rows();
        assert!(
            rows.iter()
                .any(|r| r["Action"] == "notify.sent" && r["ReasonCode"] == "status_unknown"),
            "pending-poll notify.sent (status_unknown) must reach ingestion before sink closes: {rows:#?}"
        );
    }

    // Case B: mail service returning 503 so email cannot send before shutdown_grace.
    {
        let ingest = ingestion::start().await;
        let identity = support::start_identity().await;
        let acs = support::acs::start().await;
        for _ in 0..30 {
            acs.state
                .script
                .lock()
                .unwrap()
                .push_back(support::acs::Answer::Status(503, None));
        }

        let mut extra = sink_settings(&ingest, &identity);
        extra.extend([
            (
                "KEYRING_NOTIFY_ACS_ENDPOINT",
                "https://keyring-test.australia.communication.azure.com".to_owned(),
            ),
            (
                "KEYRING_NOTIFY_SENDER",
                "DoNotReply@mail.example.com".to_owned(),
            ),
            ("KEYRING_NOTIFY_ADMINS", "ops@example.com".to_owned()),
            ("KEYRING_NOTIFY_TYPES", "health".to_owned()),
            ("KEYRING_TEST_NOTIFY_ACS_URL", acs.url()),
        ]);
        let w = support::world_configured(extra, |c| {
            c.audit_sink.as_mut().unwrap().tuning = quick();
            c.notify.as_mut().unwrap().tuning.shutdown_grace = Duration::from_millis(250);
            c.notify.as_mut().unwrap().tuning.backoff_first = Duration::from_millis(50);
            c.notify.as_mut().unwrap().tuning.backoff_max = Duration::from_millis(100);
        })
        .await;
        w.state
            .health
            .as_ref()
            .unwrap()
            .emergency_sign_in(std::time::SystemTime::now());
        until("ACS saw 503 attempt", || !acs.state.attempts().is_empty()).await;

        keyring::shutdown_background(
            w.state.health.clone(),
            w.state.activity.clone(),
            w.state.notifier.clone(),
            w.state.audit_sink.clone(),
        )
        .await;

        let rows = ingest.state.rows();
        assert!(
            rows.iter().any(|r| r["Action"] == "notify.failed"),
            "503-failing mail notify.failed must reach ingestion before sink closes: {rows:#?}"
        );
    }
}

/// Four consecutive poison rows ahead of good rows at shutdown must NOT grow
/// `shutdown_backoff` into throwing away the good rows when the endpoint
/// accepts the probe.
#[tokio::test]
async fn shutdown_isolates_consecutive_poison_rows_without_dropping_good_rows() {
    let r = rig(Tuning {
        flush_every: Duration::from_secs(3600),
        batch_max: 20,
        backoff_first: Duration::from_secs(1),
        backoff_max: Duration::from_secs(10),
        shutdown_grace: Duration::from_secs(3),
        ..quick()
    })
    .await;
    *r.ingest.state.reject_if.lock().unwrap() = Some(Box::new(|rows| {
        rows.iter()
            .any(|row| {
                row["ItemName"]
                    .as_str()
                    .is_some_and(|n| n.starts_with("poison-"))
            })
            .then_some(400)
    }));

    for n in 0..4 {
        let mut ev = event(n);
        ev.item_name = Some(format!("poison-{n}"));
        r.sink.enqueue(&ev);
    }
    for n in 0..4 {
        r.sink.enqueue(&event(n));
    }
    r.sink.shutdown().await;
    let h = r.sink.health();
    assert_eq!(h.dropped_rejected, 4, "{h:?}");
    assert_eq!(h.dropped_at_shutdown, 0, "{h:?}");
    assert_eq!(
        h.sent, 4,
        "all 4 good rows behind 4 consecutive poison rows must be delivered at shutdown: {h:?}"
    );
    let names = item_names(&r);
    for good in ["item-0", "item-1", "item-2", "item-3"] {
        assert!(names.contains(&good.to_owned()), "{names:?}");
    }
}

/// If `shutdown_grace` expires while a synthetic `audit.sink_probe` is hung in
/// flight, the probe must NOT be counted as a lost audit row in
/// `dropped_at_shutdown` (`in_flight == 0` for `EndpointCheck`).
#[tokio::test]
async fn hung_endpoint_probe_at_shutdown_does_not_count_as_lost_audit_row() {
    let r = rig(Tuning {
        flush_every: Duration::from_millis(30),
        backoff_first: Duration::from_millis(20),
        backoff_max: Duration::from_millis(40),
        shutdown_grace: Duration::from_millis(250),
        ..quick()
    })
    .await;
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (_release_tx, release_rx) = tokio::sync::oneshot::channel();
    let pause_holder = Arc::new(std::sync::Mutex::new(Some((entered_tx, release_rx))));
    let ingest_state = r.ingest.state.clone();
    // Refuse item-0 with 400 so the 2nd refusal triggers the synthetic probe,
    // and arm the pause right before the synthetic probe arrives.
    let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    *r.ingest.state.reject_if.lock().unwrap() = Some(Box::new(move |rows| {
        if rows.len() == 1 && rows[0]["ItemName"] == "item-0" {
            let n = seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if n == 1
                && let Some(p) = pause_holder.lock().unwrap().take()
            {
                *ingest_state.pause.lock().unwrap() = Some(p);
            }
            return Some(400);
        }
        None
    }));

    r.sink.enqueue(&event(0));
    tokio::time::timeout(Duration::from_secs(5), entered_rx)
        .await
        .expect("synthetic probe entered ingestion")
        .unwrap();

    r.sink.shutdown().await;
    let h = r.sink.health();
    assert_eq!(
        h.dropped_at_shutdown, 1,
        "synthetic probe hung at shutdown must not be counted as an extra lost audit row: {h:?}"
    );
    assert_eq!(h.dropped_protected, 1, "{h:?}");
}

/// Even when an earlier email hangs forever (`Answer::Never`) until
/// `Notifier::shutdown()` times out, a protected audit row dropped during
/// `AuditSink::shutdown()` still sends the final admin alarm as a standalone
/// attempt.
#[tokio::test]
async fn shutdown_final_alarm_still_arrives_when_earlier_mail_hung_with_never() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let acs = support::acs::start().await;
    // First email hangs forever; second (the standalone final shutdown alarm)
    // is accepted normally.
    acs.state
        .script
        .lock()
        .unwrap()
        .push_back(support::acs::Answer::Never);

    let mut extra = sink_settings(&ingest, &identity);
    extra.extend([
        (
            "KEYRING_NOTIFY_ACS_ENDPOINT",
            "https://keyring-test.australia.communication.azure.com".to_owned(),
        ),
        (
            "KEYRING_NOTIFY_SENDER",
            "DoNotReply@mail.example.com".to_owned(),
        ),
        ("KEYRING_NOTIFY_ADMINS", "ops@example.com".to_owned()),
        ("KEYRING_NOTIFY_TYPES", "health".to_owned()),
        ("KEYRING_TEST_NOTIFY_ACS_URL", acs.url()),
    ]);
    let w = support::world_configured(extra, |c| {
        c.audit_sink.as_mut().unwrap().tuning = Tuning {
            flush_every: Duration::from_secs(3600),
            shutdown_grace: Duration::from_millis(200),
            ..quick()
        };
        c.notify.as_mut().unwrap().tuning.shutdown_grace = Duration::from_millis(300);
    })
    .await;

    // Trigger a first email that hangs in ACS (`Answer::Never`).
    w.state
        .health
        .as_ref()
        .unwrap()
        .emergency_sign_in(std::time::SystemTime::now());
    until("first mail hung in ACS", || {
        !acs.state.attempts().is_empty()
    })
    .await;

    // Queue a protected reveal while ingestion is down so sink shutdown drops it.
    let sink = w.state.audit_sink.clone().unwrap();
    *ingest.state.always.lock().unwrap() = Some(503);
    sink.enqueue(&event(1));

    keyring::shutdown_background(
        w.state.health.clone(),
        w.state.activity.clone(),
        w.state.notifier.clone(),
        w.state.audit_sink.clone(),
    )
    .await;

    assert_eq!(sink.health().dropped_protected, 1);
    let attempts = acs.state.attempts();
    assert!(
        attempts.iter().any(|a| {
            a.body["content"]["plainText"]
                .as_str()
                .unwrap_or_default()
                .contains("Protected audit records were dropped from Keyring's audit sink")
        }),
        "final protected-drop alarm must still arrive after earlier hung mail: {attempts:#?}"
    );
    assert!(acs.state.violations().is_empty());
}
