//! Keyring's own audit events (`src/audit/mod.rs`): every audited route writes
//! exactly one, for every outcome, and the JSON field names are pinned.
//!
//! Not Key Vault's audit log, which `tests/integration/audit.rs` covers.
//!
//! One test in its own binary, like `no_secrets_in_logs`: `tracing` caches
//! whether a line is wanted, and tests running alongside without a
//! subscriber can switch lines off for this one.

mod support;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::Value;
use tower::ServiceExt;
use tracing_subscriber::layer::SubscriberExt;

/// POST routes that write no audit event, each with why. Nothing here
/// changes or reads anything in Key Vault. A new POST route must either go
/// through `audited(...)` in `src/routes/mod.rs` or be added here with a
/// reason.
const EXEMPT: &[(&str, &str)] = &[
    (
        "/generator",
        "makes a random value in memory; nothing in Key Vault",
    ),
    (
        "/v/{vault}/certificates/-/upload",
        "preview: reads the file and holds it in memory; nothing sent to Key Vault",
    ),
    (
        "/v/{vault}/certificates/-/upload/cancel",
        "forgets the file held in memory; nothing sent to Key Vault",
    ),
    (
        "/v/{vault}/secrets/-/import",
        "preview: reads the file of secrets and holds it in memory; only lists names in Key Vault, nothing written or read back",
    ),
    (
        "/v/{vault}/secrets/-/import/cancel",
        "forgets the file of secrets held in memory; nothing sent to Key Vault",
    ),
    (
        "/v/{vault}/secrets/-/bulk",
        "bulk change review: lists names and properties only; nothing written or read back",
    ),
    (
        "/v/{vault}/certificates/-/bulk",
        "bulk change review: lists names and properties only; nothing written",
    ),
    (
        "/v/{vault}/keys/-/bulk",
        "bulk change review: lists names and properties only; nothing written",
    ),
];

/// POST routes that write their own audit event instead of going through
/// `audited(...)`, each with the action and why. Covered by their own
/// tests.
const SELF_AUDITED: &[(&str, &str)] = &[(
    "/hooks/eventgrid",
    "notify.webhook, one per request that reaches the token check (bounded for bad tokens), written by the handler (no session, no form token); tests/integration/eventgrid_webhook.rs and tests/no_secrets_in_logs.rs",
)];

/// One route in `src/routes/mod.rs` that takes a POST.
#[derive(Debug)]
struct PostRoute {
    path: String,
    audited: bool,
}

/// Every route in the router that takes a POST, read from its source:
/// `audited(...)`, `post(...)` or `any(...)`. Routes in `vault_routes` are
/// nested under `/v/{vault}`.
fn post_routes() -> Vec<PostRoute> {
    let src = include_str!("../src/routes/mod.rs");
    let vault_start = src.find("fn vault_routes()").expect("vault_routes");
    let vault_end = src.find("pub fn router(").expect("router");
    let mut out = Vec::new();
    for (at, _) in src.match_indices(".route(") {
        // Skip the test module.
        if src[..at].contains("#[cfg(test)]") {
            continue;
        }
        let rest = &src[at + ".route(".len()..];
        // The route's own text, to its closing bracket.
        let mut depth = 1;
        let mut end = 0;
        for (i, c) in rest.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = i;
                        break;
                    }
                }
                _ => {}
            }
        }
        let body = &rest[..end];
        let q = body.find('"').expect("route path") + 1;
        let path = &body[q..q + body[q..].find('"').unwrap()];
        let audited = body.contains("audited(");
        let posts = audited || body.contains("post(") || body.contains("any(");
        if !posts {
            continue;
        }
        let path = if (vault_start..vault_end).contains(&at) {
            format!("/v/{{vault}}{path}")
        } else {
            path.to_owned()
        };
        out.push(PostRoute { path, audited });
    }
    out
}

/// A real address for a route, with names that exist in [`seeded`].
fn concrete(path: &str) -> String {
    let name = if path.contains("/secrets/-/deleted/") {
        "old-secret"
    } else if path.contains("/certificates/-/deleted/") {
        "old-cert"
    } else if path.contains("/keys/-/deleted/") {
        "old-key"
    } else if path.contains("/secrets/") {
        "db-password"
    } else if path.contains("/certificates/") {
        "web-tls"
    } else {
        "app-key"
    };
    path.replace("{vault}", "kv-test").replace("{name}", name)
}

use support::LogCapture as Capture;

async fn seeded(extra: &[(&'static str, &'static str)]) -> support::World {
    // Sharing on, so its audited routes are covered too.
    let mut env = vec![("KEYRING_ALLOW_PURGE", "true"), ("KEYRING_SHARING", "true")];
    env.extend_from_slice(extra);
    let w = support::world_with(&env).await;
    let s = &w.kv.state;
    s.put("db-password", "one");
    s.put("db-password", "two");
    s.put("old-secret", "x");
    s.soft_delete("old-secret");
    s.add_cert("web-tls", true, "UEZY");
    s.add_cert("old-cert", false, "x");
    w.post(
        "/v/kv-test/certificates/old-cert/delete",
        &[("confirm_name", "old-cert")],
    )
    .await;
    s.add_key_with("app-key", "RSA", |_| {});
    s.add_key_with("old-key", "RSA", |_| {});
    w.post(
        "/v/kv-test/keys/old-key/delete",
        &[("confirm_name", "old-key")],
    )
    .await;
    w
}

/// POST a form with the given token and headers.
async fn post(
    w: &support::World,
    path: &str,
    csrf: &str,
    fields: &[(&str, &str)],
    headers: &[(&str, &str)],
) -> StatusCode {
    let mut all = vec![("csrf", csrf)];
    all.extend_from_slice(fields);
    let body: String = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(all)
        .finish();
    let mut req = Request::post(path)
        .header("cookie", &w.cookie)
        .header("content-type", "application/x-www-form-urlencoded");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let res = w
        .app
        .clone()
        .oneshot(req.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let _ = support::body_text(res).await;
    status
}

const SAME_SITE: (&str, &str) = ("origin", "http://localhost:3000");
const OID: &str = "aaaaaaaa-0000-0000-0000-000000000001";

/// The schema version the lists below describe. If `SCHEMA_VERSION`
/// changes, the pinned list must be looked at again and this updated.
const PINNED_VERSION: u64 = 1;

/// The field names schema version 1 shipped with, pinned. Each must still
/// be written under the same name. Renaming or removing one, or changing
/// its meaning or type, needs a new `SCHEMA_VERSION` (see "Audit event
/// fields" in docs/deploy.md). Never edit this list for an addition.
const SCHEMA_V1_FIELDS: &[&str] = &[
    "action",
    "actor_oid",
    "actor_tid",
    "actor_upn",
    "client_ip",
    "event_id",
    "instance",
    "item_kind",
    "item_name",
    "item_version",
    "keyring_version",
    "kind",
    "kv_request_id",
    "level",
    "message",
    "outcome",
    "reason",
    "reason_code",
    "schema_version",
    "session_ref",
    "ticket",
    "time",
    "user_agent",
    "vault",
];

/// Fields added to version 1 since it shipped. Each is optional (an
/// `Option` on `AuditEvent`, left out of the event when `None`), so an
/// older reader that ignores it is unaffected and the version stays.
/// Adding a field means adding it here, on purpose, never silently. A
/// sink column for one goes through `column_ifexists` in the Sentinel
/// parser, since older tables don't have it.
const SCHEMA_V1_ADDED: &[&str] = &[
    "notify_event_count",
    "notify_recipient_count",
    "notify_recipients",
    "notify_type",
    "reveal_limit_from",
    "reveal_limit_to",
    "role",
    "role_duration",
    "role_scope",
    "share_path",
    "share_principal_id",
    "share_principal_type",
    "share_until",
];

/// Additional context on all new rows. Old rows need not have these columns.
const CONTEXT: &[&str] = &[
    "actor_kind",
    "audit_target",
    "correlation_id",
    "event_sequence",
];

/// Every field a version 1 event can have, sorted.
fn schema_v1_all() -> Vec<&'static str> {
    let mut all: Vec<&str> = SCHEMA_V1_FIELDS
        .iter()
        .chain(SCHEMA_V1_ADDED)
        .chain(CONTEXT)
        .copied()
        .collect();
    all.sort_unstable();
    all
}

/// What is wrong with `keys`, an event with every field set, against the
/// lists: a pinned field missing (renamed or removed), or a field in
/// neither list (added without saying so). Empty when all is well.
fn schema_problems(keys: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for f in SCHEMA_V1_FIELDS {
        if !keys.contains(f) {
            out.push(format!(
                "pinned field `{f}` is missing: renaming or removing a field needs a new schema version"
            ));
        }
    }
    for k in keys {
        if !SCHEMA_V1_FIELDS.contains(k) && !SCHEMA_V1_ADDED.contains(k) && !CONTEXT.contains(k) {
            out.push(format!(
                "field `{k}` is in neither list: add it to SCHEMA_V1_ADDED if it is optional, or bump the schema version"
            ));
        }
    }
    for f in SCHEMA_V1_ADDED.iter().chain(CONTEXT) {
        if !keys.contains(f) {
            out.push(format!(
                "added field `{f}` is missing: set it in the golden event, or it was renamed or removed"
            ));
        }
    }
    out
}

#[test]
fn schema_lists_are_sound() {
    use keyring::audit::SCHEMA_VERSION;
    assert_eq!(
        SCHEMA_VERSION, PINNED_VERSION,
        "the schema version changed: look at SCHEMA_V1_FIELDS and SCHEMA_V1_ADDED again, then PINNED_VERSION"
    );
    let all = schema_v1_all();
    let mut unique = all.clone();
    unique.dedup();
    assert_eq!(all.len(), unique.len(), "a field is in both lists");
    // The checks themselves: a rename, a removal and an unlisted field
    // are caught, and an added optional field is not.
    let ok: Vec<&str> = all.clone();
    assert!(schema_problems(&ok).is_empty());
    let renamed: Vec<&str> = ok
        .iter()
        .map(|f| if *f == "actor_upn" { "actor_name" } else { f })
        .collect();
    let problems = schema_problems(&renamed);
    assert!(
        problems
            .iter()
            .any(|p| p.contains("`actor_upn` is missing"))
    );
    assert!(
        problems
            .iter()
            .any(|p| p.contains("`actor_name` is in neither"))
    );
    let removed: Vec<&str> = ok.iter().copied().filter(|f| *f != "vault").collect();
    assert_eq!(schema_problems(&removed).len(), 1);
    let mut unlisted = ok.clone();
    unlisted.push("new_field");
    assert_eq!(schema_problems(&unlisted).len(), 1);

    // Every added field's column is read with `column_ifexists`, never
    // directly, in the Sentinel parser.
    let parser = include_str!("../infra/sentinel/parsers/vimAuditEventKeyring.kql");
    for f in SCHEMA_V1_ADDED.iter().chain(CONTEXT) {
        let col = keyring::audit::sink::COLUMNS
            .iter()
            .find(|c| c.field == *f)
            .map(|c| c.name)
            .unwrap_or_else(|| panic!("no sink column for `{f}`"));
        // Every mention of the column is a quoted name, as in
        // `column_ifexists("Role", "")` or a `bag_pack` key, never a bare
        // column reference that fails on an older table.
        let word = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let bare = parser
            .match_indices(col)
            .filter(|(i, _)| {
                let before = parser[..*i].chars().next_back();
                let after = parser[i + col.len()..].chars().next();
                !word(before) && !word(after) && before != Some('"') && before != Some('\'')
            })
            .count();
        assert_eq!(bare, 0, "{col} is read without column_ifexists");
        assert!(
            parser.contains(&format!("column_ifexists(\"{col}\"")),
            "{col} is read with column_ifexists"
        );
    }
}

/// The audit sink's columns, `COLUMNS` in `src/audit/sink.rs`, are the one
/// list: the Bicep stream and table must match it, and every schema field
/// must have a column. Fails if any of the three drift apart.
#[test]
fn sink_columns_match_the_bicep_and_the_schema() {
    use keyring::audit::sink::{COLUMNS, WRITER};
    let bicep = include_str!("../infra/modules/audit-sink.bicep");
    // `{ name: 'X', type: 'y' }` lines in the stream declaration.
    let start = bicep.find("var streamColumns = [").expect("streamColumns");
    let end = start + bicep[start..].find("\n]").expect("end of streamColumns");
    let declared: Vec<(String, String)> = bicep[start..end]
        .lines()
        .filter_map(|l| {
            let name = l.split("name: '").nth(1)?.split('\'').next()?;
            let kind = l.split("type: '").nth(1)?.split('\'').next()?;
            Some((name.to_owned(), kind.to_owned()))
        })
        .collect();
    let ours: Vec<(String, String)> = COLUMNS
        .iter()
        .map(|c| (c.stream.to_owned(), c.kind.to_owned()))
        .collect();
    assert_eq!(
        declared, ours,
        "infra/modules/audit-sink.bicep streamColumns"
    );
    // The Terraform audit-sink module must declare the exact same columns too.
    let tf = include_str!("../infra/terraform/modules/audit-sink/main.tf");
    let tf_start = tf.find("stream_columns = [").expect("tf stream_columns");
    let tf_end = tf_start
        + tf[tf_start..]
            .find("\n  ]")
            .expect("end of tf stream_columns");
    let tf_declared: Vec<(String, String)> = tf[tf_start..tf_end]
        .lines()
        .filter_map(|l| {
            let name = l.split("name = \"").nth(1)?.split('"').next()?;
            let kind = l.split("type = \"").nth(1)?.split('"').next()?;
            Some((name.to_owned(), kind.to_owned()))
        })
        .collect();
    assert_eq!(
        tf_declared, ours,
        "infra/terraform/modules/audit-sink/main.tf stream_columns"
    );
    assert!(tf.contains(
        r#"transformKql = "source | extend TimeGenerated = todatetime(['time']) | project-away ['time']""#
    ));
    // The table is the stream with `time` as TimeGenerated.
    assert!(bicep.contains("[{ name: 'TimeGenerated', type: 'datetime' }]"));
    assert!(bicep.contains("filter(streamColumns, c => c.name != 'time')"));
    // `time` is a reserved word in the transform language, so it must be
    // bracketed: Azure refused the unbracketed rule on 18-11-2026.
    assert!(bicep.contains(
        r"source | extend TimeGenerated = todatetime([\'time\']) | project-away [\'time\']"
    ));
    let time = COLUMNS.iter().find(|c| c.field == "time").unwrap();
    assert_eq!((time.name, time.stream), ("TimeGenerated", "time"));
    for c in COLUMNS.iter().filter(|c| c.field != "time") {
        assert_eq!(c.name, c.stream, "only time is renamed");
    }

    // Every schema field has a column, and every column is a schema field
    // or the writer. `kind`, `level` and `message` are log line fields.
    let fields: Vec<&str> = COLUMNS
        .iter()
        .map(|c| c.field)
        .filter(|f| *f != WRITER)
        .collect();
    let mut want: Vec<&str> = schema_v1_all()
        .into_iter()
        .filter(|f| !matches!(*f, "kind" | "level" | "message"))
        .collect();
    let mut got = fields.clone();
    want.sort_unstable();
    got.sort_unstable();
    assert_eq!(got, want, "COLUMNS and the schema version 1 fields");
    // The writer and actor columns the issue names.
    for name in [
        "WriterIdentityClientId",
        "KeyringInstance",
        "KeyringVersion",
        "ActorObjectId",
        "ActorTenantId",
        "ActorUpn",
    ] {
        assert!(COLUMNS.iter().any(|c| c.name == name), "{name}");
    }
}

#[tokio::test]
async fn audited_routes_write_exactly_one_event() {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::registry()
        .with(keyring::telemetry::filter(
            tracing_subscriber::filter::LevelFilter::WARN,
        ))
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .event_format(keyring::telemetry::JsonLines)
                .with_writer(capture.clone()),
        );
    let _guard = tracing::subscriber::set_default(subscriber);

    // --- Golden: the JSON field names of schema version 1 ---------------
    {
        use keyring::audit::{Action, AuditEvent, Outcome, SCHEMA_VERSION, record};
        assert_eq!(SCHEMA_VERSION, PINNED_VERSION, "see schema_lists_are_sound");
        let mut ev = AuditEvent::new(Action::SecretReveal, Outcome::Denied);
        ev.reason_code = Some("ForbiddenByRbac".into());
        ev.actor_oid = Some(OID.into());
        ev.actor_tid = Some("bbbbbbbb-0000-0000-0000-000000000002".into());
        ev.actor_upn = Some("alex@example.com".into());
        ev.session_ref = Some("ref".into());
        ev.client_ip = Some("203.0.113.7".into());
        ev.user_agent = Some("Agent \"x\"\nFORGED".into());
        ev.vault = Some("kv-test".into());
        ev.item_name = Some("db-password".into());
        ev.item_version = Some("abc".into());
        ev.kv_request_id = Some("11111111-2222-4333-8444-555555555555".into());
        ev.reason = Some("why".into());
        ev.ticket = Some("CHG-1".into());
        ev.role = Some("4633458b-17de-408a-b874-0445c86b69e6".into());
        ev.role_scope = Some("/subscriptions/s/resourceGroups/rg".into());
        ev.role_duration = Some("PT1H".into());
        ev.notify_type = Some("expiry");
        ev.notify_recipient_count = Some(2);
        ev.notify_recipients = Some("a@example.com,b@example.com".into());
        ev.notify_event_count = Some(3);
        ev.reveal_limit_from = Some("none");
        ev.reveal_limit_to = Some("copy-only");
        ev.share_principal_id = Some("aaaaaaaa-0000-0000-0000-000000000002".into());
        ev.share_principal_type = Some("user");
        ev.share_until = Some("2026-11-25".into());
        ev.share_path = Some("pim");
        record(ev.clone(), None);
        let raw = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        assert_eq!(raw.lines().count(), 1, "one line, newline escaped: {raw}");
        let got = capture.one_event("golden");
        let keys: Vec<&str> = got
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let problems = schema_problems(&keys);
        assert!(problems.is_empty(), "{problems:#?}");
        assert_eq!(keys, schema_v1_all(), "schema version 1 field names");
        assert_eq!(got["kind"], "audit");
        assert_eq!(got["schema_version"], 1);
        assert_eq!(got["action"], "secret.reveal");
        assert_eq!(got["outcome"], "denied");
        assert_eq!(got["item_kind"], "secret");
        assert_eq!(got["user_agent"], "Agent \"x\"\nFORGED");
        assert_eq!(got["time"], ev.time.as_str());
        assert_eq!(got["event_id"], ev.event_id.as_str());
        assert_eq!(got["keyring_version"], env!("CARGO_PKG_VERSION"));
        // Absent fields are left out, not null.
        record(
            AuditEvent::new(Action::SessionSignOut, Outcome::Success),
            None,
        );
        let bare = capture.one_event("bare");
        let keys: Vec<&str> = bare
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        for f in SCHEMA_V1_ADDED {
            assert!(
                !keys.contains(f),
                "added field `{f}` is left out when not set"
            );
        }
        assert_eq!(
            keys,
            [
                "action",
                "actor_kind",
                "audit_target",
                "correlation_id",
                "event_id",
                "event_sequence",
                "instance",
                "keyring_version",
                "kind",
                "level",
                "message",
                "outcome",
                "schema_version",
                "time"
            ]
        );
    }

    let w = seeded(&[]).await;
    capture.take_events();

    // --- Coverage: every POST route is audited or exempt with a reason --
    let routes = post_routes();
    assert!(routes.len() > 20, "parsed the router: {routes:#?}");
    for (path, reason) in EXEMPT {
        assert!(!reason.is_empty());
        let r = routes
            .iter()
            .find(|r| r.path == *path)
            .unwrap_or_else(|| panic!("{path} is exempt but no longer a POST route"));
        assert!(!r.audited, "{path} is audited, so take it off EXEMPT");
    }
    for (path, why) in SELF_AUDITED {
        assert!(!why.is_empty());
        let r = routes
            .iter()
            .find(|r| r.path == *path)
            .unwrap_or_else(|| panic!("{path} is self-audited but no longer a POST route"));
        assert!(!r.audited);
    }
    let routes: Vec<PostRoute> = routes
        .into_iter()
        .filter(|r| !SELF_AUDITED.iter().any(|(p, _)| *p == r.path))
        .collect();
    let audited: Vec<&PostRoute> = routes.iter().filter(|r| r.audited).collect();
    for r in &routes {
        assert!(
            r.audited || EXEMPT.iter().any(|(p, _)| *p == r.path),
            "{} takes a POST but writes no audit event. Use audited(...) in src/routes/mod.rs, or add it to EXEMPT with why",
            r.path
        );
    }

    // Each audited route writes one event on a forged form token, with
    // nothing reaching Key Vault.
    for r in &audited {
        let path = concrete(&r.path);
        let kv_calls = w.kv.state.log.lock().unwrap().len();
        let status = post(&w, &path, "forged", &[], &[SAME_SITE]).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        let ev = capture.one_event(&path);
        assert_eq!(ev["outcome"], "refused", "{path}: {ev}");
        assert_eq!(ev["reason_code"], "csrf", "{path}: {ev}");
        assert_eq!(ev["actor_oid"], OID, "{path}");
        assert!(ev["session_ref"].is_string(), "{path}");
        assert_eq!(
            w.kv.state.log.lock().unwrap().len(),
            kv_calls,
            "{path} reached Key Vault"
        );
    }
    // Successful previews write nothing. Refused forms still leave one event.
    for (path, _) in EXEMPT {
        let path = concrete(path).replace("{*rest}", "x");
        let status = post(&w, &path, &w.csrf, &[], &[SAME_SITE]).await;
        if status.is_client_error() {
            let refusal = capture.one_event(&path);
            assert_eq!(refusal["action"], "request.refused");
            assert_eq!(refusal["outcome"], "refused");
        } else {
            assert_eq!(capture.take_events(), Vec::<Value>::new(), "{path}");
        }
    }

    // --- A successful reveal ---------------------------------------------
    let status = post(
        &w,
        "/v/kv-test/secrets/db-password/reveal",
        &w.csrf,
        &[],
        &[SAME_SITE, ("user-agent", "TestBrowser/1.0")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ev = capture.one_event("reveal");
    assert_eq!(ev["action"], "secret.reveal");
    assert_eq!(ev["outcome"], "success");
    assert!(ev.get("reason_code").is_none(), "{ev}");
    assert_eq!(ev["vault"], "kv-test");
    assert_eq!(ev["item_kind"], "secret");
    assert_eq!(ev["item_name"], "db-password");
    assert!(ev["item_version"].is_string());
    assert_eq!(ev["user_agent"], "TestBrowser/1.0");
    assert_eq!(ev["actor_upn"], "alex@example.com");
    // The request ID is one Key Vault was sent, and every Key Vault call
    // got a different one.
    let sent = w.kv.state.client_request_ids.lock().unwrap().clone();
    let id = ev["kv_request_id"].as_str().unwrap();
    assert_eq!(sent.last().map(String::as_str), Some(id));
    let unique: std::collections::BTreeSet<&String> = sent.iter().collect();
    assert_eq!(unique.len(), sent.len(), "a new ID per call");
    assert!(sent.iter().all(|s| s.len() == 36));

    // Keyring looks again after it has read an older version or a private key.
    // The event still has the ID of the read itself, which is what an
    // investigator joins to Key Vault's own log.
    let older = w.kv.state.current("db-password").unwrap().version;
    w.kv.state.put("db-password", "a newer value");
    for (path, fields, read) in [
        (
            "/v/kv-test/secrets/db-password/reveal",
            &[("version", older.as_str())][..],
            format!("/secrets/db-password/{older}"),
        ),
        (
            "/v/kv-test/certificates/web-tls/download-key",
            &[("confirm_name", "web-tls")],
            "/secrets/web-tls/".to_owned(),
        ),
    ] {
        let status = post(&w, path, &w.csrf, fields, &[SAME_SITE]).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        let ev = capture.one_event(path);
        let log = w.kv.state.log.lock().unwrap();
        let at = log
            .iter()
            .rposition(|l| l.starts_with("GET ") && l.contains(&read) && !l.ends_with("/versions"))
            .unwrap_or_else(|| panic!("no read of {read}: {log:?}"));
        assert!(at + 1 < log.len(), "{path}: it looks again");
        let sent = w.kv.state.client_request_ids.lock().unwrap();
        assert_eq!(sent.len(), log.len());
        assert_eq!(ev["kv_request_id"], sent[at].as_str(), "{path}");
    }

    // The file was read and has no key in it, so none was downloaded.
    let bare = "-----BEGIN CERTIFICATE-----\nQ0VSVA==\n-----END CERTIFICATE-----\n";
    w.kv.state.add_cert("bare-tls", true, bare);
    for v in &mut w
        .kv
        .state
        .secrets
        .lock()
        .unwrap()
        .get_mut("bare-tls")
        .unwrap()
        .versions
    {
        v.content_type = Some("application/x-pem-file".into());
    }
    let path = "/v/kv-test/certificates/bare-tls/download-key";
    let fields = [("confirm_name", "bare-tls")];
    let status = post(&w, path, &w.csrf, &fields, &[SAME_SITE]).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let ev = capture.one_event(path);
    assert_eq!(ev["action"], "certificate.download_private_key");
    assert_eq!(
        (&ev["outcome"], &ev["reason_code"]),
        (&"failed".into(), &"no_private_key".into())
    );

    // --- A denied reveal (Key Vault 403) ----------------------------------
    *w.kv.state.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    let status = post(
        &w,
        "/v/kv-test/secrets/db-password/reveal",
        &w.csrf,
        &[],
        &[SAME_SITE],
    )
    .await;
    *w.kv.state.fail.lock().unwrap() = None;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let ev = capture.one_event("denied reveal");
    assert_eq!(ev["action"], "secret.reveal");
    assert_eq!(ev["outcome"], "denied");
    assert_eq!(ev["reason_code"], "ForbiddenByRbac");
    assert!(ev["kv_request_id"].is_string());
    let text = ev.to_string();
    assert!(!text.contains("private detail"), "no Azure message: {text}");

    // --- Other failures from Key Vault -------------------------------------
    *w.kv.state.fail.lock().unwrap() = Some((500, "InternalError"));
    let _ = post(
        &w,
        "/v/kv-test/secrets/db-password/reveal",
        &w.csrf,
        &[],
        &[SAME_SITE],
    )
    .await;
    *w.kv.state.fail.lock().unwrap() = None;
    let ev = capture.one_event("failed reveal");
    assert_eq!(ev["outcome"], "failed");
    assert_eq!(ev["reason_code"], "InternalError");

    // --- A typed-name mismatch --------------------------------------------
    let status = post(
        &w,
        "/v/kv-test/secrets/db-password/delete",
        &w.csrf,
        &[("confirm_name", "db-passwor")],
        &[SAME_SITE],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let ev = capture.one_event("typed name");
    assert_eq!(ev["action"], "secret.delete");
    assert_eq!(ev["outcome"], "refused");
    assert_eq!(ev["reason_code"], "typed_name_mismatch");
    assert_eq!(ev["item_name"], "db-password");
    assert!(w.kv.state.current("db-password").is_some(), "not deleted");

    // --- A delete that goes through ------------------------------------
    let status = post(
        &w,
        "/v/kv-test/keys/app-key/delete",
        &w.csrf,
        &[("confirm_name", "app-key")],
        &[SAME_SITE],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let ev = capture.one_event("key delete");
    assert_eq!(
        (ev["action"].as_str(), ev["outcome"].as_str()),
        (Some("key.delete"), Some("success"))
    );

    // --- A PIM activation: role, scope, duration, justification, ticket --
    {
        *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
        let rg = "/subscriptions/sub-a/resourceGroups/rg-kv-test";
        {
            let mut m = w.arm.state.authz.lock().unwrap();
            m.pim.eligible = vec![(rg.into(), support::SECRETS_USER.into(), "/s/sched".into())];
            m.pim.policies.insert(
                support::SECRETS_USER.into(),
                support::pim_rules("PT8H", true, true, false),
            );
        }
        capture.take_events();
        let status = post(
            &w,
            "/v/kv-test/my-access/activate",
            &w.csrf,
            &[
                ("role", support::SECRETS_USER),
                ("scope", rg),
                ("schedule", "/s/sched"),
                ("minutes", "90"),
                ("justification", "Fix\nprod\u{202E} FORGED=1"),
                ("ticket_system", "SNOW"),
                ("ticket_number", "CHG-9"),
            ],
            &[SAME_SITE],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let ev = capture.one_event("role activate");
        assert_eq!(ev["action"], "role.activate");
        assert_eq!(ev["outcome"], "success");
        assert_eq!(ev["vault"], "kv-test");
        assert_eq!(ev["role"], support::SECRETS_USER);
        assert_eq!(ev["role_scope"], rg);
        assert_eq!(ev["role_duration"], "PT1H30M");
        assert_eq!(ev["reason"], "Fix prod FORGED=1");
        assert_eq!(ev["ticket"], "SNOW CHG-9");
        assert!(ev.get("item_kind").is_none());
        // Waiting for approval still counts as done; a refusal is denied.
        w.arm.state.authz.lock().unwrap().pim.reply = Some((
            403,
            serde_json::json!({"error": {"code": "AuthorizationFailed", "message": "private detail"}}),
        ));
        let _ = post(
            &w,
            "/v/kv-test/my-access/activate",
            &w.csrf,
            &[
                ("role", support::SECRETS_USER),
                ("scope", rg),
                ("schedule", "/s/sched"),
                ("minutes", "60"),
                ("justification", "Fix prod now"),
                ("ticket_number", "1"),
            ],
            &[SAME_SITE],
        )
        .await;
        let ev = capture.one_event("refused activate");
        assert_eq!(ev["outcome"], "denied");
        assert_eq!(ev["reason_code"], "AuthorizationFailed");
        assert!(!ev.to_string().contains("private detail"));
        // Deactivate.
        {
            let mut m = w.arm.state.authz.lock().unwrap();
            m.pim.reply = None;
            m.pim.active = vec![(
                rg.into(),
                support::SECRETS_USER.into(),
                "Activated".into(),
                None,
            )];
        }
        let status = post(
            &w,
            "/v/kv-test/my-access/deactivate",
            &w.csrf,
            &[("role", support::SECRETS_USER), ("scope", rg)],
            &[SAME_SITE],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let ev = capture.one_event("role deactivate");
        assert_eq!(ev["action"], "role.deactivate");
        assert_eq!(ev["outcome"], "success");
        assert_eq!(ev["role_scope"], rg);
        assert!(ev.get("role_duration").is_none() && ev.get("reason").is_none());
        // A deactivation ARM refuses answers with a redirect and a
        // message. It must not be recorded as a success.
        for (http, code, outcome) in [
            (403, "AuthorizationFailed", "denied"),
            (401, "InvalidAuthenticationToken", "denied"),
            (400, "ActiveDurationTooShort", "failed"),
            (409, "RoleAssignmentRequestExists", "failed"),
            // PIM may have done it, so the event doesn't read like a no.
            (500, "InternalServerError", "failed"),
        ] {
            w.arm.state.authz.lock().unwrap().pim.reply = Some((
                http,
                serde_json::json!({"error": {"code": code, "message": "private detail"}}),
            ));
            let _ = post(
                &w,
                "/v/kv-test/my-access/deactivate",
                &w.csrf,
                &[("role", support::SECRETS_USER), ("scope", rg)],
                &[SAME_SITE],
            )
            .await;
            let ev = capture.one_event("refused deactivate");
            assert_eq!(ev["action"], "role.deactivate", "{http}");
            assert_eq!(ev["outcome"], outcome, "{http} {code}");
            let code = if http == 500 {
                keyring::audit::OUTCOME_UNKNOWN
            } else {
                code
            };
            assert_eq!(ev["reason_code"], code, "{http}");
            assert_eq!(ev["role_scope"], rg);
        }
        // An activation that fails outright is recorded as failed too.
        w.arm.state.authz.lock().unwrap().pim.reply = Some((
            500,
            serde_json::json!({"error": {"code": "InternalServerError", "message": "private detail"}}),
        ));
        let _ = post(
            &w,
            "/v/kv-test/my-access/activate",
            &w.csrf,
            &[
                ("role", support::SECRETS_USER),
                ("scope", rg),
                ("schedule", "/s/sched"),
                ("minutes", "60"),
                ("justification", "Fix prod now"),
                ("ticket_number", "1"),
            ],
            &[SAME_SITE],
        )
        .await;
        let ev = capture.one_event("failed activate");
        assert_eq!(ev["action"], "role.activate");
        assert_eq!(ev["outcome"], "failed");
        assert_eq!(ev["reason_code"], keyring::audit::OUTCOME_UNKNOWN);
        w.arm.state.authz.lock().unwrap().pim = Default::default();
    }

    // --- An import: one event for the request, one per secret written ---
    let res = w
        .post_multipart(
            "/v/kv-test/secrets/-/import",
            &[support::Part::File(
                "file",
                ".env",
                b"NEW_ONE=a\ndb-password=b\nold-secret=c\n",
            )],
        )
        .await;
    let html = support::body_text(res).await;
    assert_eq!(
        capture.take_events(),
        Vec::<Value>::new(),
        "preview writes none"
    );
    let id = support::hidden_value(&html, "import_id").unwrap();
    let status = post(
        &w,
        "/v/kv-test/secrets/-/import/confirm",
        &w.csrf,
        &[("import_id", &id)],
        &[SAME_SITE, ("user-agent", "ImportBrowser/1.0")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let events = capture.take_events();
    assert_eq!(events.len(), 3, "two secrets and the request: {events:#?}");
    assert!(events.iter().all(|e| e["action"] == "secret.import"));
    assert!(events.iter().all(|e| e["actor_oid"] == OID
        && e["session_ref"].is_string()
        && e["user_agent"] == "ImportBrowser/1.0"
        && e["vault"] == "kv-test"
        && e["outcome"] == "success"));
    let mut items: Vec<&str> = events
        .iter()
        .filter_map(|e| e["item_name"].as_str())
        .collect();
    items.sort_unstable();
    assert_eq!(
        items,
        ["NEW-ONE", "db-password"],
        "old-secret is blocked, so not sent"
    );
    assert!(
        events
            .iter()
            .filter(|e| e.get("item_name").is_some())
            .all(|e| e["kv_request_id"].is_string())
    );
    // A refused write: its own event says denied, and so does the request.
    let res = w
        .post_multipart(
            "/v/kv-test/secrets/-/import",
            &[support::Part::File("file", ".env", b"A=1\n")],
        )
        .await;
    let html = support::body_text(res).await;
    let id = support::hidden_value(&html, "import_id").unwrap();
    *w.kv.state.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    let _ = post(
        &w,
        "/v/kv-test/secrets/-/import/confirm",
        &w.csrf,
        &[("import_id", &id)],
        &[SAME_SITE],
    )
    .await;
    *w.kv.state.fail.lock().unwrap() = None;
    let events = capture.take_events();
    assert_eq!(events.len(), 2, "{events:#?}");
    let item = events.iter().find(|e| e["item_name"] == "A").unwrap();
    assert_eq!(item["outcome"], "denied");
    assert_eq!(item["reason_code"], "ForbiddenByRbac");
    let whole = events
        .iter()
        .find(|e| e.get("item_name").is_none())
        .unwrap();
    assert_eq!(whole["outcome"], "denied");
    assert_eq!(whole["reason_code"], "none_written");
    assert!(!format!("{events:?}").contains("private detail"));

    // --- A bulk change: one event for the request, one per item ---------
    w.kv.state.put("bulk-a", "x");
    w.kv.state.put("bulk-b", "x");
    w.kv.state.put("bulk-gone", "x");
    w.kv.state.soft_delete("bulk-gone");
    w.kv.state.fail_each.lock().unwrap().push((
        axum::http::Method::PATCH,
        "/secrets/bulk-b/".into(),
        403,
        "ForbiddenByRbac",
    ));
    let status = post(
        &w,
        "/v/kv-test/secrets/-/bulk",
        &w.csrf,
        &[("item", "bulk-a"), ("op", "enable")],
        &[SAME_SITE],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        capture.take_events(),
        Vec::<Value>::new(),
        "the review writes none"
    );
    let status = post(
        &w,
        "/v/kv-test/secrets/-/bulk/apply",
        &w.csrf,
        &[
            ("item", "bulk-a"),
            ("item", "bulk-b"),
            ("item", "bulk-gone"),
            ("item", "web-tls"),
            ("op", "tag_set"),
            ("tag_name", "rota"),
            ("tag_value", "ops"),
        ],
        &[SAME_SITE, ("user-agent", "BulkBrowser/1.0")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    w.kv.state.fail_each.lock().unwrap().clear();
    let events = capture.take_events();
    assert_eq!(events.len(), 5, "four items and the request: {events:#?}");
    assert!(events.iter().all(|e| e["action"] == "secret.bulk_update"
        && e["actor_oid"] == OID
        && e["user_agent"] == "BulkBrowser/1.0"
        && e["vault"] == "kv-test"));
    let by = |name: &str| {
        events
            .iter()
            .find(|e| e["item_name"] == name)
            .unwrap_or_else(|| panic!("no event for {name}: {events:#?}"))
    };
    assert_eq!(by("bulk-a")["outcome"], "success");
    assert!(by("bulk-a")["kv_request_id"].is_string());
    assert_eq!(by("bulk-b")["outcome"], "denied");
    assert_eq!(by("bulk-b")["reason_code"], "ForbiddenByRbac");
    assert_eq!(by("bulk-gone")["outcome"], "failed");
    assert_eq!(by("bulk-gone")["reason_code"], "SecretNotFound");
    assert_eq!(by("web-tls")["outcome"], "refused");
    assert_eq!(by("web-tls")["reason_code"], "managed_item");
    let whole = events
        .iter()
        .find(|e| e.get("item_name").is_none())
        .unwrap();
    assert_eq!(whole["outcome"], "failed");
    assert_eq!(whole["reason_code"], "partly_changed");
    assert!(!format!("{events:?}").contains("private detail"));
    // The same form sent twice, as a reload of its answer does.
    for (sent, outcome, code) in [
        ("first", "success", None),
        ("again", "refused", Some("invalid_request")),
    ] {
        post(
            &w,
            "/v/kv-test/secrets/-/bulk/apply",
            &w.csrf,
            &[
                ("once", "5b1e3f0a-6c1d-4a86-9a51-0d2f6a7b8c9d"),
                ("item", "bulk-a"),
                ("op", "tag_set"),
                ("tag_name", "rota"),
                ("tag_value", "days"),
            ],
            &[SAME_SITE],
        )
        .await;
        let events = capture.take_events();
        let whole = events.iter().find(|e| e.get("item_name").is_none());
        assert_eq!(whole.unwrap()["outcome"], outcome, "{sent}");
        assert_eq!(whole.unwrap()["reason_code"].as_str(), code, "{sent}");
        assert_eq!(events.len(), if code.is_none() { 2 } else { 1 }, "{sent}");
    }
    // Disable without the count typed: one refused event, nothing sent.
    let kv_calls = w.kv.state.log.lock().unwrap().len();
    let status = post(
        &w,
        "/v/kv-test/secrets/-/bulk/apply",
        &w.csrf,
        &[
            ("item", "bulk-a"),
            ("op", "disable"),
            ("confirm_count", "2"),
        ],
        &[SAME_SITE],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let ev = capture.one_event("bulk disable mismatch");
    assert_eq!(ev["outcome"], "refused");
    assert_eq!(ev["reason_code"], "typed_name_mismatch");
    assert_eq!(w.kv.state.log.lock().unwrap().len(), kv_calls);

    // --- A managed item -------------------------------------------------
    w.kv.state.put("managed-one", "x");
    w.kv.state
        .secrets
        .lock()
        .unwrap()
        .get_mut("managed-one")
        .unwrap()
        .managed = true;
    let status = post(
        &w,
        "/v/kv-test/secrets/managed-one/reveal",
        &w.csrf,
        &[],
        &[SAME_SITE],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let ev = capture.one_event("managed");
    assert_eq!(ev["reason_code"], "managed_item");

    // Nor can a deleted one be recovered without its certificate.
    w.kv.state.soft_delete("managed-one");
    let recover = "/v/kv-test/secrets/-/deleted/managed-one/recover";
    let status = post(&w, recover, &w.csrf, &[], &[SAME_SITE]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let ev = capture.one_event("managed, deleted");
    assert_eq!(ev["action"], "secret.recover");
    assert_eq!(ev["outcome"], "refused");
    assert_eq!(ev["reason_code"], "managed_item");

    // --- A cross-site post ----------------------------------------------
    let status = post(
        &w,
        "/v/kv-test/secrets/db-password/reveal",
        &w.csrf,
        &[],
        &[("origin", "https://evil.example")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let ev = capture.one_event("cross site");
    assert_eq!(ev["action"], "request.refused");
    assert_eq!(ev["outcome"], "refused");
    assert_eq!(ev["reason_code"], "cross_site");

    // --- Sign-out ---------------------------------------------------------
    let status = post(&w, "/auth/sign-out", &w.csrf, &[], &[SAME_SITE]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let ev = capture.one_event("sign out");
    assert_eq!(ev["action"], "session.sign_out");
    assert_eq!(ev["outcome"], "success");
    assert_eq!(ev["actor_oid"], OID);
    // A post after that has no session.
    let status = post(
        &w,
        "/v/kv-test/secrets/db-password/reveal",
        &w.csrf,
        &[],
        &[SAME_SITE],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let ev = capture.one_event("no session");
    assert_eq!(ev["action"], "request.refused");
    assert_eq!(ev["reason_code"], "no_session");

    // --- Purge turned off -----------------------------------------------
    let w = support::world().await;
    w.kv.state.put("gone", "x");
    w.kv.state.soft_delete("gone");
    capture.take_events();
    let status = post(
        &w,
        "/v/kv-test/secrets/-/deleted/gone/purge",
        &w.csrf,
        &[("confirm_name", "gone")],
        &[SAME_SITE],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let ev = capture.one_event("purge off");
    assert_eq!(ev["action"], "secret.purge");
    assert_eq!(ev["reason_code"], "purge_disabled");
    // Somebody tried to destroy something: the event says what.
    assert_eq!(ev["vault"], "kv-test");
    assert_eq!(ev["item_name"], "gone");

    // --- Sign-in, a failed sign-in and session expiry --------------------
    let w = support::world_with(&[("KEYRING_TRUSTED_PROXY_HOPS", "1")]).await;
    capture.take_events();
    let get = |path: String, cookie: Option<String>| {
        let app = w.app.clone();
        async move {
            let mut req = Request::get(path)
                .header("user-agent", "TestBrowser/2.0")
                .header("x-forwarded-for", "203.0.113.9");
            if let Some(c) = cookie {
                req = req.header("cookie", c);
            }
            app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap()
        }
    };
    let res = get("/auth/start?return_to=%2F".into(), None).await;
    let url = url::Url::parse(&support::location(&res)).unwrap();
    let login = res
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
        .find(|c| c.starts_with("keyring_login="))
        .unwrap();
    let q = |k: &str| {
        url.query_pairs()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.into_owned())
            .unwrap()
    };
    *w.idp.state.nonce.lock().unwrap() = Some(q("nonce"));
    let res = get(
        format!("/auth/callback?code=abc&state={}", q("state")),
        Some(login),
    )
    .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let ev = capture.one_event("sign in");
    assert_eq!(ev["action"], "session.sign_in");
    assert_eq!(ev["outcome"], "success");
    assert_eq!(ev["actor_oid"], OID);
    assert!(ev["session_ref"].is_string());
    // Again in the same browser, as a step-up does: a new session, and the
    // event of the one that it takes the place of.
    let cookie = |res: &axum::response::Response, name: &str| {
        res.headers()
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
            .find(|c| c.starts_with(name) && !c.ends_with('='))
            .unwrap()
    };
    let first = cookie(&res, "keyring_session=");
    let old_ref = ev["session_ref"].clone();
    let res = get("/auth/start?return_to=%2F".into(), Some(first.clone())).await;
    let url = url::Url::parse(&support::location(&res)).unwrap();
    let q = |k: &str| {
        url.query_pairs()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.into_owned())
            .unwrap()
    };
    let login = cookie(&res, "keyring_login=");
    *w.idp.state.nonce.lock().unwrap() = Some(q("nonce"));
    let back = format!("/auth/callback?code=abc&state={}", q("state"));
    let res = get(back, Some(format!("{login}; {first}"))).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let events = capture.take_events();
    let of = |action: &str| {
        let mut found = events.iter().filter(|e| e["action"] == action);
        let one = found.next().unwrap_or_else(|| panic!("{events:#?}"));
        assert!(found.next().is_none(), "{events:#?}");
        one
    };
    let ended = of("session.expired");
    assert_eq!(ended["reason_code"], "replaced");
    assert_eq!(ended["session_ref"], old_ref);
    assert_eq!(ended["actor_oid"], OID);
    // It was this browser's own session, so its details are on the event.
    assert_eq!(ended["user_agent"], "TestBrowser/2.0");
    assert_eq!(ended["client_ip"], "203.0.113.9");
    assert_ne!(of("session.sign_in")["session_ref"], old_ref);
    let res = get("/auth/callback?code=abc&state=forged".into(), None).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let ev = capture.one_event("sign in failed");
    assert_eq!(ev["action"], "session.sign_in_failed");
    assert_eq!(ev["outcome"], "refused");
    assert_eq!(ev["reason_code"], "stale_sign_in");
    assert!(ev.get("actor_oid").is_none(), "who isn't known yet");
    // Entra not answering, or saying that it can't now, isn't a refusal.
    for (code, outcome, reason) in [
        ("temporarily_unavailable", "failed", "entra_unreachable"),
        ("access_denied", "denied", "access_denied"),
    ] {
        *w.idp.state.behaviour.lock().unwrap() =
            support::TokenBehaviour::ErrorWithCode(code, 90033);
        let res = get("/auth/start?return_to=%2F".into(), None).await;
        let url = url::Url::parse(&support::location(&res)).unwrap();
        let state = url.query_pairs().find(|(k, _)| k == "state").unwrap().1;
        let back = format!("/auth/callback?code=abc&state={state}");
        let login = cookie(&res, "keyring_login=");
        assert!(!get(back, Some(login)).await.status().is_redirection());
        let ev = capture.one_event(code);
        assert_eq!(ev["action"], "session.sign_in_failed", "{code}");
        assert_eq!(ev["outcome"], outcome, "{code}: {ev:#}");
        assert_eq!(ev["reason_code"], reason, "{code}: {ev:#}");
    }
    // Expiry, found by the sweep.
    let id = w.cookie.split('=').nth(1).unwrap();
    let session_ref = w.state.sessions.get(id).unwrap().audit_ref.clone();
    w.state
        .sessions
        .sweep_at(std::time::Instant::now() + keyring::auth::session::ABSOLUTE_TIMEOUT);
    let expired: Vec<Value> = capture
        .take_events()
        .into_iter()
        .filter(|e| e["session_ref"] == session_ref.as_str())
        .collect();
    assert_eq!(expired.len(), 1, "{expired:#?}");
    assert_eq!(expired[0]["action"], "session.expired");
    assert_eq!(expired[0]["actor_oid"], OID);
    assert!(expired[0].get("reason_code").is_none(), "it ran out");
    assert!(
        expired[0].get("user_agent").is_none(),
        "nobody's browser was there: {expired:#?}"
    );
    // One more than a person may have: the one idle the longest makes room.
    let person = keyring::auth::session::User {
        name: "Alex Example".into(),
        username: None,
        subject: keyring::auth::session::UserId {
            sub: "sub".into(),
            oid: Some(OID.into()),
            tid: None,
        },
    };
    let tokens = || keyring::auth::session::UserTokens {
        access_token: keyring::secret::Secret::new("x"),
        expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(60),
        refresh_token: None,
    };
    for _ in 0..=keyring::auth::session::MAX_SESSIONS_PER_USER {
        w.state.sessions.create(person.clone(), tokens());
    }
    let made_room = capture.one_event("too many sessions");
    assert_eq!(made_room["action"], "session.expired");
    assert_eq!(made_room["reason_code"], "too_many_sessions");
    // Expiry, found by the next sign-in: each of them has its event.
    let later = std::time::Instant::now() + keyring::auth::session::IDLE_TIMEOUT;
    w.state.sessions.create_at(person.clone(), tokens(), later);
    let ran_out = capture.take_events();
    assert_eq!(
        ran_out.len(),
        keyring::auth::session::MAX_SESSIONS_PER_USER,
        "{ran_out:#?}"
    );
    for e in &ran_out {
        assert_eq!(e["action"], "session.expired");
        assert!(e.get("reason_code").is_none(), "it ran out: {e}");
    }

    // --- Step-up: a sensitive action sent off to confirm it's you ------
    let w = seeded(&[("KEYRING_STEP_UP_AUTH_CONTEXT", "c1")]).await;
    capture.take_events();
    let kv_calls = w.kv.state.value_reads().len();
    let status = post(
        &w,
        "/v/kv-test/secrets/db-password/reveal",
        &w.csrf,
        &[],
        &[SAME_SITE],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let ev = capture.one_event("step-up required");
    assert_eq!(ev["action"], "secret.reveal");
    assert_eq!(ev["outcome"], "refused");
    assert_eq!(ev["reason_code"], "step_up_required");
    assert_eq!(ev["actor_oid"], OID);
    assert_eq!(ev["item_name"], "db-password");
    // Only the versions list, for the reveal limit: no value was read.
    assert_eq!(
        w.kv.state.value_reads().len(),
        kv_calls,
        "no value was read"
    );
    // The step-up sign-in comes back without the context: refused.
    let start = w
        .app
        .clone()
        .oneshot(
            Request::get("/auth/start?return_to=%2F&reason=step_up")
                .header("cookie", &w.cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let url = url::Url::parse(&support::location(&start)).unwrap();
    let login = start
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
        .find(|c| c.starts_with("keyring_login="))
        .unwrap();
    let q = |k: &str| {
        url.query_pairs()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.into_owned())
            .unwrap()
    };
    *w.idp.state.nonce.lock().unwrap() = Some(q("nonce"));
    let res = w
        .app
        .clone()
        .oneshot(
            Request::get(format!("/auth/callback?code=abc&state={}", q("state")))
                .header("cookie", format!("{}; {login}", w.cookie))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let ev = capture.one_event("step-up not met");
    assert_eq!(ev["action"], "session.sign_in_failed");
    assert_eq!(ev["outcome"], "refused");
    assert_eq!(ev["reason_code"], "step_up_not_met");
    assert_eq!(
        ev["actor_oid"], OID,
        "the ID token was verified, so who is known"
    );
    assert_eq!(ev["actor_upn"], "alex@example.com");

    // --- The client's address behind a trusted proxy --------------------
    let w = seeded(&[("KEYRING_TRUSTED_PROXY_HOPS", "1")]).await;
    capture.take_events();
    let _ = post(
        &w,
        "/v/kv-test/secrets/db-password/reveal",
        &w.csrf,
        &[],
        &[
            SAME_SITE,
            ("x-forwarded-for", "198.51.100.1, 203.0.113.7:5123"),
        ],
    )
    .await;
    let ev = capture.one_event("proxy");
    assert_eq!(ev["client_ip"], "203.0.113.7");
    // Without trusted hops the header is ignored.
    let w = seeded(&[]).await;
    capture.take_events();
    let _ = post(
        &w,
        "/v/kv-test/secrets/db-password/reveal",
        &w.csrf,
        &[],
        &[SAME_SITE, ("x-forwarded-for", "203.0.113.7")],
    )
    .await;
    let ev = capture.one_event("no proxy");
    assert!(ev.get("client_ip").is_none(), "{ev}");
}

/// Key Vault answers a certificate create with 202 Accepted (the mock does
/// the same). Keyring's own event for it is a success, not a refusal. A
/// form Keyring turns down itself, before calling Key Vault, is refused
/// with `invalid_request`.
#[tokio::test]
async fn an_accepted_certificate_create_is_a_success() {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::registry()
        .with(keyring::telemetry::filter(
            tracing_subscriber::filter::LevelFilter::WARN,
        ))
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .event_format(keyring::telemetry::JsonLines)
                .with_writer(capture.clone()),
        );
    let _guard = tracing::subscriber::set_default(subscriber);
    let w = support::world().await;
    let fields = |name: &'static str, cn: &'static str| {
        vec![
            ("name", name),
            ("common_name", cn),
            ("validity_months", "12"),
            ("issuer", "Self"),
            ("key", "RSA-2048"),
            ("format", "pfx"),
            ("renewal", "auto"),
            ("renew_days", "30"),
        ]
    };

    let status = post(
        &w,
        "/v/kv-test/certificates/-/new",
        &w.csrf,
        &fields("web-tls", "app.example.com"),
        &[SAME_SITE],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        w.kv.state.creates.lock().unwrap().len(),
        1,
        "Key Vault was asked"
    );
    let ev = capture.one_event("certificate create");
    assert_eq!(ev["action"], "certificate.create");
    assert_eq!(ev["outcome"], "success", "{ev}");
    assert!(ev.get("reason_code").is_none(), "{ev}");
    assert_eq!(ev["item_name"], "web-tls");
    assert!(ev["kv_request_id"].is_string());

    // Turned down by Keyring's own form check: Key Vault is never asked to
    // make it. The page reads the issuers, which this person may not.
    w.kv.state.fail_each.lock().unwrap().push((
        axum::http::Method::GET,
        "/certificates/issuers".into(),
        403,
        "ForbiddenByRbac",
    ));
    let status = post(
        &w,
        "/v/kv-test/certificates/-/new",
        &w.csrf,
        &fields("other-tls", ""),
        &[SAME_SITE],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(w.kv.state.creates.lock().unwrap().len(), 1);
    // Being refused the issuers isn't why nothing was made.
    let ev = capture.one_event("certificate create, bad form");
    assert_eq!(ev["outcome"], "refused");
    assert_eq!(ev["reason_code"], "invalid_request");
}

#[tokio::test]
async fn settings_applied_quotes_audit_target_in_text_logs() {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::registry()
        .with(keyring::telemetry::filter(
            tracing_subscriber::filter::LevelFilter::WARN,
        ))
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(capture.clone()),
        );
    let _guard = tracing::subscriber::set_default(subscriber);
    let w = support::world_with(&[("KEYRING_PROTECTIVE_MARKING", "OFFICIAL: Sensitive")]).await;
    keyring::audit::settings_applied(&w.state);
    let text = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(
        text.contains("audit_target=\"")
            && text.contains("protective_marking=OFFICIAL: Sensitive emergency_account=false\""),
        "text log must quote multi-token audit_target: {text}"
    );
}

#[test]
fn infra_audit_minimise_descriptions_cover_stdout_and_table() {
    for (name, body) in [
        (
            "infra/app-service/main.bicep",
            include_str!("../infra/app-service/main.bicep"),
        ),
        (
            "infra/app-service/main.example.bicepparam",
            include_str!("../infra/app-service/main.example.bicepparam"),
        ),
        (
            "infra/container-apps/main.bicep",
            include_str!("../infra/container-apps/main.bicep"),
        ),
        (
            "infra/container-apps/main.example.bicepparam",
            include_str!("../infra/container-apps/main.example.bicepparam"),
        ),
        (
            "infra/vm/main.bicep",
            include_str!("../infra/vm/main.bicep"),
        ),
        (
            "infra/vm/main.example.bicepparam",
            include_str!("../infra/vm/main.example.bicepparam"),
        ),
        (
            "infra/terraform/stacks/app-service/variables.tf",
            include_str!("../infra/terraform/stacks/app-service/variables.tf"),
        ),
        (
            "infra/terraform/stacks/app-service/terraform.tfvars.example",
            include_str!("../infra/terraform/stacks/app-service/terraform.tfvars.example"),
        ),
        (
            "infra/terraform/stacks/container-apps/variables.tf",
            include_str!("../infra/terraform/stacks/container-apps/variables.tf"),
        ),
        (
            "infra/terraform/stacks/container-apps/terraform.tfvars.example",
            include_str!("../infra/terraform/stacks/container-apps/terraform.tfvars.example"),
        ),
        (
            "infra/terraform/stacks/vm/variables.tf",
            include_str!("../infra/terraform/stacks/vm/variables.tf"),
        ),
        (
            "infra/terraform/stacks/vm/terraform.tfvars.example",
            include_str!("../infra/terraform/stacks/vm/terraform.tfvars.example"),
        ),
    ] {
        assert!(
            !body.contains("HTTPS audit stream") && !body.contains("HTTPS stream"),
            "{name} still implies audit_minimise only affects the HTTPS stream"
        );
        assert!(
            body.contains("stdout") && body.contains("KeyringAudit_CL"),
            "{name} must state that audit_minimise covers both stdout and KeyringAudit_CL"
        );
    }
}

#[tokio::test]
async fn access_csv_preserves_azure_reason_code_in_audit_event() {
    use support::fault::{Broken, Fault};
    let capture = Capture::default();
    let subscriber = tracing_subscriber::registry()
        .with(keyring::telemetry::filter(
            tracing_subscriber::filter::LevelFilter::WARN,
        ))
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .event_format(keyring::telemetry::JsonLines)
                .with_writer(capture.clone()),
        );
    let _guard = tracing::subscriber::set_default(subscriber);

    // 1. ARM 500 on roleAssignments -> HTTP 502, outcome=failed, preserves Azure reason_code.
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    *w.arm.state.fault.lock().unwrap() = Some(Fault::at(
        "/providers/Microsoft.Authorization/roleAssignments",
        Broken::Status(500),
    ));
    let res = w.get("/v/kv-test/access.csv").await;
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
    let ev = capture.one_event("access.csv ARM 500");
    assert_eq!(ev["action"], "export.csv", "{ev}");
    assert_eq!(ev["outcome"], "failed", "{ev}");
    assert!(
        ev.get("reason_code")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty()),
        "must preserve Azure reason_code instead of wiping it: {ev}"
    );

    // 2. ARM 403 on roleAssignments -> HTTP 403, outcome=denied, preserves AuthorizationFailed.
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    w.arm.state.authz.lock().unwrap().assignments_forbidden = true;
    let res = w.get("/v/kv-test/access.csv").await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let ev = capture.one_event("access.csv ARM 403");
    assert_eq!(ev["action"], "export.csv", "{ev}");
    assert_eq!(ev["outcome"], "denied", "{ev}");
    assert_eq!(ev["reason_code"], "AuthorizationFailed", "{ev}");

    // 3. Parallel ARM failure: 403 on roleAssignments alongside an ignored
    // 400 AadPremiumLicenseRequired on eligible assignments must record
    // denied/AuthorizationFailed regardless of which parallel call finishes last.
    for delay_eligible in [true, false] {
        let w = support::world().await;
        *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
        {
            let mut m = w.arm.state.authz.lock().unwrap();
            m.assignments_forbidden = true;
            m.eligible_status = Some(400);
            m.eligible_code = Some("AadPremiumLicenseRequired");
            if delay_eligible {
                m.eligible_delay = std::time::Duration::from_millis(60);
            } else {
                m.assignments_delay = std::time::Duration::from_millis(60);
            }
        }
        let res = w.get("/v/kv-test/access.csv").await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let ev = capture.one_event("access.csv parallel 403 + 400");
        assert_eq!(ev["action"], "export.csv", "{ev}");
        assert_eq!(
            ev["outcome"], "denied",
            "delay_eligible={delay_eligible}: {ev}"
        );
        assert_eq!(
            ev["reason_code"], "AuthorizationFailed",
            "delay_eligible={delay_eligible}: {ev}"
        );
    }

    // 4. Vault not listed in Resource Graph (no Azure error) -> HTTP 403, outcome=denied.
    let w = support::world().await;
    w.arm.state.vaults.lock().unwrap().clear();
    let res = w.get("/v/kv-test/access.csv").await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let ev = capture.one_event("access.csv unlisted vault");
    assert_eq!(ev["action"], "export.csv", "{ev}");
    assert_eq!(ev["outcome"], "denied", "{ev}");
    assert_eq!(ev["reason_code"], "not_listed", "{ev}");
}
