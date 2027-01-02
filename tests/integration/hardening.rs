//! Security checks across every route that changes something.

use crate::support;
use keyring::auth::step_up::{SignInFacts, unix};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

/// Every POST route, with a name that exists in the seeded mock.
const MUTATING: &[&str] = &[
    "/vaults/select",
    "/environments/set",
    "/v/kv-test/secrets/-/new",
    "/v/kv-test/secrets/db-password/value",
    "/v/kv-test/secrets/db-password/edit",
    "/v/kv-test/secrets/db-password/enabled",
    "/v/kv-test/secrets/db-password/rollback",
    "/v/kv-test/secrets/db-password/copy",
    "/v/kv-test/secrets/db-password/reveal",
    "/v/kv-test/secrets/db-password/share",
    "/v/kv-test/secrets/db-password/share/revoke",
    "/v/kv-test/secrets/db-password/delete",
    "/v/kv-test/secrets/-/deleted/old-secret/recover",
    "/v/kv-test/secrets/-/deleted/old-secret/purge",
    "/v/kv-test/secrets/-/import",
    "/v/kv-test/secrets/-/import/confirm",
    "/v/kv-test/secrets/-/import/cancel",
    "/v/kv-test/secrets/-/bulk",
    "/v/kv-test/secrets/-/bulk/apply",
    "/v/kv-test/certificates/-/upload",
    "/v/kv-test/certificates/-/upload/confirm",
    "/v/kv-test/certificates/-/upload/cancel",
    "/v/kv-test/certificates/-/bulk",
    "/v/kv-test/certificates/-/bulk/apply",
    "/v/kv-test/certificates/-/new",
    "/v/kv-test/certificates/web-tls/enabled",
    "/v/kv-test/certificates/web-tls/details",
    "/v/kv-test/certificates/web-tls/renewal",
    "/v/kv-test/certificates/web-tls/pending/cancel",
    "/v/kv-test/certificates/web-tls/delete",
    "/v/kv-test/certificates/web-tls/download-key",
    "/v/kv-test/certificates/-/deleted/old-cert/recover",
    "/v/kv-test/certificates/-/deleted/old-cert/purge",
    "/v/kv-test/keys/-/new",
    "/v/kv-test/keys/-/bulk",
    "/v/kv-test/keys/-/bulk/apply",
    "/v/kv-test/keys/app-key/rotate",
    "/v/kv-test/keys/app-key/rotation",
    "/v/kv-test/keys/app-key/enabled",
    "/v/kv-test/keys/app-key/details",
    "/v/kv-test/keys/app-key/delete",
    "/v/kv-test/keys/-/deleted/old-key/recover",
    "/v/kv-test/keys/-/deleted/old-key/purge",
    "/v/kv-test/my-access/activate",
    "/v/kv-test/my-access/deactivate",
    "/v/kv-test/my-access/request",
    "/generator",
    "/auth/sign-out",
    "/auth/lock",
];

pub(crate) async fn seeded() -> support::World {
    // Sharing on, so its POST routes are checked here too.
    seed(support::world_with(&[("KEYRING_ALLOW_PURGE", "true"), ("KEYRING_SHARING", "true")]).await)
        .await
}

/// The settings of [`seeded`], and every check that adds to a page or a post.
pub(crate) const STRICT: [(&str, &str); 8] = [
    ("KEYRING_ALLOW_PURGE", "true"),
    ("KEYRING_SHARING", "true"),
    ("KEYRING_REQUIRE_REASON", "all"),
    ("KEYRING_REASON_TICKET_PATTERN", "(INC|CHG)[0-9]{7}"),
    ("KEYRING_PASSWORD_POLICY", "min=14,upper,lower,digit,symbol"),
    ("KEYRING_REQUIRE_OWNER", "true"),
    ("KEYRING_STEP_UP_MAX_AGE", "720"),
    ("KEYRING_STALE_AFTER_DAYS", "1"),
];

/// What a form needs besides [`fields_for`] to get past [`STRICT`].
pub(crate) const STRICT_FIELDS: [(&str, &str); 4] = [
    ("reason", "Checking every form"),
    ("ticket", "INC0012345"),
    ("owner", "ann@example.com"),
    ("value", "Long-Enough-Value-1!"),
];

/// [`seeded`] with every check in [`STRICT`] on, by someone who has just
/// signed in, so step-up asks for nothing more.
pub(crate) async fn seeded_strict() -> support::World {
    let w = support::world_with(&STRICT).await;
    just_signed_in(&w);
    seed(w).await
}

pub(crate) fn just_signed_in(w: &support::World) {
    signed_in_at(w, unix(std::time::SystemTime::now()));
}

/// So long ago that step-up asks for it again.
pub(crate) fn signed_in_long_ago(w: &support::World) {
    signed_in_at(w, 1);
}

fn signed_in_at(w: &support::World, at: i64) {
    let id = w.cookie.split_once('=').unwrap().1;
    let facts = SignInFacts {
        auth_time: Some(at),
        ..SignInFacts::default()
    };
    w.state.sessions.get(id).unwrap().set_sign_in_facts(facts);
}

/// A form posted to `path` that makes a real change: what [`fields_for`]
/// says, what the page itself carries, and what this route needs besides.
/// `strict`: enough to get past [`STRICT`] too.
pub(crate) async fn form_that_works(
    w: &support::World,
    path: &str,
    strict: bool,
) -> Vec<(&'static str, String)> {
    let mut form = fields_for(path.trim_start_matches("/v/kv-test"));
    if strict {
        form.retain(|(k, _)| !STRICT_FIELDS.iter().any(|(s, _)| s == k));
        form.extend(STRICT_FIELDS.map(|(k, v)| (k, v.to_owned())));
    }
    form.push(("description", "Changed by a sweep".into()));
    let more: &[(&str, &str)] = match path.rsplit('/').next().unwrap() {
        "renewal" => &[("renewal", "email"), ("renew_days", "21")],
        "rotation" => &[
            ("rotate_when", "create"),
            ("rotate_days", "90"),
            ("expiry", "365"),
            ("notify_before", "30"),
        ],
        _ => &[],
    };
    form.extend(more.iter().map(|(k, v)| (*k, (*v).to_owned())));
    if path.ends_with("/rollback") {
        let versions: Vec<String> = w.kv.state.secrets.lock().unwrap()["db-password"]
            .versions
            .iter()
            .map(|v| v.version.clone())
            .collect();
        form.push(("version", versions[0].clone()));
        form.push(("current", versions.last().unwrap().clone()));
    } else {
        form.extend(crate::route_sweep::shown_by(w, path).await);
    }
    form
}

/// A secret, a certificate and a key in use, and one of each deleted.
pub(crate) async fn seed(w: support::World) -> support::World {
    let s = &w.kv.state;
    let v1 = s.put("db-password", "one");
    s.put("db-password", "two");
    s.put("old-secret", "x");
    s.soft_delete("old-secret");
    s.add_cert("web-tls", true, "UEZY");
    s.add_cert("old-cert", false, "x");
    w.post(
        "/v/kv-test/certificates/old-cert/delete",
        &[&[("confirm_name", "old-cert")][..], &STRICT_FIELDS].concat(),
    )
    .await;
    s.add_key_with("app-key", "RSA", |_| {});
    s.add_key_with("old-key", "RSA", |_| {});
    w.post(
        "/v/kv-test/keys/old-key/delete",
        &[&[("confirm_name", "old-key")][..], &STRICT_FIELDS].concat(),
    )
    .await;
    let _ = v1;
    w
}

/// A form body that would succeed if the checks weren't there.
pub(crate) fn fields_for(path: &str) -> Vec<(&'static str, String)> {
    let name = path
        .split('/')
        .filter(|p| !p.is_empty())
        .nth(1)
        .unwrap_or_default();
    // `/secrets/-/deleted/{name}/...`
    let name = if name == "-" {
        path.split('/').nth(4).unwrap_or_default()
    } else {
        name
    };
    vec![
        ("confirm_name", name.to_owned()),
        ("name", "new-item".into()),
        ("value", "v".into()),
        ("state", "off".into()),
        ("enabled", "on".into()),
        ("kind", "guid".into()),
        ("common_name", "a.example.com".into()),
        ("validity_months", "12".into()),
        // The bulk change forms: every seeded item, enabled, so a disable
        // would change each one if the checks weren't there.
        ("item", "db-password".into()),
        ("item", "web-tls".into()),
        ("item", "app-key".into()),
        ("op", "disable".into()),
        ("confirm_count", "1".into()),
    ]
}

async fn post_raw(w: &support::World, path: &str, csrf: &str, origin: Option<&str>) -> StatusCode {
    let mut all: Vec<(&str, String)> = vec![("csrf", csrf.to_owned())];
    all.extend(fields_for(path));
    let body: String = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(all.iter().map(|(k, v)| (*k, v.as_str())))
        .finish();
    let mut req = Request::post(path)
        .header("cookie", &w.cookie)
        .header("content-type", "application/x-www-form-urlencoded");
    if let Some(o) = origin {
        req = req.header("origin", o);
    }
    w.app
        .clone()
        .oneshot(req.body(Body::from(body)).unwrap())
        .await
        .unwrap()
        .status()
}

/// Everything Key Vault holds, so any change at all shows.
pub(crate) fn kv_snapshot(w: &support::World) -> String {
    let s = &w.kv.state;
    format!(
        "{:?} {:?} {:?} {:?} {:?} {:?}",
        s.secrets.lock().unwrap(),
        s.deleted.lock().unwrap(),
        s.certs.lock().unwrap(),
        s.deleted_certs.lock().unwrap(),
        s.keys.lock().unwrap(),
        s.deleted_keys.lock().unwrap(),
    )
}

#[tokio::test]
async fn every_mutating_route_refuses_a_forged_token() {
    let w = seeded().await;
    let before = kv_snapshot(&w);
    let reads_before = w.kv.state.value_reads().len();
    for path in MUTATING {
        let status = if *path == "/v/kv-test/secrets/-/import" {
            // Multipart, with a real file, so only the token is wrong.
            w.post_multipart_with_csrf(
                "forged-token",
                path,
                &[support::Part::File("file", ".env", b"NEW_ONE=x\n")],
            )
            .await
            .status()
        } else if *path == "/v/kv-test/certificates/-/upload" {
            // Multipart, with a real file, so only the token is wrong.
            let pfx: &[u8] = include_bytes!("../fixtures/test-plain.pfx");
            w.post_multipart_with_csrf(
                "forged-token",
                path,
                &[
                    support::Part::File("file", "a.pfx", pfx),
                    support::Part::Text("name", "new-cert"),
                ],
            )
            .await
            .status()
        } else {
            post_raw(&w, path, "forged-token", Some("http://localhost:3000")).await
        };
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }
    assert_eq!(kv_snapshot(&w), before, "nothing changed in Key Vault");
    assert_eq!(
        w.kv.state.value_reads().len(),
        reads_before,
        "no values read"
    );
}

#[tokio::test]
async fn every_mutating_route_refuses_cross_site_posts() {
    let w = seeded().await;
    let before = kv_snapshot(&w);
    let csrf = w.csrf.clone();
    for origin in [
        Some("https://evil.example"),
        Some("http://localhost:3000.evil.example"),
        None,
    ] {
        for path in MUTATING {
            // Even with the right token, a post from another site is refused.
            let status = post_raw(&w, path, &csrf, origin).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path} from {origin:?}");
        }
    }
    assert_eq!(kv_snapshot(&w), before);
}

#[tokio::test]
async fn mutating_routes_list_is_complete() {
    // Any new POST route must be added to MUTATING above.
    let src = include_str!("../../src/routes/mod.rs");
    // `audited(...)` is a POST route that writes an audit event; the one
    // `post(handler)` inside its definition isn't a route.
    let audited = src.matches("audited(").count();
    let posts = src.matches("post(").count() - 1 + audited;
    assert_eq!(
        posts,
        MUTATING.len(),
        "routes::mod has {posts} post handlers; update MUTATING"
    );
}

#[tokio::test]
async fn oversized_bodies_are_refused() {
    let w = support::world().await;
    w.kv.state.put("db-password", "x");
    let big = "a".repeat(300 * 1024);
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[("name", "x"), ("value", &big)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let html = support::body_text(res).await;
    assert!(html.contains("That was too much to send"), "{html}");

    // A form that holds no value or file takes far less.
    let send = async |bytes: usize| {
        let name = "a".repeat(bytes);
        w.post(
            "/v/kv-test/secrets/db-password/delete",
            &[("confirm_name", name.as_str())],
        )
        .await
        .status()
    };
    let most = keyring::routes::MAX_FORM_BYTES;
    assert_eq!(send(most).await, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(send(most - 512).await, StatusCode::UNPROCESSABLE_ENTITY);
    // Anything else a form can't be is another page.
    let res = w.get("/v/kv-test/secrets?page=x").await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let html = support::body_text(res).await;
    assert!(html.contains("Keyring couldn&#39;t read that"), "{html}");
}

#[tokio::test]
async fn headers_on_every_kind_of_response() {
    let w = seeded().await;
    let pages = [
        "/",
        "/vaults",
        "/v/kv-test/secrets",
        "/v/kv-test/secrets/db-password",
        "/v/kv-test/certificates",
        "/v/kv-test/keys",
        "/expiry",
        "/expiry/age",
        "/expiry/age.csv",
        "/vault-health",
        "/vault-health.csv",
        "/defender",
        "/defender.csv",
        "/search?q=db",
        "/generator",
        "/status",
        "/about",
        "/v/kv-test/audit",
        "/nope",
        "/auth/sign-in",
        "/healthz",
        "/static/app.js",
    ];
    for path in pages {
        let res = w.get(path).await;
        let h = res.headers();
        let csp = h
            .get("content-security-policy")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        assert!(
            csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'"),
            "{path}: {csp}"
        );
        assert!(!csp.contains("unsafe-"), "{path}");
        assert_eq!(
            h.get("x-content-type-options").unwrap(),
            "nosniff",
            "{path}"
        );
        assert_eq!(h.get("x-frame-options").unwrap(), "DENY", "{path}");
        assert_eq!(h.get("referrer-policy").unwrap(), "same-origin", "{path}");
    }
}

#[test]
fn no_unsafe_code() {
    let toml = include_str!("../../Cargo.toml");
    assert!(toml.contains("unsafe_code = \"forbid\""));
}

/// What a real browser sends on a same-origin form post under Keyring's
/// own referrer policy: `Sec-Fetch-Site`, an `Origin`, and (with
/// `same-origin`) a same-site `Referer`. Older browsers send only the last
/// two. Both must be accepted.
#[tokio::test]
async fn browser_shaped_same_origin_posts_are_accepted() {
    let w = support::world().await;
    for headers in [
        vec![
            ("sec-fetch-site", "same-origin"),
            ("origin", "http://localhost:3000"),
        ],
        vec![("sec-fetch-site", "same-origin"), ("origin", "null")],
        vec![
            ("origin", "http://localhost:3000"),
            ("referer", "http://localhost:3000/generator"),
        ],
        vec![("referer", "http://localhost:3000/generator")],
    ] {
        let body = format!("csrf={}&kind=guid", w.csrf);
        let mut req = Request::post("/generator")
            .header("cookie", &w.cookie)
            .header("content-type", "application/x-www-form-urlencoded");
        for (k, v) in &headers {
            req = req.header(*k, *v);
        }
        let res = w
            .app
            .clone()
            .oneshot(req.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{headers:?}");
    }
    // And the referrer policy the pages send keeps Origin and Referer on
    // same-origin requests.
    let res = w.get("/generator").await;
    let policy = res
        .headers()
        .get("referrer-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        matches!(
            policy,
            "same-origin" | "strict-origin" | "strict-origin-when-cross-origin"
        ),
        "{policy}"
    );
}

#[test]
fn fixed_pages_cant_collide_with_item_names() {
    // Every fixed page beside `/secrets/{name}`, `/certificates/{name}` and
    // `/keys/{name}` must sit under `/-/`, which Key Vault can't use as a
    // name, or an item with that name couldn't be opened.
    let src = include_str!("../../src/routes/mod.rs");
    // Paths are relative to the `/v/{vault}` nest. The old addresses'
    // `{*rest}` catch-alls only redirect, so they're skipped.
    for prefix in ["\"/secrets/", "\"/certificates/", "\"/keys/"] {
        let mut seen = 0;
        for chunk in src.split(prefix).skip(1) {
            let first = chunk.split(['/', '"']).next().unwrap_or_default();
            if first == "{*rest}" {
                continue;
            }
            seen += 1;
            assert!(
                first == "{name}" || first == "-",
                "{prefix}{first} is a fixed page that could be an item name"
            );
        }
        assert!(
            seen > 0,
            "{prefix} matched no routes, so nothing was checked"
        );
    }
}

#[tokio::test]
async fn static_files_are_versioned_and_cached_for_a_year() {
    let w = support::world().await;
    let (_, html) = w.page("/").await;
    let start = html
        .find("/static/app.js?v=")
        .expect("versioned script tag");
    let url = &html[start..];
    let url = &url[..url.find('"').unwrap()];
    let res = w.get(url).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers().get("cache-control").unwrap(),
        "public, max-age=31536000, immutable"
    );
    assert!(html.contains("/static/style.css?v="));
    // Pages left open across an upgrade still get the file, briefly cached.
    for old in ["/static/app.js", "/static/app.js?v=0123456789abcdef"] {
        let res = w.get(old).await;
        assert_eq!(res.status(), StatusCode::OK, "{old}");
        assert_eq!(
            res.headers().get("cache-control").unwrap(),
            "public, max-age=300",
            "{old}"
        );
    }
}

#[tokio::test]
async fn favicon_is_a_short_empty_answer() {
    let w = support::world().await;
    let res = w.get("/favicon.ico").await;
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    assert!(support::body_text(res).await.is_empty());
}

#[tokio::test]
async fn cross_site_refusal_is_a_styled_page() {
    let w = support::world().await;
    let req = Request::post("/generator")
        .header("cookie", &w.cookie)
        .header("origin", "https://evil.example")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!("csrf={}&kind=guid", w.csrf)))
        .unwrap();
    let res = w.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(
        res.headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    let html = support::body_text(res).await;
    assert!(html.contains("<html lang=\"en-AU\">"));
    assert!(html.contains("/static/style.css?v="));
    assert!(html.contains("didn't come from Keyring"));
    assert!(html.contains("href=\"/\">Back to home</a>"));
}

/// The Origin check has exactly one exemption, the Event Grid webhook,
/// which checks an Entra token instead. With the webhook on, every other
/// mutating route still refuses a post with no Origin, and a path that
/// only looks like the webhook's isn't exempt.
#[tokio::test]
async fn only_the_webhook_skips_the_origin_check() {
    let mi = support::start_identity().await;
    let w = support::world_configured(
        vec![
            (
                "KEYRING_MANAGED_IDENTITY_CLIENT_ID",
                support::IDENTITY_CLIENT_ID.to_owned(),
            ),
            ("IDENTITY_ENDPOINT", mi.endpoint()),
            ("IDENTITY_HEADER", support::IDENTITY_HEADER.to_owned()),
            (
                "KEYRING_NOTIFY_ACS_ENDPOINT",
                "https://keyring-mail.australia.communication.azure.com".to_owned(),
            ),
            (
                "KEYRING_NOTIFY_SENDER",
                "DoNotReply@mail.example.com".to_owned(),
            ),
            ("KEYRING_NOTIFY_TYPES", "expiry".to_owned()),
            (
                "KEYRING_TEST_NOTIFY_ACS_URL",
                "http://127.0.0.1:9".to_owned(),
            ),
        ],
        |_| {},
    )
    .await;
    assert!(w.state.expiry_hook.is_some(), "the webhook is on");
    let csrf = w.csrf.clone();
    for path in MUTATING {
        let status = post_raw(&w, path, &csrf, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path} with no Origin");
    }
    let post = |path: &'static str| {
        Request::post(path)
            .header("content-type", "application/json")
            .body(Body::from("[]"))
            .unwrap()
    };
    // The webhook: past the Origin check, refused by its token check.
    let res = w
        .app
        .clone()
        .oneshot(post("/hooks/eventgrid"))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    // Near misses get the Origin check like any other path.
    for path in [
        "/hooks/eventgrid/",
        "/hooks/eventgrid/x",
        "/hooks/eventgridx",
        "/hooks/EventGrid",
        "/hooks",
        "/v/kv-test/hooks/eventgrid",
    ] {
        let res = w.app.clone().oneshot(post(path)).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{path}");
    }
    // The one exemption, in the source: one call, to one exact path.
    let src = include_str!("../../src/routes/origin.rs");
    let code = &src[..src.find("#[cfg(test)]").unwrap()];
    assert_eq!(code.matches("exempt(").count(), 2, "the fn and its one use");
    assert!(src.contains("path == crate::notify::expiry::HOOK_PATH"));
    assert_eq!(keyring::notify::expiry::HOOK_PATH, "/hooks/eventgrid");
}

/// What the next page says after each change that was made.
const TOLD: [(&str, &str); 25] = [
    ("/secrets/-/new", "Created new-item."),
    (
        "/secrets/-/import/cancel",
        "This import preview is no longer waiting. Any newer preview is unchanged. If you pressed Import before this, look for the secrets in the list before trying again.",
    ),
    (
        "/secrets/-/deleted/{name}/recover",
        "Recovering old-secret, with its value and versions. It can take a few seconds to show in secrets. Refresh that list if it isn&#39;t there yet.",
    ),
    (
        "/secrets/-/deleted/{name}/purge",
        "Permanently deleted old-secret.",
    ),
    (
        "/secrets/{name}/delete",
        "Deleted db-password. You can recover it from deleted secrets for 90 days.",
    ),
    (
        "/secrets/{name}/value",
        "Saved a new version of db-password. The old value is still in its versions.",
    ),
    ("/secrets/{name}/edit", "Saved changes to db-password."),
    ("/secrets/{name}/enabled", "Disabled db-password."),
    (
        "/secrets/{name}/rollback",
        "Rolled back db-password. Version (version) is a copy of (version) and is now current. Nothing was deleted.",
    ),
    (
        "/certificates/-/upload/cancel",
        "This upload preview is no longer waiting. Any newer preview is unchanged. If you pressed Upload before this, look for the certificate in the list before trying again.",
    ),
    (
        "/certificates/-/new",
        "Creating new-item. This usually takes a few seconds.",
    ),
    (
        "/certificates/-/deleted/{name}/recover",
        "Recovering old-cert, with every version. It can take a few seconds to show in certificates. Refresh that list if it isn&#39;t there yet.",
    ),
    (
        "/certificates/-/deleted/{name}/purge",
        "Permanently deleted old-cert.",
    ),
    (
        "/certificates/{name}/delete",
        "Deleted web-tls. You can recover it from deleted certificates for 90 days.",
    ),
    ("/certificates/{name}/details", "Saved changes to web-tls."),
    ("/certificates/{name}/enabled", "Disabled web-tls."),
    (
        "/certificates/{name}/renewal",
        "Saved what happens near expiry for web-tls.",
    ),
    ("/keys/-/new", "Created new-item."),
    (
        "/keys/-/deleted/{name}/recover",
        "Recovering old-key, with every version. It can take a few seconds to show in keys. Refresh that list if it isn&#39;t there yet.",
    ),
    (
        "/keys/-/deleted/{name}/purge",
        "Permanently deleted old-key.",
    ),
    ("/keys/{name}/details", "Saved changes to app-key."),
    ("/keys/{name}/enabled", "Disabled app-key."),
    (
        "/keys/{name}/rotate",
        "Rotated app-key. Version (version) is now current. Older versions still work for decrypting and verifying.",
    ),
    (
        "/keys/{name}/rotation",
        "Saved the rotation policy for app-key.",
    ),
    (
        "/keys/{name}/delete",
        "Deleted app-key. You can recover it from deleted keys for 90 days.",
    ),
];

/// A change that was made is said to be, by name, at the top of the page it
/// leads to: the words for that change and no other.
#[tokio::test]
async fn the_page_after_a_change_says_what_was_done() {
    let version = regex::Regex::new("[0-9a-f]{8}").unwrap();
    let mut told = Vec::new();
    for (pattern, _, post) in crate::route_sweep::routes() {
        if !post || !pattern.starts_with("/v/") {
            continue;
        }
        let w = seeded().await;
        let path = crate::route_sweep::fill(
            &mut crate::bug_history_props::Rng::from_env(1),
            &pattern,
            true,
        );
        let form = form_that_works(&w, &path, false).await;
        let fields: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let res = w.post(&path, &fields).await;
        let Some(flash) = support::flash_cookie(&res) else {
            continue;
        };
        let to = support::location(&res);
        let mut req = axum::http::Request::get(&to);
        req = req.header("cookie", format!("{}; {flash}", w.cookie));
        let req = req.body(axum::body::Body::empty()).unwrap();
        let next = tower::ServiceExt::oneshot(w.app.clone(), req)
            .await
            .unwrap();
        let html = support::body_text(next).await;
        let at = html.find("data-flash>").expect("a message") + "data-flash>".len();
        let said = html[at..].split("</p>").next().unwrap().to_owned();
        let said = version.replace_all(&said, "(version)").into_owned();
        told.push((pattern.trim_start_matches("/v/{vault}").to_owned(), said));
    }
    let told: Vec<_> = told.iter().map(|(p, s)| (p.as_str(), s.as_str())).collect();
    assert_eq!(told, TOLD, "{told:#?}");
}

/// Oversized 2xx responses from Key Vault are rejected as unreadable while
/// oversized 403 error bodies still report the 403 refusal without buffering
/// unbounded memory.
#[tokio::test]
async fn oversized_azure_responses_are_capped() {
    use axum::Router;
    use axum::body::Body;
    use axum::http::header::CONTENT_LENGTH;
    use axum::response::Response;
    use axum::routing::get;

    let kv_over = keyring::http::MAX_KEY_VAULT_RESPONSE_BYTES + 1;
    let err_over = keyring::http::MAX_AZURE_ERROR_BYTES + 4096;
    let app = Router::new()
        .route(
            "/kv-test/secrets",
            get(move || async move {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_LENGTH, kv_over.to_string())
                    .body(Body::empty())
                    .unwrap()
            }),
        )
        .route(
            "/kv-test/keys",
            get(move || async move {
                Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .body(Body::from(vec![b'x'; err_over]))
                    .unwrap()
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let kv_url = format!("http://{addr}");
    let w = support::world_configured(Vec::new(), |cfg| {
        cfg.keyvault_test_base = Some(kv_url);
    })
    .await;

    // 2xx over the 2 MiB Key Vault cap -> 502 unreadable response page.
    let (status, html) = w.page("/v/kv-test/secrets").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{html}");
    assert!(
        html.contains("Azure sent an answer Keyring didn&#39;t understand"),
        "{html}"
    );

    // 403 with a >64 KiB error body still reports 403 permission denied.
    let (status, html) = w.page("/v/kv-test/keys").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{html}");
    assert!(html.contains("Key Vault"), "{html}");

    server.abort();
}

/// Optional integrations (Microsoft Graph, audit ingestion sink, ACS email)
/// stay completely silent when not enabled in configuration.
#[tokio::test]
async fn optional_services_receive_zero_requests_when_disabled() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    async fn counting_server() -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        let app = axum::Router::new().fallback(move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                StatusCode::INTERNAL_SERVER_ERROR
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), hits, handle)
    }

    let (graph_url, graph_hits, graph_srv) = counting_server().await;
    let (ingest_url, ingest_hits, ingest_srv) = counting_server().await;
    let (acs_url, acs_hits, acs_srv) = counting_server().await;

    let w = support::world_configured(
        vec![
            ("KEYRING_TEST_GRAPH_URL", graph_url),
            ("KEYRING_TEST_AUDIT_INGESTION_URL", ingest_url),
            ("KEYRING_TEST_NOTIFY_ACS_URL", acs_url),
        ],
        |_| {},
    )
    .await;
    assert!(!w.state.config.sharing);
    assert!(w.state.audit_sink.is_none());
    assert!(w.state.notifier.is_none());
    w.kv.state.put("db-password", "synthetic-value");
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];

    for path in [
        "/",
        "/vaults",
        "/v/kv-test/secrets",
        "/v/kv-test/secrets/db-password",
        "/expiry",
        "/status",
        "/about",
        "/healthz",
        "/healthz/audit",
        "/healthz/notify",
    ] {
        let res = w.get(path).await;
        assert_eq!(res.status(), StatusCode::OK, "{path}");
    }
    let reveal = w.post("/v/kv-test/secrets/db-password/reveal", &[]).await;
    assert_eq!(reveal.status(), StatusCode::OK);
    // Sharing routes stay 404 and never call Graph.
    let share = w.get("/v/kv-test/share/people?q=alex").await;
    assert_eq!(share.status(), StatusCode::NOT_FOUND);

    assert_eq!(
        graph_hits.load(Ordering::SeqCst),
        0,
        "Graph called when sharing is off"
    );
    assert_eq!(
        ingest_hits.load(Ordering::SeqCst),
        0,
        "Audit sink called when off"
    );
    assert_eq!(
        acs_hits.load(Ordering::SeqCst),
        0,
        "ACS called when notify is off"
    );

    graph_srv.abort();
    ingest_srv.abort();
    acs_srv.abort();
}

/// Two operators opening the same secret concurrently and saving at the same
/// time cannot silently overwrite each other: one succeeds and the second sees
/// a conflict or busy refusal while the winning change remains intact.
#[tokio::test]
async fn two_operators_cannot_silently_overwrite_each_other() {
    use keyring::auth::session::{User, UserId, UserTokens};
    use keyring::secret::Secret;

    let w = support::world().await;
    w.kv.state.put_with("shared-secret", "v1", |v| {
        v.tags.insert("description".into(), "initial".into());
    });

    // Sign in a second distinct operator on the same AppState.
    let bob_id = w.state.sessions.create(
        User {
            name: "Bob".into(),
            username: Some("bob@example.com".into()),
            subject: UserId {
                sub: "sub-bob".into(),
                oid: Some("00000000-0000-0000-0000-000000000002".into()),
                tid: Some("00000000-0000-0000-0000-000000000001".into()),
            },
        },
        UserTokens {
            access_token: Secret::new("bob-token"),
            expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(3600),
            refresh_token: Some(Secret::new("bob-refresh")),
        },
    );
    let bob_session = w.state.sessions.get(&bob_id).unwrap();
    let bob_csrf = bob_session.csrf_for(Some("kv-test"));
    let bob_cookie = format!("keyring_session={bob_id}");

    // Both Alice (w) and Bob open the Edit details form on the same version.
    let (_, alice_form) = w.page("/v/kv-test/secrets/shared-secret/edit").await;
    let alice_ver = support::hidden_value(&alice_form, "version").unwrap();
    let alice_upd = support::hidden_value(&alice_form, "updated").unwrap();

    let bob_get = axum::http::Request::get("/v/kv-test/secrets/shared-secret/edit")
        .header("cookie", &bob_cookie)
        .body(axum::body::Body::empty())
        .unwrap();
    let bob_form = support::body_text(
        tower::ServiceExt::oneshot(w.app.clone(), bob_get)
            .await
            .unwrap(),
    )
    .await;
    let bob_ver = support::hidden_value(&bob_form, "version").unwrap();
    let bob_upd = support::hidden_value(&bob_form, "updated").unwrap();
    assert_eq!(alice_ver, bob_ver);
    assert_eq!(alice_upd, bob_upd);

    // Slow down Key Vault slightly so both POSTs genuinely overlap in flight.
    *w.kv.state.delay.lock().unwrap() = std::time::Duration::from_millis(80);

    let alice_fields = [
        ("description", "alice-edit"),
        ("enabled", "on"),
        ("version", alice_ver.as_str()),
        ("updated", alice_upd.as_str()),
    ];
    let alice_post = w.post("/v/kv-test/secrets/shared-secret/edit", &alice_fields);
    let form_encode = |pairs: &[(&str, &str)]| -> String {
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish()
    };
    let bob_body = form_encode(&[
        ("csrf", bob_csrf.as_str()),
        ("description", "bob-edit"),
        ("enabled", "on"),
        ("version", bob_ver.as_str()),
        ("updated", bob_upd.as_str()),
    ]);
    let bob_req = axum::http::Request::post("/v/kv-test/secrets/shared-secret/edit")
        .header("cookie", &bob_cookie)
        .header("origin", "http://localhost:3000")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(axum::body::Body::from(bob_body))
        .unwrap();
    let bob_post = async {
        tower::ServiceExt::oneshot(w.app.clone(), bob_req)
            .await
            .unwrap()
    };

    let (alice_res, bob_res) = tokio::join!(alice_post, bob_post);
    let (s_a, s_b) = (alice_res.status(), bob_res.status());

    // Exactly one wins (303); the other is blocked with 409 Conflict or 503 Busy.
    assert!(
        (s_a == StatusCode::SEE_OTHER
            && matches!(s_b, StatusCode::CONFLICT | StatusCode::SERVICE_UNAVAILABLE))
            || (s_b == StatusCode::SEE_OTHER
                && matches!(s_a, StatusCode::CONFLICT | StatusCode::SERVICE_UNAVAILABLE)),
        "expected one 303 winner and one 409/503 refusal, got alice={s_a} bob={s_b}"
    );
    let saved_desc =
        w.kv.state
            .current("shared-secret")
            .unwrap()
            .tags
            .get("description")
            .cloned()
            .unwrap_or_default();
    if s_a == StatusCode::SEE_OTHER {
        assert_eq!(saved_desc, "alice-edit");
    } else {
        assert_eq!(saved_desc, "bob-edit");
    }

    // Sequential follow-up with the stale form also gets 409 Conflict.
    *w.kv.state.delay.lock().unwrap() = std::time::Duration::ZERO;
    let stale_body = form_encode(&[
        ("csrf", bob_csrf.as_str()),
        ("description", "bob-stale-overwrite"),
        ("enabled", "on"),
        ("version", bob_ver.as_str()),
        ("updated", bob_upd.as_str()),
    ]);
    let stale_req = axum::http::Request::post("/v/kv-test/secrets/shared-secret/edit")
        .header("cookie", &bob_cookie)
        .header("origin", "http://localhost:3000")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(axum::body::Body::from(stale_body))
        .unwrap();
    let stale_res = tower::ServiceExt::oneshot(w.app.clone(), stale_req)
        .await
        .unwrap();
    assert_eq!(stale_res.status(), StatusCode::CONFLICT);
    let stale_html = support::body_text(stale_res).await;
    assert!(
        stale_html.contains("changed since you opened it"),
        "{stale_html}"
    );

    // Also race two concurrent "Set a new value" saves on the same version.
    let (_, alice_val_form) = w.page("/v/kv-test/secrets/shared-secret/value").await;
    let v_ver = support::hidden_value(&alice_val_form, "version").unwrap();
    let v_upd = support::hidden_value(&alice_val_form, "updated").unwrap();
    *w.kv.state.delay.lock().unwrap() = std::time::Duration::from_millis(80);
    let alice_val_fields = [
        ("value", "alice-new-val"),
        ("enabled", "on"),
        ("version", v_ver.as_str()),
        ("updated", v_upd.as_str()),
    ];
    let alice_val_post = w.post("/v/kv-test/secrets/shared-secret/value", &alice_val_fields);
    let bob_val_body = form_encode(&[
        ("csrf", bob_csrf.as_str()),
        ("value", "bob-new-val"),
        ("enabled", "on"),
        ("version", v_ver.as_str()),
        ("updated", v_upd.as_str()),
    ]);
    let bob_val_req = axum::http::Request::post("/v/kv-test/secrets/shared-secret/value")
        .header("cookie", &bob_cookie)
        .header("origin", "http://localhost:3000")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(axum::body::Body::from(bob_val_body))
        .unwrap();
    let bob_val_post = async {
        tower::ServiceExt::oneshot(w.app.clone(), bob_val_req)
            .await
            .unwrap()
    };
    let (va, vb) = tokio::join!(alice_val_post, bob_val_post);
    let (sva, svb) = (va.status(), vb.status());
    assert!(
        (sva == StatusCode::SEE_OTHER
            && matches!(svb, StatusCode::CONFLICT | StatusCode::SERVICE_UNAVAILABLE))
            || (svb == StatusCode::SEE_OTHER
                && matches!(sva, StatusCode::CONFLICT | StatusCode::SERVICE_UNAVAILABLE)),
        "expected one 303 winner and one 409/503 refusal on /value, got alice={sva} bob={svb}"
    );
}

/// Two distinct signed-in sessions on the same AppState cannot read each
/// other's cached vault lists, pending uploads, pending imports, or CSRF tokens.
#[tokio::test]
async fn data_does_not_cross_between_sessions() {
    use keyring::auth::session::{User, UserId, UserTokens};
    use keyring::secret::Secret;

    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    w.kv.state.put("alice-only-secret", "secret-a");

    // Alice stages both a pending certificate upload and a pending secret import,
    // then populates her session's vault list cache (POSTs to a vault clear that
    // session's cache for that vault).
    let preview = w
        .post_multipart(
            "/v/kv-test/certificates/-/upload",
            &[
                support::Part::Text("name", "alice-cert"),
                support::Part::File(
                    "file",
                    "cert.pfx",
                    include_bytes!("../fixtures/test-plain.pfx"),
                ),
                support::Part::Text("enabled", "on"),
                support::Part::Text("exportable", "on"),
            ],
        )
        .await;
    assert_eq!(preview.status(), StatusCode::OK);
    let preview_html = support::body_text(preview).await;
    let alice_upload_id = support::hidden_value(&preview_html, "upload_id").unwrap();
    let alice_csrf = support::hidden_value(&preview_html, "csrf").unwrap();

    let imp_preview = w
        .post_multipart(
            "/v/kv-test/secrets/-/import",
            &[support::Part::File(
                "file",
                "alice.env",
                b"alice-imported=AliceImportVal\n",
            )],
        )
        .await;
    assert_eq!(imp_preview.status(), StatusCode::OK);
    let imp_html = support::body_text(imp_preview).await;
    let alice_import_id = support::hidden_value(&imp_html, "import_id").unwrap();

    let (status, alice_expiry) = w.page("/expiry").await;
    assert_eq!(status, StatusCode::OK);
    assert!(alice_expiry.contains("alice-only-secret"));

    // Keep kv-test listed in ARM so Bob genuinely queries kv-test (exercising
    // session cached_list isolation), while Key Vault refuses Bob's calls with 403.
    *w.kv.state.fail.lock().unwrap() = Some((403, "Forbidden"));

    let bob_id = w.state.sessions.create(
        User {
            name: "Bob".into(),
            username: Some("bob@example.com".into()),
            subject: UserId {
                sub: "sub-bob".into(),
                oid: Some("00000000-0000-0000-0000-000000000002".into()),
                tid: Some("00000000-0000-0000-0000-000000000001".into()),
            },
        },
        UserTokens {
            access_token: Secret::new("bob-token"),
            expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(3600),
            refresh_token: Some(Secret::new("bob-refresh")),
        },
    );
    let bob_session = w.state.sessions.get(&bob_id).unwrap();
    let bob_csrf = bob_session.csrf_for(Some("kv-test"));
    let bob_cookie = format!("keyring_session={bob_id}");
    assert_ne!(alice_csrf, bob_csrf);

    let form_encode = |pairs: &[(&str, &str)]| -> String {
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish()
    };

    // 1. Run Alice (reading from her session's cached list) and Bob (hitting
    //    /expiry, /search, and /v/kv-test/secrets directly) concurrently on the
    //    same AppState. Bob must never see Alice's cached secret.
    let bob_get = |path: &'static str| {
        let app = w.app.clone();
        let cookie = bob_cookie.clone();
        async move {
            let req = axum::http::Request::get(path)
                .header("cookie", &cookie)
                .body(axum::body::Body::empty())
                .unwrap();
            let res = tower::ServiceExt::oneshot(app, req).await.unwrap();
            (path, res.status(), support::body_text(res).await)
        }
    };
    let ((_, alice_cached), bob_expiry, bob_search, bob_list) = tokio::join!(
        w.page("/expiry"),
        bob_get("/expiry"),
        bob_get("/search?q=alice-only"),
        bob_get("/v/kv-test/secrets"),
    );
    assert!(alice_cached.contains("alice-only-secret"));
    for (path, _, html) in [&bob_expiry, &bob_search, &bob_list] {
        assert!(
            !html.contains("alice-only-secret"),
            "Bob saw Alice's cached secret on {path}: {html}"
        );
    }
    assert_eq!(bob_list.1, StatusCode::FORBIDDEN);

    // 2. Bob cannot confirm Alice's pending certificate upload or pending import
    //    (even with Bob's own valid CSRF).
    let steal_upload = form_encode(&[
        ("csrf", bob_csrf.as_str()),
        ("upload_id", alice_upload_id.as_str()),
    ]);
    let steal_import = form_encode(&[
        ("csrf", bob_csrf.as_str()),
        ("import_id", alice_import_id.as_str()),
    ]);
    let bob_post = |path: &'static str, body: String| {
        let app = w.app.clone();
        let cookie = bob_cookie.clone();
        async move {
            let req = axum::http::Request::post(path)
                .header("cookie", &cookie)
                .header("origin", "http://localhost:3000")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(axum::body::Body::from(body))
                .unwrap();
            tower::ServiceExt::oneshot(app, req).await.unwrap()
        }
    };
    let (up_res, imp_res) = tokio::join!(
        bob_post("/v/kv-test/certificates/-/upload/confirm", steal_upload),
        bob_post("/v/kv-test/secrets/-/import/confirm", steal_import),
    );
    assert_eq!(up_res.status(), StatusCode::GONE);
    assert_eq!(imp_res.status(), StatusCode::GONE);

    // 3. Bob cannot use Alice's CSRF token on a POST.
    let bad_csrf = form_encode(&[
        ("csrf", alice_csrf.as_str()),
        ("upload_id", alice_upload_id.as_str()),
    ]);
    let req = axum::http::Request::post("/v/kv-test/certificates/-/upload/confirm")
        .header("cookie", &bob_cookie)
        .header("origin", "http://localhost:3000")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(axum::body::Body::from(bad_csrf))
        .unwrap();
    let res = tower::ServiceExt::oneshot(w.app.clone(), req)
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // 4. Alice's pending upload is still intact for Alice once Key Vault is reachable again.
    *w.kv.state.fail.lock().unwrap() = None;
    let alice_confirm = w
        .post(
            "/v/kv-test/certificates/-/upload/confirm",
            &[("upload_id", &alice_upload_id)],
        )
        .await;
    assert_eq!(alice_confirm.status(), StatusCode::SEE_OTHER);
}
