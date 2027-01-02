//! Sign-in flow against a mock Entra ID.

use crate::support;

use axum::Router;
use axum::body::Body;
use axum::http::header::{COOKIE, LOCATION, SET_COOKIE};
use axum::http::{Request, Response, StatusCode};
use http_body_util::BodyExt;
use support::{MockIdp, TokenBehaviour};
use tower::ServiceExt;

struct Harness {
    app: Router,
    idp: MockIdp,
}

impl Harness {
    async fn new() -> Self {
        let idp = support::start_idp().await;
        let config = support::config_with(&idp.authority(), "http://localhost:3000");
        let app = keyring::app(keyring::AppState::new(config));
        Self { app, idp }
    }

    async fn get(&self, path: &str, cookies: &[String]) -> Response<Body> {
        let mut req = Request::get(path);
        if !cookies.is_empty() {
            req = req.header(COOKIE, cookies.join("; "));
        }
        self.app
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn post(&self, path: &str, cookies: &[String], form: &str) -> Response<Body> {
        let req = Request::post(path)
            .header("origin", "http://localhost:3000")
            .header(COOKIE, cookies.join("; "))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(form.to_owned()))
            .unwrap();
        self.app.clone().oneshot(req).await.unwrap()
    }

    /// Run `/auth/start`, returning the Entra URL and the login cookie.
    async fn start(&self, return_to: &str) -> (url::Url, String) {
        let res = self
            .get(&format!("/auth/start?return_to={return_to}"), &[])
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let location = url::Url::parse(location(&res)).unwrap();
        let cookie = set_cookies(&res)
            .into_iter()
            .find(|c| c.starts_with("keyring_login="))
            .expect("login cookie");
        *self.idp.state.challenge.lock().unwrap() = query(&location, "code_challenge");
        (location, cookie_pair(&cookie))
    }

    /// Full sign-in. Returns the session cookie pair and the final redirect.
    async fn sign_in(&self, return_to: &str) -> (String, String) {
        let (url, login) = self.start(return_to).await;
        let nonce = query(&url, "nonce").unwrap();
        *self.idp.state.nonce.lock().unwrap() = Some(nonce);
        let state = query(&url, "state").unwrap();
        let res = self
            .get(
                &format!("/auth/callback?code=abc&state={state}"),
                std::slice::from_ref(&login),
            )
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{}", body(res).await);
        // What proves the sign-in is Keyring's wasn't sent with the browser.
        let form = self.idp.state.last_token_form.lock().unwrap().clone();
        let verifier = form
            .unwrap()
            .into_iter()
            .find(|(k, _)| k == "code_verifier");
        let verifier = verifier.expect("a verifier").1;
        assert!(!url.as_str().contains(&verifier) && !login.contains(&verifier));
        let session = set_cookies(&res)
            .into_iter()
            .find(|c| c.starts_with("keyring_session="))
            .expect("session cookie");
        (cookie_pair(&session), location(&res).to_owned())
    }
}

fn location(res: &Response<Body>) -> &str {
    res.headers().get(LOCATION).unwrap().to_str().unwrap()
}

fn set_cookies(res: &Response<Body>) -> Vec<String> {
    res.headers()
        .get_all(SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect()
}

fn cookie_pair(set_cookie: &str) -> String {
    set_cookie.split(';').next().unwrap().to_owned()
}

fn query(url: &url::Url, key: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

async fn body(res: Response<Body>) -> String {
    String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
}

#[tokio::test]
async fn unauthenticated_requests_redirect_to_sign_in() {
    let h = Harness::new().await;
    let res = h.get("/?tab=secrets", &[]).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&res),
        "/auth/sign-in?return_to=%2F%3Ftab%3Dsecrets"
    );
}

#[tokio::test]
async fn start_uses_pkce_state_nonce_and_requests_api_scope() {
    let h = Harness::new().await;
    let (url, cookie) = h.start("%2F").await;
    assert_eq!(url.path(), "/authorize");
    assert_eq!(
        query(&url, "client_id").as_deref(),
        Some(support::CLIENT_ID)
    );
    assert_eq!(
        query(&url, "code_challenge_method").as_deref(),
        Some("S256")
    );
    assert!(query(&url, "code_challenge").is_some());
    assert!(query(&url, "state").is_some());
    assert!(query(&url, "nonce").is_some());
    assert_eq!(
        query(&url, "redirect_uri").as_deref(),
        Some("http://localhost:3000/auth/callback")
    );
    let scope = query(&url, "scope").unwrap();
    assert!(scope.contains("openid"));
    assert!(scope.contains(&format!("api://{}/access_as_user", support::CLIENT_ID)));
    // The login cookie is encrypted: no state or verifier in the clear.
    assert!(!cookie.contains(&query(&url, "state").unwrap()));
}

#[tokio::test]
async fn full_sign_in_lands_on_requested_page_and_shows_name() {
    let h = Harness::new().await;
    let (session, landed) = h.sign_in("%2F%3Ftab%3Dsecrets").await;
    assert_eq!(landed, "/?tab=secrets");

    // The token request carried the PKCE verifier and the client secret.
    let form = h.idp.state.last_token_form.lock().unwrap().clone().unwrap();
    assert!(form.iter().any(|(k, _)| k == "code_verifier"));
    assert!(
        form.iter()
            .any(|(k, v)| k == "client_secret" && v == support::CLIENT_SECRET)
    );

    let res = h.get("/", &[session]).await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = body(res).await;
    assert!(html.contains("Alex Example"));
    assert!(html.contains("Sign out"));
    // Tokens never reach the browser.
    assert!(!html.contains("user-access-token-for-keyring-api"));
    assert!(!html.contains("user-refresh-token"));
}

#[tokio::test]
async fn session_cookie_holds_only_a_random_id() {
    let h = Harness::new().await;
    let (url, login) = h.start("%2F").await;
    *h.idp.state.nonce.lock().unwrap() = query(&url, "nonce");
    let state = query(&url, "state").unwrap();
    let res = h
        .get(&format!("/auth/callback?code=abc&state={state}"), &[login])
        .await;
    for c in set_cookies(&res) {
        assert!(!c.contains("user-access-token"), "{c}");
        assert!(c.contains("HttpOnly") && c.contains("SameSite=Lax"), "{c}");
    }
}

#[tokio::test]
async fn open_redirects_are_blocked() {
    let h = Harness::new().await;
    let (_, landed) = h.sign_in("https%3A%2F%2Fevil.example").await;
    assert_eq!(landed, "/");
    let (_, landed) = h.sign_in("%2F%2Fevil.example").await;
    assert_eq!(landed, "/");
}

#[tokio::test]
async fn callback_rejects_wrong_state() {
    let h = Harness::new().await;
    let (url, login) = h.start("%2F").await;
    *h.idp.state.nonce.lock().unwrap() = query(&url, "nonce");
    let res = h
        .get("/auth/callback?code=abc&state=forged", &[login])
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(
        set_cookies(&res)
            .iter()
            .all(|c| !c.starts_with("keyring_session="))
    );
    // The token endpoint was never called.
    assert!(h.idp.state.last_token_form.lock().unwrap().is_none());
}

#[tokio::test]
async fn callback_rejects_missing_login_cookie() {
    let h = Harness::new().await;
    let (url, _) = h.start("%2F").await;
    let state = query(&url, "state").unwrap();
    let res = h
        .get(&format!("/auth/callback?code=abc&state={state}"), &[])
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(body(res).await.contains("Sign-in expired"));
}

#[tokio::test]
async fn callback_rejects_tampered_login_cookie() {
    let h = Harness::new().await;
    let (url, login) = h.start("%2F").await;
    let state = query(&url, "state").unwrap();
    let tampered = format!("{}x", login);
    let res = h
        .get(
            &format!("/auth/callback?code=abc&state={state}"),
            &[tampered],
        )
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

async fn callback_with(behaviour: TokenBehaviour) -> (StatusCode, String) {
    let h = Harness::new().await;
    *h.idp.state.behaviour.lock().unwrap() = behaviour;
    let (url, login) = h.start("%2F").await;
    *h.idp.state.nonce.lock().unwrap() = query(&url, "nonce");
    let state = query(&url, "state").unwrap();
    let res = h
        .get(&format!("/auth/callback?code=abc&state={state}"), &[login])
        .await;
    assert!(
        set_cookies(&res)
            .iter()
            .all(|c| !c.starts_with("keyring_session="))
    );
    (res.status(), body(res).await)
}

#[tokio::test]
async fn callback_rejects_wrong_nonce() {
    let (status, _) = callback_with(TokenBehaviour::WrongNonce).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn callback_rejects_bad_signature() {
    let (status, _) = callback_with(TokenBehaviour::WrongKey).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn callback_rejects_wrong_audience() {
    let (status, _) = callback_with(TokenBehaviour::WrongAudience).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn consent_errors_explain_what_to_ask_for() {
    let (status, html) = callback_with(TokenBehaviour::Error("consent_required")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(html.contains("Ask your admin to grant consent"));
}

/// Entra sends the number that tells these apart in the description. Declining,
/// or not being allowed, to give Keyring its permissions isn't cancelling: the
/// same question comes back each time. And a busy Entra refuses nobody.
#[tokio::test]
async fn what_entra_said_no_to_is_told_apart() {
    for (error, number, status, says) in [
        ("access_denied", None, 400, "Sign-in was cancelled"),
        (
            "access_denied",
            Some(65004),
            400,
            "needs to approve Keyring",
        ),
        (
            "access_denied",
            Some(53003),
            400,
            "sign-in rules weren&#39;t met",
        ),
        (
            "temporarily_unavailable",
            None,
            502,
            "Can&#39;t reach Microsoft sign-in",
        ),
        (
            "server_error",
            Some(90033),
            502,
            "Can&#39;t reach Microsoft sign-in",
        ),
    ] {
        let h = Harness::new().await;
        let (url, login) = h.start("%2F").await;
        let state = query(&url, "state").unwrap();
        let said = number.map(|n| format!("&error_description=AADSTS{n}%3A+User+declined"));
        let back = format!(
            "/auth/callback?error={error}&state={state}{}",
            said.unwrap_or_default()
        );
        let res = h.get(&back, &[login]).await;
        assert_eq!(res.status().as_u16(), status, "{error} {number:?}");
        let html = body(res).await;
        assert!(html.contains(says), "{error} {number:?}: {html}");
        assert!(!html.contains("User declined"), "never Entra's words");
    }
}

/// A busy Entra answers a token request in the same form as a refusal. Nothing
/// is wrong with the app registration, and nobody was denied anything.
#[tokio::test]
async fn a_busy_entra_isnt_a_refusal() {
    let h = Harness::new().await;
    let (session, _) = h.sign_in("/").await;
    let (status, html) = h
        .refused_with(&session, "temporarily_unavailable", 90033)
        .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(html.contains("Can&#39;t reach Microsoft sign-in"), "{html}");
    assert!(!html.contains("app registration"), "{html}");
}

#[tokio::test]
async fn cancelled_sign_in_is_explained() {
    let h = Harness::new().await;
    let (url, login) = h.start("%2F").await;
    let state = query(&url, "state").unwrap();
    let res = h
        .get(
            &format!("/auth/callback?error=access_denied&state={state}"),
            &[login],
        )
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    // The real reply to this sign-in, so the login cookie is cleared.
    assert!(
        set_cookies(&res)
            .iter()
            .any(|c| c.starts_with("keyring_login=;"))
    );
    assert!(body(res).await.contains("Sign-in was cancelled"));
}

#[tokio::test]
async fn forged_error_callback_does_not_cancel_the_sign_in() {
    let h = Harness::new().await;
    let (url, login) = h.start("%2F").await;
    for forged in [
        "/auth/callback?error=consent_required&state=forged",
        "/auth/callback?error=consent_required",
    ] {
        let res = h.get(forged, std::slice::from_ref(&login)).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        // The login cookie is left alone, so the real reply still works.
        assert!(
            set_cookies(&res)
                .iter()
                .all(|c| !c.starts_with("keyring_login=")),
            "{forged}"
        );
        let html = body(res).await;
        assert!(!html.contains("approve Keyring"), "{forged}: {html}");
        assert!(html.contains("Sign-in expired"), "{forged}");
    }
    *h.idp.state.nonce.lock().unwrap() = query(&url, "nonce");
    let state = query(&url, "state").unwrap();
    let res = h
        .get(&format!("/auth/callback?code=abc&state={state}"), &[login])
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn interaction_required_at_sign_in_means_sign_in_again() {
    // The token broker and the callback agree on what this code means.
    let (_, html) = callback_with(TokenBehaviour::Error("interaction_required")).await;
    assert!(html.contains("fresh sign-in"), "{html}");
    assert!(!html.contains("grant consent"), "{html}");
}

/// Somebody who opened a link and then pressed Cancel at Microsoft. Trying
/// again goes where they were going. An answer to nobody's sign-in says
/// nothing of that.
#[tokio::test]
async fn trying_a_failed_sign_in_again_keeps_the_way() {
    let h = Harness::new().await;
    let (url, login) = h.start("%2Fv%2Fkv-test%2Fsecrets%2Fdb").await;
    let state = query(&url, "state").unwrap();
    let link = "return_to=%2Fv%2Fkv-test%2Fsecrets%2Fdb";
    let back = async |state: &str| {
        let answer = format!("/auth/callback?error=access_denied&state={state}");
        body(h.get(&answer, std::slice::from_ref(&login)).await).await
    };
    assert!(!back("forged").await.contains(link));
    let html = back(&state).await;
    assert!(html.contains(link), "{html}");
}

/// The page that says a form was out of date is at an address of its own, and
/// going there again has nothing to show.
#[tokio::test]
async fn opening_the_address_of_sign_out_leads_home() {
    let h = Harness::new().await;
    let res = h.get("/auth/sign-out", &[]).await;
    assert_eq!((res.status(), location(&res)), (StatusCode::SEE_OTHER, "/"));
}

#[tokio::test]
async fn unknown_entra_errors_show_the_code_for_the_admin() {
    let (_, html) = callback_with(TokenBehaviour::Error("invalid_client")).await;
    assert!(
        html.contains("Entra ID gave the code invalid_client."),
        "{html}"
    );
}

#[tokio::test]
async fn rejected_id_tokens_are_not_called_slow_sign_ins() {
    for b in [TokenBehaviour::WrongAudience, TokenBehaviour::WrongNonce] {
        let (_, html) = callback_with(b.clone()).await;
        assert!(html.contains("check your sign-in"), "{b:?}: {html}");
        assert!(!html.contains("took too long"), "{b:?}");
    }
}

#[tokio::test]
async fn signing_key_rollover_is_retried_in_the_same_sign_in() {
    let h = Harness::new().await;
    // Cache discovery and keys with the first key.
    let (url, login) = h.start("%2F").await;
    let discovery_before = *h.idp.state.discovery_hits.lock().unwrap();
    // Entra rolls its keys: tokens are now signed with the second key,
    // and the published set has it.
    *h.idp.state.rolled_over.lock().unwrap() = true;
    *h.idp.state.nonce.lock().unwrap() = query(&url, "nonce");
    let state = query(&url, "state").unwrap();
    let res = h
        .get(&format!("/auth/callback?code=abc&state={state}"), &[login])
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER, "{}", body(res).await);
    assert_eq!(
        *h.idp.state.discovery_hits.lock().unwrap(),
        discovery_before + 1,
        "keys were fetched again once"
    );
}

#[tokio::test]
async fn signing_key_rollover_when_refresh_fails_is_unreachable_not_rejected() {
    let h = Harness::new().await;
    // Cache discovery and keys with k1.
    let (url, login) = h.start("%2F").await;
    // Entra rolls to k2, and its discovery endpoint fails transiently when
    // Keyring tries to fetch the new keys.
    *h.idp.state.rolled_over.lock().unwrap() = true;
    *h.idp.state.discovery_down.lock().unwrap() = true;
    *h.idp.state.nonce.lock().unwrap() = query(&url, "nonce");
    let state = query(&url, "state").unwrap();
    let res = h
        .get(&format!("/auth/callback?code=abc&state={state}"), &[login])
        .await;
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
    let html = body(res).await;
    assert!(html.contains("Entra ID didn&#39;t answer"), "{html}");
    assert!(!html.contains("couldn&#39;t check"), "{html}");
}

#[tokio::test]
async fn subresource_request_to_auth_start_is_refused_without_setting_login_cookie() {
    let h = Harness::new().await;
    for (mode, dest) in [
        ("no-cors", "image"),
        ("cors", "empty"),
        ("navigate", "iframe"),
    ] {
        let req = Request::builder()
            .uri("/auth/start?return_to=/vaults")
            .header("sec-fetch-mode", mode)
            .header("sec-fetch-dest", dest)
            .body(Body::empty())
            .unwrap();
        let res = h.app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{mode}/{dest}");
        assert!(set_cookies(&res).is_empty(), "{mode}/{dest}");
    }
    let req = Request::builder()
        .uri("/auth/start?return_to=/vaults")
        .header("sec-fetch-mode", "navigate")
        .header("sec-fetch-dest", "document")
        .body(Body::empty())
        .unwrap();
    let res = h.app.clone().oneshot(req).await.unwrap();
    assert!(res.status().is_redirection());
    assert!(
        set_cookies(&res)
            .iter()
            .any(|c| c.starts_with("keyring_login="))
    );
}

#[tokio::test]
async fn forget_metadata_during_in_flight_discovery_is_not_lost() {
    use axum::routing::get;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    let entered_first = Arc::new(Notify::new());
    let release_first = Arc::new(Notify::new());
    let key_hits = Arc::new(AtomicUsize::new(0));
    let (k1, k2) = support::test_jwks();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let tenant = support::TENANT;
    let base = format!("http://{addr}/{tenant}");
    let issuer = format!("{base}/v2.0");

    let e1 = entered_first.clone();
    let r1 = release_first.clone();
    let hits = key_hits.clone();
    let base_for_disc = base.clone();
    let iss_for_disc = issuer.clone();
    let app = axum::Router::new()
        .route(
            &format!("/{tenant}/v2.0/.well-known/openid-configuration"),
            get(move || {
                let base = base_for_disc.clone();
                let issuer = iss_for_disc.clone();
                async move {
                    (
                        [(axum::http::header::CONTENT_TYPE, "application/json")],
                        serde_json::json!({
                            "issuer": issuer,
                            "authorization_endpoint": format!("{base}/authorize"),
                            "token_endpoint": format!("{base}/token"),
                            "jwks_uri": format!("{base}/keys"),
                        })
                        .to_string(),
                    )
                }
            }),
        )
        .route(
            &format!("/{tenant}/keys"),
            get(move || {
                let e1 = e1.clone();
                let r1 = r1.clone();
                let hits = hits.clone();
                let k1 = k1.clone();
                let k2 = k2.clone();
                async move {
                    let n = hits.fetch_add(1, Ordering::SeqCst);
                    let body = if n == 0 {
                        e1.notify_one();
                        r1.notified().await;
                        serde_json::json!({ "keys": [k1] }).to_string()
                    } else {
                        serde_json::json!({ "keys": [k2] }).to_string()
                    };
                    (
                        [(axum::http::header::CONTENT_TYPE, "application/json")],
                        body,
                    )
                }
            }),
        );
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let cfg = support::config_with(&format!("http://{addr}"), "http://localhost:3000");
    let oidc = Arc::new(keyring::auth::oidc::Oidc::new(
        &cfg,
        keyring::http::client(false).unwrap(),
        keyring::auth::assertion::Credential::with_identity(&cfg, None),
    ));

    // Task A starts discovery (will pause inside /keys before returning k1).
    let a = {
        let oidc = oidc.clone();
        tokio::spawn(async move { oidc.signing_key("k1", false).await })
    };
    entered_first.notified().await;

    // While Task A is in flight, Task B sees a rolled-over k2 token and calls
    // signing_key("k2", true), which runs forget_metadata() and waits on A.
    let b = {
        let oidc = oidc.clone();
        tokio::spawn(async move { oidc.signing_key("k2", true).await })
    };
    tokio::task::yield_now().await;
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    // Release Task A (returns k1). Task B must still see stale=true and fetch k2.
    release_first.notify_one();
    assert!(a.await.unwrap().unwrap().is_some());
    assert!(
        b.await.unwrap().unwrap().is_some(),
        "invalidation during in-flight discovery must not be wiped out"
    );
    assert_eq!(key_hits.load(Ordering::SeqCst), 2);
    server.abort();
}

#[tokio::test]
async fn old_login_cookies_are_refused_on_the_server() {
    // A login cookie sealed eleven minutes ago, as if the browser kept it
    // past its Max-Age.
    let h = Harness::new().await;
    let (url, _) = h.start("%2F").await;
    let state = query(&url, "state").unwrap();
    let sealer = keyring::auth::crypto::Sealer::new(
        &keyring::secret::Secret::new("0123456789abcdef0123456789abcdef0123456789abcdef"),
        "login",
    );
    let pending = serde_json::json!({
        "state": state, "nonce": "n", "pkce_verifier": "v", "return_to": "/"
    });
    let eleven_minutes_ago = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 11 * 60;
    let old = sealer.seal_at(
        "keyring_login",
        pending.to_string().as_bytes(),
        eleven_minutes_ago,
    );
    let res = h
        .get(
            &format!("/auth/callback?code=abc&state={state}"),
            &[format!("keyring_login={old}")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(body(res).await.contains("Sign-in expired"));
    assert!(h.idp.state.last_token_form.lock().unwrap().is_none());
}

#[tokio::test]
async fn sign_in_page_states_the_time_limit() {
    let h = Harness::new().await;
    let html = body(h.get("/auth/sign-in", &[]).await).await;
    assert!(html.contains("signs you out after 60 minutes without activity"));
    // Signed out, so the idle script has nothing to count.
    assert!(html.contains("<body data-idle-seconds=\"\" data-session=\"\">"));
}

#[tokio::test]
async fn timed_out_post_returns_to_the_form_and_says_nothing_was_saved() {
    let h = Harness::new().await;
    let req = Request::post("/v/kv-test/secrets/-/new")
        .header("origin", "http://localhost:3000")
        .header("referer", "http://localhost:3000/secrets/-/new?for=x")
        .header(COOKIE, "keyring_session=gone")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from("csrf=x&name=db&value=hunter2"))
        .unwrap();
    let res = h.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let to = location(&res).to_owned();
    assert_eq!(
        to,
        "/auth/sign-in?return_to=%2Fsecrets%2F-%2Fnew%3Ffor%3Dx&reason=unsaved"
    );
    // The value is never carried across sign-in.
    assert!(!to.contains("hunter2"));
    let html = body(h.get(&to, &[]).await).await;
    assert!(html.contains("signed out before that was saved"), "{html}");

    // Signing in from there lands on the form with a flash saying so.
    let start = html
        .split("href=\"/auth/start?")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .unwrap()
        .replace("&#38;", "&")
        .replace("&amp;", "&");
    let res = h.get(&format!("/auth/start?{start}"), &[]).await;
    let url = url::Url::parse(location(&res)).unwrap();
    let login = cookie_pair(
        &set_cookies(&res)
            .into_iter()
            .find(|c| c.starts_with("keyring_login="))
            .unwrap(),
    );
    *h.idp.state.nonce.lock().unwrap() = query(&url, "nonce");
    let state = query(&url, "state").unwrap();
    let res = h
        .get(&format!("/auth/callback?code=abc&state={state}"), &[login])
        .await;
    assert_eq!(location(&res), "/secrets/-/new?for=x");
    let cookies = set_cookies(&res);
    let session = cookie_pair(
        cookies
            .iter()
            .find(|c| c.starts_with("keyring_session="))
            .unwrap(),
    );
    let flash = cookie_pair(
        cookies
            .iter()
            .find(|c| c.starts_with("keyring_flash="))
            .unwrap(),
    );
    let html = body(h.get("/", &[session, flash]).await).await;
    assert!(html.contains("Nothing changed. Enter it again."), "{html}");

    // The same when another tab was sent to sign in first, or signed out, and
    // the cookie has gone.
    let req = Request::post("/v/kv-test/secrets/-/new")
        .header("origin", "http://localhost:3000")
        .header("referer", "http://localhost:3000/secrets/-/new")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from("csrf=x&name=db&value=hunter2"))
        .unwrap();
    let res = h.app.clone().oneshot(req).await.unwrap();
    assert!(
        location(&res).ends_with("&reason=unsaved"),
        "{}",
        location(&res)
    );

    // A cross-site referer is not followed.
    let req = Request::post("/v/kv-test/secrets/-/new")
        .header("origin", "http://localhost:3000")
        .header("referer", "https://evil.example/phish")
        .header(COOKIE, "keyring_session=gone")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from("csrf=x"))
        .unwrap();
    let res = h.app.clone().oneshot(req).await.unwrap();
    assert_eq!(location(&res), "/auth/sign-in?return_to=%2F&reason=unsaved");
}

/// When Entra can't be reached, "Try again" still says what wasn't saved.
#[tokio::test]
async fn an_unsaved_form_is_still_told_of_after_a_failed_start() {
    let h = Harness::new().await;
    *h.idp.state.discovery_down.lock().unwrap() = true;
    for (reason, kept) in [("&reason=unsaved", true), ("", false)] {
        let res = h
            .get(&format!("/auth/start?return_to=%2Fexpiry{reason}"), &[])
            .await;
        assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
        let html = body(res).await;
        let again = html.split("/auth/sign-in?return_to=%2Fexpiry").nth(1);
        let again = again.expect("Try again").split('"').next().unwrap();
        assert_eq!(again.contains("reason=unsaved"), kept, "{html}");
    }
}

#[tokio::test]
async fn keepalive_needs_a_session_and_is_not_cached() {
    let h = Harness::new().await;
    let res = h.get("/auth/keepalive", &[]).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let (session, _) = h.sign_in("%2F").await;
    let res = h
        .get("/auth/keepalive", std::slice::from_ref(&session))
        .await;
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    assert_eq!(res.headers().get("cache-control").unwrap(), "no-store");
    let html = body(h.get("/", std::slice::from_ref(&session)).await).await;
    let tag = html
        .split("<body data-idle-seconds=\"3600\" data-session=\"")
        .nth(1);
    let tag = tag.unwrap().split('"').next().unwrap();
    assert_eq!(tag.len(), 8);
    assert!(!session.contains(tag), "nothing of the cookie: {tag}");
}

#[tokio::test]
async fn sign_in_over_https_uses_host_prefixed_secure_cookies() {
    let idp = support::start_idp().await;
    let config = support::config_with(&idp.authority(), "https://keyring.example.com");
    let h = Harness {
        app: keyring::app(keyring::AppState::new(config)),
        idp,
    };
    let res = h.get("/auth/start?return_to=%2F", &[]).await;
    let url = url::Url::parse(location(&res)).unwrap();
    assert_eq!(
        query(&url, "redirect_uri").as_deref(),
        Some("https://keyring.example.com/auth/callback")
    );
    let login = set_cookies(&res)
        .into_iter()
        .find(|c| c.starts_with("__Host-keyring_login="))
        .expect("host-prefixed login cookie");
    assert!(
        login.contains("; Secure") && login.contains("Path=/"),
        "{login}"
    );
    *h.idp.state.nonce.lock().unwrap() = query(&url, "nonce");
    let state = query(&url, "state").unwrap();
    let res = h
        .get(
            &format!("/auth/callback?code=abc&state={state}"),
            &[cookie_pair(&login)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER, "{}", body(res).await);
    let session = set_cookies(&res)
        .into_iter()
        .find(|c| c.starts_with("__Host-keyring_session="))
        .expect("host-prefixed session cookie");
    assert!(session.contains("; Secure"), "{session}");
    let res = h.get("/", &[cookie_pair(&session)]).await;
    assert_eq!(res.status(), StatusCode::OK);
}

/// Other apps on the same domain can set cookies for all of it, with
/// whatever they like in them. Browsers send those bytes as they are.
#[tokio::test]
async fn another_apps_cookie_doesnt_sign_anyone_out() {
    let w = support::world().await;
    for other in ["name=Zoë; ".as_bytes(), b"theme=\xff\xfe; ", b"\"; "] {
        let cookie = [other, w.cookie.as_bytes()].concat();
        let req = Request::get("/v/kv-test/secrets")
            .header(
                COOKIE,
                axum::http::HeaderValue::from_bytes(&cookie).unwrap(),
            )
            .body(Body::empty())
            .unwrap();
        let res = w.app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{other:?}");
    }
}

#[tokio::test]
async fn unknown_session_sends_back_with_expired_message() {
    let h = Harness::new().await;
    let res = h.get("/", &["keyring_session=gone".to_owned()]).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert!(location(&res).ends_with("&reason=expired"));
    // Another tab may have signed in again meanwhile, and its cookie has the
    // same name.
    assert!(set_cookies(&res).is_empty());
    let res = h.get(location(&res), &[]).await;
    assert!(body(res).await.contains("Your session has ended."));
    // Someone who wasn't signed in isn't told that they were signed out.
    let res = h.get("/expiry", &[]).await;
    assert_eq!(location(&res), "/auth/sign-in?return_to=%2Fexpiry");
}

#[tokio::test]
async fn head_without_a_session_is_handled_like_get_not_like_a_form_post() {
    // A link previewer's HEAD keeps its return path and isn't "unsaved".
    let h = Harness::new().await;
    let req = Request::head("/v/kv-test/secrets?q=db")
        .header(COOKIE, "keyring_session=gone")
        .body(Body::empty())
        .unwrap();
    let res = h.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let to = location(&res);
    assert!(to.ends_with("&reason=expired"), "{to}");
    assert!(
        to.contains("return_to=%2Fv%2Fkv-test%2Fsecrets%3Fq%3Ddb"),
        "{to}"
    );
}

#[tokio::test]
async fn sign_out_needs_csrf_clears_session_and_calls_entra() {
    let h = Harness::new().await;
    let (session, _) = h.sign_in("%2F").await;

    // Without the form token, sign-out is refused and the session survives.
    let res = h
        .post(
            "/auth/sign-out",
            std::slice::from_ref(&session),
            "csrf=wrong",
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        h.get("/", std::slice::from_ref(&session)).await.status(),
        StatusCode::OK
    );

    // Sign-out accepts the form token whichever vault the page was for.
    let html = body(h.get("/", std::slice::from_ref(&session)).await).await;
    let csrf = html
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .unwrap()
        .to_owned();
    let res = h
        .post(
            "/auth/sign-out",
            std::slice::from_ref(&session),
            &format!("csrf={csrf}"),
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let target = url::Url::parse(location(&res)).unwrap();
    assert_eq!(target.path(), "/logout");
    assert!(
        set_cookies(&res)
            .iter()
            .any(|c| c.starts_with("keyring_login=;"))
    );
    assert_eq!(
        query(&target, "post_logout_redirect_uri").as_deref(),
        Some("http://localhost:3000/auth/signed-out")
    );
    assert!(
        set_cookies(&res)
            .iter()
            .any(|c| c.starts_with("keyring_session=;"))
    );

    // The old cookie no longer works.
    let res = h.get("/", &[session]).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn crafted_error_codes_cannot_forge_log_lines() {
    let h = Harness::new().await;
    let (url, login) = h.start("%2F").await;
    let state = query(&url, "state").unwrap();
    let res = h
        .get(
            &format!(
                "/auth/callback?error=x%0A2026-11-09T00:00:00Z%20WARN%20secret%20purged&state={state}"
            ),
            &[login],
        )
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        keyring::auth::oidc::safe_code("access_denied"),
        "access_denied"
    );
    assert_eq!(
        keyring::auth::oidc::safe_code("x\nWARN fake"),
        "unrecognised"
    );
    assert_eq!(keyring::auth::oidc::safe_code(""), "unrecognised");
}

/// An `Oidc` against the mock with short cache timings.
fn oidc(idp: &MockIdp, ttl_ms: u64, retry_ms: u64) -> keyring::auth::oidc::Oidc {
    let config = support::config_with(&idp.authority(), "http://localhost:3000");
    keyring::auth::oidc::Oidc::new(
        &config,
        keyring::http::client(false).unwrap(),
        keyring::auth::assertion::Credential::new(&config).unwrap(),
    )
    .with_metadata_timings(
        std::time::Duration::from_millis(ttl_ms),
        std::time::Duration::from_millis(retry_ms),
    )
}

fn hits(idp: &MockIdp) -> usize {
    *idp.state.discovery_hits.lock().unwrap()
}

#[tokio::test]
async fn discovery_is_cached_then_refetched_after_its_ttl() {
    let idp = support::start_idp().await;
    let o = oidc(&idp, 300, 50);
    o.begin("/".into(), false, None).await.unwrap();
    o.begin("/".into(), false, None).await.unwrap();
    assert_eq!(hits(&idp), 1);
    tokio::time::sleep(std::time::Duration::from_millis(350)).await;
    o.begin("/".into(), false, None).await.unwrap();
    assert_eq!(hits(&idp), 2);
    o.forget_metadata().await;
    o.begin("/".into(), false, None).await.unwrap();
    assert_eq!(hits(&idp), 3);
}

#[tokio::test]
async fn concurrent_sign_ins_share_one_discovery_fetch() {
    let idp = support::start_idp().await;
    let o = std::sync::Arc::new(oidc(&idp, 60_000, 50));
    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let o = o.clone();
            tokio::spawn(async move { o.begin("/".into(), false, None).await.map(|_| ()) })
        })
        .collect();
    for t in tasks {
        t.await.unwrap().unwrap();
    }
    assert_eq!(hits(&idp), 1);
}

#[tokio::test]
async fn a_failed_refresh_keeps_the_old_document_and_backs_off() {
    let idp = support::start_idp().await;
    let o = oidc(&idp, 100, 60_000);
    o.begin("/".into(), false, None).await.unwrap();
    *idp.state.discovery_down.lock().unwrap() = true;
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    // Past the TTL with discovery down: the old document still works.
    o.begin("/".into(), false, None).await.unwrap();
    assert_eq!(hits(&idp), 2);
    // And for a while no more fetches are tried.
    o.begin("/".into(), false, None).await.unwrap();
    o.begin("/".into(), false, None).await.unwrap();
    assert_eq!(hits(&idp), 2);
}

#[tokio::test]
async fn with_no_document_a_failed_fetch_backs_off() {
    let idp = support::start_idp().await;
    *idp.state.discovery_down.lock().unwrap() = true;
    let o = oidc(&idp, 60_000, 200);
    assert!(o.begin("/".into(), false, None).await.is_err());
    assert!(o.begin("/".into(), false, None).await.is_err());
    assert_eq!(hits(&idp), 1, "no second fetch during the back-off");
    *idp.state.discovery_down.lock().unwrap() = false;
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    o.begin("/".into(), false, None).await.unwrap();
    assert_eq!(hits(&idp), 2);
}

/// Both vaults the vault-switch tests use, as Resource Graph lists them.
fn seed_vaults(w: &support::World) {
    *w.arm.state.vaults.lock().unwrap() = ["kv-test", "kv-other"]
        .iter()
        .map(|n| support::vault_row(n, "sub-a", true))
        .collect();
}

#[tokio::test]
async fn a_form_rendered_for_one_vault_is_refused_at_another_vaults_address() {
    let w = support::world().await;
    seed_vaults(&w);
    w.kv.state.put("db-password", "x");
    // The delete form is rendered for kv-test.
    let (_, html) = w.page("/v/kv-test/secrets/db-password/delete").await;
    let form_token = support::hidden_value(&html, "csrf").unwrap();
    assert!(form_token.starts_with("kv-test."));

    // The same form posted to kv-other's address is refused, with the
    // right name typed. The vault in the address is the one acted on.
    let mut w = w;
    w.csrf = form_token.clone();
    let res = w
        .post(
            "/v/kv-other/secrets/db-password/delete",
            &[("confirm_name", "db-password")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(
        support::body_text(res)
            .await
            .contains("That form is for another vault")
    );
    assert!(
        w.kv.state.current("db-password").is_some(),
        "nothing deleted"
    );

    // Opening another vault in a second tab doesn't spoil the first tab's
    // form: it still works at its own address.
    let (_, other) = w.page("/v/kv-other/secrets/-/new").await;
    assert!(
        support::hidden_value(&other, "csrf")
            .unwrap()
            .starts_with("kv-other.")
    );
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/delete",
            &[("confirm_name", "db-password")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn forms_using_the_shared_check_name_the_vault_they_were_for() {
    let mut w = support::world().await;
    seed_vaults(&w);
    let (_, html) = w.page("/v/kv-test/keys/-/new").await;
    let form_token = support::hidden_value(&html, "csrf").unwrap();
    w.csrf = form_token;
    let res = w
        .post("/v/kv-other/keys/-/new", &[("name", "k1"), ("kty", "RSA")])
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let html = support::body_text(res).await;
    assert!(html.contains("It was made for kv-test"), "{html}");
    assert!(w.kv.state.keys.lock().unwrap().is_empty());
}

#[tokio::test]
async fn signed_in_person_is_known_by_object_and_tenant_id() {
    let idp = support::start_idp().await;
    let config = support::config_with(&idp.authority(), "http://localhost:3000");
    let state = keyring::AppState::new(config);
    let h = Harness {
        app: keyring::app(state.clone()),
        idp,
    };
    let (session, _) = h.sign_in("%2F").await;
    let id = session.split('=').nth(1).unwrap();
    let user = state.sessions.get(id).unwrap().user.subject.clone();
    assert_eq!(user.sub, "user-subject");
    assert_eq!(user.oid.as_deref(), Some(support::USER_OID));
    assert_eq!(user.tid.as_deref(), Some(support::TENANT));
    assert_eq!(
        user.to_string(),
        format!("oid:{},tid:{}", support::USER_OID, support::TENANT)
    );
}

// #294: Entra refuses the on-behalf-of exchange because the sign-in needs
// MFA. "Sign in again" must get the person through MFA, not loop.

const MFA_ASK: &str = r#"{"access_token":{"amr":{"essential":true,"values":["mfa"]}}}"#;

impl Harness {
    /// `/auth/start` from a browser that has `session`.
    async fn start_from(&self, session: &str) -> (url::Url, String) {
        let res = self
            .get("/auth/start?return_to=%2Fvaults", &[session.to_owned()])
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let url = url::Url::parse(location(&res)).unwrap();
        let login = set_cookies(&res)
            .into_iter()
            .find(|c| c.starts_with("keyring_login="))
            .expect("login cookie");
        (url, cookie_pair(&login))
    }

    /// Finish a sign-in started at `url`, returning the new session cookie.
    async fn finish(&self, url: &url::Url, login: String, session: &str) -> String {
        *self.idp.state.nonce.lock().unwrap() = query(url, "nonce");
        *self.idp.state.challenge.lock().unwrap() = query(url, "code_challenge");
        let state = query(url, "state").unwrap();
        let res = self
            .get(
                &format!("/auth/callback?code=abc&state={state}"),
                &[login, session.to_owned()],
            )
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{}", body(res).await);
        cookie_pair(
            &set_cookies(&res)
                .into_iter()
                .find(|c| c.starts_with("keyring_session="))
                .expect("session cookie"),
        )
    }

    /// Open a page that needs an Azure token, with Entra refusing it.
    async fn refused(&self, session: &str, error: &'static str) -> (StatusCode, String) {
        self.refused_with(session, error, 50076).await
    }

    async fn refused_with(
        &self,
        session: &str,
        error: &'static str,
        code: u64,
    ) -> (StatusCode, String) {
        *self.idp.state.grant_error.lock().unwrap() = Some((error, code));
        let res = self.get("/vaults", &[session.to_owned()]).await;
        (res.status(), body(res).await)
    }
}

#[tokio::test]
async fn mfa_refusal_with_a_challenge_sends_that_challenge_next() {
    let h = Harness::new().await;
    let (session, _) = h.sign_in("/").await;
    // The mock sends a `claims` challenge with interaction_required.
    let (status, html) = h.refused(&session, "interaction_required").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(html.contains("Please sign in again"), "{html}");
    let (url, _) = h.start_from(&session).await;
    let claims = query(&url, "claims").expect("claims sent");
    assert!(claims.contains("capolids"), "{claims}");
    assert_eq!(query(&url, "prompt").as_deref(), Some("login"));
}

#[tokio::test]
async fn mfa_refusal_without_a_challenge_asks_for_mfa_next() {
    let h = Harness::new().await;
    let (session, _) = h.sign_in("/").await;
    // As seen on a real tenant: invalid_grant, 50076, no `claims`.
    let (status, _) = h.refused(&session, "invalid_grant").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (url, _) = h.start_from(&session).await;
    assert_eq!(query(&url, "claims").as_deref(), Some(MFA_ASK));
    assert_eq!(query(&url, "prompt").as_deref(), Some("login"));
}

/// With MFA wanted for Key Vault alone, a page across vaults still answers,
/// with a word on each vault. It has to lead to the sign-in that asks for MFA:
/// signing out first loses what Entra said, and the same rows come back.
#[tokio::test]
async fn a_page_with_a_refused_part_leads_to_the_sign_in_that_mends_it() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    w.kv.state.put("db", "x");
    let notice = "Your organisation wants a fresh sign-in";
    *w.idp.state.grant_error.lock().unwrap() = Some(("invalid_grant", 50076));
    *w.idp.state.grant_error_for.lock().unwrap() = "vault.azure.net";
    let (status, html) = w.page("/search?q=db&vault=").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Sign-in needs refreshing"), "{html}");
    assert!(!html.contains("Sign out and"), "{html}");
    let link = "href=\"/auth/sign-in?return_to=%2Fsearch%3Fq%3Ddb%26vault%3D\"";
    assert!(html.contains(notice) && html.contains(link), "{html}");
    let res = w.get("/auth/start?return_to=%2Fsearch%3Fq%3Ddb").await;
    let url = url::Url::parse(&support::location(&res)).unwrap();
    assert_eq!(query(&url, "claims").as_deref(), Some(MFA_ASK));
    // Another refusal that no sign-in mends leaves what this one asked for.
    *w.idp.state.grant_error.lock().unwrap() = Some(("invalid_grant", 65001));
    *w.idp.state.grant_error_for.lock().unwrap() = "api.loganalytics.io";
    *w.arm.state.diagnostics.lock().unwrap() = Some(support::audit_settings(true));
    let (_, html) = w.page("/v/kv-test/audit").await;
    assert!(html.contains("approve Keyring"), "{html}");
    let res = w.get("/auth/start?return_to=%2Fsearch%3Fq%3Ddb").await;
    let url = url::Url::parse(&support::location(&res)).unwrap();
    assert_eq!(query(&url, "claims").as_deref(), Some(MFA_ASK));
    *w.idp.state.grant_error.lock().unwrap() = Some(("invalid_grant", 50076));
    *w.idp.state.grant_error_for.lock().unwrap() = "vault.azure.net";
    // A page that is all about it has its own button, and no notice too.
    let (status, html) = w.page("/v/kv-test/secrets").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(html.contains("Please sign in again") && !html.contains(notice));
    // Nor has one that asked Key Vault for nothing, or that got its answer.
    let (_, html) = w.page("/generator").await;
    assert!(!html.contains(notice), "{html}");
    *w.idp.state.grant_error.lock().unwrap() = None;
    let (_, html) = w.page("/search?q=db").await;
    assert!(html.contains("/v/kv-test/secrets/db") && !html.contains(notice));
}

/// Key Vault still wants MFA after a sign-in that asked for it. Azure's list of
/// vaults working says nothing of that, so nobody is sent round again.
#[tokio::test]
async fn one_service_working_doesnt_end_anothers_loop_guard() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    let id = w.cookie.split_once('=').unwrap().1;
    w.state.sessions.get(id).unwrap().set_mfa_asked();
    *w.idp.state.grant_error.lock().unwrap() = Some(("invalid_grant", 50076));
    *w.idp.state.grant_error_for.lock().unwrap() = "vault.azure.net";
    for page in ["/search?q=db", "/search?q=db", "/v/kv-test/secrets"] {
        let (_, html) = w.page(page).await;
        assert!(
            html.contains("Entra ID keeps asking for a stronger sign-in"),
            "{page}: {html}"
        );
        assert!(!html.contains("Sign in again"), "{page}: {html}");
    }
}

/// Key Vault turns down the token itself, and a new one: the vault is another
/// organisation's, say. Signing in again comes to the same.
#[tokio::test]
async fn a_vault_that_wont_take_the_sign_in_isnt_your_organisations_doing() {
    let w = support::world().await;
    *w.kv.state.fail.lock().unwrap() = Some((401, "Unauthorized"));
    let (status, html) = w.page("/v/kv-test/secrets").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        html.contains("may belong to another organisation"),
        "{html}"
    );
    assert!(html.contains("Sign in again") && html.contains("Choose another vault"));
    assert!(!html.contains("Your organisation wants"), "{html}");
}

/// A session that ran out (700082, an expired refresh token) needs a sign-in,
/// not MFA on top: the next one is as plain as the first.
#[tokio::test]
async fn a_refusal_that_is_not_about_mfa_asks_for_nothing_more() {
    let h = Harness::new().await;
    let (session, _) = h.sign_in("/").await;
    let (status, html) = h.refused_with(&session, "invalid_grant", 700_082).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(html.contains("Please sign in again"), "{html}");
    let (url, _) = h.start_from(&session).await;
    assert_eq!(query(&url, "claims"), None);
    assert_eq!(query(&url, "prompt"), None);
}

#[tokio::test]
async fn a_second_mfa_refusal_shows_a_page_instead_of_looping() {
    let h = Harness::new().await;
    let (session, _) = h.sign_in("/").await;
    h.refused(&session, "invalid_grant").await;
    let (url, login) = h.start_from(&session).await;
    let session = h.finish(&url, login, &session).await;
    // Entra still says 50076 after a sign-in that asked for MFA.
    let (status, html) = h.refused(&session, "invalid_grant").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        html.contains("Entra ID keeps asking for a stronger sign-in"),
        "{html}"
    );
    assert!(html.contains("AADSTS50076"), "{html}");
    assert!(html.contains("Azure portal"), "{html}");
    assert!(!html.contains("Sign in again"), "{html}");
    // A fixed link home, not "Try again" on the page that just failed.
    assert!(
        html.contains(r#"<a class="button" href="/">Back to home</a>"#),
        "{html}"
    );
    assert!(!html.contains("Try again"), "{html}");
}

#[tokio::test]
async fn an_mfa_refusal_without_claims_drops_an_older_challenge() {
    let h = Harness::new().await;
    let (session, _) = h.sign_in("/").await;
    // A Conditional Access refusal that carries a challenge (the mock sends
    // one with interaction_required) ...
    h.refused_with(&session, "interaction_required", 53003)
        .await;
    let (url, _) = h.start_from(&session).await;
    assert!(query(&url, "claims").unwrap().contains("capolids"));
    // ... then an MFA refusal with none. The next sign-in asks for MFA,
    // not for the older refusal's policy.
    let (status, _) = h.refused(&session, "invalid_grant").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (url, _) = h.start_from(&session).await;
    assert_eq!(query(&url, "claims").as_deref(), Some(MFA_ASK));
    assert_eq!(query(&url, "prompt").as_deref(), Some("login"));
}

#[tokio::test]
async fn the_loop_guard_ends_once_an_exchange_works() {
    let h = Harness::new().await;
    // Short-lived tokens, so every page exchanges again.
    *h.idp.state.grant_expires_in.lock().unwrap() = 60;
    let (session, _) = h.sign_in("/").await;
    h.refused(&session, "invalid_grant").await;
    let (url, login) = h.start_from(&session).await;
    let session = h.finish(&url, login, &session).await;
    // The MFA sign-in worked: an exchange succeeds.
    *h.idp.state.grant_error.lock().unwrap() = None;
    let before = h.idp.state.token_requests.lock().unwrap().len();
    h.get("/vaults", std::slice::from_ref(&session)).await;
    assert!(h.idp.state.token_requests.lock().unwrap().len() > before);
    // A later, separate MFA refusal gets Sign in again with the MFA ask,
    // not the dead-end page.
    let (status, html) = h.refused(&session, "invalid_grant").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(html.contains("Please sign in again"), "{html}");
    let (url, _) = h.start_from(&session).await;
    assert_eq!(query(&url, "claims").as_deref(), Some(MFA_ASK));
    assert_eq!(query(&url, "prompt").as_deref(), Some("login"));
}

#[tokio::test]
async fn nothing_in_the_request_asks_for_mfa() {
    let h = Harness::new().await;
    let (session, _) = h.sign_in("/").await;
    // No refusal yet: no query value, with or without a session, asks
    // Entra for MFA or a fresh sign-in.
    for path in [
        "/auth/start?return_to=%2F&mfa=true",
        "/auth/start?return_to=%2F&reason=mfa",
        "/auth/start?return_to=%2F&claims=%7B%7D&prompt=login",
    ] {
        for cookies in [vec![], vec![session.clone()]] {
            let res = h.get(path, &cookies).await;
            let url = url::Url::parse(location(&res)).unwrap();
            assert_eq!(query(&url, "claims"), None, "{path}");
            assert_eq!(query(&url, "prompt"), None, "{path}");
        }
    }
    // An ordinary sign-in after such a request, followed by an MFA
    // refusal, still gets one MFA sign-in rather than the loop page.
    let (url, login) = {
        let res = h
            .get(
                "/auth/start?return_to=%2F&mfa=true",
                std::slice::from_ref(&session),
            )
            .await;
        let url = url::Url::parse(location(&res)).unwrap();
        let login = set_cookies(&res)
            .into_iter()
            .find(|c| c.starts_with("keyring_login="))
            .unwrap();
        (url, cookie_pair(&login))
    };
    let session = h.finish(&url, login, &session).await;
    let (status, html) = h.refused(&session, "invalid_grant").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(html.contains("Please sign in again"), "{html}");
}

/// Entra broken in each place Keyring asks it something, in every way: a
/// page that says so, never a session, and a sign-in that failed at the end
/// doesn't get in the way of the next.
#[tokio::test]
async fn a_broken_entra_never_signs_anyone_in() {
    use support::fault::{Broken, Fault};
    let set = |h: &Harness, f| *h.idp.state.fault.lock().unwrap() = f;
    let signed_in = |res: &Response<Body>| {
        set_cookies(res)
            .iter()
            .any(|c| c.starts_with("keyring_session=") && !c.starts_with("keyring_session=;"))
    };
    for how in Broken::ALL {
        // Before Entra's page: where it is, and which keys it signs with.
        for place in ["/openid-configuration", "/keys"] {
            let h = Harness::new().await;
            set(&h, Some(Fault::at(place, how)));
            let res = h.get("/auth/start?return_to=/vaults", &[]).await;
            assert_eq!(res.status(), StatusCode::BAD_GATEWAY, "{place} {how:?}");
            assert!(!signed_in(&res));
            let html = body(res).await;
            assert!(html.contains("Can&#39;t reach Microsoft sign-in"), "{html}");
            assert!(!html.contains("LEAKED-"), "{place} {how:?}: {html}");
        }
        // After it: the code is swapped for tokens.
        let h = Harness::new().await;
        let (url, login) = h.start("/vaults").await;
        *h.idp.state.nonce.lock().unwrap() = query(&url, "nonce");
        let state = query(&url, "state").unwrap();
        set(&h, Some(Fault::at("/token", how)));
        let res = h
            .get(&format!("/auth/callback?code=abc&state={state}"), &[login])
            .await;
        assert_eq!(res.status(), StatusCode::BAD_GATEWAY, "{how:?}");
        assert!(!signed_in(&res), "{how:?}");
        let html = body(res).await;
        assert!(
            html.contains("Entra ID didn&#39;t answer"),
            "{how:?}: {html}"
        );
        assert!(!html.contains("LEAKED-"), "{how:?}: {html}");
        set(&h, None);
        h.sign_in("/vaults").await;
    }
}

/// One thing wrong in an answer from Entra that is otherwise good, signature
/// and all. It signs nobody in, and says so in words of Keyring's own.
#[tokio::test]
async fn one_wrong_field_from_entra_signs_nobody_in() {
    use serde_json::{Value, json};
    let slow = "Entra ID didn&#39;t answer";
    let rejected = "couldn&#39;t check";
    for (part, field, value, says) in [
        (
            "discovery",
            "issuer",
            json!("https://login.example/v2.0"),
            None,
        ),
        (
            "discovery",
            "authorization_endpoint",
            json!("ftp://login.example/"),
            None,
        ),
        (
            "discovery",
            "authorization_endpoint",
            json!("javascript:alert(1)"),
            None,
        ),
        (
            "discovery",
            "authorization_endpoint",
            json!("/authorize"),
            None,
        ),
        (
            "discovery",
            "authorization_endpoint",
            json!("https://evil.example/authorize"),
            None,
        ),
        ("discovery", "token_endpoint", Value::Null, None),
        (
            "discovery",
            "token_endpoint",
            json!("https://evil.example/token"),
            None,
        ),
        ("discovery", "jwks_uri", json!("keys"), None),
        (
            "discovery",
            "jwks_uri",
            json!("https://evil.example/keys"),
            None,
        ),
        ("token", "token_type", json!("mac"), Some(slow)),
        ("token", "access_token", Value::Null, Some(slow)),
        ("token", "id_token", Value::Null, Some(rejected)),
        ("token", "id_token", json!("a.b.c"), Some(rejected)),
        (
            "claims",
            "iss",
            json!("https://login.example/v2.0"),
            Some(rejected),
        ),
        (
            "claims",
            "aud",
            json!([support::CLIENT_ID, "another-app"]),
            Some(rejected),
        ),
        (
            "claims",
            "exp",
            json!(support::now_unix() - 3_600),
            Some(rejected),
        ),
        (
            "claims",
            "nbf",
            json!(support::now_unix() + 3_600),
            Some(rejected),
        ),
        ("claims", "sub", Value::Null, Some(rejected)),
        ("claims", "nonce", Value::Null, Some(rejected)),
        // Read by Keyring alone, so checked by it: of the wrong type.
        ("claims", "oid", json!(7), Some(rejected)),
        ("claims", "tid", json!(["x"]), Some(rejected)),
        ("claims", "acrs", json!("c1"), Some(rejected)),
        ("claims", "acrs", json!([1]), Some(rejected)),
    ] {
        let what = format!("{part} {field} {value}");
        let h = Harness::new().await;
        *h.idp.state.twist.lock().unwrap() = Some((part, field, value));
        let res = if says.is_none() {
            h.get("/auth/start?return_to=/vaults", &[]).await
        } else {
            let (url, login) = h.start("/vaults").await;
            *h.idp.state.nonce.lock().unwrap() = query(&url, "nonce");
            let state = query(&url, "state").unwrap();
            h.get(&format!("/auth/callback?code=abc&state={state}"), &[login])
                .await
        };
        assert!(
            res.status().is_client_error() || res.status().is_server_error(),
            "{what}"
        );
        let cookies = set_cookies(&res);
        assert!(
            !cookies.iter().any(|c| c.starts_with("keyring_session=")),
            "{what}"
        );
        let html = body(res).await;
        let says = says.unwrap_or("Can&#39;t reach Microsoft sign-in");
        assert!(html.contains(says), "{what}: {html}");
        assert!(!html.contains("login.example"), "{what}: {html}");
    }
}

/// Nor does anything Entra may leave out, or send in another shape, get in
/// the way.
#[tokio::test]
async fn what_entra_may_leave_out_doesnt_stop_a_sign_in() {
    use serde_json::{Value, json};
    for (part, field, value, name) in [
        (
            "discovery",
            "end_session_endpoint",
            Value::Null,
            "Alex Example",
        ),
        (
            "discovery",
            "end_session_endpoint",
            json!("https://elsewhere.example/out"),
            "Alex Example",
        ),
        ("token", "token_type", json!("bearer"), "Alex Example"),
        ("token", "expires_in", Value::Null, "Alex Example"),
        ("token", "refresh_token", Value::Null, "Alex Example"),
        ("claims", "aud", json!(support::CLIENT_ID), "Alex Example"),
        ("claims", "name", Value::Null, "alex@example.com"),
        ("claims", "acrs", json!(["c1", "<odd>"]), "Alex Example"),
    ] {
        let what = format!("{part} {field} {value}");
        let h = Harness::new().await;
        *h.idp.state.twist.lock().unwrap() = Some((part, field, value));
        let (session, _) = h.sign_in("%2F").await;
        let cookies = std::slice::from_ref(&session);
        let html = body(h.get("/", cookies).await).await;
        assert!(html.contains(name), "{what}: {html}");
        // Signing out goes to Entra only where the page's own policy lets it.
        let csrf = support::hidden_value(&html, "csrf").unwrap();
        let res = h
            .post("/auth/sign-out", cookies, &format!("csrf={csrf}"))
            .await;
        let to_entra = location(&res).starts_with(&h.idp.authority());
        assert_eq!(to_entra, field != "end_session_endpoint", "{what}");
        if !to_entra {
            assert_eq!(location(&res), "/auth/signed-out", "{what}");
        }
    }
}

#[tokio::test]
async fn session_lock_revokes_before_reauthentication() {
    let h = Harness::new().await;
    let (session, _) = h.sign_in("%2F").await;
    let cookies = std::slice::from_ref(&session);
    assert_eq!(
        h.post("/auth/lock", cookies, "csrf=wrong").await.status(),
        StatusCode::FORBIDDEN
    );
    let html = body(h.get("/status", cookies).await).await;
    assert!(html.contains("Lock") && html.contains("Longer than recommended"));
    let csrf = html
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let res = h.post("/auth/lock", cookies, &format!("csrf={csrf}")).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&res), "/auth/sign-in?reason=locked");
    let marker = set_cookies(&res)
        .into_iter()
        .find(|c| c.starts_with("keyring_session=locked;"))
        .unwrap();
    assert!(
        set_cookies(&res)
            .iter()
            .any(|c| c.starts_with("keyring_login=;"))
    );
    let locked_cookie = cookie_pair(&marker);
    let locked_home = h.get("/", std::slice::from_ref(&locked_cookie)).await;
    assert_eq!(locked_home.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&locked_home),
        "/auth/sign-in?return_to=%2F&reason=locked"
    );
    for cookie in [session, locked_cookie] {
        let cookies = std::slice::from_ref(&cookie);
        assert_eq!(
            h.get("/auth/keepalive", cookies).await.status(),
            StatusCode::SEE_OTHER
        );
        let next = h.get("/auth/start", cookies).await;
        assert_eq!(
            query(&url::Url::parse(location(&next)).unwrap(), "prompt").as_deref(),
            Some("login")
        );
    }
}

#[tokio::test]
async fn session_status_uses_the_installation_limits() {
    for (idle, max, longer) in [
        ("15", "720", false),
        ("5", "45", false),
        ("30", "720", true),
        ("15", "900", true),
    ] {
        let w = support::world_with(&[
            ("KEYRING_SESSION_IDLE_MINUTES", idle),
            ("KEYRING_SESSION_MAX_MINUTES", max),
        ])
        .await;
        let (status, html) = w.page("/status").await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains(&format!(
            "data-idle-seconds=\"{}\"",
            idle.parse::<u64>().unwrap() * 60
        )));
        assert!(html.contains(&format!("{max} minutes")));
        assert_eq!(html.contains("Longer than recommended"), longer);
    }
}

#[tokio::test]
async fn leaver_restart_rejects_existing_cookies_and_denied_sign_in() {
    let h = Harness::new().await;
    let (one, _) = h.sign_in("%2F").await;
    let (two, _) = h.sign_in("%2F").await;
    *h.idp.state.behaviour.lock().unwrap() = TokenBehaviour::Error("invalid_grant");
    for c in [&one, &two] {
        assert_eq!(
            h.get("/auth/keepalive", std::slice::from_ref(c))
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
    }
    drop(h.app);
    let start = std::time::Instant::now();
    let config = support::config_with(&h.idp.authority(), "http://localhost:3000");
    let h = Harness {
        app: keyring::app(keyring::AppState::new(config)),
        idp: h.idp,
    };
    for c in [one, two] {
        let cookies = std::slice::from_ref(&c);
        assert_eq!(
            h.get("/status", cookies).await.status(),
            StatusCode::SEE_OTHER
        );
        assert_eq!(
            h.post("/generator", cookies, "").await.status(),
            StatusCode::SEE_OTHER
        );
    }
    println!(
        "Leaver drill: replacement router rejected two cookies on GET and POST in {:?}",
        start.elapsed()
    );
    let (url, login) = h.start("%2F").await;
    let state = query(&url, "state").unwrap();
    let denied = h
        .get(&format!("/auth/callback?code=abc&state={state}"), &[login])
        .await;
    assert!(
        !set_cookies(&denied)
            .iter()
            .any(|c| c.starts_with("keyring_session="))
    );
    assert_ne!(denied.status(), StatusCode::SEE_OTHER);
    println!(
        "Leaver drill: denied new sign-in confirmed at {:?}",
        start.elapsed()
    );
}

#[tokio::test]
async fn session_activity_requires_a_navigation_or_the_current_pages_proof() {
    use std::time::{Duration, Instant};
    let w = support::world_with(&[("KEYRING_SESSION_IDLE_MINUTES", "15")]).await;
    let store = &w.state.sessions;
    let (name, id) = w.cookie.split_once('=').unwrap();
    let user = store.get(id).unwrap();
    for (path, method, navigate, proof, renewed, status) in [
        ("/status", "GET", false, None, false, 200),
        ("/status", "GET", true, None, true, 200),
        ("/status", "HEAD", true, None, false, 200),
        ("/auth/keepalive", "GET", true, None, false, 204),
        ("/auth/keepalive", "GET", false, Some(false), false, 401),
        ("/auth/keepalive", "HEAD", false, Some(true), false, 204),
        ("/auth/keepalive", "GET", false, Some(true), true, 204),
    ] {
        let now = Instant::now();
        let id = store.create_at(
            user.user.clone(),
            user.tokens(),
            now - Duration::from_secs(840),
        );
        let mut req = Request::builder()
            .uri(path)
            .method(method)
            .header(COOKIE, format!("{name}={id}"));
        if navigate {
            req = req
                .header("sec-fetch-mode", "navigate")
                .header("sec-fetch-user", "?1");
        }
        if let Some(current) = proof {
            let token = if current {
                store.get(&id).unwrap().csrf_token()
            } else {
                w.csrf.clone()
            };
            // Polling from an old tab must distinguish a different login
            // from the original session, without refreshing either.
            let check = Request::get("/auth/keepalive")
                .header(COOKIE, format!("{name}={id}"))
                .header("x-keyring-check", &token)
                .body(Body::empty())
                .unwrap();
            let answer = w.app.clone().oneshot(check).await.unwrap();
            assert_eq!(answer.status(), if current { 204 } else { 401 });
            req = req.header("x-keyring-activity", token);
        }
        let res = w
            .app
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), status);
        store.sweep_at(now + Duration::from_secs(120));
        assert_eq!(
            store.get(&id).is_some(),
            renewed,
            "{method} {path}, navigation={navigate}, current proof={proof:?}"
        );
    }
}

#[tokio::test]
async fn leaver_vault_refusal_stops_the_next_read_in_a_live_session() {
    let w = support::world_with(&[]).await;
    let path = "/v/kv-test/secrets/db-password/reveal";
    w.kv.state.put("db-password", "drill-sample");
    assert_eq!(w.post(path, &[]).await.status(), StatusCode::OK);
    *w.kv.state.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    let start = std::time::Instant::now();
    let denied = w.post(path, &[]).await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert!(!body(denied).await.contains("drill-sample"));
    println!("Leaver drill: next read refused in {:?}", start.elapsed());
    assert_eq!(w.page("/status").await.0, StatusCode::OK);
}

#[tokio::test]
async fn old_tab_survives_only_a_live_same_person_renewal() {
    for switch in [false, true] {
        let h = Harness::new().await;
        let (first, _) = h.sign_in("%2F").await;
        let html = body(h.get("/status", std::slice::from_ref(&first)).await).await;
        let attr = |key: &str| {
            html.split(&format!("{key}=\""))
                .nth(1)
                .unwrap_or("")
                .split('"')
                .next()
                .unwrap()
        };
        let proof = attr("data-activity");
        let chain = attr("data-continuity");
        assert!(!html.contains(support::USER_OID));
        if switch {
            *h.idp.state.user.lock().unwrap() = Some((
                "22222222-5555-4444-8888-111111111111",
                "another@example.com",
            ));
        }
        let (url, login) = h.start_from(&first).await;
        *h.idp.state.challenge.lock().unwrap() = query(&url, "code_challenge");
        *h.idp.state.nonce.lock().unwrap() = query(&url, "nonce");
        let state = query(&url, "state").unwrap();
        let callback = h
            .get(
                &format!("/auth/callback?code=abc&state={state}"),
                &[login, first.clone()],
            )
            .await;
        let next = cookie_pair(
            &set_cookies(&callback)
                .into_iter()
                .find(|c| c.starts_with("keyring_session="))
                .unwrap(),
        );
        for header in ["x-keyring-activity", "x-keyring-check"] {
            for (cookie, expected) in [(&first, 303), (&next, if switch { 401 } else { 409 })] {
                let req = Request::get("/auth/keepalive")
                    .header(COOKIE, cookie)
                    .header(header, proof)
                    .header("x-keyring-continuity", chain)
                    .body(Body::empty())
                    .unwrap();
                assert_eq!(h.app.clone().oneshot(req).await.unwrap().status(), expected);
            }
        }
        assert_eq!(
            h.post("/auth/lock", &[next], &format!("csrf={proof}"))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }
}

#[tokio::test]
async fn lock_cancels_an_in_flight_sign_in() {
    let h = Harness::new().await;
    let (session, _) = h.sign_in("%2F").await;
    let html = body(h.get("/status", std::slice::from_ref(&session)).await).await;
    let csrf = html
        .split("data-activity=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let (url, login) = h.start_from(&session).await;
    *h.idp.state.nonce.lock().unwrap() = query(&url, "nonce");
    *h.idp.state.challenge.lock().unwrap() = query(&url, "code_challenge");
    let callback = format!(
        "/auth/callback?code=abc&state={}",
        query(&url, "state").unwrap()
    );
    let cookies = [session, login];
    let (started, exchanging) = tokio::sync::oneshot::channel();
    let (resume, paused) = tokio::sync::oneshot::channel();
    *h.idp.state.token_pause.lock().unwrap() = Some((started, paused));
    let lock = async {
        tokio::time::timeout(std::time::Duration::from_secs(5), exchanging)
            .await
            .unwrap()
            .unwrap();
        let res = h
            .post("/auth/lock", &cookies, &format!("csrf={csrf}"))
            .await;
        assert_eq!(location(&res), "/auth/sign-in?reason=locked");
        resume.send(()).unwrap();
    };
    let (res, ()) = tokio::join!(h.get(&callback, &cookies), lock);
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(
        set_cookies(&res)
            .iter()
            .all(|c| !c.starts_with("keyring_session="))
    );
    assert_eq!(
        h.get("/auth/keepalive", &cookies).await.status(),
        StatusCode::SEE_OTHER
    );
    let (url, login) = h.start_from("keyring_session=locked").await;
    assert_eq!(query(&url, "prompt").as_deref(), Some("login"));
    let fresh = h.finish(&url, login, "keyring_session=locked").await;
    assert_eq!(
        h.get("/auth/keepalive", &[fresh]).await.status(),
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn about_page_shows_version_licence_notices_and_support() {
    let h = Harness::new().await;
    let anon = h.get("/about", &[]).await;
    assert_eq!(anon.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&anon), "/auth/sign-in?return_to=%2Fabout");

    let (session, _) = h.sign_in("%2Fabout").await;
    let res = h.get("/about", &[session]).await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = body(res).await;
    assert!(html.contains("<h1>About Keyring</h1>"), "{html}");
    assert!(html.contains(env!("CARGO_PKG_VERSION")), "{html}");
    assert!(html.contains("MIT Licence"), "{html}");
    assert!(html.contains("Cargo.lock"), "{html}");
    assert!(html.contains("behaviors.js"), "{html}");
    assert!(html.contains("SECURITY.md"), "{html}");
    assert!(html.contains("Fixes go into the newest release."), "{html}");
}

#[tokio::test]
async fn emergency_account_sign_in_emits_audit_event_banner_status_and_health_email() {
    use support::{acs, ingestion};

    const EMERGENCY_OID: &str = "eeeeeeee-0000-0000-0000-000000000001";
    const NORMAL_OID: &str = "aaaaaaaa-0000-0000-0000-000000000009";

    let ingest = ingestion::start().await;
    let mock_acs = acs::start().await;
    let identity = support::start_identity().await;
    let w = support::world_configured(
        vec![
            (
                "KEYRING_MANAGED_IDENTITY_CLIENT_ID",
                support::IDENTITY_CLIENT_ID.to_owned(),
            ),
            ("IDENTITY_ENDPOINT", identity.endpoint()),
            ("IDENTITY_HEADER", support::IDENTITY_HEADER.to_owned()),
            (
                "KEYRING_AUDIT_INGESTION_ENDPOINT",
                "https://keyring-audit.australiaeast-1.ingest.monitor.azure.com".to_owned(),
            ),
            ("KEYRING_AUDIT_DCR_ID", ingestion::DCR_ID.to_owned()),
            ("KEYRING_TEST_AUDIT_INGESTION_URL", ingest.url()),
            (
                "KEYRING_NOTIFY_ACS_ENDPOINT",
                "https://keyring-mail.australia.communication.azure.com".to_owned(),
            ),
            (
                "KEYRING_NOTIFY_SENDER",
                "DoNotReply@mail.example.com".to_owned(),
            ),
            ("KEYRING_NOTIFY_TYPES", "health".to_owned()),
            ("KEYRING_NOTIFY_ADMINS", "secops@example.com".to_owned()),
            ("KEYRING_TEST_NOTIFY_ACS_URL", mock_acs.url()),
            ("KEYRING_EMERGENCY_ACCOUNT_OID", EMERGENCY_OID.to_owned()),
        ],
        |c| {
            c.audit_sink.as_mut().unwrap().tuning.flush_every =
                std::time::Duration::from_millis(50);
            c.notify.as_mut().unwrap().tuning.poll_wait_default =
                std::time::Duration::from_millis(20);
        },
    )
    .await;

    let complete_sign_in = |oid: &'static str, upn: &'static str| {
        let app = w.app.clone();
        let idp = w.idp.state.clone();
        async move {
            *idp.user.lock().unwrap() = Some((oid, upn));
            let res = app
                .clone()
                .oneshot(
                    Request::get("/auth/start?return_to=%2F")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::SEE_OTHER);
            let url = url::Url::parse(location(&res)).unwrap();
            let login = cookie_pair(
                &set_cookies(&res)
                    .into_iter()
                    .find(|c| c.starts_with("keyring_login="))
                    .unwrap(),
            );
            *idp.challenge.lock().unwrap() = query(&url, "code_challenge");
            *idp.nonce.lock().unwrap() = query(&url, "nonce");
            let state = query(&url, "state").unwrap();
            let cb = app
                .clone()
                .oneshot(
                    Request::get(format!("/auth/callback?code=abc&state={state}"))
                        .header(COOKIE, login)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(cb.status(), StatusCode::SEE_OTHER);
            cookie_pair(
                &set_cookies(&cb)
                    .into_iter()
                    .find(|c| c.starts_with("keyring_session="))
                    .unwrap(),
            )
        }
    };

    // Normal sign-in: monitoring is on, no banner, no emergency audit event, no email.
    let normal_cookie = complete_sign_in(NORMAL_OID, "regular@example.com").await;
    let status_before = body(
        w.app
            .clone()
            .oneshot(
                Request::get("/status")
                    .header(COOKIE, &normal_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert!(
        status_before.contains("Emergency account monitoring is on"),
        "{status_before}"
    );
    assert!(
        !status_before.contains("The configured emergency account signed in"),
        "{status_before}"
    );
    assert!(mock_acs.state.attempts().is_empty());

    // Emergency account sign-in: audit event, visible banner on / and /status, and health email.
    let _em_cookie = complete_sign_in(EMERGENCY_OID, "breakglass@example.com").await;

    let home = body(
        w.app
            .clone()
            .oneshot(
                Request::get("/")
                    .header(COOKIE, &normal_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert!(
        home.contains("<strong>Needs action.</strong> The configured emergency account signed in"),
        "{home}"
    );

    let status_after = body(
        w.app
            .clone()
            .oneshot(
                Request::get("/status")
                    .header(COOKIE, &normal_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert!(
        status_after.contains(
            "The configured emergency account signed in 1 time since this process started"
        ),
        "{status_after}"
    );
    assert_eq!(
        status_after
            .matches("<strong>Needs action.</strong>")
            .count(),
        1,
        "emergency notice must not appear twice on /status: {status_after}"
    );

    // Wait for health email and flush audit sink.
    let start = std::time::Instant::now();
    while mock_acs.state.attempts().is_empty() {
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "timed out waiting for emergency sign-in health email"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    w.state.notifier.as_ref().unwrap().shutdown().await;
    w.state.audit_sink.as_ref().unwrap().shutdown().await;

    let bodies = mock_acs.state.all_bodies();
    assert!(
        bodies.contains("Emergency account signed in to Keyring"),
        "{bodies}"
    );
    assert!(bodies.contains("secops@example.com"), "{bodies}");
    assert!(mock_acs.state.violations().is_empty());

    let rows = ingest.state.rows();
    let emergency_rows: Vec<_> = rows
        .iter()
        .filter(|r| r["Action"] == "session.emergency_sign_in")
        .collect();
    assert_eq!(emergency_rows.len(), 1, "{rows:#?}");
    assert_eq!(emergency_rows[0]["ActorObjectId"], EMERGENCY_OID);
    assert_eq!(emergency_rows[0]["Outcome"], "success");
    assert_eq!(emergency_rows[0]["AuditTarget"], "/auth/callback");
    assert!(ingest.state.violations().is_empty());
}

#[tokio::test]
async fn status_shows_email_notification_health_when_degraded() {
    use support::acs;

    let mock_acs = acs::start().await;
    let identity = support::start_identity().await;
    let w = support::world_configured(
        vec![
            (
                "KEYRING_MANAGED_IDENTITY_CLIENT_ID",
                support::IDENTITY_CLIENT_ID.to_owned(),
            ),
            ("IDENTITY_ENDPOINT", identity.endpoint()),
            ("IDENTITY_HEADER", support::IDENTITY_HEADER.to_owned()),
            (
                "KEYRING_NOTIFY_ACS_ENDPOINT",
                "https://keyring-mail.australia.communication.azure.com".to_owned(),
            ),
            (
                "KEYRING_NOTIFY_SENDER",
                "DoNotReply@mail.example.com".to_owned(),
            ),
            ("KEYRING_NOTIFY_TYPES", "watched-reads".to_owned()),
            ("KEYRING_NOTIFY_ADMINS", "secops@example.com".to_owned()),
            ("KEYRING_TEST_NOTIFY_ACS_URL", mock_acs.url()),
        ],
        |c| {
            let t = &mut c.notify.as_mut().unwrap().tuning;
            t.backoff_first = std::time::Duration::from_millis(20);
            t.backoff_max = std::time::Duration::from_millis(40);
            t.degraded_after = std::time::Duration::from_millis(80);
            t.poll_wait_default = std::time::Duration::from_millis(20);
        },
    )
    .await;

    let (status, html_ok) = w.page("/status").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html_ok.contains("Email notifications"), "{html_ok}");
    assert!(
        !html_ok.contains("<strong>Needs action.</strong>"),
        "{html_ok}"
    );

    mock_acs
        .state
        .script
        .lock()
        .unwrap()
        .extend(std::iter::repeat_n(acs::Answer::Status(500, None), 30));
    w.kv.state.put_with("watched-secret", "val", |v| {
        v.tags.insert("notify".into(), "owner@example.com".into());
    });
    assert_eq!(
        w.post("/v/kv-test/secrets/watched-secret/reveal", &[])
            .await
            .status(),
        StatusCode::OK
    );

    let notifier = w.state.notifier.as_ref().unwrap();
    let start = std::time::Instant::now();
    while !notifier.health().degraded {
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "timed out waiting for notifier to degrade"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let (status, html_deg) = w.page("/status").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html_deg.contains("Email notifications"), "{html_deg}");
    assert!(
        html_deg.contains("<strong>Needs action.</strong>"),
        "degraded email delivery must warn on /status: {html_deg}"
    );
    assert!(html_deg.contains("/healthz/notify"), "{html_deg}");

    mock_acs.state.script.lock().unwrap().clear();
    notifier.shutdown().await;
}
