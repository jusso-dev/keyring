//! On-behalf-of exchange, caching, refresh and error mapping against a mock
//! Entra token endpoint and a mock Azure API.

use crate::support;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use keyring::AppState;
use keyring::auth::session::{Session, User, UserTokens};
use keyring::azure::{AzureError, Resource, TokenError};
use keyring::secret::Secret;
use support::{OBO_GRANT, field};

struct Harness {
    state: AppState,
    idp: support::MockIdp,
    session: Arc<Session>,
}

fn user() -> User {
    User {
        name: "Alex".into(),
        username: None,
        subject: "sub".into(),
    }
}

async fn harness_with(expires_in: Duration, refresh: Option<&str>) -> Harness {
    let idp = support::start_idp().await;
    let config = support::config_with(&idp.authority(), "http://localhost:3000");
    let state = AppState::new(config);
    let id = state.sessions.create(
        user(),
        UserTokens {
            access_token: Secret::new("user-api-token"),
            expires_at: SystemTime::now() + expires_in,
            refresh_token: refresh.map(Secret::new),
        },
    );
    let session = state.sessions.get(&id).unwrap();
    Harness {
        state,
        idp,
        session,
    }
}

async fn harness() -> Harness {
    harness_with(Duration::from_secs(3600), Some("user-refresh")).await
}

#[tokio::test]
async fn exchanges_user_token_on_behalf_of_user() {
    let h = harness().await;
    let token = h
        .state
        .azure_broker()
        .token_for(&h.session, Resource::KeyVault)
        .await
        .unwrap();
    assert!(
        token
            .expose()
            .starts_with("obo:https://vault.azure.net/.default:for:user-api-token")
    );

    let reqs = h.idp.state.requests_of(OBO_GRANT);
    assert_eq!(reqs.len(), 1);
    let f = &reqs[0];
    assert_eq!(field(f, "requested_token_use"), Some("on_behalf_of"));
    assert_eq!(field(f, "assertion"), Some("user-api-token"));
    assert_eq!(field(f, "client_id"), Some(support::CLIENT_ID));
    assert_eq!(field(f, "scope"), Some("https://vault.azure.net/.default"));
    // No app-only grants anywhere.
    assert!(h.idp.state.requests_of("client_credentials").is_empty());
}

#[tokio::test]
async fn caches_per_resource() {
    let h = harness().await;
    let broker = h.state.azure_broker();
    let a = broker
        .token_for(&h.session, Resource::KeyVault)
        .await
        .unwrap();
    let b = broker
        .token_for(&h.session, Resource::KeyVault)
        .await
        .unwrap();
    assert_eq!(a.expose(), b.expose());
    let m = broker
        .token_for(&h.session, Resource::Management)
        .await
        .unwrap();
    assert!(m.expose().contains("management.azure.com"));
    let l = broker
        .token_for(&h.session, Resource::LogAnalytics)
        .await
        .unwrap();
    assert!(l.expose().contains("api.loganalytics.io"));
    assert_eq!(h.idp.state.requests_of(OBO_GRANT).len(), 3);
}

#[tokio::test]
async fn sessions_do_not_share_tokens() {
    let h = harness().await;
    let other_id = h.state.sessions.create(
        user(),
        UserTokens {
            access_token: Secret::new("someone-else"),
            expires_at: SystemTime::now() + Duration::from_secs(3600),
            refresh_token: None,
        },
    );
    let other = h.state.sessions.get(&other_id).unwrap();
    let broker = h.state.azure_broker();
    let a = broker
        .token_for(&h.session, Resource::KeyVault)
        .await
        .unwrap();
    let b = broker.token_for(&other, Resource::KeyVault).await.unwrap();
    assert!(a.expose().contains("user-api-token"));
    assert!(b.expose().contains("someone-else"));
}

#[tokio::test]
async fn refreshes_obo_token_before_expiry() {
    let h = harness().await;
    // Tokens that are already inside the expiry margin.
    *h.idp.state.grant_expires_in.lock().unwrap() = 60;
    let broker = h.state.azure_broker();
    let a = broker
        .token_for(&h.session, Resource::KeyVault)
        .await
        .unwrap();
    let b = broker
        .token_for(&h.session, Resource::KeyVault)
        .await
        .unwrap();
    assert_ne!(a.expose(), b.expose());
    assert_eq!(h.idp.state.requests_of(OBO_GRANT).len(), 2);
}

#[tokio::test]
async fn refreshes_user_token_when_it_is_about_to_expire() {
    let h = harness_with(Duration::from_secs(30), Some("user-refresh")).await;
    let token = h
        .state
        .azure_broker()
        .token_for(&h.session, Resource::KeyVault)
        .await
        .unwrap();
    let refreshes = h.idp.state.requests_of("refresh_token");
    assert_eq!(refreshes.len(), 1);
    assert_eq!(field(&refreshes[0], "refresh_token"), Some("user-refresh"));
    // The OBO exchange used the refreshed token, and the session kept the rotated refresh token.
    assert!(token.expose().contains(":for:refreshed-user-token-"));
    let tokens = h.session.tokens();
    assert!(
        tokens
            .refresh_token
            .unwrap()
            .expose()
            .starts_with("rotated-refresh-")
    );
}

#[tokio::test]
async fn expired_user_token_without_refresh_means_sign_in_again() {
    let h = harness_with(Duration::from_secs(10), None).await;
    let err = h
        .state
        .azure_broker()
        .token_for(&h.session, Resource::KeyVault)
        .await
        .unwrap_err();
    assert_eq!(err, TokenError::SignInAgain);
}

#[tokio::test]
async fn maps_entra_errors() {
    for (error, code, expected) in [
        ("interaction_required", 50076, TokenError::SignInAgain),
        ("invalid_grant", 65001, TokenError::ConsentNeeded),
        ("invalid_grant", 70043, TokenError::SignInAgain),
        (
            "unauthorized_client",
            700016,
            TokenError::Refused {
                code: "unauthorized_client (AADSTS700016)".into(),
            },
        ),
    ] {
        let h = harness().await;
        *h.idp.state.grant_error.lock().unwrap() = Some((error, code));
        let err = h
            .state
            .azure_broker()
            .token_for(&h.session, Resource::KeyVault)
            .await
            .unwrap_err();
        assert_eq!(err, expected, "{error} {code}");
    }
}

#[tokio::test]
async fn unreachable_token_endpoint_is_reported() {
    let config = support::config_with("http://127.0.0.1:9", "http://localhost:3000");
    let state = AppState::new(config);
    let id = state.sessions.create(
        user(),
        UserTokens {
            access_token: Secret::new("t"),
            expires_at: SystemTime::now() + Duration::from_secs(3600),
            refresh_token: None,
        },
    );
    let session = state.sessions.get(&id).unwrap();
    let err = state
        .azure_broker()
        .token_for(&session, Resource::KeyVault)
        .await
        .unwrap_err();
    assert!(matches!(err, TokenError::Unreachable(_)));
}

/// A stand-in Azure API that records the bearer token it was sent.
struct MockAzure {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
}

async fn start_azure() -> MockAzure {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let calls = seen.clone();
    let reject_first = Arc::new(Mutex::new(true));
    let app = Router::new()
        .route(
            "/ok",
            get({
                let calls = calls.clone();
                move |headers: HeaderMap| {
                    let calls = calls.clone();
                    async move {
                        calls.lock().unwrap().push(bearer(&headers));
                        ([("content-type", "application/json")], r#"{"value":42}"#)
                    }
                }
            }),
        )
        .route(
            "/forbidden",
            get(|| async {
                (
                    StatusCode::FORBIDDEN,
                    [("content-type", "application/json")],
                    r#"{"error":{"code":"Forbidden","message":"Caller is not authorized"}}"#,
                )
            }),
        )
        .route(
            "/stale-once",
            get({
                let calls = calls.clone();
                move |headers: HeaderMap| {
                    let calls = calls.clone();
                    let reject_first = reject_first.clone();
                    async move {
                        calls.lock().unwrap().push(bearer(&headers));
                        let mut first = reject_first.lock().unwrap();
                        if *first {
                            *first = false;
                            StatusCode::UNAUTHORIZED.into_response()
                        } else {
                            ([("content-type", "application/json")], r#"{"value":7}"#)
                                .into_response()
                        }
                    }
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    MockAzure { addr, seen }
}

fn bearer(headers: &HeaderMap) -> String {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

#[derive(Debug, serde::Deserialize)]
struct Value {
    value: u32,
}

#[tokio::test]
async fn azure_calls_carry_the_users_obo_token() {
    let h = harness().await;
    let azure = start_azure().await;
    let v: Value = h
        .state
        .azure
        .get_json(
            &h.session,
            Resource::KeyVault,
            &format!("http://{}/ok", azure.addr),
        )
        .await
        .unwrap();
    assert_eq!(v.value, 42);
    let seen = azure.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].starts_with("Bearer obo:https://vault.azure.net/.default:for:user-api-token"));
}

#[tokio::test]
async fn azure_errors_keep_status_and_code() {
    let h = harness().await;
    let azure = start_azure().await;
    let err = h
        .state
        .azure
        .get_json::<Value>(
            &h.session,
            Resource::KeyVault,
            &format!("http://{}/forbidden", azure.addr),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err,
        AzureError::Status {
            status: 403,
            code: Some("Forbidden".into()),
            message: Some("Caller is not authorized".into()),
            inner_message: None,
        }
    );
}

#[tokio::test]
async fn a_401_gets_a_fresh_token_and_retries_once() {
    let h = harness().await;
    let azure = start_azure().await;
    let v: Value = h
        .state
        .azure
        .get_json(
            &h.session,
            Resource::KeyVault,
            &format!("http://{}/stale-once", azure.addr),
        )
        .await
        .unwrap();
    assert_eq!(v.value, 7);
    let seen = azure.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert_ne!(seen[0], seen[1], "second try should use a new token");
}

/// Azure turns down a token (the person's access changed, say) while a page
/// is reading many vaults with it. One new token does for all of them,
/// however far apart the refusals come back.
#[tokio::test]
async fn many_refused_at_once_share_one_new_token() {
    let h = harness().await;
    // Refuses the first token it sees for good, each time a little later.
    let refused = Arc::new(Mutex::new((String::new(), 0u64)));
    let app = Router::new().route(
        "/",
        get(move |headers: HeaderMap| {
            let refused = refused.clone();
            async move {
                let token = bearer(&headers);
                let wait = {
                    let mut r = refused.lock().unwrap();
                    if r.0.is_empty() {
                        r.0.clone_from(&token);
                    }
                    (r.0 == token).then(|| {
                        r.1 += 1;
                        Duration::from_millis(10 * r.1)
                    })
                };
                let Some(wait) = wait else {
                    return ([("content-type", "application/json")], r#"{"value":7}"#)
                        .into_response();
                };
                tokio::time::sleep(wait).await;
                StatusCode::UNAUTHORIZED.into_response()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..12 {
        let (state, session, url) = (h.state.clone(), h.session.clone(), url.clone());
        tasks.spawn(async move {
            state
                .azure
                .get_json::<Value>(&session, Resource::KeyVault, &url)
                .await
        });
    }
    for read in tasks.join_all().await {
        assert_eq!(read.unwrap().value, 7);
    }
    let exchanges = h.idp.state.requests_of(OBO_GRANT).len();
    assert_eq!(exchanges, 2, "the first token, and one to replace it");
}

#[tokio::test]
async fn conditional_access_challenge_is_passed_to_the_next_sign_in() {
    let h = harness().await;
    *h.idp.state.grant_error.lock().unwrap() = Some(("interaction_required", 50076));
    let err = h
        .state
        .azure_broker()
        .token_for(&h.session, Resource::KeyVault)
        .await
        .unwrap_err();
    assert_eq!(err, TokenError::SignInAgain);
    let claims = h.session.claims_challenge().expect("challenge kept");
    assert!(claims.contains("capolids"));

    // The next sign-in from this browser carries it to Entra.
    let id = h.state.sessions.create(
        user(),
        UserTokens {
            access_token: Secret::new("t"),
            expires_at: SystemTime::now() + Duration::from_secs(3600),
            refresh_token: None,
        },
    );
    let s = h.state.sessions.get(&id).unwrap();
    s.set_claims_challenge(&claims);
    let app = keyring::app(h.state.clone());
    let res = tower::ServiceExt::oneshot(
        app,
        axum::http::Request::get("/auth/start?return_to=%2F")
            .header("cookie", format!("keyring_session={id}"))
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    let location = res.headers().get("location").unwrap().to_str().unwrap();
    let url = url::Url::parse(location).unwrap();
    let sent = url
        .query_pairs()
        .find(|(k, _)| k == "claims")
        .map(|(_, v)| v.into_owned());
    assert_eq!(sent.as_deref(), Some(claims.as_str()));

    // Anything that isn't a JSON object is ignored.
    s.set_claims_challenge("not json");
    assert_eq!(s.claims_challenge().as_deref(), Some(claims.as_str()));
}

#[tokio::test]
async fn concurrent_callers_share_one_refresh_and_one_exchange_per_resource() {
    // The user's own token is inside the expiry margin, so the first call
    // has to refresh it and then exchange it.
    let h = harness_with(Duration::from_secs(30), Some("user-refresh")).await;
    // Slow token answers, so every call below is waiting at once.
    *h.idp.state.token_delay.lock().unwrap() = Duration::from_millis(200);
    let mut tasks = Vec::new();
    for i in 0..12 {
        let state = h.state.clone();
        let session = h.session.clone();
        let resource = if i % 3 == 0 {
            Resource::Management
        } else {
            Resource::KeyVault
        };
        tasks.push(tokio::spawn(async move {
            state
                .azure_broker()
                .token_for(&session, resource)
                .await
                .map(|t| (resource, t.expose().to_owned()))
        }));
    }
    let mut kv = std::collections::HashSet::new();
    for t in tasks {
        let (resource, token) = t.await.unwrap().unwrap();
        if resource == Resource::KeyVault {
            kv.insert(token);
        }
    }
    assert_eq!(kv.len(), 1, "every Key Vault caller got the same token");
    assert_eq!(h.idp.state.requests_of("refresh_token").len(), 1);
    assert_eq!(
        h.idp.state.requests_of(OBO_GRANT).len(),
        2,
        "one exchange each for Key Vault and Management"
    );
}

#[tokio::test]
async fn wrong_api_scope_is_reported_as_a_setting_not_a_sign_in() {
    // Entra answers a bad assertion audience with invalid_grant and a code
    // that a fresh sign-in doesn't fix.
    let h = harness().await;
    *h.idp.state.grant_error.lock().unwrap() = Some(("invalid_grant", 50013));
    let err = h
        .state
        .azure_broker()
        .token_for(&h.session, Resource::KeyVault)
        .await
        .unwrap_err();
    assert_eq!(
        err,
        TokenError::Refused {
            code: "invalid_grant (AADSTS50013)".into()
        }
    );
}

#[tokio::test]
async fn callers_queued_behind_a_failed_exchange_share_its_error() {
    let h = harness().await;
    *h.idp.state.grant_error.lock().unwrap() = Some(("invalid_grant", 50013));
    *h.idp.state.token_delay.lock().unwrap() = Duration::from_millis(200);
    let mut tasks = Vec::new();
    for _ in 0..6 {
        let state = h.state.clone();
        let session = h.session.clone();
        tasks.push(tokio::spawn(async move {
            state
                .azure_broker()
                .token_for(&session, Resource::KeyVault)
                .await
        }));
    }
    for t in tasks {
        assert!(t.await.unwrap().is_err());
    }
    assert_eq!(
        h.idp.state.requests_of(OBO_GRANT).len(),
        1,
        "the callers waiting behind the failed exchange didn't each retry"
    );
    // A request made afterwards tries again.
    *h.idp.state.grant_error.lock().unwrap() = None;
    *h.idp.state.token_delay.lock().unwrap() = Duration::ZERO;
    h.state
        .azure_broker()
        .token_for(&h.session, Resource::KeyVault)
        .await
        .unwrap();
    assert_eq!(h.idp.state.requests_of(OBO_GRANT).len(), 2);
}

/// The person's own token has run out and Entra doesn't renew it: calls for
/// four services at once ask once between them, and don't wait their turn to
/// each be told the same.
#[tokio::test]
async fn callers_queued_behind_a_failed_refresh_share_its_error() {
    let h = harness_with(Duration::ZERO, Some("user-refresh")).await;
    *h.idp.state.grant_error.lock().unwrap() = Some(("temporarily_unavailable", 90033));
    *h.idp.state.token_delay.lock().unwrap() = Duration::from_millis(200);
    let started = std::time::Instant::now();
    let broker = h.state.azure_broker();
    let ask = |resource| broker.token_for(&h.session, resource);
    let (a, b, c, d) = tokio::join!(
        ask(Resource::KeyVault),
        ask(Resource::Management),
        ask(Resource::LogAnalytics),
        ask(Resource::Graph),
    );
    for r in [a, b, c, d] {
        assert!(r.is_err());
    }
    assert_eq!(h.idp.state.requests_of("refresh_token").len(), 1);
    assert!(started.elapsed() < Duration::from_millis(600));
    // One made afterwards tries again.
    *h.idp.state.grant_error.lock().unwrap() = None;
    *h.idp.state.token_delay.lock().unwrap() = Duration::ZERO;
    ask(Resource::Management).await.unwrap();
    assert_eq!(h.idp.state.requests_of("refresh_token").len(), 2);
}

/// A policy on Key Vault itself, such as a compliant device, is only met or
/// not at the exchange. The page sends the admin to the policy, as the
/// sign-in page does, not to the app registration.
#[tokio::test]
async fn a_policy_that_blocks_azure_is_said_to_be_one() {
    let w = support::world().await;
    *w.idp.state.grant_error.lock().unwrap() = Some(("invalid_grant", 53000));
    let (status, html) = w.page("/v/kv-test/secrets").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{html}");
    assert!(html.contains("sign-in rules weren&#39;t met"), "{html}");
    assert!(html.contains("which Conditional Access policy applies"));
    assert!(html.contains("invalid_grant (AADSTS53000)"), "{html}");
    assert!(!html.contains("app registration"), "{html}");
}
