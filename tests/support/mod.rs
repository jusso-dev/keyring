//! Shared test helpers: a config and a mock Entra ID.

#![allow(dead_code)]

pub(crate) mod acs;
pub(crate) mod browser;
pub(crate) mod certs;
pub(crate) mod eventgrid;
pub(crate) mod fault;
pub(crate) mod ingestion;
pub(crate) mod keys;
pub(crate) mod keyvault;
pub(crate) mod share;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::extract::{Form, Query, State};
use axum::http::StatusCode;
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use keyring::config::Config;
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair, RsaPublicKeyComponents};
use serde_json::json;

/// JSON response without needing axum's `json` feature in the app.
pub(crate) fn json_response(status: StatusCode, v: serde_json::Value) -> Response {
    (status, [(CONTENT_TYPE, "application/json")], v.to_string()).into_response()
}

pub(crate) const TENANT: &str = "00000000-0000-0000-0000-000000000000";
pub(crate) const CLIENT_ID: &str = "11111111-1111-1111-1111-111111111111";
pub(crate) const CLIENT_SECRET: &str = "test-client-secret";

/// The managed identity's client ID, and what its mock token service hands out.
pub(crate) const IDENTITY_CLIENT_ID: &str = "33333333-3333-3333-3333-333333333333";
pub(crate) const IDENTITY_HEADER: &str = "mock-identity-header";
pub(crate) const MI_ASSERTION: &str = "mi-assertion";
/// What the mock token service hands out for `https://monitor.azure.com`.
/// The mock ingestion endpoint accepts nothing else.
pub(crate) const MI_MONITOR_TOKEN: &str = "mi-monitor-token";
pub(crate) const MONITOR_RESOURCE: &str = "https://monitor.azure.com";
/// What the mock token service hands out for
/// `https://communication.azure.com`. The mock ACS accepts nothing else.
pub(crate) const MI_ACS_TOKEN: &str = "mi-acs-token";
pub(crate) const ACS_RESOURCE: &str = "https://communication.azure.com";
pub(crate) const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// Where a service is that a test has no mock for: nothing listens there, so
/// it can't be reached. Without it Keyring's own defaults are Microsoft's
/// addresses, and a test would call them.
pub(crate) const NOWHERE: &str = "http://127.0.0.1:9";

/// The settings that keep a test on this machine, for a lookup to end with.
pub(crate) fn nowhere(name: &str) -> Option<String> {
    [
        "KEYRING_TEST_MANAGEMENT_URL",
        "KEYRING_TEST_LOGANALYTICS_URL",
        "KEYRING_TEST_GRAPH_URL",
    ]
    .contains(&name)
    .then(|| NOWHERE.to_owned())
}

/// No test may call a service that isn't on this machine.
pub(crate) fn assert_local(config: &Config) {
    for url in [
        &config.authority_host,
        &config.management_url,
        &config.loganalytics_url,
        &config.graph_url,
    ] {
        assert!(
            url.starts_with("http://127.0.0.1:"),
            "this test would call {url}: end its settings with support::nowhere"
        );
    }
}

pub(crate) fn config_with(authority: &str, base_url: &str) -> Config {
    let authority = authority.to_owned();
    let base_url = base_url.to_owned();
    Config::from_lookup(move |k| {
        Some(match k {
            "ENTRA_TENANT_ID" => TENANT.to_owned(),
            "ENTRA_CLIENT_ID" => CLIENT_ID.to_owned(),
            "ENTRA_CLIENT_SECRET" => CLIENT_SECRET.to_owned(),
            "ENTRA_AUTHORITY_HOST" => authority.clone(),
            "APP_BASE_URL" => base_url.clone(),
            "SESSION_SECRET" => "0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
            _ => return nowhere(k),
        })
    })
    .expect("test config")
}

pub(crate) fn config() -> Config {
    config_with("http://127.0.0.1:9", "http://localhost:3000")
}

/// Like [`config_with`], but Keyring proves itself with the managed
/// identity whose token service is at `identity_endpoint`.
pub(crate) fn config_with_identity(
    authority: &str,
    base_url: &str,
    identity_endpoint: &str,
) -> Config {
    let authority = authority.to_owned();
    let base_url = base_url.to_owned();
    let identity_endpoint = identity_endpoint.to_owned();
    Config::from_lookup(move |k| {
        Some(match k {
            "ENTRA_TENANT_ID" => TENANT.to_owned(),
            "ENTRA_CLIENT_ID" => CLIENT_ID.to_owned(),
            "KEYRING_FEDERATED_IDENTITY_CLIENT_ID" => IDENTITY_CLIENT_ID.to_owned(),
            "IDENTITY_ENDPOINT" => identity_endpoint.clone(),
            "IDENTITY_HEADER" => IDENTITY_HEADER.to_owned(),
            "ENTRA_AUTHORITY_HOST" => authority.clone(),
            "APP_BASE_URL" => base_url.clone(),
            "SESSION_SECRET" => "0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
            _ => return nowhere(k),
        })
    })
    .expect("test config")
}

/// A mock of the managed identity's local token service, as App Service and
/// Container Apps provide it.
pub(crate) struct MockIdentity {
    pub addr: SocketAddr,
    pub state: Arc<IdentityState>,
}

pub(crate) struct IdentityState {
    /// Requests that passed the header and query checks.
    pub calls: Mutex<usize>,
    /// Delay before answering, so tests can overlap requests.
    pub delay: Mutex<Duration>,
    /// Lifetime in seconds of the token handed out.
    pub expires_in: Mutex<u64>,
    /// Statuses to answer first, in order, in place of a token.
    pub refusals: Mutex<Vec<u16>>,
    /// The `resource` of each request that passed the checks, in order.
    pub resources: Mutex<Vec<String>>,
}

impl MockIdentity {
    pub(crate) fn endpoint(&self) -> String {
        format!("http://{}/msi/token", self.addr)
    }
}

pub(crate) async fn start_identity() -> MockIdentity {
    let state = Arc::new(IdentityState {
        calls: Mutex::new(0),
        delay: Mutex::new(Duration::ZERO),
        expires_in: Mutex::new(3600),
        refusals: Mutex::new(Vec::new()),
        resources: Mutex::new(Vec::new()),
    });
    let app = Router::new()
        .route("/msi/token", get(identity_token))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    MockIdentity { addr, state }
}

async fn identity_token(
    State(s): State<Arc<IdentityState>>,
    headers: axum::http::HeaderMap,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    let header_ok = headers
        .get("x-identity-header")
        .and_then(|v| v.to_str().ok())
        == Some(IDENTITY_HEADER);
    if !header_ok {
        return json_response(StatusCode::UNAUTHORIZED, json!({}));
    }
    // Only the three resources Keyring's identity is ever used for.
    let resource = q.get("resource").cloned().unwrap_or_default();
    let token = match resource.as_str() {
        "api://AzureADTokenExchange" => MI_ASSERTION,
        MONITOR_RESOURCE => MI_MONITOR_TOKEN,
        ACS_RESOURCE => MI_ACS_TOKEN,
        _ => return json_response(StatusCode::BAD_REQUEST, json!({})),
    };
    let query_ok = q.get("api-version").map(String::as_str) == Some("2019-08-01")
        && q.get("client_id").map(String::as_str) == Some(IDENTITY_CLIENT_ID);
    if !query_ok {
        return json_response(StatusCode::BAD_REQUEST, json!({}));
    }
    *s.calls.lock().unwrap() += 1;
    s.resources.lock().unwrap().push(resource.clone());
    let refusal = {
        let mut all = s.refusals.lock().unwrap();
        (!all.is_empty()).then(|| all.remove(0))
    };
    if let Some(code) = refusal {
        // A 200 here is an answer with no time Keyring can read.
        return json_response(
            StatusCode::from_u16(code).unwrap(),
            json!({"access_token": token, "expires_on": "soon"}),
        );
    }
    let delay = *s.delay.lock().unwrap();
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    let expires_on = (SystemTime::now() + Duration::from_secs(*s.expires_in.lock().unwrap()))
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    json_response(
        StatusCode::OK,
        json!({
            "access_token": token,
            "expires_on": expires_on.to_string(),
            "resource": resource,
            "token_type": "Bearer",
            "client_id": IDENTITY_CLIENT_ID,
        }),
    )
}

/// What the mock should do on the next token request.
#[derive(Clone, Debug)]
pub(crate) enum TokenBehaviour {
    /// Return a valid ID token carrying this nonce.
    Ok,
    /// Return an ID token with the wrong nonce.
    WrongNonce,
    /// Return an ID token signed by a key that isn't in the JWKS.
    WrongKey,
    /// Return an ID token for another app.
    WrongAudience,
    /// Return an OAuth error.
    Error(&'static str),
    /// Return an OAuth error with an `AADSTS` number in its description,
    /// as Entra does.
    ErrorWithCode(&'static str, u64),
}

pub(crate) struct MockIdp {
    pub addr: SocketAddr,
    pub state: Arc<IdpState>,
}

type TokenPause = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

pub(crate) struct IdpState {
    issuer: String,
    pub key: TestKey,
    pub other_key: TestKey,
    pub behaviour: Mutex<TokenBehaviour>,
    /// Nonce the next ID token should carry (taken from the authorise URL by the test).
    pub nonce: Mutex<Option<String>>,
    /// `code_challenge` from the authorise URL, for the code's verifier to
    /// match. A test that doesn't set it has only the verifier's form checked.
    pub challenge: Mutex<Option<String>>,
    /// Form fields of the last token request.
    pub last_token_form: Mutex<Option<Vec<(String, String)>>>,
    /// Every token request's form, in order.
    pub token_requests: Mutex<Vec<Vec<(String, String)>>>,
    /// If set, on-behalf-of and refresh requests fail with this OAuth error
    /// and Entra error code.
    pub grant_error: Mutex<Option<(&'static str, u64)>>,
    /// Only for a token whose scope has this in it. Empty: for any.
    pub grant_error_for: Mutex<&'static str>,
    /// Lifetime in seconds of tokens handed out by OBO and refresh.
    pub grant_expires_in: Mutex<u64>,
    /// Discovery document requests served.
    pub discovery_hits: Mutex<usize>,
    /// Make discovery answer 503.
    pub discovery_down: Mutex<bool>,
    /// Broken answers, by path.
    pub fault: Mutex<Option<fault::Fault>>,
    /// One field of an otherwise good answer changed, or left out with
    /// `null`: in `discovery`, the `token` response, or the ID token's
    /// `claims`.
    pub twist: Mutex<Option<(&'static str, &'static str, serde_json::Value)>>,
    /// Entra rolled its signing keys: publish and sign with the second key.
    pub rolled_over: Mutex<bool>,
    /// Delay before answering token requests, so tests can overlap them.
    pub token_delay: Mutex<Duration>,
    /// Pause one token exchange until the test finishes a concurrent request.
    pub token_pause: Mutex<Option<TokenPause>>,
    /// Sign the next person in as this object ID and user name, instead of
    /// [`USER_OID`] and alex@example.com.
    pub user: Mutex<Option<(&'static str, &'static str)>>,
    /// `acrs` in the next ID tokens: authentication contexts met. `None`
    /// leaves the claim out, as Entra does when none was asked for.
    pub acrs: Mutex<Option<Vec<String>>>,
    /// `auth_time` in the next ID tokens, Unix seconds. `None` leaves it out.
    pub auth_time: Mutex<Option<i64>>,
}

impl IdpState {
    /// Its address, without a path.
    fn base(&self) -> String {
        let tenant = format!("/{TENANT}/v2.0");
        self.issuer.trim_end_matches(&tenant).to_owned()
    }

    fn twisted(&self, part: &str, mut answer: serde_json::Value) -> serde_json::Value {
        if let Some((at, field, value)) = self.twist.lock().unwrap().clone()
            && at == part
        {
            let answer = answer.as_object_mut().unwrap();
            if value.is_null() {
                answer.remove(field);
            } else {
                answer.insert(field.to_owned(), value);
            }
        }
        answer
    }

    /// Token requests with this `grant_type`.
    pub(crate) fn requests_of(&self, grant_type: &str) -> Vec<Vec<(String, String)>> {
        self.token_requests
            .lock()
            .unwrap()
            .iter()
            .filter(|f| field(f, "grant_type") == Some(grant_type))
            .cloned()
            .collect()
    }
}

pub(crate) fn field<'a>(form: &'a [(String, String)], key: &str) -> Option<&'a str> {
    form.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

pub(crate) const OBO_GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// The object ID the mock puts in every ID token, as Entra does with `oid`.
pub(crate) const USER_OID: &str = "aaaaaaaa-0000-0000-0000-000000000001";

impl MockIdp {
    pub(crate) fn authority(&self) -> String {
        self.state.base()
    }
}

/// A throwaway RSA key the mock Entra signs with: one of the two fixed
/// PKCS#8 keys in tests/fixtures, with its `kid`.
pub(crate) struct TestKey {
    pair: RsaKeyPair,
    pub kid: &'static str,
}

impl TestKey {
    fn load(der: &[u8], kid: &'static str) -> Self {
        Self {
            pair: RsaKeyPair::from_pkcs8(der).expect("test key fixture"),
            kid,
        }
    }

    /// RSASSA-PKCS1-v1_5 SHA-256 (RS256) signature of `input`.
    pub(crate) fn sign(&self, input: &[u8]) -> Vec<u8> {
        let mut sig = vec![0; self.pair.public().modulus_len()];
        self.pair
            .sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), input, &mut sig)
            .expect("rs256 signature");
        sig
    }

    /// The public key as Entra publishes it in its key set.
    pub(crate) fn jwk(&self) -> serde_json::Value {
        let c = RsaPublicKeyComponents::<Vec<u8>>::from(self.pair.public());
        json!({
            "kty": "RSA",
            "use": "sig",
            "kid": self.kid,
            "n": URL_SAFE_NO_PAD.encode(&c.n),
            "e": URL_SAFE_NO_PAD.encode(&c.e),
        })
    }

    /// A compact JWS of `claims` with `header`, signed RS256 whatever the
    /// header says.
    pub(crate) fn jws(&self, header: &serde_json::Value, claims: &serde_json::Value) -> String {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let sig = self.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }
}

fn keys() -> (TestKey, TestKey) {
    (
        TestKey::load(include_bytes!("../fixtures/test-idp-k1.pk8"), "k1"),
        TestKey::load(include_bytes!("../fixtures/test-idp-k2.pk8"), "k2"),
    )
}

pub(crate) fn test_jwks() -> (serde_json::Value, serde_json::Value) {
    let (k1, k2) = keys();
    (k1.jwk(), k2.jwk())
}

pub(crate) async fn start_idp() -> MockIdp {
    start_idp_as("127.0.0.1").await
}

/// Named `localhost` it is another site than an app at 127.0.0.1, as Entra
/// is, so a browser holds the app's cookies to their rules.
pub(crate) async fn start_idp_as(host: &str) -> MockIdp {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (key, other_key) = keys();
    let state = Arc::new(IdpState {
        issuer: format!("http://{host}:{}/{TENANT}/v2.0", addr.port()),
        key,
        other_key,
        behaviour: Mutex::new(TokenBehaviour::Ok),
        nonce: Mutex::new(None),
        challenge: Mutex::new(None),
        last_token_form: Mutex::new(None),
        token_requests: Mutex::new(Vec::new()),
        grant_error: Mutex::new(None),
        grant_error_for: Mutex::new(""),
        grant_expires_in: Mutex::new(3600),
        discovery_hits: Mutex::new(0),
        discovery_down: Mutex::new(false),
        fault: Mutex::new(None),
        twist: Mutex::new(None),
        rolled_over: Mutex::new(false),
        token_delay: Mutex::new(Duration::ZERO),
        token_pause: Mutex::new(None),
        user: Mutex::new(None),
        acrs: Mutex::new(None),
        auth_time: Mutex::new(None),
    });
    let app = Router::new()
        .route(
            &format!("/{TENANT}/v2.0/.well-known/openid-configuration"),
            get(discovery),
        )
        .route("/keys", get(jwks))
        .route("/token", post(token))
        .route("/authorize", get(sign_in_page).post(signed_in))
        .route("/logout", get(signed_out))
        .route(&format!("/{TENANT}/oauth2/v2.0/token"), post(token))
        .with_state(state.clone())
        .layer(axum::middleware::from_fn({
            let s = state.clone();
            move |req, next| {
                let s = s.clone();
                async move { fault::answer(&s.fault, req, next).await }
            }
        }));
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    MockIdp { addr, state }
}

async fn discovery(State(s): State<Arc<IdpState>>) -> Response {
    *s.discovery_hits.lock().unwrap() += 1;
    if *s.discovery_down.lock().unwrap() {
        return json_response(StatusCode::SERVICE_UNAVAILABLE, json!({}));
    }
    let base = s.base();
    let document = json!({
        "issuer": s.issuer,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "jwks_uri": format!("{base}/keys"),
        "end_session_endpoint": format!("{base}/logout"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["pairwise"],
        "id_token_signing_alg_values_supported": ["RS256"],
    });
    json_response(StatusCode::OK, s.twisted("discovery", document))
}

/// For a browser: who it would be, and a button. Entra's own page posts to
/// itself too, and then sends the browser back with the code.
async fn sign_in_page(Query(asked): Query<Vec<(String, String)>>) -> Response {
    let mut kept = String::new();
    for (name, value) in asked {
        let value = value.replace('&', "&amp;").replace('"', "&quot;");
        kept += &format!("<input type=\"hidden\" name=\"{name}\" value=\"{value}\">");
    }
    axum::response::Html(format!(
        "<!doctype html><title>A stand-in for Entra ID</title><h1>Pick an account</h1>\
         <form method=\"post\">{kept}<button>alex@example.com</button></form>"
    ))
    .into_response()
}

async fn signed_in(
    State(s): State<Arc<IdpState>>,
    Form(asked): Form<Vec<(String, String)>>,
) -> Response {
    let of = |name| field(&asked, name).unwrap_or_default().to_owned();
    *s.nonce.lock().unwrap() = Some(of("nonce"));
    *s.challenge.lock().unwrap() = Some(of("code_challenge"));
    *s.auth_time.lock().unwrap() = Some(now_unix());
    let claims: serde_json::Value = serde_json::from_str(&of("claims")).unwrap_or_default();
    let context = claims["id_token"]["acrs"]["value"].as_str();
    *s.acrs.lock().unwrap() = context.map(|c| vec![c.to_owned()]);
    let back = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("code", "abc")
        .append_pair("state", &of("state"))
        .finish();
    Redirect::to(&format!("{}?{back}", of("redirect_uri"))).into_response()
}

async fn signed_out(Query(asked): Query<Vec<(String, String)>>) -> Response {
    let back = field(&asked, "post_logout_redirect_uri").unwrap_or("/");
    Redirect::to(back).into_response()
}

async fn jwks(State(s): State<Arc<IdpState>>) -> Response {
    let key = if *s.rolled_over.lock().unwrap() {
        &s.other_key
    } else {
        &s.key
    };
    json_response(StatusCode::OK, json!({ "keys": [key.jwk()] }))
}

pub(crate) fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs() as i64
}

pub(crate) fn rfc3339_utc(ts: i64) -> String {
    let date = keyring::dates::iso_date(ts);
    let secs = ts.rem_euclid(86_400);
    format!(
        "{date}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

pub(crate) fn iso_date_in_days(days: i64) -> String {
    keyring::dates::iso_date(now_unix() + days * 86_400)
}

/// A date as the pages show it.
pub(crate) fn date_in_days(days: i64) -> String {
    let day = keyring::dates::parse_iso_date(&iso_date_in_days(days));
    keyring::dates::format_date(day.unwrap())
}

pub(crate) fn dmy_in_days(days: i64) -> String {
    let iso = iso_date_in_days(days);
    let mut parts = iso.split('-');
    let (y, m, d) = (
        parts.next().unwrap(),
        parts.next().unwrap(),
        parts.next().unwrap(),
    );
    format!("{d}-{m}-{y}")
}

async fn token(
    State(s): State<Arc<IdpState>>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    *s.last_token_form.lock().unwrap() = Some(form.clone());
    s.token_requests.lock().unwrap().push(form.clone());
    let pause = s.token_pause.lock().unwrap().take();
    if let Some((started, resume)) = pause {
        started.send(()).unwrap();
        resume.await.unwrap();
    }
    let delay = *s.token_delay.lock().unwrap();
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    let grant = field(&form, "grant_type").unwrap_or_default().to_owned();
    if !client_authenticated(&form) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "invalid_client" }),
        );
    }
    if grant == OBO_GRANT || grant == "refresh_token" {
        return other_grant(&s, &form, &grant);
    }
    // RFC 7636: 43 to 128 unreserved characters, whose SHA-256 is the challenge.
    let verifier = field(&form, "code_verifier").unwrap_or_default();
    let unreserved = |b: u8| b.is_ascii_alphanumeric() || b"-._~".contains(&b);
    let well_formed = (43..=128).contains(&verifier.len()) && verifier.bytes().all(unreserved);
    let meets = |challenge: &String| {
        use base64::Engine;
        let hash = ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes());
        *challenge == base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hash)
    };
    if !well_formed || !s.challenge.lock().unwrap().as_ref().is_none_or(meets) {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_grant", "error_codes": [501481], "error_description": "test" }),
        );
    }
    let behaviour = s.behaviour.lock().unwrap().clone();
    if let TokenBehaviour::Error(code) = behaviour {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "error": code, "error_description": "test" }),
        );
    }
    if let TokenBehaviour::ErrorWithCode(code, n) = behaviour {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "error": code, "error_codes": [n], "error_description": format!("AADSTS{n}: test") }),
        );
    }
    let nonce = match behaviour {
        TokenBehaviour::WrongNonce => "not-the-nonce".to_owned(),
        _ => s.nonce.lock().unwrap().clone().unwrap_or_default(),
    };
    let audience = match behaviour {
        TokenBehaviour::WrongAudience => "22222222-2222-2222-2222-222222222222",
        _ => CLIENT_ID,
    };
    let (oid, upn) = s
        .user
        .lock()
        .unwrap()
        .unwrap_or((USER_OID, "alex@example.com"));
    let iat = now_unix();
    let exp = iat + 3600;
    let mut claims_json = json!({
        "iss": s.issuer,
        "aud": [audience],
        "exp": exp,
        "iat": iat,
        "sub": "user-subject",
        "name": "Alex Example",
        "preferred_username": upn,
        "nonce": nonce,
        "oid": oid,
        "tid": TENANT,
    });
    if let Some(acrs) = s.acrs.lock().unwrap().clone() {
        claims_json["acrs"] = json!(acrs);
    }
    if let Some(auth_time) = *s.auth_time.lock().unwrap() {
        claims_json["auth_time"] = json!(auth_time);
    }
    let rolled = *s.rolled_over.lock().unwrap();
    let key = match behaviour {
        TokenBehaviour::WrongKey if rolled => &s.key,
        TokenBehaviour::WrongKey => &s.other_key,
        _ if rolled => &s.other_key,
        _ => &s.key,
    };
    let id_token = key.jws(
        &json!({"alg": "RS256", "typ": "JWT", "kid": key.kid}),
        &s.twisted("claims", claims_json),
    );
    let tokens = json!({
        "access_token": "user-access-token-for-keyring-api",
        "token_type": "Bearer",
        "expires_in": 3600,
        "refresh_token": "user-refresh-token",
        "id_token": id_token,
    });
    json_response(StatusCode::OK, s.twisted("token", tokens))
}

/// How the app proves who it is: the client secret, or the managed
/// identity's assertion with its type. A request that carries both, or a
/// half of the assertion, is refused, as Entra does.
fn client_authenticated(form: &[(String, String)]) -> bool {
    let secret = field(form, "client_secret");
    let assertion = field(form, "client_assertion");
    let assertion_type = field(form, "client_assertion_type");
    match (secret, assertion) {
        (Some(s), None) => s == CLIENT_SECRET && assertion_type.is_none(),
        (None, Some(a)) => a == MI_ASSERTION && assertion_type == Some(ASSERTION_TYPE),
        _ => false,
    }
}

/// On-behalf-of and refresh grants. Tokens encode what they were issued for,
/// so tests can see which token reached the mock Azure API.
fn other_grant(s: &IdpState, form: &[(String, String)], grant: &str) -> Response {
    let asks_for = field(form, "scope").unwrap_or_default();
    if let Some((error, code)) = *s.grant_error.lock().unwrap()
        && asks_for.contains(*s.grant_error_for.lock().unwrap())
    {
        let mut body =
            json!({ "error": error, "error_codes": [code], "error_description": "test" });
        if error == "interaction_required" {
            body["claims"] =
                json!(r#"{"access_token":{"capolids":{"essential":true,"values":["policy-1"]}}}"#);
        }
        return json_response(StatusCode::BAD_REQUEST, body);
    }
    let expires_in = *s.grant_expires_in.lock().unwrap();
    let n = s.token_requests.lock().unwrap().len();
    if grant == OBO_GRANT {
        let scope = field(form, "scope").unwrap_or_default();
        let assertion = field(form, "assertion").unwrap_or_default();
        json_response(
            StatusCode::OK,
            json!({
                "access_token": format!("obo:{scope}:for:{assertion}:{n}"),
                "token_type": "Bearer",
                "expires_in": expires_in,
            }),
        )
    } else {
        json_response(
            StatusCode::OK,
            json!({
                "access_token": format!("refreshed-user-token-{n}"),
                "refresh_token": format!("rotated-refresh-{n}"),
                "token_type": "Bearer",
                "expires_in": expires_in,
            }),
        )
    }
}

/// An app plus a cookie for a session that's already signed in.
pub(crate) fn signed_in_app(config: Config) -> (keyring::AppState, axum::Router, String) {
    signed_in_app_with(config, None)
}

fn signed_in_app_with(
    config: Config,
    limits: Option<keyring::azure::fanout::Limits>,
) -> (keyring::AppState, axum::Router, String) {
    use keyring::auth::session::{User, UserTokens};
    use keyring::secret::Secret;
    assert_local(&config);
    let mut state = keyring::AppState::new(config);
    if let Some(limits) = limits {
        state.fanout = limits;
    }
    let id = state.sessions.create(
        User {
            name: "Alex Example".into(),
            username: Some("alex@example.com".into()),
            subject: keyring::auth::session::UserId {
                sub: "sub".into(),
                oid: Some(USER_OID.into()),
                tid: Some(TENANT.into()),
            },
        },
        UserTokens {
            access_token: Secret::new("user-api-token"),
            expires_at: SystemTime::now() + Duration::from_secs(3600),
            refresh_token: None,
        },
    );
    let app = keyring::app(state.clone());
    (state, app, format!("keyring_session={id}"))
}

/// A mock Azure Resource Manager that answers Resource Graph queries.
pub(crate) struct MockArm {
    pub addr: SocketAddr,
    pub state: Arc<ArmState>,
}

pub(crate) struct ArmState {
    /// Vault rows returned, split into pages of `page_size`.
    pub vaults: Mutex<Vec<serde_json::Value>>,
    pub subscriptions: Mutex<Vec<serde_json::Value>>,
    /// Replace continuation pages, after the ordinary first page.
    pub vault_page: Mutex<Option<serde_json::Value>>,
    pub page_size: Mutex<usize>,
    /// Wait this long before answering a Resource Graph query.
    pub graph_delay: Mutex<Duration>,
    /// If set, every query fails with this status and Azure error code.
    /// Broken answers, for the fault sweep.
    pub fault: Mutex<Option<fault::Fault>>,
    pub fail: Mutex<Option<(u16, &'static str)>>,
    /// Request bodies received, in order.
    pub requests: Mutex<Vec<serde_json::Value>>,
    /// Bearer tokens received.
    pub bearers: Mutex<Vec<String>>,
    /// Diagnostic settings returned for any vault. `None` means 403.
    pub diagnostics: Mutex<Option<serde_json::Value>>,
    /// The path of each diagnostic settings request, which names the vault.
    pub diagnostics_paths: Mutex<Vec<String>>,
    /// Diagnostic settings for one vault by name, in place of
    /// `diagnostics`. `None` means 403 for that vault.
    pub diagnostics_by_vault: Mutex<std::collections::HashMap<String, Option<serde_json::Value>>>,
    /// Log Analytics rows returned: (time, who, operation, item, result, ip).
    pub audit_partial: Mutex<bool>,
    pub audit_rows: Mutex<Vec<[String; 6]>>,
    /// Rows as they sit in the table (`AZKVAuditLogs` or
    /// `AzureDiagnostics`, by the query), such as the fixtures in
    /// `tests/fixtures/audit/`. Answered after `audit_rows`, with the
    /// columns the audit view's query projects. See [`project_raw`].
    pub audit_raw: Mutex<Vec<serde_json::Value>>,
    /// Make Log Analytics answer 403.
    pub audit_forbidden: Mutex<bool>,
    /// A log's table (or every one, with an empty name) is on a plan that this
    /// API doesn't query.
    pub audit_other_plan: Mutex<Option<&'static str>>,
    /// Status to answer for one workspace, keyed by the end of its
    /// resource ID (for example `/workspaces/logs-b`). 400 answers the way
    /// Log Analytics does when the queried table doesn't exist yet.
    pub audit_fail_workspace: Mutex<Vec<(String, u16)>>,
    /// Answer "used by" queries with Log Analytics' `PartialError`.
    pub used_by_partial: Mutex<bool>,
    /// With `used_by_partial`, also leave out the vault's count row, as a
    /// cut-short answer can.
    pub used_by_no_summary: Mutex<bool>,
    /// KQL queries received.
    pub audit_queries: Mutex<Vec<String>>,
    /// The path of each Log Analytics query, which names the workspace.
    pub audit_paths: Mutex<Vec<String>>,
    /// Diagnostic settings for one vault, keyed by its name. Takes the
    /// place of `diagnostics` for that vault. `None` means 403.
    pub diagnostics_for: Mutex<Vec<(String, Option<serde_json::Value>)>>,
    /// Raw audit events in each workspace, keyed by the end of its
    /// resource ID (`/workspaces/logs`), for the reports across vaults.
    /// See [`answer_report`].
    pub workspace_events: Mutex<Vec<(String, Vec<RawEvent>)>>,
    /// Workspaces that answer only after this long, keyed like
    /// `workspace_events`.
    pub workspace_delay: Mutex<Vec<(String, Duration)>>,
    /// Queries of this table fail with this status, 400 being that it
    /// doesn't exist.
    pub audit_fail_table: Mutex<Option<(&'static str, u16)>>,
    pub audit_bearers: Mutex<Vec<String>>,
    /// Rows of `KeyringAudit_CL` the Log Analytics mock answers with, as
    /// column name and value pairs.
    pub keyring_rows: Mutex<Vec<Vec<(&'static str, serde_json::Value)>>>,
    /// Answer `KeyringAudit_CL` queries with a `PartialError` beside the rows.
    pub keyring_partial: Mutex<bool>,
    /// Access (role assignments, eligibility, role definitions and the
    /// vault resource). See [`AuthzMock`].
    pub authz: Mutex<AuthzMock>,
    /// Shares (#286): assignments and schedule requests at a secret's
    /// scope. See [`share::ShareArm`].
    pub share: Mutex<share::ShareArm>,
    /// Defender for Key Vault plan rows (`subscriptionId`, `pricingTier`)
    /// for the `securityresources` pricings query.
    pub defender_plans: Mutex<Vec<serde_json::Value>>,
    /// Defender alert rows, as the alerts query projects them.
    pub defender_alerts: Mutex<Vec<serde_json::Value>>,
    /// Answer the `securityresources` queries with 403, as Resource
    /// Graph does without Security Reader.
    pub defender_forbidden: Mutex<bool>,
}

/// What the mock ARM answers for the Access reads. Like ARM, the
/// assignment lists come back whatever their scope (at, above and below
/// the one asked for), so Keyring has to keep the ones that reach it.
#[derive(Default)]
pub(crate) struct AuthzMock {
    /// Active role assignments: (scope, role GUID, principal ID, type).
    pub assignments: Vec<(String, String, String, String)>,
    /// Who has a condition on every role they are given, by principal ID.
    pub conditional: Vec<String>,
    /// PIM eligible assignments, the same shape.
    pub eligible: Vec<(String, String, String, String)>,
    /// When every one of those starts and ends, as ARM writes it.
    pub eligible_times: (Option<String>, Option<String>),
    /// Role definitions by GUID: (role name, data actions).
    pub roles: std::collections::HashMap<String, (String, Vec<String>)>,
    /// Control-plane actions of a role in `roles`, by GUID. None if unset.
    pub role_actions: std::collections::HashMap<String, Vec<String>>,
    /// Access policies by vault name, for `GET {vault ID}`. A vault's RBAC
    /// flag comes from its Resource Graph row.
    pub policies: std::collections::HashMap<String, serde_json::Value>,
    /// Answer 403 to role assignments.
    pub assignments_forbidden: bool,
    /// The same, only at a scope with this in it.
    pub assignments_forbidden_at: Option<&'static str>,
    /// Error code and status for the eligibility endpoints.
    pub eligible_code: Option<&'static str>,
    pub eligible_status: Option<u16>,
    /// Only the list of what is given below the vault fails.
    pub eligible_below_status: Option<u16>,
    /// Answer this status to every role definition read.
    pub definitions_status: Option<u16>,
    /// Answer 403 to the vault resource.
    pub vault_forbidden: bool,
    /// The signed-in person's own permissions, for
    /// `{scope}/providers/Microsoft.Authorization/permissions` at any
    /// scope: one (dataActions, notDataActions) pair per role. `None`
    /// answers 403, so tests that don't set it see every button enabled.
    pub permissions: Option<Vec<RolePerms>>,
    /// Permissions at one scope (compared without regard to case), in
    /// place of `permissions` there.
    pub permissions_at: Vec<(String, Vec<RolePerms>)>,
    /// The person may give roles, too.
    pub may_assign: bool,
    /// Answer this status to every `permissions` read.
    pub permissions_status: Option<u16>,
    /// Answer `permissions` with a body Keyring can't read.
    pub permissions_garbled: bool,
    /// Wait this long before answering a `permissions` read.
    pub permissions_delay: Duration,
    /// Wait this long before answering a `roleAssignments` read.
    pub assignments_delay: Duration,
    /// Wait this long before answering a `roleEligibilityScheduleInstances` read.
    pub eligible_delay: Duration,
    /// Wait this long before answering any Access read.
    pub delay: Duration,
    /// Path of every Access read, in order.
    pub paths: Vec<String>,
    /// Bearer token of every Access read.
    pub bearers: Vec<String>,
    /// PIM for the signed-in person. See [`PimMock`].
    pub pim: PimMock,
}

/// What mock ARM answers for PIM, for the signed-in person (`asTarget()`).
/// Every list answers 400 `InvalidResourceType`-style errors when
/// `status` is set, as a tenant without PIM might.
#[derive(Default)]
pub(crate) struct PimMock {
    /// Eligible: (scope, role GUID, schedule ID).
    pub eligible: Vec<(String, String, String)>,
    /// Active: (scope, role GUID, `Activated` or `Assigned`, end time).
    pub active: Vec<(String, String, String, Option<String>)>,
    /// Requests waiting: (scope, role GUID, status).
    pub pending: Vec<(String, String, String)>,
    /// Policy rules by role GUID: `effectiveRules`.
    pub policies: std::collections::HashMap<String, serde_json::Value>,
    /// `startDateTime` of each active one, by position. Left out when
    /// there is no entry.
    pub active_starts: Vec<Option<String>>,
    /// `startDateTime` of every eligibility. Left out when `None`.
    pub eligible_start: Option<String>,
    /// Answer this status to the eligibility list.
    pub eligible_status: Option<u16>,
    /// Who each active one was given to, when not the person themselves.
    pub active_for: Option<String>,
    /// Answer the list of active assignments with this status and code.
    pub active_fails: Option<(u16, &'static str)>,
    /// Answer this status to the request list (`asRequestor()`).
    pub pending_status: Option<u16>,
    /// Answer the request list (`asRequestor()`) with this status and code.
    pub pending_fails: Option<(u16, &'static str)>,
    /// Return this as every eligibility's `roleDefinitionId`, in place of
    /// a well-formed one.
    pub eligible_role_id: Option<String>,
    /// Answer this status to the policy list.
    pub policy_status: Option<u16>,
    /// Wait this long before answering the eligibility list.
    pub eligible_delay: Duration,
    /// The same for the list of active assignments.
    pub active_delay: Duration,
    /// The same for PIM's settings for a role.
    pub policies_delay: Duration,
    /// What a PUT of a schedule request answers: a status, and a body.
    /// `None` answers 201 with `status` `Provisioned`.
    pub reply: Option<(u16, serde_json::Value)>,
    /// Every PUT body received, with its path.
    pub requests: Vec<(String, serde_json::Value)>,
    /// Paths of every PIM read.
    pub reads: Vec<String>,
    /// A PIM that keeps what it is asked. In place of `active`, `pending`
    /// and `reply` when set.
    pub live: Option<LivePim>,
}

/// What a PIM that keeps state has: roles on, coming or over, and every
/// request made.
#[derive(Clone, Default)]
pub(crate) struct LivePim {
    pub on: Vec<LiveRole>,
    pub requests: Vec<LiveRequest>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct LiveRole {
    pub scope: String,
    pub role: String,
    /// Turned on by the person, not given by an admin.
    pub activated: bool,
    /// Unix seconds.
    pub from: i64,
    pub until: Option<i64>,
}

impl LiveRole {
    pub(crate) fn is_on(&self, now: i64) -> bool {
        self.from <= now && self.until.is_none_or(|t| t > now)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct LiveRequest {
    pub scope: String,
    pub role: String,
    pub kind: String,
    pub status: String,
    pub minutes: i64,
}

impl PimMock {
    /// What PIM does with a request, in the order it is written down in
    /// "Common errors returned by Azure Privileged Identity Management API":
    /// <https://learn.microsoft.com/rest/api/authorization/includes/privileged-role-common-errors>
    fn take_request(&mut self, path: &str, body: &serde_json::Value) -> Response {
        let refuse = |code: &str, message: String| {
            json_response(
                StatusCode::BAD_REQUEST,
                json!({"error": {"code": code, "message": message}}),
            )
        };
        let p = &body["properties"];
        let scope = path
            .split("/providers/Microsoft.Authorization/")
            .next()
            .unwrap();
        let role = p["roleDefinitionId"].as_str().unwrap();
        let role = role.rsplit('/').next().unwrap();
        assert_eq!(p["principalId"], USER_OID);
        let live = self.live.as_mut().unwrap();
        let now = now_unix();
        let is = |s: &str, r: &str| s.eq_ignore_ascii_case(scope) && r == role;
        let kind = p["requestType"].as_str().unwrap();
        let answer = |live: &mut LivePim, status: &str, minutes: i64| {
            live.requests.push(LiveRequest {
                scope: scope.into(),
                role: role.into(),
                kind: kind.into(),
                status: status.into(),
                minutes,
            });
            json_response(
                StatusCode::CREATED,
                json!({"properties": {"status": status, "requestType": kind}}),
            )
        };
        let on = live
            .on
            .iter()
            .enumerate()
            .filter(|(_, a)| is(&a.scope, &a.role) && a.is_on(now))
            .max_by_key(|(_, a)| a.activated)
            .map(|(at, _)| at);
        if kind == "SelfDeactivate" {
            return match on {
                Some(at) if live.on[at].activated => {
                    if now - live.on[at].from < 5 * 60 {
                        return refuse("ActiveDurationTooShort", "x".into());
                    }
                    live.on.remove(at);
                    answer(live, "Revoked", 0)
                }
                _ => refuse("RoleAssignmentDoesNotExist", "x".into()),
            };
        }
        assert_eq!(kind, "SelfActivate");
        let schedule = &p["linkedRoleEligibilityScheduleId"];
        let mut broken = Vec::new();
        if !self
            .eligible
            .iter()
            .any(|(s, g, id)| is(s, g) && schedule == id)
        {
            broken.push("EligibilityRule");
        }
        let rule = |id: &str| {
            let rules = self.policies.get(role).and_then(|r| r.as_array());
            rules
                .and_then(|r| r.iter().find(|r| r["id"] == id))
                .cloned()
                .unwrap_or_default()
        };
        let minutes = |v: &serde_json::Value| {
            let v = v.as_str().unwrap().strip_prefix("PT").unwrap();
            let (h, m) = v.split_once('H').unwrap_or(("0", v));
            let m = m.trim_end_matches('M');
            h.parse::<i64>().unwrap() * 60 + if m.is_empty() { 0 } else { m.parse().unwrap() }
        };
        let asked = minutes(&p["scheduleInfo"]["expiration"]["duration"]);
        if asked > minutes(&rule("Expiration_EndUser_Assignment")["maximumDuration"]) {
            broken.push("ExpirationRule");
        }
        let wants = rule("Enablement_EndUser_Assignment")["enabledRules"].to_string();
        if wants.contains("Justification") && p["justification"].as_str().is_none() {
            broken.push("JustificationRule");
        }
        if wants.contains("Ticketing") && p["ticketInfo"]["ticketNumber"].as_str().is_none() {
            broken.push("TicketingRule");
        }
        if !broken.is_empty() {
            return refuse(
                "RoleAssignmentRequestPolicyValidationFailed",
                format!("The following policy rules failed: {}", json!(broken)),
            );
        }
        if on.is_some() {
            return refuse(
                "RoleAssignmentExists",
                "The Role assignment already exists.".into(),
            );
        }
        if live
            .requests
            .iter()
            .any(|r| is(&r.scope, &r.role) && r.status == "PendingApproval")
        {
            return refuse("PendingRoleAssignmentRequest", "x".into());
        }
        let approval = rule("Approval_EndUser_Assignment");
        if approval["setting"]["isApprovalRequired"] == true {
            return answer(live, "PendingApproval", asked);
        }
        live.turn_on(scope, role, asked);
        answer(live, "Provisioned", asked)
    }
}

impl LivePim {
    pub(crate) fn turn_on(&mut self, scope: &str, role: &str, minutes: i64) {
        let from = now_unix();
        self.on.push(LiveRole {
            scope: scope.into(),
            role: role.into(),
            activated: true,
            from,
            until: Some(from + minutes * 60),
        });
    }
}

/// One PIM end-user rule set: maximum, and which of justification,
/// ticket, MFA and approval PIM asks for.
pub(crate) fn pim_rules(
    max: &str,
    justification: bool,
    ticket: bool,
    approval: bool,
) -> serde_json::Value {
    let mut enabled = vec![];
    if justification {
        enabled.push("Justification");
    }
    if ticket {
        enabled.push("Ticketing");
    }
    let target = json!({"caller": "EndUser", "operations": ["All"], "level": "Assignment"});
    json!([
        {"isExpirationRequired": true, "maximumDuration": "P90D", "id": "Expiration_Admin_Assignment",
         "ruleType": "RoleManagementPolicyExpirationRule", "target": {"caller": "Admin", "operations": ["All"], "level": "Assignment"}},
        {"isExpirationRequired": true, "maximumDuration": max, "id": "Expiration_EndUser_Assignment",
         "ruleType": "RoleManagementPolicyExpirationRule", "target": target},
        {"enabledRules": enabled, "id": "Enablement_EndUser_Assignment",
         "ruleType": "RoleManagementPolicyEnablementRule", "target": target},
        {"setting": {"isApprovalRequired": approval, "approvalStages": [{"primaryApprovers": [
            {"id": "2385b0f3-5fa9-43cf-8ca4-b01dc97298cd", "description": "kv-approvers", "isBackup": false, "userType": "Group"}]}]},
         "id": "Approval_EndUser_Assignment", "ruleType": "RoleManagementPolicyApprovalRule", "target": target},
        {"isEnabled": false, "claimValue": "", "id": "AuthenticationContext_EndUser_Assignment",
         "ruleType": "RoleManagementPolicyAuthenticationContextRule", "target": target}
    ])
}

/// PIM's reads and requests, or `None` if `path` isn't one.
async fn pim_answer(
    s: &ArmState,
    method: &axum::http::Method,
    path: &str,
    query: &str,
    body: &str,
) -> Option<Response> {
    const ELIGIBLE: &str = "/providers/Microsoft.Authorization/roleEligibilityScheduleInstances";
    const ACTIVE: &str = "/providers/Microsoft.Authorization/roleAssignmentScheduleInstances";
    const REQUESTS: &str = "/providers/Microsoft.Authorization/roleAssignmentScheduleRequests";
    const POLICIES: &str = "/providers/Microsoft.Authorization/roleManagementPolicyAssignments";
    let pim_read = (path.ends_with(ELIGIBLE) && query.contains("asTarget()"))
        || path.ends_with(ACTIVE)
        || path.ends_with(REQUESTS)
        || path.ends_with(POLICIES);
    let pim_put = *method == axum::http::Method::PUT && path.contains(&format!("{REQUESTS}/"));
    if !(pim_read || pim_put) {
        return None;
    }
    assert!(query.contains("api-version=2020-10-01"), "{query}");
    let err = |status: u16, code: &str| {
        json_response(
            StatusCode::from_u16(status).unwrap(),
            json!({"error": {"code": code, "message": "private Azure detail"}}),
        )
    };
    if pim_put {
        let body: serde_json::Value = serde_json::from_str(body).unwrap();
        let mut m = s.authz.lock().unwrap();
        m.pim.requests.push((path.to_owned(), body.clone()));
        if m.pim.live.is_some() {
            return Some(m.pim.take_request(path, &body));
        }
        return Some(match m.pim.reply.clone() {
            Some((status, reply)) => json_response(StatusCode::from_u16(status).unwrap(), reply),
            None => json_response(
                StatusCode::CREATED,
                json!({"properties": {"status": "Provisioned", "requestType": body["properties"]["requestType"]}}),
            ),
        });
    }
    let delay = {
        let mut m = s.authz.lock().unwrap();
        m.pim.reads.push(path.to_owned());
        if path.ends_with(ELIGIBLE) {
            m.pim.eligible_delay
        } else if path.ends_with(ACTIVE) {
            m.pim.active_delay
        } else if path.ends_with(POLICIES) {
            m.pim.policies_delay
        } else {
            Duration::ZERO
        }
    };
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    let m = s.authz.lock().unwrap();
    let role_id = |g: &str| {
        format!("/subscriptions/sub-a/providers/Microsoft.Authorization/roleDefinitions/{g}")
    };
    if path.ends_with(ELIGIBLE) {
        if let Some(status) = m.pim.eligible_status {
            return Some(err(status, "InvalidResourceType"));
        }
        let value: Vec<_> = m.pim.eligible.iter().map(|(scope, g, sched)| {
            let mut v = json!({"properties": {
            "scope": scope, "roleDefinitionId": m.pim.eligible_role_id.clone().unwrap_or_else(|| role_id(g)), "principalId": USER_OID, "principalType": "User",
            "status": "Provisioned", "roleEligibilityScheduleId": sched, "memberType": "Direct",
            // With a fraction of a second, as Azure sends it.
            "endDateTime": rfc3339_utc(now_unix() + 250 * 86_400).replace('Z', ".477Z")}});
            if let Some(start) = &m.pim.eligible_start {
                v["properties"]["startDateTime"] = json!(start);
            }
            v
        }).collect();
        return Some(json_response(StatusCode::OK, json!({"value": value})));
    }
    if path.ends_with(ACTIVE) {
        assert!(query.contains("asTarget()"), "{query}");
        if let Some((status, code)) = m.pim.active_fails {
            return Some(json_response(
                StatusCode::from_u16(status).unwrap(),
                json!({"error": {"code": code, "message": "x"}}),
            ));
        }
        if let Some(live) = &m.pim.live {
            let value: Vec<_> = live
                .on
                .iter()
                .map(|a| {
                    json!({"properties": {
                        "scope": a.scope, "roleDefinitionId": role_id(&a.role), "principalId": USER_OID,
                        "assignmentType": if a.activated { "Activated" } else { "Assigned" },
                        "status": "Provisioned", "startDateTime": rfc3339_utc(a.from),
                        "endDateTime": a.until.map(rfc3339_utc)}})
                })
                .collect();
            return Some(json_response(StatusCode::OK, json!({"value": value})));
        }
        let value: Vec<_> = m.pim.active.iter().enumerate().map(|(i, (scope, g, kind, end))| {
            let mut v = json!({"properties": {
            "scope": scope, "roleDefinitionId": role_id(g), "principalId": m.pim.active_for.as_deref().unwrap_or(USER_OID), "assignmentType": kind,
            "status": "Provisioned", "endDateTime": end}});
            if let Some(Some(start)) = m.pim.active_starts.get(i) {
                v["properties"]["startDateTime"] = json!(start);
            }
            v
        }).collect();
        return Some(json_response(StatusCode::OK, json!({"value": value})));
    }
    if path.ends_with(REQUESTS) {
        assert!(query.contains("asRequestor()"), "{query}");
        if let Some((status, code)) = m.pim.pending_fails {
            return Some(err(status, code));
        }
        if let Some(status) = m.pim.pending_status {
            return Some(err(status, "AuthorizationFailed"));
        }
        if let Some(live) = &m.pim.live {
            let value: Vec<_> = live
                .requests
                .iter()
                .map(|r| {
                    json!({"properties": {"scope": r.scope, "roleDefinitionId": role_id(&r.role),
                           "requestType": r.kind, "status": r.status}})
                })
                .collect();
            return Some(json_response(StatusCode::OK, json!({"value": value})));
        }
        let value: Vec<_> = m.pim.pending.iter().map(|(scope, g, status)| json!({"properties": {
            "scope": scope, "roleDefinitionId": role_id(g), "requestType": "SelfActivate", "status": status}})).collect();
        return Some(json_response(StatusCode::OK, json!({"value": value})));
    }
    if let Some(status) = m.pim.policy_status {
        return Some(err(status, "AuthorizationFailed"));
    }
    let value: Vec<_> = m.pim.policies.iter().map(|(g, rules)| json!({"properties": {
        "scope": path.trim_end_matches(POLICIES), "roleDefinitionId": role_id(g), "effectiveRules": rules}})).collect();
    Some(json_response(StatusCode::OK, json!({"value": value})))
}

pub(crate) const SECRETS_USER: &str = "4633458b-17de-408a-b874-0445c86b69e6";
pub(crate) const OWNER_ROLE: &str = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635";
pub(crate) const READER_ROLE: &str = "acdd72a7-3385-48ef-bd42-f606fba81ae7";
pub(crate) const CRYPTO_USER: &str = "12338af0-0e69-4776-bea7-57ae8d297424";
pub(crate) const CERT_OFFICER: &str = "a4417e6f-fecd-4de8-b567-7b0420556985";

/// One role's (dataActions, notDataActions).
pub(crate) type RolePerms = (Vec<String>, Vec<String>);

/// Data actions of built-in roles, as Microsoft defines them, for
/// [`AuthzMock::permissions`].
pub(crate) fn role_data_actions(role: &str) -> RolePerms {
    let actions: &[&str] = match role {
        "Key Vault Reader" => &[
            "Microsoft.KeyVault/vaults/*/read",
            "Microsoft.KeyVault/vaults/secrets/readMetadata/action",
        ],
        "Key Vault Secrets User" => &[
            "Microsoft.KeyVault/vaults/secrets/getSecret/action",
            "Microsoft.KeyVault/vaults/secrets/readMetadata/action",
        ],
        "Key Vault Certificate User" => &[
            "Microsoft.KeyVault/vaults/certificates/read",
            "Microsoft.KeyVault/vaults/secrets/getSecret/action",
            "Microsoft.KeyVault/vaults/secrets/readMetadata/action",
            "Microsoft.KeyVault/vaults/keys/read",
        ],
        "Key Vault Secrets Officer" => &["Microsoft.KeyVault/vaults/secrets/*"],
        "Key Vault Certificates Officer" => &[
            "Microsoft.KeyVault/vaults/certificatecas/*",
            "Microsoft.KeyVault/vaults/certificates/*",
            "Microsoft.KeyVault/vaults/certificatecontacts/write",
        ],
        "Key Vault Crypto Officer" => &[
            "Microsoft.KeyVault/vaults/keys/*",
            "Microsoft.KeyVault/vaults/keyrotationpolicies/*",
        ],
        "Key Vault Administrator" => &["Microsoft.KeyVault/vaults/*"],
        other => panic!("no data actions for {other}"),
    };
    (
        actions.iter().map(|a| (*a).to_owned()).collect(),
        Vec::new(),
    )
}

impl AuthzMock {
    /// The built-in roles the tests use.
    pub(crate) fn with_builtin_roles() -> Self {
        let mut m = Self::default();
        for (g, name, actions) in [
            (
                SECRETS_USER,
                "Key Vault Secrets User",
                vec![
                    "Microsoft.KeyVault/vaults/secrets/getSecret/action",
                    "Microsoft.KeyVault/vaults/secrets/readMetadata/action",
                ],
            ),
            (
                CRYPTO_USER,
                "Key Vault Crypto User",
                vec![
                    "Microsoft.KeyVault/vaults/keys/read",
                    "Microsoft.KeyVault/vaults/keys/sign/action",
                ],
            ),
            (OWNER_ROLE, "Owner", vec![]),
            (READER_ROLE, "Reader", vec![]),
            (
                CERT_OFFICER,
                "Key Vault Certificates Officer",
                vec!["Microsoft.KeyVault/vaults/certificates/*"],
            ),
        ] {
            m.roles.insert(
                g.into(),
                (name.into(), actions.into_iter().map(String::from).collect()),
            );
        }
        m
    }
}

fn assignment_json(
    kind: &str,
    a: &(String, String, String, String),
    conditional: &[String],
) -> serde_json::Value {
    json!({
        "id": format!("{}/providers/Microsoft.Authorization/{kind}/{}", a.0, a.2),
        "properties": {
            "scope": a.0,
            "roleDefinitionId": format!("/subscriptions/sub-a/providers/Microsoft.Authorization/roleDefinitions/{}", a.1),
            "principalId": a.2,
            "principalType": a.3,
            "condition": conditional.contains(&a.2).then_some("@Resource[Microsoft.KeyVault/vaults/secrets:name] StringEquals 'x'"),
        }
    })
}

/// The Access reads, or `None` if `path` isn't one.
async fn authz_answer(s: &ArmState, path: &str, query: &str, bearer: String) -> Option<Response> {
    const ASSIGN: &str = "/providers/Microsoft.Authorization/roleAssignments";
    const ELIGIBLE: &str = "/providers/Microsoft.Authorization/roleEligibilityScheduleInstances";
    const DEFS: &str = "/providers/Microsoft.Authorization/roleDefinitions/";
    const PERMS: &str = "/providers/Microsoft.Authorization/permissions";
    let is_vault = path.contains("/providers/Microsoft.KeyVault/vaults/")
        && path
            .rsplit("/vaults/")
            .next()
            .is_some_and(|n| !n.contains('/'));
    if !(path.ends_with(ASSIGN)
        || path.ends_with(ELIGIBLE)
        || path.contains(DEFS)
        || path.ends_with(PERMS)
        || is_vault)
    {
        return None;
    }
    let delay = {
        let mut m = s.authz.lock().unwrap();
        m.paths.push(path.to_owned());
        m.bearers.push(bearer);
        if path.ends_with(PERMS) {
            m.delay + m.permissions_delay
        } else if path.ends_with(ASSIGN) {
            m.delay + m.assignments_delay
        } else if path.ends_with(ELIGIBLE) {
            m.delay + m.eligible_delay
        } else {
            m.delay
        }
    };
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    let forbidden = || {
        json_response(
            StatusCode::FORBIDDEN,
            json!({"error": {"code": "AuthorizationFailed", "message": "x"}}),
        )
    };
    let m = s.authz.lock().unwrap();
    if let Some(scope) = path.strip_suffix(PERMS) {
        assert!(query.contains("api-version=2022-04-01"), "{query}");
        if let Some(status) = m.permissions_status {
            return Some(json_response(
                StatusCode::from_u16(status).unwrap(),
                json!({"error": {"code": "AuthorizationFailed", "message": "x"}}),
            ));
        }
        if m.permissions_garbled {
            return Some(json_response(
                StatusCode::OK,
                json!({"value": "not a list"}),
            ));
        }
        let sets = m
            .permissions_at
            .iter()
            .find(|(at, _)| at.eq_ignore_ascii_case(scope))
            .map(|(_, sets)| sets)
            .or(m.permissions.as_ref());
        let Some(sets) = sets else {
            return Some(forbidden());
        };
        let mut actions = vec!["Microsoft.KeyVault/vaults/*/read"];
        actions.extend(m.may_assign.then_some("Microsoft.Authorization/*"));
        let value: Vec<_> = sets
            .iter()
            .map(|(data, not)| {
                json!({"actions": actions, "notActions": [],
                       "dataActions": data, "notDataActions": not})
            })
            .collect();
        return Some(json_response(StatusCode::OK, json!({"value": value})));
    }
    if path.ends_with(ASSIGN) {
        assert!(query.contains("api-version=2022-04-01"), "{query}");
        let here = m
            .assignments_forbidden_at
            .is_some_and(|at| path.contains(at));
        if m.assignments_forbidden || here {
            return Some(forbidden());
        }
        let mut value: Vec<_> = m
            .assignments
            .iter()
            .map(|a| assignment_json("roleAssignments", a, &m.conditional))
            .collect();
        // Shares (#286) are role assignments too: ARM lists them, with
        // their description, beside the rest.
        let shares = s.share.lock().unwrap();
        value.extend(shares.assignments.iter().map(|a| shares.json(a)));
        return Some(json_response(StatusCode::OK, json!({"value": value})));
    }
    if path.ends_with(ELIGIBLE) {
        // Without the filter ARM lists what is below the scope as well.
        let at_scope = query.contains("atScope()");
        if let Some(status) = m
            .eligible_status
            .or(m.eligible_below_status.filter(|_| !at_scope))
        {
            return Some(json_response(
                StatusCode::from_u16(status).unwrap(),
                json!({"error": {"code": m.eligible_code.unwrap_or("AuthorizationFailed"), "message": "x"}}),
            ));
        }
        let below = format!("{}/", path.trim_end_matches(ELIGIBLE)).to_ascii_lowercase();
        let value: Vec<_> = m
            .eligible
            .iter()
            .filter(|a| !at_scope || !a.0.to_ascii_lowercase().starts_with(&below))
            .map(|a| {
                let mut one =
                    assignment_json("roleEligibilityScheduleInstances", a, &m.conditional);
                if let Some(t) = &m.eligible_times.0 {
                    one["properties"]["startDateTime"] = json!(t);
                }
                if let Some(t) = &m.eligible_times.1 {
                    one["properties"]["endDateTime"] = json!(t);
                }
                one
            })
            .collect();
        return Some(json_response(StatusCode::OK, json!({"value": value})));
    }
    if let Some((_, guid)) = path.split_once(DEFS) {
        if let Some(status) = m.definitions_status {
            return Some(json_response(
                StatusCode::from_u16(status).unwrap(),
                json!({"error": {"code": "AuthorizationFailed", "message": "x"}}),
            ));
        }
        return Some(match m.roles.get(guid) {
            Some((name, actions)) => json_response(
                StatusCode::OK,
                json!({"name": guid, "properties": {"roleName": name, "permissions": [{"actions": m.role_actions.get(guid).cloned().unwrap_or_default(), "dataActions": actions}]}}),
            ),
            None => json_response(
                StatusCode::NOT_FOUND,
                json!({"error": {"code": "RoleDefinitionDoesNotExist", "message": "x"}}),
            ),
        });
    }
    assert!(query.contains("api-version=2023-07-01"), "{query}");
    if m.vault_forbidden {
        return Some(forbidden());
    }
    let name = path.rsplit("/vaults/").next().unwrap_or_default();
    let row = s
        .vaults
        .lock()
        .unwrap()
        .iter()
        .find(|v| v["name"] == name)
        .cloned()?;
    Some(json_response(
        StatusCode::OK,
        json!({"id": row["id"], "name": name, "properties": {
            "enableRbacAuthorization": row["enableRbacAuthorization"],
            "accessPolicies": m.policies.get(name).cloned().unwrap_or(json!([])),
        }}),
    ))
}

impl MockArm {
    pub(crate) fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

pub(crate) fn vault_row(name: &str, sub: &str, rbac: bool) -> serde_json::Value {
    json!({
        "id": format!("/subscriptions/{sub}/resourceGroups/rg-{name}/providers/Microsoft.KeyVault/vaults/{name}"),
        "name": name,
        "resourceGroup": format!("rg-{name}"),
        "subscriptionId": sub,
        "location": "australiaeast",
        "tags": {"env": "prod"},
        "enableRbacAuthorization": rbac,
        "enableSoftDelete": true,
        "enablePurgeProtection": false,
    })
}

pub(crate) async fn start_arm() -> MockArm {
    let state = Arc::new(ArmState {
        vaults: Mutex::new(Vec::new()),
        subscriptions: Mutex::new(Vec::new()),
        vault_page: Mutex::new(None),
        page_size: Mutex::new(1000),
        graph_delay: Mutex::new(Duration::ZERO),
        fail: Mutex::new(None),
        fault: Mutex::new(None),
        requests: Mutex::new(Vec::new()),
        bearers: Mutex::new(Vec::new()),
        diagnostics: Mutex::new(Some(json!({"value": []}))),
        diagnostics_paths: Mutex::new(Vec::new()),
        diagnostics_by_vault: Mutex::new(std::collections::HashMap::new()),
        audit_partial: Mutex::new(false),
        audit_rows: Mutex::new(Vec::new()),
        audit_raw: Mutex::new(Vec::new()),
        audit_forbidden: Mutex::new(false),
        audit_other_plan: Mutex::new(None),
        audit_fail_workspace: Mutex::new(Vec::new()),
        used_by_partial: Mutex::new(false),
        used_by_no_summary: Mutex::new(false),
        audit_queries: Mutex::new(Vec::new()),
        audit_paths: Mutex::new(Vec::new()),
        diagnostics_for: Mutex::new(Vec::new()),
        workspace_events: Mutex::new(Vec::new()),
        workspace_delay: Mutex::new(Vec::new()),
        audit_fail_table: Mutex::new(None),
        audit_bearers: Mutex::new(Vec::new()),
        keyring_rows: Mutex::new(Vec::new()),
        keyring_partial: Mutex::new(false),
        authz: Mutex::new(AuthzMock::with_builtin_roles()),
        share: Mutex::new(share::ShareArm::default()),
        defender_plans: Mutex::new(Vec::new()),
        defender_alerts: Mutex::new(Vec::new()),
        defender_forbidden: Mutex::new(false),
    });
    let breaks = state.clone();
    let app = Router::new()
        .route(
            "/providers/Microsoft.ResourceGraph/resources",
            post(resource_graph),
        )
        .fallback(arm_fallback)
        .layer(axum::middleware::from_fn(move |req, next| {
            let s = breaks.clone();
            async move { fault::answer(&s.fault, req, next).await }
        }))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    MockArm { addr, state }
}

async fn resource_graph(
    State(s): State<Arc<ArmState>>,
    headers: axum::http::HeaderMap,
    body: String,
) -> Response {
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
    s.requests.lock().unwrap().push(body.clone());
    s.bearers.lock().unwrap().push(
        headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned(),
    );
    let delay = *s.graph_delay.lock().unwrap();
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    if let Some((status, code)) = *s.fail.lock().unwrap() {
        return json_response(
            StatusCode::from_u16(status).unwrap(),
            json!({"error": {"code": code, "message": "mock failure"}}),
        );
    }
    let query = body["query"].as_str().unwrap_or_default();
    if query.starts_with("securityresources") && *s.defender_forbidden.lock().unwrap() {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({"error": {"code": "AuthorizationFailed", "message": "mock failure"}}),
        );
    }
    let rows = if query.contains("microsoft.security/pricings") {
        s.defender_plans.lock().unwrap().clone()
    } else if query.contains("microsoft.security/locations/alerts") {
        s.defender_alerts.lock().unwrap().clone()
    } else if query.contains("resourcecontainers") {
        s.subscriptions.lock().unwrap().clone()
    } else {
        if body["options"]["$skipToken"].is_string()
            && let Some(page) = s.vault_page.lock().unwrap().clone()
        {
            return json_response(StatusCode::OK, page);
        }
        s.vaults.lock().unwrap().clone()
    };
    let size = *s.page_size.lock().unwrap();
    let start: usize = body["options"]["$skipToken"]
        .as_str()
        .and_then(|t| t.strip_prefix("skip-"))
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    let end = (start + size).min(rows.len());
    let mut out = json!({
        "totalRecords": rows.len(),
        "count": end - start,
        "data": rows[start..end].to_vec(),
    });
    if end < rows.len() {
        out["$skipToken"] = json!(format!("skip-{end}"));
    }
    json_response(StatusCode::OK, out)
}

/// Diagnostic settings (GET .../providers/Microsoft.Insights/diagnosticSettings)
/// and the Log Analytics query API (POST /v1/<workspace id>/query) share this
/// mock server.
async fn arm_fallback(
    State(s): State<Arc<ArmState>>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: axum::http::HeaderMap,
    body: String,
) -> Response {
    let path = uri.path().to_owned();
    let bearer = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    // Two services share this address. Each takes only a token of its own.
    let own = match path.starts_with("/v1/") {
        true => "Bearer obo:https://api.loganalytics.io/.default",
        false => "Bearer obo:https://management.azure.com/.default",
    };
    if !bearer.starts_with(own) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({"error": {"code": "InvalidAuthenticationTokenAudience", "message": "x"}}),
        );
    }
    // Percent-decoded, as ARM reads it, for the share mock's filters.
    let decoded: String = url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    if let Some(res) = share::answer(&s.share, &method, &path, &decoded, &body) {
        return res;
    }
    if let Some(res) = pim_answer(&s, &method, &path, uri.query().unwrap_or_default(), &body).await
    {
        return res;
    }
    if method == axum::http::Method::GET
        && let Some(res) =
            authz_answer(&s, &path, uri.query().unwrap_or_default(), bearer.clone()).await
    {
        return res;
    }
    if method == axum::http::Method::GET
        && path.ends_with("/providers/Microsoft.Insights/diagnosticSettings")
    {
        s.bearers.lock().unwrap().push(bearer);
        s.diagnostics_paths.lock().unwrap().push(path.clone());
        // Per-vault settings win over the shared ones: `diagnostics_for`
        // (audit across vaults) first, then `diagnostics_by_vault` (vault
        // health).
        let vault = path
            .split("/vaults/")
            .nth(1)
            .and_then(|r| r.split('/').next())
            .unwrap_or_default()
            .to_owned();
        let own = s
            .diagnostics_for
            .lock()
            .unwrap()
            .iter()
            .find(|(v, _)| *v == vault)
            .map(|(_, d)| d.clone())
            .or_else(|| s.diagnostics_by_vault.lock().unwrap().get(&vault).cloned());
        return match own.unwrap_or_else(|| s.diagnostics.lock().unwrap().clone()) {
            Some(v) => json_response(StatusCode::OK, v),
            None => json_response(
                StatusCode::FORBIDDEN,
                json!({"error": {"code": "AuthorizationFailed", "message": "x"}}),
            ),
        };
    }
    if method == axum::http::Method::POST && path.starts_with("/v1/") && path.ends_with("/query") {
        s.audit_bearers.lock().unwrap().push(bearer);
        let body: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
        let query = body["query"].as_str().unwrap_or_default().to_owned();
        s.audit_queries.lock().unwrap().push(query.clone());
        s.audit_paths.lock().unwrap().push(path.clone());
        let wait = s
            .workspace_delay
            .lock()
            .unwrap()
            .iter()
            .find(|(ws, _)| path.ends_with(&format!("{ws}/query")))
            .map(|(_, d)| *d);
        if let Some(wait) = wait {
            tokio::time::sleep(wait).await;
        }
        let one_fails = s
            .audit_fail_workspace
            .lock()
            .unwrap()
            .iter()
            .find(|(ws, _)| path.ends_with(&format!("{ws}/query")))
            .map(|(_, status)| *status)
            .or(s
                .audit_fail_table
                .lock()
                .unwrap()
                .filter(|(table, _)| query.contains(&format!("{table}\n")))
                .map(|(_, status)| status));
        if one_fails == Some(400) {
            let table = if query.contains("KeyringAudit_CL") {
                "KeyringAudit_CL"
            } else {
                "AZKVAuditLogs"
            };
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({"error": {"code": "BadArgumentError", "message": "x",
                    "innererror": {"code": "SemanticError",
                        "message": format!("'where' operator: Failed to resolve table or column expression named '{table}'"),
                        "innererror": {"code": "SEM0100", "message": "x"}}}}),
            );
        }
        if let Some(status) = one_fails {
            let code = if status == 403 {
                "InsufficientAccessError"
            } else {
                "ServiceError"
            };
            return json_response(
                StatusCode::from_u16(status).unwrap(),
                json!({"error": {"code": code, "message": "x"}}),
            );
        }
        if s.audit_other_plan
            .lock()
            .unwrap()
            .is_some_and(|table| query.contains(table))
        {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({"error": {"code": "BadArgumentError", "message": "x",
                    "innererror": {"code": "UnsupportedApiQueryValidationError", "message": "x"}}}),
            );
        }
        if *s.audit_forbidden.lock().unwrap() {
            return json_response(
                StatusCode::FORBIDDEN,
                json!({"error": {"code": "InsufficientAccessError", "message": "x"}}),
            );
        }
        if query.contains("| summarize Uses = count(), LastUse = max(TimeGenerated)") {
            let events = s
                .workspace_events
                .lock()
                .unwrap()
                .iter()
                .find(|(ws, _)| path.ends_with(&format!("{ws}/query")))
                .map(|(_, e)| e.clone())
                .unwrap_or_default();
            let mut answer = answer_review(&query, &events);
            if *s.used_by_partial.lock().unwrap() {
                answer["error"] = json!({"code": "PartialError", "message": "x"});
            }
            return json_response(StatusCode::OK, answer);
        }
        if query.contains("| summarize Reads = count(), LastRead = max(TimeGenerated)") {
            let events = s
                .workspace_events
                .lock()
                .unwrap()
                .iter()
                .find(|(ws, _)| path.ends_with(&format!("{ws}/query")))
                .map(|(_, e)| e.clone())
                .unwrap_or_default();
            let mut answer = answer_used_by(&query, &events);
            if *s.used_by_partial.lock().unwrap() {
                answer["error"] = json!({"code": "PartialError", "message": "x"});
                if *s.used_by_no_summary.lock().unwrap() {
                    answer["tables"][0]["rows"].as_array_mut().unwrap().pop();
                }
            }
            return json_response(StatusCode::OK, answer);
        }
        if query.contains("\nlet events = KeyringAudit_CL\n") {
            let mut answer = answer_keyring(&query, &s.keyring_rows.lock().unwrap());
            if *s.keyring_partial.lock().unwrap() {
                answer["error"] = json!({"code": "PartialError", "message": "x"});
            }
            return json_response(StatusCode::OK, answer);
        }
        if query.starts_with("let vault0 = ") {
            let events = s
                .workspace_events
                .lock()
                .unwrap()
                .iter()
                .find(|(ws, _)| path.ends_with(&format!("{ws}/query")))
                .map(|(_, e)| e.clone())
                .unwrap_or_default();
            let mut answer = answer_report(&query, &events);
            if *s.audit_partial.lock().unwrap() {
                answer["error"] = json!({"code": "PartialError"});
            }
            return json_response(StatusCode::OK, answer);
        }
        // Rows from `audit_rows` have no status or result type, as when
        // the columns are missing (null after `column_ifexists`).
        let mut rows: Vec<serde_json::Value> = s
            .audit_rows
            .lock()
            .unwrap()
            .iter()
            .map(|r| json!([r[0], r[1], r[2], r[3], r[4], r[5], null, ""]))
            .collect();
        // Use the same vault-scoped events as Used by and the cross-vault reports.
        if let Some(vault) = let_literal(&query, "vaultName")
            && let Some((_, events)) = s
                .workspace_events
                .lock()
                .unwrap()
                .iter()
                .find(|(ws, _)| path.ends_with(&format!("{ws}/query")))
        {
            let suffix = format!("/vaults/{}", vault.to_ascii_lowercase());
            for e in events
                .iter()
                .filter(|e| e.read_by(&query) && e.vault_id.to_ascii_lowercase().ends_with(&suffix))
            {
                rows.push(json!([
                    e.time,
                    e.caller(),
                    e.operation,
                    e.item,
                    e.signature(),
                    e.ip,
                    e.status,
                    ""
                ]));
            }
        }
        let resource_specific = query.contains("AZKVAuditLogs\n");
        rows.extend(
            s.audit_raw
                .lock()
                .unwrap()
                .iter()
                .filter(|r| {
                    r["Type"]
                        == if resource_specific {
                            "AZKVAuditLogs"
                        } else {
                            "AzureDiagnostics"
                        }
                })
                .map(|r| project_raw(r, resource_specific)),
        );
        let time = |r: &serde_json::Value| r[0].as_str().unwrap_or_default().to_owned();
        let before = before(&query);
        rows.retain(|r| before.is_none_or(|t| earlier_than(&time(r), t)));
        // The query's `take`, and its row about all of the vault's events.
        let (oldest, newest) = (rows.iter().map(time).min(), rows.iter().map(time).max());
        let in_log = rows.len();
        // The coverage summary describes the vault, before filtering to an item.
        if let Some(item) = let_literal(&query, "itemName").filter(|s| !s.is_empty()) {
            rows.retain(|r| r[3].as_str().is_some_and(|s| s.eq_ignore_ascii_case(&item)));
        }
        rows.sort_by_key(|r| std::cmp::Reverse(time(r)));
        rows.truncate(keyring::azure::audit::MAX_ROWS as usize);
        rows.push(json!([
            null, null, null, null, null, null, null, null, in_log, oldest, newest
        ]));
        return json_response(
            StatusCode::OK,
            json!({"error": (*s.audit_partial.lock().unwrap()).then(|| json!({"code":"PartialError"})), "tables": [{"name": "PrimaryResult", "columns": [
                {"name": "TimeGenerated", "type": "datetime"}, {"name": "Who", "type": "string"},
                {"name": "OperationName", "type": "string"}, {"name": "Item", "type": "string"},
                {"name": "ResultSignature", "type": "string"}, {"name": "CallerIpAddress", "type": "string"},
                {"name": "Status", "type": "int"}, {"name": "ResultType", "type": "string"},
                {"name": "VaultEvents", "type": "long"}, {"name": "Oldest", "type": "datetime"},
                {"name": "Newest", "type": "datetime"}
            ], "rows": rows}]}),
        );
    }
    json_response(
        StatusCode::NOT_FOUND,
        json!({"error": {"code": "NotFound", "message": "x"}}),
    )
}

/// One raw Key Vault audit row, projected the way the audit view's query
/// does for its table: the item from the request URI's path, the caller
/// from the claims, the status from `HttpStatusCode` (`AZKVAuditLogs`) or
/// `httpStatusCode_d` (`AzureDiagnostics`, a real), as an int.
pub(crate) fn project_raw(r: &serde_json::Value, resource_specific: bool) -> serde_json::Value {
    let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_owned();
    let (uri, who, ip, status) = if resource_specific {
        let c = &r["Identity"]["claim"];
        (
            text(&r["RequestUri"]),
            text(&c["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"]),
            text(&r["CallerIpAddress"]),
            &r["HttpStatusCode"],
        )
    } else {
        (
            text(&r["requestUri_s"]),
            text(&r["identity_claim_http_schemas_xmlsoap_org_ws_2005_05_identity_claims_upn_s"]),
            text(&r["CallerIPAddress"]),
            &r["httpStatusCode_d"],
        )
    };
    let mut path = uri
        .split("://")
        .nth(1)
        .and_then(|rest| rest.split('?').next())
        .unwrap_or_default()
        .split('/')
        .skip(1);
    let item = path
        .next()
        .map(|c| c.trim_start_matches("deleted"))
        .filter(|c| matches!(*c, "secrets" | "keys" | "certificates"))
        .and_then(|_| path.next())
        .unwrap_or_default()
        .to_owned();
    let status = status
        .as_f64()
        .map(|f| json!(f as i64))
        .unwrap_or(json!(null));
    json!([
        text(&r["TimeGenerated"]),
        who,
        text(&r["OperationName"]),
        item,
        text(&r["ResultSignature"]),
        ip,
        status,
        text(&r["ResultType"])
    ])
}

/// Answer a query over `KeyringAudit_CL`: the rows whose `Vault` matches
/// the query's `let vaultName`, with the columns it projects.
fn answer_keyring(
    query: &str,
    rows: &[Vec<(&'static str, serde_json::Value)>],
) -> serde_json::Value {
    let vault = query
        .lines()
        .find_map(|l| l.strip_prefix("let vaultName = \""))
        .and_then(|l| l.strip_suffix("\";"))
        .unwrap_or_default()
        .to_owned();
    let columns: Vec<String> = query
        .lines()
        .find_map(|l| l.strip_prefix("| project "))
        .unwrap_or_default()
        .split(", ")
        .map(str::to_owned)
        .collect();
    let end = before(query);
    let in_time = |r: &Vec<(&'static str, serde_json::Value)>| {
        let time = r.iter().find(|(k, _)| *k == "TimeGenerated");
        let time = time.and_then(|(_, v)| v.as_str()).unwrap_or_default();
        end.is_none_or(|t| earlier_than(time, t))
    };
    // The row about the whole table, whatever vault its events are of.
    let times: Vec<&str> = rows
        .iter()
        .filter(|r| in_time(r))
        .filter_map(|r| r.iter().find(|(k, _)| *k == "TimeGenerated"))
        .filter_map(|(_, v)| v.as_str())
        .collect();
    let mut table = vec![serde_json::Value::Null; columns.len()];
    table.extend([json!(times.len()), json!(times.iter().min())]);
    let mut out: Vec<serde_json::Value> = rows
        .iter()
        .filter(|r| in_time(r))
        .filter(|r| {
            r.iter().any(|(k, v)| {
                *k == "Vault" && v.as_str().is_some_and(|v| v.eq_ignore_ascii_case(&vault))
            })
        })
        .map(|r| {
            json!(
                columns
                    .iter()
                    .map(|c| r
                        .iter()
                        .find(|(k, _)| k == c)
                        .map(|(_, v)| v.clone())
                        .unwrap_or(serde_json::Value::Null))
                    .chain([serde_json::Value::Null, serde_json::Value::Null])
                    .collect::<Vec<_>>()
            )
        })
        .collect();
    assert!(
        query.contains("(KeyringAudit_CL | where TimeGenerated >= "),
        "{query}"
    );
    out.push(table.into());
    let columns = columns
        .iter()
        .map(String::as_str)
        .chain(["TableEvents", "Oldest"]);
    json!({"tables": [{"name": "PrimaryResult",
        "columns": columns.map(|c| json!({"name": c, "type": "string"})).collect::<Vec<_>>(),
        "rows": out}]})
}

/// One Key Vault audit event as it sits in a workspace, for the mock.
#[derive(Clone, Debug)]
pub(crate) struct RawEvent {
    pub vault_id: String,
    pub time: String,
    pub who: String,
    pub operation: String,
    pub item: String,
    pub status: u16,
    /// The caller's app and object IDs. A person (`who` with an `@`) has
    /// their sign-in name as well.
    pub app_id: String,
    pub object_id: String,
    /// The token was a managed identity's.
    pub managed: bool,
    pub client_info: String,
    pub ip: String,
    /// The one table it is in. `None` for whichever the query names.
    pub table: Option<&'static str>,
}

impl RawEvent {
    pub(crate) fn new(
        vault: &str,
        time: &str,
        who: &str,
        op: &str,
        item: &str,
        status: u16,
    ) -> Self {
        Self {
            vault_id: format!(
                "/subscriptions/sub-a/resourceGroups/rg-{vault}/providers/Microsoft.KeyVault/vaults/{vault}"
            ),
            time: time.into(),
            who: who.into(),
            operation: op.into(),
            item: item.into(),
            status,
            // Tokenless requests have neither a person nor an app. The by_app
            // builder supplies the identity for application-only events.
            app_id: if who.is_empty() {
                String::new()
            } else {
                "04b07795-8ddb-461a-bbee-02f9e1bf7b46".into()
            },
            object_id: if who.is_empty() {
                String::new()
            } else {
                format!("oid-{who}")
            },
            managed: false,
            client_info: "Mozilla/5.0".into(),
            ip: "203.0.113.5".into(),
            table: None,
        }
    }

    /// Something else done in `vault` years ago, so that its log covers any
    /// period asked for.
    pub(crate) fn long_ago(vault: &str) -> Self {
        Self::new(
            vault,
            "2020-01-01T00:00:00Z",
            "old@example.com",
            "VaultGet",
            "",
            200,
        )
    }

    /// `n` whole days before now, as Log Analytics writes it.
    pub(crate) fn days_ago(n: i64) -> String {
        keyring::dates::rfc3339(now_unix() - n * 86_400)
    }

    /// The same event, kept in `table` only.
    pub(crate) fn in_table(mut self, table: &'static str) -> Self {
        self.table = Some(table);
        self
    }

    /// Whether `query` reads the table it is in and, when it asks for what
    /// is before a time, that time is later.
    fn read_by(&self, query: &str) -> bool {
        let before = before(query);
        self.table.is_none_or(|t| query.contains(&format!("{t}\n")))
            && before.is_none_or(|t| earlier_than(&self.time, t))
    }

    /// The same event made by an app, not a person: `who` is empty and
    /// the app ID is `app_id`.
    pub(crate) fn by_app(mut self, app_id: &str, object_id: &str, managed: bool) -> Self {
        self.who = String::new();
        self.app_id = app_id.into();
        self.object_id = object_id.into();
        self.managed = managed;
        self.client_info = "azsdk-net-Security.KeyVault.Secrets/4.6.0".into();
        self.ip = "10.0.0.4".into();
        self
    }

    fn caller(&self) -> &str {
        if self.who.is_empty() {
            &self.app_id
        } else {
            &self.who
        }
    }

    fn signature(&self) -> &'static str {
        match self.status {
            201 => "Created",
            202 => "Accepted",
            204 => "NoContent",
            200..=299 => "OK",
            401 => "Unauthorized",
            403 => "Forbidden",
            429 => "TooManyRequests",
            _ => "Error",
        }
    }
}

// Compare UTC timestamps without the trailing Z, which sorts after a
// fractional part even when the timestamp is the start of that second.
fn earlier_than(time: &str, end: &str) -> bool {
    time.trim_end_matches('Z') < end.trim_end_matches('Z')
}

/// The time a query asks for what is before.
fn before(query: &str) -> Option<&str> {
    query
        .split("TimeGenerated < datetime(")
        .skip(1)
        .filter_map(|rest| Some(rest.split_once(')')?.0))
        .min()
}

/// The string in `let <name> = "...";`, unescaped.
fn let_literal(query: &str, name: &str) -> Option<String> {
    let start = format!("let {name} = \"");
    let line = query.lines().find(|l| l.starts_with(&start))?;
    let lit = line.strip_prefix(&start)?.strip_suffix("\";")?;
    Some(lit.replace("\\\"", "\"").replace("\\\\", "\\"))
}

/// Answer a report query across vaults the way Log Analytics would, for
/// the handful of fixed reports in `src/azure/audit_across.rs`: only the
/// vaults named in the `let vaultN` lines, then each report's own filter,
/// picked out by its fixed text.
pub(crate) fn answer_report(query: &str, events: &[RawEvent]) -> serde_json::Value {
    let vaults: Vec<String> = (0..)
        .map_while(|i| let_literal(query, &format!("vault{i}")))
        .map(|v| v.to_ascii_lowercase())
        .collect();
    let who = let_literal(query, "who").unwrap_or_default();
    let mine: Vec<&RawEvent> = events
        .iter()
        .filter(|e| e.read_by(query))
        .filter(|e| vaults.contains(&e.vault_id.to_ascii_lowercase()))
        .collect();
    // How many events of any kind each vault has: a row for each that has any.
    assert!(
        query.ends_with(";\nunion found, (audit | summarize VaultEvents = count(), Oldest = min(TimeGenerated) by VaultId)")
    );
    let mut heard: Vec<(&str, usize, &str)> = Vec::new();
    for e in &mine {
        match heard.iter_mut().find(|(v, ..)| *v == e.vault_id) {
            Some((_, n, first)) => {
                *n += 1;
                *first = (*first).min(&e.time);
            }
            None => heard.push((&e.vault_id, 1, &e.time)),
        }
    }
    let allowed = |e: &&RawEvent| (200..300).contains(&e.status);
    let picked: Vec<&RawEvent> = if query.contains("summarize Refused = count()") {
        let mut groups: Vec<(String, String, u64, String, Vec<String>)> = Vec::new();
        for e in mine.iter().filter(|e| matches!(e.status, 401 | 403)) {
            match groups
                .iter_mut()
                .find(|g| g.0 == e.vault_id && g.1 == e.caller())
            {
                Some(g) => {
                    g.2 += 1;
                    if e.time > g.3 {
                        g.3 = e.time.clone();
                    }
                    if !g.4.contains(&e.operation) {
                        g.4.push(e.operation.clone());
                    }
                }
                None => groups.push((
                    e.vault_id.clone(),
                    e.caller().to_owned(),
                    1,
                    e.time.clone(),
                    vec![e.operation.clone()],
                )),
            }
        }
        groups.sort_by_key(|g| std::cmp::Reverse(g.2));
        let rows: Vec<serde_json::Value> = groups
            .into_iter()
            .map(|(v, w, n, t, ops)| {
                // As many as are asked for, a line each.
                let ops: Vec<String> = ops.into_iter().take(11).collect();
                json!([v, w, n, t, ops.join("\n"), null, null])
            })
            .chain(
                heard
                    .iter()
                    .map(|(v, n, first)| json!([v, null, null, null, null, n, first])),
            )
            .collect();
        return json!({"tables": [{"name": "PrimaryResult", "columns": [
            {"name": "VaultId"}, {"name": "Who"}, {"name": "Refused"}, {"name": "LastSeen"}, {"name": "Operations"},
            {"name": "VaultEvents"}, {"name": "Oldest"}
        ], "rows": rows}]});
    } else if query.contains("join kind=leftsemi certificates") {
        // Whether the query asks that of the certificate's own events too.
        let certificates = query.split("let found = audit").next().unwrap();
        let only_found = certificates.contains("| where Outcome in ('allowed', 'accepted')");
        mine.iter()
            .filter(|e| e.operation == "SecretGet" && allowed(e))
            .filter(|e| {
                mine.iter().any(|c| {
                    c.operation.starts_with("Certificate")
                        && (allowed(c) || !only_found)
                        && c.vault_id == e.vault_id
                        && c.item.eq_ignore_ascii_case(&e.item)
                })
            })
            .copied()
            .collect()
    } else if query.contains("| where OperationName == 'SecretGet'") {
        mine.iter()
            .filter(|e| e.operation == "SecretGet" && allowed(e))
            .copied()
            .collect()
    } else if query.contains("| where OperationName in ('SecretDelete'") {
        mine.iter()
            .filter(|e| {
                ["Delete", "Purge", "Recover"]
                    .iter()
                    .any(|s| e.operation.ends_with(s))
            })
            .copied()
            .collect()
    } else if query.contains("| where Who contains who") {
        mine.iter()
            .filter(|e| {
                let has = |v: &str| v.to_lowercase().contains(&who.to_lowercase());
                // Object IDs only from eight characters, as the query says.
                assert!(query.contains("strlen(who) >= 8 and ObjectId contains who"));
                has(e.caller()) || (who.len() >= 8 && has(&e.object_id))
            })
            .copied()
            .collect()
    } else {
        panic!("the mock doesn't know this report: {query}");
    };
    let mut picked = picked;
    picked.sort_by(|a, b| b.time.cmp(&a.time));
    let rows: Vec<serde_json::Value> = picked
        .iter()
        .map(|e| {
            json!([
                e.time,
                e.vault_id,
                e.caller(),
                e.operation,
                e.item,
                e.signature(),
                e.ip,
                e.status,
                if (200..300).contains(&e.status) {
                    "Success"
                } else {
                    "Failure"
                },
                null,
                null
            ])
        })
        .chain(heard.iter().map(|(v, n, first)| {
            json!([null, v, null, null, null, null, null, null, null, n, first])
        }))
        .collect();
    json!({"tables": [{"name": "PrimaryResult", "columns": [
        {"name": "TimeGenerated"}, {"name": "VaultId"}, {"name": "Who"}, {"name": "OperationName"},
        {"name": "Item"}, {"name": "ResultSignature"}, {"name": "CallerIpAddress"}, {"name": "Status"},
        {"name": "ResultType"}, {"name": "VaultEvents"}, {"name": "Oldest"}
    ], "rows": rows}]})
}

/// Answer a "used by" query from `src/azure/used_by.rs` the way Log
/// Analytics would: allowed uses of the named item in the named vault,
/// summarised by caller, then the row counting all the vault's events.
pub(crate) fn answer_used_by(query: &str, events: &[RawEvent]) -> serde_json::Value {
    let vault = let_literal(query, "vaultName")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let item = let_literal(query, "itemName").unwrap_or_default();
    let ops: &[&str] = if query.contains("'KeySign'") {
        &[
            "KeySign",
            "KeyVerify",
            "KeyWrap",
            "KeyUnwrap",
            "KeyEncrypt",
            "KeyDecrypt",
        ]
    } else {
        &["SecretGet"]
    };
    struct Group {
        key: (String, String, String),
        reads: u64,
        last: String,
        managed: u64,
        clients: Vec<String>,
        ips: Vec<String>,
    }
    let mut groups: Vec<Group> = Vec::new();
    for e in events.iter().filter(|e| {
        e.read_by(query)
            && e.vault_id
                .to_ascii_lowercase()
                .ends_with(&format!("/vaults/{vault}"))
            && e.item.eq_ignore_ascii_case(&item)
            && ops.contains(&e.operation.as_str())
            && (200..300).contains(&e.status)
    }) {
        let upn = if e.who.contains('@') {
            e.who.clone()
        } else {
            String::new()
        };
        let key = (e.object_id.clone(), e.app_id.clone(), upn);
        let i = match groups.iter().position(|g| g.key == key) {
            Some(i) => i,
            None => {
                groups.push(Group {
                    key,
                    reads: 0,
                    last: String::new(),
                    managed: 0,
                    clients: Vec::new(),
                    ips: Vec::new(),
                });
                groups.len() - 1
            }
        };
        let g = &mut groups[i];
        g.reads += 1;
        if e.time > g.last {
            g.last = e.time.clone();
        }
        g.managed += u64::from(e.managed);
        if !g.clients.contains(&e.client_info) && g.clients.len() < 4 {
            g.clients.push(e.client_info.clone());
        }
        if !g.ips.contains(&e.ip) && g.ips.len() < 4 {
            g.ips.push(e.ip.clone());
        }
    }
    groups.sort_by(|a, b| b.last.cmp(&a.last));
    let from_vault: Vec<&RawEvent> = events
        .iter()
        .filter(|e| {
            e.read_by(query)
                && e.vault_id
                    .to_ascii_lowercase()
                    .ends_with(&format!("/vaults/{vault}"))
        })
        .collect();
    let newest = from_vault.iter().map(|e| e.time.clone()).max();
    let oldest = from_vault.iter().map(|e| e.time.clone()).min();
    let mut rows: Vec<serde_json::Value> = groups
        .into_iter()
        .map(|g| {
            json!([
                g.key.0,
                g.key.1,
                g.key.2,
                g.reads,
                g.last,
                g.managed,
                g.clients.join("\n"),
                g.ips.join("\n"),
                null,
                null,
                null
            ])
        })
        .collect();
    rows.push(json!([
        null,
        null,
        null,
        null,
        null,
        null,
        null,
        null,
        from_vault.len(),
        oldest,
        newest
    ]));
    json!({"tables": [{"name": "PrimaryResult", "columns": [
        {"name": "ObjectId"}, {"name": "AppId"}, {"name": "Upn"}, {"name": "Reads"},
        {"name": "LastRead"}, {"name": "Managed"}, {"name": "ClientInfo"}, {"name": "CallerIp"},
        {"name": "VaultEvents"}, {"name": "Oldest"}, {"name": "Newest"}
    ], "rows": rows}]})
}

/// Answer the access review's query from `src/azure/access_review.rs`
/// the way Log Analytics would: allowed reads and key operations of every
/// item in the named vault, summarised by use, item and caller, the most
/// recent callers of each item up to the query's `Rank` limit, then the
/// query's `take`, then the row counting all the vault's events.
pub(crate) fn answer_review(query: &str, events: &[RawEvent]) -> serde_json::Value {
    let vault = let_literal(query, "vaultName")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let number = |prefix: &str| -> usize {
        query
            .lines()
            .find_map(|l| l.strip_prefix(prefix))
            .and_then(|r| r.trim_end_matches(';').trim().parse().ok())
            .expect(prefix)
    };
    let (per_item, take) = (number("| where Rank <= "), number("| take "));
    let keys = [
        "KeySign",
        "KeyVerify",
        "KeyWrap",
        "KeyUnwrap",
        "KeyEncrypt",
        "KeyDecrypt",
    ];
    let from_vault: Vec<&RawEvent> = events
        .iter()
        .filter(|e| {
            e.read_by(query)
                && e.vault_id
                    .to_ascii_lowercase()
                    .ends_with(&format!("/vaults/{vault}"))
        })
        .collect();
    // (use, item, oid, app, upn) -> (uses, last, managed)
    type Key = (String, String, String, String, String);
    let mut groups: std::collections::BTreeMap<Key, (u64, String, u64)> =
        std::collections::BTreeMap::new();
    for e in from_vault.iter().filter(|e| (200..300).contains(&e.status)) {
        let kind = if e.operation == "SecretGet" {
            "secret"
        } else if keys.contains(&e.operation.as_str()) {
            "key"
        } else {
            continue;
        };
        let upn = if e.who.contains('@') {
            e.who.clone()
        } else {
            String::new()
        };
        let g = groups
            .entry((
                kind.into(),
                e.item.to_ascii_lowercase(),
                e.object_id.clone(),
                e.app_id.clone(),
                upn,
            ))
            .or_insert((0, String::new(), 0));
        g.0 += 1;
        if e.time > g.1 {
            g.1 = e.time.clone();
        }
        g.2 += u64::from(e.managed);
    }
    let mut list: Vec<_> = groups.into_iter().collect();
    list.sort_by(|a, b| {
        (&a.0.0, &a.0.1)
            .cmp(&(&b.0.0, &b.0.1))
            .then_with(|| b.1.1.cmp(&a.1.1))
    });
    let mut rows: Vec<serde_json::Value> = Vec::new();
    let mut rank = 0;
    let mut last_key: Option<(String, String)> = None;
    for (k, v) in list {
        let item_key = (k.0.clone(), k.1.clone());
        if last_key.as_ref() != Some(&item_key) {
            rank = 0;
            last_key = Some(item_key);
        }
        rank += 1;
        if rank > per_item {
            continue;
        }
        rows.push(json!([
            k.0, k.1, k.2, k.3, k.4, v.0, v.1, v.2, rank, null, null, null
        ]));
    }
    rows.truncate(take);
    let newest = from_vault.iter().map(|e| e.time.clone()).max();
    let oldest = from_vault.iter().map(|e| e.time.clone()).min();
    rows.push(json!([
        null,
        null,
        null,
        null,
        null,
        null,
        null,
        null,
        null,
        from_vault.len(),
        oldest,
        newest
    ]));
    json!({"tables": [{"name": "PrimaryResult", "columns": [
        {"name": "Use"}, {"name": "Item"}, {"name": "ObjectId"}, {"name": "AppId"}, {"name": "Upn"},
        {"name": "Uses"}, {"name": "LastUse"}, {"name": "Managed"}, {"name": "Rank"},
        {"name": "VaultEvents"}, {"name": "Oldest"}, {"name": "Newest"}
    ], "rows": rows}]})
}

/// Diagnostic settings sending audit logs to the workspace `name`.
pub(crate) fn settings_to(name: &str, dedicated: bool) -> serde_json::Value {
    json!({"value": [{"properties": {
        "workspaceId": format!("/subscriptions/sub-a/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/{name}"),
        "logAnalyticsDestinationType": if dedicated { json!("Dedicated") } else { json!(null) },
        "logs": [{"categoryGroup": "audit", "enabled": true}]
    }}]})
}

pub(crate) fn audit_settings(dedicated: bool) -> serde_json::Value {
    json!({"value": [{"properties": {
        "workspaceId": "/subscriptions/sub-a/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/logs",
        "logAnalyticsDestinationType": if dedicated { json!("Dedicated") } else { json!(null) },
        "logs": [{"categoryGroup": "audit", "enabled": true}]
    }}]})
}

/// A diagnostic setting that sends audit logs to a storage account only,
/// which the audit view can't read but still counts as kept.
pub(crate) fn storage_audit_settings() -> serde_json::Value {
    json!({"value": [{"properties": {
        "storageAccountId": "/subscriptions/sub-a/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/logs",
        "logs": [{"category": "AuditEvent", "enabled": true}]
    }}]})
}

/// Config pointing sign-in at `idp` and ARM at `arm`.
pub(crate) fn config_with_arm(idp: &MockIdp, arm: &MockArm) -> Config {
    let authority = idp.authority();
    let arm_url = arm.url();
    Config::from_lookup(move |k| {
        Some(match k {
            "ENTRA_TENANT_ID" => TENANT.to_owned(),
            "ENTRA_CLIENT_ID" => CLIENT_ID.to_owned(),
            "ENTRA_CLIENT_SECRET" => CLIENT_SECRET.to_owned(),
            "ENTRA_AUTHORITY_HOST" => authority.clone(),
            "KEYRING_TEST_MANAGEMENT_URL" => arm_url.clone(),
            "APP_BASE_URL" => "http://localhost:3000".to_owned(),
            "SESSION_SECRET" => "0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
            _ => return nowhere(k),
        })
    })
    .expect("test config")
}

/// Everything a page test needs: mock IdP, ARM and Key Vault, and a
/// signed-in session.
pub(crate) struct World {
    pub app: axum::Router,
    pub state: keyring::AppState,
    pub cookie: String,
    pub csrf: String,
    pub kv: keyvault::MockKeyVault,
    pub arm: MockArm,
    pub idp: MockIdp,
}

/// The usual world, with the cross-vault reads held to `limits`.
pub(crate) async fn world_within(limits: keyring::azure::fanout::Limits) -> World {
    world_over(keyvault::start().await, &[], Some(limits)).await
}

pub(crate) async fn world_with(extra: &[(&'static str, &'static str)]) -> World {
    world_over(keyvault::start().await, extra, None).await
}

/// A world whose Key Vault mock serves each named vault from its own
/// state, with the cross-vault reads held to `limits`. `kv` in the result
/// is the first vault.
pub(crate) async fn world_of_vaults(
    vaults: Vec<(&'static str, Arc<keyvault::KvState>)>,
    limits: keyring::azure::fanout::Limits,
) -> World {
    let names: Vec<&str> = vaults.iter().map(|(n, _)| *n).collect();
    let rows = names.iter().map(|n| vault_row(n, "sub-a", true)).collect();
    let w = world_over(keyvault::start_several(vaults).await, &[], Some(limits)).await;
    *w.arm.state.vaults.lock().unwrap() = rows;
    w
}

/// A world over several vaults, as [`world_of_vaults`], with `extra`
/// settings and the standard cross-vault limits.
pub(crate) async fn world_of_vaults_with(
    vaults: Vec<(&'static str, Arc<keyvault::KvState>)>,
    extra: &[(&'static str, &'static str)],
) -> World {
    let rows = vaults
        .iter()
        .map(|(n, _)| vault_row(n, "sub-a", true))
        .collect();
    let w = world_over(keyvault::start_several(vaults).await, extra, None).await;
    *w.arm.state.vaults.lock().unwrap() = rows;
    w
}

async fn world_over(
    kv: keyvault::MockKeyVault,
    extra: &[(&'static str, &'static str)],
    limits: Option<keyring::azure::fanout::Limits>,
) -> World {
    world_over_with(kv, extra, limits, |_| {}).await
}

/// A world whose config gets `extra` settings (owned values) and then
/// `tweak`, before the app state is built.
pub(crate) async fn world_configured(
    extra: Vec<(&'static str, String)>,
    tweak: impl FnOnce(&mut Config),
) -> World {
    let leaked: Vec<(&'static str, &'static str)> = extra
        .into_iter()
        .map(|(k, v)| (k, &*Box::leak(v.into_boxed_str())))
        .collect();
    world_over_with(keyvault::start().await, &leaked, None, tweak).await
}

async fn world_over_with(
    kv: keyvault::MockKeyVault,
    extra: &[(&'static str, &'static str)],
    limits: Option<keyring::azure::fanout::Limits>,
    tweak: impl FnOnce(&mut Config),
) -> World {
    let idp = start_idp().await;
    let arm = start_arm().await;
    let mut env: std::collections::HashMap<&'static str, String> =
        std::collections::HashMap::from([
            ("ENTRA_TENANT_ID", TENANT.to_owned()),
            ("ENTRA_CLIENT_ID", CLIENT_ID.to_owned()),
            ("ENTRA_CLIENT_SECRET", CLIENT_SECRET.to_owned()),
            ("ENTRA_AUTHORITY_HOST", idp.authority()),
            ("KEYRING_TEST_MANAGEMENT_URL", arm.url()),
            ("KEYRING_TEST_KEYVAULT_URL", kv.url()),
            ("KEYRING_TEST_LOGANALYTICS_URL", arm.url()),
            ("APP_BASE_URL", "http://localhost:3000".to_owned()),
            (
                "SESSION_SECRET",
                "0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
            ),
        ]);
    for (k, v) in extra {
        env.insert(k, (*v).to_owned());
    }
    let mut config =
        Config::from_lookup(|k| env.get(k).cloned().or_else(|| nowhere(k))).expect("test config");
    tweak(&mut config);
    let (state, app, cookie) = signed_in_app_with(config, limits);
    let id = cookie.split('=').nth(1).unwrap().to_owned();
    let session = state.sessions.get(&id).unwrap();
    session.select_vault("kv-test".into());
    let csrf = session.csrf_token();
    World {
        app,
        state,
        cookie,
        csrf,
        kv,
        arm,
        idp,
    }
}

pub(crate) async fn world() -> World {
    world_with(&[]).await
}

impl World {
    pub(crate) async fn get(&self, path: &str) -> axum::http::Response<axum::body::Body> {
        use tower::ServiceExt;
        let req = axum::http::Request::get(path)
            .header("cookie", &self.cookie)
            .body(axum::body::Body::empty())
            .unwrap();
        self.app.clone().oneshot(req).await.unwrap()
    }

    /// The page an answer leads to, with the message it left for it. The
    /// answer's own page when it isn't a redirect.
    pub(crate) async fn landed(&self, res: axum::http::Response<axum::body::Body>) -> String {
        use tower::ServiceExt;
        if res.status() != axum::http::StatusCode::SEE_OTHER {
            return body_text(res).await;
        }
        let flash = flash_cookie(&res).unwrap_or_default();
        let req = axum::http::Request::get(location(&res))
            .header("cookie", format!("{}; {flash}", self.cookie))
            .body(axum::body::Body::empty())
            .unwrap();
        body_text(self.app.clone().oneshot(req).await.unwrap()).await
    }

    /// POST a form. `csrf` is added automatically.
    pub(crate) async fn post(
        &self,
        path: &str,
        fields: &[(&str, &str)],
    ) -> axum::http::Response<axum::body::Body> {
        use tower::ServiceExt;
        let mut all = vec![("csrf", self.csrf.as_str())];
        all.extend_from_slice(fields);
        let body: String = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(all)
            .finish();
        let req = axum::http::Request::post(path)
            .header("origin", "http://localhost:3000")
            .header("cookie", &self.cookie)
            // Read only with KEYRING_TRUSTED_PROXY_HOPS set.
            .header("x-forwarded-for", "203.0.113.7")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(axum::body::Body::from(body))
            .unwrap();
        self.app.clone().oneshot(req).await.unwrap()
    }

    /// Open the form at `path`, then post it with `fields` and the stamp of
    /// what it was filled in from, as a browser does.
    pub(crate) async fn post_seen(
        &self,
        path: &str,
        fields: &[(&str, &str)],
    ) -> axum::http::Response<axum::body::Body> {
        let (_, html) = self.page(path).await;
        let seen = hidden_value(&html, "seen").unwrap_or_default();
        let mut all = vec![("seen", seen.as_str())];
        all.extend_from_slice(fields);
        self.post(path, &all).await
    }

    /// GET and return status and body text.
    pub(crate) async fn page(&self, path: &str) -> (StatusCode, String) {
        let res = self.get(path).await;
        let status = res.status();
        (status, body_text(res).await)
    }
}

pub(crate) async fn body_bytes(res: axum::http::Response<axum::body::Body>) -> Vec<u8> {
    use http_body_util::BodyExt;
    res.into_body().collect().await.unwrap().to_bytes().to_vec()
}

pub(crate) async fn body_text(res: axum::http::Response<axum::body::Body>) -> String {
    use http_body_util::BodyExt;
    String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
}

pub(crate) fn location(res: &axum::http::Response<axum::body::Body>) -> String {
    res.headers()
        .get("location")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default()
}

/// The test certificate (public part only), shared with the unit tests.
pub(crate) const TEST_CERT_PEM: &str = include_str!("../fixtures/test-cert.pem");

/// First CERTIFICATE block in a PEM string, decoded.
pub(crate) fn pem_first_cert(pem: &str) -> Option<Vec<u8>> {
    keyring::x509::pem_blocks(pem, "CERTIFICATE")
        .into_iter()
        .next()
}

/// The certificate in `pem`, valid from `from` to `to` rather than on the
/// dates it was made with. The signature no longer matches, and nothing here checks it.
pub(crate) fn dated_cert(pem: &str, from: i64, to: i64) -> Option<Vec<u8>> {
    let mut der = pem_first_cert(pem)?;
    // Both dates are a UTCTime (tag 0x17) of 13 characters, YYMMDDHHMMSSZ.
    let mut at = 0;
    for t in [from, to] {
        at += der[at..].windows(2).position(|w| w == [0x17, 13])? + 2;
        let utc: String = keyring::dates::rfc3339(t)
            .chars()
            .skip(2)
            .filter(|c| c.is_ascii_digit() || *c == 'Z')
            .collect();
        der[at..at + 13].copy_from_slice(utc.as_bytes());
    }
    Some(der)
}

/// One part of a multipart form.
pub(crate) enum Part<'a> {
    Text(&'a str, &'a str),
    File(&'a str, &'a str, &'a [u8]),
}

impl World {
    /// POST a multipart form. `csrf` is added automatically.
    pub(crate) async fn post_multipart(
        &self,
        path: &str,
        parts: &[Part<'_>],
    ) -> axum::http::Response<axum::body::Body> {
        self.post_multipart_with_csrf(&self.csrf, path, parts).await
    }

    /// The same, with a wait between each piece, as over a network. A body
    /// that is all there at once is read past the size limit before any field
    /// of it is seen.
    pub(crate) async fn post_multipart_slowly(
        &self,
        path: &str,
        parts: &[Part<'_>],
    ) -> axum::http::Response<axum::body::Body> {
        self.send_multipart(&self.csrf, path, parts, true).await
    }

    /// POST a multipart form with a given form token.
    pub(crate) async fn post_multipart_with_csrf(
        &self,
        csrf: &str,
        path: &str,
        parts: &[Part<'_>],
    ) -> axum::http::Response<axum::body::Body> {
        self.send_multipart(csrf, path, parts, false).await
    }

    async fn send_multipart(
        &self,
        csrf: &str,
        path: &str,
        parts: &[Part<'_>],
        slowly: bool,
    ) -> axum::http::Response<axum::body::Body> {
        use tower::ServiceExt;
        let boundary = "keyringtestboundary7d1f";
        let mut body: Vec<u8> = Vec::new();
        let push_text = |name: &str, value: &str, body: &mut Vec<u8>| {
            body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n").as_bytes());
        };
        push_text("csrf", csrf, &mut body);
        for p in parts {
            match p {
                Part::Text(n, v) => push_text(n, v, &mut body),
                Part::File(n, file_name, bytes) => {
                    body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{n}\"; filename=\"{file_name}\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes());
                    body.extend_from_slice(bytes);
                    body.extend_from_slice(b"\r\n");
                }
            }
        }
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        let req = axum::http::Request::post(path)
            .header("origin", "http://localhost:3000")
            .header("cookie", &self.cookie)
            .header(
                "content-type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(axum::body::Body::new(Pieces {
                rest: body.into(),
                slowly,
                waited: false,
            }))
            .unwrap();
        self.app.clone().oneshot(req).await.unwrap()
    }
}

/// A body that arrives a piece at a time, as an upload does over a network.
struct Pieces {
    rest: axum::body::Bytes,
    slowly: bool,
    waited: bool,
}

impl axum::body::HttpBody for Pieces {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        if self.slowly && !self.waited {
            self.waited = true;
            cx.waker().wake_by_ref();
            return std::task::Poll::Pending;
        }
        self.waited = false;
        let n = self.rest.len().min(1_000);
        let piece = self.rest.split_to(n);
        std::task::Poll::Ready((n > 0).then(|| Ok(hyper::body::Frame::data(piece))))
    }
}

/// Pull `name="field" value="..."` out of a page.
pub(crate) fn hidden_value(html: &str, field: &str) -> Option<String> {
    let marker = format!("name=\"{field}\" value=\"");
    let start = html.find(&marker)? + marker.len();
    let end = html[start..].find('"')? + start;
    Some(html[start..end].to_owned())
}

/// Email settings as `KEYRING_NOTIFY_*` would set them, for tests that need
/// `allowed_domains` without starting the sender. No managed identity is
/// set, so nothing is ever sent.
pub(crate) fn world_notify_settings() -> keyring::config::NotifySettings {
    keyring::config::NotifySettings {
        endpoint: "https://keyring-mail.australia.communication.azure.com".into(),
        sender: keyring::notify::Address::parse("DoNotReply@mail.example.com").unwrap(),
        admins: Vec::new(),
        allowed_domains: None,
        types: Vec::new(),
        audit_recipients: false,
        owner_on_read: false,
        per_hour: 10,
        burst_threshold: 50,
        tuning: keyring::notify::sender::Tuning::default(),
        eventgrid_audience: None,
        eventgrid_subscriptions: None,
        hook_tuning: keyring::notify::expiry::HookTuning::default(),
        health_tuning: keyring::notify::health::Tuning::default(),
    }
}

/// A Defender for Key Vault alert row, as the alerts query projects it.
pub(crate) fn defender_alert(
    vault: &str,
    sub: &str,
    severity: &str,
    status: &str,
) -> serde_json::Value {
    json!({
        "subscriptionId": sub,
        "alertType": "KV_ListGetAnomaly",
        "displayName": "Suspicious secret listing and query in a key vault",
        "severity": severity,
        "status": status,
        "timeGenerated": "2026-11-20T03:04:05.123Z",
        "intent": "CredentialAccess",
        "compromisedEntity": vault,
        "alertUri": "https://portal.azure.com/#blade/Microsoft_Azure_Security_AzureDefenderForData/AlertBlade/alertId/1",
        "resourceIdentifiers": [
            {"type": "AzureResource", "azureResourceId": format!("/subscriptions/{sub}/resourceGroups/rg-{vault}/providers/Microsoft.KeyVault/vaults/{vault}")}
        ]
    })
}

/// A Defender plan row for the pricings query.
pub(crate) fn defender_plan(sub: &str, tier: &str) -> serde_json::Value {
    json!({"subscriptionId": sub, "pricingTier": tier})
}

/// Captures bytes written by a `tracing_subscriber` layer during log tests.
#[derive(Clone, Default)]
pub(crate) struct LogCapture(pub(crate) Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogCapture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogCapture {
    type Writer = LogCapture;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

impl LogCapture {
    pub(crate) fn take(&self) -> String {
        String::from_utf8(std::mem::take(&mut *self.0.lock().unwrap())).unwrap()
    }

    pub(crate) fn take_events(&self) -> Vec<serde_json::Value> {
        self.take()
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).expect("every line is JSON"))
            .filter(|v| v["kind"] == "audit")
            .collect()
    }

    pub(crate) fn one_event(&self, what: &str) -> serde_json::Value {
        let mut events = self.take_events();
        assert_eq!(events.len(), 1, "{what}: {events:#?}");
        events.remove(0)
    }
}

/// The one-time message a redirect sets, as a cookie to send back.
pub(crate) fn flash_cookie(res: &axum::http::Response<axum::body::Body>) -> Option<String> {
    res.headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
        .find(|c| c.starts_with("keyring_flash="))
}
