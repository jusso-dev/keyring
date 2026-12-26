//! A handler that panics: the person gets a page, and what it panicked with,
//! which could be a value from the request, is in no log.
//!
//! In its own binary: the panic hook is the whole process's.

mod support;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use tower::ServiceExt;
use tracing_subscriber::layer::SubscriberExt;

const VALUE: &str = "V4lue-The-Handler-Held";

async fn boom() {
    panic!("couldn't read {VALUE}");
}

#[tokio::test]
async fn a_panic_is_a_page_and_its_message_is_nowhere() {
    let logs = support::LogCapture::default();
    let subscriber = tracing_subscriber::registry()
        .with(tracing_subscriber::filter::LevelFilter::TRACE)
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(logs.clone())
                .with_ansi(false),
        );
    let _guard = tracing::subscriber::set_default(subscriber);
    keyring::telemetry::quiet_panics();

    // Inside the layers every route has.
    let idp = support::start_idp().await;
    let config = support::config_with(&idp.authority(), "http://localhost:3000");
    let state = keyring::AppState::new(config);
    let routes = Router::new().route("/boom", get(boom));
    let app = keyring::routes::layers(routes, state.clone()).with_state(state);
    let res = app
        .oneshot(Request::get("/boom").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(res.headers().contains_key("content-security-policy"));
    let html = support::body_text(res).await;
    assert!(html.contains("Something went wrong"), "{html}");
    assert!(!html.contains(VALUE), "{html}");

    let logs = logs.take();
    assert!(
        logs.contains("tests/quiet_panics.rs:"),
        "where it was: {logs}"
    );
    assert!(logs.contains("status=500"), "the request's line: {logs}");
    assert!(!logs.contains(VALUE), "what it said: {logs}");

    // The program does the same, before it reads anything from anyone.
    let main = include_str!("../src/main.rs");
    let quiet = main.find("keyring::telemetry::quiet_panics();");
    assert!(quiet.expect("a call") < main.find("TcpListener::bind").unwrap());
}
