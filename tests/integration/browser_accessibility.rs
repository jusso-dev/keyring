//! Run with scripts/accessibility.sh. Only the mock app listens on loopback.
//! Feed the browser rendered fixtures over stdin. Never persist page bodies.
use crate::{bug_history_props::Rng, hardening, route_sweep, support};
use std::process::{Command, Stdio};

async fn fixtures(state: &str) -> Vec<(String, String)> {
    let mut w = support::world_with(&[
        ("KEYRING_PROTECTIVE_MARKING", "OFFICIAL: Sensitive"),
        ("KEYRING_SHARING", "true"),
    ])
    .await;
    if state != "empty" {
        w = hardening::seed(w).await;
        *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    }
    if state == "denied" {
        *w.kv.state.fail.lock().unwrap() = Some((403, "Forbidden"));
    }
    let mut rng = Rng::from_env(42);
    let mut pages = Vec::new();
    let mut tried = 0;
    // Read before posting. Exercise early rejections, then let empty forms
    // reach their handlers. The only writes are to disposable stand-ins.
    for method in ["GET", "POST-invalid", "POST-empty"] {
        let post = method != "GET";
        for (pattern, reads, writes) in route_sweep::routes() {
            if (post && !writes) || (!post && !reads) {
                continue;
            }
            // Keep the session alive for the rest of the requests.
            if method == "POST-empty" && matches!(pattern.as_str(), "/auth/lock" | "/auth/sign-out")
            {
                continue;
            }
            let path = route_sweep::fill(&mut rng, &pattern, true);
            let res = match method {
                "GET" => w.get(&path).await,
                "POST-invalid" => w.post(&path, &[("csrf", "invalid")]).await,
                _ => w.post(&path, &[]).await,
            };
            tried += 1;
            let name = format!("{state} {method} {pattern}");
            assert!(!res.status().is_server_error(), "{name} {}", res.status());
            let mime = res
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            if mime.starts_with("text/html") {
                let body = support::body_text(res).await;
                assert_eq!(
                    body.matches("class=\"protective-marking\"").count(),
                    2,
                    "{name}"
                );
                pages.push((name, body));
            } else if mime.starts_with("text/csv") {
                assert!(
                    support::body_text(res)
                        .await
                        .starts_with("Protective marking,OFFICIAL: Sensitive\r\n"),
                    "{name}"
                );
            }
        }
    }
    println!("{state}: {tried} requests, {} HTML responses", pages.len());
    assert!(pages.len() > 50);
    pages
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Playwright Chromium, axe-core and pdftotext"]
async fn browser_accessibility() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let w = support::world_configured(
        vec![
            ("APP_BASE_URL", base.clone()),
            ("KEYRING_PROTECTIVE_MARKING", "OFFICIAL: Sensitive".into()),
        ],
        |_| {},
    )
    .await;
    w.kv.state.put("db-password", "synthetic-reveal-marker");
    for i in 0..48 {
        w.kv.state.put(&format!("inventory-{i:02}"), "synthetic");
    }
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    let app = w.app.clone();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut pages = Vec::new();
    for state in ["populated", "empty", "denied"] {
        pages.extend(fixtures(state).await);
    }
    let mut child = Command::new("node")
        .arg("scripts/accessibility.mjs")
        .arg(base)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    serde_json::to_writer(child.stdin.take().unwrap(), &pages).unwrap();
    let status = child.wait().unwrap();
    server.abort();
    assert!(status.success());
}
