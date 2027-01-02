//! Delivery surfaces use the installation setting, including anonymous and error pages.
use crate::support::{body_text, world_with};
const SETTING: &str = "KEYRING_PROTECTIVE_MARKING";

#[tokio::test]
async fn markings_follow_the_installation_across_output_formats() {
    for label in [
        "",
        "UNOFFICIAL",
        "OFFICIAL",
        "OFFICIAL: Sensitive",
        "PROTECTED",
    ] {
        let w = world_with(&[(SETTING, label), ("KEYRING_SHARING", "true")]).await;
        *w.arm.state.vaults.lock().unwrap() =
            vec![crate::support::vault_row("kv-test", "sub-a", true)];
        for url in [
            "/auth/signed-out",
            "/status",
            "/about",
            "/no-such-route",
            "/reports/executive/export?white_label=true",
        ] {
            let html = body_text(w.get(url).await).await;
            let count = html.matches("class=\"protective-marking\"").count();
            assert_eq!(
                count,
                if label.is_empty() { 0 } else { 2 },
                "{url} with {label:?}"
            );
            if !label.is_empty() {
                assert_eq!(
                    html.matches(&format!("class=\"protective-marking\">{label}</"))
                        .count(),
                    2,
                    "{url}"
                );
                assert_eq!(
                    html.matches(&format!(">{label}</")).count(),
                    if url == "/about" { 3 } else { 2 },
                    "{url}"
                );
            }
        }
        for url in [
            "/expiry.csv",
            "/v/kv-test/access/review.csv",
            "/reports/executive/export?format=csv",
        ] {
            let res = w.get(url).await;
            assert!(res.status().is_success(), "{url} {}", res.status());
            let csv = body_text(res).await;
            assert_eq!(
                csv.starts_with(&format!("Protective marking,{label}\r\n")),
                !label.is_empty(),
                "{url}"
            );
        }
        for path in [
            "/reports/executive/export?format=json",
            "/v/kv-test/share/people",
        ] {
            let json: serde_json::Value =
                serde_json::from_str(&body_text(w.get(path).await).await).unwrap();
            assert_eq!(
                json.get("protective_marking").and_then(|v| v.as_str()),
                (!label.is_empty()).then_some(label)
            );
        }
    }
}

#[tokio::test]
async fn marking_survives_early_rejection_and_cannot_be_changed_by_the_request() {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;
    let marked = world_with(&[(SETTING, "PROTECTED")]).await;
    let unmarked = world_with(&[]).await;
    let request = || {
        Request::post("/auth/sign-out?protective_marking=UNOFFICIAL")
            .header("origin", "https://other.example")
            .header("x-protective-marking", "UNOFFICIAL")
            .body(Body::empty())
            .unwrap()
    };
    let (left, right) = tokio::join!(
        marked.app.oneshot(request()),
        unmarked.app.oneshot(request())
    );
    for (result, count) in [(left, 2), (right, 0)] {
        let response = result.unwrap();
        assert_eq!(response.status(), 403);
        let html = body_text(response).await;
        assert_eq!(html.matches(">PROTECTED</div>").count(), count);
        assert!(!html.contains("UNOFFICIAL"));
    }
}
