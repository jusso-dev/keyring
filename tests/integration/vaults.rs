//! Vault discovery with a mock Resource Graph.

use crate::support;

use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use http_body_util::BodyExt;
use serde_json::json;
use tower::ServiceExt;

struct Harness {
    app: axum::Router,
    cookie: String,
    arm: support::MockArm,
    csrf: String,
    _idp: support::MockIdp,
}

async fn harness() -> Harness {
    let idp = support::start_idp().await;
    let arm = support::start_arm().await;
    let (state, app, cookie) = support::signed_in_app(support::config_with_arm(&idp, &arm));
    let id = cookie.split('=').nth(1).unwrap();
    let csrf = state.sessions.get(id).unwrap().csrf_token();
    Harness {
        app,
        cookie,
        arm,
        csrf,
        _idp: idp,
    }
}

impl Harness {
    async fn get(&self, path: &str) -> Response<Body> {
        let req = Request::get(path)
            .header("cookie", &self.cookie)
            .body(Body::empty())
            .unwrap();
        self.app.clone().oneshot(req).await.unwrap()
    }

    async fn post(&self, path: &str, form: &str) -> Response<Body> {
        let req = Request::post(path)
            .header("origin", "http://localhost:3000")
            .header("cookie", &self.cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(form.to_owned()))
            .unwrap();
        self.app.clone().oneshot(req).await.unwrap()
    }
}

async fn text(res: Response<Body>) -> String {
    String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
}

fn seed(h: &Harness) {
    *h.arm.state.vaults.lock().unwrap() = vec![
        support::vault_row("kv-prod", "sub-a", true),
        support::vault_row("kv-test", "sub-b", false),
        support::vault_row("kv-data", "sub-a", true),
    ];
    *h.arm.state.subscriptions.lock().unwrap() = vec![
        json!({"id": "/subscriptions/sub-a", "subscriptionId": "sub-a", "name": "Production"}),
        json!({"id": "/subscriptions/sub-b", "subscriptionId": "sub-b", "name": "Testing"}),
    ];
}

#[tokio::test]
async fn lists_vaults_from_several_subscriptions() {
    let h = harness().await;
    seed(&h);
    let res = h.get("/vaults").await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = text(res).await;
    for v in ["kv-prod", "kv-test", "kv-data", "Production", "Testing"] {
        assert!(html.contains(v), "{v}");
    }
    assert!(html.contains("Azure RBAC"));
    assert!(html.contains("Access policies"));
    assert!(html.contains("You can see 3 vaults"));
    // Sorted by name.
    let a = html.find("kv-data").unwrap();
    let b = html.find("kv-prod").unwrap();
    let c = html.find("kv-test").unwrap();
    assert!(a < b && b < c);
    // Queries went to Resource Graph with the user's OBO management token.
    let bearers = h.arm.state.bearers.lock().unwrap().clone();
    assert!(bearers.iter().all(|b| {
        b.starts_with("Bearer obo:https://management.azure.com/.default:for:user-api-token")
    }));
}

#[tokio::test]
async fn filters_by_name_subscription_and_tag() {
    let h = harness().await;
    seed(&h);
    let html = text(h.get("/vaults?q=prod").await).await;
    assert!(html.contains("kv-prod") && !html.contains(">kv-test<"));
    let html = text(h.get("/vaults?subscription=sub-b").await).await;
    assert!(html.contains(">kv-test<") && !html.contains(">kv-prod<"));
    let html = text(h.get("/vaults?tag=env%3Dstaging").await).await;
    assert!(html.contains("No vaults match"));
    // The search box is wired for filter-as-you-type.
    assert!(html.contains("data-live-filter=\"vault-table\""));
}

#[tokio::test]
async fn pages_through_more_than_1000_vaults() {
    let h = harness().await;
    let rows: Vec<_> = (0..2500)
        .map(|i| support::vault_row(&format!("kv{i:05}"), "sub-a", true))
        .collect();
    *h.arm.state.vaults.lock().unwrap() = rows;
    let html = text(h.get("/vaults").await).await;
    assert!(html.contains("You can see 2500 vaults"));
    // Three Resource Graph pages of up to 1000, with the skip token passed on.
    let reqs = h.arm.state.requests.lock().unwrap().clone();
    let vault_reqs: Vec<_> = reqs
        .iter()
        .filter(|r| r["query"].as_str().unwrap().contains("keyvault"))
        .collect();
    assert_eq!(vault_reqs.len(), 3);
    assert!(vault_reqs[0]["options"].get("$skipToken").is_none());
    assert_eq!(vault_reqs[1]["options"]["$skipToken"], "skip-1000");
    assert_eq!(vault_reqs[2]["options"]["$skipToken"], "skip-2000");
    // The page shows the first 200 and links to the next page.
    assert!(html.contains("Page 1 of 13"));
    assert!(html.contains("kv00000") && !html.contains("kv00200"));
    let html = text(h.get("/vaults?page=13").await).await;
    assert!(html.contains("kv02499") && html.contains("Page 13 of 13"));
}

#[tokio::test]
async fn no_vaults_shows_a_friendly_explanation() {
    let h = harness().await;
    let html = text(h.get("/vaults").await).await;
    assert!(html.contains("You can't see any vaults yet"));
    assert!(html.contains("Reader role"));
}

#[tokio::test]
async fn resource_graph_errors_are_explained() {
    let h = harness().await;
    *h.arm.state.fail.lock().unwrap() = Some((403, "AuthorizationFailed"));
    let res = h.get("/vaults").await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let html = text(res).await;
    assert!(html.contains("Reader role on the subscription or resource group"));
    assert!(!html.contains("mock failure"));

    *h.arm.state.fail.lock().unwrap() = Some((429, "RateLimiting"));
    let res = h.get("/vaults").await;
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn picking_a_vault_is_remembered_in_the_session() {
    let h = harness().await;
    seed(&h);
    let res = h
        .post("/vaults/select", &format!("csrf={}&name=kv-prod", h.csrf))
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    // The side nav and the header follow the vault last chosen.
    let html = text(h.get("/vaults").await).await;
    assert!(html.contains("<strong>kv-prod</strong>"));
    assert!(html.contains("href=\"/v/kv-prod/secrets\""));
}

#[tokio::test]
async fn picking_rejects_bad_names_and_forged_forms() {
    let h = harness().await;
    let res = h
        .post(
            "/vaults/select",
            &format!("csrf={}&name=evil.com%2F", h.csrf),
        )
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = h.post("/vaults/select", "csrf=forged&name=kv-prod").await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let html = text(h.get("/vaults").await).await;
    assert!(html.contains("Choose a vault"));
}

#[tokio::test]
async fn picking_a_vault_not_in_the_list_is_refused() {
    let h = harness().await;
    seed(&h);
    let res = h
        .post("/vaults/select", &format!("csrf={}&name=kv-gone", h.csrf))
        .await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let html = text(res).await;
    assert!(html.contains("That vault isn"));
    assert!(html.contains("href=\"/vaults\">Choose a vault</a>"));
    let html = text(h.get("/vaults").await).await;
    assert!(
        html.contains("Choose a vault") && !html.contains("kv-gone"),
        "nothing was stored"
    );
}

/// A role on what is in a vault doesn't let Azure list the vault, so it can
/// be opened by its name, with an empty list and beside a full one.
#[tokio::test]
async fn a_vault_that_isnt_listed_opens_by_its_name() {
    let w = support::world().await;
    for listed in [false, true] {
        if listed {
            *w.arm.state.vaults.lock().unwrap() =
                vec![support::vault_row("kv-other", "sub-a", true)];
        }
        let (status, html) = w.page("/vaults").await;
        assert_eq!(status, StatusCode::OK);
        crate::accessibility::page_basics(&html, "/vaults");
        assert_eq!(html.matches("name=\"open\"").count(), 1, "{html}");
        assert!(!html.contains("id=\"open-error\""));

        let res = w.get("/vaults?open=+KV-Test+").await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(support::location(&res), "/v/kv-test/secrets");

        for bad in [
            // Nothing typed.
            "",
            "kv--x",
            "9lives",
            "ab",
            "%2F%2Fevil.example",
            "kv.evil.example",
        ] {
            let (status, html) = w.page(&format!("/vaults?open={bad}")).await;
            assert_eq!(status, StatusCode::OK, "{bad}");
            assert!(html.contains("id=\"open-error\""), "{bad}");
            crate::accessibility::page_basics(&html, "/vaults");
        }
    }
}

/// The names come from a query of their own. Without one the ID stands in, in
/// the filter as in the list.
#[tokio::test]
async fn a_subscription_without_a_name_is_offered_by_its_id() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![
        support::vault_row("kv-named", "sub-a", true),
        support::vault_row("kv-other", "sub-b", true),
    ];
    *w.arm.state.subscriptions.lock().unwrap() = vec![
        json!({"id": "/subscriptions/sub-a", "subscriptionId": "sub-a", "name": "Production"}),
    ];
    let (_, html) = w.page("/vaults").await;
    for (id, shown) in [("sub-a", "Production"), ("sub-b", "sub-b")] {
        let option = html
            .split("<option value=\"")
            .find(|o| o.starts_with(&format!("{id}\"")))
            .unwrap_or_else(|| panic!("{id}: {html}"));
        assert!(option.contains(&format!(">{shown}</option>")), "{option}");
    }
}

/// How often Azure has been asked for the vaults.
fn asked(w: &support::World) -> usize {
    let requests = w.arm.state.requests.lock().unwrap();
    let list = keyring::azure::vaults::VAULTS_QUERY;
    requests.iter().filter(|r| r["query"] == list).count()
}

async fn three_vaults() -> support::World {
    let kv = |name| {
        let state = std::sync::Arc::new(support::keyvault::KvState::default());
        state.put("db-password", "x");
        (name, state)
    };
    support::world_of_vaults_with(vec![kv("kv-one"), kv("kv-two"), kv("kv-new")], &[]).await
}

/// Azure answers each person 15 queries in five seconds, so going from page
/// to page mustn't list the vaults for each. The pages about the vaults
/// themselves ask every time, and what they were told is what the rest use.
#[tokio::test]
async fn going_from_page_to_page_lists_the_vaults_once() {
    let w = three_vaults().await;
    let browse = [
        "/",
        "/search?q=db",
        "/expiry",
        "/expiry/age",
        "/v/kv-one/secrets",
        "/v/kv-one/secrets/db-password",
        "/v/kv-two/secrets/db-password",
        "/v/kv-two/keys",
        "/v/kv-two/access",
        "/audit?report=refused",
    ];
    for path in browse.iter().chain(&browse) {
        let (status, _) = w.page(path).await;
        assert_eq!(status, StatusCode::OK, "{path}");
    }
    assert_eq!(asked(&w), 1);
    for (n, path) in ["/vaults", "/vault-health", "/reports/executive", "/vaults"]
        .iter()
        .enumerate()
    {
        w.page(path).await;
        assert_eq!(asked(&w), 2 + n, "{path}");
    }
    w.page("/search?q=db").await;
    assert_eq!(asked(&w), 5, "what /vaults was told is used");
    // A role turned on may show more vaults. My access is where that's seen.
    w.page("/v/kv-one/my-access").await;
    let before = asked(&w);
    w.page("/search?q=db").await;
    assert!(asked(&w) == before && before > 5, "{before}");
}

/// A vault that Azure lists only now can be used at once where it is named,
/// and everywhere once somebody looks at the list of vaults.
#[tokio::test]
async fn a_new_vault_is_found_before_the_kept_list_is_old() {
    let w = three_vaults().await;
    let all = w.arm.state.vaults.lock().unwrap().clone();
    let hide = |all: &[serde_json::Value]| -> Vec<serde_json::Value> {
        all.iter()
            .filter(|v| v["name"] != "kv-new")
            .cloned()
            .collect()
    };
    let finds_it = |html: &str| html.contains("href=\"/v/kv-new/secrets/db-password\"");
    *w.arm.state.vaults.lock().unwrap() = hide(&all);
    assert!(!finds_it(&w.page("/search?q=db").await.1));
    *w.arm.state.vaults.lock().unwrap() = all;
    // By name, it is there. The search across all of them is as it was.
    let (_, html) = w.page("/search?q=db&vault=kv-new").await;
    assert!(finds_it(&html), "{html}");
    assert!(
        finds_it(&w.page("/search?q=db").await.1),
        "and kept from then on"
    );
}

/// Nothing that is less than the whole answer is kept.
#[tokio::test]
async fn only_a_good_list_of_vaults_is_kept() {
    let w = three_vaults().await;
    let all = w.arm.state.vaults.lock().unwrap().clone();
    // Refused, and then none at all: a role given just now changes both.
    *w.arm.state.fail.lock().unwrap() = Some((403, "AuthorizationFailed"));
    let (status, _) = w.page("/search?q=db").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    *w.arm.state.fail.lock().unwrap() = None;
    w.arm.state.vaults.lock().unwrap().clear();
    let (_, html) = w.page("/search?q=db").await;
    assert!(!html.contains("db-password</a>"), "{html}");
    *w.arm.state.vaults.lock().unwrap() = all;
    let (_, html) = w.page("/search?q=db").await;
    assert!(
        html.contains("href=\"/v/kv-one/secrets/db-password\""),
        "{html}"
    );
}

/// Somebody with a role on a secret and none on its vault, as a share gives:
/// Azure lists them no such vault. Its page wants the list for several things,
/// and asks once for them all.
#[tokio::test]
async fn a_page_of_a_vault_azure_doesnt_list_asks_for_the_list_once() {
    for listed in [vec![], vec![support::vault_row("kv-two", "sub-a", true)]] {
        let w = support::world_with(&[("KEYRING_SHARING", "true")]).await;
        w.kv.state.put("db-password", "x");
        w.kv.state.add_cert("web-tls", true, "UEZY");
        w.kv.state.add_key_with("app-key", "RSA", |_| {});
        *w.arm.state.vaults.lock().unwrap() = listed;
        *w.arm.state.graph_delay.lock().unwrap() = std::time::Duration::from_millis(50);
        for (n, path) in [
            "/v/kv-test/secrets/db-password",
            "/v/kv-test/certificates/web-tls",
            "/v/kv-test/keys/app-key",
            "/v/kv-test/secrets",
        ]
        .iter()
        .enumerate()
        {
            let (status, _) = w.page(path).await;
            assert_eq!(status, StatusCode::OK, "{path}");
            assert_eq!(asked(&w), n + 1, "{path}");
        }
    }
}

/// Opened together with nothing kept yet, pages that each want the list for
/// several things ask for it once between them.
#[tokio::test]
async fn pages_opened_together_list_the_vaults_once() {
    let w = three_vaults().await;
    *w.arm.state.graph_delay.lock().unwrap() = std::time::Duration::from_millis(150);
    let page = |path: &'static str| w.page(path);
    let (a, b, c, d) = tokio::join!(
        page("/v/kv-one/secrets/db-password"),
        page("/v/kv-two/secrets/db-password"),
        page("/v/kv-new/secrets/db-password"),
        page("/search?q=db"),
    );
    for (status, html) in [a, b, c, d] {
        assert_eq!(status, StatusCode::OK, "{html}");
    }
    assert_eq!(asked(&w), 1);
    // The one that asked got no answer: the others ask for themselves, and
    // not one after another.
    let w = three_vaults().await;
    *w.arm.state.graph_delay.lock().unwrap() = std::time::Duration::from_secs(2);
    *w.arm.state.fail.lock().unwrap() = Some((403, "AuthorizationFailed"));
    let started = std::time::Instant::now();
    let search = || w.page("/search?q=db");
    let _ = tokio::join!(search(), search(), search(), search(), search());
    assert_eq!(asked(&w), 5);
    let took = started.elapsed();
    assert!(took < std::time::Duration::from_secs(8), "{took:?}");
}

/// The vault that the menu is on is marked in the list, and no other is.
#[tokio::test]
async fn only_the_vault_you_are_in_is_current() {
    let w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = vec![
        support::vault_row("KV-Test", "sub-a", true),
        support::vault_row("kv-other", "sub-a", true),
    ];
    let badge = "<span class=\"badge\">Current</span>";
    // However its name is written in the address.
    for (path, name) in [("kv-test", "KV-Test"), ("KV-OTHER", "kv-other")] {
        w.page(&format!("/v/{path}/secrets")).await;
        let (_, html) = w.page("/vaults").await;
        let row = html
            .split("<tr")
            .find(|r| r.contains(&format!(">{name}</a>")));
        assert!(row.unwrap().contains(badge), "{html}");
        assert_eq!(html.matches(badge).count(), 1, "{html}");
    }
}

#[tokio::test]
async fn incomplete_inventory_is_not_cached_or_shown_as_complete() {
    let h = harness().await;
    *h.arm.state.page_size.lock().unwrap() = 1;
    let row = support::vault_row("kv-prefix", "sub-a", true);
    *h.arm.state.vaults.lock().unwrap() =
        vec![row.clone(), support::vault_row("kv-last", "sub-a", true)];
    for page in [
        json!({}),
        json!({"data":[row], "resultTruncated":"true"}),
        json!({"data":[row], "resultTruncated":"true", "$skipToken":""}),
        json!({"data":[row], "$skipToken":"repeated"}),
    ] {
        *h.arm.state.vault_page.lock().unwrap() = Some(page);
        let res = h.get("/vaults").await;
        assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
        assert!(!text(res).await.contains("kv-prefix"));
        assert_eq!(h.get("/expiry.csv").await.status(), StatusCode::BAD_GATEWAY);
    }
    *h.arm.state.vault_page.lock().unwrap() = None;
    assert_eq!(h.get("/vaults").await.status(), StatusCode::OK);
}

#[tokio::test]
async fn incomplete_inventory_at_page_limit_is_rejected() {
    let h = harness().await;
    *h.arm.state.page_size.lock().unwrap() = 1;
    *h.arm.state.vaults.lock().unwrap() = (0..101)
        .map(|i| support::vault_row(&format!("kv{i:05}"), "sub-a", true))
        .collect();
    assert_eq!(h.get("/vaults").await.status(), StatusCode::BAD_GATEWAY);
    h.arm.state.vaults.lock().unwrap().pop();
    let res = h.get("/vaults").await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(text(res).await.contains("kv00099"));
}
