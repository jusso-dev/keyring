//! Reveal and copy. Values only on request, never logged, never cached.

use crate::support;

use axum::http::StatusCode;

const VALUE: &str = "Sup3r-S3cret-Value-<&>\"'";

#[tokio::test]
async fn detail_does_not_fetch_value_until_asked() {
    let w = support::world().await;
    w.kv.state.put("db-password", VALUE);
    let (_, html) = w.page("/v/kv-test/secrets/db-password").await;
    assert!(html.contains("Show value"));
    assert!(html.contains("action=\"/v/kv-test/secrets/db-password/reveal\""));
    assert!(w.kv.state.value_reads().is_empty());
}

#[tokio::test]
async fn reveal_is_a_post_that_works_without_js_and_is_not_cached() {
    let w = support::world().await;
    w.kv.state.put("db-password", VALUE);
    let res = w.post("/v/kv-test/secrets/db-password/reveal", &[]).await;
    assert_eq!(res.status(), StatusCode::OK);
    let cc = res
        .headers()
        .get("cache-control")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(cc.contains("no-store"), "{cc}");
    let html = support::body_text(res).await;
    // The value is in the page, HTML-escaped, inside a plain textarea, so it
    // shows with JavaScript off.
    assert!(
        html.contains("Sup3r-S3cret-Value-&#60;&#38;&#62;&#34;&#39;"),
        "{html}"
    );
    assert!(!html.contains(VALUE));
    assert!(html.contains("<textarea"));
    assert!(html.contains("data-clear-after=\"30\""));
    assert_eq!(w.kv.state.value_reads().len(), 1);
    // GET on the reveal URL doesn't reveal anything.
    let (status, _) = w.page("/v/kv-test/secrets/db-password/reveal").await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(w.kv.state.value_reads().len(), 1);
}

#[tokio::test]
async fn reveal_needs_the_form_token() {
    let w = support::world().await;
    w.kv.state.put("db-password", VALUE);
    let mut w = w;
    let real = std::mem::replace(&mut w.csrf, "forged".into());
    let res = w.post("/v/kv-test/secrets/db-password/reveal", &[]).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(w.kv.state.value_reads().is_empty());
    w.csrf = real;
}

#[tokio::test]
async fn reveal_a_specific_version() {
    let w = support::world().await;
    let v1 = w.kv.state.put("db-password", "old-value");
    w.kv.state.put("db-password", "new-value");
    let res = w
        .post("/v/kv-test/secrets/db-password/reveal", &[("version", &v1)])
        .await;
    let html = support::body_text(res).await;
    assert!(html.contains("old-value") && !html.contains("new-value"));
    assert!(html.contains(&format!("of version {v1}")));
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/reveal",
            &[("version", "../../keys")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn reveal_errors_are_explained() {
    let w = support::world().await;
    w.kv.state.put("db-password", VALUE);
    *w.kv.state.fail.lock().unwrap() = Some((403, "Forbidden"));
    let res = w.post("/v/kv-test/secrets/db-password/reveal", &[]).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let html = support::body_text(res).await;
    assert!(html.contains("Key Vault Secrets User"));
}

/// HTML turns a Windows line break into LF, and a box of one line leaves a
/// break out, so the page says that it doesn't show, or copy, quite what is
/// stored.
#[tokio::test]
async fn a_value_a_browser_would_change_says_so() {
    let login = "application/vnd.keyring.login+json;v=1";
    let of = |password: &str| {
        serde_json::json!({"url": "", "username": "sam", "password": password, "notes": "a\nb"})
            .to_string()
    };
    for (content_type, value, said) in [
        ("text/plain", "one\ntwo\n".to_owned(), false),
        ("text/plain", "one\r\ntwo".to_owned(), true),
        (login, of("hunter2"), false),
        (login, of("hunter2\n"), true),
    ] {
        for limit in [None, Some("copy-only")] {
            let w = support::world().await;
            w.kv.state.put_with("db", &value, |v| {
                v.content_type = Some(content_type.into());
                v.tags
                    .extend(limit.map(|l| ("keyring-reveal".into(), l.into())));
            });
            let html = support::body_text(w.post("/v/kv-test/secrets/db/reveal", &[]).await).await;
            assert!(html.contains("data-secret-value"), "{html}");
            let says = html.contains("A browser changes some line breaks in this value");
            assert_eq!(says, said, "{content_type}, {limit:?}: {value:?}");
        }
    }
}

#[test]
fn script_is_small_dependency_free_and_same_origin() {
    let js = include_str!("../../static/app.js");
    assert!(js.lines().count() < 450, "keep app.js small");
    assert!(js.contains("data-extend"), "values can be shown for longer");
    for banned in [
        "import ",
        "require(",
        "eval(",
        "new Function",
        "innerHTML",
        "http://",
        "https://",
        "localStorage",
        "sessionStorage",
    ] {
        assert!(!js.contains(banned), "app.js must not use {banned}");
    }
    assert!(js.contains("navigator.clipboard.writeText(\"\")"));
}

/// static/pins.js, a second script, keeps to the same rules. It may
/// use localStorage (that is its job) but nothing else that reaches out or
/// writes markup.
#[test]
fn pins_script_is_small_dependency_free_and_same_origin() {
    let js = include_str!("../../static/pins.js");
    assert!(js.lines().count() < 200, "keep pins.js small");
    for banned in [
        "import ",
        "require(",
        "eval(",
        "new Function",
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "http://",
        "https://",
        "sessionStorage",
        "fetch(",
        "cookie",
        ".href =",
        "location",
    ] {
        assert!(!js.contains(banned), "pins.js must not use {banned}");
    }
    // One storage key, and stored paths are checked before they are links.
    assert_eq!(js.matches("\"keyring.pins\"").count(), 1);
    assert!(js.contains("PATH_RE.test(e.path)"));
    assert!(js.contains("try {\n    start();"));
}

/// static/share.js (#286), the share picker, keeps to the same rules and
/// its own size limit. It may call Keyring's own picker endpoint, and
/// nothing else, and writes results with textContent only.
#[test]
fn share_script_is_small_dependency_free_and_same_origin() {
    let js = include_str!("../../static/share.js");
    assert!(js.lines().count() < 160, "keep share.js small");
    for banned in [
        "import ",
        "require(",
        "eval(",
        "new Function",
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "http://",
        "https://",
        "localStorage",
        "sessionStorage",
        "cookie",
        ".href =",
        "location",
        "onclick",
        "setAttribute(\"on",
    ] {
        assert!(!js.contains(banned), "share.js must not use {banned}");
    }
    assert_eq!(js.matches("fetch(").count(), 1, "one call, to the picker");
    assert!(
        js.contains("URL_RE.test(url"),
        "the endpoint is checked first"
    );
    assert!(js.contains("credentials: \"same-origin\""));
    assert!(js.contains("encodeURIComponent(q)"));
    assert!(js.contains("try {\n    start();"));
}

/// static/tags.js (#253), the tag rows script, keeps to the same rules and
/// its own size limit. It builds rows with createElement and textContent.
#[test]
fn tags_script_is_small_dependency_free_and_same_origin() {
    let js = include_str!("../../static/tags.js");
    assert!(js.lines().count() < 150, "keep tags.js small");
    for banned in [
        "import ",
        "require(",
        "eval(",
        "new Function",
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "http://",
        "https://",
        "localStorage",
        "sessionStorage",
        "fetch(",
        "cookie",
        "location",
        ".href",
    ] {
        assert!(!js.contains(banned), "tags.js must not use {banned}");
    }
    assert!(js.contains("document.createElement("));
    assert!(js.contains("textContent"));
}

/// static/behaviors.js, the shared interaction behaviours (menu, combobox,
/// typeahead, focus recovery), keeps to the same rules and its own size
/// limit. It reaches out to nothing and writes no markup.
#[test]
fn behaviors_script_is_small_dependency_free_and_same_origin() {
    let js = include_str!("../../static/behaviors.js");
    assert!(js.lines().count() < 300, "keep behaviors.js small");
    for banned in [
        "import ",
        "require(",
        "eval(",
        "new Function",
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "http://",
        "https://",
        "localStorage",
        "sessionStorage",
        "fetch(",
        "cookie",
        "location",
        ".href",
        "onclick",
        "setAttribute(\"on",
    ] {
        assert!(!js.contains(banned), "behaviors.js must not use {banned}");
    }
    assert!(js.contains("Behaviour after Vercel UI SDK, Apache-2.0"));
}

/// static/filter.js filters the rows of a list that are on the page already, and
/// ticks those that show.
#[test]
fn filter_script_is_small_and_reaches_nothing() {
    let js = include_str!("../../static/filter.js");
    assert!(js.lines().count() < 120, "keep filter.js small");
    for banned in [
        "import ",
        "require(",
        "eval(",
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "http://",
        "https://",
        "Storage",
        "fetch(",
        "cookie",
        ".href",
    ] {
        assert!(!js.contains(banned), "filter.js must not use {banned}");
    }
}

/// No other script ships: every file under static/ that ends in .js is one
/// of the six, and each is served. filter.js loads only on pages with a list to
/// filter, and share.js only on the Share form.
#[test]
fn only_six_scripts_ship() {
    let mut js: Vec<String> = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/static"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".js"))
        .collect();
    js.sort();
    assert_eq!(
        js,
        [
            "app.js",
            "behaviors.js",
            "filter.js",
            "pins.js",
            "share.js",
            "tags.js"
        ]
    );
}
