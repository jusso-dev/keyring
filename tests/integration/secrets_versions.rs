//! Versions and rollback.

use crate::support;

use axum::http::StatusCode;
use support::{body_text, location};

#[tokio::test]
async fn lists_every_version_newest_first() {
    let w = support::world().await;
    let v1 = w.kv.state.put("db-password", "one");
    let v2 =
        w.kv.state
            .put_with("db-password", "two", |v| v.enabled = false);
    let v3 = w.kv.state.put("db-password", "three");
    let (status, html) = w.page("/v/kv-test/secrets/db-password/versions").await;
    assert_eq!(status, StatusCode::OK);
    let p3 = html.find(&v3[..8]).unwrap();
    let p2 = html.find(&v2[..8]).unwrap();
    let p1 = html.find(&v1[..8]).unwrap();
    assert!(p3 < p2 && p2 < p1, "newest first");
    assert!(html.contains("Current"));
    assert!(html.contains("Disabled"));
    // Lists without reading any value.
    assert!(w.kv.state.value_reads().is_empty());
    assert!(!html.contains(">one<") && !html.contains(">three<"));
    // Older versions offer rollback; the current one doesn't.
    assert!(html.contains(&format!("rollback?version={v1}")));
    assert!(!html.contains(&format!("rollback?version={v3}")));
}

#[tokio::test]
async fn any_version_can_be_revealed_on_demand() {
    let w = support::world().await;
    let v1 = w.kv.state.put("db-password", "first-value");
    w.kv.state.put("db-password", "second-value");
    let (_, html) = w.page("/v/kv-test/secrets/db-password/versions").await;
    assert!(html.contains(&format!("name=\"version\" value=\"{v1}\"")));
    let res = w
        .post("/v/kv-test/secrets/db-password/reveal", &[("version", &v1)])
        .await;
    let html = body_text(res).await;
    assert!(html.contains("first-value"));
}

#[tokio::test]
async fn rollback_confirms_then_makes_a_new_version_with_the_old_value() {
    let w = support::world().await;
    let v1 = w.kv.state.put_with("db-password", "good", |v| {
        v.content_type = Some("text/plain".into())
    });
    w.kv.state.put_with("db-password", "oops", |v| {
        v.tags.insert("env".into(), "prod".into());
        v.exp = Some(keyring::azure::secrets::now_ts() + 50 * 86_400);
    });

    let (status, html) = w
        .page(&format!(
            "/v/kv-test/secrets/db-password/rollback?version={v1}"
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("into a <strong>new version</strong>"));
    assert!(html.contains("Nothing is deleted"));
    // The confirm page itself changes nothing.
    assert_eq!(w.kv.state.version_count("db-password"), 2);

    let res = w
        .post(
            "/v/kv-test/secrets/db-password/rollback",
            &[("version", &v1)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&res), "/v/kv-test/secrets/db-password/versions");
    assert_eq!(w.kv.state.version_count("db-password"), 3, "history kept");
    let current = w.kv.state.current("db-password").unwrap();
    assert_eq!(current.value, "good");
    assert_ne!(current.version, v1, "a new version, not a reorder");
    assert_eq!(current.content_type.as_deref(), Some("text/plain"));
    assert_eq!(
        current.tags.get("env").map(String::as_str),
        Some("prod"),
        "current tags kept"
    );
    assert!(current.exp.is_some(), "current expiry kept");
    let versions =
        w.kv.state
            .secrets
            .lock()
            .unwrap()
            .get("db-password")
            .unwrap()
            .versions
            .clone();
    assert_eq!(
        versions[1].value, "oops",
        "the bad value is still in history"
    );
}

/// A rollback that can't be written is refused before the old value is read,
/// and before anybody is asked to confirm it.
#[tokio::test]
async fn a_rollback_with_a_tag_too_many_reads_nothing() {
    let w = support::world().await;
    let kv = &w.kv.state;
    let old = kv.put_with("db-password", "a", |v| {
        v.tags.insert("keyring-reveal".into(), "copy-only".into());
    });
    kv.put_with("db-password", "b", |v| {
        v.tags = (0..15).map(|i| (format!("t{i}"), "x".into())).collect();
    });
    let path = "/v/kv-test/secrets/db-password/rollback";
    let _guard = kv.no_value_reads();
    let (status, html) = w.page(&format!("{path}?version={old}")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains("Too many tags"), "{html}");
    let res = w.post(path, &[("version", &old)]).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(kv.version_count("db-password"), 2);
}

#[tokio::test]
async fn a_rollback_of_a_disabled_secret_promises_no_reads() {
    let w = support::world().await;
    let kv = &w.kv.state;
    let old = kv.put("db-password", "a");
    let picks_up = "Anything using this secret picks up the old value";
    let page = format!("/v/kv-test/secrets/db-password/rollback?version={old}");
    kv.put("db-password", "b");
    assert!(w.page(&page).await.1.contains(picks_up));
    kv.put_with("db-password", "c", |v| v.enabled = false);
    let (_, html) = w.page(&page).await;
    assert!(html.contains("The new version is disabled"), "{html}");
    assert!(!html.contains(picks_up), "{html}");
}

#[tokio::test]
async fn rollback_refuses_current_unknown_and_forged() {
    let mut w = support::world().await;
    w.kv.state.put("db-password", "a");
    let v2 = w.kv.state.put("db-password", "b");
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/rollback",
            &[("version", &v2)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(body_text(res).await.contains("already the current version"));
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/rollback",
            &[("version", "ffffffffffffffffffffffffffffffff")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/rollback",
            &[("version", "../x")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    w.csrf = "forged".into();
    let v1 = w.kv.state.secrets.lock().unwrap()["db-password"].versions[0]
        .version
        .clone();
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/rollback",
            &[("version", &v1)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(w.kv.state.version_count("db-password"), 2);
}

#[tokio::test]
async fn rollback_without_write_access_explains() {
    let w = support::world().await;
    let v1 = w.kv.state.put("db-password", "a");
    w.kv.state.put("db-password", "b");
    *w.kv.state.fail.lock().unwrap() = Some((403, "Forbidden"));
    *w.kv.state.fail_method.lock().unwrap() = Some(axum::http::Method::PUT);
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/rollback",
            &[("version", &v1)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(body_text(res).await.contains("Key Vault Secrets Officer"));
    assert_eq!(w.kv.state.version_count("db-password"), 2);
}

#[tokio::test]
async fn detail_links_to_history() {
    let w = support::world().await;
    w.kv.state.put("db-password", "a");
    let (_, html) = w.page("/v/kv-test/secrets/db-password").await;
    assert!(html.contains("href=\"/v/kv-test/secrets/db-password/versions\""));
    assert!(
        html.contains("href=\"/v/kv-test/audit?item=db-password&amp;range=31d&amp;from=secret\"")
    );
}

/// The restored version's reveal limit comes with it, even when the current
/// version has no tags at all, and Key Vault's 15 tags are the only reason
/// it can't.
#[tokio::test]
async fn rollback_brings_the_old_versions_limit_up_to_the_tag_limit() {
    for (others, ok) in [(0, true), (14, true), (15, false)] {
        let w = support::world().await;
        let v1 = w.kv.state.put_with("db-password", "good", |v| {
            v.tags.insert("keyring-reveal".into(), "copy-only".into());
        });
        w.kv.state.put_with("db-password", "oops", |v| {
            for i in 0..others {
                v.tags.insert(format!("t{i}"), "x".into());
            }
        });
        let res = w
            .post(
                "/v/kv-test/secrets/db-password/rollback",
                &[("version", &v1)],
            )
            .await;
        let current = w.kv.state.current("db-password").unwrap();
        if ok {
            assert_eq!(res.status(), StatusCode::SEE_OTHER, "{others} tags");
            assert_eq!(current.value, "good");
            assert_eq!(current.tags["keyring-reveal"], "copy-only", "{others} tags");
            assert_eq!(current.tags.len(), others + 1);
        } else {
            assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
            assert!(body_text(res).await.contains("Too many tags"));
            assert_eq!(current.value, "oops", "nothing written");
        }
    }
}

#[tokio::test]
async fn rollback_keeps_a_disabled_secret_disabled_and_says_so() {
    let w = support::world().await;
    let v1 = w.kv.state.put("db-password", "good");
    w.kv.state
        .put_with("db-password", "leaked", |v| v.enabled = false);
    let (_, html) = w
        .page(&format!(
            "/v/kv-test/secrets/db-password/rollback?version={v1}"
        ))
        .await;
    assert!(html.contains("<strong>The new version is disabled</strong>"));
    // Nor could the disabled one be rolled forward to.
    assert!(!html.contains("roll forward again the same way"), "{html}");
    assert!(html.contains("to roll forward to it later, enable it first"));
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/rollback",
            &[("version", &v1)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let current = w.kv.state.current("db-password").unwrap();
    assert_eq!(current.value, "good");
    assert!(!current.enabled, "stays disabled, as the page said");
}

/// A reveal limit on the older version comes back with its value, even when the
/// current one has none, and the page says so before it is done.
#[tokio::test]
async fn the_rollback_page_names_a_limit_that_comes_with_the_value() {
    for (old, new, says) in [
        (Some("none"), None, Some("no reveal")),
        (Some("copy-only"), None, Some("copy only")),
        (Some("copy-only"), Some("none"), None),
        (None, Some("none"), None),
        (None, None, None),
    ] {
        let w = support::world().await;
        let put = |value: &str, limit: Option<&str>| {
            w.kv.state.put_with("db", value, |v| {
                v.tags
                    .extend(limit.map(|l| ("keyring-reveal".into(), l.into())));
            })
        };
        let v1 = put("one", old);
        put("two", new);
        let page = format!("/v/kv-test/secrets/db/rollback?version={v1}");
        let (_, html) = w.page(&page).await;
        let said = html
            .split("that version&#39;s reveal limit, <strong>")
            .nth(1);
        let said = said.or_else(|| html.split("that version's reveal limit, <strong>").nth(1));
        assert_eq!(
            said.map(|s| s.split('<').next().unwrap()),
            says,
            "{old:?} {new:?}"
        );
        assert!(html.contains("roll forward again the same way"));
    }
}

#[tokio::test]
async fn rollback_page_says_when_the_expiry_is_dropped() {
    let w = support::world().await;
    let n = keyring::azure::secrets::now_ts();
    let v1 = w.kv.state.put("db-password", "a");
    w.kv.state
        .put_with("db-password", "b", |v| v.exp = Some(n - 60));
    let (_, html) = w
        .page(&format!(
            "/v/kv-test/secrets/db-password/rollback?version={v1}"
        ))
        .await;
    assert!(html.contains("<strong>no expiry date</strong>"), "{html}");
    w.post(
        "/v/kv-test/secrets/db-password/rollback",
        &[("version", &v1)],
    )
    .await;
    assert_eq!(w.kv.state.current("db-password").unwrap().exp, None);
}

#[tokio::test]
async fn disabled_versions_cant_be_rolled_back_to() {
    let w = support::world().await;
    let v1 =
        w.kv.state
            .put_with("db-password", "a", |v| v.enabled = false);
    w.kv.state.put("db-password", "b");
    let (_, html) = w.page("/v/kv-test/secrets/db-password/versions").await;
    assert!(!html.contains(&format!("rollback?version={v1}")));
    assert!(html.contains("can't be read or rolled back to"));
    let (status, html) = w
        .page(&format!(
            "/v/kv-test/secrets/db-password/rollback?version={v1}"
        ))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(html.contains("That version is disabled"));
    let res = w
        .post(
            "/v/kv-test/secrets/db-password/rollback",
            &[("version", &v1)],
        )
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(w.kv.state.version_count("db-password"), 2);
    assert!(w.kv.state.value_reads().is_empty());
}

/// A rollback replaces the version its page named, not a newer one.
#[tokio::test]
async fn a_version_saved_since_the_rollback_page_is_not_replaced() {
    let w = support::world().await;
    let v1 = w.kv.state.put("db-password", "good");
    w.kv.state.put("db-password", "oops");
    let page = format!("/v/kv-test/secrets/db-password/rollback?version={v1}");
    let (_, html) = w.page(&page).await;
    let seen = support::hidden_value(&html, "current").unwrap_or_default();
    w.kv.state.put("db-password", "a colleague's fix");
    let post = [("version", v1.as_str()), ("current", seen.as_str())];
    let res = w
        .post("/v/kv-test/secrets/db-password/rollback", &post)
        .await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    assert_eq!(
        w.kv.state.current("db-password").unwrap().value,
        "a colleague's fix"
    );
}

/// A version whose date has passed says so, whatever kind of item it is of:
/// "Enabled" and a date alone read as if it were fine.
#[tokio::test]
async fn an_expired_version_says_so() {
    let w = support::world().await;
    let s = &w.kv.state;
    let day = 86_400;
    let now = support::now_unix();
    // The older version, then the current one: whether each has expired.
    for (name, old, new) in [("past", -9, -2), ("renewed", -9, 90), ("fine", 60, 90)] {
        for days in [old, new] {
            let exp = Some(now + days * day);
            s.put_with(name, "x", |v| v.exp = exp);
            s.add_key_with(&format!("{name}-key"), "RSA", |v| v.exp = exp);
            let policy = support::certs::default_policy(true, false);
            s.add_cert_version(&format!("{name}-tls"), None, policy, |v| v.exp = exp);
        }
        for page in [
            format!("secrets/{name}/versions"),
            format!("keys/{name}-key"),
            format!("certificates/{name}-tls"),
        ] {
            let (status, html) = w.page(&format!("/v/kv-test/{page}")).await;
            assert_eq!(status, StatusCode::OK, "{page}");
            let table = html.split("id=\"versions-caption\"").nth(1).unwrap();
            let table = table.split("</table>").next().unwrap();
            let badges = |kind: &str| table.matches(&format!("{kind}\">Expired<")).count();
            let want = (usize::from(new < 0), usize::from(old < 0));
            assert_eq!(
                (badges("badge-error"), badges("badge-muted")),
                want,
                "{page}: {table}"
            );
        }
    }
}

/// Undoing a mistake with a rollback keeps the dates that the mistake set, so
/// the page names the expiry that stays and the one that doesn't come back.
#[tokio::test]
async fn the_rollback_page_names_the_expiry_that_it_keeps() {
    let w = support::world().await;
    let day = 86_400;
    let n = keyring::azure::secrets::now_ts();
    let (near, far) = (n + 3 * day, n + 400 * day);
    let v1 =
        w.kv.state
            .put_with("db-password", "one", |v| v.exp = Some(near));
    w.kv.state
        .put_with("db-password", "two", |v| v.exp = Some(far));
    let page = format!("/v/kv-test/secrets/db-password/rollback?version={v1}");
    let (_, html) = w.page(&page).await;
    let kept = format!(
        "which is <strong>{}</strong>.",
        keyring::dates::format_date(far)
    );
    assert!(html.contains(&kept), "{html}");
    let left = format!(
        ", {}, doesn&#39;t come with it.",
        keyring::dates::format_date(near)
    );
    let left = left.replace("&#39;", "'");
    assert!(html.contains(&left), "{html}");
    // And when the mistake was to take the date off.
    w.kv.state.put("db-password", "three");
    let (_, html) = w.page(&page).await;
    assert!(html.contains("expiry date (none)."), "{html}");
    assert!(html.contains(&left), "{html}");
}
