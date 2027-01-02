//! Importing secrets from a `.env` or CSV file: preview, import, results.

use crate::support;

use axum::http::StatusCode;
use support::{Part, body_text, hidden_value};

const VALUE_A: &str = "Imp0rt-Value-A-<&>";
const VALUE_B: &str = "Imp0rt-Value-B";

async fn preview(w: &support::World, file: &[u8], file_name: &str) -> (StatusCode, String) {
    let res = w
        .post_multipart(
            "/v/kv-test/secrets/-/import",
            &[Part::File("file", file_name, file)],
        )
        .await;
    let status = res.status();
    (status, body_text(res).await)
}

async fn confirm(w: &support::World, html: &str) -> (StatusCode, String) {
    let id = hidden_value(html, "import_id").expect("import id on the preview");
    let res = w
        .post("/v/kv-test/secrets/-/import/confirm", &[("import_id", &id)])
        .await;
    let status = res.status();
    (status, body_text(res).await)
}

#[tokio::test]
async fn env_file_previews_names_then_imports() {
    let w = support::world().await;
    w.kv.state.put("API-KEY", "old");
    w.kv.state.put("gone", "x");
    w.kv.state.soft_delete("gone");
    let file =
        format!("# app settings\nDB_PASSWORD=\"{VALUE_A}\"\nAPI_KEY={VALUE_B}\ngone=x\nEMPTY=\n");
    let (status, html) = preview(&w, file.as_bytes(), ".env").await;
    assert_eq!(status, StatusCode::OK, "{html}");
    // Names, original and converted, and what happens to each.
    assert!(html.contains("DB-PASSWORD") && html.contains("DB_PASSWORD"));
    assert!(html.contains(">New<"), "{html}");
    assert!(html.contains(">New version<"));
    assert!(html.contains("specific version"));
    assert!(html.contains("Blocked by a deleted secret"));
    assert!(html.contains("no value"));
    assert!(html.contains("Import 2 secrets"));
    // On a phone the column with the name in the file goes, not the name.
    assert!(
        html.contains("<span class=\"narrow-only muted\">DB_PASSWORD in the file</span>"),
        "{html}"
    );
    // Never a value.
    assert!(!html.contains("Imp0rt-Value"), "value in the preview");
    assert!(!html.contains("&lt;&amp;&gt;"));
    let writes = |w: &support::World| {
        w.kv.state
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.starts_with("PUT"))
            .count()
    };
    assert_eq!(writes(&w), 0, "nothing written by the preview");

    let (status, html) = confirm(&w, &html).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(html.contains("Imported 2 secrets"), "{html}");
    assert!(html.contains(">Created<") && html.contains(">New version<"));
    assert!(html.contains("badge-error\">Not imported<"), "{html}");
    assert!(html.contains(">Back to the secrets</a>"), "{html}");
    assert!(html.contains(">Import another file</a>"), "{html}");
    assert!(!html.contains("Imp0rt-Value"), "value in the results");
    assert_eq!(
        w.kv.state.current("DB-PASSWORD").unwrap().value,
        VALUE_A,
        "stored as written"
    );
    let api = w.kv.state.secrets.lock().unwrap()["API-KEY"].clone();
    assert_eq!(api.versions.len(), 2, "a new version");
    assert_eq!(api.versions[1].value, VALUE_B);
    assert_eq!(writes(&w), 2, "skipped rows are never sent");

    // Each import is taken once.
    let id = "anything";
    let res = w
        .post("/v/kv-test/secrets/-/import/confirm", &[("import_id", id)])
        .await;
    assert_eq!(res.status(), StatusCode::GONE);
    let gone = body_text(res).await;
    assert!(
        gone.contains("signing out, or restarting Keyring clears the previous file without changing Azure Key Vault"),
        "{gone}"
    );
}

#[tokio::test]
async fn partial_import_keeps_source_lines_and_explains_a_safe_retry() {
    let w = support::world().await;
    let csv = b"name,value\r\nfirst,\"two\r\nlines\"\r\n,missing\r\n,unwritten-sentinel-73\r\n";
    let (_, preview) = preview(&w, csv, "sheet.csv").await;
    let (_, results) = confirm(&w, &preview).await;
    for (page, order) in [(&preview, [2, 4, 5]), (&results, [4, 5, 2])] {
        let rows: Vec<_> = page
            .split("<tbody>")
            .nth(1)
            .unwrap()
            .split("<tr>")
            .skip(1)
            .collect();
        assert_eq!(rows.len(), 3);
        for (row, line) in rows.iter().zip(order) {
            assert!(
                row.contains(&format!("Line {line}<")),
                "missing file line {line}"
            );
        }
        assert!(!page.contains("unwritten-sentinel-73"));
    }
    assert!(results.contains("only the rows that weren't written"));
    assert!(!results.contains("fix it and import it again"));
}

#[tokio::test]
async fn preview_shows_the_notify_list_that_will_be_saved() {
    let w = support::world().await;
    let csv = b"name,value,notify\na,hidden-a,\"one@example.com,two@example.com\"\nb,hidden-b,\n";
    let (_, page) = preview(&w, csv, "sheet.csv").await;
    let mut rows = page.split("<tbody>").nth(1).unwrap().split("<tr>").skip(1);
    let first = rows.next().unwrap();
    let next = rows.next().unwrap();
    for address in ["one@example.com", "two@example.com"] {
        assert!(first.contains(address), "missing recipient");
        assert!(!next.contains(address));
    }
    assert!(!page.contains("hidden-a"));
    assert!(confirm(&w, &page).await.0.is_success());
    assert!(w.kv.state.current("a").unwrap().tags["notify"].contains("two@example.com"));
}

#[tokio::test]
async fn csv_with_optional_columns() {
    let w = support::world().await;
    let file = "name,value,content_type,expires,tags\nweb_key,\"=SUM(A1)\",text/plain,2099-06-30,env=prod;team=ops\n";
    let (status, html) = preview(&w, file.as_bytes(), "secrets.csv").await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(html.contains("web-key") && html.contains("web_key"));
    assert!(html.contains("text/plain"));
    assert!(html.contains("30 Jun 2099"), "{html}");
    assert!(html.contains("env=prod") && html.contains("team=ops"));
    assert!(!html.contains("=SUM"), "value in the preview");
    let (status, _) = confirm(&w, &html).await;
    assert_eq!(status, StatusCode::OK);
    let v = w.kv.state.current("web-key").unwrap();
    assert_eq!(
        v.value, "=SUM(A1)",
        "a formula-looking value is kept as typed"
    );
    assert_eq!(v.content_type.as_deref(), Some("text/plain"));
    assert!(v.exp.is_some());
    assert_eq!(v.tags.get("team").map(String::as_str), Some("ops"));
}

#[tokio::test]
async fn clashes_and_bad_files_are_refused_before_anything_is_kept() {
    let w = support::world().await;
    let (status, html) = preview(&w, b"DB_PASSWORD=1\ndb-password=2\n", ".env").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains("both become DB-PASSWORD"), "{html}");
    assert!(hidden_value(&html, "import_id").is_none());

    let (status, html) = preview(&w, b"name,secret\na,b\n", "a.csv").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains("column"), "{html}");

    let many: String = (0..501).map(|i| format!("S{i}=v\n")).collect();
    let (status, html) = preview(&w, many.as_bytes(), ".env").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains("up to 500"), "{html}");
}

#[tokio::test]
async fn file_limit_is_1_mb_on_this_route_only() {
    let w = support::world().await;
    // Over 1 MB of file, under the route's body limit: the form's message.
    let big = format!("A={}\n", "x".repeat(1024 * 1024));
    let (status, html) = preview(&w, big.as_bytes(), ".env").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains("over 1024 KB"), "{html}");
    // Well over: the body limit. Nothing kept, nothing sent.
    let huge = vec![b'a'; 2 * 1024 * 1024];
    let (status, _) = preview(&w, &huge, ".env").await;
    assert!(
        status == StatusCode::UNPROCESSABLE_ENTITY || status == StatusCode::PAYLOAD_TOO_LARGE,
        "{status}"
    );
    // A file just under 1 MB is read.
    let rows: String = (0..400)
        .map(|i| format!("S{i}={}\n", "v".repeat(2000)))
        .collect();
    assert!(rows.len() < 1024 * 1024);
    let (status, html) = preview(&w, rows.as_bytes(), ".env").await;
    assert_eq!(status, StatusCode::OK, "{html}");
    // Other forms keep their own limits.
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[("name", "x"), ("value", &"a".repeat(300 * 1024))],
        )
        .await;
    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn certificate_names_are_not_overwritten() {
    let w = support::world().await;
    w.kv.state.put("web-tls", "pfx");
    w.kv.state
        .secrets
        .lock()
        .unwrap()
        .get_mut("web-tls")
        .unwrap()
        .managed = true;
    let (status, html) = preview(&w, b"web_tls=x\nother=y\n", ".env").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Managed by a certificate"));
    assert!(html.contains("Import 1 secret<"), "{html}");
    let (_, html) = confirm(&w, &html).await;
    assert!(html.contains("Imported 1 secret"));
    assert_eq!(w.kv.state.current("web-tls").unwrap().value, "pfx");
}

#[tokio::test]
async fn refusals_are_reported_per_row() {
    let w = support::world().await;
    let (_, html) = preview(&w, b"A=1\nB=2\n", ".env").await;
    *w.kv.state.fail.lock().unwrap() = Some((403, "ForbiddenByRbac"));
    *w.kv.state.fail_method.lock().unwrap() = Some(axum::http::Method::PUT);
    let (status, html) = confirm(&w, &html).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Imported 0 secrets"), "{html}");
    assert_eq!(html.matches("Refused by Azure").count(), 2);
    assert!(!html.contains("private detail"), "never Azure's message");
}

#[tokio::test]
async fn a_name_deleted_after_the_preview_is_reported_as_blocked() {
    let w = support::world().await;
    w.kv.state.put("late", "x");
    let (_, html) = preview(&w, b"late=new\n", ".env").await;
    assert!(html.contains(">New version<"));
    w.kv.state.soft_delete("late");
    let (_, html) = confirm(&w, &html).await;
    assert!(html.contains("Blocked by a deleted secret"), "{html}");
}

/// The page of results came from the form, so reloading it sends the form
/// again. The file has been imported: "choose it again" would do so twice.
#[tokio::test]
async fn results_that_are_reloaded_say_that_the_import_was_done() {
    let w = support::world().await;
    let (_, html) = preview(&w, b"A=1\n", ".env").await;
    let (status, results) = confirm(&w, &html).await;
    assert_eq!(status, StatusCode::OK);
    assert!(results.contains("Imported 1 secret"), "{results}");
    let (status, again) = confirm(&w, &html).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(again.contains("This form was sent already"), "{again}");
    assert!(again.contains("href=\"/v/kv-test/secrets\">See the secrets</a>"));
    assert!(!again.contains("Choose the file again"), "{again}");
    assert_eq!(w.kv.state.version_count("A"), 1);
}

#[tokio::test]
async fn start_again_forgets_the_file() {
    let w = support::world().await;
    let (_, html) = preview(&w, b"A=1\n", ".env").await;
    let res = w.post("/v/kv-test/secrets/-/import/cancel", &[]).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert!(w.landed(res).await.contains("Nothing was imported."));
    let (status, _) = confirm(&w, &html).await;
    assert_eq!(status, StatusCode::GONE);
    assert!(w.kv.state.current("A").is_none());
    // Opening the form again also forgets one.
    let (_, html) = preview(&w, b"A=1\n", ".env").await;
    let _ = w.get("/v/kv-test/secrets/-/import").await;
    let (status, _) = confirm(&w, &html).await;
    assert_eq!(status, StatusCode::GONE);
}

#[tokio::test]
async fn list_page_links_to_import_and_form_needs_no_script() {
    let w = support::world().await;
    let (status, html) = w.page("/v/kv-test/secrets").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("/v/kv-test/secrets/-/import\">Import secrets"));
    let (status, html) = w.page("/v/kv-test/secrets/-/import").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("enctype=\"multipart/form-data\""));
    assert!(html.contains("<button type=\"submit\">Check the file</button>"));
    assert!(!html.contains("<script>"), "no inline script");
}

#[tokio::test]
async fn a_csv_without_a_header_never_shows_its_first_line() {
    let w = support::world().await;
    let (status, html) = preview(&w, b"PASSWORD=TopSecret42\nB=2\n", "secrets.csv").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains("column 1"), "{html}");
    assert!(!html.to_ascii_lowercase().contains("topsecret42"), "{html}");
}

#[tokio::test]
async fn a_second_file_is_refused() {
    let w = support::world().await;
    let res = w
        .post_multipart(
            "/v/kv-test/secrets/-/import",
            &[
                Part::File("file", ".env", b"A=1\n"),
                Part::File("file", ".env", b"B=2\n"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(html.contains("one file"), "{html}");
    assert!(hidden_value(&html, "import_id").is_none(), "nothing kept");
}

#[tokio::test]
async fn an_older_preview_form_leaves_the_newer_import_waiting() {
    let w = support::world().await;
    let (_, old) = preview(&w, b"A=1\n", ".env").await;
    let (_, new) = preview(&w, b"B=2\n", ".env").await;
    let (status, expired) = confirm(&w, &old).await;
    assert!(expired.contains("another tab"));
    assert_eq!(status, StatusCode::GONE);
    let (status, html) = confirm(&w, &new).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(w.kv.state.current("B").is_some());
    assert!(w.kv.state.current("A").is_none());
}

/// "Start again", on a check page that was left open, says that nothing was
/// imported only when nothing was.
#[tokio::test]
async fn starting_again_after_an_import_does_not_deny_it() {
    let w = support::world().await;
    let (_, html) = preview(&w, b"A=1\n", ".env").await;
    let (status, _) = confirm(&w, &html).await;
    assert_eq!(status, StatusCode::OK);
    assert!(w.kv.state.current("A").is_some());
    let res = w.post("/v/kv-test/secrets/-/import/cancel", &[]).await;
    let said = w.landed(res).await;
    assert!(!said.contains("Nothing was imported."), "{said}");
    assert!(said.contains("look for the secrets in the list"), "{said}");
}

#[tokio::test]
async fn stale_start_again_preserves_the_newer_import() {
    let w = support::world().await;
    let (_, first) = preview(&w, b"A=1\n", ".env").await;
    let id = hidden_value(&first, "import_id").unwrap();
    assert_eq!(confirm(&w, &first).await.0, StatusCode::OK);
    let (_, next) = preview(&w, b"B=2\n", ".env").await;
    let res = w
        .post("/v/kv-test/secrets/-/import/cancel", &[("cancel_id", &id)])
        .await;
    let page = w.landed(res).await;
    assert!(!page.contains("Nothing was imported."));
    assert_eq!(confirm(&w, &next).await.0, StatusCode::OK);
    assert_eq!(w.kv.state.version_count("A"), 1);
    assert_eq!(w.kv.state.version_count("B"), 1);
    assert_eq!(hidden_value(&first, "cancel_id"), Some(id));
}

#[tokio::test]
async fn start_again_during_a_preview_means_it_is_not_kept() {
    let w = support::world().await;
    // The vault lists are slow, so "Start again" lands while the preview
    // waits on them.
    *w.kv.state.delay.lock().unwrap() = std::time::Duration::from_millis(600);
    let slow = preview(&w, b"A=1\n", ".env");
    let cancel = async {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        w.post("/v/kv-test/secrets/-/import/cancel", &[]).await
    };
    let ((status, html), res) = tokio::join!(slow, cancel);
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{html}");
    assert!(hidden_value(&html, "import_id").is_none(), "nothing kept");
    assert!(html.contains("Choose the file again"), "{html}");
    *w.kv.state.delay.lock().unwrap() = std::time::Duration::ZERO;
    // A preview after that is kept as usual.
    let (_, html) = preview(&w, b"A=1\n", ".env").await;
    let (status, _) = confirm(&w, &html).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn confirm_preserves_creations_and_replacements_since_preview() {
    let w = support::world().await;
    w.kv.state.put("existing", "before");
    let (_, html) = preview(&w, b"new=fromfile\nexisting=fromfile\n", "values.env").await;
    w.kv.state.put("new", "concurrent");
    w.kv.state.put("existing", "replacement");
    let (status, result) = confirm(&w, &html).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result.matches("changed since the preview").count(), 2);
    assert_eq!(w.kv.state.current("new").unwrap().value, "concurrent");
    assert_eq!(w.kv.state.current("existing").unwrap().value, "replacement");
}

/// A preview is of one vault. Confirmed at another's address, with that
/// vault's own form token, nothing is written.
#[tokio::test]
async fn a_preview_is_confirmed_only_at_its_own_vault() {
    let mut w = support::world().await;
    *w.arm.state.vaults.lock().unwrap() = ["kv-test", "kv-other"]
        .iter()
        .map(|n| support::vault_row(n, "sub-a", true))
        .collect();
    let (_, html) = preview(&w, b"new=fromfile\n", "values.env").await;
    let id = hidden_value(&html, "import_id").unwrap();
    // Not the import page: opening that drops the file.
    let (_, other) = w.page("/v/kv-other/secrets/-/new").await;
    w.csrf = hidden_value(&other, "csrf").unwrap();
    assert!(w.csrf.starts_with("kv-other."));
    let to = "/v/kv-other/secrets/-/import/confirm";
    let res = w.post(to, &[("import_id", &id)]).await;
    assert_eq!(res.status(), StatusCode::GONE);
    assert!(w.kv.state.current("new").is_none(), "written");
}

#[tokio::test]
async fn confirm_refuses_same_version_policy_and_managed_state_changes() {
    let w = support::world().await;
    w.kv.state.put("policy", "old");
    w.kv.state.put("managed", "old");
    let (_, html) = preview(&w, b"policy=edited\nmanaged=edited\n", "values.env").await;
    {
        let mut secrets = w.kv.state.secrets.lock().unwrap();
        secrets
            .get_mut("policy")
            .unwrap()
            .versions
            .last_mut()
            .unwrap()
            .tags
            .insert("keyring-reveal".into(), "none".into());
        secrets.get_mut("managed").unwrap().managed = true;
    }
    let (_, result) = confirm(&w, &html).await;
    assert_eq!(result.matches("changed since the preview").count(), 2);
    assert_eq!(w.kv.state.version_count("policy"), 1);
    assert_eq!(w.kv.state.version_count("managed"), 1);
}

/// A file can't say everything a secret has. What it leaves blank is kept.
#[tokio::test]
async fn importing_over_a_secret_keeps_what_the_file_leaves_blank() {
    let w = support::world_with(&[("KEYRING_REQUIRE_OWNER", "true")]).await;
    let later = keyring::azure::secrets::now_ts() + 90 * 86_400;
    w.kv.state.put_with("DB-PASSWORD", "old", |v| {
        v.content_type = Some("text/plain".into());
        v.enabled = false;
        v.exp = Some(later);
        v.tags.insert("owner".into(), "sam@example.com".into());
        v.tags.insert("env".into(), "prod".into());
    });
    let file = "name,value,tags\nDB_PASSWORD,new,env=test\n";
    let (_, html) = preview(&w, file.as_bytes(), "secrets.csv").await;
    assert!(html.contains("keeps what the secret has now"), "{html}");
    assert!(html.contains("disabled now, and stays disabled."), "{html}");
    let (_, html) = confirm(&w, &html).await;
    assert!(html.contains("Imported 1 secret"), "{html}");
    let v = w.kv.state.current("DB-PASSWORD").unwrap();
    assert_eq!(v.value, "new");
    assert_eq!(v.content_type.as_deref(), Some("text/plain"));
    assert_eq!(v.exp, Some(later));
    assert!(!v.enabled, "a disabled secret isn't turned back on");
    assert_eq!(v.tags["owner"], "sam@example.com");
    assert_eq!(v.tags["env"], "test", "what the file says wins");
}

/// Key Vault gave no clear answer to one write, and refused another. Only
/// the refused one is said not to have been written.
#[tokio::test]
async fn a_write_with_no_clear_answer_is_unknown_not_failed() {
    let w = support::world().await;
    for (name, status, code) in [
        ("/secrets/unsure$", 503, "ServiceUnavailable"),
        ("/secrets/bad$", 400, "BadParameter"),
    ] {
        w.kv.state.fail_each.lock().unwrap().push((
            axum::http::Method::PUT,
            name.into(),
            status,
            code,
        ));
    }
    let (_, html) = preview(&w, b"unsure=a\nbad=b\ngood=c\n", ".env").await;
    let (status, html) = confirm(&w, &html).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(html.contains("Imported 1 secret "), "{html}");
    assert!(html.contains("1 secret wasn't written"), "{html}");
    assert!(
        html.contains("Keyring can't tell whether 1 secret was written"),
        "{html}"
    );
    assert!(html.contains(">Unknown<") && html.contains(">Failed<"));
    assert!(
        html.contains("<a href=\"/v/kv-test/secrets/unsure\">unsure</a>"),
        "a link to check it: {html}"
    );
    assert!(!html.contains("private detail"));
}

/// A date that doesn't fit one the secret already has stops that row, and
/// says why, since the file alone looks right.
#[tokio::test]
async fn a_date_that_clashes_with_one_kept_there_is_explained() {
    let w = support::world().await;
    w.kv.state
        .put_with("later", "old", |v| v.nbf = Some(4_102_444_800));
    let file = "name,value,expires\nlater,new,2099-06-30\n";
    let (status, html) = preview(&w, file.as_bytes(), "a.csv").await;
    assert_eq!(status, StatusCode::OK, "{html}");
    let (_, html) = confirm(&w, &html).await;
    assert!(
        html.contains("The start date would be on or after the expiry date"),
        "{html}"
    );
    assert_eq!(w.kv.state.current("later").unwrap().value, "old");
}

/// A file has one plain value, while whatever reads a Login or a Database
/// secret expects its fields. The row says what becomes of it.
#[tokio::test]
async fn the_preview_says_when_a_typed_secret_becomes_a_plain_one() {
    let w = support::world().await;
    w.kv.state.put_with("SITE", "{}", |v| {
        v.content_type = Some("application/vnd.keyring.login+json;v=1".into());
        v.enabled = false;
    });
    w.kv.state.put("PLAIN", "old");
    let (_, html) = preview(&w, b"SITE=new\nPLAIN=new\n", ".env").await;
    let says = "This is a Login secret now. The import makes it a plain one, without its fields. It&#39;s disabled now, and stays disabled.";
    assert!(html.contains(says), "{html}");
    assert_eq!(html.matches("The import makes it").count(), 1, "{html}");
    let (_, _) = confirm(&w, &html).await;
    let now = w.kv.state.current("SITE").unwrap();
    assert_eq!((now.content_type, now.enabled), (None, false));
}

/// A row with nothing for a name isn't told that its characters are wrong.
#[tokio::test]
async fn a_row_with_no_name_is_told_apart_from_one_with_a_bad_name() {
    let w = support::world().await;
    let (_, html) = preview(&w, b"name,value\n,x\n", "a.csv").await;
    assert!(html.contains("It has no name."), "{html}");
    let (_, html) = preview(&w, b"name,value\n***,x\n", "a.csv").await;
    assert!(!html.contains("It has no name."), "{html}");
}

/// A file is read whole, however many pieces it arrives in.
#[tokio::test]
async fn a_file_that_comes_in_pieces_is_read_whole() {
    let w = support::world().await;
    let file: String = (0..400)
        .map(|n| format!("NAME_{n}=value-{n}-{}\n", "x".repeat(40)))
        .collect();
    assert!(file.len() > 20_000);
    let (status, html) = preview(&w, file.as_bytes(), ".env").await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(html.contains("Import 400 secrets"), "{html}");
    confirm(&w, &html).await;
    for n in [0, 199, 399] {
        let now = w.kv.state.current(&format!("NAME-{n}")).unwrap();
        assert_eq!(now.value, format!("value-{n}-{}", "x".repeat(40)));
    }
}

/// A secret deleted and purged since the preview has changed: nothing is
/// there to recover, and the row doesn't say so.
#[tokio::test]
async fn a_name_purged_after_the_preview_isnt_called_deleted() {
    let w = support::world().await;
    w.kv.state.put("late", "x");
    let (_, html) = preview(&w, b"late=new\n", ".env").await;
    w.kv.state.secrets.lock().unwrap().remove("late");
    let (_, html) = confirm(&w, &html).await;
    assert!(!html.contains("Blocked by a deleted secret"), "{html}");
    assert!(
        html.contains("The secret has changed since the preview."),
        "{html}"
    );
    assert!(w.kv.state.current("late").is_none());
}

/// A row whose tags have no room beside the ones the secret keeps isn't
/// written, and says why. The rest of the file is.
#[tokio::test]
async fn a_row_with_too_many_tags_to_keep_is_left_out() {
    let w = support::world().await;
    w.kv.state.put_with("full", "old", |v| {
        v.tags = (0..15).map(|i| (format!("t{i}"), "v".into())).collect();
    });
    let file = b"name,value,tags\nfull,new,one-more=v\nfine,new,one-more=v\n";
    let (_, html) = preview(&w, file, "s.csv").await;
    let (_, html) = confirm(&w, &html).await;
    assert!(
        html.contains("would pass Key Vault&#39;s 15 tags"),
        "{html}"
    );
    assert_eq!(w.kv.state.current("full").unwrap().value, "old");
    assert_eq!(w.kv.state.current("fine").unwrap().value, "new");
}

/// A file with nothing in it was picked, so nobody is told to pick one.
#[tokio::test]
async fn an_empty_file_is_told_apart_from_none() {
    let w = support::world().await;
    for (name, says) in [
        (".env", "That file is empty. Choose another."),
        ("", "Choose a file to import."),
    ] {
        let (status, html) = preview(&w, b"", name).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{name:?}");
        assert!(html.contains(says), "{name:?}: {html}");
    }
}

/// What the file leaves blank is only missing on a new secret. On one that is
/// there it is kept, so the check page doesn't call it none. And what wasn't
/// imported comes first in the results.
#[tokio::test]
async fn blanks_and_refusals_are_where_they_are_seen() {
    let w = support::world().await;
    w.kv.state.put("there", "old");
    let file = "name,value,owner\nfresh,a,\nthere,b,\nodd,c,not an address\n";
    let (_, html) = preview(&w, file.as_bytes(), "a.csv").await;
    let row = |html: &str, name: &str| {
        let row = html.split("<tr>").find(|r| r.contains(name));
        row.unwrap_or_else(|| panic!("{name}: {html}")).to_owned()
    };
    let (fresh, there, odd) = (
        row(&html, ">fresh"),
        row(&html, ">there"),
        row(&html, ">odd"),
    );
    assert!(
        fresh.contains("No expiry") && fresh.contains(">None<"),
        "{fresh}"
    );
    assert!(!fresh.contains("Not in the file"), "{fresh}");
    assert_eq!(there.matches(">Not in the file<").count(), 5, "{there}");
    assert!(
        !there.contains(">None<") && !there.contains("No expiry"),
        "{there}"
    );
    assert!(
        odd.contains(">Not read<") && !odd.contains(">None<"),
        "{odd}"
    );
    let (_, html) = confirm(&w, &html).await;
    let at = |name: &str| html.find(&format!(">{name}")).expect("its row");
    assert!(html.contains("Not imported"), "{html}");
    assert!(
        at("odd") < at("fresh") && at("fresh") < at("there"),
        "{html}"
    );
}

/// A row that was read whole and still can't go in, for want of an owner, says
/// what the file has and hasn't.
#[tokio::test]
async fn a_row_refused_by_a_rule_was_read() {
    let w = support::world_with(&[("KEYRING_REQUIRE_OWNER", "true")]).await;
    let (_, html) = preview(&w, b"name,value\nfresh,a\n", "a.csv").await;
    let row = html.split("<tr>").find(|r| r.contains(">fresh")).unwrap();
    assert!(
        row.contains("Can&#39;t import") || row.contains("Can't import"),
        "{row}"
    );
    assert_eq!(row.matches(">Not in the file<").count(), 5, "{row}");
}

#[tokio::test]
async fn import_review_follows_the_written_version_and_stops_after_another_write() {
    let w = support::world().await;
    let old = w.kv.state.put("existing", "before-import");
    let (_, file) = preview(
        &w,
        b"name,value\nexisting,after-import\nnew,first-import\n,skipped\n",
        "rows.csv",
    )
    .await;
    let (_, results) = confirm(&w, &file).await;
    assert_eq!(results.matches("/versions?review=").count(), 2);
    for name in ["existing", "new"] {
        let version = w.kv.state.current(name).unwrap().version;
        let link = format!("/v/kv-test/secrets/{name}/versions?review={version}");
        assert!(results.contains(&format!("href=\"{link}\"")));
        let (status, page) = w.page(&link).await;
        assert_eq!(status, StatusCode::OK);
        assert!(page.contains("Version to check"));
        assert!(!page.contains("/reveal") && !page.contains("after-import"));
        if name == "existing" {
            assert!(page.contains(&format!("rollback?version={old}&amp;review={version}")));
        } else {
            assert!(page.contains("only version"));
        }
        let later = w.kv.state.put(name, "later-change");
        let (_, changed) = w.page(&link).await;
        assert!(changed.contains("A different version is current"));
        assert!(changed.contains(&later) && changed.contains(">Current<"));
        assert!(!changed.contains("/rollback?") && !changed.contains("/reveal"));
        assert_eq!(w.kv.state.current(name).unwrap().version, later);
    }
    assert!(w.kv.state.value_reads().is_empty());
}

#[tokio::test]
async fn import_review_explains_when_all_earlier_versions_are_disabled() {
    let w = support::world().await;
    w.kv.state.put_with("example", "old", |v| v.enabled = false);
    let current = w.kv.state.put("example", "imported");
    let (_, page) = w
        .page(&format!(
            "/v/kv-test/secrets/example/versions?review={current}"
        ))
        .await;
    assert!(page.contains("All earlier versions are disabled"));
    assert!(page.contains("with the owner"));
    assert!(!page.contains("Roll back to this"));
    assert!(w.kv.state.value_reads().is_empty());
}

#[tokio::test]
async fn import_review_rechecks_the_link_before_confirming_and_shows_full_ids() {
    let w = support::world().await;
    let old = w.kv.state.put("example", "old");
    let current = w.kv.state.put("example", "imported");
    let path = format!("/v/kv-test/secrets/example/rollback?version={old}&review={current}");
    let (status, page) = w.page(&path).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains(&format!(">{old}</span>")));
    assert!(page.contains(&format!(">{current}</span>")));
    w.kv.state.put("example", "later");
    let (status, page) = w.page(&path).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(!page.contains("Make a new version"));
    assert!(w.kv.state.value_reads().is_empty());
}

#[tokio::test]
async fn import_review_does_not_guess_when_missing_or_tied() {
    let w = support::world().await;
    let v = w.kv.state.put_with("example", "one", |v| v.created = 100);
    w.kv.state.put_with("example", "two", |v| v.created = 100);
    for (version, warning) in [
        (v.as_str(), "same creation time"),
        ("00000000000000000000000000000000", "not in this history"),
        ("incomplete", "not in this history"),
    ] {
        let (_, page) = w
            .page(&format!(
                "/v/kv-test/secrets/example/versions?review={version}"
            ))
            .await;
        assert!(page.contains(warning), "{warning}");
        assert!(!page.contains(">Current<"));
        assert!(!page.contains("/rollback?") && !page.contains("/reveal"));
    }
    assert!(w.kv.state.value_reads().is_empty());
}

#[tokio::test]
async fn import_review_matches_version_ids_like_rollback_and_checks_certificate_ownership() {
    let w = support::world().await;
    w.kv.state.put("example", "earlier");
    let version = w.kv.state.put("example", "later").to_ascii_uppercase();
    let path = format!("/v/kv-test/secrets/example/versions?review={version}");
    let (_, page) = w.page(&path).await;
    assert!(page.contains("Version to check") && page.contains("The linked version is current"));
    w.kv.state
        .secrets
        .lock()
        .unwrap()
        .get_mut("example")
        .unwrap()
        .managed = true;
    let (_, page) = w.page(&path).await;
    assert!(page.contains("belongs to a certificate"));
    assert!(!page.contains("/rollback?") && !page.contains("/reveal"));
    assert!(w.kv.state.value_reads().is_empty());
}
