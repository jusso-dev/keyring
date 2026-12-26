//! Secret types with several fields (Login, Database, API key, SSH key):
//! create, reveal, set a new value and roll back, malformed values, the
//! reason gate, and old secrets left as they were.

use crate::support;

use axum::http::StatusCode;
use support::{body_text, location};

/// Every built-in type, with a value for each field that has a marker of
/// its own and characters JSON and HTML must escape.
/// A type's slug, its name, and a value for each field.
type Sample = (
    &'static str,
    &'static str,
    Vec<(&'static str, &'static str)>,
);

fn samples() -> Vec<Sample> {
    vec![
        (
            "login",
            "Login",
            vec![
                ("url", "https://LOGINURL.test/?a=\"b\""),
                ("username", "LOGINUSER-o'brien"),
                ("password", "LOGINPASS-<&>\"';{}"),
                ("notes", "LOGINNOTES line one\nline two ü 🔑"),
            ],
        ),
        (
            "database",
            "Database",
            vec![
                ("server", "DBSERVER.test"),
                ("database", "DBNAME"),
                ("username", "DBUSER"),
                ("password", "DBPASS;x='y'@h:1/z {}"),
            ],
        ),
        (
            "api-key",
            "API key",
            vec![
                ("key", "APIKEY-0123456789"),
                ("endpoint", "https://APIENDPOINT.test"),
                ("notes", "APINOTES"),
            ],
        ),
        (
            "ssh-key",
            "SSH private key",
            vec![
                ("username", "SSHUSER"),
                ("host", "SSHHOST.test"),
                (
                    "private_key",
                    "-----BEGIN OPENSSH PRIVATE KEY-----\nSSHKEYBODY\n-----END OPENSSH PRIVATE KEY-----\n",
                ),
                ("passphrase", "SSHPASSPHRASE"),
            ],
        ),
    ]
}

/// How Askama writes a value into a page.
fn escaped(s: &str) -> String {
    s.replace('&', "&#38;")
        .replace('<', "&#60;")
        .replace('>', "&#62;")
        .replace('"', "&#34;")
        .replace('\'', "&#39;")
}

/// The stored JSON, read back as a map.
fn stored(w: &support::World, name: &str) -> serde_json::Map<String, serde_json::Value> {
    let v = w.kv.state.current(name).unwrap().value;
    serde_json::from_str(&v).unwrap()
}

/// Changing the type on the create form keeps the name typed so far.
#[tokio::test]
async fn the_type_links_keep_the_name() {
    let w = support::world().await;
    let base = "/v/kv-test/secrets/-/new";
    let (_, html) = w.page(&format!("{base}?type=login")).await;
    assert!(html.contains(&format!("<a href=\"{base}\">Password</a>")));
    assert!(html.contains(&format!("<a href=\"{base}?type=database\">")));
    let (_, html) = w.page(&format!("{base}?type=login&name=db-main")).await;
    assert!(
        html.contains(&format!("<a href=\"{base}?name=db-main\">Password</a>")),
        "{html}"
    );
    assert!(html.contains(&format!("{base}?type=database&#38;name=db-main")));
}

#[tokio::test]
async fn each_type_round_trips_create_reveal_set_and_roll_back() {
    let w = support::world().await;
    for (slug, label, fields) in samples() {
        let name = format!("typed-{slug}");
        // The create form for the type has one input per field.
        let (status, html) = w
            .page(&format!("/v/kv-test/secrets/-/new?type={slug}"))
            .await;
        assert_eq!(status, StatusCode::OK);
        for (k, _) in &fields {
            assert!(html.contains(&format!("name=\"{k}\"")), "{slug}: {k} input");
        }
        assert!(
            !html.contains("name=\"value\""),
            "{slug}: no plain value box"
        );

        // Create.
        let mut post = vec![
            ("name", name.as_str()),
            ("secret_type", slug),
            ("enabled", "on"),
        ];
        post.extend(fields.iter().copied());
        let res = w.post("/v/kv-test/secrets/-/new", &post).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{slug}");
        let v = w.kv.state.current(&name).unwrap();
        assert_eq!(
            v.content_type.as_deref(),
            Some(format!("application/vnd.keyring.{slug}+json;v=1").as_str())
        );
        let json = stored(&w, &name);
        assert_eq!(
            json.len(),
            fields.len(),
            "{slug}: exactly the type's fields"
        );
        for (k, val) in &fields {
            assert_eq!(json[*k], *val, "{slug}: {k} round-trips");
        }
        let first = v.version.clone();

        // The list and detail show the type's name, with no value read.
        let reads = w.kv.state.value_reads().len();
        let (_, list) = w.page("/v/kv-test/secrets").await;
        assert!(
            list.contains(&format!(
                "<td class=\"tech col-p3 cell-fluid\"><span class=\"clip clip-sm\">{}</span></td>",
                escaped(label)
            )),
            "{slug}"
        );
        let (_, detail) = w.page(&format!("/v/kv-test/secrets/{name}")).await;
        assert!(detail.contains(&format!("<dd>{}</dd>", escaped(label))));
        assert_eq!(w.kv.state.value_reads().len(), reads, "no value read");

        // Reveal shows each field with its own Copy.
        let res = w
            .post(&format!("/v/kv-test/secrets/{name}/reveal"), &[])
            .await;
        assert_eq!(res.status(), StatusCode::OK);
        assert!(
            res.headers()["cache-control"]
                .to_str()
                .unwrap()
                .contains("no-store")
        );
        let html = body_text(res).await;
        assert!(html.contains("showing any of them is a read of the secret"));
        for (k, val) in &fields {
            assert!(
                html.contains(&format!("data-copy=\"field-{k}\"")),
                "{slug}: {k}"
            );
            assert!(html.contains(&escaped(val)), "{slug}: {k} shown");
        }
        assert!(!html.contains("isn't in that type's format"));

        // Set a new value: the same fields, and the type is kept.
        let (_, form) = w.page(&format!("/v/kv-test/secrets/{name}/value")).await;
        for (k, val) in &fields {
            assert!(form.contains(&format!("name=\"{k}\"")));
            assert!(
                !form.contains(&escaped(val)),
                "{slug}: {k} not put in the form"
            );
        }
        let changed: Vec<(&str, String)> = fields
            .iter()
            .map(|(k, v)| (*k, format!("{v}-NEW").replace("\n-NEW", "-NEW\n")))
            .collect();
        let mut post: Vec<(&str, &str)> = vec![("enabled", "on")];
        post.extend(changed.iter().map(|(k, v)| (*k, v.as_str())));
        // A content type posted by hand doesn't change the type.
        post.push(("content_type", "text/plain"));
        let res = w
            .post(&format!("/v/kv-test/secrets/{name}/value"), &post)
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{slug}");
        let v = w.kv.state.current(&name).unwrap();
        assert!(
            v.content_type.unwrap().contains(slug),
            "{slug}: still typed"
        );
        let json = stored(&w, &name);
        for (k, val) in &changed {
            assert_eq!(json[*k], val.as_str());
        }

        // Roll back to the first version: the type comes with it.
        let res = w
            .post(
                &format!("/v/kv-test/secrets/{name}/rollback"),
                &[("version", &first)],
            )
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let v = w.kv.state.current(&name).unwrap();
        assert!(v.content_type.unwrap().contains(slug));
        let json = stored(&w, &name);
        for (k, val) in &fields {
            assert_eq!(json[*k], *val, "{slug}: {k} rolled back");
        }
    }
}

#[tokio::test]
async fn database_reveal_offers_connection_strings() {
    let w = support::world().await;
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[
                ("name", "app-db"),
                ("secret_type", "database"),
                ("enabled", "on"),
                ("server", "db.test"),
                ("database", "app"),
                ("username", "svc"),
                ("password", "a;b'c\"d"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let html = body_text(w.post("/v/kv-test/secrets/app-db/reveal", &[]).await).await;
    assert!(html.contains("Connection strings"));
    // SqlClient: double quotes, with a double quote doubled.
    assert!(html.contains(&escaped(
        "Server=\"db.test\";Database=\"app\";User ID=\"svc\";Password=\"a;b'c\"\"d\""
    )));
    // libpq: single quotes, with a single quote escaped by a backslash.
    assert!(html.contains(&escaped(
        "host='db.test' dbname='app' user='svc' password='a;b\\'c\"d'"
    )));
}

#[tokio::test]
async fn validation_errors_name_the_field_and_echo_no_secret_material() {
    let w = support::world().await;
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[
                ("name", "bad name"),
                ("secret_type", "login"),
                ("url", "https://ECHOURL.test"),
                ("username", "ECHOUSER"),
                ("password", ""),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        res.headers()["cache-control"]
            .to_str()
            .unwrap()
            .contains("no-store")
    );
    let html = body_text(res).await;
    assert!(html.contains("Enter the password."));
    assert!(html.contains("For safety, type the fields again."));
    assert!(!html.contains("ECHOURL") && !html.contains("ECHOUSER"));
    // The type is kept, so the same fields come back.
    assert!(html.contains("name=\"secret_type\" value=\"login\""));
    assert!(w.kv.state.current("bad-name").is_none());

    // Over the limit once encoded: the error names the field to shorten.
    let key = format!("{}\n", "\"".repeat(16 * 1024 - 1));
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[
                ("name", "big-key"),
                ("secret_type", "ssh-key"),
                ("private_key", &key),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(html.contains("over Key Vault&#39;s limit of 25,600 characters. Shorten Private key."));
    assert!(html.contains("id=\"private_key-error\""));
    assert!(w.kv.state.current("big-key").is_none());
}

/// The form for a new value has every field empty, and what is left so is saved
/// so. It says that before anybody loses a URL by changing a password.
#[tokio::test]
async fn a_new_value_warns_that_blank_fields_are_saved_blank() {
    let w = support::world().await;
    let login = r#"{"url":"https://a.example","username":"sam","password":"p","notes":"n"}"#;
    w.kv.state.put_with("shop", login, |v| {
        v.content_type = Some("application/vnd.keyring.login+json;v=1".into());
    });
    let warns = "a field left blank is saved blank";
    let (_, html) = w.page("/v/kv-test/secrets/shop/value").await;
    assert!(html.contains(warns), "{html}");
    assert!(!html.contains("a.example"), "the old value isn't read");
    let (_, html) = w.page("/v/kv-test/secrets/-/new?type=login").await;
    assert!(!html.contains(warns), "there is nothing to lose yet");
    // Nothing cuts what is pasted to fit without a word.
    let fields = html.split("name=\"secret_type\"").nth(1).unwrap();
    let fields = fields.split("Expiry</h2>").next().unwrap();
    assert!(!fields.contains("maxlength"), "{fields}");
}

/// A masked box holds one line, and the browser takes the line breaks out of
/// what is pasted there, so a key would be saved broken.
#[tokio::test]
async fn a_pem_key_in_a_one_line_field_is_refused() {
    let w = support::world().await;
    let pem = "-----BEGIN PRIVATE KEY-----MIIabc-----END PRIVATE KEY-----";
    let form = |key| {
        [
            ("name", "api"),
            ("secret_type", "api-key"),
            ("key", key),
            ("enabled", "on"),
        ]
    };
    let res = w.post("/v/kv-test/secrets/-/new", &form(pem)).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = support::body_text(res).await;
    assert!(html.contains("lost its line breaks"), "{html}");
    assert!(html.contains("id=\"key-error\"") && !html.contains("MIIabc"));
    // One with its breaks written out is on one line on purpose.
    let written = "-----BEGIN PRIVATE KEY-----\\nMIIabc\\n-----END PRIVATE KEY-----";
    let res = w.post("/v/kv-test/secrets/-/new", &form(written)).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn malformed_typed_values_show_as_plain_with_a_warning() {
    let w = support::world().await;
    let cases = [
        (
            "application/vnd.keyring.login+json;v=1",
            "MALFORMED not json",
        ),
        (
            "application/vnd.keyring.login+json;v=1",
            r#"{"url":"","username":"","password":"MALFORMED"}"#,
        ),
        (
            "application/vnd.keyring.api-key+json;v=1",
            r#"{"key":"MALFORMED","endpoint":"","notes":"","extra":""}"#,
        ),
        (
            "application/vnd.keyring.api-key+json;v=1",
            r#"{"key":7,"endpoint":"MALFORMED","notes":""}"#,
        ),
        (
            "application/vnd.keyring.login+json;v=2",
            r#"{"url":"","username":"","password":"MALFORMED","notes":""}"#,
        ),
        ("application/vnd.keyring.wifi+json;v=1", "MALFORMED wifi"),
    ];
    for (i, (ct, value)) in cases.iter().enumerate() {
        let name = format!("odd-{i}");
        w.kv.state
            .put_with(&name, value, |v| v.content_type = Some((*ct).into()));
        let res = w
            .post(&format!("/v/kv-test/secrets/{name}/reveal"), &[])
            .await;
        assert_eq!(res.status(), StatusCode::OK, "case {i}");
        let html = body_text(res).await;
        // A type that this Keyring doesn't know has no format to be out of,
        // and a new value alone would leave it as it is.
        let unknown = ct.contains("wifi") || !ct.ends_with("v=1");
        let format = html.contains("isn't in that type's format");
        let version = html.contains("this version of Keyring doesn't know");
        assert_eq!((format, version), (!unknown, unknown), "case {i}: {html}");
        assert!(html.contains("id=\"secret-value\""), "case {i}: plain box");
        assert!(html.contains("MALFORMED"), "case {i}: value shown");
        if unknown {
            let path = format!("/v/kv-test/secrets/{name}/value");
            let fields = [("value", "MALFORMED no more"), ("content_type", "")];
            let mut fields: Vec<(&str, &str)> = fields.to_vec();
            fields.push(("enabled", "on"));
            let res = w.post(&path, &fields).await;
            assert_eq!(res.status(), StatusCode::SEE_OTHER, "case {i}");
            let read = format!("/v/kv-test/secrets/{name}/reveal");
            let html = body_text(w.post(&read, &[]).await).await;
            assert!(html.contains("MALFORMED no more"), "case {i}: {html}");
            assert!(!html.contains("doesn't know"), "case {i}: {html}");
        }
    }
}

#[tokio::test]
async fn other_content_types_behave_as_before() {
    let w = support::world().await;
    for (i, ct) in [None, Some("text/plain"), Some("application/json")]
        .into_iter()
        .enumerate()
    {
        let name = format!("plain-{i}");
        w.kv.state.put_with(&name, "{\"a\":\"PLAINVALUE\"}", |v| {
            v.content_type = ct.map(str::to_owned)
        });
        let html = body_text(
            w.post(&format!("/v/kv-test/secrets/{name}/reveal"), &[])
                .await,
        )
        .await;
        assert!(html.contains("id=\"secret-value\""));
        assert!(!html.contains("data-copy=\"field-"));
        assert!(!html.contains("isn't in that type's format"));
        let (_, form) = w.page(&format!("/v/kv-test/secrets/{name}/value")).await;
        assert!(form.contains("name=\"value\""));
        let res = w
            .post(
                &format!("/v/kv-test/secrets/{name}/value"),
                &[
                    ("value", "next"),
                    ("content_type", ct.unwrap_or_default()),
                    ("enabled", "on"),
                ],
            )
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let v = w.kv.state.current(&name).unwrap();
        assert_eq!(v.value, "next");
        assert_eq!(v.content_type.as_deref(), ct);
    }
    // A Keyring content type typed by hand on a plain secret is refused.
    let res = w
        .post(
            "/v/kv-test/secrets/-/new",
            &[
                ("name", "sneaky"),
                ("value", "x"),
                ("content_type", "application/vnd.keyring.login+json;v=1"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(w.kv.state.current("sneaky").is_none());
    // The same on one that is there already.
    w.kv.state.put("ordinary", "x");
    for path in ["value", "edit"] {
        let path = format!("/v/kv-test/secrets/ordinary/{path}");
        let shown = crate::route_sweep::shown_by(&w, &path).await;
        let mut form: Vec<(&str, &str)> = shown.iter().map(|(k, v)| (*k, v.as_str())).collect();
        form.push(("value", "y"));
        form.push(("content_type", "application/vnd.keyring.login+json;v=1"));
        let res = w.post(&path, &form).await;
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY, "{path}");
        let html = body_text(res).await;
        assert!(html.contains("Keyring&#39;s own secret types"), "{html}");
        let now = w.kv.state.current("ordinary").unwrap();
        assert_eq!((now.value.as_str(), now.content_type), ("x", None));
    }
}

#[tokio::test]
async fn edit_details_keeps_the_type() {
    let w = support::world().await;
    let ct = "application/vnd.keyring.api-key+json;v=1";
    w.kv.state
        .put_with("api", r#"{"key":"k","endpoint":"","notes":""}"#, |v| {
            v.content_type = Some(ct.into())
        });
    let (_, html) = w.page("/v/kv-test/secrets/api/edit").await;
    assert!(!html.contains("name=\"content_type\""), "not editable");
    let version = support::hidden_value(&html, "version").unwrap();
    let updated = support::hidden_value(&html, "updated").unwrap();
    let res = w
        .post(
            "/v/kv-test/secrets/api/edit",
            &[
                ("version", &version),
                ("updated", &updated),
                ("tag-name-1", "env"),
                ("tag-value-1", "prod"),
                ("enabled", "on"),
                ("content_type", "text/plain"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER, "{}", location(&res));
    let v = w.kv.state.current("api").unwrap();
    assert_eq!(v.content_type.as_deref(), Some(ct));
    assert_eq!(v.tags.get("env").map(String::as_str), Some("prod"));
}

#[tokio::test]
async fn the_reason_page_never_carries_typed_fields() {
    let w = support::world_with(&[("KEYRING_REQUIRE_REASON", "all")]).await;
    // The forms ask for the reason themselves.
    let (_, html) = w.page("/v/kv-test/secrets/-/new?type=login").await;
    assert!(html.contains("name=\"reason\""));

    let mut markers = Vec::new();
    for (slug, _, fields) in samples() {
        let mut post = vec![("name", "gated"), ("secret_type", slug)];
        post.extend(fields.iter().copied());
        markers.extend(fields.iter().map(|(_, v)| *v));
        let res = w.post("/v/kv-test/secrets/-/new", &post).await;
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY, "{slug}");
        let html = body_text(res).await;
        assert!(html.contains("href=\"#reason\""), "{slug}: {html}");
        let kind = format!("name=\"secret_type\" value=\"{slug}\"");
        assert!(html.contains(&kind), "{slug}: still that type: {html}");
        assert!(!html.contains("type=\"hidden\" name=\"password\""));
        for (k, v) in &fields {
            let shown = html.contains(*v) || html.contains(&escaped(v));
            assert!(!shown, "{slug}: {k} written into the page");
        }
    }
    // Set a new value is never carried either.
    w.kv.state.put_with(
        "gated-api",
        r#"{"key":"k","endpoint":"","notes":""}"#,
        |v| v.content_type = Some("application/vnd.keyring.api-key+json;v=1".into()),
    );
    let res = w
        .post(
            "/v/kv-test/secrets/gated-api/value",
            &[("key", "SETVALUEKEY"), ("endpoint", "SETVALUEEND")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = body_text(res).await;
    assert!(!html.contains("SETVALUEKEY") && !html.contains("SETVALUEEND"));
    assert!(w.kv.state.current("gated").is_none(), "nothing saved");
    assert!(!markers.is_empty());
}
