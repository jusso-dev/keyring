//! Opening an edit form and saving it untouched changes nothing, whatever
//! the item holds: tags, dates and types set in the portal or by a script,
//! in shapes Keyring's own forms never make. Nor does it get in the way: a
//! form is never refused for something the person didn't touch.

use std::collections::BTreeMap;

use axum::http::StatusCode;

use crate::bug_history_props::{Rng, cases};
use crate::support;
use support::browser::untouched_form;

const NAMES: [&str; 22] = [
    "env",
    "team",
    "owner",
    "Owner",
    "notify",
    "description",
    "keyring-reveal",
    "Keyring-Reveal",
    "rotation-status",
    "rotated-by",
    "file-encoding",
    "UPPER",
    "odd name",
    "a=b",
    " lead",
    "trail ",
    "\u{e9}",
    "zero\u{200b}width",
    "x\ty",
    "n\nl",
    "<b>",
    "\"q\"",
];

const VALUES: [&str; 26] = [
    "prod",
    "",
    " spaced ",
    "a=b;c",
    "line\nbreak",
    "crlf\r\nbreak",
    "\nstarts",
    "ends\n",
    "\r",
    "tab\tbed",
    "x\u{0}y",
    "<b>bold</b>",
    "\"q\" & 'q'",
    "&amp;",
    "\u{e9}",
    "\u{202e}x",
    "\u{1f511}",
    "not an address",
    "ann@example.com",
    "ann@example.com, bo@example.com",
    "ann@example.com,",
    "copy-only",
    "none",
    "maybe",
    "failed",
    "2026-02-31",
];

const TYPES: [Option<&str>; 6] = [
    None,
    Some("text/plain"),
    Some(" odd ; charset=x "),
    Some("a\"b<c"),
    // Like one of Keyring's own, from a version that doesn't exist.
    Some("application/vnd.keyring.login+json;v=9"),
    Some("application/json"),
];

const FORMS: [(&str, &str); 3] = [
    ("secret", "/v/kv-test/secrets/x/edit"),
    ("certificate", "/v/kv-test/certificates/x/details"),
    ("key", "/v/kv-test/keys/x/details"),
];

/// The one item in the vault, all of it that Key Vault keeps but the time it
/// was last updated.
fn stored(w: &support::World, kind: &str) -> String {
    let s = &w.kv.state;
    match kind {
        "secret" => {
            let mut item = s.secrets.lock().unwrap()["x"].clone();
            item.versions.iter_mut().for_each(|v| v.updated = 0);
            format!("{item:?}")
        }
        "certificate" => {
            let mut item = s.certs.lock().unwrap()["x"].clone();
            item.versions.iter_mut().for_each(|v| {
                v.updated = 0;
                v.der = None;
            });
            format!("{item:?}")
        }
        _ => {
            let mut item = s.keys.lock().unwrap()["x"].clone();
            item.versions.iter_mut().for_each(|v| v.updated = 0);
            format!("{item:?}")
        }
    }
}

/// Put one item in the vault, with anything in its tags, dates and type.
fn put_an_odd_one(w: &support::World, kind: &str, r: &mut Rng) {
    let now = keyring::azure::secrets::now_ts();
    let tags: BTreeMap<String, String> = (0..r.usize(6))
        .map(|_| {
            let value = if r.usize(12) == 0 {
                "v".repeat(256)
            } else {
                (*r.pick(&VALUES)).to_owned()
            };
            ((*r.pick(&NAMES)).to_owned(), value)
        })
        .collect();
    // From 40 days ago to a year ahead, to the second.
    let mut date = || (r.usize(2) == 0).then(|| now + r.usize(400 * 86_400) as i64 - 40 * 86_400);
    let (expires, starts) = (date(), date());
    let enabled = r.usize(3) > 0;
    let content_type = r.pick(&TYPES).map(str::to_owned);
    let s = &w.kv.state;
    match kind {
        "secret" => {
            s.secrets.lock().unwrap().clear();
            s.put_with("x", "the value", |v| {
                v.tags = tags;
                v.exp = expires;
                v.nbf = starts;
                v.enabled = enabled;
                v.content_type = content_type;
            });
        }
        "certificate" => {
            s.certs.lock().unwrap().clear();
            s.add_cert("x", true, "UEZY");
            s.certs.lock().unwrap().get_mut("x").unwrap().versions[0].tags = tags;
        }
        _ => {
            s.keys.lock().unwrap().clear();
            s.add_key_with("x", "RSA", |v| {
                v.tags = tags;
                v.exp = expires;
                v.enabled = enabled;
            });
        }
    }
}

#[tokio::test]
async fn saving_an_untouched_form_changes_nothing() {
    let mut w = support::world().await;
    let r = &mut Rng::from_env(0x5eed_0005);
    for n in 0..cases() {
        // Saving it as it is comes to nothing, which one person may do only
        // so often to one item.
        if n % 4 == 0 {
            w = support::world().await;
        }
        for (kind, path) in FORMS {
            put_an_odd_one(&w, kind, r);
            let before = stored(&w, kind);
            let (status, html) = w.page(path).await;
            assert_eq!(status, StatusCode::OK, "opening {before}");
            let form = untouched_form(&html, path);
            let fields: Vec<(&str, &str)> = form
                .iter()
                .filter(|(k, _)| k != "csrf")
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let res = w.post(path, &fields).await;
            let status = res.status();
            let html = support::body_text(res).await;
            assert!(
                status.is_redirection(),
                "{status} for a form nobody touched: {}\n{before}",
                html.split("field-error")
                    .nth(1)
                    .unwrap_or_default()
                    .chars()
                    .take(200)
                    .collect::<String>()
            );
            assert_eq!(stored(&w, kind), before);
        }
    }
}

/// The same for a key's rotation policy, with its times written any of the
/// ways Key Vault takes: the form shows days, and gives back what was there.
#[tokio::test]
async fn saving_an_untouched_rotation_policy_changes_nothing() {
    use serde_json::{Value, json};
    let path = "/v/kv-test/keys/x/rotation";
    let w = support::world().await;
    let r = &mut Rng::from_env(0x5eed_0006);
    for _ in 0..cases() {
        w.kv.state.keys.lock().unwrap().clear();
        w.kv.state.add_key_with("x", "RSA", |_| {});
        let mut actions = Vec::new();
        if r.usize(4) > 0 {
            let from = *r.pick(&["timeAfterCreate", "timeBeforeExpiry"]);
            // The longest is 10 days short of a year, or of 12 months.
            let after = *r.pick(&["P28D", "P1M", "P30D", "P2M", "P7W", "P355D"]);
            actions.push(json!({"trigger": {from: after}, "action": {"type": "Rotate"}}));
        }
        if r.usize(4) > 0 {
            let before = *r.pick(&["P3D", "P7D", "P1W", "P2W", "P20D"]);
            actions.push(
                json!({"trigger": {"timeBeforeExpiry": before}, "action": {"type": "Notify"}}),
            );
        }
        let expiry = *r.pick(&["P90D", "P3M", "P1Y", "P12M", "P18M", "P1Y6M", "P2Y"]);
        let policy = json!({
            "lifetimeActions": actions,
            "attributes": {"expiryTime": expiry, "created": 1, "updated": 1},
        });
        let kept = |p: &Value| {
            (
                p["lifetimeActions"].clone(),
                p["attributes"]["expiryTime"].clone(),
            )
        };
        w.kv.state
            .keys
            .lock()
            .unwrap()
            .get_mut("x")
            .unwrap()
            .rotation = policy.clone();
        let (_, html) = w.page(path).await;
        let form = untouched_form(&html, path);
        let fields: Vec<(&str, &str)> = form
            .iter()
            .filter(|(k, _)| k != "csrf")
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let status = w.post(path, &fields).await.status();
        assert!(status.is_redirection(), "{status}: {policy}");
        let after = w.kv.state.keys.lock().unwrap()["x"].rotation.clone();
        assert_eq!(kept(&after), kept(&policy));
    }
}

/// Two months are more than 60 days, so Key Vault takes a notice 60 days
/// before the end of them. Keyring counts 30 to a month. Left alone, the two
/// are not its business.
#[tokio::test]
async fn a_policy_left_alone_isnt_refused_over_the_length_of_a_month() {
    let path = "/v/kv-test/keys/x/rotation";
    let w = support::world().await;
    w.kv.state.add_key_with("x", "RSA", |_| {});
    let policy = serde_json::json!({
        "lifetimeActions": [{"trigger": {"timeBeforeExpiry": "P60D"}, "action": {"type": "Notify"}}],
        "attributes": {"expiryTime": "P2M", "created": 1, "updated": 1},
    });
    let rotation = || w.kv.state.keys.lock().unwrap()["x"].rotation.clone();
    w.kv.state
        .keys
        .lock()
        .unwrap()
        .get_mut("x")
        .unwrap()
        .rotation = policy.clone();
    let (_, html) = w.page(path).await;
    let mut form = untouched_form(&html, path);
    form.retain(|(k, _)| k != "csrf");
    let send = async |form: &[(String, String)]| {
        let fields: Vec<(&str, &str)> = form.iter().map(|(k, v)| (&**k, &**v)).collect();
        w.post(path, &fields).await.status()
    };
    let status = send(&form).await;
    assert!(status.is_redirection(), "{status}");
    assert_eq!(rotation()["attributes"]["expiryTime"], "P2M");
    // Typed, they are.
    for (k, v) in &mut form {
        if k == "notify_before" {
            *v = "61".into();
        }
    }
    assert_eq!(send(&form).await, StatusCode::UNPROCESSABLE_ENTITY);
}

/// Forms that can come back with something to fix, and the fields each never
/// repeats: a secret's value, or any part of a typed one.
const RETURNED: [(&str, &[&str]); 11] = [
    ("/v/kv-test/secrets/-/new", &["value"]),
    (
        "/v/kv-test/secrets/-/new?type=login",
        &["url", "username", "password", "notes"],
    ),
    ("/v/kv-test/secrets/db-password/edit", &[]),
    ("/v/kv-test/secrets/db-password/value", &["value"]),
    ("/v/kv-test/secrets/db-password/share", &[]),
    ("/v/kv-test/certificates/-/new", &[]),
    ("/v/kv-test/certificates/web-tls/details", &[]),
    ("/v/kv-test/certificates/web-tls/renewal", &[]),
    ("/v/kv-test/keys/-/new", &[]),
    ("/v/kv-test/keys/app-key/rotation", &[]),
    ("/environments/set?vaults=kv-test", &["env-val-1"]),
];

const TYPED: [&str; 13] = [
    "bad name!",
    "x",
    "2020-01-01",
    "-5",
    "999999",
    "a, b",
    "ann@example.com",
    "not an address",
    "line one\r\nline two",
    "<b>",
    "\"q\" & 'q'",
    "keyring-reveal",
    "\u{e9}\u{1f511}",
];

/// A form that comes back with an error still has everything that was typed,
/// so nobody starts again for one wrong field. A secret value is the
/// exception: it is never sent back to the page.
#[tokio::test]
async fn a_form_with_an_error_keeps_what_was_typed() {
    let w = crate::hardening::seeded().await;
    *w.arm.state.vaults.lock().unwrap() = vec![support::vault_row("kv-test", "sub-a", true)];
    let r = &mut Rng::from_env(0x5eed_0007);
    let mut returned = 0;
    for _ in 0..cases() / 10 {
        for (path, secret) in RETURNED {
            let (status, html) = w.page(path).await;
            if status == StatusCode::NOT_FOUND {
                // An earlier round got everything right.
                continue;
            }
            assert_eq!(status, StatusCode::OK, "{path}");
            let action = path.split('?').next().unwrap();
            let mut form = untouched_form(&html, action);
            for (name, value) in &mut form {
                let area = html.contains(&format!("<textarea id=\"{name}\""));
                let text = area
                    || ["text", "number", "password", "search"]
                        .iter()
                        .any(|t| html.contains(&format!("name=\"{name}\" type=\"{t}\"")));
                if text && r.usize(2) == 0 {
                    let typed = *r.pick(&TYPED);
                    *value = if area {
                        typed.to_owned()
                    } else {
                        typed.replace("\r\n", "")
                    };
                }
            }
            let fields: Vec<(&str, &str)> = form
                .iter()
                .filter(|(k, _)| k != "csrf")
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let res = w.post(action, &fields).await;
            if res.status() != StatusCode::UNPROCESSABLE_ENTITY {
                continue;
            }
            returned += 1;
            let html = support::body_text(res).await;
            let back = untouched_form(&html, action);
            for (name, value) in fields {
                // What the page itself says of the name that is on it now.
                if name == "saw_name" || name.starts_with("env-saw-") {
                    continue;
                }
                let got = back
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| v.as_str());
                if secret.contains(&name) {
                    assert_eq!(got, Some(""), "{path} repeats {name}");
                } else {
                    assert_eq!(got, Some(value), "{path} lost {name}");
                }
            }
        }
    }
    assert!(returned > cases() / 2, "only {returned} forms came back");
}

/// Each form filled in as a browser would, but for one thing that can't be
/// right: it comes back with the reason beside that field, and nothing is
/// written.
#[tokio::test]
async fn one_thing_wrong_on_a_form_is_said_beside_it() {
    const NEW: &str = "/v/kv-test/secrets/-/new";
    const VALUE: &str = "/v/kv-test/secrets/dated/value";
    const EDIT: &str = "/v/kv-test/secrets/dated/edit";
    const CERTIFICATE: &str = "/v/kv-test/certificates/-/new";
    const KEY: &str = "/v/kv-test/keys/-/new";
    const ROTATION: &str = "/v/kv-test/keys/app-key/rotation";
    let not_real = "isn&#39;t a real date. Use the date picker or type YYYY-MM-DD.";
    let passed = "The expiry date has already passed.";
    type Wrong = (
        &'static str,
        &'static [(&'static str, &'static str)],
        &'static str,
        &'static str,
    );
    let cases: Vec<Wrong> = vec![
        (
            NEW,
            &[("content_type", "256 LETTERS")],
            "content_type",
            "up to 255 characters.",
        ),
        (NEW, &[("expires", "2031-02-30")], "expires", not_real),
        (NEW, &[("expires", "YESTERDAY")], "expires", passed),
        (NEW, &[("not_before", "soon")], "not_before", not_real),
        (
            VALUE,
            &[("content_type", "256 LETTERS")],
            "content_type",
            "up to 255 characters.",
        ),
        (VALUE, &[("expires", "never")], "expires", not_real),
        (
            EDIT,
            &[("content_type", "256 LETTERS")],
            "content_type",
            "up to 255 characters.",
        ),
        (
            EDIT,
            &[("not_before", "")],
            "not_before",
            "remove the start date",
        ),
        (
            EDIT,
            &[("expires", "")],
            "expires",
            "remove the expiry date",
        ),
        (
            CERTIFICATE,
            &[("common_name", "65 LETTERS")],
            "common_name",
            "up to 64 characters.",
        ),
        (
            CERTIFICATE,
            &[("common_name", "CN=a,O=b")],
            "common_name",
            "without CN= or commas.",
        ),
        (
            KEY,
            &[("key_type", "DSA")],
            "key_type",
            "Pick a key type from the list.",
        ),
        (
            KEY,
            &[("ops", "import")],
            "ops",
            "Pick operations from the list.",
        ),
        (
            KEY,
            &[("key_type", "EC-P-256"), ("ops", "encrypt")],
            "ops",
            "only sign and verify.",
        ),
        (KEY, &[("expires", "YESTERDAY")], "expires", passed),
        (KEY, &[("expires", "31/12/2031")], "expires", not_real),
        (
            ROTATION,
            &[("rotate_when", "now")],
            "rotate_days",
            "Pick when to rotate from the list.",
        ),
        (ROTATION, &[("rotate_days", "3")], "rotate_days", "7"),
        (
            ROTATION,
            &[
                ("rotate_when", "expiry"),
                ("rotate_days", "30"),
                ("expiry", ""),
            ],
            "rotate_days",
            "so set an expiry too.",
        ),
        (
            ROTATION,
            &[("expiry", "60"), ("rotate_days", "58")],
            "rotate_days",
            "pick 53 days or fewer",
        ),
        (
            ROTATION,
            &[("expiry", ""), ("notify_before", "30")],
            "notify_before",
            "so set an expiry too.",
        ),
        (
            ROTATION,
            &[("expiry", "60"), ("notify_before", "60")],
            "notify_before",
            "Pick fewer days than the expiry.",
        ),
    ];
    let w = support::world().await;
    let day = 86_400;
    w.kv.state.put_with("dated", "x", |v| {
        v.nbf = Some(support::now_unix() - 30 * day);
        v.exp = Some(support::now_unix() + 300 * day);
    });
    w.kv.state.add_key_with("app-key", "RSA", |_| {});
    let filled: &[(&str, &str)] = &[
        ("name", "new-item"),
        ("value", "x"),
        ("common_name", "app.example.com"),
    ];
    let before = crate::hardening::kv_snapshot(&w);
    let post = async |path: &str, wrong: &[(&str, &str)]| {
        let (_, html) = w.page(path).await;
        let mut form = support::browser::untouched_form(&html, path);
        form.retain(|(k, _)| k != "csrf");
        for (name, value) in filled.iter().chain(wrong) {
            let value = match *value {
                "65 LETTERS" => "x".repeat(65),
                "256 LETTERS" => "x".repeat(256),
                "YESTERDAY" => support::iso_date_in_days(-1),
                "TOMORROW" => support::iso_date_in_days(1),
                given => given.to_owned(),
            };
            // What the page has no field for isn't sent.
            if html.contains(&format!("name=\"{name}\"")) {
                form.retain(|(k, _)| k != name);
                form.push(((*name).to_owned(), value));
            }
        }
        let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (&**k, &**v)).collect();
        let res = w.post(path, &form).await;
        (res.status(), support::body_text(res).await)
    };
    for (path, wrong, field, says) in &cases {
        let (status, html) = post(path, wrong).await;
        assert_eq!(status, 422, "{path} {wrong:?}: {html}");
        let at = html.find(&format!("id=\"{field}-error\""));
        let at = at.unwrap_or_else(|| panic!("{path} {wrong:?}: nothing by {field}: {html}"));
        let said = &html[at..at + html[at..].find("</p>").unwrap()];
        assert!(said.contains(says), "{path} {wrong:?}: {said}");
        assert_eq!(
            html.matches("<p class=\"field-error\"").count(),
            1,
            "{path} {wrong:?}"
        );
        assert_eq!(
            before,
            crate::hardening::kv_snapshot(&w),
            "{path} {wrong:?}"
        );
    }
    // And with nothing wrong, each of them goes through.
    for (path, name) in [
        (NEW, "a-secret"),
        (VALUE, ""),
        (EDIT, ""),
        (CERTIFICATE, "a-certificate"),
        (KEY, "a-key"),
        (ROTATION, ""),
    ] {
        let (status, html) = post(path, &[("name", name)]).await;
        assert_eq!(status, 303, "{path}: {html}");
    }
    let (status, _) = post(VALUE, &[("expires", "TOMORROW")]).await;
    assert_eq!(status, 303);
}
