//! Broken answers from a mock service, for checking that Keyring says so:
//! what a failing Azure service, a proxy or a captive portal in between
//! would send. Set on `KvState`, `ArmState` or `IdpState`; `None` is a healthy service.

use std::sync::Mutex;

use axum::body::Body;
use axum::extract::Request;
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use serde_json::json;

use super::json_response;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Broken {
    /// An error status with Azure's error body.
    Status(u16),
    /// An error status that asks for a sign-in with MFA, as Azure Resource
    /// Manager does.
    WantsMfa(u16),
    /// An error status with a page of HTML, as a gateway sends.
    HtmlStatus(u16),
    /// 204 with nothing. Not in [`Self::ALL`]: it is how a service says that
    /// it has nothing.
    NoContent,
    /// 200 with a page of HTML.
    Html,
    /// 200 with nothing.
    Empty,
    /// 200 with the JSON `null`.
    Null,
    /// 200 with an object whose fields have other types than they should.
    WrongTypes,
    /// The request is carried out, and the answer is cut off half way.
    CutShort,
    /// The request is carried out, and never answered. Not in [`Self::ALL`]:
    /// it takes a time limit to end.
    Hang,
    /// The right answer, but for one value in it, which the number picks: it
    /// is gone, null, of another type, empty, endless or hostile. Not in
    /// [`Self::ALL`]: `tests/integration/odd_answers.rs` has it.
    Odd(u64),
}

/// What an odd answer has in it, so that a page can be searched for it.
pub(crate) const HOSTILE: &str = "zq7<x onx=1>\"'";

/// Every place in `v` below the top, as JSON pointers.
fn places(v: &serde_json::Value, at: &str, out: &mut Vec<String>) {
    let mut below = |key: String, v| {
        let at = format!("{at}/{key}");
        out.push(at.clone());
        places(v, &at, out);
    };
    match v {
        serde_json::Value::Object(m) => {
            for (k, v) in m {
                below(k.replace('~', "~0").replace('/', "~1"), v);
            }
        }
        serde_json::Value::Array(l) => {
            for (i, v) in l.iter().enumerate() {
                below(i.to_string(), v);
            }
        }
        _ => {}
    }
}

/// `v` with one value in it made odd, and what was done.
pub(crate) fn odd(v: &mut serde_json::Value, pick: u64) -> String {
    let mut all = Vec::new();
    places(v, "", &mut all);
    if all.is_empty() {
        return "nothing to change".into();
    }
    let n = all.len() as u64;
    let at = &all[(pick % n) as usize];
    let was = v.pointer(at).unwrap().clone();
    let now = match pick / n % 13 {
        0 => {
            let (up, key) = at.rsplit_once('/').unwrap();
            match v.pointer_mut(up).unwrap() {
                serde_json::Value::Object(m) => {
                    m.remove(&key.replace("~1", "/").replace("~0", "~"));
                }
                serde_json::Value::Array(l) => {
                    l.remove(key.parse().unwrap());
                }
                _ => unreachable!(),
            }
            return format!("{at} is gone");
        }
        1 => json!(null),
        2 => json!(""),
        3 => json!(HOSTILE),
        4 => json!("a".repeat(70_000)),
        5 => json!(-1),
        6 => json!(i64::MAX),
        7 => json!(1e300),
        8 => json!({}),
        9 => json!([]),
        10 => json!(true),
        11 => json!([was, was]),
        _ => match was.as_str() {
            Some(s) => json!(format!(" {}\n", s.to_uppercase())),
            None => json!(was.to_string()),
        },
    };
    let said = now.to_string().chars().take(40).collect::<String>();
    *v.pointer_mut(at).unwrap() = now;
    format!("{at} is {said}")
}

impl Broken {
    pub(crate) const ALL: [Broken; 16] = [
        Broken::Status(400),
        Broken::Status(401),
        Broken::Status(403),
        Broken::Status(404),
        Broken::Status(409),
        Broken::Status(429),
        Broken::Status(500),
        Broken::Status(503),
        Broken::HtmlStatus(502),
        Broken::Html,
        Broken::Empty,
        Broken::Null,
        Broken::WrongTypes,
        Broken::CutShort,
        Broken::WantsMfa(401),
        Broken::WantsMfa(403),
    ];

    /// The service did what was asked, whatever it answered.
    pub(crate) fn carried_out(self) -> bool {
        matches!(self, Broken::CutShort | Broken::Hang | Broken::Odd(_))
    }
}

/// Which requests break, and how.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Fault {
    how: Broken,
    /// Only requests that change something.
    writes_only: bool,
    /// Only requests whose path ends so.
    path: &'static str,
}

impl Fault {
    pub(crate) fn every_request(how: Broken) -> Self {
        Self::at("", how)
    }

    pub(crate) fn writes(how: Broken) -> Self {
        Self {
            writes_only: true,
            ..Self::at("", how)
        }
    }

    pub(crate) fn at(path: &'static str, how: Broken) -> Self {
        Self {
            how,
            writes_only: false,
            path,
        }
    }
}

/// What [`Broken::WantsMfa`] asks of the sign-in.
pub(crate) const MFA_WANTED: &str =
    r#"{"access_token":{"acrs":{"essential":true,"values":["p1"]}}}"#;

const PAGE: &str = "<html><head><title>LEAKED-GATEWAY-PAGE</title></head><body>x</body></html>";

pub(crate) async fn answer(fault: &Mutex<Option<Fault>>, req: Request, next: Next) -> Response {
    let Some(f) = *fault.lock().unwrap() else {
        return next.run(req).await;
    };
    let read = *req.method() == Method::GET || req.uri().path().contains("ResourceGraph");
    if f.writes_only && read || !req.uri().path().ends_with(f.path) {
        return next.run(req).await;
    }
    let ok = |body: String, kind: &str| {
        Response::builder()
            .header("content-type", kind)
            .body(Body::from(body))
            .unwrap()
    };
    match f.how {
        Broken::Status(code) => {
            let mut res = json_response(
                StatusCode::from_u16(code).unwrap(),
                json!({"error": {"code": "MockFault", "message": "LEAKED-AZURE-MESSAGE"}}),
            );
            res.headers_mut()
                .insert("retry-after", "0".parse().unwrap());
            res
        }
        Broken::WantsMfa(code) => {
            use base64::Engine;
            let claims = base64::engine::general_purpose::STANDARD.encode(MFA_WANTED);
            let mut res = json_response(
                StatusCode::from_u16(code).unwrap(),
                json!({"error": {"code": "RequestDisallowedByPolicy", "message": "LEAKED-AZURE-MESSAGE"}}),
            );
            let asks = format!(
                "Bearer authorization_uri=\"https://login.microsoftonline.com/t\", error=\"insufficient_claims\", claims=\"{claims}\""
            );
            res.headers_mut()
                .insert("www-authenticate", asks.parse().unwrap());
            res
        }
        Broken::HtmlStatus(code) => {
            let mut res = ok(PAGE.into(), "text/html");
            *res.status_mut() = StatusCode::from_u16(code).unwrap();
            res.headers_mut()
                .insert("retry-after", "0".parse().unwrap());
            res
        }
        Broken::NoContent => {
            let mut res = ok(String::new(), "application/json");
            *res.status_mut() = StatusCode::NO_CONTENT;
            res
        }
        Broken::Html => ok(PAGE.into(), "text/html"),
        Broken::Empty => ok(String::new(), "application/json"),
        Broken::Null => ok("null".into(), "application/json"),
        Broken::WrongTypes => ok(
            json!({"value": "x", "id": 7, "attributes": [], "data": {"a": 1}, "tags": 1,
                   "properties": "p", "tables": 3, "kid": {}, "key": "k", "nextLink": 9})
            .to_string(),
            "application/json",
        ),
        Broken::Hang => {
            next.run(req).await;
            std::future::pending().await
        }
        Broken::Odd(pick) => {
            use http_body_util::BodyExt;
            let (parts, body) = next.run(req).await.into_parts();
            let bytes = body.collect().await.unwrap().to_bytes();
            let bytes = match serde_json::from_slice(&bytes) {
                Ok(mut v) => {
                    odd(&mut v, pick);
                    v.to_string().into()
                }
                Err(_) => bytes,
            };
            let mut res = Response::from_parts(parts, Body::from(bytes));
            res.headers_mut().remove("content-length");
            res
        }
        Broken::CutShort => {
            use http_body_util::BodyExt;
            let (parts, body) = next.run(req).await.into_parts();
            let bytes = body.collect().await.unwrap().to_bytes();
            // An answer with no body (a 204) can't be cut.
            let mut res = Response::from_parts(parts, Body::from(bytes.slice(..bytes.len() / 2)));
            res.headers_mut().remove("content-length");
            res
        }
    }
}
