//! Minimal cookie reading and writing. Small enough that a cookie crate isn't
//! worth the extra dependency.

use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue};

/// Find a cookie value by name in the request's `Cookie` headers. Read one
/// cookie at a time: one from another app on the same domain that isn't
/// ASCII, or isn't text at all, is passed over and hides no other.
///
/// Only spaces and tabs are taken off around a cookie. A browser lets no
/// other site set a name that starts with `__Host-`, but it doesn't guard one
/// with a Unicode space in front, which `str::trim` would turn into ours.
pub fn get<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(COOKIE)
        .iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b';'))
        .filter_map(|pair| {
            let pair = std::str::from_utf8(pair).ok()?;
            pair.trim_matches([' ', '\t']).split_once('=')
        })
        .find(|(k, v)| *k == name && !v.is_empty())
        .map(|(_, v)| v)
}

/// Attributes shared by every cookie Keyring sets.
#[derive(Debug, Clone, Copy)]
pub struct CookieOptions {
    pub secure: bool,
}

impl CookieOptions {
    /// `Set-Cookie` value for an http-only, `SameSite=Lax` cookie on `/`.
    /// `max_age` of `None` makes a browser-session cookie.
    pub fn set(&self, name: &str, value: &str, max_age: Option<u64>) -> String {
        let mut out = format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax");
        if self.secure {
            out.push_str("; Secure");
        }
        if let Some(secs) = max_age {
            out.push_str(&format!("; Max-Age={secs}"));
        }
        out
    }

    /// `Set-Cookie` value that removes a cookie.
    pub fn clear(&self, name: &str) -> String {
        self.set(name, "", Some(0))
    }

    /// Append a `Set-Cookie` header to `headers`.
    pub fn append_set(
        &self,
        headers: &mut HeaderMap,
        name: &str,
        value: &str,
        max_age: Option<u64>,
    ) {
        if let Ok(v) = HeaderValue::from_str(&self.set(name, value, max_age)) {
            headers.append(SET_COOKIE, v);
        }
    }

    /// Append a clearing `Set-Cookie` header to `headers`.
    pub fn append_clear(&self, headers: &mut HeaderMap, name: &str) {
        if let Ok(v) = HeaderValue::from_str(&self.clear(name)) {
            headers.append(SET_COOKIE, v);
        }
    }

    /// Use the `__Host-` prefix over HTTPS, so the browser refuses the cookie
    /// unless it is `Secure`, host-only and on `/`.
    pub fn name(&self, base: &str) -> String {
        if self.secure {
            format!("__Host-{base}")
        } else {
            base.to_owned()
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn reads_cookie_by_name() {
        let mut h = HeaderMap::new();
        h.append(COOKIE, HeaderValue::from_static("a=1; keyring_session=abc"));
        h.append(COOKIE, HeaderValue::from_static("b=2"));
        assert_eq!(get(&h, "keyring_session"), Some("abc"));
        assert_eq!(get(&h, "b"), Some("2"));
        assert_eq!(get(&h, "keyring"), None);
    }

    /// A browser lets only Keyring itself set a `__Host-` cookie, going by the
    /// start of its name. So a name that only looks like it after something
    /// is taken off the front is another app's, and is never read as ours.
    #[test]
    fn a_name_with_something_in_front_of_it_isnt_keyrings() {
        let name = "__Host-keyring_session";
        for first in [
            "\u{a0}", "\u{85}", "\u{1680}", "\u{2000}", "\u{2028}", "\u{202f}", "\u{205f}",
            "\u{3000}", "\u{200b}", "\u{feff}", "x", "\"", "$", ",",
        ] {
            for sent in [
                format!("{first}{name}=planted"),
                format!("{name}{first}=planted"),
                format!("a=1; {first} {name}=planted"),
            ] {
                let mut h = HeaderMap::new();
                h.insert(COOKIE, HeaderValue::from_bytes(sent.as_bytes()).unwrap());
                assert_eq!(get(&h, name), None, "{sent:?}");
                h.append(
                    COOKIE,
                    HeaderValue::from_static("__Host-keyring_session=ours"),
                );
                assert_eq!(get(&h, name), Some("ours"), "{sent:?}");
            }
        }
        // A cookie with no name.
        let mut h = HeaderMap::new();
        h.insert(
            COOKIE,
            HeaderValue::from_static("=__Host-keyring_session=planted"),
        );
        assert_eq!(get(&h, name), None);
        // The one space a browser puts after each `;`, and a stray tab.
        for sent in [
            "a=1; __Host-keyring_session=ours",
            "\t__Host-keyring_session=ours \t",
        ] {
            let mut h = HeaderMap::new();
            h.insert(COOKIE, HeaderValue::from_static(sent));
            assert_eq!(get(&h, name), Some("ours"), "{sent:?}");
        }
    }

    /// Any app on the same domain can leave cookies of its own in the header,
    /// written however it likes. Browsers send them as they are.
    #[test]
    fn another_apps_cookie_never_hides_keyrings() {
        for seed in 0..2_000 {
            let mut rng = crate::test_rng::Rng(seed);
            let mut pairs: Vec<Vec<u8>> = (0..rng.next(5))
                .map(|_| match rng.next(4) {
                    0 => "name=Zoë Müller".into(),
                    1 => rng.text(&["a", "=", " ", "é", "\"", ","], 6).into(),
                    2 => b"theme=\xff\xfe".to_vec(),
                    _ => rng.bytes(8),
                })
                .map(|v| {
                    v.into_iter()
                        .filter(|b| *b >= 32 && *b != 127 && *b != b';')
                        .collect()
                })
                .collect();
            let at = rng.next(pairs.len() + 1);
            pairs.insert(at, b"keyring_session=abc".to_vec());
            let mut h = HeaderMap::new();
            // One header, or (over HTTP/2) one for each.
            if rng.next(2) == 0 {
                pairs = vec![pairs.join(&b"; "[..])];
            }
            for v in &pairs {
                h.append(COOKIE, HeaderValue::from_bytes(v).unwrap());
            }
            assert_eq!(
                get(&h, "keyring_session"),
                Some("abc"),
                "seed {seed}: {h:?}"
            );
        }
    }

    #[test]
    fn builds_secure_cookies() {
        let https = CookieOptions { secure: true };
        assert_eq!(https.name("keyring_session"), "__Host-keyring_session");
        let c = https.set("__Host-x", "v", Some(60));
        assert!(c.contains("HttpOnly") && c.contains("Secure") && c.contains("SameSite=Lax"));
        assert!(c.contains("Max-Age=60") && c.contains("Path=/"));
        let local = CookieOptions { secure: false };
        assert!(!local.set("x", "v", None).contains("Secure"));
        assert!(local.clear("x").contains("Max-Age=0"));
    }
}
