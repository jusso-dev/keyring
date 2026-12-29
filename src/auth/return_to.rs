//! Where to send someone after they sign in. Only paths on this site are
//! allowed, so a crafted link can't bounce a signed-in user somewhere else.

const MAX_LEN: usize = 2048;

/// Return `raw` if it's a safe local path, otherwise `/`.
pub fn sanitise(raw: Option<&str>) -> String {
    match raw {
        Some(p) if is_safe(p) => p.to_owned(),
        _ => "/".to_owned(),
    }
}

fn is_dot_segment(seg: &str) -> bool {
    seg == "."
        || seg == ".."
        || seg.eq_ignore_ascii_case("%2e")
        || seg.eq_ignore_ascii_case(".%2e")
        || seg.eq_ignore_ascii_case("%2e.")
        || seg.eq_ignore_ascii_case("%2e%2e")
}

fn is_safe(p: &str) -> bool {
    if p.len() > MAX_LEN
        || !p.starts_with('/')
        || p.starts_with("//")
        || p.contains('\\')
        || !p.bytes().all(|b| (0x20..=0x7E).contains(&b))
    {
        return false;
    }
    let path = p.split(['?', '#']).next().unwrap_or(p);
    if path.split('/').any(is_dot_segment) {
        return false;
    }
    path != "/auth" && !path.starts_with("/auth/")
}

/// Percent-encode a value for a query string.
pub fn encode(v: &str) -> String {
    url::form_urlencoded::byte_serialize(v.as_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_local_paths() {
        assert_eq!(sanitise(Some("/vaults?q=prod")), "/vaults?q=prod");
        assert_eq!(sanitise(Some("/")), "/");
        assert_eq!(
            sanitise(Some("/v/my-vault/secrets/app.config?ref=..")),
            "/v/my-vault/secrets/app.config?ref=.."
        );
        // The longest path kept, to the byte.
        let longest = format!("/{}", "a".repeat(MAX_LEN - 1));
        assert_eq!(sanitise(Some(&longest)), longest);
    }

    #[test]
    fn blocks_open_redirects() {
        for bad in [
            "https://evil.example",
            "//evil.example",
            "/\\evil.example",
            "\\\\evil.example",
            "evil",
            "/auth",
            "/auth?x=1",
            "/auth/callback",
            "/./auth/start",
            "/x/../auth/start?return_to=/./auth/start",
            "/%2e/auth/start",
            "/%2E/auth/start",
            "/x/%2e%2e/auth/start",
            "/x/.%2E/auth/start",
            "/x/%2e./auth/start",
            "/ok\r\nSet-Cookie: x",
            "",
        ] {
            assert_eq!(sanitise(Some(bad)), "/", "{bad:?} should be rejected");
        }
        assert_eq!(sanitise(None), "/");
        assert_eq!(sanitise(Some(&format!("/{}", "a".repeat(MAX_LEN)))), "/");
    }
}
