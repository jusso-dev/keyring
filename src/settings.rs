//! The names of Keyring's own settings, and a warning for a name that looks
//! like one and isn't. `KEYRING_REQUIRE_REASONS=all` would otherwise start
//! Keyring without the reasons someone meant to ask for, and say nothing.

/// Every `KEYRING_*` environment variable Keyring reads. A test holds this
/// to the names in the source.
pub const NAMES: [&str; 49] = [
    "KEYRING_ALLOW_PURGE",
    "KEYRING_AUDIT_DCR_ID",
    "KEYRING_AUDIT_INGESTION_ENDPOINT",
    "KEYRING_AUDIT_MINIMISE",
    "KEYRING_AUDIT_REQUIRED",
    "KEYRING_AUDIT_STREAM",
    "KEYRING_AUDIT_WORKSPACE_ID",
    "KEYRING_CLIENT_SECRET_EXPIRES",
    "KEYRING_EMERGENCY_ACCOUNT_OID",
    "KEYRING_EVENTGRID_AUDIENCE",
    "KEYRING_EVENTGRID_SUBSCRIPTIONS",
    "KEYRING_EXPIRY_WARN_DAYS",
    "KEYRING_FEDERATED_IDENTITY_CLIENT_ID",
    "KEYRING_LISTEN",
    "KEYRING_LOG_FORMAT",
    "KEYRING_LOG_LEVEL",
    "KEYRING_MANAGED_IDENTITY_CLIENT_ID",
    "KEYRING_MANAGED_IDENTITY_MODE",
    "KEYRING_NOTIFY_ACS_ENDPOINT",
    "KEYRING_NOTIFY_ADMINS",
    "KEYRING_NOTIFY_ALLOWED_DOMAINS",
    "KEYRING_NOTIFY_AUDIT_RECIPIENTS",
    "KEYRING_NOTIFY_BURST_THRESHOLD",
    "KEYRING_NOTIFY_OWNER_ON_READ",
    "KEYRING_NOTIFY_RATE_PER_HOUR",
    "KEYRING_NOTIFY_SENDER",
    "KEYRING_NOTIFY_TYPES",
    "KEYRING_PASSWORD_POLICY",
    "KEYRING_PROTECTIVE_MARKING",
    "KEYRING_REASON_TICKET_PATTERN",
    "KEYRING_REQUIRE_OWNER",
    "KEYRING_REQUIRE_REASON",
    "KEYRING_SESSION_IDLE_MINUTES",
    "KEYRING_SESSION_MAX_MINUTES",
    "KEYRING_SHARE_MAX_DAYS",
    "KEYRING_SHARING",
    "KEYRING_STALE_AFTER_DAYS",
    "KEYRING_STEP_UP_AUTH_CONTEXT",
    "KEYRING_STEP_UP_MAX_AGE",
    "KEYRING_TEST_AUDIT_INGESTION_URL",
    "KEYRING_TEST_GRAPH_URL",
    "KEYRING_TEST_KEYVAULT_URL",
    "KEYRING_TEST_LOGANALYTICS_URL",
    "KEYRING_TEST_MANAGEMENT_URL",
    "KEYRING_TEST_NOTIFY_ACS_URL",
    "KEYRING_TRUSTED_PROXY_HOPS",
    "KEYRING_VCS_REF",
    "KEYRING_VERSION",
    "KEYRING_WRITE_LOCK_ACCOUNT",
];

/// Every `ENTRA_*` environment variable Keyring reads.
pub const ENTRA_NAMES: [&str; 5] = [
    "ENTRA_API_SCOPE",
    "ENTRA_AUTHORITY_HOST",
    "ENTRA_CLIENT_ID",
    "ENTRA_CLIENT_SECRET",
    "ENTRA_TENANT_ID",
];

/// Read by the VM's start-up script (`infra/vm/scripts`) from the file that is
/// also Keyring's environment. Keyring has no use for them.
pub const START_SCRIPT: [&str; 2] = [
    "KEYRING_CONFIG_VAULT_URI",
    "KEYRING_USE_FEDERATED_CREDENTIAL",
];

/// Most single-character changes between a wrong name and the one offered.
const CLOSE: usize = 4;

/// One warning for each name in `set` that starts like a Keyring setting and
/// isn't one, in order. Says the name and never the value.
pub fn unknown(set: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut names: Vec<String> = set
        .into_iter()
        .filter(|n| is_ours(n))
        .filter(|n| {
            !NAMES.contains(&n.as_str())
                && !ENTRA_NAMES.contains(&n.as_str())
                && !START_SCRIPT.contains(&n.as_str())
        })
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|n| {
            let upper = n.to_ascii_uppercase();
            let pool: &[&str] = if upper.starts_with("ENTRA_") {
                &ENTRA_NAMES
            } else {
                &NAMES
            };
            let closest = pool
                .iter()
                .map(|known| (distance(&upper, known), *known))
                .min()
                .filter(|(d, _)| *d <= CLOSE);
            let hint = closest.map_or(String::new(), |(_, k)| format!(". Did you mean {k}?"));
            format!("{n} isn't a setting Keyring has, so it does nothing{hint}")
        })
        .collect()
}

/// Starts with `KEYRING_` or `ENTRA_`, in any case, and isn't one of the
/// variables Kubernetes adds for a service that is called keyring.
fn is_ours(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let kubernetes = ["_SERVICE_HOST", "_SERVICE_PORT", "_PORT_"]
        .iter()
        .any(|k| upper.contains(k))
        || upper.ends_with("_PORT");
    (upper.starts_with("KEYRING_") || upper.starts_with("ENTRA_"))
        && name.bytes().all(word)
        && !kubernetes
}

/// How many characters to add, drop or change to turn `a` into `b`.
fn distance(a: &str, b: &str) -> usize {
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.bytes().enumerate() {
        let mut corner = row[0];
        row[0] = i + 1;
        for (j, y) in b.bytes().enumerate() {
            let change = corner + usize::from(x != y);
            corner = row[j + 1];
            row[j + 1] = change.min(corner + 1).min(row[j] + 1);
        }
    }
    row[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn warned(names: &[&str]) -> Vec<String> {
        unknown(names.iter().map(|n| (*n).to_owned()))
    }

    #[test]
    fn distances() {
        for (a, b, d) in [
            ("", "", 0),
            ("abc", "", 3),
            ("", "ab", 2),
            ("kitten", "sitting", 3),
            ("same", "same", 0),
        ] {
            assert_eq!(distance(a, b), d, "{a} {b}");
            assert_eq!(distance(b, a), d, "{b} {a}");
        }
    }

    #[test]
    fn a_misspelt_setting_is_named_with_the_one_that_was_meant() {
        for (wrong, right) in [
            ("KEYRING_REQUIRE_REASONS", "KEYRING_REQUIRE_REASON"),
            ("KEYRING_STEPUP_MAX_AGE", "KEYRING_STEP_UP_MAX_AGE"),
            ("KEYRING_NOTIFY_ADMIN", "KEYRING_NOTIFY_ADMINS"),
            ("keyring_sharing", "KEYRING_SHARING"),
            ("ENTRA_AUTHORITY_HOSTS", "ENTRA_AUTHORITY_HOST"),
            ("ENTRA_API_SCOPES", "ENTRA_API_SCOPE"),
        ] {
            assert_eq!(
                warned(&[wrong]),
                [format!(
                    "{wrong} isn't a setting Keyring has, so it does nothing. Did you mean {right}?"
                )]
            );
        }
        // Nothing close: no guess.
        assert_eq!(
            warned(&["KEYRING_COLOUR_SCHEME"]),
            ["KEYRING_COLOUR_SCHEME isn't a setting Keyring has, so it does nothing"]
        );
    }

    #[test]
    fn nothing_is_said_about_the_rest_of_the_environment() {
        assert!(warned(&NAMES).is_empty());
        assert!(warned(&ENTRA_NAMES).is_empty());
        assert!(warned(&START_SCRIPT).is_empty());
        assert!(
            warned(&[
                "PATH",
                "ENTRA_TENANT_ID",
                "MY_KEYRING_THING",
                // What Kubernetes sets for services called keyring and
                // keyring-web.
                "KEYRING_SERVICE_HOST",
                "KEYRING_SERVICE_PORT_HTTP",
                "KEYRING_PORT",
                "KEYRING_PORT_3000_TCP_ADDR",
                "KEYRING_WEB_SERVICE_HOST",
                "KEYRING_WEB_PORT",
            ])
            .is_empty()
        );
    }
}
