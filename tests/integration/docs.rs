//! The docs quote limits and settings from the code. These tests fail when
//! one side changes without the other (#169). They read the files at build
//! time, so they need no network and no Azure.

use std::time::Duration;

const README: &str = include_str!("../../README.md");
const ARCHITECTURE: &str = include_str!("../../docs/architecture.md");
const DEPLOY: &str = include_str!("../../docs/deploy.md");
const TROUBLESHOOTING: &str = include_str!("../../docs/troubleshooting.md");
const CHECKLIST: &str = include_str!("../../docs/real-vault-checklist.md");

fn minutes(d: Duration) -> u64 {
    d.as_secs() / 60
}

fn has(doc: &str, name: &str, text: &str) {
    assert!(doc.contains(text), "{name} should say: {text}");
}

#[test]
fn first_install_checks_start_at_home_and_open_the_vault_list() {
    let check = DEPLOY
        .split_once("## 6. Check it")
        .unwrap()
        .1
        .split("## Logs")
        .next()
        .unwrap();
    let sign_in = CHECKLIST
        .lines()
        .find(|line| line.starts_with("| Sign-in from `/` |"))
        .unwrap();
    for instructions in [check, sign_in] {
        let (_, next) = instructions
            .split_once("**Home**")
            .expect("signing in from / opens Home");
        assert!(next.contains("**Vaults**"), "explain how to reach the list");
    }
    has(check, "deploy.md", "Key Vault Reader");
    let bookmark = CHECKLIST
        .lines()
        .find(|line| line.starts_with("| Sign-in from a bookmark |"))
        .expect("record the bookmarked sign-in separately");
    has(bookmark, "real-vault-checklist.md", "`/vaults`");
    let issuer_rows: Vec<_> = CHECKLIST
        .lines()
        .filter(|line| line.starts_with("| Issuer list"))
        .collect();
    assert_eq!(
        issuer_rows.len(),
        2,
        "check issuer lists with and without rights"
    );
    let restricted = issuer_rows
        .iter()
        .find(|row| row.starts_with("| Issuer list without rights |"))
        .expect("give the restricted tester a direct route to the form");
    has(
        restricted,
        "real-vault-checklist.md",
        "/v/<vault>/certificates/-/new",
    );
    for row in issuer_rows {
        has(row, "real-vault-checklist.md", "**Create a certificate**");
    }
}

#[test]
fn upgrade_instructions_match_the_deployment_and_health_checks() {
    let changes = include_str!("../../CHANGELOG.md");
    let sop = include_str!("../../docs/admin/admin-sops.md");
    let upgrade = sop
        .split("## 12. Upgrade")
        .nth(1)
        .unwrap()
        .split("## 13.")
        .next()
        .unwrap();
    let locks = DEPLOY
        .split_once("--container-name ")
        .unwrap()
        .1
        .split_whitespace()
        .next()
        .unwrap();
    has(changes, "CHANGELOG.md", &format!("`{locks}`"));
    assert!(!changes.contains("1.0.0 replica crashed holding a claim"));
    let design = include_str!("../../docs/design/05-data-design.md");
    assert!(!design.contains("nothing else to recover"));
    for warning in [
        "../deploy.md#session_secret",
        "previews",
        "interrupted writes",
        "queued audit events",
    ] {
        has(design, "05-data-design.md", warning);
    }
    assert!(!DEPLOY.contains("Nothing else is lost"));
    let restart = DEPLOY
        .split_once("### SESSION_SECRET")
        .unwrap()
        .1
        .split_once("## Updating")
        .unwrap()
        .0;
    let (before, _) = restart.split_once("az keyvault secret set").unwrap();
    has(
        before,
        "deploy.md",
        "Finish imports and certificate uploads before changing the secret",
    );
    for warning in [
        "previews",
        "queued audit events",
        "email",
        "interrupted writes",
        "SOP 12",
    ] {
        has(restart, "deploy.md", warning);
    }
    has(upgrade, "admin-sops.md", "one replica");
    has(upgrade, "admin-sops.md", "status=off");
    assert!(
        !upgrade.contains("failed_attempts=0"),
        "counters are cumulative and absent when off"
    );
}

#[test]
fn server_limits_match_the_architecture_doc() {
    use keyring::serve::{CLOSE_GRACE, HEADER_READ_TIMEOUT, MAX_CONNECTION_AGE, MAX_CONNECTIONS};
    has(
        ARCHITECTURE,
        "architecture.md",
        &format!("At most {MAX_CONNECTIONS} connections at once"),
    );
    has(
        ARCHITECTURE,
        "architecture.md",
        &format!(
            "asked to close after {} minutes and cut off {} minutes later",
            minutes(MAX_CONNECTION_AGE),
            minutes(CLOSE_GRACE)
        ),
    );
    has(
        ARCHITECTURE,
        "architecture.md",
        &format!(
            "Request headers must arrive within {} seconds",
            HEADER_READ_TIMEOUT.as_secs()
        ),
    );
}

#[test]
fn body_limits_match_the_architecture_doc() {
    use keyring::routes::{MAX_FORM_BYTES, MAX_VALUE_FORM_BYTES};
    has(
        ARCHITECTURE,
        "architecture.md",
        &format!("{} KB body limit on forms", MAX_FORM_BYTES / 1024),
    );
    let routes = include_str!("../../src/routes/mod.rs");
    let bigger = routes.matches("DefaultBodyLimit::max(MAX_VALUE_FORM_BYTES)");
    let how_many = ["no", "one", "two", "three", "four"][bigger.count()];
    has(
        ARCHITECTURE,
        "architecture.md",
        &format!(
            "{} KB on the {how_many} forms that carry a secret value",
            MAX_VALUE_FORM_BYTES / 1024
        ),
    );
    let vaults = keyring::environments::MAX_COMPARE_VAULTS;
    has(
        ARCHITECTURE,
        "architecture.md",
        &format!(
            "{} KB on the one that sets it across environments, with a value for each of up to {vaults} vaults",
            vaults * MAX_VALUE_FORM_BYTES / 1024
        ),
    );
    has(
        ARCHITECTURE,
        "architecture.md",
        &format!(
            "{} MB from Key Vault, {} MB from ARM/Resource Graph/Log Analytics/Graph, {} KB for Azure error bodies, and {} MB for OIDC/token/ACS replies",
            keyring::http::MAX_KEY_VAULT_RESPONSE_BYTES / (1024 * 1024),
            keyring::http::MAX_AZURE_RESPONSE_BYTES / (1024 * 1024),
            keyring::http::MAX_AZURE_ERROR_BYTES / 1024,
            keyring::http::MAX_METADATA_BYTES / (1024 * 1024),
        ),
    );
}

#[test]
fn session_timings_match_the_docs() {
    use keyring::auth::crypto::MAX_SEALED_AGE;
    use keyring::auth::session::{ABSOLUTE_TIMEOUT, IDLE_TIMEOUT, SWEEP_INTERVAL};
    assert_eq!(
        IDLE_TIMEOUT,
        Duration::from_secs(60 * 60),
        "docs say one hour idle"
    );
    let hours = ABSOLUTE_TIMEOUT.as_secs() / 3600;
    has(README, "README", &format!("{hours} hours after sign-in"));
    has(
        ARCHITECTURE,
        "architecture.md",
        &format!("an hour idle or {hours} hours in total"),
    );
    assert_eq!(SWEEP_INTERVAL, Duration::from_secs(60));
    has(ARCHITECTURE, "architecture.md", "every minute");
    has(
        ARCHITECTURE,
        "architecture.md",
        &format!("({} minutes for sign-in", minutes(MAX_SEALED_AGE)),
    );
}

#[test]
fn sign_in_metadata_timings_match_the_architecture_doc() {
    use keyring::auth::oidc::{METADATA_RETRY_AFTER, METADATA_TTL};
    assert_eq!(METADATA_TTL, Duration::from_secs(60 * 60));
    has(
        ARCHITECTURE,
        "architecture.md",
        "metadata and signing keys are cached for an hour",
    );
    has(
        ARCHITECTURE,
        "architecture.md",
        &format!(
            "waits {} seconds before trying again",
            METADATA_RETRY_AFTER.as_secs()
        ),
    );
}

#[test]
fn azure_message_cap_matches_the_docs() {
    let cap = keyring::routes::error::MAX_AZURE_MESSAGE;
    has(
        ARCHITECTURE,
        "architecture.md",
        &format!("cut to {cap} characters"),
    );
    has(
        TROUBLESHOOTING,
        "troubleshooting.md",
        &format!("cut to {cap} characters"),
    );
}

#[test]
fn static_file_caching_matches_the_architecture_doc() {
    use keyring::routes::assets::{CACHE_UNVERSIONED, CACHE_VERSIONED};
    assert_eq!(CACHE_VERSIONED, "public, max-age=31536000, immutable");
    has(
        ARCHITECTURE,
        "architecture.md",
        "cached for a year (`immutable`)",
    );
    assert_eq!(CACHE_UNVERSIONED, "public, max-age=300");
    has(ARCHITECTURE, "architecture.md", "a five-minute cache");
}

#[test]
fn config_rules_match_the_readme() {
    use keyring::config::{LOG_LEVELS, MIN_SESSION_SECRET_LEN};
    has(
        README,
        "README",
        &format!("At least {MIN_SESSION_SECRET_LEN} random characters"),
    );
    let listed = format!(
        "`{}`, `{}`, `{}` (default), `{}` or `{}`",
        LOG_LEVELS[0], LOG_LEVELS[1], LOG_LEVELS[2], LOG_LEVELS[3], LOG_LEVELS[4]
    );
    has(README, "README", &listed);
    assert!(!LOG_LEVELS.contains(&"off"));
    has(README, "README", "including `off`");
    has(DEPLOY, "deploy.md", "including `off`");
    use keyring::config::{DEFAULT_STALE_AFTER_DAYS, MAX_STALE_AFTER_DAYS};
    has(
        README,
        "README",
        &format!("from 1 to {MAX_STALE_AFTER_DAYS}, default {DEFAULT_STALE_AFTER_DAYS}"),
    );
}

#[test]
fn the_real_vault_checklist_is_linked_and_covers_each_area() {
    has(README, "README", "(docs/real-vault-checklist.md)");
    has(DEPLOY, "deploy.md", "(real-vault-checklist.md)");
    has(ARCHITECTURE, "architecture.md", "(real-vault-checklist.md)");
    for section in [
        "## Sign-in and tokens",
        "## Secrets",
        "## Certificates",
        "## Keys",
        "## Expiry and audit",
        "## Deployment",
        "## In the browser",
    ] {
        has(CHECKLIST, "real-vault-checklist.md", section);
    }
}

/// Every Markdown file of the product, with its path from the repository's
/// root. The changelog is history, so it isn't one.
fn every_doc() -> Vec<(String, String)> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found: Vec<_> = ["README.md", "SECURITY.md", "design.md"]
        .map(std::path::PathBuf::from)
        .into();
    let mut dirs: Vec<_> = ["docs", "infra", "Solutions", "tests/fixtures"]
        .map(std::path::PathBuf::from)
        .into();
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(root.join(&dir)).unwrap() {
            let entry = entry.unwrap();
            let path = dir.join(entry.file_name());
            // Terraform's downloads, if it has been run here.
            if entry.file_type().unwrap().is_dir() && !path.ends_with(".terraform") {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "md") {
                found.push(path);
            }
        }
    }
    assert!(found.len() > 40, "found only {} docs", found.len());
    found
        .into_iter()
        .map(|p| {
            let text = std::fs::read_to_string(root.join(&p)).unwrap();
            (p.to_string_lossy().replace('\\', "/"), text)
        })
        .collect()
}

/// Source, test, template and script files the docs name are there: a file
/// that moves takes its mentions with it. The security document's proofs
/// are only worth reading if the tests they name can be found.
#[test]
fn files_the_docs_name_exist() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = regex::Regex::new(
        r"(?:^|[^\w/.-])((?:src|tests|templates|static)/[\w/.-]*\w\.(?:rs|html|js|mjs|css|ts|json|kql|txt))\b",
    )
    .unwrap();
    let mut missing = Vec::new();
    for (name, text) in every_doc() {
        for (i, line) in text.lines().enumerate() {
            for m in path.captures_iter(line) {
                if !root.join(&m[1]).exists() {
                    missing.push(format!("{name}:{} names {}", i + 1, &m[1]));
                }
            }
        }
    }
    assert!(missing.is_empty(), "{}", missing.join("\n"));
}

/// Relative links between the docs point at files that exist.
#[test]
fn relative_doc_links_point_at_files_that_exist() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for (name, text) in every_doc() {
        let base = root.join(&name).parent().unwrap().to_path_buf();
        for (start, _) in text.match_indices("](") {
            let rest = &text[start + 2..];
            let Some(end) = rest.find(')') else { continue };
            let target = &rest[..end];
            if target.contains("://") || target.starts_with('#') || target.starts_with("mailto:") {
                continue;
            }
            let file = target.split('#').next().unwrap_or_default();
            assert!(
                base.join(file).exists(),
                "{name} links to {target}, which doesn't exist"
            );
        }
    }
}

#[test]
fn search_limits_match_the_architecture_doc() {
    use keyring::auth::session::LIST_TTL;
    use keyring::routes::search::{MAX_QUERY_CHARS, MAX_RESULTS};
    has(
        ARCHITECTURE,
        "architecture.md",
        &format!("capped at {MAX_QUERY_CHARS} characters, and the page at {MAX_RESULTS} results"),
    );
    has(
        ARCHITECTURE,
        "architecture.md",
        &format!("kept in the session for {} seconds", LIST_TTL.as_secs()),
    );
    has(CHECKLIST, "real-vault-checklist.md", "within 60 seconds");
}

#[test]
fn audit_actions_and_reasons_are_in_the_deploy_doc() {
    use keyring::audit::{Action, Refusal};
    for a in Action::ALL {
        has(DEPLOY, "deploy.md", &format!("`{}`", a.as_str()));
    }
    for r in Refusal::ALL {
        has(DEPLOY, "deploy.md", &format!("`{}`", r.as_str()));
    }
    for code in [
        keyring::audit::OUTCOME_UNKNOWN,
        keyring::audit::ITEM_BUSY,
        keyring::audit::OWN_IDENTITY,
    ] {
        has(DEPLOY, "deploy.md", &format!("`{code}`"));
    }
    has(
        DEPLOY,
        "deploy.md",
        &format!("cut to {} characters", keyring::audit::MAX_USER_AGENT),
    );
    has(README, "README.md", "`KEYRING_TRUSTED_PROXY_HOPS`");
}

/// Bold names in docs/guides/ that aren't in templates/, each with the file
/// that puts it on the page instead. Everything else in bold must be in a
/// template, so renaming a button or a heading fails here until the
/// walkthrough says the new name.
const BOLD_NOT_IN_TEMPLATES: &[(&str, &str)] = &[
    // Added to the page by Keyring's scripts: the idle notice and the pins.
    ("Stay signed in", "static/app.js"),
    ("Recently opened", "static/pins.js"),
    // A choice in a list's Status filter.
    ("No owner", "src/routes/secrets/mod.rs"),
    // Headings of error and result pages, passed to error.html or
    // pim/result.html from the handlers in src/routes/.
    ("Auditing is unavailable", "src/routes/audit_gate.rs"),
    ("Can't reach this vault", "src/routes/error.rs"),
    ("This vault is blocked from here", "src/routes/error.rs"),
    ("Check it now", "src/routes/error.rs"),
    ("Confirm it's you", "src/routes/step_up.rs"),
    (
        "Key Vault couldn't do that right now",
        "src/routes/error.rs",
    ),
    ("Microsoft sign-in said no", "src/routes/error.rs"),
    ("No certificate yet", "src/routes/certs/download.rs"),
    ("Permanent delete is turned off", "src/routes/lifecycle.rs"),
    ("Please sign in again", "src/routes/error.rs"),
    ("Not shown in Keyring", "src/routes/reveal_limit.rs"),
    (
        "A change to this is still going through",
        "src/routes/vault_ctx.rs",
    ),
    ("Nothing to compare with", "src/environments.rs"),
    ("Open My access", "src/routes/pim.rs"),
    ("Role turned on", "src/routes/pim.rs"),
    ("This form was sent already", "src/routes/forms.rs"),
    ("That didn't go through", "src/routes/error.rs"),
    ("That import has expired", "src/routes/secrets/import.rs"),
    ("May have changed", "src/notify/activity.rs"),
    ("That version is disabled", "src/routes/secrets/versions.rs"),
    (
        "That's already the current version",
        "src/routes/secrets/versions.rs",
    ),
    (
        "The private key can't be downloaded",
        "src/routes/certs/download.rs",
    ),
    (
        "This secret changed since you opened it",
        "src/routes/secrets/versions.rs",
    ),
    ("You don't have access", "src/routes/error.rs"),
    (
        "Your organisation needs to approve Keyring",
        "src/routes/error.rs",
    ),
    // Labels Keyring fills into a template from Rust: secret types and
    // their fields (src/secret_types.rs), expiry groups (src/expiry.rs),
    // age bands (src/age.rs), health checks (src/health.rs), audit ranges
    // (src/azure/audit.rs) and the reports across vaults
    // (src/azure/audit_across.rs).
    ("Login", "src/secret_types.rs"),
    ("Database", "src/secret_types.rs"),
    ("SSH private key", "src/secret_types.rs"),
    ("URL", "src/secret_types.rs"),
    ("Username", "src/secret_types.rs"),
    ("Notes", "src/secret_types.rs"),
    ("Server", "src/secret_types.rs"),
    ("Endpoint", "src/secret_types.rs"),
    ("Host", "src/secret_types.rs"),
    ("Passphrase", "src/secret_types.rs"),
    ("Next 7 days", "src/expiry.rs"),
    ("8 to 30 days", "src/expiry.rs"),
    ("31 to 90 days", "src/expiry.rs"),
    ("More than 90 days", "src/expiry.rs"),
    ("No expiry set", "src/expiry.rs"),
    ("Under 90 days", "src/age.rs"),
    ("90 to 180 days", "src/age.rs"),
    ("180 to 365 days", "src/age.rs"),
    ("Over a year", "src/age.rs"),
    ("Network access", "src/health.rs"),
    ("Private endpoint", "src/health.rs"),
    ("Secret expiry", "src/health.rs"),
    ("Key rotation", "src/health.rs"),
    ("Set secret value", "src/azure/audit.rs"),
    ("Last hour", "src/azure/audit.rs"),
    ("Last 24 hours", "src/azure/audit.rs"),
    ("Last 7 days", "src/azure/audit.rs"),
    ("Last 31 days", "src/azure/audit.rs"),
    ("Secret values read", "src/azure/audit_across.rs"),
    ("Private keys downloaded", "src/azure/audit_across.rs"),
    (
        "Deletes, purges and recoveries",
        "src/azure/audit_across.rs",
    ),
    ("Refused requests", "src/azure/audit_across.rs"),
    ("Activity by one person", "src/azure/audit_across.rs"),
    // Field labels of the access request and activity emails, built in
    // src/notify/access.rs and src/notify/activity.rs.
    ("Asked by", "src/notify/access.rs"),
    ("Scope", "src/notify/access.rs"),
    ("From address", "src/notify/activity.rs"),
    // Subjects of the health emails, built in src/notify/health.rs.
    ("Keyring's audit sink is failing", "src/notify/health.rs"),
    ("Keyring's audit sink has recovered", "src/notify/health.rs"),
    (
        "Many refused requests in a short time",
        "src/notify/health.rs",
    ),
    (
        "Keyring's client secret expires soon",
        "src/notify/health.rs",
    ),
    (
        "Keyring's client secret has expired",
        "src/notify/health.rs",
    ),
    ("Unknown (check in Entra ID)", "src/routes/access.rs"),
    ("New owner", "src/routes/bulk.rs"),
    ("New notify list", "src/routes/bulk.rs"),
    ("New description", "src/routes/bulk.rs"),
];

/// Every bold name in the walkthroughs (docs/guides/) is a button, field,
/// link or heading Keyring shows. Most are in templates/; the rest are in
/// the allow list above, and each of those must still be in the file it
/// names, so a rename there fails too.
#[test]
fn bold_names_in_the_walkthroughs_are_on_a_page() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut templates = String::new();
    let mut stack = vec![root.join("templates")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                templates.push_str(&std::fs::read_to_string(&path).unwrap());
            }
        }
    }
    // Templates escape apostrophes in text, so compare with them plain.
    let templates = templates.replace("&#39;", "'");
    let bold = regex::Regex::new(r"\*\*([^*]+)\*\*").unwrap();
    let mut guides: Vec<_> = std::fs::read_dir(root.join("docs/guides"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "md"))
        .collect();
    guides.sort();
    assert!(guides.len() >= 16, "the sixteen walkthroughs, 00 to 15");
    let mut missing = Vec::new();
    for path in &guides {
        let text = std::fs::read_to_string(path).unwrap();
        for cap in bold.captures_iter(&text) {
            let name = &cap[1];
            if templates.contains(name) || BOLD_NOT_IN_TEMPLATES.iter().any(|(n, _)| *n == name) {
                continue;
            }
            missing.push(format!("{}: {name}", path.display()));
        }
    }
    assert!(
        missing.is_empty(),
        "bold names in the walkthroughs that no template shows (rename them, \
         or add them to BOLD_NOT_IN_TEMPLATES with the file that shows them):\n{}",
        missing.join("\n")
    );
    for (name, file) in BOLD_NOT_IN_TEMPLATES {
        let source = std::fs::read_to_string(root.join(file))
            .unwrap_or_else(|_| panic!("{file}, named for {name}, doesn't exist"));
        assert!(
            source.contains(name),
            "{file} no longer says {name}: update the walkthroughs and the allow list"
        );
    }
}

/// Quotes in the walkthroughs that no page has word for word, as Keyring puts
/// them together: how each begins, and the words of it in the file it names.
const QUOTES_MADE_UP: &[(&str, &str, &str)] = &[
    ("Now working in", "src/routes/vaults.rs", "Now working in"),
    (
        "Copied. Keyring",
        "static/app.js",
        "try to clear the clipboard in",
    ),
    (
        "The second address in Notify",
        "src/owner.rs",
        "address in Notify isn't a plain email address",
    ),
    (
        "Set the tag env=prod on",
        "src/routes/bulk.rs",
        "Set the tag",
    ),
    (
        "Keyring's password policy: at least",
        "src/routes/secrets/edit.rs",
        "Keyring's password policy: ",
    ),
    (
        "Copy only (no private key",
        "templates/_ui.html",
        "no private key download",
    ),
];

/// A sentence the walkthroughs quote is one that a page has. A number, or
/// which of a secret, a certificate and a key it is about, is the page's to
/// fill in, so the words between those are what is looked for.
#[test]
fn sentences_quoted_in_the_walkthroughs_are_on_a_page() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |p: &std::path::PathBuf| std::fs::read_to_string(p).unwrap();
    let re = |p: &str| regex::Regex::new(p).unwrap();
    let (filled_in, tag) = (re(r"(?s)\{%.*?%\}|\{\{.*?\}\}|\{#.*?#\}"), re(r"<[^<>]+>"));
    let (space, split_string) = (re(r"\s+"), re(r"\\\n\s*"));
    let mut pages = String::new();
    for path in files_under(&["templates", "src", "static", "docs"]) {
        let text = match path.extension().and_then(|x| x.to_str()) {
            Some("html") => {
                let text = read(&path)
                    .replace("&#39;", "'")
                    .replace("&mdash;", "\u{2014}");
                tag.replace_all(&filled_in.replace_all(&text, "\0"), "")
                    .into_owned()
            }
            Some("rs") => split_string.replace_all(&read(&path), "").into_owned(),
            Some("js") => read(&path),
            // The checklists that a walkthrough names a row of.
            Some("md") if path.parent() == Some(&root.join("docs")) => read(&path),
            _ => continue,
        };
        pages.push_str(&space.replace_all(&text, " "));
    }
    let between = re(r"\d+|\b(?:secret|certificate|key)s?\b|\. ");
    let quote = re(r#""([^"\n]+)""#);
    let (mut checked, mut missing) = (0, Vec::new());
    for path in files_under(&["docs/guides"]) {
        for cap in quote.captures_iter(&read(&path)) {
            let said = cap[1].replace(['`', '*'], "");
            if said.split_whitespace().count() < 4 {
                continue;
            }
            checked += 1;
            let known = |part: &str| {
                let part = part.trim_matches([' ', '.', ',', ':', '?']);
                part.split_whitespace().count() < 2 || pages.contains(part)
            };
            if !between.split(&said).all(known)
                && !QUOTES_MADE_UP
                    .iter()
                    .any(|(start, ..)| said.starts_with(start))
            {
                missing.push(format!("{}: {said}", path.display()));
            }
        }
    }
    assert!(checked > 200, "only {checked} quotes read");
    assert!(
        missing.is_empty(),
        "quoted in a walkthrough and on no page (quote what the page says, or \
         add it to QUOTES_MADE_UP with the file that makes it):\n{}",
        missing.join("\n")
    );
    for (start, file, words) in QUOTES_MADE_UP {
        assert!(
            read(&root.join(file)).contains(words),
            "{file} no longer says {words:?}: update the walkthroughs for {start:?}"
        );
    }
}

#[test]
fn the_eventgrid_subscription_list_is_in_the_docs() {
    use keyring::notify::expiry::BadDelivery;
    let setting = "`KEYRING_EVENTGRID_SUBSCRIPTIONS`";
    let alerts = include_str!("../../docs/alerts.md");
    for (name, doc) in [
        ("README.md", README),
        ("deploy.md", DEPLOY),
        ("architecture.md", ARCHITECTURE),
        ("alerts.md", alerts),
        ("real-vault-checklist.md", CHECKLIST),
    ] {
        has(doc, name, setting);
    }
    let code = format!("`{}`", BadDelivery::SubscriptionNotAllowed.as_str());
    for (name, doc) in [("deploy.md", DEPLOY), ("alerts.md", alerts)] {
        has(doc, name, &code);
    }
    has(
        alerts,
        "alerts.md",
        &format!(
            "At most {} IDs",
            keyring::config::MAX_EVENTGRID_SUBSCRIPTIONS
        ),
    );
    has(
        include_str!("../../.env.example"),
        ".env.example",
        "KEYRING_EVENTGRID_SUBSCRIPTIONS=",
    );
}

/// The design document's settings appendix lists every `KEYRING_*` setting
/// the code reads (#268). The names are every `"KEYRING_..."` string in
/// `src/config.rs` outside its tests, which covers both `get("KEYRING_...")`
/// and the named constants such as `IDENTITY_VAR`.
#[test]
fn design_document_lists_every_keyring_setting() {
    const CONFIG: &str = include_str!("../../src/config.rs");
    const APPENDICES: &str = include_str!("../../docs/design/12-appendices.md");
    let code = CONFIG.split("#[cfg(test)]").next().unwrap_or_default();
    let mut names: Vec<&str> = code
        .match_indices("\"KEYRING_")
        .filter_map(|(i, _)| {
            let rest = &code[i + 1..];
            let end =
                rest.find(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))?;
            (rest[end..].starts_with('"')).then_some(&rest[..end])
        })
        .collect();
    names.sort_unstable();
    names.dedup();
    assert!(
        names.len() >= 30,
        "found only {} KEYRING_ settings in src/config.rs; has the way it reads them changed?",
        names.len()
    );
    let start = APPENDICES
        .find("## Appendix A: Settings")
        .expect("12-appendices.md has an Appendix A: Settings");
    let end = APPENDICES[start..]
        .find("## Appendix B")
        .map_or(APPENDICES.len(), |e| start + e);
    let appendix = &APPENDICES[start..end];
    for name in names {
        has(
            appendix,
            "docs/design/12-appendices.md, Appendix A",
            &format!("| `{name}` |"),
        );
    }
}

/// `keyring::settings::NAMES`, which the start-up warning goes by, is every
/// name the source reads. And every name in the templates, the image and the
/// documents is one of them, or whoever copies it gets nothing for it.
#[test]
fn every_setting_named_anywhere_is_one_keyring_reads() {
    // For the demo, the screenshots, the real-vault tests and the document
    // builder, a variable in one guide's commands, and one GitHub has.
    const NOT_KEYRINGS: [&str; 7] = [
        "KEYRING_DEMO_",
        "KEYRING_SHOTS",
        "KEYRING_REAL_",
        "KEYRING_DOC_",
        "KEYRING_REFERENCE_OUT",
        "KEYRING_SP",
        "KEYRING_PUBLISH_IMAGE",
    ];
    let known: std::collections::BTreeSet<&str> = keyring::settings::NAMES.into();
    assert_eq!(known.len(), keyring::settings::NAMES.len(), "each once");
    let read = |path: &std::path::Path| std::fs::read_to_string(path).unwrap_or_default();
    let names = |text: &str| -> Vec<String> {
        text.match_indices("KEYRING_")
            .filter(|(i, _)| !text[..*i].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
            .map(|(i, _)| {
                let word = |c: &char| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_';
                text[i..].chars().take_while(word).collect()
            })
            .collect()
    };
    let mut in_source = std::collections::BTreeSet::new();
    for path in files_under(&["src"]) {
        if path.ends_with("settings.rs") {
            continue;
        }
        let text = read(&path);
        let code = text.split("#[cfg(test)]\nmod ").next().unwrap();
        for (i, _) in code.match_indices("\"KEYRING_") {
            let name = names(&code[i + 1..]).swap_remove(0);
            if code[i + 1 + name.len()..].starts_with('"') {
                in_source.insert(name);
            }
        }
    }
    let in_source: std::collections::BTreeSet<&str> =
        in_source.iter().map(String::as_str).collect();
    assert_eq!(known, in_source, "src/settings.rs and the source");

    let places = [
        "infra",
        "docs",
        "README.md",
        "SECURITY.md",
        ".env.example",
        "Dockerfile",
    ];
    let mut seen = 0;
    for path in files_under(&places) {
        for name in names(&read(&path)) {
            // `KEYRING_NOTIFY_*` and the like stand for several.
            let group = name.ends_with('_') && known.iter().any(|k| k.starts_with(&name));
            let other = keyring::settings::START_SCRIPT.contains(&name.as_str())
                || NOT_KEYRINGS.iter().any(|t| name.starts_with(t));
            assert!(
                group || other || known.contains(name.as_str()),
                "{} names {name}, which isn't a setting",
                path.display()
            );
            seen += 1;
        }
    }
    assert!(seen > 300, "only {seen} names were checked");
}

/// Bicep and Terraform hand Keyring the same settings, and every one there
/// is but a few. A setting in one and not the other leaves whoever picked
/// the other without it, and with nothing to say so.
#[test]
fn both_kinds_of_template_pass_every_setting_on() {
    // The image sets it, a name no longer used, and only the test suite.
    let elsewhere = |n: &str| {
        [
            "KEYRING_LISTEN",
            "KEYRING_FEDERATED_IDENTITY_CLIENT_ID",
            "KEYRING_VERSION",
            "KEYRING_VCS_REF",
        ]
        .contains(&n)
            || n.starts_with("KEYRING_TEST_")
    };
    for (host, not_there) in [
        ("app-service", "KEYRING_MANAGED_IDENTITY_MODE"),
        ("container-apps", "KEYRING_MANAGED_IDENTITY_MODE"),
        // One machine is one copy of Keyring, with no writes to share.
        ("vm", "KEYRING_WRITE_LOCK_ACCOUNT"),
    ] {
        let named = |places: &[String], ends: &str| -> std::collections::BTreeSet<&str> {
            let places: Vec<&str> = places.iter().map(String::as_str).collect();
            let text: String = files_under(&places)
                .into_iter()
                .filter(|p| p.extension().is_some_and(|e| e == ends))
                .map(|p| std::fs::read_to_string(p).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
                .lines()
                .filter(|l| !l.trim_start().starts_with(['/', '#']))
                .collect::<Vec<_>>()
                .join("\n");
            keyring::settings::NAMES
                .into_iter()
                .filter(|n| {
                    text.match_indices(n).any(|(at, _)| {
                        !text[at + n.len()..]
                            .starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                    })
                })
                .collect()
        };
        let bicep = named(&[format!("infra/{host}"), "infra/modules".into()], "bicep");
        let terraform = named(
            &[
                format!("infra/terraform/stacks/{host}"),
                "infra/terraform/modules".into(),
            ],
            "tf",
        );
        assert_eq!(bicep, terraform, "{host}: Bicep and Terraform");
        let missing: Vec<&str> = keyring::settings::NAMES
            .into_iter()
            .filter(|n| !bicep.contains(n) && !elsewhere(n))
            .collect();
        assert_eq!(missing, [not_there], "{host} can't set these");
    }
}

/// Every file under these, from the top of the repository.
fn files_under(places: &[&str]) -> Vec<std::path::PathBuf> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut todo: Vec<_> = places.iter().map(|p| root.join(p)).collect();
    let mut files = Vec::new();
    while let Some(path) = todo.pop() {
        if path.is_dir() {
            todo.extend(std::fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
        } else {
            files.push(path);
        }
    }
    files
}

/// The app registration's URI is a resource of its own, and Event Grid's app
/// role is added by hand (docs/alerts.md). The registration would take off,
/// at the next apply, what it isn't told to leave alone.
#[test]
fn the_app_registration_leaves_alone_what_others_set() {
    let module = include_str!("../../infra/terraform/modules/entra-app/main.tf");
    assert!(module.contains("resource \"azuread_application_identifier_uri\""));
    let start = module
        .find("resource \"azuread_application\" \"this\" {")
        .unwrap();
    let app = &module[start..start + module[start..].find("\n}\n").unwrap()];
    assert!(
        app.contains("ignore_changes = [identifier_uris, app_role]"),
        "{app}"
    );
    assert!(!app.contains("identifier_uris ="), "set in two places");
}

/// The README's Configuration section names every `KEYRING_*` setting that
/// `src/config.rs` reads (#262). The list comes from the `"KEYRING_..."`
/// string literals in that file, so a new setting fails here until the
/// README has a row for it. Left out on purpose:
/// - `KEYRING_TEST_*`: test-only overrides that send tokens to another
///   server. The README names them once, to say leave them unset, but
///   they get no row in the settings tables.
///
/// The deprecated `KEYRING_FEDERATED_IDENTITY_CLIENT_ID` is kept in: it is
/// still read, and people upgrading need to find what replaced it.
#[test]
fn readme_names_every_keyring_setting() {
    const CONFIG: &str = include_str!("../../src/config.rs");
    let mut settings: Vec<&str> = CONFIG
        .match_indices("\"KEYRING_")
        .filter_map(|(start, _)| {
            let rest = &CONFIG[start + 1..];
            let end = rest.find('"')?;
            let name = &rest[..end];
            name.bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                .then_some(name)
        })
        .filter(|name| !name.starts_with("KEYRING_TEST_"))
        .collect();
    settings.sort_unstable();
    settings.dedup();
    assert!(
        settings.len() >= 25,
        "expected the KEYRING_* settings from src/config.rs, found {settings:?}"
    );
    let missing: Vec<&str> = settings
        .iter()
        .copied()
        .filter(|name| !README.contains(&format!("| `{name}` |")))
        .collect();
    assert!(
        missing.is_empty(),
        "README's Configuration tables should have a row for: {missing:?}"
    );
    const ENV_EXAMPLE: &str = include_str!("../../.env.example");
    let missing_env: Vec<&str> = settings
        .into_iter()
        .filter(|name| *name != "KEYRING_FEDERATED_IDENTITY_CLIENT_ID")
        .filter(|name| !ENV_EXAMPLE.contains(&format!("{name}=")))
        .collect();
    assert!(
        missing_env.is_empty(),
        ".env.example should document every active KEYRING_* setting: {missing_env:?}"
    );
}

/// No hype words and no em dashes in the README (#262, house style).
#[test]
fn readme_has_no_hype_words() {
    let text = README.to_lowercase();
    for word in [
        "enterprise-grade",
        "seamless",
        "robust",
        "leverage",
        "empower",
        "unlock",
        "cutting-edge",
        "world-class",
        "game-changing",
        "best-in-class",
        "designed to",
        "it's worth noting",
    ] {
        assert!(!text.contains(word), "README shouldn't say \"{word}\"");
    }
    assert!(
        !README.contains('\u{2014}'),
        "README shouldn't use em dashes"
    );
}

/// The README says to load `.env` into the shell. A line the shell can't read
/// ends the file there, and every setting after it is off without a word.
#[test]
fn the_example_settings_load_in_a_shell() {
    let example = std::fs::read_to_string(".env.example").unwrap();
    let set: Vec<String> = example
        .lines()
        .map(|l| l.strip_prefix("# ").unwrap_or(l))
        .filter(|l| {
            l.split_once('=').is_some_and(|(k, _)| {
                k.contains('_') && k.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
            })
        })
        .map(str::to_owned)
        .collect();
    assert!(set.len() > 30, "{set:?}");
    let last = set.last().unwrap().split_once('=').unwrap();
    let script = format!(
        "{}\nprintf '%s %s' \"$KEYRING_REASON_TICKET_PATTERN\" \"${}\"",
        set.join("\n"),
        last.0
    );
    let out = std::process::Command::new("sh")
        .args(["-c", &script])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("(INC|CHG)[0-9]{{7}} {}", last.1)
    );
}
