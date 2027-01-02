//! Checks a few rows of the real-vault checklist against a real Key Vault,
//! and against the mock, and fails if the two disagree (plan 005).
//!
//! The real half only runs when asked for: every real-vault test is
//! `#[ignore]`, so `cargo test` never calls Azure. See
//! docs/real-vault-automation.md for how to run it.
//!
//! Each row has two tests:
//!
//! - `mock_<row>` runs the steps against the mock and checks the answer
//!   Key Vault really gave (from the checklist's record of runs). It is not
//!   ignored, so the scenario itself stays tested offline.
//! - `<row>` is ignored. It runs the same steps against the real vault, then
//!   against the mock, and asserts that both match the recorded answer and
//!   each other.
//!
//! The steps go through Keyring's own `azure::*Api` clients, so the code
//! that was checked is the code that ships. The vault token comes from a
//! file and is seeded into a test session. Keyring itself still has no way
//! to get an app-only token.

mod support;

use std::fmt::Debug;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use keyring::AppState;
use keyring::auth::session::{Session, User, UserId, UserTokens};
use keyring::azure::certs::{
    CertsApi, CreateCert, ImportCert, IssuerProps, KeyProps, LifetimeAction, LifetimeActionType,
    LifetimeTrigger, Policy, SecretProps, X509Props,
};
use keyring::azure::keys::{CreateKey, KeysApi};
use keyring::azure::secrets::{
    API_VERSION, Attributes, SecretsApi, SetSecret, UpdateAttributes, UpdateProperties,
    UpdateSecret, now_ts,
};
use keyring::azure::token::AccessToken;
use keyring::azure::vaults::is_valid_vault_name;
use keyring::azure::{AzureError, Resource};
use keyring::config::Config;
use keyring::secret::Secret;
use reqwest::Method;
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::BTreeMap;

// ---------------------------------------------------------------------
// Guard rails
// ---------------------------------------------------------------------

/// Throwaway vaults must be named this way, so the tests can't run against
/// a real vault by accident.
const TEST_VAULT_PREFIX: &str = "kr-test-";

/// A fixed dummy value for every secret the tests write. Never a real one.
const DUMMY_VALUE: &str = "kr-real-dummy-value";

/// The vault name from `KEYRING_REAL_VAULT`, or why it can't be used. Checked
/// before anything else, so a wrong name fails before any HTTP call.
fn check_vault_name(raw: Option<&str>) -> Result<String, String> {
    let name = raw
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .ok_or("KEYRING_REAL_VAULT is not set. Name a throwaway vault, for example kr-test-1")?;
    if !is_valid_vault_name(name) {
        return Err(format!("`{name}` isn't a valid Key Vault name"));
    }
    if !name.starts_with(TEST_VAULT_PREFIX) {
        return Err(format!(
            "`{name}` doesn't start with `{TEST_VAULT_PREFIX}`. These tests create and delete \
             items, so they only run against vaults named that way"
        ));
    }
    Ok(name.to_owned())
}

/// The token from the file's text. The error never repeats the text.
fn clean_token(raw: &str) -> Result<String, String> {
    let token = raw.trim();
    if token.is_empty() {
        return Err("the token file is empty".into());
    }
    if token.split_whitespace().count() != 1 {
        return Err("the token file should hold the token alone, on one line".into());
    }
    Ok(token.to_owned())
}

/// A name for something a test creates: `kr-real-` and 8 hex digits.
fn unique_name() -> String {
    let mut b = [0u8; 4];
    SystemRandom::new().fill(&mut b).expect("random bytes");
    format!("kr-real-{:08x}", u32::from_be_bytes(b))
}

/// Key Vault's recovery levels that allow a purge all contain "Purgeable".
/// An unknown level counts as not purgeable.
fn is_purgeable(recovery_level: Option<&str>) -> bool {
    recovery_level.is_some_and(|l| l.contains("Purgeable"))
}

// ---------------------------------------------------------------------
// A session with a seeded token
// ---------------------------------------------------------------------

fn config(keyvault_test_url: Option<String>) -> Config {
    Config::from_lookup(move |k| {
        Some(match k {
            "ENTRA_TENANT_ID" => support::TENANT.to_owned(),
            "ENTRA_CLIENT_ID" => support::CLIENT_ID.to_owned(),
            "ENTRA_CLIENT_SECRET" => support::CLIENT_SECRET.to_owned(),
            "APP_BASE_URL" => "http://localhost:3000".to_owned(),
            "SESSION_SECRET" => "0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
            "KEYRING_TEST_KEYVAULT_URL" => keyvault_test_url.clone()?,
            _ => return None,
        })
    })
    .expect("test config")
}

/// Keyring's own Azure client and a session whose Key Vault token was handed
/// in. The user's own token is already expired and has no refresh token, so
/// a rejected token ends in "sign in again" with no call to Entra.
struct Harness {
    state: AppState,
    session: Arc<Session>,
    vault: String,
}

impl Harness {
    fn new(config: Config, vault: &str, token: &str) -> Self {
        let state = AppState::try_new(config).expect("HTTP client");
        let id = state.sessions.create(
            User {
                name: "Real vault test".into(),
                username: None,
                subject: UserId::from_sub("real-vault-test"),
            },
            UserTokens {
                access_token: Secret::new("not-a-token"),
                expires_at: SystemTime::UNIX_EPOCH,
                refresh_token: None,
            },
        );
        let session = state.sessions.get(&id).expect("session just created");
        session.azure_tokens.seed_token_for_tests(
            Resource::KeyVault,
            AccessToken::new(token, SystemTime::now() + Duration::from_secs(50 * 60)),
        );
        Self {
            state,
            session,
            vault: vault.to_owned(),
        }
    }

    fn vault_url(&self) -> String {
        self.state.config.vault_url(&self.vault)
    }

    fn secrets(&self) -> SecretsApi<'_> {
        SecretsApi {
            azure: &self.state.azure,
            session: &self.session,
            vault_url: self.vault_url(),
        }
    }

    fn keys(&self) -> KeysApi<'_> {
        KeysApi {
            azure: &self.state.azure,
            session: &self.session,
            vault_url: self.vault_url(),
        }
    }

    fn certs(&self) -> CertsApi<'_> {
        CertsApi {
            azure: &self.state.azure,
            session: &self.session,
            vault_url: self.vault_url(),
        }
    }
}

/// Stop on an Azure answer a step can't go on from. A token that stopped
/// working gets its own message, since it's the one thing the person running
/// this can fix.
fn fail(what: &str, e: AzureError) -> ! {
    match e {
        AzureError::Token(_) => {
            panic!("{what}: token expired, get a new one (docs/real-vault-automation.md)")
        }
        e => panic!("{what}: {e}"),
    }
}

/// Unwrap an Azure answer a step needs.
fn ok<T>(what: &str, r: Result<T, AzureError>) -> T {
    r.unwrap_or_else(|e| fail(what, e))
}

// ---------------------------------------------------------------------
// Pacing, polling and clean-up
// ---------------------------------------------------------------------

/// How often to poll, and for how long.
#[derive(Clone, Copy)]
struct Pace {
    every: Duration,
    up_to: Duration,
}

/// Try again while Azure answers one of `again_on`, until `pace.up_to` has
/// passed. Always tries at least once. Returns the last answer and how long
/// it took.
async fn retry<T>(
    pace: Pace,
    again_on: &[u16],
    mut f: impl AsyncFnMut() -> Result<T, AzureError>,
) -> (Result<T, AzureError>, Duration) {
    let start = Instant::now();
    loop {
        match f().await {
            Err(AzureError::Status { status, .. })
                if again_on.contains(&status) && start.elapsed() < pace.up_to =>
            {
                tokio::time::sleep(pace.every).await;
            }
            other => return (other, start.elapsed()),
        }
    }
}

enum Item {
    Secret(String),
    Key(String),
    Cert(String),
}

/// Deletes (and purges, where the vault allows it) what a test made. It does
/// this when dropped, so it runs when a test panics too. The work happens on
/// its own thread with its own client, since a drop can't await and the test's
/// runtime may be blocked.
struct Cleanup {
    config: Config,
    vault: String,
    token: String,
    pace: Pace,
    items: Mutex<Vec<Item>>,
}

impl Cleanup {
    /// Remember an item to clean up. Do this *before* creating it.
    fn track(&self, item: Item) {
        self.items
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(item);
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        let items = std::mem::take(self.items.get_mut().unwrap_or_else(PoisonError::into_inner));
        if items.is_empty() {
            return;
        }
        let (config, vault, token, pace) = (
            self.config.clone(),
            self.vault.clone(),
            self.token.clone(),
            self.pace,
        );
        // Never panic in here: this can run while another panic unwinds.
        let _ = std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async {
                let h = Harness::new(config, &vault, &token);
                for item in items {
                    clean_one(&h, pace, item).await;
                }
            });
        })
        .join();
    }
}

async fn clean_one(h: &Harness, pace: Pace, item: Item) {
    match item {
        Item::Secret(n) => {
            let api = h.secrets();
            delete_then_purge(
                "secret",
                &n,
                pace,
                api.soft_delete().delete(&n).await,
                async || {
                    api.soft_delete()
                        .get(&n)
                        .await
                        .map(|d| d.attributes.recovery_level)
                },
                async || api.soft_delete().purge(&n).await,
            )
            .await;
        }
        Item::Key(n) => {
            let api = h.keys();
            delete_then_purge(
                "key",
                &n,
                pace,
                api.soft_delete().delete(&n).await,
                async || {
                    api.soft_delete()
                        .get(&n)
                        .await
                        .map(|d| d.attributes.recovery_level)
                },
                async || api.soft_delete().purge(&n).await,
            )
            .await;
        }
        Item::Cert(n) => {
            let api = h.certs();
            delete_then_purge(
                "certificate",
                &n,
                pace,
                api.soft_delete().delete(&n).await,
                async || {
                    api.soft_delete()
                        .get(&n)
                        .await
                        .map(|d| d.attributes.recovery_level)
                },
                async || api.soft_delete().purge(&n).await,
            )
            .await;
        }
    }
}

/// After a delete, wait for the item to show as deleted, then purge it if
/// its recovery level allows. A failed delete (usually 404: the test
/// deleted it, or never made it) gets one look only. Only a 404 delete then a
/// 404 lookup counts as nothing left. Anything that may be left behind is said
/// on stderr, so it can be removed by hand.
async fn delete_then_purge(
    kind: &str,
    name: &str,
    pace: Pace,
    deleted: Result<(), AzureError>,
    level: impl AsyncFn() -> Result<Option<String>, AzureError>,
    purge: impl AsyncFn() -> Result<(), AzureError>,
) {
    let wait = if deleted.is_ok() {
        pace
    } else {
        Pace {
            up_to: Duration::ZERO,
            ..pace
        }
    };
    let delete_err = deleted.err();
    let (level, _) = retry(wait, &[404], async || level().await).await;
    let level = match level {
        Ok(level) => level,
        // A 404 after a 404 delete: never made, or already gone. Nothing left.
        Err(AzureError::Status { status: 404, .. })
            if matches!(&delete_err, Some(AzureError::Status { status: 404, .. })) =>
        {
            return;
        }
        // Anything else may have left the item behind, live or soft-deleted.
        Err(e) => {
            match &delete_err {
                Some(d) => eprintln!(
                    "cleanup: {kind} {name} may be left behind: delete failed ({d}), then the deleted lookup failed ({e})"
                ),
                None => eprintln!(
                    "cleanup: {kind} {name} may be left soft-deleted: deleted, but the deleted lookup failed ({e})"
                ),
            }
            return;
        }
    };
    if !is_purgeable(level.as_deref()) {
        eprintln!(
            "cleanup: {kind} {name} stays soft-deleted until retention ends (purge protection)"
        );
        return;
    }
    let (purged, _) = retry(pace, &[404, 409], async || purge().await).await;
    if let Err(e) = purged {
        eprintln!("cleanup: {kind} {name} left behind: {e}");
    }
}

// ---------------------------------------------------------------------
// The two places a row can run
// ---------------------------------------------------------------------

struct Target {
    h: Harness,
    cleanup: Cleanup,
    pace: Pace,
}

impl Target {
    fn new(config: Config, vault: &str, token: &str, pace: Pace) -> Self {
        Self {
            h: Harness::new(config.clone(), vault, token),
            cleanup: Cleanup {
                config,
                vault: vault.to_owned(),
                token: token.to_owned(),
                pace,
                items: Mutex::new(Vec::new()),
            },
            pace,
        }
    }

    /// The real vault named by `KEYRING_REAL_VAULT`, with the token in
    /// `KEYRING_REAL_TOKEN_FILE`. Panics, before any HTTP call, if the vault
    /// isn't a `kr-test-` one.
    fn real() -> Self {
        let vault = check_vault_name(std::env::var("KEYRING_REAL_VAULT").ok().as_deref())
            .unwrap_or_else(|e| panic!("{e}"));
        let path = std::env::var("KEYRING_REAL_TOKEN_FILE").unwrap_or_else(|_| {
            panic!("KEYRING_REAL_TOKEN_FILE is not set (docs/real-vault-automation.md)")
        });
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("can't read the token file: {}", e.kind()));
        let token = clean_token(&raw).unwrap_or_else(|e| panic!("{e}"));
        Self::new(
            config(None),
            &vault,
            &token,
            Pace {
                every: Duration::from_secs(1),
                up_to: Duration::from_secs(30),
            },
        )
    }

    /// The mock Key Vault. Same code path as the real one, with a made-up
    /// token the mock doesn't look at.
    fn mock(kv: &support::keyvault::MockKeyVault) -> Self {
        Self::new(
            config(Some(kv.url())),
            "kr-test-mock",
            "mock-token-not-a-secret",
            Pace {
                every: Duration::from_millis(20),
                up_to: Duration::from_secs(5),
            },
        )
    }

    fn secret_name(&self) -> String {
        let name = unique_name();
        self.cleanup.track(Item::Secret(name.clone()));
        name
    }
}

// ---------------------------------------------------------------------
// Row 1: Secrets, "Versions of a name that doesn't exist"
// ---------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum Versions {
    /// 200 with an empty list.
    Empty200,
    NotFound404,
}

const ROW_VERSIONS: &str = "Secrets: Versions of a name that doesn't exist";
const EXPECT_VERSIONS: Versions = Versions::Empty200;

async fn versions_of_a_missing_name(t: &Target) -> Versions {
    let name = unique_name();
    match t.h.secrets().versions(&name).await {
        Ok(v) if v.is_empty() => Versions::Empty200,
        Ok(_) => panic!("a name made up just now already has versions"),
        Err(AzureError::Status { status: 404, .. }) => Versions::NotFound404,
        Err(e) => fail("list versions", e),
    }
}

// ---------------------------------------------------------------------
// Row 2: Secrets, "Clearing an expiry date"
// ---------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
struct Expiry {
    /// Key Vault answered the PATCH with 2xx.
    patch_accepted: bool,
    /// The expiry was still there afterwards.
    expiry_kept: bool,
}

const ROW_EXPIRY: &str = "Secrets: Clearing an expiry date";
const EXPECT_EXPIRY: Expiry = Expiry {
    patch_accepted: true,
    expiry_kept: true,
};

/// Keyring never sends `"exp": null` now, because Key Vault ignores it. This
/// row sends it on purpose, by hand, to see that Key Vault still does.
async fn clearing_an_expiry_date(t: &Target) -> Expiry {
    let name = t.secret_name();
    let api = t.h.secrets();
    let exp = now_ts() + 30 * 86_400;
    let made = ok(
        "set secret",
        api.set(
            &name,
            &SetSecret {
                value: Secret::new(DUMMY_VALUE),
                content_type: None,
                attributes: Attributes {
                    enabled: Some(true),
                    expires: Some(exp),
                    ..Attributes::default()
                },
                tags: None,
            },
        )
        .await,
    );
    let url = format!(
        "{}/secrets/{name}/{}?api-version={API_VERSION}",
        api.vault_url,
        made.version()
    );
    let patched =
        t.h.state
            .azure
            .send(
                &t.h.session,
                Resource::KeyVault,
                Method::PATCH,
                &url,
                Some(br#"{"attributes":{"exp":null}}"#.to_vec()),
            )
            .await;
    let patch_accepted = match patched {
        Ok(_) => true,
        Err(AzureError::Status { .. }) => false,
        Err(e) => fail("patch secret", e),
    };
    let versions = ok("list versions", api.versions(&name).await);
    let after = versions
        .iter()
        .find(|v| v.version() == made.version())
        .and_then(|v| v.attributes.expires);
    Expiry {
        patch_accepted,
        expiry_kept: after == Some(exp),
    }
}

// ---------------------------------------------------------------------
// Row 3: Secrets, "Recover then read"
// ---------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
struct Recover {
    /// The recover call itself answered 2xx.
    recover_answered: bool,
    /// The secret could be read again within the polling limit.
    readable_afterwards: bool,
}

const ROW_RECOVER: &str = "Secrets: Recover then read";
const EXPECT_RECOVER: Recover = Recover {
    recover_answered: true,
    readable_afterwards: true,
};

async fn recover_then_read(t: &Target) -> Recover {
    let name = t.secret_name();
    let api = t.h.secrets();
    ok("set secret", api.set(&name, &simple_secret()).await);
    ok("delete secret", api.soft_delete().delete(&name).await);
    // A delete takes a moment to show as deleted, and recover needs that.
    let (shown, _) = retry(t.pace, &[404], async || api.soft_delete().get(&name).await).await;
    ok("wait for the deleted secret to show", shown);
    // Key Vault can refuse a recover for a moment after the delete shows,
    // with 409 while the delete is still settling. Try again on that.
    let (recovered, _) = retry(t.pace, &[409], async || {
        api.soft_delete().recover(&name).await
    })
    .await;
    if let Err(e) = &recovered {
        eprintln!("recover then read: recover refused: {e}");
    }
    let recover_answered = recovered.is_ok();
    let (read, took) = retry(t.pace, &[404], async || api.get_value(&name, None).await).await;
    let readable_afterwards = read.is_ok();
    // Record how long the read took to work, for the checklist's Result column.
    eprintln!("recover then read: readable after {took:.1?}");
    Recover {
        recover_answered,
        readable_afterwards,
    }
}

fn simple_secret() -> SetSecret {
    SetSecret {
        value: Secret::new(DUMMY_VALUE),
        content_type: None,
        attributes: Attributes {
            enabled: Some(true),
            ..Attributes::default()
        },
        tags: None,
    }
}

// ---------------------------------------------------------------------
// Row 4: Secrets, "409 for a soft-deleted name"
// ---------------------------------------------------------------------

/// What both the mock and the real vault must agree on.
#[derive(Debug, PartialEq, Eq)]
struct Conflict {
    status: u16,
    detail: ConflictDetail,
}

/// The code and whether the message names the deleted state.
#[derive(Debug, PartialEq, Eq)]
struct ConflictDetail {
    code: Option<String>,
    message_names_deleted_state: bool,
}

const ROW_CONFLICT: &str = "Secrets: 409 for a soft-deleted name";
const EXPECT_CONFLICT_STATUS: u16 = 409;

/// What the first real run recorded: the inner code, and a message saying
/// "deleted but recoverable state".
fn expect_conflict_detail() -> ConflictDetail {
    ConflictDetail {
        code: Some("ObjectIsDeletedButRecoverable".into()),
        message_names_deleted_state: true,
    }
}

async fn conflict_for_a_soft_deleted_name(t: &Target) -> Conflict {
    let name = t.secret_name();
    let api = t.h.secrets();
    ok("set secret", api.set(&name, &simple_secret()).await);
    ok("delete secret", api.soft_delete().delete(&name).await);
    let (shown, _) = retry(t.pace, &[404], async || api.soft_delete().get(&name).await).await;
    ok("wait for the deleted secret to show", shown);
    conflict_of(
        "set a soft-deleted name",
        api.set(&name, &simple_secret()).await,
    )
}

/// The refusal of a write onto a soft-deleted name.
fn conflict_of<T>(what: &str, r: Result<T, AzureError>) -> Conflict {
    match r {
        Ok(_) => panic!("{what}: should be refused, but it worked"),
        Err(AzureError::Status {
            status,
            code,
            message,
            ..
        }) => Conflict {
            status,
            detail: ConflictDetail {
                code,
                message_names_deleted_state: message.is_some_and(|m| {
                    m.to_ascii_lowercase()
                        .contains("deleted but recoverable state")
                }),
            },
        },
        Err(e) => fail(what, e),
    }
}

// ---------------------------------------------------------------------
// Row 5: Keys, "HSM key on a Standard vault"
// ---------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
struct Refusal {
    status: u16,
    code: Option<String>,
}

const ROW_HSM: &str = "Keys: HSM key on a Standard vault";

fn expect_hsm() -> Refusal {
    Refusal {
        status: 403,
        code: Some("HardwareKeysNotSupported".into()),
    }
}

async fn hsm_key_on_a_standard_vault(t: &Target) -> Refusal {
    let name = unique_name();
    // Tracked even though it should be refused: on a Premium vault it works.
    t.cleanup.track(Item::Key(name.clone()));
    let made =
        t.h.keys()
            .create(
                &name,
                &CreateKey {
                    kty: "RSA-HSM".into(),
                    key_size: Some(2048),
                    crv: None,
                    key_ops: vec!["sign".into(), "verify".into()],
                    attributes: Attributes {
                        enabled: Some(true),
                        ..Attributes::default()
                    },
                    tags: None,
                },
            )
            .await;
    match made {
        Ok(_) => panic!("an HSM key was created: is this a Premium vault? Use a Standard one"),
        Err(AzureError::Status { status, code, .. }) => Refusal { status, code },
        Err(e) => fail("create HSM key", e),
    }
}

// ---------------------------------------------------------------------
// Row 6: Certificates, "Self-signed create"
// ---------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
struct SelfSigned {
    /// `status` in the create reply.
    created: String,
    /// `status` once polling stopped.
    finished: String,
}

const ROW_SELF_SIGNED: &str = "Certificates: Self-signed create";

fn expect_self_signed() -> SelfSigned {
    SelfSigned {
        created: "inProgress".into(),
        finished: "completed".into(),
    }
}

async fn self_signed_create(t: &Target) -> SelfSigned {
    let name = unique_name();
    t.cleanup.track(Item::Cert(name.clone()));
    let made = create_self_signed(t, &name, 1).await;
    eprintln!(
        "self-signed create: {} after {:.1?}",
        made.finished, made.took
    );
    SelfSigned {
        created: made.created,
        finished: made.finished,
    }
}

struct Created {
    created: String,
    finished: String,
    took: Duration,
}

/// Create a self-signed certificate valid for `months`, with no lifetime
/// actions, and poll until it stops being `inProgress` (or the pace runs
/// out). Track `name` first.
async fn create_self_signed(t: &Target, name: &str, months: u32) -> Created {
    let api = t.h.certs();
    let body = CreateCert {
        policy: Policy {
            key_props: Some(KeyProps {
                exportable: Some(true),
                kty: Some("RSA".into()),
                key_size: Some(2048),
                crv: None,
                reuse_key: Some(false),
            }),
            secret_props: Some(SecretProps {
                content_type: Some("application/x-pkcs12".into()),
            }),
            x509_props: Some(X509Props {
                subject: Some("CN=kr-real.example.test".into()),
                sans: None,
                validity_months: Some(months),
                ekus: Vec::new(),
            }),
            lifetime_actions: Vec::new(),
            issuer: Some(IssuerProps {
                name: Some("Self".into()),
            }),
            ..Policy::default()
        },
        attributes: Attributes {
            enabled: Some(true),
            ..Attributes::default()
        },
        tags: None,
    };
    let op = ok("create certificate", api.create(name, &body).await);
    let created = op.status.unwrap_or_default();
    let start = Instant::now();
    let finished = loop {
        let status = match ok("read pending", api.pending(name).await) {
            Some(op) => op.status.unwrap_or_default(),
            // No pending record left: it's done if the certificate reads.
            None if api.get_cert(name, None).await.is_ok() => "completed".into(),
            None => "inProgress".into(),
        };
        if status != "inProgress" || start.elapsed() >= t.pace.up_to {
            break status;
        }
        tokio::time::sleep(t.pace.every).await;
    };
    Created {
        created,
        finished,
        took: start.elapsed(),
    }
}

// ---------------------------------------------------------------------
// Row 7: Certificates, "Change renewal"
// ---------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
struct Renewal {
    /// The lifetime actions read back after each change, as
    /// `<action_type> at <days> days`.
    after_email: Vec<String>,
    after_auto: Vec<String>,
    /// After sending `"lifetime_actions": []`. Key Vault keeps the AutoRenew
    /// action: it won't remove a certificate's actions.
    after_empty: Vec<String>,
    /// The rest of the policy (key, secret, x509 and issuer) read back at the
    /// end is what it was before the first change.
    other_fields_kept: bool,
    /// The refusal of a day count above 27 times the validity in months.
    over_limit: Refusal,
}

const ROW_RENEWAL: &str = "Certificates: Change renewal";
const RENEWAL_MONTHS: u32 = 12;

/// Recorded on 13-11-2026: each action replaces the last, but an empty
/// list is answered 200 and the previous action stays. The 325-day refusal
/// is 400 `BadParameter`.
fn expect_renewal() -> Renewal {
    Renewal {
        after_email: vec!["EmailContacts at 14 days".into()],
        after_auto: vec!["AutoRenew at 30 days".into()],
        after_empty: vec!["AutoRenew at 30 days".into()],
        other_fields_kept: true,
        over_limit: Refusal {
            status: 400,
            code: Some("BadParameter".into()),
        },
    }
}

fn days_action(kind: &str, days: u32) -> LifetimeAction {
    LifetimeAction {
        trigger: LifetimeTrigger {
            days_before_expiry: Some(days),
            lifetime_percentage: None,
        },
        action: LifetimeActionType {
            action_type: kind.into(),
        },
    }
}

fn summarise(actions: &[LifetimeAction]) -> Vec<String> {
    actions
        .iter()
        .map(|a| {
            let when = match (a.trigger.days_before_expiry, a.trigger.lifetime_percentage) {
                (Some(d), _) => format!("{d} days"),
                (_, Some(p)) => format!("{p}% of its lifetime"),
                _ => "no trigger".into(),
            };
            format!("{} at {when}", a.action.action_type)
        })
        .collect()
}

/// The policy without its lifetime actions, to see that nothing else moved.
fn without_actions(p: Policy) -> Policy {
    Policy {
        lifetime_actions: Vec::new(),
        ..p
    }
}

async fn change_renewal(t: &Target) -> Renewal {
    let name = unique_name();
    t.cleanup.track(Item::Cert(name.clone()));
    let made = create_self_signed(t, &name, RENEWAL_MONTHS).await;
    assert_eq!(
        made.finished, "completed",
        "change renewal: the certificate wasn't created in time"
    );
    let api = t.h.certs();
    let policy = async || {
        ok("read certificate", api.get_cert(&name, None).await)
            .policy
            .unwrap_or_default()
    };
    let before = without_actions(policy().await);
    let mut after = Vec::new();
    for (step, actions) in [
        ("email at 14 days", vec![days_action("EmailContacts", 14)]),
        ("auto at 30 days", vec![days_action("AutoRenew", 30)]),
        ("do nothing", Vec::new()),
    ] {
        ok(
            &format!("change renewal to {step}"),
            api.update_lifetime_actions(&name, &actions).await,
        );
        after.push(summarise(&policy().await.lifetime_actions));
    }
    let other_fields_kept = without_actions(policy().await) == before;
    let too_many = RENEWAL_MONTHS * 27 + 1;
    let over_limit = match api
        .update_lifetime_actions(&name, &[days_action("EmailContacts", too_many)])
        .await
    {
        Ok(_) => panic!("change renewal: {too_many} days before expiry was accepted"),
        Err(AzureError::Status {
            status,
            code,
            message,
            ..
        }) => {
            // Recorded for the checklist's Result column.
            eprintln!(
                "change renewal: {too_many} days refused with {status}: {}",
                message.unwrap_or_default()
            );
            Refusal { status, code }
        }
        Err(e) => fail("change renewal over the limit", e),
    };
    let [after_email, after_auto, after_empty] =
        <[Vec<String>; 3]>::try_from(after).unwrap_or_else(|_| unreachable!("three steps"));
    Renewal {
        after_email,
        after_auto,
        after_empty,
        other_fields_kept,
        over_limit,
    }
}

// ---------------------------------------------------------------------
// Row 8: Certificates, "Import onto a soft-deleted name"
// ---------------------------------------------------------------------

const ROW_IMPORT_DELETED: &str = "Certificates: Import onto a soft-deleted name";

/// The fixtures' password (tests/fixtures/README.md). It protects nothing.
const FIXTURE_PASSWORD: &str = "test-password";
const PLAIN_PFX: &[u8] = include_bytes!("fixtures/test-plain.pfx");
const BER_PFX: &[u8] = include_bytes!("fixtures/test-ber.pfx");

/// The same answer as for a secret set onto a soft-deleted name (row 4).
fn expect_import_deleted() -> Conflict {
    Conflict {
        status: 409,
        detail: ConflictDetail {
            code: Some("ObjectIsDeletedButRecoverable".into()),
            message_names_deleted_state: true,
        },
    }
}

/// An import of a fixture PFX, as the upload page sends it.
fn pfx_import(pfx: &[u8]) -> ImportCert {
    ImportCert {
        value: Secret::new(STANDARD.encode(pfx)),
        pwd: Some(Secret::new(FIXTURE_PASSWORD)),
        policy: Policy {
            key_props: Some(KeyProps {
                exportable: Some(true),
                ..KeyProps::default()
            }),
            secret_props: Some(SecretProps {
                content_type: Some("application/x-pkcs12".into()),
            }),
            ..Policy::default()
        },
        attributes: Attributes {
            enabled: Some(true),
            ..Attributes::default()
        },
        tags: None,
    }
}

/// The certificate stays soft-deleted when this ends. Clean-up purges it.
async fn import_onto_a_soft_deleted_name(t: &Target) -> Conflict {
    let name = unique_name();
    t.cleanup.track(Item::Cert(name.clone()));
    let api = t.h.certs();
    ok("import", api.import(&name, &pfx_import(PLAIN_PFX)).await);
    ok("delete certificate", api.soft_delete().delete(&name).await);
    let (shown, _) = retry(t.pace, &[404], async || api.soft_delete().get(&name).await).await;
    ok("wait for the deleted certificate to show", shown);
    conflict_of(
        "import onto a soft-deleted name",
        api.import(&name, &pfx_import(PLAIN_PFX)).await,
    )
}

// ---------------------------------------------------------------------
// Row 9: Certificates, "BER-encoded PFX"
// ---------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum Import {
    Imported,
    Refused(Refusal),
}

const ROW_BER: &str = "Certificates: BER-encoded PFX";
const EXPECT_BER: Import = Import::Imported;

/// `tests/fixtures/test-ber.pfx` has indefinite lengths (see its README).
async fn ber_encoded_pfx(t: &Target) -> Import {
    let name = unique_name();
    t.cleanup.track(Item::Cert(name.clone()));
    match t.h.certs().import(&name, &pfx_import(BER_PFX)).await {
        Ok(_) => Import::Imported,
        Err(AzureError::Status {
            status,
            code,
            message,
            ..
        }) => {
            eprintln!(
                "BER-encoded PFX: refused with {status}: {}",
                message.unwrap_or_default()
            );
            Import::Refused(Refusal { status, code })
        }
        Err(e) => fail("import BER PFX", e),
    }
}

// ---------------------------------------------------------------------
// Shared helpers for rows 10 to 21
// ---------------------------------------------------------------------

/// Whether Key Vault took a write, and if not, how it refused.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Accepted,
    Refused(Refusal),
}

fn answer<T>(what: &str, r: Result<T, AzureError>) -> Answer {
    match r {
        Ok(_) => Answer::Accepted,
        Err(AzureError::Status {
            status,
            code,
            message,
            ..
        }) => {
            // Recorded for the checklist's Result column.
            eprintln!(
                "{what}: refused with {status}: {}",
                message.unwrap_or_default()
            );
            Answer::Refused(Refusal { status, code })
        }
        Err(e) => fail(what, e),
    }
}

fn refused_400() -> Answer {
    Answer::Refused(Refusal {
        status: 400,
        code: Some("BadParameter".into()),
    })
}

fn tags<const N: usize>(pairs: [(&str, &str); N]) -> BTreeMap<String, String> {
    pairs
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

fn tag_names(t: &BTreeMap<String, String>) -> Vec<String> {
    t.keys().cloned().collect()
}

/// A secret PATCH that carries tags only, as Edit details sends it.
fn secret_tags(t: BTreeMap<String, String>) -> UpdateSecret {
    UpdateSecret {
        content_type: None,
        attributes: UpdateAttributes::default(),
        tags: Some(t),
    }
}

/// A key or certificate PATCH that carries tags only, with `"attributes": {}`.
fn item_tags(t: BTreeMap<String, String>) -> UpdateProperties {
    UpdateProperties {
        attributes: UpdateAttributes::default(),
        tags: Some(t),
    }
}

/// Key Vault's dates are whole seconds. Wait long enough that the next
/// write gets a later one.
async fn pause(t: &Target) {
    tokio::time::sleep(t.pace.every * 2).await;
}

fn secret_with(
    value: String,
    content_type: Option<&str>,
    t: Option<BTreeMap<String, String>>,
) -> SetSecret {
    SetSecret {
        value: Secret::new(value),
        content_type: content_type.map(str::to_owned),
        attributes: Attributes {
            enabled: Some(true),
            ..Attributes::default()
        },
        tags: t,
    }
}

fn simple_key(t: Option<BTreeMap<String, String>>, expires: Option<i64>) -> CreateKey {
    CreateKey {
        kty: "RSA".into(),
        key_size: Some(2048),
        crv: None,
        key_ops: vec!["sign".into(), "verify".into()],
        attributes: Attributes {
            enabled: Some(true),
            expires,
            ..Attributes::default()
        },
        tags: t,
    }
}

/// A self-signed certificate that finished. Tracked for clean-up.
async fn completed_cert(t: &Target, row: &str) -> String {
    let name = unique_name();
    t.cleanup.track(Item::Cert(name.clone()));
    let made = create_self_signed(t, &name, 12).await;
    assert_eq!(
        made.finished, "completed",
        "{row}: the certificate wasn't created in time"
    );
    name
}

// ---------------------------------------------------------------------
// Row 10: Secrets, "Typed secret content type survives Key Vault"
// ---------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
struct Typed {
    content_type: Option<String>,
    value_kept: bool,
}

const ROW_TYPED: &str = "Secrets: Typed secret content type survives Key Vault";
/// `SecretType::Login.content_type()` in `src/secret_types.rs`.
const LOGIN_CONTENT_TYPE: &str = "application/vnd.keyring.login+json;v=1";

fn expect_typed() -> Typed {
    Typed {
        content_type: Some(LOGIN_CONTENT_TYPE.into()),
        value_kept: true,
    }
}

async fn typed_content_type(t: &Target) -> Typed {
    let name = t.secret_name();
    let api = t.h.secrets();
    let value = format!(r#"{{"username":"kr-real-user","password":"{DUMMY_VALUE}"}}"#);
    ok(
        "set typed secret",
        api.set(
            &name,
            &secret_with(value.clone(), Some(LOGIN_CONTENT_TYPE), None),
        )
        .await,
    );
    let props = ok("read properties", api.properties(&name).await);
    let read = ok("read value", api.get_value(&name, None).await);
    Typed {
        content_type: props.content_type,
        value_kept: read.value.expose() == value,
    }
}

// ---------------------------------------------------------------------
// Row 11: Secrets, "Typed secret with a 25 KB value"
// ---------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
struct ValueLimit {
    /// 25,600 ASCII characters, `MAX_VALUE_UNITS` in `src/secret_types.rs`.
    ascii_at_limit: Answer,
    ascii_one_over: Answer,
    /// 12,801 two-byte characters: 25,602 bytes but half as many characters.
    /// Accepted: Key Vault counts characters (UTF-16 code units), not bytes.
    /// Keyring counts bytes, which is never fewer, so it is stricter.
    two_byte_over_in_bytes: Answer,
}

const ROW_VALUE_LIMIT: &str = "Secrets: Typed secret with a 25 KB value";
const VALUE_LIMIT_BYTES: usize = 25 * 1024;

/// Recorded on 22-11-2026: "Secret is beyond the maximum permitted length
/// of 25600 characters.", with inner code `SecretTooLarge`.
fn expect_value_limit() -> ValueLimit {
    ValueLimit {
        ascii_at_limit: Answer::Accepted,
        ascii_one_over: Answer::Refused(Refusal {
            status: 400,
            code: Some("SecretTooLarge".into()),
        }),
        two_byte_over_in_bytes: Answer::Accepted,
    }
}

async fn try_value(t: &Target, value: String) -> Answer {
    let name = t.secret_name();
    answer(
        "set a large value",
        t.h.secrets()
            .set(&name, &secret_with(value, None, None))
            .await,
    )
}

async fn value_limit(t: &Target) -> ValueLimit {
    ValueLimit {
        ascii_at_limit: try_value(t, "x".repeat(VALUE_LIMIT_BYTES)).await,
        ascii_one_over: try_value(t, "x".repeat(VALUE_LIMIT_BYTES + 1)).await,
        two_byte_over_in_bytes: try_value(t, "é".repeat(VALUE_LIMIT_BYTES / 2 + 1)).await,
    }
}

// ---------------------------------------------------------------------
// Row 12: Secrets, "Description length, as Key Vault counts it"
// ---------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
struct DescriptionLength {
    ascii_256: (Answer, bool),
    /// 128 emoji: 256 UTF-16 code units, 512 UTF-8 bytes.
    emoji_128: (Answer, bool),
    ascii_257: Answer,
    /// 129 emoji: 258 UTF-16 code units but only 129 characters. Refused
    /// means Key Vault counts UTF-16 code units, as `src/description.rs` does.
    emoji_129: Answer,
}

const ROW_DESCRIPTION_LENGTH: &str = "Secrets: Description length, as Key Vault counts it";

fn expect_description_length() -> DescriptionLength {
    DescriptionLength {
        ascii_256: (Answer::Accepted, true),
        emoji_128: (Answer::Accepted, true),
        ascii_257: refused_400(),
        emoji_129: refused_400(),
    }
}

/// Set `description` on a secret's version, and whether it reads back as sent.
async fn try_description(t: &Target, name: &str, version: &str, text: &str) -> (Answer, bool) {
    let api = t.h.secrets();
    let sent = answer(
        "set a description",
        api.update(name, version, &secret_tags(tags([("description", text)])))
            .await,
    );
    let back = ok("read properties", api.properties(name).await);
    let kept = back.tags().get("description").map(String::as_str) == Some(text);
    (sent, kept)
}

async fn description_length(t: &Target) -> DescriptionLength {
    let name = t.secret_name();
    let made = ok(
        "set secret",
        t.h.secrets().set(&name, &simple_secret()).await,
    );
    let v = made.version().to_owned();
    let emoji = "\u{1F600}";
    DescriptionLength {
        ascii_256: try_description(t, &name, &v, &"a".repeat(256)).await,
        emoji_128: try_description(t, &name, &v, &emoji.repeat(128)).await,
        ascii_257: try_description(t, &name, &v, &"a".repeat(257)).await.0,
        emoji_129: try_description(t, &name, &v, &emoji.repeat(129)).await.0,
    }
}

// ---------------------------------------------------------------------
// Row 13: Secrets, "Description with line breaks"
// ---------------------------------------------------------------------

const ROW_DESCRIPTION_LINES: &str = "Secrets: Description with line breaks";
const EXPECT_DESCRIPTION_LINES: (Answer, bool) = (Answer::Accepted, true);

async fn description_with_line_breaks(t: &Target) -> (Answer, bool) {
    let name = t.secret_name();
    let made = ok(
        "set secret",
        t.h.secrets().set(&name, &simple_secret()).await,
    );
    try_description(t, &name, made.version(), "first line\nsecond line").await
}

// ---------------------------------------------------------------------
// Row 14: Keys, "Tag rows round trip" (on a secret, as the row says)
// ---------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
struct TagRoundTrip {
    /// Tag names as Key Vault keeps them, after the create.
    names_after_create: Vec<String>,
    padded_value_kept: bool,
    line_break_kept: bool,
    /// After a PATCH that sends every tag except `env`.
    names_after_removal: Vec<String>,
}

const ROW_TAG_ROWS: &str = "Keys: Tag rows round trip";

fn expect_tag_rows() -> TagRoundTrip {
    TagRoundTrip {
        names_after_create: vec![" padded ".into(), "env".into(), "note".into()],
        padded_value_kept: true,
        line_break_kept: true,
        names_after_removal: vec![" padded ".into(), "note".into()],
    }
}

async fn tag_rows_round_trip(t: &Target) -> TagRoundTrip {
    let name = t.secret_name();
    let api = t.h.secrets();
    let start = tags([("env", "prod"), (" padded ", "a = b"), ("note", "one\ntwo")]);
    let made = ok(
        "set secret",
        api.set(&name, &secret_with(DUMMY_VALUE.into(), None, Some(start)))
            .await,
    );
    let read = ok("read properties", api.properties(&name).await);
    let names_after_create = tag_names(read.tags());
    let padded_value_kept = read.tags().get(" padded ").map(String::as_str) == Some("a = b");
    let line_break_kept = read.tags().get("note").map(String::as_str) == Some("one\ntwo");
    let mut rest = read.tags().clone();
    rest.remove("env");
    ok(
        "remove env",
        api.update(&name, made.version(), &secret_tags(rest)).await,
    );
    let after = ok("read properties", api.properties(&name).await);
    TagRoundTrip {
        names_after_create,
        padded_value_kept,
        line_break_kept,
        names_after_removal: tag_names(after.tags()),
    }
}

// ---------------------------------------------------------------------
// Row 15: Secrets, "Bulk tag change keeps the other tags"
// ---------------------------------------------------------------------

/// The tag names left on a secret, a key and a certificate that had `old`,
/// after a PATCH sending only `new`. `["new"]` means Key Vault replaces the
/// tags as a whole, so Keyring has to send the full set.
#[derive(Debug, PartialEq, Eq)]
struct TagsReplaced {
    secret: Vec<String>,
    key: Vec<String>,
    certificate: Vec<String>,
}

const ROW_BULK_TAGS: &str = "Secrets: Bulk tag change keeps the other tags";

fn expect_bulk_tags() -> TagsReplaced {
    let new = vec!["new".to_owned()];
    TagsReplaced {
        secret: new.clone(),
        key: new.clone(),
        certificate: new,
    }
}

async fn tags_replaced_as_a_whole(t: &Target) -> TagsReplaced {
    let old = || tags([("old", "1")]);
    let new = || tags([("new", "1")]);

    let s = t.secret_name();
    let secrets = t.h.secrets();
    let made = ok(
        "set secret",
        secrets
            .set(&s, &secret_with(DUMMY_VALUE.into(), None, Some(old())))
            .await,
    );
    ok(
        "tag secret",
        secrets
            .update(&s, made.version(), &secret_tags(new()))
            .await,
    );
    let secret = tag_names(ok("read secret", secrets.properties(&s).await).tags());

    let k = unique_name();
    t.cleanup.track(Item::Key(k.clone()));
    let keys = t.h.keys();
    let made = ok(
        "create key",
        keys.create(&k, &simple_key(Some(old()), None)).await,
    );
    ok(
        "tag key",
        keys.update(&k, made.version(), &item_tags(new())).await,
    );
    let key = tag_names(
        ok("read key", keys.get(&k, None).await)
            .tags
            .as_ref()
            .unwrap_or(&BTreeMap::new()),
    );

    let c = completed_cert(t, ROW_BULK_TAGS).await;
    let certs = t.h.certs();
    let v = ok("read certificate", certs.get_cert(&c, None).await)
        .version()
        .to_owned();
    ok(
        "tag certificate",
        certs.update(&c, &v, &item_tags(old())).await,
    );
    ok(
        "retag certificate",
        certs.update(&c, &v, &item_tags(new())).await,
    );
    let certificate = tag_names(
        ok("read certificate", certs.get_cert(&c, None).await)
            .tags
            .as_ref()
            .unwrap_or(&BTreeMap::new()),
    );
    TagsReplaced {
        secret,
        key,
        certificate,
    }
}

// ---------------------------------------------------------------------
// Row 16: Certificates, "Edit details keeps everything else"
// ---------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
struct CertEdit {
    patched: Answer,
    tags: Vec<String>,
    enabled_kept: bool,
    dates_kept: bool,
    policy_kept: bool,
    versions: usize,
}

const ROW_CERT_EDIT: &str = "Certificates: Edit details keeps everything else";

fn expect_cert_edit() -> CertEdit {
    CertEdit {
        patched: Answer::Accepted,
        tags: vec!["description".into(), "env".into()],
        enabled_kept: true,
        dates_kept: true,
        policy_kept: true,
        versions: 1,
    }
}

async fn cert_edit_details(t: &Target) -> CertEdit {
    let name = completed_cert(t, ROW_CERT_EDIT).await;
    let api = t.h.certs();
    ok(
        "set renewal",
        api.update_lifetime_actions(&name, &[days_action("EmailContacts", 14)])
            .await,
    );
    let v = ok("read certificate", api.get_cert(&name, None).await)
        .version()
        .to_owned();
    ok(
        "tag certificate",
        api.update(&name, &v, &item_tags(tags([("env", "test")])))
            .await,
    );
    let before = ok("read certificate", api.get_cert(&name, None).await);
    let patched = answer(
        "add a description",
        api.update(
            &name,
            &v,
            &item_tags(tags([("env", "test"), ("description", "kr-real note")])),
        )
        .await,
    );
    let after = ok("read certificate", api.get_cert(&name, None).await);
    let (b, a) = (&before.attributes, &after.attributes);
    CertEdit {
        patched,
        tags: tag_names(after.tags.as_ref().unwrap_or(&BTreeMap::new())),
        enabled_kept: a.enabled == b.enabled,
        dates_kept: a.expires == b.expires && a.not_before == b.not_before,
        policy_kept: after.policy == before.policy,
        versions: ok("list versions", api.versions(&name).await).len(),
    }
}

// ---------------------------------------------------------------------
// Row 17: Certificates, "Does a certificate's tag reach its backing secret"
// ---------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
struct BackingTags {
    secret_has_it: bool,
    key_has_it: bool,
}

const ROW_BACKING_TAG: &str = "Certificates: Does a certificate's tag reach its backing secret";
/// Recorded on 22-11-2026: Key Vault copies the certificate version's tags
/// onto its backing secret and key.
const EXPECT_BACKING_TAGS: BackingTags = BackingTags {
    secret_has_it: true,
    key_has_it: true,
};

async fn cert_tag_reaches_backing(t: &Target) -> BackingTags {
    let name = completed_cert(t, ROW_BACKING_TAG).await;
    let api = t.h.certs();
    let v = ok("read certificate", api.get_cert(&name, None).await)
        .version()
        .to_owned();
    ok(
        "tag certificate",
        api.update(&name, &v, &item_tags(tags([("keyring-reveal", "none")])))
            .await,
    );
    let has = |t: &BTreeMap<String, String>| t.get("keyring-reveal").is_some();
    let secret = ok("read backing secret", t.h.secrets().properties(&name).await);
    let key = ok("read backing key", t.h.keys().get(&name, None).await);
    BackingTags {
        secret_has_it: has(secret.tags()),
        key_has_it: key.tags.as_ref().is_some_and(has),
    }
}

// ---------------------------------------------------------------------
// Row 18: Keys, "Key Edit details"
// ---------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
struct KeyEdit {
    after_add: Vec<String>,
    after_clear: Vec<String>,
    ops_kept: bool,
    expiry_kept: bool,
    versions: usize,
}

const ROW_KEY_EDIT: &str = "Keys: Key Edit details";

fn expect_key_edit() -> KeyEdit {
    KeyEdit {
        after_add: vec!["description".into(), "env".into()],
        after_clear: vec!["env".into()],
        ops_kept: true,
        expiry_kept: true,
        versions: 1,
    }
}

async fn key_edit_details(t: &Target) -> KeyEdit {
    let name = unique_name();
    t.cleanup.track(Item::Key(name.clone()));
    let api = t.h.keys();
    let exp = now_ts() + 30 * 86_400;
    let made = ok(
        "create key",
        api.create(&name, &simple_key(Some(tags([("env", "test")])), Some(exp)))
            .await,
    );
    let v = made.version().to_owned();
    let ops = |b: &keyring::azure::keys::KeyBundle| {
        let mut o = b.key.key_ops.clone();
        o.sort();
        o
    };
    let ops_before = ops(&made);
    let tag_set = |b: &keyring::azure::keys::KeyBundle| {
        tag_names(b.tags.as_ref().unwrap_or(&BTreeMap::new()))
    };
    ok(
        "add a description",
        api.update(
            &name,
            &v,
            &item_tags(tags([("env", "test"), ("description", "kr-real note")])),
        )
        .await,
    );
    let added = ok("read key", api.get(&name, None).await);
    ok(
        "clear the description",
        api.update(&name, &v, &item_tags(tags([("env", "test")])))
            .await,
    );
    let cleared = ok("read key", api.get(&name, None).await);
    KeyEdit {
        after_add: tag_set(&added),
        after_clear: tag_set(&cleared),
        ops_kept: ops(&cleared) == ops_before,
        expiry_kept: cleared.attributes.expires == Some(exp),
        versions: ok("list versions", api.versions(&name).await).len(),
    }
}

// ---------------------------------------------------------------------
// Row 19: Expiry and audit, "Age: list gives the current version's created"
// ---------------------------------------------------------------------

/// For one kind of item with two versions, the second's tags then edited.
#[derive(Debug, PartialEq, Eq)]
struct AgeRow {
    /// The list call's `created` is the newest version's, not the first's.
    list_created_is_newest: bool,
    /// The tag edit left the newest version's `created` alone...
    tag_edit_kept_created: bool,
    /// ...and moved its `updated`.
    tag_edit_moved_updated: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct Age {
    secret: AgeRow,
    key: AgeRow,
    certificate: AgeRow,
}

const ROW_AGE: &str = "Expiry and audit: Age: list gives the current version's created";

fn expect_age() -> Age {
    let row = || AgeRow {
        list_created_is_newest: true,
        tag_edit_kept_created: true,
        tag_edit_moved_updated: true,
    };
    Age {
        secret: row(),
        key: row(),
        certificate: row(),
    }
}

/// `first`, `second` and `listed` are (created, updated) of the first
/// version, the second version after its tag edit, and the list call's
/// item. `second_made` is the second version's created when it was made.
fn age_row(
    first: Option<i64>,
    second_made: Option<i64>,
    second: (Option<i64>, Option<i64>),
    listed: Option<i64>,
) -> AgeRow {
    AgeRow {
        list_created_is_newest: listed == second.0 && second.0 != first,
        tag_edit_kept_created: second.0 == second_made,
        tag_edit_moved_updated: second.1 > second.0,
    }
}

async fn age_list_created(t: &Target) -> Age {
    let edit = || tags([("age", "1")]);

    let s = t.secret_name();
    let secrets = t.h.secrets();
    let one = ok("set secret", secrets.set(&s, &simple_secret()).await);
    pause(t).await;
    let two = ok("set secret again", secrets.set(&s, &simple_secret()).await);
    pause(t).await;
    ok(
        "tag secret",
        secrets
            .update(&s, two.version(), &secret_tags(edit()))
            .await,
    );
    let now = ok("read secret", secrets.properties(&s).await);
    let listed = ok("list secrets", secrets.list().await)
        .into_iter()
        .find(|i| i.name() == s)
        .expect("the secret is listed");
    let secret = age_row(
        one.attributes.created,
        two.attributes.created,
        (now.attributes.created, now.attributes.updated),
        listed.attributes.created,
    );

    let k = unique_name();
    t.cleanup.track(Item::Key(k.clone()));
    let keys = t.h.keys();
    let one = ok("create key", keys.create(&k, &simple_key(None, None)).await);
    pause(t).await;
    let two = ok("rotate key", keys.rotate(&k).await);
    pause(t).await;
    ok(
        "tag key",
        keys.update(&k, two.version(), &item_tags(edit())).await,
    );
    let now = ok("read key", keys.get(&k, None).await);
    let listed = ok("list keys", keys.list().await)
        .into_iter()
        .find(|i| i.name() == k)
        .expect("the key is listed");
    let key = age_row(
        one.attributes.created,
        two.attributes.created,
        (now.attributes.created, now.attributes.updated),
        listed.attributes.created,
    );

    let c = unique_name();
    t.cleanup.track(Item::Cert(c.clone()));
    let certs = t.h.certs();
    let one = ok("import", certs.import(&c, &pfx_import(PLAIN_PFX)).await);
    pause(t).await;
    let two = ok(
        "import again",
        certs.import(&c, &pfx_import(PLAIN_PFX)).await,
    );
    pause(t).await;
    ok(
        "tag certificate",
        certs.update(&c, two.version(), &item_tags(edit())).await,
    );
    let now = ok("read certificate", certs.get_cert(&c, None).await);
    let listed = ok("list certificates", certs.list().await)
        .into_iter()
        .find(|i| i.name() == c)
        .expect("the certificate is listed");
    let certificate = age_row(
        one.attributes.created,
        two.attributes.created,
        (now.attributes.created, now.attributes.updated),
        listed.attributes.created,
    );
    Age {
        secret,
        key,
        certificate,
    }
}

// ---------------------------------------------------------------------
// Row 20: Expiry and audit, "Age: backing secrets marked managed"
// ---------------------------------------------------------------------

/// `managed` on the list calls' items for a certificate's backing secret
/// and key. `None` when the item isn't listed at all.
#[derive(Debug, PartialEq, Eq)]
struct Managed {
    secret: Option<Option<bool>>,
    key: Option<Option<bool>>,
}

#[derive(Debug, PartialEq, Eq)]
struct BackingManaged {
    self_signed: Managed,
    imported: Managed,
}

const ROW_MANAGED: &str = "Expiry and audit: Age: backing secrets marked managed";

fn expect_managed() -> BackingManaged {
    let row = || Managed {
        secret: Some(Some(true)),
        key: Some(Some(true)),
    };
    BackingManaged {
        self_signed: row(),
        imported: row(),
    }
}

async fn managed_of(t: &Target, name: &str) -> Managed {
    let secrets = ok("list secrets", t.h.secrets().list().await);
    let keys = ok("list keys", t.h.keys().list().await);
    Managed {
        secret: secrets.iter().find(|s| s.name() == name).map(|s| s.managed),
        key: keys.iter().find(|k| k.name() == name).map(|k| k.managed),
    }
}

async fn backing_marked_managed(t: &Target) -> BackingManaged {
    let made = completed_cert(t, ROW_MANAGED).await;
    let imported = unique_name();
    t.cleanup.track(Item::Cert(imported.clone()));
    ok(
        "import",
        t.h.certs().import(&imported, &pfx_import(PLAIN_PFX)).await,
    );
    BackingManaged {
        self_signed: managed_of(t, &made).await,
        imported: managed_of(t, &imported).await,
    }
}

// ---------------------------------------------------------------------
// Row 21: Expiry and audit, "Rotation tags on the list call"
// ---------------------------------------------------------------------

const ROW_ROTATION_TAGS: &str = "Expiry and audit: Rotation tags on the list call";
const EXPECT_ROTATION_TAGS: bool = true;

/// True when the list call's item carries all three tags as set.
async fn rotation_tags_on_list(t: &Target) -> bool {
    let name = t.secret_name();
    let api = t.h.secrets();
    let want = tags([
        ("rotation", "test-rotator"),
        ("rotation-last", "2026-11-02"),
        ("rotation-status", "failed"),
    ]);
    ok(
        "set secret",
        api.set(
            &name,
            &secret_with(DUMMY_VALUE.into(), None, Some(want.clone())),
        )
        .await,
    );
    let listed = ok("list secrets", api.list().await)
        .into_iter()
        .find(|i| i.name() == name)
        .expect("the secret is listed");
    want.iter().all(|(k, v)| listed.tags().get(k) == Some(v))
}

// ---------------------------------------------------------------------
// Rows 22 to 26 haven't been run on a real vault yet. What they expect is
// what Microsoft's documents say, or else what Keyring and the mock assume.
// ---------------------------------------------------------------------

fn refused(status: u16, code: &str) -> Answer {
    Answer::Refused(Refusal {
        status,
        code: Some(code.into()),
    })
}

// ---------------------------------------------------------------------
// Row 22: Secrets, "A name typed in another case"
// ---------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
struct AnyCase {
    /// How many versions there are once it is set by both names.
    versions: usize,
    /// The names the list has for it.
    listed_as_first_made: Vec<bool>,
}

const ROW_ANY_CASE: &str = "Secrets: A name typed in another case";

fn expect_any_case() -> AnyCase {
    AnyCase {
        versions: 2,
        listed_as_first_made: vec![true],
    }
}

async fn name_in_another_case(t: &Target) -> AnyCase {
    let name = t.secret_name();
    let typed = name.to_ascii_uppercase();
    let api = t.h.secrets();
    ok("set secret", api.set(&name, &simple_secret()).await);
    ok(
        "set it in capitals",
        api.set(&typed, &simple_secret()).await,
    );
    let listed = ok("list secrets", api.list().await);
    AnyCase {
        versions: ok("list versions", api.versions(&typed).await).len(),
        listed_as_first_made: listed
            .iter()
            .filter(|s| s.name().eq_ignore_ascii_case(&name))
            .map(|s| s.name() == name)
            .collect(),
    }
}

// ---------------------------------------------------------------------
// Row 23: Secrets, "A sixteenth tag"
// ---------------------------------------------------------------------

const ROW_TAG_LIMIT: &str = "Secrets: A sixteenth tag";

fn expect_tag_limit() -> [Answer; 2] {
    [Answer::Accepted, refused_400()]
}

/// A secret with 15 tags, then one with 16.
async fn a_sixteenth_tag(t: &Target) -> [Answer; 2] {
    let api = t.h.secrets();
    let name = t.secret_name();
    let with = |n: usize| {
        let tags = (0..n).map(|i| (format!("t{i}"), "x".to_owned())).collect();
        secret_with(DUMMY_VALUE.into(), None, Some(tags))
    };
    [
        answer("15 tags", api.set(&name, &with(15)).await),
        answer("16 tags", api.set(&name, &with(16)).await),
    ]
}

// ---------------------------------------------------------------------
// Row 24: Certificates, "A change to the secret or key behind one"
// ---------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
struct ManagedWrites {
    secret: [Answer; 3],
    key: [Answer; 2],
}

const ROW_MANAGED_WRITES: &str = "Certificates: A change to the secret or key behind one";

fn expect_managed_writes() -> ManagedWrites {
    let secret = || refused(403, "SecretManagedByKeyVault");
    let key = || refused(403, "KeyManagedByKeyVault");
    ManagedWrites {
        secret: [secret(), secret(), secret()],
        key: [key(), key()],
    }
}

/// Set, tag and delete the secret, then tag and delete the key.
async fn managed_writes(t: &Target) -> ManagedWrites {
    let name = unique_name();
    t.cleanup.track(Item::Cert(name.clone()));
    let pfx = pfx_import(PLAIN_PFX);
    ok("import", t.h.certs().import(&name, &pfx).await);
    let (secrets, keys) = (t.h.secrets(), t.h.keys());
    let secret = ok("read the secret", secrets.properties(&name).await);
    let key = ok("read the key", keys.get(&name, None).await);
    let env = || tags([("env", "test")]);
    ManagedWrites {
        secret: [
            answer("set", secrets.set(&name, &simple_secret()).await),
            answer(
                "tag the secret",
                secrets
                    .update(&name, secret.version(), &secret_tags(env()))
                    .await,
            ),
            answer(
                "delete the secret",
                secrets.soft_delete().delete(&name).await,
            ),
        ],
        key: [
            answer(
                "tag the key",
                keys.update(&name, key.version(), &item_tags(env())).await,
            ),
            answer("delete the key", keys.soft_delete().delete(&name).await),
        ],
    }
}

// ---------------------------------------------------------------------
// Row 25: Certificates, "What is behind a deleted certificate"
// ---------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
struct DeletedBehind {
    /// The deleted secret and key, when listed: whether each is `managed`.
    managed: [Option<bool>; 2],
    /// Recovering the secret alone.
    recover_alone: Answer,
    /// The secret and key are back once the certificate is recovered.
    back: [bool; 2],
}

const ROW_DELETED_BEHIND: &str = "Certificates: What is behind a deleted certificate";

fn expect_deleted_behind() -> DeletedBehind {
    DeletedBehind {
        managed: [Some(true), Some(true)],
        recover_alone: refused(403, "SecretManagedByKeyVault"),
        back: [true, true],
    }
}

async fn behind_a_deleted_certificate(t: &Target) -> DeletedBehind {
    let name = unique_name();
    t.cleanup.track(Item::Cert(name.clone()));
    let (certs, secrets, keys) = (t.h.certs(), t.h.secrets(), t.h.keys());
    ok("import", certs.import(&name, &pfx_import(PLAIN_PFX)).await);
    let deleted = certs.soft_delete();
    ok("delete certificate", deleted.delete(&name).await);
    let (shown, _) = retry(t.pace, &[404], async || deleted.get(&name).await).await;
    ok("wait for the deleted certificate to show", shown);
    let secret = ok("list", secrets.soft_delete().list().await);
    let key = ok("list", keys.soft_delete().list().await);
    let managed = [secret, key].map(|all| all.iter().find(|d| d.name == name).map(|d| d.managed));
    let recover_alone = answer(
        "recover the secret alone",
        secrets.soft_delete().recover(&name).await,
    );
    ok("recover certificate", deleted.recover(&name).await);
    let (secret, _) = retry(t.pace, &[404], async || secrets.properties(&name).await).await;
    let (key, _) = retry(t.pace, &[404], async || keys.get(&name, None).await).await;
    // The certificate has to be back before clean-up can delete it.
    let (cert, _) = retry(t.pace, &[404], async || certs.get_cert(&name, None).await).await;
    ok("wait for the certificate", cert);
    DeletedBehind {
        managed,
        recover_alone,
        back: [secret.is_ok(), key.is_ok()],
    }
}

// ---------------------------------------------------------------------
// Row 26: Certificates, "Import over the name of a plain secret"
// ---------------------------------------------------------------------

const ROW_NAME_CLASH: &str = "Certificates: Import over the name of a plain secret";

fn expect_name_clash() -> Answer {
    refused(409, "Conflict")
}

async fn import_over_a_plain_secret(t: &Target) -> Answer {
    let name = t.secret_name();
    // In case it works: the certificate then has to go first.
    t.cleanup.track(Item::Cert(name.clone()));
    ok(
        "set secret",
        t.h.secrets().set(&name, &simple_secret()).await,
    );
    let pfx = pfx_import(PLAIN_PFX);
    answer("import", t.h.certs().import(&name, &pfx).await)
}

// ---------------------------------------------------------------------
// The tests
// ---------------------------------------------------------------------

/// The mock half: the steps run against the mock and give the recorded answer.
async fn mock_row<T: Debug + PartialEq>(
    row: &str,
    scenario: impl AsyncFn(&Target) -> T,
    expected: T,
) {
    let kv = support::keyvault::start().await;
    let mocked = scenario(&Target::mock(&kv)).await;
    assert_eq!(
        mocked, expected,
        "the mock (tests/support/) no longer gives the answer Key Vault gave for checklist row '{row}'"
    );
}

/// The real half: the steps run against the real vault, and the mock gives
/// the same answer.
async fn real_row<T: Debug + PartialEq>(
    row: &str,
    mock_file: &str,
    scenario: impl AsyncFn(&Target) -> T,
    expected: T,
) {
    let real = scenario(&Target::real()).await;
    let kv = support::keyvault::start().await;
    let mocked = scenario(&Target::mock(&kv)).await;
    assert_eq!(
        real, expected,
        "the real vault gave a different answer from the recorded run, checklist row '{row}'"
    );
    assert_eq!(
        real, mocked,
        "the mock and the real vault disagree on checklist row '{row}': fix {mock_file}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mock_versions_of_a_name_that_doesnt_exist() {
    mock_row(ROW_VERSIONS, versions_of_a_missing_name, EXPECT_VERSIONS).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a real kr-test- vault: docs/real-vault-automation.md"]
async fn real_versions_of_a_name_that_doesnt_exist() {
    real_row(
        ROW_VERSIONS,
        "tests/support/keyvault.rs (versions)",
        versions_of_a_missing_name,
        EXPECT_VERSIONS,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mock_clearing_an_expiry_date() {
    mock_row(ROW_EXPIRY, clearing_an_expiry_date, EXPECT_EXPIRY).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a real kr-test- vault: docs/real-vault-automation.md"]
async fn real_clearing_an_expiry_date() {
    real_row(
        ROW_EXPIRY,
        "tests/support/keyvault.rs (update)",
        clearing_an_expiry_date,
        EXPECT_EXPIRY,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mock_recover_then_read() {
    mock_row(ROW_RECOVER, recover_then_read, EXPECT_RECOVER).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a real kr-test- vault: docs/real-vault-automation.md"]
async fn real_recover_then_read() {
    real_row(
        ROW_RECOVER,
        "tests/support/keyvault.rs (recover)",
        recover_then_read,
        EXPECT_RECOVER,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mock_409_for_a_soft_deleted_name() {
    let kv = support::keyvault::start().await;
    let mocked = conflict_for_a_soft_deleted_name(&Target::mock(&kv)).await;
    // Only the status is checked here. The mock's code and message differ
    // from the real ones (see the real test); that is a known difference.
    assert_eq!(
        mocked.status, EXPECT_CONFLICT_STATUS,
        "the mock (tests/support/keyvault.rs, set) no longer refuses a soft-deleted name, checklist row '{ROW_CONFLICT}'"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a real kr-test- vault: docs/real-vault-automation.md"]
async fn real_409_for_a_soft_deleted_name() {
    let real = conflict_for_a_soft_deleted_name(&Target::real()).await;
    let kv = support::keyvault::start().await;
    let mocked = conflict_for_a_soft_deleted_name(&Target::mock(&kv)).await;
    assert_eq!(
        real.status, EXPECT_CONFLICT_STATUS,
        "the real vault didn't answer 409, checklist row '{ROW_CONFLICT}'"
    );
    assert_eq!(
        real.detail,
        expect_conflict_detail(),
        "the real vault's code or message changed, checklist row '{ROW_CONFLICT}'"
    );
    assert_eq!(
        real, mocked,
        "the mock and the real vault disagree on checklist row '{ROW_CONFLICT}': fix tests/support/keyvault.rs"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mock_hsm_key_on_a_standard_vault() {
    mock_row(ROW_HSM, hsm_key_on_a_standard_vault, expect_hsm()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a real kr-test- vault (Standard tier): docs/real-vault-automation.md"]
async fn real_hsm_key_on_a_standard_vault() {
    real_row(
        ROW_HSM,
        "tests/support/keys.rs (create)",
        hsm_key_on_a_standard_vault,
        expect_hsm(),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mock_self_signed_create() {
    mock_row(ROW_SELF_SIGNED, self_signed_create, expect_self_signed()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a real kr-test- vault: docs/real-vault-automation.md"]
async fn real_self_signed_create() {
    real_row(
        ROW_SELF_SIGNED,
        "tests/support/certs.rs (create, settle)",
        self_signed_create,
        expect_self_signed(),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mock_change_renewal() {
    mock_row(ROW_RENEWAL, change_renewal, expect_renewal()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a real kr-test- vault: docs/real-vault-automation.md"]
async fn real_change_renewal() {
    real_row(
        ROW_RENEWAL,
        "tests/support/certs.rs (update_policy)",
        change_renewal,
        expect_renewal(),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mock_import_onto_a_soft_deleted_name() {
    mock_row(
        ROW_IMPORT_DELETED,
        import_onto_a_soft_deleted_name,
        expect_import_deleted(),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a real kr-test- vault: docs/real-vault-automation.md"]
async fn real_import_onto_a_soft_deleted_name() {
    real_row(
        ROW_IMPORT_DELETED,
        "tests/support/certs.rs (import)",
        import_onto_a_soft_deleted_name,
        expect_import_deleted(),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mock_ber_encoded_pfx() {
    mock_row(ROW_BER, ber_encoded_pfx, EXPECT_BER).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a real kr-test- vault: docs/real-vault-automation.md"]
async fn real_ber_encoded_pfx() {
    real_row(
        ROW_BER,
        "tests/support/certs.rs (import)",
        ber_encoded_pfx,
        EXPECT_BER,
    )
    .await;
}

/// One `mock_` and one ignored `real_` test for a row whose scenario and
/// expected value are plain functions.
macro_rules! row_tests {
    ($mock:ident, $real:ident, $row:expr, $file:expr, $scenario:expr, $expected:expr) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn $mock() {
            mock_row($row, $scenario, $expected).await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[ignore = "needs a real kr-test- vault: docs/real-vault-automation.md"]
        async fn $real() {
            real_row($row, $file, $scenario, $expected).await;
        }
    };
}

row_tests!(
    mock_typed_secret_content_type,
    real_typed_secret_content_type,
    ROW_TYPED,
    "tests/support/keyvault.rs (set)",
    typed_content_type,
    expect_typed()
);
row_tests!(
    mock_typed_secret_value_limit,
    real_typed_secret_value_limit,
    ROW_VALUE_LIMIT,
    "tests/support/keyvault.rs (set)",
    value_limit,
    expect_value_limit()
);
row_tests!(
    mock_description_length,
    real_description_length,
    ROW_DESCRIPTION_LENGTH,
    "tests/support/keyvault.rs (update)",
    description_length,
    expect_description_length()
);
row_tests!(
    mock_description_with_line_breaks,
    real_description_with_line_breaks,
    ROW_DESCRIPTION_LINES,
    "tests/support/keyvault.rs (update)",
    description_with_line_breaks,
    EXPECT_DESCRIPTION_LINES
);
row_tests!(
    mock_tag_rows_round_trip,
    real_tag_rows_round_trip,
    ROW_TAG_ROWS,
    "tests/support/keyvault.rs (set, update)",
    tag_rows_round_trip,
    expect_tag_rows()
);
row_tests!(
    mock_tags_replaced_as_a_whole,
    real_tags_replaced_as_a_whole,
    ROW_BULK_TAGS,
    "tests/support/keyvault.rs, keys.rs, certs.rs (update)",
    tags_replaced_as_a_whole,
    expect_bulk_tags()
);
row_tests!(
    mock_certificate_edit_details,
    real_certificate_edit_details,
    ROW_CERT_EDIT,
    "tests/support/certs.rs (update_version)",
    cert_edit_details,
    expect_cert_edit()
);
row_tests!(
    mock_certificate_tag_and_backing_items,
    real_certificate_tag_and_backing_items,
    ROW_BACKING_TAG,
    "tests/support/certs.rs (update_version)",
    cert_tag_reaches_backing,
    EXPECT_BACKING_TAGS
);
row_tests!(
    mock_key_edit_details,
    real_key_edit_details,
    ROW_KEY_EDIT,
    "tests/support/keys.rs (update_version)",
    key_edit_details,
    expect_key_edit()
);
row_tests!(
    mock_age_list_created,
    real_age_list_created,
    ROW_AGE,
    "tests/support/keyvault.rs, keys.rs, certs.rs (attrs, list)",
    age_list_created,
    expect_age()
);
row_tests!(
    mock_backing_items_marked_managed,
    real_backing_items_marked_managed,
    ROW_MANAGED,
    "tests/support/certs.rs (create, import), keys.rs (add_managed_key)",
    backing_marked_managed,
    expect_managed()
);
row_tests!(
    mock_rotation_tags_on_the_list_call,
    real_rotation_tags_on_the_list_call,
    ROW_ROTATION_TAGS,
    "tests/support/keyvault.rs (list)",
    rotation_tags_on_list,
    EXPECT_ROTATION_TAGS
);

row_tests!(
    mock_name_in_another_case,
    real_name_in_another_case,
    ROW_ANY_CASE,
    "tests/support/keyvault.rs (router)",
    name_in_another_case,
    expect_any_case()
);
row_tests!(
    mock_a_sixteenth_tag,
    real_a_sixteenth_tag,
    ROW_TAG_LIMIT,
    "tests/support/keyvault.rs (tag_problem)",
    a_sixteenth_tag,
    expect_tag_limit()
);
row_tests!(
    mock_managed_writes,
    real_managed_writes,
    ROW_MANAGED_WRITES,
    "tests/support/keyvault.rs (managed_problem), keys.rs",
    managed_writes,
    expect_managed_writes()
);
row_tests!(
    mock_behind_a_deleted_certificate,
    real_behind_a_deleted_certificate,
    ROW_DELETED_BEHIND,
    "tests/support/certs.rs (delete, recover), keyvault.rs (recover)",
    behind_a_deleted_certificate,
    expect_deleted_behind()
);
row_tests!(
    mock_import_over_a_plain_secret,
    real_import_over_a_plain_secret,
    ROW_NAME_CLASH,
    "tests/support/certs.rs (name_conflict)",
    import_over_a_plain_secret,
    expect_name_clash()
);

// ---------------------------------------------------------------------
// Tests of the harness itself (offline)
// ---------------------------------------------------------------------

#[test]
fn the_guard_accepts_only_kr_test_vaults() {
    assert_eq!(
        check_vault_name(Some("kr-test-1")).as_deref(),
        Ok("kr-test-1")
    );
    assert_eq!(
        check_vault_name(Some("  kr-test-abc  ")).as_deref(),
        Ok("kr-test-abc")
    );
    for (input, why) in [
        (None, "not set"),
        (Some(""), "empty"),
        (Some("   "), "blank"),
        (Some("prod-vault"), "not a test vault"),
        (Some("kr-testing"), "prefix needs the dash after test"),
        (Some("my-kr-test-vault"), "prefix must be at the start"),
        (Some("KR-TEST-1"), "prefix is lower case"),
        (Some("kr-test-"), "can't end in a dash"),
        (Some("kr-test--x"), "no double dash"),
        (Some("kr-test-abcdefghijklmnopqrs"), "over 24 characters"),
        (Some("kr-test-a/../b"), "not a vault name"),
    ] {
        assert!(check_vault_name(input).is_err(), "should refuse: {why}");
    }
}

#[test]
fn the_guard_says_what_to_do() {
    let unset = check_vault_name(None).unwrap_err();
    assert!(unset.contains("KEYRING_REAL_VAULT"), "{unset}");
    let wrong = check_vault_name(Some("prod-vault")).unwrap_err();
    assert!(wrong.contains("kr-test-"), "{wrong}");
}

#[test]
fn the_token_text_is_checked_without_being_repeated() {
    assert_eq!(clean_token("abc.def.ghi\n").as_deref(), Ok("abc.def.ghi"));
    assert!(clean_token("").is_err());
    assert!(clean_token(" \n ").is_err());
    let err = clean_token("secret-one secret-two").unwrap_err();
    assert!(!err.contains("secret-"), "{err}");
}

#[test]
fn item_names_are_kr_real_and_eight_hex_digits() {
    for _ in 0..50 {
        let n = unique_name();
        let hex = n.strip_prefix("kr-real-").expect("prefix");
        assert_eq!(hex.len(), 8, "{n}");
        assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()), "{n}");
    }
    assert_ne!(unique_name(), unique_name());
}

#[test]
fn only_purgeable_recovery_levels_are_purged() {
    for level in [
        "Purgeable",
        "Recoverable+Purgeable",
        "CustomizedRecoverable+Purgeable",
    ] {
        assert!(is_purgeable(Some(level)), "{level}");
    }
    for level in [
        "Recoverable",
        "Recoverable+ProtectedSubscription",
        "CustomizedRecoverable",
        "CustomizedRecoverable+ProtectedSubscription",
    ] {
        assert!(!is_purgeable(Some(level)), "{level}");
    }
    assert!(!is_purgeable(None));
}

/// Nothing a test makes is left in the mock afterwards.
fn assert_mock_is_empty(kv: &support::keyvault::MockKeyVault) {
    let state = &kv.state;
    assert!(
        state.secrets.lock().unwrap().is_empty(),
        "live secrets left"
    );
    assert!(
        state.deleted.lock().unwrap().is_empty(),
        "soft-deleted secrets left"
    );
    assert!(state.keys.lock().unwrap().is_empty(), "keys left");
    assert!(state.deleted_keys.lock().unwrap().is_empty());
    assert!(state.certs.lock().unwrap().is_empty(), "certificates left");
    assert!(state.deleted_certs.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clean_up_removes_what_the_rows_made() {
    let kv = support::keyvault::start().await;
    {
        let t = Target::mock(&kv);
        recover_then_read(&t).await;
        conflict_for_a_soft_deleted_name(&t).await;
        self_signed_create(&t).await;
        change_renewal(&t).await;
        import_onto_a_soft_deleted_name(&t).await;
        ber_encoded_pfx(&t).await;
        hsm_key_on_a_standard_vault(&t).await;
        name_in_another_case(&t).await;
        managed_writes(&t).await;
        behind_a_deleted_certificate(&t).await;
        import_over_a_plain_secret(&t).await;
    }
    assert_mock_is_empty(&kv);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clean_up_runs_when_a_test_panics() {
    let kv = support::keyvault::start().await;
    let t = Target::mock(&kv);
    let task = tokio::spawn(async move {
        let name = t.secret_name();
        ok(
            "set secret",
            t.h.secrets().set(&name, &simple_secret()).await,
        );
        panic!("a step failed halfway");
    });
    assert!(task.await.expect_err("the task panics").is_panic());
    assert_mock_is_empty(&kv);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_mock_halves_ask_only_the_mock() {
    // Every request of a mock row reaches the local mock, with the made-up
    // token. If a row ever went to Azure this would see nothing.
    let kv = support::keyvault::start().await;
    {
        let t = Target::mock(&kv);
        clearing_an_expiry_date(&t).await;
    }
    let log = kv.state.log.lock().unwrap();
    assert!(!log.is_empty());
    let bearers = kv.state.bearers.lock().unwrap();
    assert!(
        bearers
            .iter()
            .all(|b| b == "Bearer mock-token-not-a-secret"),
        "the seeded token should be the only one used"
    );
}

// ---------------------------------------------------------------------
// Defender for Key Vault: the alerts query over PascalCase and camelCase
// rows, run by real Resource Graph
// ---------------------------------------------------------------------

/// Alert `properties` as Resource Graph's `securityresources` returns them
/// (PascalCase, as in Microsoft's Defender for Cloud samples) and as the
/// REST API and alert schema write them (camelCase). The query must keep
/// and project both, keep an open alert however old, and drop a closed
/// one past the window and one not about a Key Vault.
const DEFENDER_FIXTURES: [&str; 4] = [
    r#"{"AlertType":"KV_ListGetAnomaly","Severity":"High","Status":"Active","TimeGeneratedUtc":"2026-11-20T03:04:05Z","AlertDisplayName":"Pascal alert","Intent":"CredentialAccess","CompromisedEntity":"kv-pascal","AlertUri":"https://portal.azure.com/#pascal","ResourceIdentifiers":[{"Type":"AzureResource","AzureResourceId":"/subscriptions/s/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv-pascal"}]}"#,
    r#"{"alertType":"KV_SuspiciousIPAccess","severity":"Medium","status":"InProgress","timeGeneratedUtc":"2024-01-01T00:00:00Z","alertDisplayName":"Camel alert, old but open","alertUri":"https://portal.azure.com/#camel","resourceIdentifiers":[{"type":"AzureResource","azureResourceId":"/subscriptions/s/providers/Microsoft.KeyVault/vaults/kv-camel"}]}"#,
    r#"{"AlertType":"KV_Tor","Severity":"Low","Status":"Resolved","TimeGeneratedUtc":"2024-01-01T00:00:00Z","AlertDisplayName":"Old and closed"}"#,
    r#"{"AlertType":"VM_SomethingElse","Severity":"High","Status":"Active","TimeGeneratedUtc":"2026-11-20T00:00:00Z","AlertDisplayName":"Not a vault"}"#,
];

/// `resources | take 1` four times, each with made-up alert `properties`,
/// then exactly the pipeline Keyring runs on real alert rows.
fn defender_fixture_query() -> String {
    let mut q = String::new();
    for (i, props) in DEFENDER_FIXTURES.iter().enumerate() {
        if i > 0 {
            q.push_str(" | union (");
        }
        q.push_str(&format!(
            "resources | take 1 | extend properties = parse_json('{props}')"
        ));
        if i > 0 {
            q.push(')');
        }
    }
    q.push(' ');
    q.push_str(
        &keyring::azure::defender::ALERTS_PIPELINE
            .replace("{ALERT_DAYS}", &keyring::defender::ALERT_DAYS.to_string())
            .replace("{MAX_ALERTS}", &keyring::defender::MAX_ALERTS.to_string()),
    );
    q
}

#[test]
fn defender_fixture_query_runs_keyrings_own_pipeline() {
    let q = defender_fixture_query();
    assert_eq!(q.matches("resources | take 1").count(), 4);
    assert!(q.ends_with("resourceIdentifiers = ids"), "{q}");
    assert!(!q.contains("{ALERT_DAYS}") && !q.contains("{MAX_ALERTS}"));
}

/// Needs `KEYRING_REAL_ARM_TOKEN_FILE`: an ARM token (`az account
/// get-access-token --resource https://management.azure.com`) for anyone
/// who can read at least one resource. Reads nothing of Defender's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs an ARM token: docs/real-vault-automation.md"]
async fn real_defender_query_keeps_and_projects_both_casings() {
    let path = std::env::var("KEYRING_REAL_ARM_TOKEN_FILE").unwrap_or_else(|_| {
        panic!("KEYRING_REAL_ARM_TOKEN_FILE is not set (docs/real-vault-automation.md)")
    });
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("can't read the token file: {}", e.kind()));
    let token = clean_token(&raw).unwrap_or_else(|e| panic!("{e}"));
    let h = Harness::new(config(None), "kr-test-unused", "unused");
    h.session.azure_tokens.seed_token_for_tests(
        Resource::Management,
        AccessToken::new(&token, SystemTime::now() + Duration::from_secs(50 * 60)),
    );
    let alerts = keyring::azure::defender::run_alerts_query(
        &h.state.azure,
        &h.session,
        &h.state.config.management_url,
        &defender_fixture_query(),
    )
    .await
    .expect("Resource Graph answered");
    let titles: Vec<&str> = alerts.iter().map(|a| a.title.as_str()).collect();
    assert_eq!(
        titles,
        ["Pascal alert", "Camel alert, old but open"],
        "open first, newest first, only Key Vault alerts in the window"
    );
    let (p, c) = (&alerts[0], &alerts[1]);
    assert_eq!(p.vault.as_deref(), Some("kv-pascal"));
    assert_eq!(p.severity, keyring::defender::Severity::High);
    assert_eq!(p.status, keyring::defender::AlertStatus::Active);
    assert_eq!(p.alert_type, "KV_ListGetAnomaly");
    assert_eq!(p.intent, "CredentialAccess");
    assert_eq!(
        p.portal_url.as_deref(),
        Some("https://portal.azure.com/#pascal")
    );
    assert!(
        p.time
            .iso
            .as_deref()
            .is_some_and(|t| t.starts_with("2026-11-20T03:04:05"))
    );
    assert_eq!(c.vault.as_deref(), Some("kv-camel"));
    assert_eq!(c.severity, keyring::defender::Severity::Medium);
    assert_eq!(c.status, keyring::defender::AlertStatus::InProgress);
}
