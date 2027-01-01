//! Server-side sessions held in memory. The browser only gets a random ID.
//!
//! Nothing here is written to disk. Restarting Keyring signs everyone out.
//! Running more than one copy needs sticky sessions.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant, SystemTime};

use crate::auth::crypto::{constant_time_eq, random_token};
use crate::auth::step_up::SignInFacts;
use crate::azure::token::TokenCache;
use crate::lock;
use crate::secret::Secret;

/// Idle limit for existing installations without an explicit setting.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60 * 60);
/// How long after a sign-in a service that isn't content with it is taken
/// never to be: another sign-in would only lead back to it.
const LOOP_WINDOW: Duration = Duration::from_secs(10 * 60);
/// Sign out after this long regardless of activity.
pub const ABSOLUTE_TIMEOUT: Duration = Duration::from_secs(12 * 60 * 60);

/// How long an uploaded file waits for confirmation.
pub const PENDING_UPLOAD_TTL: Duration = Duration::from_secs(10 * 60);

/// How often expired sessions and stale uploads are dropped.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// How long a vault's list of names and properties is reused by search and
/// the expiry dashboard before Key Vault is asked again, and how long the
/// list of vaults is before Resource Graph is.
pub const LIST_TTL: Duration = Duration::from_secs(60);

/// Most one-use forms a session remembers having acted on.
const MAX_SPENT_FORMS: usize = 100;

/// Most sessions one person (by object ID, else `sub`) has at once. A new
/// sign-in past this ends their session idle the longest, so a script that
/// signs in over and over can't fill memory, and an old session left on
/// another machine doesn't live for ever alongside new ones.
pub const MAX_SESSIONS_PER_USER: usize = 20;
/// Most sessions in all. Past this, once expired ones are gone, the
/// session idle the longest is ended.
pub const MAX_SESSIONS: usize = 10_000;
/// Most concurrent in-flight requests allowed for one signed-in person across
/// all of their sessions, so one user cannot starve other users or `/healthz`.
pub const MAX_IN_FLIGHT_PER_USER: usize = 16;
/// Sliding window for consecutive live Vault health refreshes (`?fresh=1`)
/// per user and scope (all vaults or one named vault) across all of their
/// sessions, so rapid or concurrent Refresh clicks cannot flood Key Vault.
pub const FRESH_HEALTH_WINDOW: Duration = Duration::from_secs(10);
/// Most live Vault health refreshes (`?fresh=1`) allowed per user for the same
/// scope within [`FRESH_HEALTH_WINDOW`], with at most one live refresh in
/// flight per user at a time across all scopes and sessions.
pub const MAX_FRESH_HEALTH_PER_WINDOW: usize = 2;
/// Most distinct single-vault scopes tracked per user inside
/// [`FRESH_HEALTH_WINDOW`] (bounded memory).
const MAX_FRESH_HEALTH_SCOPES: usize = 128;

/// How long the signed-in person's own permissions at a scope are reused
/// to grey out buttons before ARM is asked again. See
/// [`crate::routes::hints`].
pub const PERMISSIONS_TTL: Duration = Duration::from_secs(5 * 60);
/// Most scopes whose permissions one session keeps. Each item's page has its
/// own, whether or not there is an item.
const MAX_SCOPES: usize = 500;

/// The person's permissions at one scope, as last read. `None` means
/// "don't hint": an access policy vault, where they don't cover data
/// access. Memory only, dropped with the session.
struct CachedPermissions {
    read_at: Instant,
    perms: Option<Arc<crate::azure::authz::Permissions>>,
}

/// One vault's secrets, certificates and keys as last read: names and
/// properties only, never values. Memory only, dropped with the session.
struct CachedList {
    read_at: Instant,
    items: Arc<Vec<crate::expiry::Item>>,
}

/// A certificate file waiting to be imported. Never written anywhere.
pub struct PendingUpload {
    pub id: String,
    pub vault: String,
    pub name: String,
    /// `application/x-pkcs12` or `application/x-pem-file`.
    pub content_type: &'static str,
    /// Base64 PFX or PEM text.
    pub value: Secret,
    pub password: Option<Secret>,
    pub tags: std::collections::BTreeMap<String, String>,
    pub enabled: bool,
    pub exportable: bool,
    /// A stamp of the certificate's current version and its metadata when the
    /// check page was drawn. `Some(None)`: there was none. `None`: Keyring
    /// couldn't look.
    pub seen: Option<Option<String>>,
    /// Expiry dashboard URL to return to after uploading, when opened from there.
    pub from: Option<String>,
    pub created: Instant,
}

impl std::fmt::Debug for PendingUpload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingUpload")
            .field("vault", &self.vault)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// A file of secrets waiting to be imported. Values are [`Secret`]s, so
/// they are zeroised when this is dropped. Never written anywhere.
pub struct PendingImport {
    pub id: String,
    pub vault: String,
    pub rows: Vec<PendingSecret>,
    /// Rows the preview showed that won't be written, with why.
    pub skipped: Vec<SkippedSecret>,
    pub created: Instant,
}

/// A short name for a claims challenge, to know it again by. The challenge
/// itself can be 4 KB, too much to carry round in a cookie.
pub fn challenge_tag(claims: &str) -> String {
    super::crypto::short_tag(claims)
}

/// A row of an import that won't be written. Never holds the value.
#[derive(Debug, Clone)]
pub struct SkippedSecret {
    /// First physical line of this record in the source file.
    pub line: usize,
    pub original: String,
    pub name: String,
    pub reason: String,
    /// A Keyring-side rule refused it (`KEYRING_PASSWORD_POLICY`,
    /// `KEYRING_REQUIRE_OWNER`), so the import writes a refusal event for
    /// it with this reason code.
    pub refusal: Option<crate::audit::Refusal>,
}

/// Where the file of a preview waits for the person to confirm it. Previews
/// are numbered as they start, and take as long as Key Vault does: one that
/// ends after a later one did, or after the person chose Start again, must not
/// bring its secrets back.
struct Slot<T> {
    /// The number of the last preview to start.
    started: u64,
    /// No file is kept from a preview with this number or a lower one.
    past: u64,
    waiting: Option<T>,
}

impl<T> Default for Slot<T> {
    fn default() -> Self {
        Self {
            started: 0,
            past: 0,
            waiting: None,
        }
    }
}

impl<T> Slot<T> {
    fn start(&mut self) -> u64 {
        self.started += 1;
        self.started
    }

    /// Keep the file of preview `number`, in place of any waiting. False when
    /// it comes too late, and the file is dropped.
    fn keep(&mut self, number: u64, file: T) -> bool {
        let in_time = number > self.past;
        if in_time {
            self.past = number;
            self.waiting = Some(file);
        }
        in_time
    }

    /// Drop the file, and that of every preview still running. False when
    /// none was waiting: it may have been sent already.
    fn forget(&mut self) -> bool {
        self.past = self.started;
        self.waiting.take().is_some()
    }
}

/// One secret in a [`PendingImport`].
pub struct PendingSecret {
    /// First physical line of this record in the source file.
    pub line: usize,
    /// The name as written in the file.
    pub original: String,
    /// The Key Vault name it becomes.
    pub name: String,
    pub value: Secret,
    pub content_type: Option<String>,
    pub expires: Option<i64>,
    pub tags: std::collections::BTreeMap<String, String>,
    /// Fingerprint of the reviewed current versions. None means the name was absent.
    pub expected: Option<[u8; 32]>,
}

impl std::fmt::Debug for PendingImport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingImport")
            .field("vault", &self.vault)
            .field("rows", &self.rows.len())
            .finish_non_exhaustive()
    }
}

/// Who is signed in, for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub name: String,
    pub username: Option<String>,
    /// Who this is in the logs. See [`UserId`].
    pub subject: UserId,
}

/// The identity written on every log line about a person's action.
///
/// Entra's `sub` claim is pairwise: unique to this app registration and
/// found nowhere else. Admins match people by object ID (`oid`) and tenant
/// ID (`tid`), which Entra's sign-in logs and Key Vault's audit logs both
/// use, so those are shown when the ID token has them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserId {
    pub sub: String,
    pub oid: Option<String>,
    pub tid: Option<String>,
}

impl UserId {
    /// An identity with only the pairwise subject.
    pub fn from_sub(sub: impl Into<String>) -> Self {
        Self {
            sub: sub.into(),
            oid: None,
            tid: None,
        }
    }
}

impl From<&str> for UserId {
    fn from(sub: &str) -> Self {
        Self::from_sub(sub)
    }
}

impl From<String> for UserId {
    fn from(sub: String) -> Self {
        Self::from_sub(sub)
    }
}

/// `oid:<object ID>,tid:<tenant ID>`, or `sub:<subject>` without them.
impl std::fmt::Display for UserId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (&self.oid, &self.tid) {
            (Some(oid), Some(tid)) => write!(f, "oid:{oid},tid:{tid}"),
            (Some(oid), None) => write!(f, "oid:{oid}"),
            _ => write!(f, "sub:{}", self.sub),
        }
    }
}

/// Tokens from sign-in. The access token is for Keyring's own API and is what
/// gets exchanged on behalf of the user for Azure tokens.
#[derive(Debug, Clone)]
pub struct UserTokens {
    pub access_token: Secret,
    pub expires_at: SystemTime,
    pub refresh_token: Option<Secret>,
}

/// What the next sign-in asks Entra for after a refusal (#294).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignInRecovery {
    /// Entra's claims challenge from the refusal, a checked JSON object.
    pub claims: Option<String>,
    /// The refusal said the sign-in needs MFA
    /// ([`crate::auth::entra::MFA_CODES`]).
    pub mfa: bool,
}

/// A claims challenge Keyring will keep: a JSON object up to 4 KB.
fn valid_claims(claims: &str) -> bool {
    claims.len() <= 4096
        && serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(claims).is_ok()
}

/// One short-lived inventory per session. Writes detach in-flight readers
/// from the cache before they can publish stale checkpoints.
struct BrowseCache {
    vault: String,
    since: Instant,
    state: Arc<crate::azure::secrets::Browse>,
}

struct SelectedVault {
    name: String,
    id: Option<String>,
}

#[derive(Default)]
struct ListCache {
    generation: u64,
    map: HashMap<String, CachedList>,
}

struct CachedVaults {
    read_at: Instant,
    vaults: Arc<Vec<crate::azure::vaults::Vault>>,
}

/// The generation a list of vaults was asked under, and the list.
type ToldVaults = (u64, Arc<Vec<crate::azure::vaults::Vault>>);

#[derive(Default)]
struct PermissionsCache {
    generation: u64,
    map: HashMap<String, CachedPermissions>,
}

#[derive(Default)]
struct FreshHealthState {
    in_flight: bool,
    /// Recent refresh timestamps keyed by scope (`""` for all vaults, or
    /// lower-case vault name for a single-vault view).
    recent: HashMap<String, VecDeque<Instant>>,
}

impl FreshHealthState {
    fn evict_expired(&mut self, now: Instant) {
        self.recent.retain(|_, q| {
            while q
                .front()
                .is_some_and(|&t| now.saturating_duration_since(t) >= FRESH_HEALTH_WINDOW)
            {
                q.pop_front();
            }
            !q.is_empty()
        });
    }
}

/// Releases the per-user live Vault health refresh slot when dropped.
pub(crate) struct FreshHealthGuard {
    state: Arc<Mutex<FreshHealthState>>,
}

impl Drop for FreshHealthGuard {
    fn drop(&mut self) {
        lock(&self.state).in_flight = false;
    }
}

#[derive(Clone, Copy)]
struct Limits {
    idle: Duration,
    maximum: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            idle: IDLE_TIMEOUT,
            maximum: ABSOLUTE_TIMEOUT,
        }
    }
}

/// One signed-in session.
pub struct Session {
    limits: Limits,
    browse: Mutex<Option<BrowseCache>>,
    pub user: User,
    /// A keyed hash of the session ID, written on Keyring's audit events so
    /// one session's events join up without the log holding the cookie
    /// value. See [`SessionStore::new`].
    pub audit_ref: String,
    /// Opaque tag shared only across uninterrupted renewals by this person
    /// in this browser. Never authorises a request or identifies an account.
    pub(crate) continuity: String,
    /// Per-session key for form tokens. Never sent to the browser; forms
    /// carry a token derived from it and the chosen vault.
    #[cfg(test)]
    csrf: Secret,
    /// Pre-derived HMAC-SHA256 key schedule for form tokens.
    csrf_key: ring::hmac::Key,
    /// Tokens for Azure APIs, exchanged on behalf of this user.
    pub azure_tokens: TokenCache,
    /// Vault picked in the header (with its optional ARM ID). Lives only as long as the session.
    selected_vault: Mutex<Option<SelectedVault>>,
    /// What the next sign-in must ask Entra for, from the latest refused
    /// token request (or a PIM refusal). One record, replaced whole, so a
    /// challenge from one refusal is never sent for another, and
    /// `/auth/start` reads both parts at once. See [`SignInRecovery`].
    recovery: Mutex<Option<SignInRecovery>>,
    /// When a new sign-in was last what a refusal wanted.
    sign_in_wanted: Mutex<Option<Instant>>,
    /// The services, one bit each, that no on-behalf-of exchange has worked for
    /// since this session's sign-in asked Entra for MFA. All of them are set by
    /// the sign-in callback, from the sealed login cookie and never from the
    /// request, and each is cleared by its own first exchange that works. While
    /// a service's is set, its MFA refusal shows a page instead of looping.
    mfa_asked: AtomicU8,
    /// The same, for as long as the session lasts: what a service such as
    /// Azure Resource Manager wants is known only once it is asked, after the
    /// exchange for its token has worked.
    signed_in_for_mfa: AtomicBool,
    /// The tag ([`challenge_tag`]) of the service's own challenge that this
    /// session's sign-in passed on to Entra, if any.
    challenge_asked: Mutex<Option<String>>,
    /// `acrs` and `auth_time` from the verified ID token, for step-up. See
    /// [`crate::auth::step_up`].
    sign_in: Mutex<SignInFacts>,
    /// A certificate file between "preview" and "import". Memory only.
    pending_upload: Mutex<Slot<PendingUpload>>,
    /// A secrets import between "preview" and "import". Memory only.
    pending_import: Mutex<Slot<PendingImport>>,
    /// One-use forms acted on already, the latest last.
    /// See [`Self::take_form`].
    spent_forms: Mutex<VecDeque<String>>,
    /// Each vault's list, read in full, for [`LIST_TTL`], with a generation
    /// counter so a read started before a change can't put its stale answer
    /// back. See [`CachedList`].
    lists: Mutex<ListCache>,
    /// The person's own permissions by ARM scope (lower case), for
    /// [`PERMISSIONS_TTL`], with a generation counter so a read started before
    /// a drop can't put its stale answer back.
    permissions: Mutex<PermissionsCache>,
    /// The vaults the person can see, as last listed, for [`LIST_TTL`].
    /// Dropped with the permissions, and under the same generation: a role
    /// may show more vaults, or fewer.
    vaults: Mutex<Option<CachedVaults>>,
    /// Held while the vaults are listed, for others who want the same list
    /// to wait for it. Inside is what they waited for, with the generation it
    /// was asked under. See [`crate::azure::vaults::recent_vaults`].
    pub(crate) listing_vaults: tokio::sync::Mutex<Option<ToldVaults>>,
    tokens: Mutex<UserTokens>,
    created: Instant,
    /// Nanoseconds since [`created`](Self::created) when last touched.
    last_seen_ns: AtomicU64,
    /// The same two by the clock on the wall, in Unix seconds. An [`Instant`]
    /// stands still while the machine sleeps, as a laptop does overnight.
    wall_created: u64,
    wall_seen: AtomicU64,
}

fn wall_now() -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    #[cfg(test)]
    let now = now + tests::SLEPT.get();
    now
}

impl Session {
    pub fn tokens(&self) -> UserTokens {
        lock(&self.tokens).clone()
    }

    pub fn set_tokens(&self, tokens: UserTokens) {
        *lock(&self.tokens) = tokens;
    }

    pub fn selected_vault(&self) -> Option<String> {
        lock(&self.selected_vault).as_ref().map(|v| v.name.clone())
    }

    /// Replace the sign-in recovery record with what one refusal said:
    /// Entra's claims challenge, if any, and whether it wants MFA. A
    /// challenge that isn't a JSON object up to 4 KB counts as none. With
    /// neither, the record is cleared.
    pub fn set_recovery(&self, claims: Option<&str>, mfa: bool) {
        let claims = claims.filter(|c| valid_claims(c)).map(str::to_owned);
        *lock(&self.recovery) = (claims.is_some() || mfa).then_some(SignInRecovery { claims, mfa });
    }

    /// The sign-in recovery record, read as one value.
    pub fn recovery(&self) -> Option<SignInRecovery> {
        lock(&self.recovery).clone()
    }

    /// Remember a claims challenge with no MFA ask (PIM's). One that isn't
    /// a JSON object up to 4 KB is ignored, and the record kept as it was.
    pub fn set_claims_challenge(&self, claims: &str) {
        if valid_claims(claims) {
            self.set_recovery(Some(claims), false);
        }
    }

    /// Entra or a service refused, and a new sign-in is what it wants. That
    /// one must follow this session, not a sign-out: what to ask for is in
    /// [`Self::recovery`].
    pub fn want_sign_in(&self) {
        *lock(&self.sign_in_wanted) = Some(Instant::now());
    }

    /// PIM or Azure wants multifactor authentication in the sign-in. Has the
    /// next one ask for it, unless this one did: then another would only lead
    /// back here, and this is false.
    pub fn want_mfa(&self) -> bool {
        if self.signed_in_for_mfa() && self.is_straight_from_sign_in() {
            return false;
        }
        self.set_recovery(None, true);
        self.want_sign_in();
        true
    }

    /// True if one was wanted at `since` or after it.
    pub fn sign_in_wanted_since(&self, since: Instant) -> bool {
        lock(&self.sign_in_wanted).is_some_and(|at| at >= since)
    }

    pub fn claims_challenge(&self) -> Option<String> {
        self.recovery().and_then(|r| r.claims)
    }

    /// Note that this session's sign-in asked Entra for MFA. Called by the
    /// sign-in callback only.
    pub fn set_mfa_asked(&self) {
        self.mfa_asked
            .store(u8::MAX, std::sync::atomic::Ordering::Relaxed);
        self.signed_in_for_mfa
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// True if this session's sign-in asked Entra for MFA.
    pub fn signed_in_for_mfa(&self) -> bool {
        self.signed_in_for_mfa
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The challenge that the sign-in asked Entra to meet, from the sealed
    /// sign-in cookie. Called by the sign-in callback only.
    pub fn set_challenge_asked(&self, tag: Option<String>) {
        *lock(&self.challenge_asked) = tag;
    }

    /// This session's sign-in asked Entra to meet these very `claims`, a
    /// moment ago. One before it may have, but its tokens are gone.
    pub fn was_challenged_with(&self, claims: &str) -> bool {
        self.is_straight_from_sign_in()
            && lock(&self.challenge_asked).as_ref() == Some(&challenge_tag(claims))
    }

    /// Made so lately that a service that isn't content with this sign-in
    /// won't be with another. Later on its token is a newer one, made without
    /// a challenge, or what was asked for has run out, and a sign-in helps.
    fn is_straight_from_sign_in(&self) -> bool {
        self.created.elapsed() < LOOP_WINDOW
    }

    /// An exchange for this service worked: the MFA sign-in did its job there,
    /// so a later MFA refusal by it is a new one and gets "Sign in again" with
    /// the MFA ask.
    pub fn clear_mfa_asked(&self, service: usize) {
        self.mfa_asked
            .fetch_and(!(1 << service), std::sync::atomic::Ordering::Relaxed);
    }

    /// True if this session's sign-in asked Entra for MFA and no exchange for
    /// `service` has worked since. `None` for the person's own token: true
    /// until an exchange for any service has worked. After that the sign-in did
    /// its job, and what Entra asks for now is new.
    pub fn mfa_asked(&self, service: Option<usize>) -> bool {
        if !self.is_straight_from_sign_in() {
            return false;
        }
        let left = self.mfa_asked.load(std::sync::atomic::Ordering::Relaxed);
        match service {
            Some(s) => left & (1 << s) != 0,
            None => left == u8::MAX,
        }
    }

    /// How the person signed in, from the verified ID token.
    pub fn sign_in_facts(&self) -> SignInFacts {
        lock(&self.sign_in).clone()
    }

    /// Keep `acrs` and `auth_time` from the ID token. Set once, by the
    /// sign-in callback, and by tests.
    pub fn set_sign_in_facts(&self, facts: SignInFacts) {
        *lock(&self.sign_in) = facts;
    }

    /// The number of an upload's preview. Take it before anything else and
    /// hand it to [`Self::set_pending_upload`].
    pub fn start_upload(&self) -> u64 {
        lock(&self.pending_upload).start()
    }

    /// Keep an uploaded certificate until the person confirms it. False when
    /// it comes too late: see [`Slot`].
    pub fn set_pending_upload(&self, number: u64, upload: PendingUpload) -> bool {
        lock(&self.pending_upload).keep(number, upload)
    }

    /// Drop any upload waiting in this session, and any preview still running.
    /// False when none was waiting: it may have been sent already.
    pub fn forget_pending_upload(&self) -> bool {
        lock(&self.pending_upload).forget()
    }

    fn matching_upload<'a>(
        slot: &'a mut Option<PendingUpload>,
        vault: &str,
        id: &str,
    ) -> Option<&'a PendingUpload> {
        slot.take_if(|u| u.created.elapsed() >= PENDING_UPLOAD_TTL);
        slot.as_ref().filter(|u| {
            u.vault == vault
                && crate::auth::crypto::constant_time_eq(u.id.as_bytes(), id.as_bytes())
        })
    }

    /// Peek only at the name so a busy write claim leaves the file available.
    pub fn pending_upload_name(&self, vault: &str, id: &str) -> Option<String> {
        Self::matching_upload(&mut lock(&self.pending_upload).waiting, vault, id)
            .map(|u| u.name.clone())
    }

    pub fn take_pending_upload(&self, vault: &str, id: &str) -> Option<PendingUpload> {
        let mut slot = lock(&self.pending_upload);
        Self::matching_upload(&mut slot.waiting, vault, id)?;
        slot.waiting.take()
    }

    /// The number of an import's preview, as [`Self::start_upload`].
    pub fn start_import(&self) -> u64 {
        lock(&self.pending_import).start()
    }

    /// Keep a previewed import until the person confirms it, in place of any
    /// already waiting. False when it comes too late: see [`Slot`].
    pub fn set_pending_import(&self, number: u64, import: PendingImport) -> bool {
        lock(&self.pending_import).keep(number, import)
    }

    /// Take the pending import if it's for this vault and ID and not too old.
    /// A matching one is removed, so a file is only ever imported once. A
    /// different vault or ID leaves a waiting import untouched. An expired one
    /// is removed whatever the vault or ID.
    pub fn take_pending_import(&self, vault: &str, id: &str) -> Option<PendingImport> {
        let mut slot = lock(&self.pending_import);
        let import = slot.waiting.as_ref()?;
        if import.created.elapsed() >= PENDING_UPLOAD_TTL {
            slot.waiting = None;
            return None;
        }
        if import.vault != vault
            || !crate::auth::crypto::constant_time_eq(import.id.as_bytes(), id.as_bytes())
        {
            return None;
        }
        slot.waiting.take()
    }

    /// Drop any import waiting in this session, as
    /// [`Self::forget_pending_upload`].
    pub fn forget_pending_import(&self) -> bool {
        lock(&self.pending_import).forget()
    }

    /// Remember the chosen vault. The caller checks the name is valid.
    pub fn select_vault(&self, name: String) {
        *lock(&self.selected_vault) = Some(SelectedVault { name, id: None });
    }

    /// Remember the chosen vault and its ARM ID together under one lock.
    /// The caller checks the name is valid.
    pub fn select_vault_with_id(&self, name: String, id: String) {
        *lock(&self.selected_vault) = Some(SelectedVault { name, id: Some(id) });
    }

    /// Note that a request used `name`, the vault in its address. The
    /// vault last used changes only if it is a different one, so the ARM ID
    /// kept for it isn't dropped by a request for the same vault. The
    /// caller checks the name is valid.
    pub fn note_vault_used(&self, name: &str) {
        let mut selected = lock(&self.selected_vault);
        if selected.as_ref().map(|v| v.name.as_str()) != Some(name) {
            *selected = Some(SelectedVault {
                name: name.to_owned(),
                id: None,
            });
        }
    }

    /// The ARM ID kept for `vault`, if the vault last used is `vault`.
    /// Another tab may have moved on to a different vault since.
    pub fn vault_id_for(&self, vault: &str) -> Option<String> {
        lock(&self.selected_vault)
            .as_ref()
            .filter(|v| v.name == vault)
            .and_then(|v| v.id.clone())
    }

    /// Keep `id` as the ARM ID of `vault`, but only while `vault` is the
    /// one last used, so it can't be filed under another vault's name.
    pub fn set_vault_id_for(&self, vault: &str, id: String) {
        if let Some(v) = lock(&self.selected_vault)
            .as_mut()
            .filter(|v| v.name == vault)
        {
            v.id = Some(id);
        }
    }

    /// Take the one-use `id` of a form, just before doing what it asks.
    /// False when it was taken before: a browser sends a form again when
    /// somebody reloads the page that answered it, or goes back to it.
    pub(crate) fn take_form(&self, id: &str) -> bool {
        let mut spent = lock(&self.spent_forms);
        if spent.iter().any(|s| s == id) {
            return false;
        }
        if spent.len() >= MAX_SPENT_FORMS {
            spent.pop_front();
        }
        spent.push_back(id.to_owned());
        true
    }

    /// Give a form's one-use `id` back: nothing it asked for was done, so it
    /// may be sent again.
    pub(crate) fn release_form(&self, id: &str) {
        lock(&self.spent_forms).retain(|s| s != id);
    }

    pub(crate) fn form_is_spent(&self, id: &str) -> bool {
        lock(&self.spent_forms).iter().any(|s| s == id)
    }

    /// The list read from `vault` within the last [`LIST_TTL`], if any.
    pub(crate) fn cached_list(&self, vault: &str) -> Option<Arc<Vec<crate::expiry::Item>>> {
        self.cached_list_at(vault, Instant::now())
    }

    /// Like [`Self::cached_list`], also returning how long ago it was read.
    pub(crate) fn cached_list_with_age(
        &self,
        vault: &str,
    ) -> Option<(Arc<Vec<crate::expiry::Item>>, Duration)> {
        let now = Instant::now();
        let key = vault.to_ascii_lowercase();
        lock(&self.lists).map.get(&key).and_then(|c| {
            let age = now.saturating_duration_since(c.read_at);
            (age < LIST_TTL).then(|| (c.items.clone(), age))
        })
    }

    pub(crate) fn cached_list_at(
        &self,
        vault: &str,
        now: Instant,
    ) -> Option<Arc<Vec<crate::expiry::Item>>> {
        let key = vault.to_ascii_lowercase();
        lock(&self.lists)
            .map
            .get(&key)
            .filter(|c| now.saturating_duration_since(c.read_at) < LIST_TTL)
            .map(|c| c.items.clone())
    }

    /// Take this before reading a vault's list, and hand it to
    /// [`Self::keep_list_arc`] with the answer.
    pub(crate) fn list_generation(&self) -> u64 {
        lock(&self.lists).generation
    }

    /// Keep a pre-wrapped `Arc<Vec<Item>>` without cloning its items, unless
    /// a list was forgotten since `generation` was taken: that read may have
    /// begun before the change.
    pub(crate) fn keep_list_arc(
        &self,
        vault: &str,
        items: Arc<Vec<crate::expiry::Item>>,
        now: Instant,
        generation: u64,
    ) {
        let mut cache = lock(&self.lists);
        if generation != cache.generation {
            return;
        }
        cache.map.insert(
            vault.to_ascii_lowercase(),
            CachedList {
                read_at: now,
                items,
            },
        );
    }

    #[cfg(test)]
    pub(crate) fn keep_list_at(&self, vault: &str, items: Vec<crate::expiry::Item>, now: Instant) {
        self.keep_list_arc(vault, Arc::new(items), now, self.list_generation());
    }

    pub(crate) fn secret_browse(&self, vault: &str) -> Arc<crate::azure::secrets::Browse> {
        let mut cache = lock(&self.browse);
        if let Some(c) = cache.as_mut()
            && c.vault.eq_ignore_ascii_case(vault)
        {
            c.since = Instant::now();
            return c.state.clone();
        }
        let state = Arc::new(crate::azure::secrets::Browse::default());
        *cache = Some(BrowseCache {
            vault: vault.to_owned(),
            since: Instant::now(),
            state: state.clone(),
        });
        state
    }

    /// Forget the list kept for `vault`, because something in it is about
    /// to change.
    pub fn forget_list(&self, vault: &str) {
        let mut cache = lock(&self.lists);
        cache.generation = cache.generation.wrapping_add(1);
        cache.map.remove(&vault.to_ascii_lowercase());
        drop(cache);
        lock(&self.browse).take_if(|c| c.vault.eq_ignore_ascii_case(vault));
    }

    /// The permissions read at `scope` within the last
    /// [`PERMISSIONS_TTL`]. The outer `None` is "not read"; the inner one is
    /// "read, and nothing to hint".
    pub(crate) fn cached_permissions_at(
        &self,
        scope: &str,
        now: Instant,
    ) -> Option<Option<Arc<crate::azure::authz::Permissions>>> {
        lock(&self.permissions)
            .map
            .get(&scope.to_ascii_lowercase())
            .filter(|c| now.saturating_duration_since(c.read_at) < PERMISSIONS_TTL)
            .map(|c| c.perms.clone())
    }

    /// Drop every permission read, and the list of vaults, after a role was
    /// turned on or off.
    pub(crate) fn forget_permissions(&self) {
        let mut cache = lock(&self.permissions);
        cache.generation = cache.generation.wrapping_add(1);
        cache.map.clear();
        *lock(&self.vaults) = None;
    }

    /// The vaults the person can see, if they were listed within the last
    /// [`LIST_TTL`].
    pub(crate) fn cached_vaults_at(
        &self,
        now: Instant,
    ) -> Option<Arc<Vec<crate::azure::vaults::Vault>>> {
        lock(&self.vaults)
            .as_ref()
            .filter(|c| now.saturating_duration_since(c.read_at) < LIST_TTL)
            .map(|c| c.vaults.clone())
    }

    /// Keep the list of vaults, unless the permissions were dropped since
    /// `generation` was taken. See [`Self::keep_permissions_at`].
    pub(crate) fn keep_vaults_at(
        &self,
        vaults: Arc<Vec<crate::azure::vaults::Vault>>,
        now: Instant,
        generation: u64,
    ) {
        // Held until the list is in place, so it can't be dropped between.
        let cache = lock(&self.permissions);
        if generation == cache.generation {
            *lock(&self.vaults) = Some(CachedVaults {
                read_at: now,
                vaults,
            });
        }
    }

    /// Take this before reading permissions from Azure, and hand it to
    /// [`Self::keep_permissions_at`] with the answer.
    pub(crate) fn permissions_generation(&self) -> u64 {
        lock(&self.permissions).generation
    }

    /// Keep what was read at `scope`, unless the permissions were dropped
    /// since `generation` was taken: that read began before a role was
    /// turned on or off, so its answer may be out of date.
    pub(crate) fn keep_permissions_at(
        &self,
        scope: &str,
        perms: Option<Arc<crate::azure::authz::Permissions>>,
        now: Instant,
        generation: u64,
    ) {
        let mut cache = lock(&self.permissions);
        if generation != cache.generation {
            return;
        }
        if cache.map.len() >= MAX_SCOPES {
            cache.map.clear();
        }
        cache.map.insert(
            scope.to_ascii_lowercase(),
            CachedPermissions {
                read_at: now,
                perms,
            },
        );
    }

    /// Drop permissions older than [`PERMISSIONS_TTL`].
    fn drop_stale_permissions(&self, now: Instant) {
        lock(&self.permissions)
            .map
            .retain(|_, c| now.saturating_duration_since(c.read_at) < PERMISSIONS_TTL);
    }

    /// Drop lists older than [`LIST_TTL`].
    fn drop_stale_lists(&self, now: Instant) {
        let mut browse = lock(&self.browse);
        if let Some(cache) = browse.as_ref() {
            cache.state.expire_inventory(now);
        }
        browse.take_if(|c| now.saturating_duration_since(c.since) >= IDLE_TIMEOUT);
        lock(&self.lists)
            .map
            .retain(|_, c| now.saturating_duration_since(c.read_at) < LIST_TTL);
        lock(&self.vaults).take_if(|c| now.saturating_duration_since(c.read_at) >= LIST_TTL);
        // Whoever waited for it has it by now.
        if let Ok(mut told) = self.listing_vaults.try_lock() {
            *told = None;
        }
    }

    fn last_seen(&self) -> Instant {
        self.created + Duration::from_nanos(self.last_seen_ns.load(Ordering::Relaxed))
    }

    fn touch(&self, now: Instant) {
        let ns = now
            .saturating_duration_since(self.created)
            .as_nanos()
            .min(u64::MAX as u128) as u64;
        self.last_seen_ns.fetch_max(ns, Ordering::Relaxed);
        self.wall_seen.fetch_max(wall_now(), Ordering::Relaxed);
    }

    pub(crate) fn record_activity(&self) {
        self.touch(Instant::now());
    }

    /// Idle limit, time left and absolute time left. As on the server,
    /// use the first deadline reached by either clock, including sleep.
    pub(crate) fn browser_times(&self) -> (u64, u64, u64) {
        let now = Instant::now();
        let wall = wall_now();
        let left = |limit: Duration, start, wall_start| {
            limit.as_secs().saturating_sub(
                now.saturating_duration_since(start)
                    .as_secs()
                    .max(wall.saturating_sub(wall_start)),
            )
        };
        let maximum = left(self.limits.maximum, self.created, self.wall_created);
        let idle = left(
            self.limits.idle,
            self.last_seen(),
            self.wall_seen.load(Ordering::Relaxed),
        );
        (self.limits.idle.as_secs(), idle.min(maximum), maximum)
    }

    fn earliest_expiry(&self) -> Instant {
        (self.created + self.limits.maximum).min(self.last_seen() + self.limits.idle)
    }

    fn expired_at(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.created) >= self.limits.maximum
            || now.saturating_duration_since(self.last_seen()) >= self.limits.idle
            || self.is_over_by_the_wall(wall_now())
    }

    /// Whichever clock passes a limit first ends the session.
    fn is_over_by_the_wall(&self, now: u64) -> bool {
        let seen = self.wall_seen.load(Ordering::Relaxed);
        now.saturating_sub(self.wall_created) >= self.limits.maximum.as_secs()
            || now.saturating_sub(seen) >= self.limits.idle.as_secs()
    }

    /// Drop a pending upload or import nobody confirmed in time.
    fn drop_stale_upload(&self, now: Instant) {
        let stale = |at: Instant| now.saturating_duration_since(at) >= PENDING_UPLOAD_TTL;
        lock(&self.pending_upload)
            .waiting
            .take_if(|u| stale(u.created));
        lock(&self.pending_import)
            .waiting
            .take_if(|i| stale(i.created));
    }

    /// The form token for `vault`, or for no vault. It is
    /// `<vault>.<HMAC-SHA256 of the vault, keyed with this session's secret>`,
    /// so a form says which vault it was rendered for and can't be forged.
    pub fn csrf_for(&self, vault: Option<&str>) -> String {
        let vault = vault.unwrap_or_default();
        format!("{vault}.{}", self.csrf_mac(vault))
    }

    /// The form token for the vault chosen now. Every form renders this.
    pub fn csrf_token(&self) -> String {
        self.csrf_for(self.selected_vault().as_deref())
    }

    fn csrf_mac(&self, vault: &str) -> String {
        use base64::Engine;
        let mut ctx = ring::hmac::Context::with_key(&self.csrf_key);
        ctx.update(b"keyring form v1\0");
        ctx.update(vault.as_bytes());
        let tag = ctx.sign();
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(tag.as_ref())
    }

    /// The vault a genuine form token was rendered for (empty for none).
    /// `None` if the token isn't one of this session's.
    fn csrf_vault<'a>(&self, presented: &'a str) -> Option<&'a str> {
        let (vault, mac) = presented.rsplit_once('.')?;
        constant_time_eq(self.csrf_mac(vault).as_bytes(), mac.as_bytes()).then_some(vault)
    }

    /// Check a form token against `vault`. Returns `Ok(())` when it is this
    /// session's token for `vault`, or `Err(Some(other))` when it is a genuine
    /// token from this session for a different vault, or `Err(None)` otherwise.
    pub fn verify_csrf_for_vault<'a>(
        &self,
        presented: &'a str,
        vault: &str,
    ) -> Result<(), Option<&'a str>> {
        match self.csrf_vault(presented) {
            Some(v) if v == vault => Ok(()),
            Some(v) if !v.is_empty() => Err(Some(v)),
            _ => Err(None),
        }
    }

    /// True when the form's token is this session's and was rendered for
    /// `vault`. Handlers pass the vault they are about to act on, read
    /// once, so a vault switch in another tab between reading it and
    /// checking the token can't pair one vault's form with another vault.
    pub fn csrf_matches_vault(&self, presented: &str, vault: &str) -> bool {
        self.verify_csrf_for_vault(presented, vault).is_ok()
    }

    /// True when the form's token is this session's, whichever vault it
    /// was rendered for. Only for forms that aren't about the vault being
    /// looked at: signing out, switching vaults, the generator, forgetting a
    /// file; and Set across environments, which shows and names every vault
    /// it writes to.
    pub fn csrf_matches_any(&self, presented: &str) -> bool {
        self.csrf_vault(presented).is_some()
    }
}

/// Written by hand so the form key and tokens can never be printed.
impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("user", &self.user)
            .field("selected_vault", &self.selected_vault())
            .field("created", &self.created)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// The person, whichever of their sessions this is: their object ID, or
    /// `sub` without one. For limits on what one person can do; never shown.
    pub(crate) fn who(&self) -> String {
        let (is_oid, id) = owner_key(&self.user);
        if is_oid { id } else { format!("sub:{id}") }
    }
}

type OwnerKey = (bool, String);

/// Who a session belongs to, for [`MAX_SESSIONS_PER_USER`].
fn owner_key(user: &User) -> OwnerKey {
    match &user.subject.oid {
        Some(oid) => (true, oid.clone()),
        None => (false, user.subject.sub.clone()),
    }
}

#[derive(Default)]
struct SessionIndex {
    map: HashMap<String, Arc<Session>>,
    by_owner: HashMap<OwnerKey, Vec<String>>,
    /// Per-user concurrent in-flight request semaphore (`MAX_IN_FLIGHT_PER_USER`),
    /// shared across all sessions belonging to the same user and retained until
    /// all permits are returned even if the user signs out and signs back in.
    in_flight: HashMap<OwnerKey, Arc<tokio::sync::Semaphore>>,
    /// Per-user live Vault health refresh (`?fresh=1`) guard, shared across all
    /// sessions of the same user and retained across sign-out while active or
    /// within [`FRESH_HEALTH_WINDOW`].
    fresh_health: HashMap<OwnerKey, Arc<Mutex<FreshHealthState>>>,
    /// Conservative lower bound on the earliest expiry across all live sessions.
    /// Whenever `now < min_expiry_bound`, no session in `map` can be expired.
    min_expiry_bound: Option<Instant>,
}

impl SessionIndex {
    fn insert(&mut self, id: String, session: Arc<Session>) {
        let bound = session.earliest_expiry();
        self.min_expiry_bound = Some(match self.min_expiry_bound {
            Some(prev) => prev.min(bound),
            None => bound,
        });
        let owner = owner_key(&session.user);
        self.in_flight
            .entry(owner.clone())
            .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT_PER_USER)));
        self.fresh_health
            .entry(owner.clone())
            .or_insert_with(|| Arc::new(Mutex::new(FreshHealthState::default())));
        self.by_owner.entry(owner).or_default().push(id.clone());
        self.map.insert(id, session);
    }

    fn remove_owner_id(&mut self, owner: &OwnerKey, id: &str) {
        if let Some(ids) = self.by_owner.get_mut(owner) {
            ids.retain(|x| x != id);
            if ids.is_empty() {
                self.by_owner.remove(owner);
                if self
                    .in_flight
                    .get(owner)
                    .is_some_and(|sem| sem.available_permits() == MAX_IN_FLIGHT_PER_USER)
                {
                    self.in_flight.remove(owner);
                }
                if self.fresh_health.get(owner).is_some_and(|fh| {
                    let mut st = lock(fh);
                    st.evict_expired(Instant::now());
                    !st.in_flight && st.recent.is_empty()
                }) {
                    self.fresh_health.remove(owner);
                }
            }
        }
    }

    fn remove(&mut self, id: &str) -> Option<Arc<Session>> {
        let session = self.map.remove(id)?;
        let owner = owner_key(&session.user);
        self.remove_owner_id(&owner, id);
        if self.map.is_empty() {
            self.min_expiry_bound = None;
        }
        Some(session)
    }

    /// [`Self::sweep`], without looking when `now < min_expiry_bound`. One
    /// that only the clock on the wall has ended can wait for the next sweep.
    fn take_expired(&mut self, now: Instant) -> Vec<Arc<Session>> {
        if self.min_expiry_bound.is_none_or(|b| now < b) {
            return Vec::new();
        }
        self.sweep(now)
    }

    /// Take expired sessions out of the index.
    fn sweep(&mut self, now: Instant) -> Vec<Arc<Session>> {
        let mut gone = Vec::new();
        let mut next_bound: Option<Instant> = None;
        let by_owner = &mut self.by_owner;
        self.map.retain(|id, s| {
            if s.expired_at(now) {
                let owner = owner_key(&s.user);
                if let Some(ids) = by_owner.get_mut(&owner) {
                    ids.retain(|x| x != id);
                    if ids.is_empty() {
                        by_owner.remove(&owner);
                    }
                }
                gone.push(s.clone());
                false
            } else {
                let b = s.earliest_expiry();
                next_bound = Some(match next_bound {
                    Some(prev) => prev.min(b),
                    None => b,
                });
                true
            }
        });
        self.in_flight.retain(|owner, sem| {
            self.by_owner.contains_key(owner) || sem.available_permits() < MAX_IN_FLIGHT_PER_USER
        });
        self.fresh_health.retain(|owner, fh| {
            let mut st = lock(fh);
            st.evict_expired(now);
            self.by_owner.contains_key(owner) || st.in_flight || !st.recent.is_empty()
        });
        self.min_expiry_bound = next_bound;
        gone
    }

    fn longest_idle_for(&self, owner: &OwnerKey) -> Option<String> {
        self.by_owner.get(owner).and_then(|ids| {
            ids.iter()
                .filter_map(|id| self.map.get(id).map(|s| (id, s.last_seen())))
                .min_by_key(|(_, ts)| *ts)
                .map(|(id, _)| id.clone())
        })
    }

    fn longest_idle_global(&self) -> Option<String> {
        self.map
            .iter()
            .min_by_key(|(_, s)| s.last_seen())
            .map(|(id, _)| id.clone())
    }
}

/// The reason code of a session ended by the same browser signing in again, as
/// every step-up does.
pub const REPLACED: &str = "replaced";
/// The reason code of a session ended to make room for a new one. See
/// [`MAX_SESSIONS_PER_USER`].
pub const TOO_MANY_SESSIONS: &str = "too_many_sessions";

/// The event for a session that ended other than by signing out: `why`, or
/// `None` when it ran out of time.
fn record_ended(
    session: &Session,
    why: Option<&'static str>,
    sink: Option<&crate::audit::sink::AuditSink>,
) {
    crate::audit::record(ended(session, why), sink);
}

fn ended(session: &Session, why: Option<&'static str>) -> crate::audit::AuditEvent {
    use crate::audit::{Action, AuditEvent, Outcome};
    let mut ev = AuditEvent::new(Action::SessionExpired, Outcome::Success).by(session);
    ev.reason_code = why.map(str::to_owned);
    ev
}

fn rlock<T>(m: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    m.read().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn wlock<T>(m: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    m.write().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// All live sessions, keyed by the random ID in the session cookie.
pub struct SessionStore {
    limits: Limits,
    sessions: RwLock<SessionIndex>,
    /// Keys each session's [`Session::audit_ref`].
    audit_key: ring::hmac::Key,
    /// The audit sink, for session expiry events, when it is set.
    audit_sink: Option<Arc<crate::audit::sink::AuditSink>>,
}

/// A store whose audit key is random, so its session references join up
/// only within this process. For tests; Keyring uses [`SessionStore::new`].
impl Default for SessionStore {
    fn default() -> Self {
        Self::with_audit_key(random_token(32).as_bytes())
    }
}

/// Prints only how many sessions there are. The keys are live session IDs.
impl std::fmt::Debug for SessionStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionStore")
            .field("sessions", &self.len())
            .finish()
    }
}

/// Every [`SWEEP_INTERVAL`], drop expired sessions (with their tokens) and
/// uploads nobody confirmed. Without this they would stay in memory until
/// someone next signs in.
pub fn spawn_sweeper(store: Arc<SessionStore>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(SWEEP_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            store.sweep_at(Instant::now());
        }
    })
}

/// Result of looking up a live session and acquiring an in-flight request slot
/// atomically under the session store's read lock.
pub enum SessionLookup {
    /// No live session with that ID (missing or expired).
    Missing,
    /// The session is live, but this user already holds
    /// [`MAX_IN_FLIGHT_PER_USER`] concurrent in-flight requests.
    RateLimited(Arc<Session>),
    /// Live session with one acquired in-flight request permit.
    Ready(Arc<Session>, tokio::sync::OwnedSemaphorePermit),
}

impl SessionStore {
    /// A store whose session references are keyed from `SESSION_SECRET`,
    /// so they stay the same across restarts of the same deployment.
    pub fn new(session_secret: &Secret) -> Self {
        Self::with_audit_sink(session_secret, None)
    }

    /// Like [`Self::new`], sending session expiry events to `audit_sink`.
    pub fn with_audit_sink(
        session_secret: &Secret,
        audit_sink: Option<Arc<crate::audit::sink::AuditSink>>,
    ) -> Self {
        let salt = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, b"keyring audit v1");
        let prk = salt.extract(session_secret.expose().as_bytes());
        let info = [b"session_ref".as_slice()];
        let okm = prk
            .expand(&info, ring::hmac::HMAC_SHA256)
            .expect("valid HKDF length");
        Self {
            limits: Limits::default(),
            sessions: RwLock::new(SessionIndex::default()),
            audit_key: ring::hmac::Key::from(okm),
            audit_sink,
        }
    }

    fn with_audit_key(key: &[u8]) -> Self {
        Self {
            limits: Limits::default(),
            sessions: RwLock::new(SessionIndex::default()),
            audit_key: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key),
            audit_sink: None,
        }
    }

    pub(crate) fn with_limits(mut self, idle: Duration, maximum: Duration) -> Self {
        self.limits = Limits { idle, maximum };
        self
    }

    fn sink(&self) -> Option<&crate::audit::sink::AuditSink> {
        self.audit_sink.as_deref()
    }

    /// The audit reference for a session ID: the first 16 bytes of its
    /// HMAC, base64url.
    fn audit_ref(&self, id: &str) -> String {
        use base64::Engine;
        let tag = ring::hmac::sign(&self.audit_key, id.as_bytes());
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&tag.as_ref()[..16])
    }

    /// Start a new session and return its ID for the cookie.
    pub fn create(&self, user: User, tokens: UserTokens) -> String {
        self.create_session_at(user, tokens, Instant::now(), None).0
    }

    /// Start a new session and return both its ID and the session handle.
    pub fn create_session(&self, user: User, tokens: UserTokens) -> (String, Arc<Session>) {
        self.create_session_at(user, tokens, Instant::now(), None)
    }

    pub fn create_at(&self, user: User, tokens: UserTokens, now: Instant) -> String {
        self.create_session_at(user, tokens, now, None).0
    }

    fn create_session_at(
        &self,
        user: User,
        tokens: UserTokens,
        now: Instant,
        continuity: Option<String>,
    ) -> (String, Arc<Session>) {
        let id = random_token(32);
        let csrf = Secret::new(random_token(32));
        let csrf_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, csrf.expose().as_bytes());
        let session = Arc::new(Session {
            limits: self.limits,
            audit_ref: self.audit_ref(&id),
            continuity: continuity.unwrap_or_else(|| random_token(16)),
            user,
            #[cfg(test)]
            csrf,
            csrf_key,
            azure_tokens: TokenCache::default(),
            selected_vault: Mutex::new(None),
            recovery: Mutex::new(None),
            sign_in_wanted: Mutex::new(None),
            mfa_asked: AtomicU8::new(0),
            signed_in_for_mfa: AtomicBool::new(false),
            challenge_asked: Mutex::default(),
            sign_in: Mutex::new(SignInFacts::default()),
            pending_upload: Mutex::default(),
            pending_import: Mutex::default(),
            spent_forms: Mutex::new(VecDeque::new()),
            lists: Mutex::new(ListCache::default()),
            browse: Mutex::new(None),
            permissions: Mutex::new(PermissionsCache::default()),
            vaults: Mutex::new(None),
            listing_vaults: tokio::sync::Mutex::new(None),
            tokens: Mutex::new(tokens),
            created: now,
            last_seen_ns: AtomicU64::new(0),
            wall_created: wall_now(),
            wall_seen: AtomicU64::new(wall_now()),
        });
        let (expired, evicted) = {
            let mut idx = wlock(&self.sessions);
            let expired = idx.take_expired(now);
            let mut evicted = Vec::new();
            let me = owner_key(&session.user);
            if idx
                .by_owner
                .get(&me)
                .is_some_and(|v| v.len() >= MAX_SESSIONS_PER_USER)
                && let Some(old) = idx.longest_idle_for(&me)
            {
                evicted.extend(idx.remove(&old));
            }
            if idx.map.len() >= MAX_SESSIONS
                && let Some(old) = idx.longest_idle_global()
            {
                evicted.extend(idx.remove(&old));
            }
            idx.insert(id.clone(), session.clone());
            (expired, evicted)
        };
        for s in &expired {
            record_ended(s, None, self.sink());
        }
        for s in &evicted {
            record_ended(s, Some(TOO_MANY_SESSIONS), self.sink());
        }
        if !evicted.is_empty() {
            tracing::info!(
                ended = evicted.len(),
                "a new sign-in ended the session idle the longest: too many sessions"
            );
        }
        (id, session)
    }

    /// Read a session without extending it (including sign-in and sign-out).
    pub fn get(&self, id: &str) -> Option<Arc<Session>> {
        self.lookup(id, Instant::now())
    }

    /// Look up a live session and atomically acquire one per-user in-flight
    /// request permit under the same read lock, preventing TOCTOU races with
    /// concurrent session removal, replacement, or sweeping.
    pub fn get_in_flight(&self, id: &str) -> SessionLookup {
        self.get_in_flight_at(id, Instant::now())
    }

    pub fn get_in_flight_at(&self, id: &str, now: Instant) -> SessionLookup {
        let (session, permit) = {
            let idx = rlock(&self.sessions);
            let Some(session) = idx.map.get(id).cloned() else {
                return SessionLookup::Missing;
            };
            if session.expired_at(now) {
                drop(idx);
                let removed = wlock(&self.sessions).remove(id);
                if let Some(session) = removed {
                    use crate::audit::{from_this_browser, record};
                    record(from_this_browser(ended(&session, None)), self.sink());
                }
                return SessionLookup::Missing;
            }
            let owner = owner_key(&session.user);
            let permit = idx
                .in_flight
                .get(&owner)
                .cloned()
                .and_then(|sem| sem.try_acquire_owned().ok());
            (session, permit)
        };
        match permit {
            Some(permit) => SessionLookup::Ready(session, permit),
            None => SessionLookup::RateLimited(session),
        }
    }

    /// Simulate user activity at a chosen instant.
    pub fn get_at(&self, id: &str, now: Instant) -> Option<Arc<Session>> {
        let session = self.lookup(id, now)?;
        session.touch(now);
        Some(session)
    }

    fn lookup(&self, id: &str, now: Instant) -> Option<Arc<Session>> {
        let session = rlock(&self.sessions).map.get(id)?.clone();
        if session.expired_at(now) {
            let removed = wlock(&self.sessions).remove(id);
            if let Some(session) = removed {
                // Found by the browser that holds it, so its details belong.
                use crate::audit::{from_this_browser, record};
                record(from_this_browser(ended(&session, None)), self.sink());
            }
            return None;
        }
        Some(session)
    }

    /// Drop expired sessions, and pending uploads older than
    /// [`PENDING_UPLOAD_TTL`], vault lists older than [`LIST_TTL`] and
    /// permissions older than [`PERMISSIONS_TTL`] in
    /// the sessions that are left.
    pub fn sweep_at(&self, now: Instant) {
        let (expired, live) = {
            let mut idx = wlock(&self.sessions);
            let expired = idx.sweep(now);
            let live: Vec<Arc<Session>> = idx.map.values().cloned().collect();
            (expired, live)
        };
        // Sweep inner caches outside the global session store lock.
        for s in &live {
            s.drop_stale_upload(now);
            s.drop_stale_lists(now);
            s.drop_stale_permissions(now);
        }
        for s in &expired {
            record_ended(s, None, self.sink());
        }
    }

    /// Retire the old cookie before issuing a new one. Keep only a hint
    /// for stale tabs, never the old form key, deadlines or Azure tokens.
    pub(crate) fn sign_in(
        &self,
        previous: Option<&str>,
        replacing: Option<&str>,
        user: User,
        tokens: UserTokens,
    ) -> Option<(String, Arc<Session>)> {
        // Claim the original session after token exchange. If Lock, Sign out
        // or another callback removed it first, this reply is stale.
        let old = if let Some(expected) = replacing {
            let id = previous?;
            if self.audit_ref(id) != expected {
                return None;
            }
            Some(self.remove(id)?)
        } else {
            previous.and_then(|id| self.remove(id))
        };
        let continuity = old.and_then(|old| {
            use crate::audit::{from_this_browser, record};
            let live = !old.expired_at(Instant::now());
            record(
                from_this_browser(ended(&old, live.then_some(REPLACED))),
                self.sink(),
            );
            (live && old.user.subject == user.subject).then(|| old.continuity.clone())
        });
        Some(self.create_session_at(user, tokens, Instant::now(), continuity))
    }

    pub fn remove(&self, id: &str) -> Option<Arc<Session>> {
        wlock(&self.sessions).remove(id)
    }

    /// Claim the per-user live Vault health refresh (`?fresh=1`) slot across
    /// all sessions belonging to `user`. Allows at most one live refresh in
    /// flight at a time per user across all scopes, and at most
    /// [`MAX_FRESH_HEALTH_PER_WINDOW`] within [`FRESH_HEALTH_WINDOW`] for the
    /// same scope (`""` for all vaults, or a vault name). Returns
    /// `Err(retry_after_secs)` when busy or over the burst limit.
    pub(crate) fn try_start_fresh_health(
        &self,
        user: &User,
        scope: &str,
    ) -> Result<FreshHealthGuard, u64> {
        self.try_start_fresh_health_at(user, scope, Instant::now())
    }

    pub(crate) fn try_start_fresh_health_at(
        &self,
        user: &User,
        scope: &str,
        now: Instant,
    ) -> Result<FreshHealthGuard, u64> {
        let owner = owner_key(user);
        let state = {
            let mut idx = wlock(&self.sessions);
            Arc::clone(
                idx.fresh_health
                    .entry(owner)
                    .or_insert_with(|| Arc::new(Mutex::new(FreshHealthState::default()))),
            )
        };
        let mut st = lock(&state);
        if st.in_flight {
            return Err(5);
        }
        st.evict_expired(now);
        let key = scope.trim().to_ascii_lowercase();
        if let Some(q) = st.recent.get(&key)
            && q.len() >= MAX_FRESH_HEALTH_PER_WINDOW
        {
            let oldest = q[0];
            let left = FRESH_HEALTH_WINDOW.saturating_sub(now.saturating_duration_since(oldest));
            let secs = left.as_secs() + u64::from(left.subsec_nanos() > 0);
            return Err(secs.max(1));
        }
        if !st.recent.contains_key(&key) && st.recent.len() >= MAX_FRESH_HEALTH_SCOPES {
            return Err(5);
        }
        st.in_flight = true;
        st.recent.entry(key).or_default().push_back(now);
        drop(st);
        Ok(FreshHealthGuard { state })
    }

    pub fn len(&self) -> usize {
        rlock(&self.sessions).map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    thread_local! {
        /// Seconds that this machine slept, for the clock on the wall.
        pub static SLEPT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }

    pub(crate) fn user() -> User {
        User {
            name: "Alex Example".into(),
            username: Some("alex@example.com".into()),
            subject: UserId {
                sub: "sub-1".into(),
                oid: Some("aaaaaaaa-0000-0000-0000-000000000001".into()),
                tid: Some("bbbbbbbb-0000-0000-0000-000000000002".into()),
            },
        }
    }

    pub(crate) fn tokens() -> UserTokens {
        UserTokens {
            access_token: Secret::new("access-token-value"),
            expires_at: SystemTime::now() + Duration::from_secs(3600),
            refresh_token: Some(Secret::new("refresh-token-value")),
        }
    }

    /// The guard is there so that a sign-in with MFA can't lead back to itself.
    /// For the person's own token it is over once that sign-in has worked for
    /// any service, however many others were never asked.
    #[test]
    fn the_mfa_guard_ends_when_the_sign_in_has_worked() {
        let store = SessionStore::default();
        let id = store.create(user(), tokens());
        let s = store.get(&id).unwrap();
        assert!(!s.mfa_asked(None) && !s.mfa_asked(Some(1)));
        s.set_mfa_asked();
        assert!(s.mfa_asked(None) && s.mfa_asked(Some(0)) && s.mfa_asked(Some(3)));
        s.clear_mfa_asked(2);
        assert!(!s.mfa_asked(None));
        assert!(!s.mfa_asked(Some(2)));
        assert!(s.mfa_asked(Some(0)), "it never worked there");
        assert!(s.signed_in_for_mfa());
    }

    #[test]
    fn create_and_get() {
        let store = SessionStore::default();
        let id = store.create(user(), tokens());
        let s = store.get(&id).unwrap();
        assert_eq!(s.user.name, "Alex Example");
        assert!(store.get("nope").is_none());
        assert_ne!(id, s.csrf.expose());
    }

    fn person(n: usize) -> User {
        let mut u = user();
        u.subject.oid = Some(format!("aaaaaaaa-0000-0000-0000-{n:012}"));
        u
    }

    #[test]
    fn one_person_has_at_most_so_many_sessions_and_the_longest_idle_goes() {
        let store = SessionStore::default();
        let t0 = Instant::now();
        let ids: Vec<String> = (0..MAX_SESSIONS_PER_USER)
            .map(|n| store.create_at(person(1), tokens(), t0 + Duration::from_secs(n as u64)))
            .collect();
        // The first is used again, so the second is now idle the longest.
        let later = t0 + Duration::from_secs(100);
        assert!(store.get_at(&ids[0], later).is_some());
        let other = store.create_at(person(2), tokens(), later);
        assert_eq!(
            store.len(),
            MAX_SESSIONS_PER_USER + 1,
            "another person isn't counted"
        );
        let newest = store.create_at(person(1), tokens(), later);
        assert_eq!(store.len(), MAX_SESSIONS_PER_USER + 1);
        assert!(
            store.get_at(&ids[1], later).is_none(),
            "the longest idle went"
        );
        for id in [&ids[0], &ids[2], &other, &newest] {
            assert!(store.get_at(id, later).is_some());
        }
    }

    /// One of a person's sessions running out doesn't take the others out of
    /// what is counted.
    #[test]
    fn the_sessions_left_after_one_runs_out_still_count() {
        let store = SessionStore::default();
        let t0 = Instant::now();
        let old = store.create_at(person(1), tokens(), t0);
        let used = t0 + IDLE_TIMEOUT - Duration::from_secs(60);
        let kept = store.create_at(person(1), tokens(), used);
        let later = t0 + IDLE_TIMEOUT + Duration::from_secs(1);
        let newer: Vec<String> = (0..MAX_SESSIONS_PER_USER)
            .map(|_| store.create_at(person(1), tokens(), later))
            .collect();
        assert_eq!(store.len(), MAX_SESSIONS_PER_USER);
        assert!(store.get_at(&old, later).is_none(), "ran out");
        assert!(store.get_at(&kept, later).is_none(), "made room");
        assert!(newer.iter().all(|id| store.get_at(id, later).is_some()));
    }

    /// Sessions made, used, signed out of and left for hours, in any order,
    /// against a plain list of who has which. A session ends when it has run
    /// out or made room for its person's newest, and never because somebody
    /// else's did.
    #[test]
    fn the_store_agrees_with_a_plain_list() {
        struct Known {
            id: String,
            who: usize,
            made: Instant,
            used: Instant,
        }
        let runs_out = |k: &Known| (k.made + ABSOLUTE_TIMEOUT).min(k.used + IDLE_TIMEOUT);
        // The third has no object ID, and a `sub` that is the first's.
        let people: [User; 3] = [person(1), person(2), {
            let mut u = person(1);
            u.subject.sub = u.subject.oid.take().unwrap();
            u
        }];
        for seed in 0..200 {
            let mut rng = crate::test_rng::Rng(seed);
            let store = SessionStore::default();
            let mut known: Vec<Known> = Vec::new();
            let mut ended: Vec<String> = Vec::new();
            let mut now = Instant::now();
            // Some histories are over in minutes, others take days.
            let pace = 1 + rng.next(6);
            for step in 0..150 {
                now += Duration::from_secs([1, 20, 60, 600, 2_400, 5_000][rng.next(pace)]);
                match rng.next(10) {
                    0..5 => {
                        let who = rng.next(people.len());
                        let id = store.create_at(people[who].clone(), tokens(), now);
                        known.retain(|k| runs_out(k) > now);
                        let mine = known.iter().filter(|k| k.who == who);
                        if mine.clone().count() == MAX_SESSIONS_PER_USER {
                            let oldest = mine.min_by_key(|k| k.used).unwrap().id.clone();
                            known.retain(|k| k.id != oldest);
                            ended.push(oldest);
                        }
                        known.push(Known {
                            id,
                            who,
                            made: now,
                            used: now,
                        });
                    }
                    5..8 if !known.is_empty() => {
                        let at = rng.next(known.len());
                        let lives = runs_out(&known[at]) > now;
                        let got = store.get_at(&known[at].id, now);
                        assert_eq!(got.is_some(), lives, "seed {seed}, step {step}");
                        if let Some(s) = got {
                            assert_eq!(s.user.subject, people[known[at].who].subject);
                            known[at].used = now;
                        } else {
                            ended.push(known.remove(at).id);
                        }
                    }
                    8 if !known.is_empty() => {
                        let gone = known.remove(rng.next(known.len()));
                        assert!(store.remove(&gone.id).is_some());
                        ended.push(gone.id);
                    }
                    _ => {
                        store.sweep_at(now);
                        known.retain(|k| runs_out(k) > now);
                    }
                }
                assert_eq!(store.len(), known.len(), "seed {seed}, step {step}");
                let idx = rlock(&store.sessions);
                assert!(known.iter().all(|k| idx.map.contains_key(&k.id)));
                assert!(ended.iter().all(|id| !idx.map.contains_key(id)));
                let mut owned: Vec<&String> = idx.by_owner.values().flatten().collect();
                owned.sort();
                let mut all: Vec<&String> = known.iter().map(|k| &k.id).collect();
                all.sort();
                assert_eq!(owned, all, "seed {seed}, step {step}");
                assert!(idx.by_owner.values().all(|ids| !ids.is_empty()));
            }
        }
    }

    /// With room for no more, a sign-in ends whichever session was idle the
    /// longest, whoever has it, and only that one.
    #[test]
    fn a_full_store_makes_room_for_one_more() {
        let store = SessionStore::default();
        let t0 = Instant::now();
        let at = |n: usize| t0 + Duration::from_millis(n as u64);
        let ids: Vec<String> = (0..MAX_SESSIONS)
            .map(|n| store.create_at(person(n), tokens(), at(n)))
            .collect();
        assert_eq!(store.len(), MAX_SESSIONS);
        // The first is used again, so the second is now idle the longest.
        let later = at(MAX_SESSIONS);
        assert!(store.get_at(&ids[0], later).is_some());
        let newest = store.create_at(person(MAX_SESSIONS), tokens(), later);
        assert_eq!(store.len(), MAX_SESSIONS);
        assert!(store.get_at(&ids[1], later).is_none());
        for id in [&ids[0], &ids[2], &ids[MAX_SESSIONS - 1], &newest] {
            assert!(store.get_at(id, later).is_some());
        }
    }

    #[test]
    fn installation_limits_apply_to_requests_sweeps_and_sleep() {
        let minute = Duration::from_secs(60);
        let store = SessionStore::default().with_limits(15 * minute, 720 * minute);
        let start = Instant::now();
        let id = store.create_at(user(), tokens(), start);
        let s = store.get(&id).unwrap();
        assert!(s.is_over_by_the_wall(s.wall_created + 900));
        assert!(!s.is_over_by_the_wall(s.wall_created + 899));
        store.sweep_at(start + 15 * minute);
        assert!(store.is_empty());
        let id = store.create_at(user(), tokens(), start);
        for elapsed in 1..720 {
            assert!(store.get_at(&id, start + elapsed * minute).is_some());
        }
        assert!(store.get_at(&id, start + 720 * minute).is_none());
    }

    #[test]
    fn background_lookups_cannot_renew_a_session() {
        let store = SessionStore::default();
        let t0 = Instant::now();
        let id = store.create_at(user(), tokens(), t0);
        for n in 1..10 {
            assert!(matches!(
                store.get_in_flight_at(&id, t0 + IDLE_TIMEOUT * n / 10),
                SessionLookup::Ready(..)
            ));
        }
        assert!(matches!(
            store.get_in_flight_at(&id, t0 + IDLE_TIMEOUT),
            SessionLookup::Missing
        ));
    }

    #[test]
    fn idle_timeout_ends_session() {
        let store = SessionStore::default();
        let t0 = Instant::now();
        let id = store.create_at(user(), tokens(), t0);
        assert!(store.get_at(&id, t0 + IDLE_TIMEOUT / 2).is_some());
        // Activity resets the idle clock.
        assert!(store.get_at(&id, t0 + IDLE_TIMEOUT).is_some());
        assert!(
            store
                .get_at(&id, t0 + IDLE_TIMEOUT * 2 + Duration::from_secs(1))
                .is_none()
        );
        assert!(store.is_empty());
    }

    #[test]
    fn absolute_timeout_ends_busy_session() {
        let store = SessionStore::default();
        let t0 = Instant::now();
        let id = store.create_at(user(), tokens(), t0);
        let mut t = t0;
        while t < t0 + ABSOLUTE_TIMEOUT - Duration::from_secs(60) {
            t += Duration::from_secs(30 * 60);
            if t >= t0 + ABSOLUTE_TIMEOUT {
                break;
            }
            assert!(store.get_at(&id, t).is_some());
        }
        assert!(store.get_at(&id, t0 + ABSOLUTE_TIMEOUT).is_none());
    }

    #[test]
    fn expired_sessions_are_swept_on_create() {
        let store = SessionStore::default();
        let t0 = Instant::now();
        store.create_at(user(), tokens(), t0);
        store.create_at(user(), tokens(), t0 + ABSOLUTE_TIMEOUT);
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn sweep_drops_expired_sessions_without_a_sign_in() {
        let store = SessionStore::default();
        let t0 = Instant::now();
        let id = store.create_at(user(), tokens(), t0);
        store.sweep_at(t0 + IDLE_TIMEOUT / 2);
        assert_eq!(store.len(), 1);
        store.sweep_at(t0 + IDLE_TIMEOUT);
        assert!(store.is_empty());
        assert!(store.get_at(&id, t0).is_none());
    }

    fn upload(created: Instant) -> PendingUpload {
        PendingUpload {
            id: "up-1".into(),
            vault: "kv-a".into(),
            name: "web".into(),
            content_type: "application/x-pkcs12",
            value: Secret::new("pfx"),
            password: Some(Secret::new("pw")),
            tags: Default::default(),
            enabled: true,
            exportable: false,
            seen: None,
            from: None,
            created,
        }
    }

    /// Only the page that was made for a file can take it.
    #[test]
    fn an_upload_is_taken_once_by_its_own_id_and_vault() {
        let store = SessionStore::default();
        let t0 = Instant::now();
        let id = store.create_at(user(), tokens(), t0);
        let s = store.get_at(&id, t0).unwrap();
        assert!(s.set_pending_upload(s.start_upload(), upload(t0)));
        for (vault, id) in [("kv-a", "up-2"), ("kv-a", ""), ("kv-b", "up-1")] {
            assert!(s.take_pending_upload(vault, id).is_none(), "{vault} {id}");
            assert!(s.pending_upload_name(vault, id).is_none(), "{vault} {id}");
        }
        assert_eq!(s.take_pending_upload("kv-a", "up-1").unwrap().name, "web");
        assert!(s.take_pending_upload("kv-a", "up-1").is_none());
    }

    #[test]
    fn sweep_drops_stale_uploads_from_live_sessions() {
        let store = SessionStore::default();
        let t0 = Instant::now();
        let id = store.create_at(user(), tokens(), t0);
        let s = store.get_at(&id, t0).unwrap();
        assert!(s.set_pending_upload(s.start_upload(), upload(t0)));
        store.sweep_at(t0 + PENDING_UPLOAD_TTL / 2);
        assert!(lock(&s.pending_upload).waiting.is_some());
        store.sweep_at(t0 + PENDING_UPLOAD_TTL);
        assert!(lock(&s.pending_upload).waiting.is_none());
        assert_eq!(store.len(), 1, "the session itself stays");
    }

    #[test]
    fn sweep_drops_stale_imports_and_take_is_once_only() {
        let store = SessionStore::default();
        let t0 = Instant::now();
        let id = store.create_at(user(), tokens(), t0);
        let s = store.get_at(&id, t0).unwrap();
        let import = |created| PendingImport {
            id: "im-1".into(),
            vault: "kv-a".into(),
            rows: vec![PendingSecret {
                line: 1,
                original: "DB_PASSWORD".into(),
                name: "DB-PASSWORD".into(),
                value: Secret::new("v"),
                content_type: None,
                expires: None,
                tags: Default::default(),
                expected: None,
            }],
            skipped: Vec::new(),
            created,
        };
        assert!(s.set_pending_import(s.start_import(), import(Instant::now())));
        assert!(s.take_pending_import("kv-other", "im-1").is_none());
        assert!(s.take_pending_import("kv-a", "im-1").is_some());
        assert!(s.take_pending_import("kv-a", "im-1").is_none(), "only once");
        assert!(s.set_pending_import(s.start_import(), import(t0)));
        store.sweep_at(t0 + PENDING_UPLOAD_TTL / 2);
        assert!(lock(&s.pending_import).waiting.is_some());
        store.sweep_at(t0 + PENDING_UPLOAD_TTL);
        assert!(lock(&s.pending_import).waiting.is_none());
        assert!(!format!("{:?}", import(t0)).contains("\"v\""));
    }

    fn pending(id: &str, created: Instant) -> PendingImport {
        PendingImport {
            id: id.into(),
            vault: "kv-a".into(),
            rows: Vec::new(),
            skipped: Vec::new(),
            created,
        }
    }

    #[test]
    fn a_stale_import_id_leaves_the_newer_import_waiting() {
        let store = SessionStore::default();
        let id = store.create(user(), tokens());
        let s = store.get(&id).unwrap();
        assert!(s.set_pending_import(s.start_import(), pending("im-a", Instant::now())));
        assert!(s.set_pending_import(s.start_import(), pending("im-b", Instant::now())));
        assert!(
            s.take_pending_import("kv-a", "im-a").is_none(),
            "replaced by B"
        );
        assert!(s.take_pending_import("kv-a", "wrong").is_none());
        assert!(s.take_pending_import("kv-other", "im-b").is_none());
        assert!(
            s.take_pending_import("kv-a", "im-b").is_some(),
            "B still waits"
        );
        assert!(s.take_pending_import("kv-a", "im-b").is_none(), "only once");
        // An expired import goes whatever the ID.
        let old = Instant::now()
            .checked_sub(PENDING_UPLOAD_TTL + Duration::from_secs(1))
            .unwrap();
        assert!(s.set_pending_import(s.start_import(), pending("im-c", old)));
        assert!(s.take_pending_import("kv-a", "wrong").is_none());
        assert!(lock(&s.pending_import).waiting.is_none());
    }

    /// Two tabs, and a Key Vault that takes its time over one of them.
    #[test]
    fn a_preview_that_ends_too_late_is_not_kept() {
        let mut slot = Slot::default();
        let (first, second) = (slot.start(), slot.start());
        assert!(slot.keep(first, "first"));
        assert!(slot.keep(second, "second"), "the later one replaces it");
        assert!(!slot.keep(first, "first"), "and not the other way round");
        assert_eq!(slot.waiting, Some("second"));
        let running = slot.start();
        assert!(slot.forget());
        assert!(!slot.keep(running, "running"), "Start again was chosen");
        assert!(!slot.forget(), "nothing waits");
        let next = slot.start();
        assert!(slot.keep(next, "next"));
        // Taken by its page, it doesn't come back either.
        assert_eq!(slot.waiting.take(), Some("next"));
        assert!(!slot.keep(next, "next"));
    }

    #[test]
    fn vault_lists_are_kept_for_a_minute_and_swept() {
        let store = SessionStore::default();
        let t0 = Instant::now();
        let id = store.create_at(user(), tokens(), t0);
        let s = store.get_at(&id, t0).unwrap();
        s.keep_list_at("kv-a", Vec::new(), t0);
        s.keep_list_at("kv-b", Vec::new(), t0);
        assert!(s.cached_list_at("kv-a", t0 + LIST_TTL / 2).is_some());
        assert!(s.cached_list_at("kv-a", t0 + LIST_TTL).is_none());
        s.forget_list("kv-b");
        assert!(s.cached_list_at("kv-b", t0).is_none());
        store.sweep_at(t0 + LIST_TTL);
        assert!(lock(&s.lists).map.is_empty(), "stale lists are dropped");
    }

    #[test]
    fn a_read_begun_before_a_list_was_forgotten_is_not_kept() {
        let store = SessionStore::default();
        let t0 = Instant::now();
        let id = store.create_at(user(), tokens(), t0);
        let s = store.get_at(&id, t0).unwrap();
        // A search starts reading, a secret is deleted, then the read lands.
        let before = s.list_generation();
        s.forget_list("KV-a");
        s.keep_list_arc("kv-a", Arc::default(), t0, before);
        assert!(s.cached_list_at("kv-a", t0).is_none(), "stale list kept");
        s.keep_list_at("kv-a", Vec::new(), t0);
        assert!(s.cached_list_at("kv-a", t0).is_some());
    }

    #[test]
    fn a_form_is_taken_once_and_the_oldest_are_forgotten() {
        let store = SessionStore::default();
        let id = store.create(user(), tokens());
        let s = store.get(&id).unwrap();
        let form = |n: usize| format!("form-{n}");
        for n in 0..MAX_SPENT_FORMS {
            assert!(s.take_form(&form(n)));
        }
        assert!((0..MAX_SPENT_FORMS).all(|n| !s.take_form(&form(n))));
        assert!(s.take_form(&form(MAX_SPENT_FORMS)), "there is always room");
        assert_eq!(lock(&s.spent_forms).len(), MAX_SPENT_FORMS);
        assert!(!s.take_form(&form(1)));
        s.release_form(&form(1));
        assert!(!s.form_is_spent(&form(1)) && s.form_is_spent(&form(2)));
        assert!(s.take_form(&form(1)));
    }

    #[test]
    fn a_read_begun_before_the_permissions_were_dropped_is_not_kept() {
        let store = SessionStore::default();
        let t0 = Instant::now();
        let id = store.create_at(user(), tokens(), t0);
        let s = store.get_at(&id, t0).unwrap();
        let scope = "/subscriptions/s/vaults/kv";
        // A hints read starts, a role is turned on, then the read lands.
        let before = s.permissions_generation();
        s.forget_permissions();
        s.keep_permissions_at(scope, None, t0, before);
        assert!(
            s.cached_permissions_at(scope, t0).is_none(),
            "the stale answer was kept"
        );
        // A read begun after is kept as usual.
        s.keep_permissions_at(scope, None, t0, s.permissions_generation());
        assert!(s.cached_permissions_at(scope, t0).is_some());
    }

    /// An [`Instant`] stands still while a laptop sleeps. The limits are of
    /// time on the wall as well.
    #[test]
    fn a_session_ends_on_time_on_a_machine_that_slept() {
        let hour = IDLE_TIMEOUT.as_secs();
        let t0 = Instant::now();
        let started = || {
            SLEPT.set(0);
            let store = SessionStore::default();
            let id = store.create_at(user(), tokens(), t0);
            (store, id)
        };
        // Used within the hour each time, it goes on.
        let (store, id) = started();
        for asleep in [hour - 60, 2 * hour - 120, 3 * hour - 180] {
            SLEPT.set(asleep);
            assert!(store.get_at(&id, t0).is_some(), "{asleep}");
        }
        SLEPT.set(4 * hour);
        assert!(store.get_at(&id, t0).is_none(), "slept for over an hour");
        // Nobody comes back to it: its tokens go with the next sweep.
        let (store, _) = started();
        SLEPT.set(hour - 60);
        store.sweep_at(t0);
        assert_eq!(store.len(), 1);
        SLEPT.set(hour);
        store.sweep_at(t0);
        assert!(store.is_empty());
        SLEPT.set(0);
    }

    #[test]
    fn whichever_clock_passes_a_limit_first_ends_a_session() {
        let store = SessionStore::default();
        let t0 = Instant::now();
        let id = store.create_at(user(), tokens(), t0);
        let s = store.get_at(&id, t0).unwrap();
        let (hour, made) = (IDLE_TIMEOUT.as_secs(), s.wall_created);
        assert!(!s.is_over_by_the_wall(made + hour - 60));
        assert!(s.is_over_by_the_wall(made + hour + 60), "idle");
        // Used all along, it still has its end.
        let limit = ABSOLUTE_TIMEOUT.as_secs();
        s.wall_seen.store(made + limit - 60, Ordering::Relaxed);
        assert!(!s.is_over_by_the_wall(made + limit - 1));
        assert!(s.is_over_by_the_wall(made + limit));
        // A clock put back isn't a sleep.
        assert!(!s.is_over_by_the_wall(made - 3 * hour));
    }

    /// Straight after a sign-in that asked for just this, another won't help.
    /// Later it does: the token it gave has been renewed since, or what was
    /// met has run out.
    #[test]
    fn a_sign_in_is_called_no_use_only_straight_after_one() {
        let store = SessionStore::default();
        let claims = r#"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#;
        let now = Instant::now();
        for (ago, no_use) in [(Duration::ZERO, true), (LOOP_WINDOW, false)] {
            // A machine just started has no earlier time to be made at.
            let Some(at) = now.checked_sub(ago) else {
                continue;
            };
            let id = store.create_at(user(), tokens(), at);
            let s = store.get_at(&id, now).unwrap();
            s.set_mfa_asked();
            s.set_challenge_asked(Some(challenge_tag(claims)));
            assert_eq!(s.was_challenged_with(claims), no_use, "{ago:?}");
            assert_eq!(s.mfa_asked(Some(0)), no_use, "{ago:?}");
            assert_eq!(!s.want_mfa(), no_use, "{ago:?}");
        }
    }

    #[test]
    fn the_vaults_are_kept_a_minute_or_until_a_role_changes() {
        let store = SessionStore::default();
        let t0 = Instant::now();
        let id = store.create_at(user(), tokens(), t0);
        let s = store.get_at(&id, t0).unwrap();
        let none = || Arc::new(Vec::new());
        assert!(s.cached_vaults_at(t0).is_none());
        s.keep_vaults_at(none(), t0, s.permissions_generation());
        let last = t0 + LIST_TTL - Duration::from_millis(1);
        assert!(s.cached_vaults_at(last).is_some());
        assert!(s.cached_vaults_at(t0 + LIST_TTL).is_none());
        // Swept from memory too, not only passed over.
        s.drop_stale_lists(last);
        assert!(s.cached_vaults_at(t0).is_some());
        s.drop_stale_lists(t0 + LIST_TTL);
        assert!(s.cached_vaults_at(t0).is_none());
        // A list begun before a role was turned on isn't kept.
        let before = s.permissions_generation();
        s.keep_vaults_at(none(), t0, before);
        s.forget_permissions();
        assert!(s.cached_vaults_at(t0).is_none());
        s.keep_vaults_at(none(), t0, before);
        assert!(
            s.cached_vaults_at(t0).is_none(),
            "the stale answer was kept"
        );
    }

    #[test]
    fn a_session_keeps_only_so_many_scopes() {
        let store = SessionStore::default();
        let t0 = Instant::now();
        let id = store.create_at(user(), tokens(), t0);
        let s = store.get_at(&id, t0).unwrap();
        for n in 0..3 * MAX_SCOPES {
            let scope = format!("/vaults/kv/secrets/s{n}");
            s.keep_permissions_at(&scope, None, t0, s.permissions_generation());
            assert!(s.cached_permissions_at(&scope, t0).is_some(), "the latest");
            assert!(lock(&s.permissions).map.len() <= MAX_SCOPES);
        }
    }

    #[test]
    fn permissions_are_kept_a_few_minutes_by_scope_and_swept() {
        let store = SessionStore::default();
        let t0 = Instant::now();
        let id = store.create_at(user(), tokens(), t0);
        let s = store.get_at(&id, t0).unwrap();
        let perms = Arc::new(crate::azure::authz::Permissions::default());
        let g = s.permissions_generation();
        s.keep_permissions_at("/subscriptions/S/vaults/KV", Some(perms), t0, g);
        s.keep_permissions_at("/subscriptions/s/vaults/policy", None, t0, g);
        assert!(
            s.cached_permissions_at("/subscriptions/s/vaults/kv", t0)
                .is_some_and(|p| p.is_some()),
            "scopes match without regard to case"
        );
        assert_eq!(
            s.cached_permissions_at("/subscriptions/s/vaults/policy", t0),
            Some(None),
            "nothing to hint, remembered as such"
        );
        assert!(
            s.cached_permissions_at("/subscriptions/s/vaults/other", t0)
                .is_none()
        );
        assert!(
            s.cached_permissions_at("/subscriptions/s/vaults/kv", t0 + PERMISSIONS_TTL)
                .is_none()
        );
        store.sweep_at(t0 + PERMISSIONS_TTL / 2);
        assert_eq!(lock(&s.permissions).map.len(), 2);
        store.sweep_at(t0 + PERMISSIONS_TTL);
        assert!(
            lock(&s.permissions).map.is_empty(),
            "stale permissions are dropped"
        );
    }

    #[test]
    fn csrf_token_is_bound_to_the_vault() {
        let store = SessionStore::default();
        let s = store.get(&store.create(user(), tokens())).unwrap();
        let none = s.csrf_token();
        assert!(s.csrf_matches_vault(&none, ""));
        assert!(!s.csrf_matches_vault("wrong", ""));
        assert!(!s.csrf_matches_vault("", ""));
        assert!(!s.csrf_matches_vault(s.csrf.expose(), ""));

        s.select_vault("kv-a".into());
        let a = s.csrf_token();
        assert!(a.starts_with("kv-a."));
        assert_eq!(s.verify_csrf_for_vault(&a, "kv-a"), Ok(()));
        assert_eq!(
            s.verify_csrf_for_vault(&none, "kv-a"),
            Err(None),
            "form from before a vault was chosen"
        );

        s.select_vault("kv-b".into());
        assert_eq!(
            s.verify_csrf_for_vault(&a, "kv-b"),
            Err(Some("kv-a")),
            "form rendered for another vault"
        );
        assert!(s.csrf_matches_vault(&s.csrf_token(), "kv-b"));

        // Sign-out and the vault switch accept any of this session's tokens.
        assert!(s.csrf_matches_any(&a) && s.csrf_matches_any(&none));
        // A token naming a vault but with another session's MAC is refused.
        let other = store.get(&store.create(user(), tokens())).unwrap();
        other.select_vault("kv-b".into());
        assert!(!s.csrf_matches_any(&other.csrf_token()));
        assert!(!s.csrf_matches_any("kv-b.forged"));
        // Nor can a real one be moved to another vault by changing its name.
        let moved = a.replacen("kv-a.", "kv-b.", 1);
        assert_eq!(s.verify_csrf_for_vault(&moved, "kv-b"), Err(None));
        assert!(!s.csrf_matches_any(&moved));
        assert_eq!(s.verify_csrf_for_vault("kv-a.forged", "kv-b"), Err(None));
    }

    /// Azure and the address bar spell a vault's name as they like.
    #[test]
    fn a_list_is_forgotten_however_the_vault_is_spelled() {
        let store = SessionStore::default();
        let s = store.get(&store.create(user(), tokens())).unwrap();
        let now = Instant::now();
        s.keep_list_at("kv-test", Vec::new(), now);
        assert!(s.cached_list_at("KV-Test", now).is_some());
        s.forget_list("KV-Test");
        assert!(s.cached_list_at("kv-test", now).is_none());
    }

    #[test]
    fn csrf_is_checked_against_the_vault_the_handler_holds() {
        let store = SessionStore::default();
        let s = store.get(&store.create(user(), tokens())).unwrap();
        s.select_vault("kv-a".into());
        let a = s.csrf_token();
        // A handler read kv-a, then another tab switched to kv-b before
        // the token was checked. The check uses the handler's vault.
        s.select_vault("kv-b".into());
        assert!(s.csrf_matches_vault(&a, "kv-a"));
        assert!(!s.csrf_matches_vault(&a, "kv-b"));
        assert!(!s.csrf_matches_vault(&s.csrf_token(), "kv-a"));
    }

    #[test]
    fn a_vault_id_is_only_given_for_the_vault_it_was_kept_with() {
        let store = SessionStore::default();
        let s = store.get(&store.create(user(), tokens())).unwrap();
        s.select_vault_with_id("kv-a".into(), "/sub/a/kv-a".into());
        assert_eq!(s.vault_id_for("kv-a").as_deref(), Some("/sub/a/kv-a"));
        // Another tab moves on: kv-a's ID must not be given for kv-b.
        s.note_vault_used("kv-b");
        assert_eq!(s.vault_id_for("kv-b"), None);
        assert_eq!(s.vault_id_for("kv-a"), None);
        // Using the same vault again keeps its ID.
        s.select_vault_with_id("kv-a".into(), "/sub/a/kv-a".into());
        s.note_vault_used("kv-a");
        assert_eq!(s.vault_id_for("kv-a").as_deref(), Some("/sub/a/kv-a"));
    }

    #[test]
    fn user_id_prefers_object_and_tenant_ids() {
        assert_eq!(
            user().subject.to_string(),
            "oid:aaaaaaaa-0000-0000-0000-000000000001,tid:bbbbbbbb-0000-0000-0000-000000000002"
        );
        assert_eq!(UserId::from("pairwise").to_string(), "sub:pairwise");
    }

    #[test]
    fn debug_does_not_leak_tokens_ids_or_form_keys() {
        let store = SessionStore::default();
        let id = store.create(user(), tokens());
        let s = store.get(&id).unwrap();
        s.select_vault("kv-a".into());
        let out = format!("{s:?} {:?} {store:?}", s.tokens());
        assert!(!out.contains("access-token-value"));
        assert!(!out.contains("refresh-token-value"));
        assert!(!out.contains(s.csrf.expose()), "form key leaked: {out}");
        assert!(!out.contains(&s.csrf_token()), "form token leaked: {out}");
        assert!(!out.contains(&id), "session ID leaked: {out}");
    }

    #[test]
    fn in_flight_permits_survive_session_replace_and_reap_on_sweep() {
        let store = SessionStore::default();
        let id1 = store.create(user(), tokens());
        let mut held = Vec::new();
        for _ in 0..MAX_IN_FLIGHT_PER_USER {
            match store.get_in_flight(&id1) {
                SessionLookup::Ready(_, permit) => held.push(permit),
                _ => panic!("expected Ready"),
            }
        }
        assert!(matches!(
            store.get_in_flight(&id1),
            SessionLookup::RateLimited(_)
        ));
        // Removing the session returns Missing (never spurious RateLimited) and
        // retains the user's semaphore while permits remain held so signing
        // back in cannot reset the cap.
        store.remove(&id1);
        assert!(matches!(store.get_in_flight(&id1), SessionLookup::Missing));
        let id2 = store.create(user(), tokens());
        assert!(matches!(
            store.get_in_flight(&id2),
            SessionLookup::RateLimited(_)
        ));
        // Dropping one permit frees exactly one slot on the new session.
        held.pop();
        match store.get_in_flight(&id2) {
            SessionLookup::Ready(_, permit) => held.push(permit),
            _ => panic!("expected Ready after releasing one permit"),
        }
        // Removing the last session while permits are held retains the entry;
        // once all permits drop, sweep_at reaps the idle semaphore entry.
        store.remove(&id2);
        assert_eq!(rlock(&store.sessions).in_flight.len(), 1);
        drop(held);
        store.sweep_at(Instant::now());
        assert!(rlock(&store.sessions).in_flight.is_empty());
    }

    #[test]
    fn fresh_health_refresh_limits_concurrency_and_bursts() {
        let store = SessionStore::default();
        let id1 = store.create(user(), tokens());
        let s1 = store.get(&id1).unwrap();
        let t0 = Instant::now();
        // First refresh succeeds and holds the per-user in-flight slot.
        let g1 = store
            .try_start_fresh_health_at(&s1.user, "kv-a", t0)
            .expect("first refresh");
        // A second concurrent session for the same user shares the in-flight cap,
        // even for a different vault.
        let id2 = store.create(user(), tokens());
        let s2 = store.get(&id2).unwrap();
        assert!(
            store
                .try_start_fresh_health_at(&s2.user, "kv-b", t0)
                .is_err(),
            "concurrent refresh across sessions of the same user must be rejected"
        );
        drop(g1);
        // Second sequential refresh on the same vault within 10s succeeds (case-insensitive).
        let g2 = store
            .try_start_fresh_health_at(&s2.user, "KV-A", t0 + Duration::from_secs(2))
            .expect("second refresh");
        drop(g2);
        // Sequential refreshes of OTHER vaults still succeed while kv-a is cooled down.
        let g_other = store
            .try_start_fresh_health_at(&s2.user, "kv-b", t0 + Duration::from_secs(3))
            .expect("different vault refresh");
        drop(g_other);
        // Signing out and signing back in cannot reset kv-a's 10-second burst cap.
        store.remove(&id1);
        store.remove(&id2);
        let id3 = store.create(user(), tokens());
        let s3 = store.get(&id3).unwrap();
        let wait = store
            .try_start_fresh_health_at(&s3.user, "kv-a", t0 + Duration::from_secs(4))
            .err()
            .expect("third refresh within window must be rejected across re-login");
        assert!(wait >= 1 && wait <= FRESH_HEALTH_WINDOW.as_secs());
        // Once the first refresh ages out of the 10-second window, another succeeds.
        let g3 = store
            .try_start_fresh_health_at(&s3.user, "kv-a", t0 + FRESH_HEALTH_WINDOW)
            .expect("refresh after window elapsed");
        drop(g3);
        // Removing all sessions and sweeping after the window expires reaps the entry.
        store.remove(&id3);
        store.sweep_at(t0 + FRESH_HEALTH_WINDOW * 2);
        assert!(rlock(&store.sessions).fresh_health.is_empty());
    }
}
