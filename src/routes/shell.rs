//! Data every page layout needs: who's signed in, their form token, which
//! section is open, the chosen vault and any one-off message.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;

use crate::auth::CurrentSession;
use crate::notify::NotifyType;
use crate::routes::flash::Flash;

/// The sections in the side navigation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Home,
    Vaults,
    Environments,
    Secrets,
    Certificates,
    Keys,
    Expiry,
    Health,
    Defender,
    Generator,
    Audit,
    Access,
    MyAccess,
    Reports,
}

impl Section {
    pub fn label(self) -> &'static str {
        match self {
            Self::Home => "Home",
            Self::Vaults => "Vaults",
            Self::Environments => "Environments",
            Self::Secrets => "Secrets",
            Self::Certificates => "Certificates",
            Self::Keys => "Keys",
            Self::Expiry => "Expiry",
            Self::Health => "Vault health",
            Self::Defender => "Defender alerts",
            Self::Reports => "Executive reports",
            Self::Generator => "Generator",
            Self::Audit => "Audit",
            Self::Access => "Access",
            Self::MyAccess => "My access",
        }
    }

    /// True for the sections whose pages live under `/v/{vault}`.
    pub fn is_vault_scoped(self) -> bool {
        matches!(
            self,
            Self::Secrets
                | Self::Certificates
                | Self::Keys
                | Self::Audit
                | Self::Access
                | Self::MyAccess
        )
    }

    pub fn path(self) -> &'static str {
        match self {
            Self::Home => "/",
            Self::Vaults => "/vaults",
            Self::Environments => "/environments",
            Self::Secrets => "/secrets",
            Self::Certificates => "/certificates",
            Self::Keys => "/keys",
            Self::Expiry => "/expiry",
            Self::Health => "/vault-health",
            Self::Defender => "/defender",
            Self::Reports => "/reports/executive",
            Self::Generator => "/generator",
            Self::Audit => "/audit",
            Self::Access => "/access",
            Self::MyAccess => "/my-access",
        }
    }
}

#[derive(Clone)]
pub struct ShellUser {
    pub idle: u64,
    pub remaining: u64,
    pub lifetime: u64,
    pub continuity: String,
    pub name: String,
    /// Form token, bound to the vault chosen when the page was rendered.
    pub csrf: String,
}

/// The vault picked in the header, if any.
#[derive(Clone)]
pub struct ShellVault {
    pub name: String,
}

#[derive(Default, Clone)]
pub struct Shell {
    pub user: Option<ShellUser>,
    pub section: Option<Section>,
    pub vault: Option<ShellVault>,
    pub flash: Option<Flash>,
    /// `KEYRING_REQUIRE_REASON`, for the reason fields on forms.
    pub reason: ReasonAsk,
    /// `KEYRING_PASSWORD_POLICY`, for the help on password fields.
    pub password_policy: crate::password_policy::PasswordPolicy,
    /// `KEYRING_REQUIRE_OWNER`, for the owner field.
    pub require_owner: bool,
    /// Keyring emails an item's `notify` list when its value is read.
    pub reads_emailed: bool,
    /// And its owner (`KEYRING_NOTIFY_OWNER_ON_READ`).
    pub owner_emailed: bool,
    /// `KEYRING_SHARING` is on.
    pub sharing: bool,
    /// Step-up is on, so some steps ask for a new sign-in.
    pub step_up: bool,
    /// Visible notice for administrators when `KEYRING_EMERGENCY_ACCOUNT_OID`
    /// has signed in since this process started.
    pub emergency_notice: Option<String>,
    /// What this page is made for, to tell when it needs a new sign-in.
    request: Option<ForRequest>,
}

#[derive(Clone)]
struct ForRequest {
    session: std::sync::Arc<crate::auth::session::Session>,
    since: std::time::Instant,
    path: String,
}

/// What the reason fields on a form need to know.
#[derive(Default, Clone)]
pub struct ReasonAsk {
    pub require: crate::reason::RequireReason,
    /// `KEYRING_REASON_TICKET_PATTERN`, as written, when set.
    pub ticket_pattern: Option<String>,
}

impl ReasonAsk {
    pub fn from_config(config: &crate::config::Config) -> Self {
        Self {
            require: config.reason.require,
            ticket_pattern: config.reason.ticket.as_ref().map(|t| t.source().to_owned()),
        }
    }
}

impl Shell {
    pub fn anonymous() -> Self {
        Self::default()
    }

    pub fn for_session(session: &CurrentSession) -> Self {
        let vault = session.0.selected_vault();
        let (idle, remaining, lifetime) = session.0.browser_times();
        Self {
            user: Some(ShellUser {
                idle,
                remaining,
                lifetime,
                continuity: session.0.continuity.clone(),
                name: session.0.user.name.clone(),
                csrf: session.0.csrf_for(vault.as_deref()),
            }),
            vault: vault.map(|name| ShellVault { name }),
            ..Self::default()
        }
    }

    pub fn at(mut self, section: Section) -> Self {
        self.section = Some(section);
        self
    }

    /// Show `vault` (the one in the address) and render the form token for
    /// it, not for the vault last chosen in another tab.
    pub fn for_vault(mut self, vault: &str, session: &CurrentSession) -> Self {
        if let Some(user) = self.user.as_mut() {
            user.csrf = session.0.csrf_for(Some(vault));
        }
        self.vault = Some(ShellVault {
            name: vault.to_owned(),
        });
        self
    }

    /// `/v/<vault>` for links to this vault's pages, or empty when no vault
    /// is chosen. The name is checked to be letters, digits and hyphens
    /// before it gets here, so it needs no URL encoding.
    pub fn vault_prefix(&self) -> String {
        self.vault
            .as_ref()
            .map(|v| format!("/v/{}", v.name))
            .unwrap_or_default()
    }

    /// This page's own address, with its query. Empty when signed out.
    pub fn here(&self) -> &str {
        self.request.as_ref().map_or("", |r| r.path.as_str())
    }

    /// The vault's My access page. From an item's page it is told which item,
    /// so that what is turned on or asked for there leads back to it.
    pub fn my_access_path(&self) -> String {
        let page = format!("{}/my-access", self.vault_prefix());
        let from = self.vault.as_ref().zip(self.request.as_ref());
        match from.and_then(|(v, r)| crate::routes::access_request::item_page(&v.name, &r.path)) {
            Some(item) => format!("{page}?back={}", crate::auth::return_to::encode(&item)),
            None => page,
        }
    }

    /// Where a nav link goes. The vault-scoped sections go to the vault
    /// last used, or to `/vaults` to choose one when none is selected yet
    /// (`Audit` falls back to the across-vaults `/audit` page).
    pub fn nav_path(&self, section: &Section) -> String {
        let bare = section.path();
        match (&self.vault, section.is_vault_scoped()) {
            (Some(v), true) => format!("/v/{}{bare}", v.name),
            (None, true) if *section != Section::Audit => "/vaults".to_owned(),
            _ => bare.to_owned(),
        }
    }

    /// True when `s` is the open section, for `aria-current`.
    pub fn is_current(&self, s: &Section) -> bool {
        self.section == Some(*s)
    }

    /// The form token every form posts back. It is bound to the vault
    /// chosen when this page was rendered, so a form left open in one tab
    /// is refused after a vault switch in another.
    pub fn csrf(&self) -> &str {
        self.user
            .as_ref()
            .map(|u| u.csrf.as_str())
            .unwrap_or_default()
    }

    /// True when a form for a reveal or private key download should ask
    /// for a reason.
    pub fn asks_reason_to_reveal(&self) -> bool {
        self.reason.require != crate::reason::RequireReason::Off
    }

    /// True when a form that changes something should ask for a reason.
    pub fn asks_reason_to_change(&self) -> bool {
        self.reason.require == crate::reason::RequireReason::All
    }

    /// The ticket pattern, or empty when no ticket is asked for.
    pub fn ticket_pattern(&self) -> &str {
        self.reason.ticket_pattern.as_deref().unwrap_or_default()
    }

    /// Where to sign in again and come back, when something this page asked
    /// for was refused until then. The page itself may only have a word on a
    /// row. Signing out first would lose what the refusal asked for.
    pub fn sign_in_again(&self) -> Option<String> {
        let r = self.request.as_ref()?;
        r.session.sign_in_wanted_since(r.since).then(|| {
            crate::routes::error::NextStep::SignIn(r.path.clone())
                .link()
                .0
        })
    }

    /// Tells this session from another, for the idle notice of a tab left open.
    /// The start of its reference in the audit log, which is a keyed hash and
    /// says nothing of the cookie. Empty when signed out.
    pub fn session_tag(&self) -> &str {
        let r = self.request.as_ref();
        r.and_then(|r| r.session.audit_ref.get(..8)).unwrap_or("")
    }

    /// Come back to `path` after a new sign-in, not to this page's address:
    /// for a page that answers a form and can't be opened again by itself.
    pub fn coming_back_to(mut self, path: String) -> Self {
        if let Some(r) = self.request.as_mut() {
            r.path = path;
        }
        self
    }
}

/// Builds the shell from the request: the session if signed in, plus any
/// flash message.
impl<S: Send + Sync> FromRequestParts<S> for Shell {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let mut shell = match parts.extensions.get::<CurrentSession>() {
            Some(s) => Shell::for_session(s),
            None => Shell::anonymous(),
        };
        shell.flash = parts.extensions.get::<Flash>().cloned();
        shell.request = parts
            .extensions
            .get::<CurrentSession>()
            .map(|s| ForRequest {
                session: s.0.clone(),
                since: std::time::Instant::now(),
                path: parts
                    .extensions
                    .get::<axum::extract::OriginalUri>()
                    .map_or(&parts.uri, |u| &u.0)
                    .path_and_query()
                    .map_or_else(|| "/".into(), |p| p.as_str().to_owned()),
            });
        if let Some(state) = parts.extensions.get::<crate::AppState>() {
            let config = &state.config;
            shell.reason = ReasonAsk::from_config(config);
            shell.password_policy = config.password_policy;
            shell.require_owner = config.require_owner;
            if let Some(n) = &config.notify {
                shell.reads_emailed = n.types.contains(&NotifyType::WatchedReads);
                shell.owner_emailed = shell.reads_emailed && n.owner_on_read;
            }
            shell.sharing = config.sharing;
            shell.step_up = config.step_up.is_on();
            if shell.user.is_some()
                && let Some((at, count)) = state.emergency_usage()
            {
                let when = crate::audit::rfc3339_millis(at);
                shell.emergency_notice = Some(format!(
                    "The configured emergency account signed in to this Keyring instance (last at {when}, {count} time{} since start). Confirm authorisation, review logs and rotate its credentials after use.",
                    if count == 1 { "" } else { "s" }
                ));
            }
        }
        Ok(shell)
    }
}
