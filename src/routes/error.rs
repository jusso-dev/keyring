//! Plain-English error pages.
//!
//! Every failure a person can hit ends up as a [`Problem`]: a short heading,
//! one or two sentences on what happened, and where useful what to ask an
//! admin for. Raw Azure errors are never shown as-is.

use askama::Template;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use crate::auth::return_to;
use crate::azure::{AzureError, TokenError};
use crate::routes::assets::render;
use crate::routes::shell::Shell;

/// What the person was trying to do. Used to name the role they're missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    ListVaults,
    ReadSecrets,
    ManageSecrets,
    ReadCertificates,
    /// Download a certificate with its private key: needs certificate read
    /// and read access to its backing secret (a secret value).
    ExportCertificate,
    ManageCertificates,
    ReadKeys,
    ManageKeys,
    ReadAuditLogs,
}

impl Need {
    /// The Azure built-in role that allows this.
    pub fn role(self) -> &'static str {
        match self {
            Self::ListVaults => "Reader",
            Self::ReadSecrets => "Key Vault Secrets User",
            Self::ManageSecrets => "Key Vault Secrets Officer",
            // Smallest role first: Key Vault Reader can list and view
            // certificates but can't read any secret value.
            Self::ReadCertificates => "Key Vault Reader",
            // Certificate User has certificates/read and secrets/getSecret,
            // so it covers the backing secret on its own. It can also read
            // every other secret value at the scope it's given.
            Self::ExportCertificate => "Key Vault Certificate User",
            Self::ManageCertificates => "Key Vault Certificates Officer",
            Self::ReadKeys => "Key Vault Reader",
            Self::ManageKeys => "Key Vault Crypto Officer",
            Self::ReadAuditLogs => "Log Analytics Reader",
        }
    }

    /// Finishes the sentence "You don't have permission to ...".
    fn doing(self) -> &'static str {
        match self {
            Self::ListVaults => "see the vaults here",
            Self::ReadSecrets => "read secrets in this vault",
            Self::ManageSecrets => "change secrets in this vault",
            Self::ReadCertificates => "read certificates in this vault",
            Self::ExportCertificate => "download this certificate's private key",
            Self::ManageCertificates => "change certificates in this vault",
            Self::ReadKeys => "see keys in this vault",
            Self::ManageKeys => "change keys in this vault",
            Self::ReadAuditLogs => "read this vault's logs",
        }
    }

    /// Where the role needs to be granted.
    fn scope(self) -> &'static str {
        match self {
            Self::ListVaults => "the subscription or resource group",
            Self::ReadAuditLogs => "the Log Analytics workspace",
            _ => "this vault",
        }
    }

    pub(crate) fn uses_vault_rbac(self) -> bool {
        !matches!(self, Self::ListVaults | Self::ReadAuditLogs)
    }
}

/// What the error page offers as the next step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextStep {
    /// "Try again" back to this local path.
    Retry(String),
    /// "Sign in again", returning to this local path afterwards.
    SignIn(String),
    /// "Back to home".
    Home,
    /// A link with its own label, for when "Try again" would be wrong.
    Go { url: String, label: &'static str },
}

impl NextStep {
    /// Where the button goes, and what it says.
    pub fn link(&self) -> (String, &'static str) {
        match self {
            Self::Retry(p) => (p.clone(), "Try again"),
            Self::SignIn(p) => (
                format!("/auth/sign-in?return_to={}", return_to::encode(p)),
                "Sign in again",
            ),
            Self::Home => ("/".to_owned(), "Back to home"),
            Self::Go { url, label } => (url.clone(), label),
        }
    }

    /// "Choose another vault", for pages where the chosen vault is the
    /// problem.
    pub fn other_vault() -> Self {
        Self::Go {
            url: "/vaults".into(),
            label: "Choose another vault",
        }
    }
}

/// A failure, ready to show to a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub status: StatusCode,
    pub heading: &'static str,
    pub message: String,
    /// More detail, or what to ask an admin for, if anything.
    pub admin_hint: Option<String>,
    /// True when `admin_hint` names a role to ask for. Shown as "What to
    /// ask for:"; any other hint is shown as "Details:".
    pub hint_is_role: bool,
    pub next: NextStep,
    /// Smaller links shown beside the main button.
    pub also: Vec<NextStep>,
    /// Set on a Key Vault RBAC refusal (`ForbiddenByRbac`) that names a
    /// role, so the PIM layer can look for an eligible assignment of it.
    /// See `crate::routes::pim`.
    pub pim_need: Option<Need>,
    /// "Activate" for that role, when the person is eligible for it.
    pub offer: Option<Offer>,
    pub open: Option<OpenByName>,
    /// "Request access" for that role, when no PIM eligibility is offered
    /// and access requests are on (#258): the form, a local path.
    pub request: Option<Offer>,
}

/// "Open it by its name", on the page for a list that can't be read. A role
/// can be on a single item, such as a secret someone shared, and then the
/// list is refused and the item isn't.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenByName {
    /// `secret`, `certificate` or `key`.
    pub noun: &'static str,
    /// The list itself, which sends a name on to its item.
    pub action: String,
    /// What was typed isn't a name Key Vault allows.
    pub bad_name: bool,
}

/// An offer to turn on an eligible PIM role, shown beside "What to ask for".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// The role's name, as the page names it.
    pub role: &'static str,
    /// The activation form, a local path.
    pub url: String,
}

impl Problem {
    pub fn new(status: StatusCode, heading: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            heading,
            message: message.into(),
            admin_hint: None,
            hint_is_role: false,
            next: NextStep::Home,
            also: Vec::new(),
            pim_need: None,
            offer: None,
            open: None,
            request: None,
        }
    }

    /// Extra detail shown under "Details:".
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.admin_hint = Some(hint.into());
        self.hint_is_role = false;
        self
    }

    /// The role to ask an admin for, shown under "What to ask for:".
    pub fn with_role_hint(mut self, hint: impl Into<String>) -> Self {
        self.admin_hint = Some(hint.into());
        self.hint_is_role = true;
        self
    }

    pub fn with_also(mut self, also: NextStep) -> Self {
        self.also.push(also);
        self
    }

    pub fn with_next(mut self, next: NextStep) -> Self {
        self.next = next;
        self
    }

    /// Say what to open next, when trying again would end the same way.
    pub fn leading_to(self, path: &str, label: &'static str) -> Self {
        self.with_next(NextStep::Go {
            url: return_to::sanitise(Some(path)),
            label,
        })
    }

    /// Point "Try again" or "Sign in again" back at this path. A
    /// [`NextStep::Go`] link is kept as it is.
    pub fn returning_to(mut self, path: &str) -> Self {
        let path = return_to::sanitise(Some(path));
        self.next = match self.next {
            NextStep::SignIn(_) => NextStep::SignIn(path),
            NextStep::Retry(_) | NextStep::Home => NextStep::Retry(path),
            go @ NextStep::Go { .. } => go,
        };
        self
    }

    pub fn not_found() -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "Page not found",
            "There's nothing at this address. Check the link, or start again from the home page.",
        )
    }

    /// The page needs the vault's own entry in Azure, and Resource Graph
    /// doesn't list it for this person. That isn't "it doesn't exist": Key
    /// Vault Secrets User, for one, gives no right to read the vault itself.
    pub fn vault_not_listed(vault: &str) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "Azure doesn't list this vault for you",
            format!(
                "This page has to look {vault} up in Azure, and your account can't see it there. You may have a role on what's in it and none on the vault itself, or there may be no such vault."
            ),
        )
        .with_role_hint("Ask your admin for the Reader role on the vault, its resource group or its subscription. Reader doesn't give access to anything in the vault.")
        .with_next(NextStep::Go {
            url: format!("/v/{vault}/secrets"),
            label: "Open its secrets",
        })
    }

    /// The form's hidden token didn't match the session, or was rendered
    /// for another vault.
    pub fn stale_form() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "That didn't go through",
            "The page was out of date, so nothing was changed. This happens if you have signed in again since you opened it, perhaps in another tab. Go back, refresh the page and try again.",
        )
    }

    /// The form was made for one vault and sent to the address of another. Tabs
    /// on two vaults don't do that: each form goes to its own.
    pub fn vault_changed(form_vault: &str) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "That form is for another vault",
            format!(
                "It was made for {form_vault} and sent to a different vault, so nothing was changed. Open the page again and try from there."
            ),
        )
    }

    /// A change was sent and Key Vault gave no clear answer (see
    /// [`AzureError::may_have_applied`]). It may have worked, so this sends
    /// the person to `check`, a local path that shows whether it did, and
    /// never back to the form to do it twice.
    pub fn in_doubt(check: &str) -> Self {
        Self::new(
            StatusCode::BAD_GATEWAY,
            "Keyring can't tell if that worked",
            "Key Vault didn't give a clear answer, so the change may or may not have been made. Check before you try again. If nothing changed, you may need to wait up to 5 minutes, because Keyring holds the item in case the first change is still going through.",
        )
        .with_next(NextStep::Go {
            url: return_to::sanitise(Some(check)),
            label: "Check it now",
        })
    }

    /// Map a failed Azure call. `need` says what the person was doing, so a
    /// 403 can name the missing role.
    pub fn from_azure(err: &AzureError, need: Need) -> Self {
        match err {
            // The audit view is the only page that needs Log Analytics, so a
            // consent failure there is most likely that one permission.
            AzureError::Token(TokenError::ConsentNeeded) if need == Need::ReadAuditLogs => {
                Self::from_token(&TokenError::ConsentNeeded).with_hint(
                    "Ask your admin to add the delegated permission Log Analytics API, Data.Read, to the Keyring app registration and grant admin consent.",
                )
            }
            AzureError::Token(t) => Self::from_token(t),
            AzureError::Status {
                status,
                code,
                message,
                ..
            } => Self::from_status(*status, code.as_deref(), message.as_deref(), need),
            e @ AzureError::Network(_) if need.uses_vault_rbac() && e.cut_short() => Self::new(
                StatusCode::BAD_GATEWAY,
                "The vault didn't finish answering",
                "Keyring reached the vault, and its answer didn't come in time or broke off. Wait a moment and try again.",
            )
            .with_next(NextStep::Retry("/".into()))
            .with_also(NextStep::other_vault()),
            // A vault call that can't connect is usually a vault that only
            // accepts private traffic, with Keyring outside that network.
            AzureError::Network(_) if need.uses_vault_rbac() => Self::new(
                StatusCode::BAD_GATEWAY,
                "Can't reach this vault",
                "Keyring couldn't connect to the vault. There may be no vault with this name, or it may only accept connections from a private network that Keyring isn't on.",
            )
            .with_hint("Ask your admin whether the vault has public access turned off. If so, Keyring needs to run in a network that can reach the vault's private endpoint, with private DNS for privatelink.vaultcore.azure.net. Keyring's private vault guide explains the setup.")
            .with_next(NextStep::Retry("/".into()))
            .with_also(NextStep::other_vault()),
            AzureError::Network(_) => Self::new(
                StatusCode::BAD_GATEWAY,
                "Can't reach Azure",
                "Keyring couldn't get an answer from Azure. Wait a moment and try again.",
            )
            .with_next(NextStep::Retry("/".into())),
            AzureError::Unreadable => Self::new(
                StatusCode::BAD_GATEWAY,
                "Azure sent an answer Keyring didn't understand",
                "Try again. If it keeps happening, let whoever runs Keyring know.",
            )
            .with_next(NextStep::Retry("/".into())),
        }
    }

    pub fn from_token(err: &TokenError) -> Self {
        match err {
            TokenError::SignInAgain | TokenError::WantsMore { .. } => Self::new(
                StatusCode::UNAUTHORIZED,
                "Please sign in again",
                "Your organisation wants you to sign in again before carrying on, for example to check a second factor.",
            )
            .with_next(NextStep::SignIn("/".into())),
            // Asked for MFA and still refused: another "Sign in again"
            // would only loop.
            TokenError::MfaStillNeeded { code } => Self::new(
                StatusCode::FORBIDDEN,
                "Entra ID keeps asking for a stronger sign-in",
                "Keyring asked Microsoft for multi-factor authentication when you signed in, but Entra ID still won't let Keyring reach Azure for you. Signing in again here won't change that.",
            )
            .with_hint(format!(
                "Sign in to the Azure portal (portal.azure.com) once with multi-factor authentication, then come back. If that doesn't help, ask your admin to check the Conditional Access policy for Azure management. Microsoft gave the code {code}."
            ))
            // A fixed link home: `returning_to` would turn `Home` into
            // "Try again" on the page that just failed.
            .with_next(NextStep::Go {
                url: "/".into(),
                label: "Back to home",
            }),
            TokenError::ConsentNeeded => Self::new(
                StatusCode::FORBIDDEN,
                "Your organisation needs to approve Keyring",
                "Keyring isn't allowed to reach Azure for you yet.",
            )
            .with_hint("Ask your admin to grant admin consent for the Keyring app registration in Entra ID."),
            // As the sign-in page says it.
            TokenError::PolicyNotMet { code } => Self::new(
                StatusCode::FORBIDDEN,
                "Your organisation's sign-in rules weren't met",
                "Entra ID didn't let Keyring reach Azure for you, for example because of the device or place you're signing in from. Signing in again won't change that.",
            )
            .with_hint(format!(
                "Ask your admin which Conditional Access policy applies. Entra ID gave the code {code}."
            ))
            .with_next(NextStep::Go {
                url: "/".into(),
                label: "Back to home",
            }),
            TokenError::Refused { code } => Self::new(
                StatusCode::BAD_GATEWAY,
                "Microsoft sign-in said no",
                "Entra ID wouldn't let Keyring act for you.",
            )
            .with_hint(format!(
                "Ask your admin to check the Keyring app registration. Entra ID gave the code {code}."
            )),
            TokenError::OwnIdentity(_) => Self::new(
                StatusCode::BAD_GATEWAY,
                "Keyring couldn't sign in as itself",
                "Keyring proves who it is to Entra ID with a managed identity, and couldn't get its token. Nothing is wrong with your sign-in.",
            )
            .with_hint("Let whoever runs Keyring know. The identity named in KEYRING_MANAGED_IDENTITY_CLIENT_ID has to be assigned to it.")
            .with_next(NextStep::Retry("/".into())),
            TokenError::Unreachable(_) => Self::new(
                StatusCode::BAD_GATEWAY,
                "Can't reach Microsoft sign-in",
                "Keyring couldn't reach Entra ID. Wait a moment and try again.",
            )
            .with_next(NextStep::Retry("/".into())),
        }
    }

    /// `message` is Azure's own text. It is only checked for a known
    /// phrase, never shown or logged.
    fn from_status(status: u16, code: Option<&str>, message: Option<&str>, need: Need) -> Self {
        let code = code.unwrap_or_default();
        match status {
            // The client has asked once more with a new token by now, and one
            // that wants more of the sign-in says so with a challenge.
            401 => Self::new(
                StatusCode::UNAUTHORIZED,
                "Azure didn't accept your sign-in",
                "Keyring asked again with a new token and got the same answer. Signing in again may help. If it doesn't, the vault may belong to another organisation than the one you sign in to, and Keyring can't open it.",
            )
            .with_next(NextStep::SignIn("/".into()))
            .with_also(NextStep::other_vault()),
            403 if code == "SecretDisabled" || code == "KeyDisabled" || code == "CertificateDisabled" => Self::new(
                StatusCode::FORBIDDEN,
                "This item is disabled",
                "Key Vault won't hand out a disabled item. Enable it first, then try again.",
            ),
            403 if code == "ForbiddenByFirewall" || code == "ForbiddenByConnection" => Self::new(
                StatusCode::FORBIDDEN,
                "This vault is blocked from here",
                "The vault only accepts connections from certain networks, and Keyring isn't on one of them.",
            )
            .with_hint("Ask your admin to allow Keyring through the vault's firewall, or to set up a private endpoint."),
            403 => {
                let mut hint = format!(
                    "Ask your admin for the {} role on {}.",
                    need.role(),
                    need.scope()
                );
                if need.uses_vault_rbac() {
                    hint.push_str(
                        " If the vault still uses access policies, ask for an access policy that allows this instead.",
                    );
                }
                let mut p = Self::new(
                    StatusCode::FORBIDDEN,
                    "You don't have access",
                    format!("You don't have permission to {}.", need.doing()),
                )
                .with_role_hint(hint);
                if need.uses_vault_rbac() && code.eq_ignore_ascii_case("ForbiddenByRbac") {
                    p.pim_need = Some(need);
                }
                p
            }
            404 => Self::new(
                StatusCode::NOT_FOUND,
                "Not found",
                "Keyring couldn't find that. It may have been deleted or renamed.",
            ),
            409 if is_deleted_but_recoverable(code, message) => Self::new(
                StatusCode::CONFLICT,
                "A deleted item has this name",
                "A deleted item with this name can still be recovered, so the name can't be used yet. Recover the deleted one, or pick another name.",
            ),
            409 => Self::new(
                StatusCode::CONFLICT,
                "Key Vault couldn't do that right now",
                "Key Vault refused because the item is changing or in a conflicting state. Try again.",
            )
            .with_next(NextStep::Retry("/".into())),
            429 => Self::new(
                StatusCode::TOO_MANY_REQUESTS,
                "Azure asked Keyring to slow down",
                if need.uses_vault_rbac() {
                    "Too many requests went to this vault at once. Wait a minute, then try again."
                } else {
                    "Azure had too many requests at once. Wait a minute, then try again."
                },
            )
            .with_next(NextStep::Retry("/".into())),
            500..=599 => Self::new(
                StatusCode::BAD_GATEWAY,
                "Azure had a problem",
                "Azure couldn't finish the request. Wait a moment and try again.",
            )
            .with_next(NextStep::Retry("/".into())),
            _ => Self::new(
                StatusCode::BAD_GATEWAY,
                "That didn't work",
                "Azure turned the request down.",
            )
            .with_hint(format!("Azure gave status {status} {code}.").trim_end().replace(" .", ".")),
        }
    }
}

/// Longest piece of Key Vault's own message shown on a page.
pub const MAX_AZURE_MESSAGE: usize = 500;

/// Key Vault's own reason for refusing a write, to show under the form it
/// came from. Only for a 400, where the message names the field and the
/// rule. Cut to [`MAX_AZURE_MESSAGE`] characters. Templates escape it as
/// text. Never log it.
pub fn rejection_message(err: &AzureError) -> Option<String> {
    match err {
        AzureError::Status {
            status: 400,
            message: Some(m),
            ..
        } => {
            let m = m.trim();
            if m.is_empty() {
                return None;
            }
            let mut out: String = m.chars().take(MAX_AZURE_MESSAGE).collect();
            if m.chars().count() > MAX_AZURE_MESSAGE {
                out.push_str("...");
            }
            Some(out)
        }
        _ => None,
    }
}

/// Key Vault answers a write to the name of a soft-deleted item with 409.
/// The outer code is `Conflict`; the inner one, where sent, is
/// `ObjectIsDeletedButRecoverable`, and the message says the item "is
/// currently in a deleted but recoverable state". Other conflicts, such as
/// an item that is still being deleted or recovered, use other wording.
/// <https://learn.microsoft.com/azure/key-vault/general/soft-delete-overview>
/// A 409 because a deleted item of that name is still kept.
pub(crate) fn is_deleted_name(err: &AzureError) -> bool {
    matches!(
        err,
        AzureError::Status { code: Some(code), message, .. }
            if is_deleted_but_recoverable(code, message.as_deref())
    )
}

fn is_deleted_but_recoverable(code: &str, message: Option<&str>) -> bool {
    code.eq_ignore_ascii_case("ObjectIsDeletedButRecoverable")
        || (code.eq_ignore_ascii_case("Conflict")
            && message.is_some_and(|m| {
                m.to_ascii_lowercase()
                    .contains("deleted but recoverable state")
            }))
}

#[derive(Template)]
#[template(path = "error.html")]
struct ErrorPage<'a> {
    shell: Shell,
    problem: &'a Problem,
    next_url: String,
    next_label: &'static str,
    also: Vec<(String, &'static str)>,
}

/// A [`Problem`] with the page chrome to show it in.
#[derive(Clone)]
pub struct PageError {
    pub shell: Shell,
    pub problem: Problem,
}

impl PageError {
    pub fn new(shell: Shell, problem: Problem) -> Self {
        Self { shell, problem }
    }
}

impl IntoResponse for PageError {
    fn into_response(self) -> Response {
        let (next_url, next_label) = self.problem.next.link();
        // A refusal that could be lifted by turning on a PIM role is kept
        // on the response for `routes::pim::offer_layer` to look at.
        let pending = (self.problem.pim_need.is_some()
            && self.problem.offer.is_none()
            && self.problem.request.is_none())
        .then(|| crate::routes::pim::OfferPending(Box::new(self.clone())));
        let page = ErrorPage {
            shell: self.shell,
            problem: &self.problem,
            next_url,
            next_label,
            also: self.problem.also.iter().map(NextStep::link).collect(),
        };
        let mut res = (self.problem.status, render(&page)).into_response();
        if let Some(p) = pending {
            res.extensions_mut().insert(p);
        }
        res
    }
}

/// A response that ends a handler early, boxed so `Result<_, Halt>` stays
/// small. Lets handlers use `?` on checks that produce a page.
pub struct Halt(Box<Response>);

impl IntoResponse for Halt {
    fn into_response(self) -> Response {
        *self.0
    }
}

impl From<PageError> for Halt {
    fn from(e: PageError) -> Self {
        Self(Box::new(e.into_response()))
    }
}

impl From<Response> for Halt {
    fn from(r: Response) -> Self {
        Self(Box::new(r))
    }
}

/// What most page handlers return.
pub type PageResult = Result<Response, Halt>;

#[cfg(test)]
mod tests {
    use super::*;

    fn status(code: u16, azure_code: &str) -> AzureError {
        AzureError::Status {
            status: code,
            code: Some(azure_code.into()),
            message: Some("raw Azure text".into()),
            inner_message: None,
        }
    }

    #[test]
    fn forbidden_names_the_missing_role() {
        let p = Problem::from_azure(&status(403, "Forbidden"), Need::ManageSecrets);
        assert_eq!(p.status, StatusCode::FORBIDDEN);
        assert_eq!(
            p.message,
            "You don't have permission to change secrets in this vault."
        );
        let hint = p.admin_hint.unwrap();
        assert!(hint.contains("Key Vault Secrets Officer role on this vault"));
        assert!(hint.contains("access policies"));
    }

    #[test]
    fn forbidden_on_vault_list_points_at_subscription() {
        let p = Problem::from_azure(&status(403, "AuthorizationFailed"), Need::ListVaults);
        let hint = p.admin_hint.unwrap();
        assert!(hint.contains("Reader role on the subscription or resource group"));
        assert!(!hint.contains("access policies"));
    }

    #[test]
    fn only_rbac_refusals_on_vault_contents_look_for_pim() {
        let p = Problem::from_azure(&status(403, "ForbiddenByRbac"), Need::ReadSecrets);
        assert_eq!(p.pim_need, Some(Need::ReadSecrets));
        for (code, need) in [
            ("ForbiddenByPolicy", Need::ReadSecrets),
            ("Forbidden", Need::ManageKeys),
            ("ForbiddenByRbac", Need::ListVaults),
            ("ForbiddenByRbac", Need::ReadAuditLogs),
            ("ForbiddenByFirewall", Need::ReadSecrets),
        ] {
            assert_eq!(
                Problem::from_azure(&status(403, code), need).pim_need,
                None,
                "{code}"
            );
        }
    }

    #[test]
    fn certificate_hints_name_the_smallest_role() {
        let p = Problem::from_azure(&status(403, "Forbidden"), Need::ReadCertificates);
        let hint = p.admin_hint.unwrap();
        assert!(hint.contains("Key Vault Reader role on this vault"));
        assert!(!hint.contains("Certificate User"));
        let p = Problem::from_azure(&status(403, "Forbidden"), Need::ExportCertificate);
        let hint = p.admin_hint.unwrap();
        assert!(hint.contains("Key Vault Certificate User role on this vault"));
        assert!(!hint.contains("Secrets User"));
    }

    #[test]
    fn audit_consent_names_the_log_analytics_permission() {
        let consent = AzureError::Token(TokenError::ConsentNeeded);
        let p = Problem::from_azure(&consent, Need::ReadAuditLogs);
        assert_eq!(p.heading, "Your organisation needs to approve Keyring");
        assert!(
            p.admin_hint
                .unwrap()
                .contains("Log Analytics API, Data.Read")
        );
        let p = Problem::from_azure(&consent, Need::ReadSecrets);
        assert!(!p.admin_hint.unwrap().contains("Log Analytics"));
    }

    #[test]
    fn firewall_blocks_get_their_own_message() {
        let p = Problem::from_azure(&status(403, "ForbiddenByFirewall"), Need::ReadSecrets);
        assert_eq!(p.heading, "This vault is blocked from here");
    }

    #[test]
    fn maps_each_status() {
        let cases = [
            (401, StatusCode::UNAUTHORIZED),
            (404, StatusCode::NOT_FOUND),
            (409, StatusCode::CONFLICT),
            (429, StatusCode::TOO_MANY_REQUESTS),
            (503, StatusCode::BAD_GATEWAY),
            (400, StatusCode::BAD_GATEWAY),
        ];
        for (code, expected) in cases {
            let p = Problem::from_azure(&status(code, "X"), Need::ReadSecrets);
            assert_eq!(p.status, expected, "{code}");
            // Azure's own message never reaches the page.
            assert!(!p.message.contains("raw Azure text"));
            assert!(!p.admin_hint.unwrap_or_default().contains("raw Azure text"));
        }
    }

    #[test]
    fn conflicts_are_told_apart_by_key_vault_code() {
        // Real Key Vault wording for a write to a soft-deleted name.
        let deleted = AzureError::Status {
            status: 409,
            code: Some("Conflict".into()),
            message: Some("Secret db is currently in a deleted but recoverable state, and its name cannot be reused; in this state, the secret can only be recovered or purged.".into()),
            inner_message: None,
        };
        let p = Problem::from_azure(&deleted, Need::ManageSecrets);
        assert_eq!(p.heading, "A deleted item has this name");
        assert!(p.message.contains("can still be recovered"));
        let p = Problem::from_azure(
            &status(409, "ObjectIsDeletedButRecoverable"),
            Need::ManageKeys,
        );
        assert_eq!(p.heading, "A deleted item has this name");
        // Anything else is a general conflict, with no talk of names.
        for code in ["Conflict", "ObjectIsBeingDeleted", "X"] {
            let p = Problem::from_azure(&status(409, code), Need::ManageSecrets);
            assert_eq!(p.status, StatusCode::CONFLICT, "{code}");
            assert_eq!(
                p.message,
                "Key Vault refused because the item is changing or in a conflicting state. Try again.",
                "{code}"
            );
            assert!(!p.message.contains("name"));
            assert!(matches!(p.next, NextStep::Retry(_)));
        }
    }

    #[test]
    fn only_role_hints_are_labelled_as_requests() {
        let p = Problem::from_azure(&status(403, "Forbidden"), Need::ReadSecrets);
        assert!(p.hint_is_role);
        let p = Problem::from_azure(&status(400, "BadParameter"), Need::ReadSecrets);
        assert_eq!(
            p.admin_hint.as_deref(),
            Some("Azure gave status 400 BadParameter.")
        );
        assert!(!p.hint_is_role);
        let p = Problem::from_azure(&AzureError::Network("x".into()), Need::ReadSecrets);
        assert!(!p.hint_is_role);
    }

    #[test]
    fn go_keeps_its_own_label_and_target() {
        let step = NextStep::Go {
            url: "/certificates/web".into(),
            label: "Open the certificate",
        };
        let p = Problem::not_found()
            .with_next(step.clone())
            .returning_to("/secrets/web");
        assert_eq!(p.next, step);
        assert_eq!(
            p.next.link(),
            ("/certificates/web".to_owned(), "Open the certificate")
        );
        let p = Problem::from_azure(&AzureError::Network("x".into()), Need::ReadSecrets);
        assert_eq!(p.also, [NextStep::other_vault()]);
    }

    #[test]
    fn network_and_token_errors() {
        // One that took the connection isn't on a network of its own.
        let p = Problem::from_azure(&AzureError::Network("x".into()), Need::ReadSecrets);
        assert_eq!(p.heading, "The vault didn't finish answering");
        assert_eq!(p.admin_hint, None);
        let nothing = AzureError::Network(crate::azure::client::NetworkFailure::unreachable());
        let p = Problem::from_azure(&nothing, Need::ReadSecrets);
        assert_eq!(p.heading, "Can't reach this vault");
        assert!(
            p.admin_hint
                .unwrap()
                .contains("privatelink.vaultcore.azure.net")
        );
        let p = Problem::from_azure(&AzureError::Network("x".into()), Need::ListVaults);
        assert_eq!(p.heading, "Can't reach Azure");
        let p = Problem::from_azure(
            &AzureError::Token(TokenError::SignInAgain),
            Need::ReadSecrets,
        );
        assert!(matches!(p.next, NextStep::SignIn(_)));
        let p = Problem::from_token(&TokenError::ConsentNeeded);
        assert!(p.admin_hint.unwrap().contains("admin consent"));
    }

    #[test]
    fn returning_to_keeps_kind_and_blocks_open_redirects() {
        let p = Problem::from_token(&TokenError::SignInAgain).returning_to("/secrets?q=a");
        assert_eq!(p.next, NextStep::SignIn("/secrets?q=a".into()));
        let p = Problem::not_found().returning_to("https://evil.example");
        assert_eq!(p.next, NextStep::Retry("/".into()));
    }

    #[test]
    fn rejection_message_only_for_400_and_capped() {
        assert_eq!(
            rejection_message(&status(400, "BadParameter")).as_deref(),
            Some("raw Azure text")
        );
        for code in [401, 403, 404, 409, 500] {
            assert_eq!(rejection_message(&status(code, "X")), None, "{code}");
        }
        let long = AzureError::Status {
            status: 400,
            code: None,
            message: Some("é".repeat(800)),
            inner_message: Some("internal nested detail".into()),
        };
        let m = rejection_message(&long).unwrap();
        assert_eq!(m.chars().count(), MAX_AZURE_MESSAGE + 3);
        assert!(m.ends_with("..."));
        assert!(!m.contains("internal nested detail"));
        let blank = AzureError::Status {
            status: 400,
            code: None,
            message: Some("  ".into()),
            inner_message: None,
        };
        assert_eq!(rejection_message(&blank), None);
    }

    #[test]
    fn copy_has_no_em_dashes() {
        let all = [
            Problem::not_found(),
            Problem::stale_form(),
            Problem::vault_changed("kv-prod"),
            Problem::from_token(&TokenError::SignInAgain),
            Problem::from_token(&TokenError::ConsentNeeded),
            Problem::from_token(&TokenError::MfaStillNeeded { code: "x".into() }),
            Problem::from_token(&TokenError::Refused { code: "x".into() }),
            Problem::from_token(&TokenError::Unreachable("x".into())),
        ];
        for p in all {
            assert!(!p.message.contains('\u{2014}'));
            assert!(!p.heading.contains('\u{2014}'));
        }
    }
}
