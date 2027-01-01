//! Access request emails (#258): a person refused by Key Vault asks the
//! vault's owners for a role, and Keyring emails them. Keyring keeps no
//! request and grants nothing.
//!
//! - **Recipients.** The vault's `keyring-owners` ARM tag, read as the
//!   person from Resource Graph, or `KEYRING_NOTIFY_ADMINS` when it has
//!   none or can't be read; and a copy to the requester's own sign-in name
//!   from the verified session, when it is one plain address. Never an
//!   address from the form. The sender's allow-list and per-mailbox rate
//!   limit apply to every one.
//! - **What is in it.** Fixed text; the role's name from Keyring's own
//!   list; the vault and item, which passed Key Vault's naming rules; the
//!   requester's sign-in name; and the reason and ticket only when a mail
//!   client couldn't turn them into a link ([`is_quotable`],
//!   [`ticket_is_quotable`]). Otherwise the email says one was given and
//!   is in Keyring's audit log. Each outside value sits alone in its own
//!   labelled field, cleaned of control and invisible characters, capped,
//!   and escaped in the HTML part.
//! - **Links.** Built only from `APP_BASE_URL` and the portal's fixed
//!   host, with the vault's ARM resource ID from Resource Graph after it
//!   passed [`crate::notify::expiry::checked_topic`].
//! - **Limit.** One request per person, vault and role an hour
//!   ([`RequestLimit`]), on top of the sender's per-mailbox limit.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::clean_line;

/// The Azure portal, the one host an access request email links to
/// besides Keyring itself.
pub const PORTAL: &str = "https://portal.azure.com";

/// The portal's list of Key Vaults, for when the vault's resource ID
/// couldn't be read.
pub const PORTAL_VAULTS: &str = "https://portal.azure.com/#browse/Microsoft.KeyVault%2Fvaults";

/// One request per person, vault and role in this window.
pub const WINDOW: Duration = Duration::from_secs(3600);

/// Most person, vault and role entries tracked at once.
pub const MAX_ENTRIES: usize = 10_000;

/// Longest ticket shown when no `KEYRING_REASON_TICKET_PATTERN` is set.
pub const MAX_PLAIN_TICKET: usize = 32;

/// Characters a mail client may read as a full stop in a host name.
const DOTS: [char; 8] = [
    '.', '\u{3002}', '\u{FF0E}', '\u{FF61}', '\u{2024}', '\u{FE52}', '\u{0701}', '\u{0702}',
];
/// True for a full stop, a look-alike, or a character that Unicode's
/// compatibility folding ends with one or turns into several: the numbers
/// with a full stop (`⒈`), `㏇` (`Co.`), `㏂` and `㏘` (`a.m.`, `p.m.`), and
/// the two and three dot leaders.
fn is_dot(c: char) -> bool {
    DOTS.contains(&c)
        || matches!(
            c,
            '\u{2488}'
                ..='\u{249B}'
                    | '\u{1F100}'
                    | '\u{33C7}'
                    | '\u{33C2}'
                    | '\u{33D8}'
                    | '\u{2025}'
                    | '\u{2026}'
                    | '\u{FE19}'
                    | '\u{FE30}'
        )
}
/// Characters that may stand in for a colon.
const COLONS: [char; 6] = [
    ':', '\u{FF1A}', '\u{FE55}', '\u{A789}', '\u{2236}', '\u{FE13}',
];
/// Characters that may stand in for an at sign.
const ATS: [char; 3] = ['@', '\u{FF20}', '\u{FE6B}'];
/// Characters that may stand in for a slash or backslash.
const SLASHES: [char; 7] = [
    '/', '\\', '\u{FF0F}', '\u{FF3C}', '\u{2215}', '\u{29F8}', '\u{FE68}',
];

/// True when `text` holds nothing a mail client could turn into a link,
/// so it can be quoted in an email from Keyring's own domain. Strict and
/// conservative, so ordinary text such as "e.g." or "v1.2" is withheld
/// too:
///
/// - no `@` (an address), or a look-alike;
/// - no full stop, or a look-alike, with a letter or digit straight after
///   it (`word.tld`, `www.x`, `10.0.0.1`, `example。com`);
/// - no colon, or a look-alike, with anything but white space after it
///   (`https:`, `mailto:x`, `host:8080`);
/// - no two slashes or backslashes in a row (`//host`, `\\server`);
/// - no phone number, which a phone's mail app dials when tapped.
pub fn is_quotable(text: &str) -> bool {
    no_address(text) && !has_phone_number(text)
}

/// Fewest digits together that a mail app may take for a phone number.
const PHONE_DIGITS: usize = 7;

/// Seven digits or more with nothing but a phone number's punctuation between
/// them. Not a date as Keyring writes it, nor digits that run on from a
/// letter, as in `INC0012345`.
fn has_phone_number(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let is_digit = |i: usize| chars.get(i).is_some_and(|c| c.is_numeric());
    let is_date = |i: usize| {
        let shape = [4, 7].iter().all(|n| chars.get(i + n) == Some(&'-'));
        let digits = [0, 1, 2, 3, 5, 6, 8, 9].iter().all(|n| is_digit(i + n));
        shape && digits && !is_digit(i + 10)
    };
    let mut together = 0;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_numeric() {
            let starts = i == 0 || !chars[i - 1].is_numeric();
            if starts && is_date(i) {
                (together, i) = (0, i + 10);
                continue;
            }
            if starts && i > 0 && chars[i - 1].is_alphabetic() {
                // Part of a word: pass over all of it.
                together = 0;
                while is_digit(i) {
                    i += 1;
                }
                continue;
            }
            together += 1;
            if together >= PHONE_DIGITS {
                return true;
            }
        } else if c.is_alphabetic() {
            together = 0;
        }
        i += 1;
    }
    false
}

fn no_address(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    for (i, c) in chars.iter().enumerate() {
        let next = chars.get(i + 1).copied();
        if ATS.contains(c) {
            return false;
        }
        if is_dot(*c) && next.is_some_and(char::is_alphanumeric) {
            return false;
        }
        if COLONS.contains(c) && next.is_some_and(|n| !n.is_whitespace()) {
            return false;
        }
        if SLASHES.contains(c) && next.is_some_and(|n| SLASHES.contains(&n)) {
            return false;
        }
    }
    true
}

/// True when a ticket can be quoted. With `KEYRING_REASON_TICKET_PATTERN`
/// set, the ticket has already matched it; otherwise it must be 1 to
/// [`MAX_PLAIN_TICKET`] of letters, digits, `-`, `_`, `#` and `/`. Either
/// way it must hold no address, as for [`is_quotable`], so a loose pattern such
/// as `.*` can't put a link in an email. A ticket may be a long number.
pub fn ticket_is_quotable(ticket: &str, pattern_set: bool) -> bool {
    let shape = pattern_set
        || ((1..=MAX_PLAIN_TICKET).contains(&ticket.len())
            && ticket
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'#' | b'/')));
    shape && no_address(ticket)
}

const ACCESS_FOOTER: &str = "Sent by Keyring (access-requests notices). The person who asked gets their own copy. Keyring never puts a secret value in an email.";

/// What an access request email is about. Every field must already be
/// checked: see the module notes.
#[derive(Debug, Clone)]
pub struct Request<'a> {
    /// The requester's sign-in name, from the verified session.
    pub requester: &'a str,
    /// The role's name, from Keyring's own list.
    pub role: &'static str,
    /// A checked vault name.
    pub vault: &'a str,
    /// `secret db-password`, or `None` for the whole vault.
    pub item: Option<(&'static str, &'a str)>,
    /// The cleaned reason.
    pub reason: &'a str,
    /// The checked ticket, if one was given.
    pub ticket: Option<&'a str>,
    /// `KEYRING_REASON_TICKET_PATTERN` is set.
    pub ticket_pattern: bool,
    /// When, already formatted.
    pub when: &'a str,
    /// The vault's ARM resource ID, already checked, if it was read.
    pub vault_id: Option<&'a str>,
    /// `APP_BASE_URL`.
    pub base_url: &'a str,
    /// Why whoever gets it does.
    pub sent_to: SentTo,
    /// `KEYRING_SHARING` is on, so an owner can grant some requests from
    /// Keyring. See [`shareable`].
    pub sharing: bool,
}

/// Can Keyring's Share give what was asked for? It gives Key Vault Secrets
/// User on one secret, until a date, when sharing is on.
#[must_use]
pub fn shareable(sharing: bool, role: &str, item: Option<&str>) -> bool {
    sharing && role == SECRETS_USER && item == Some("secret")
}

const SECRETS_USER: &str = "Key Vault Secrets User";

/// Who an access request goes to, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SentTo {
    /// The people the vault's `keyring-owners` tag names.
    Owners,
    /// The admins: the tag names nobody Keyring may email.
    AdminsNoOwner,
    /// The admins: the tag couldn't be read, so it may name someone.
    AdminsNotRead,
}

impl SentTo {
    fn why(self) -> &'static str {
        match self {
            Self::Owners => "You get this because the vault's keyring-owners tag names you.",
            Self::AdminsNoOwner => {
                "You get this because you are one of Keyring's admins, and the vault's keyring-owners tag names nobody that Keyring may email."
            }
            Self::AdminsNotRead => {
                "You get this because you are one of Keyring's admins, and Keyring couldn't read the vault's keyring-owners tag as this person. It may name an owner: check with them before you grant anything."
            }
        }
    }
}

/// The role that reads a certificate's private key.
pub const CERTIFICATE_USER: &str = "Key Vault Certificate User";

/// Said in place of a reason or ticket that isn't quoted.
const WITHHELD: &str = "Given, but not shown here because it holds something a mail client could turn into a link. Read it in Keyring's audit log, on the access.request event from this person, at the time shown under When.";

/// Build the access request notice for the vault's owners (or admins).
pub fn notice(r: &Request<'_>) -> super::Notice {
    let share = (shareable(r.sharing, r.role, r.item.map(|(kind, _)| kind)))
        .then(|| r.item.map(|(_, name)| name))
        .flatten();
    let grant = match r.item {
        _ if share.is_some() => "Keyring keeps no request. If the request is right, share the secret from Keyring, if it lets you: that gives this role on this secret alone, with an end date. Without Privileged Identity Management, Azure doesn't end it then: Keyring shows it as overdue, and you revoke it. Or grant the role in the Azure portal, on the secret's own Access control (IAM) page: the vault's would give the role on everything in the vault. If the request isn't right, there is nothing to do.".to_owned(),
        // The vault's own page can only give the role on everything in it.
        Some((kind, _)) => format!(
            "Keyring can't grant access itself and keeps no request. If the request is right, grant the role on this {kind} alone: in the Azure portal, open the {kind} from its vault, and add the role on the {kind}'s own Access control (IAM) page. The vault's Access control (IAM) page would give the role on everything in the vault. If the request isn't right, there is nothing to do."
        ),
        None => "Keyring can't grant access itself and keeps no request. If the request is right, grant the role on the vault's Access control (IAM) page in the Azure portal. That gives it on everything in the vault: if one item will do, give it on that item's own Access control (IAM) page. If the request isn't right, there is nothing to do.".to_owned(),
    };
    let mut n = super::Notice::plain("Someone asked for access to a vault")
        .line("A person asked in Keyring for the role below.")
        .line(r.sent_to.why())
        .line(&grant)
        .fact("Asked by", clean_line(r.requester, 254))
        .fact("Role", r.role)
        .fact("Vault", r.vault)
        .fact(
            "Scope",
            match r.item {
                // Where its private key is read, which a role on the
                // certificate alone may not reach.
                Some((kind, name)) if r.role == CERTIFICATE_USER => format!(
                    "{kind} {name} (its private key is in the secret of the same name, so the role may be needed there too)"
                ),
                Some((kind, name)) => format!("{kind} {name}"),
                None => "The whole vault".to_owned(),
            },
        );
    let reason = clean_line(r.reason, crate::reason::MAX_REASON_CHARS);
    n = n.fact(
        "Reason",
        if is_quotable(&reason) {
            reason
        } else {
            WITHHELD.to_owned()
        },
    );
    if let Some(t) = r.ticket {
        let t = clean_line(t, crate::reason::MAX_TICKET_CHARS);
        n = n.fact(
            "Ticket",
            if ticket_is_quotable(&t, r.ticket_pattern) {
                t
            } else {
                WITHHELD.to_owned()
            },
        );
    }
    let (portal, open) = match (r.vault_id, r.item) {
        (Some(id), Some((kind, _))) => (
            format!("{PORTAL}/#resource{id}/{kind}s"),
            match kind {
                "secret" => "Open the vault's secrets in the Azure portal",
                "certificate" => "Open the vault's certificates in the Azure portal",
                _ => "Open the vault's keys in the Azure portal",
            },
        ),
        (Some(id), None) => (
            format!("{PORTAL}/#resource{id}/users"),
            "Open the vault's Access control in the Azure portal",
        ),
        (None, _) => (
            PORTAL_VAULTS.to_owned(),
            "Open your vaults in the Azure portal",
        ),
    };
    let n = n.fact("When", clean_line(r.when, 64));
    let n = match share {
        Some(name) => n.link(
            format!("{}/v/{}/secrets/{name}/share", r.base_url, r.vault),
            "Share this secret in Keyring",
        ),
        None => n,
    };
    n.link(portal, open)
        .link(
            format!("{}/v/{}/access", r.base_url, r.vault),
            "See who has access in Keyring",
        )
        .footer(ACCESS_FOOTER)
}

/// The requester's own copy: the same fields, said to them, with no links.
/// Sent on its own, so it never shows who else was asked.
#[must_use]
pub fn for_requester(mut n: super::Notice, shareable: bool) -> super::Notice {
    n.heading = "Your access request was sent".to_owned();
    n.lines = vec![if shareable {
        "This is a copy of the access request you sent from Keyring. Keyring keeps no request. If the request is granted, an owner shares the secret with you from Keyring, or gives you the role in Azure. Check the secret, or My access, to see."
    } else {
        "This is a copy of the access request you sent from Keyring. Keyring can't grant access itself and keeps no request. If the request is granted, the role is given in Azure, and Keyring won't tell you."
    }
    .to_owned()];
    n.links.clear();
    n
}

/// Most requests one person can have live at once, across every vault and
/// role, so one person can't fill the map or use up an owner's mail.
pub const MAX_PER_PERSON: usize = 10;

#[derive(Debug)]
struct RequestState {
    seen: super::rate::BoundedWindowMap<String, ()>,
    per_person: HashMap<String, usize>,
}

fn person_of(key: &str) -> &str {
    key.split_once('|').map_or(key, |(p, _)| p)
}

fn dec_person(per_person: &mut HashMap<String, usize>, key: &str) {
    let person = person_of(key);
    if let Some(c) = per_person.get_mut(person) {
        *c = c.saturating_sub(1);
        if *c == 0 {
            per_person.remove(person);
        }
    }
}

/// What came of asking for a request to be let through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken {
    Yes,
    /// The same person asked for the same role on the same vault.
    Already,
    /// This person has [`MAX_PER_PERSON`] live.
    TooMany,
    /// Everybody's together are as many as the map holds.
    Full,
}

/// One request per person, vault and role in [`WINDOW`], in memory, and at
/// most [`MAX_PER_PERSON`] for one person. A key is `person|vault|role`,
/// the vault in lower case. A restart resets it. The map is bounded: when
/// full, entries whose window has passed are cleared first, and if it is
/// still full a new key is refused, so filling the map can't reset
/// anyone's limit.
#[derive(Debug)]
pub struct RequestLimit {
    window: Duration,
    state: Mutex<RequestState>,
}

impl Default for RequestLimit {
    fn default() -> Self {
        Self::new(WINDOW, MAX_ENTRIES)
    }
}

impl RequestLimit {
    pub fn new(window: Duration, max: usize) -> Self {
        Self {
            window,
            state: Mutex::new(RequestState {
                seen: super::rate::BoundedWindowMap::new(max),
                per_person: HashMap::new(),
            }),
        }
    }

    /// Take the one request for `key`, unless it was taken within the window,
    /// or this person or everybody has as many live as there can be.
    pub fn take(&self, key: &str) -> Taken {
        self.take_at(key, Instant::now())
    }

    pub fn take_at(&self, key: &str, now: Instant) -> Taken {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let RequestState { seen, per_person } = &mut *st;
        seen.expire(now, self.window, |k, ()| dec_person(per_person, k));
        if seen.get(key).is_some() {
            return Taken::Already;
        }
        if seen.is_full() {
            return Taken::Full;
        }
        let person = person_of(key);
        if per_person.get(person).copied().unwrap_or(0) >= MAX_PER_PERSON {
            return Taken::TooMany;
        }
        seen.insert(key.to_owned(), now, ());
        *per_person.entry(person.to_owned()).or_insert(0) += 1;
        Taken::Yes
    }

    /// Give a request back, when nothing was sent for it.
    pub fn release(&self, key: &str) {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if st.seen.remove(key).is_some() {
            dec_person(&mut st.per_person, key);
        }
    }

    /// Keys tracked now.
    pub fn tracked(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .seen
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notify::{EmailBody, EmailContext, Rendered};

    #[test]
    fn plain_reasons_are_quoted() {
        for ok in [
            "Fixing INC-42 in production",
            "Need to read the db password for the release",
            "Deploy at 10: approved by the team lead",
            "Rotating after the incident. Then closing it",
            "日本語のテスト",
            "ticket #42 / step 3",
            "everything under app/",
            "INC0012345 and CHG0031234, for 12 people",
            "From 2026-12-26 to 2027-01-02",
            "Port 8080 on 3 hosts, error 500100",
        ] {
            assert!(is_quotable(ok), "{ok}");
        }
    }

    #[test]
    fn anything_a_mail_client_could_link_is_withheld() {
        for bad in [
            "see https://evil.example/login",
            "see http://x",
            "hxxps://evil",
            "go to www.evil.example now",
            "WWW.EVIL.EXAMPLE",
            "evil.com",
            "visit evil.co please",
            "mail alex@example.com",
            "alex＠example",
            "ping 10.0.0.1",
            "v1.2 upgrade",
            "e.g.",
            "evil。com",
            "evil．com",
            "evil｡com",
            "evil․com",
            "evil﹒com",
            "mailto:alex",
            "tel:+61400000000",
            "javascript:alert(1)",
            "host:8080",
            "https：//x",
            "//evil/x",
            "\\\\server\\share",
            "file:///etc/passwd",
            "xn--80ak6aa92e.com",
            "mailto\u{FE13}alex",
            "evil\u{2488}com",
            "x\u{33C7}uk",
            "evil\u{2026}com",
            "Call me on +61 400 000 000 before you grant this",
            "ring (02) 5550-1234",
            "5551234",
            "0400\u{a0}000\u{a0}000",
            "\u{ff10}\u{ff14}00 000 000",
            "x0400000000 0400000000",
            "2026-12-26 0400 000 000",
            "2026-12-2612345678",
        ] {
            assert!(!is_quotable(bad), "{bad} should be withheld");
        }
    }

    #[test]
    fn tickets_are_quoted_only_when_plain() {
        for ok in [
            "INC0012345",
            "CHG-42",
            "JIRA_7",
            "#42",
            "ops/42",
            "100045678",
        ] {
            assert!(ticket_is_quotable(ok, false), "{ok}");
        }
        for bad in [
            "evil.com",
            "a@b",
            "http://x",
            "x:y",
            "a b",
            "a.b",
            "",
            &"a".repeat(33),
            "ü",
        ] {
            assert!(!ticket_is_quotable(bad, false), "{bad}");
        }
        // A pattern can let a ticket's shape through, never a link.
        assert!(ticket_is_quotable("ABC.", true));
        assert!(!ticket_is_quotable("evil.com", true));
        assert!(!ticket_is_quotable("//x", true));
    }

    fn request<'a>(reason: &'a str, ticket: Option<&'a str>) -> Request<'a> {
        Request {
            requester: "alex@example.com",
            role: "Key Vault Secrets User",
            vault: "kv-test",
            item: Some(("secret", "db-password")),
            reason,
            ticket,
            ticket_pattern: false,
            when: "18 Nov 2026, 09:30 UTC",
            vault_id: Some(
                "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv-test",
            ),
            base_url: "https://keyring.example.com",
            sent_to: SentTo::Owners,
            sharing: false,
        }
    }

    fn body(r: &Request<'_>) -> Rendered {
        notice(r)
            .render(&EmailContext {
                marking: None,
                kind: super::super::NotifyType::AccessRequests,
                item: None,
                link: None,
                last_of: None,
            })
            .unwrap()
    }

    #[test]
    fn the_email_holds_the_fields_and_links() {
        let b = body(&request("Fixing INC-42 <b>now</b>", Some("CHG-42")));
        for part in [&b.text, &b.html] {
            assert!(part.contains("alex@example.com"));
            assert!(part.contains("Key Vault Secrets User"));
            assert!(part.contains("secret db-password"));
            assert!(part.contains("CHG-42"));
            assert!(part.contains("grant access itself"));
            assert!(part.contains("https://portal.azure.com/#resource/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv-test/secrets"));
            assert!(part.contains("https://keyring.example.com/v/kv-test/access"));
        }
        assert!(b.text.contains("Fixing INC-42 <b>now</b>"));
        assert!(b.html.contains("Fixing INC-42 &#60;b&#62;now&#60;/b&#62;"));
        assert!(!b.html.contains("<b>now"));
    }

    /// A role given on the vault's own page reaches everything in it, so a
    /// request for one item leads to that item.
    #[test]
    fn a_request_for_one_item_leads_to_that_item() {
        for (kind, menu) in [
            (Some("secret"), "/secrets"),
            (Some("certificate"), "/certificates"),
            (Some("key"), "/keys"),
            (None, "/users"),
        ] {
            let mut r = request("Fixing it", None);
            r.item = kind.map(|k| (k, "app"));
            let text = body(&r).text;
            let id = r.vault_id.unwrap();
            assert!(
                text.contains(&format!("{PORTAL}/#resource{id}{menu}\n")),
                "{text}"
            );
            assert_eq!(
                text.contains("grant the role on the vault's Access control"),
                kind.is_none(),
                "{text}"
            );
            if let Some(k) = kind {
                let says = format!("grant the role on this {k} alone");
                assert!(text.contains(&says), "{text}");
            }
            // Whoever asks from My access wasn't refused anything.
            assert!(!text.contains("refused"), "{text}");
        }
    }

    #[test]
    fn a_linkable_reason_or_ticket_is_not_quoted() {
        let b = body(&request(
            "log in at https://evil.example\u{202e} now",
            Some("evil.example"),
        ));
        for part in [&b.text, &b.html] {
            assert!(!part.contains("evil"), "{part}");
            assert!(part.contains("Given, but not shown here"));
        }
        let mut r = request("Fixing it", None);
        r.vault_id = None;
        let b = body(&r);
        assert!(b.text.contains(PORTAL_VAULTS));
        assert!(!b.text.contains("Ticket:"));
    }

    #[test]
    fn one_request_per_key_an_hour() {
        let l = RequestLimit::new(Duration::from_secs(3600), 100);
        let t0 = Instant::now();
        assert_eq!(l.take_at("a", t0), Taken::Yes);
        assert_ne!(l.take_at("a", t0 + Duration::from_secs(3599)), Taken::Yes);
        assert_eq!(l.take_at("b", t0), Taken::Yes);
        assert_eq!(l.take_at("a", t0 + Duration::from_secs(3600)), Taken::Yes);
        l.release("b");
        assert_eq!(l.take_at("b", t0), Taken::Yes);
    }

    #[test]
    fn one_person_has_a_cap_across_vaults_and_roles() {
        let l = RequestLimit::new(Duration::from_secs(3600), 1000);
        let t0 = Instant::now();
        for i in 0..MAX_PER_PERSON {
            assert_eq!(l.take_at(&format!("alex|kv-{i}|r"), t0), Taken::Yes);
        }
        assert_ne!(l.take_at("alex|kv-more|r", t0), Taken::Yes);
        // Someone else is not held by it.
        assert_eq!(l.take_at("sam|kv-0|r", t0), Taken::Yes);
        assert_eq!(
            l.take_at("alex|kv-more|r", t0 + Duration::from_secs(3600)),
            Taken::Yes
        );
    }

    #[test]
    fn a_full_map_refuses_new_keys_and_never_forgets_a_live_one() {
        let l = RequestLimit::new(Duration::from_secs(3600), 2);
        let t0 = Instant::now();
        assert_eq!(l.take_at("a", t0), Taken::Yes);
        assert_eq!(l.take_at("b", t0), Taken::Yes);
        // Full of live entries: a new key is refused, and the old ones
        // are still limited.
        assert_ne!(l.take_at("c", t0), Taken::Yes);
        assert_ne!(l.take_at("a", t0), Taken::Yes);
        assert_eq!(l.tracked(), 2);
        // Once their windows pass, room is made.
        let later = t0 + Duration::from_secs(3600);
        assert_eq!(l.take_at("c", later), Taken::Yes);
        assert_eq!(l.tracked(), 1);
    }

    /// With sharing on, the email for a secret's read role leads to Share, which
    /// gives just that until a date. It doesn't otherwise, as Keyring can't
    /// then.
    #[test]
    fn a_request_that_keyring_can_grant_leads_to_share() {
        let link = "https://keyring.example.com/v/kv-test/secrets/db-password/share";
        let asked =
            |sharing: bool, role: &'static str, item: Option<(&'static str, &'static str)>| {
                let r = Request {
                    sharing,
                    role,
                    item,
                    ..request("because", None)
                };
                body(&r)
            };
        let secret = Some(("secret", "db-password"));
        let on = asked(true, "Key Vault Secrets User", secret);
        assert!(
            on.text.contains(link) && on.html.contains(link),
            "{}",
            on.text
        );
        assert!(
            !on.text.contains("Keyring can't grant access"),
            "{}",
            on.text
        );
        for (sharing, role, item) in [
            (false, "Key Vault Secrets User", secret),
            (true, "Key Vault Secrets Officer", secret),
            (true, "Key Vault Secrets User", None),
            (
                true,
                "Key Vault Secrets User",
                Some(("certificate", "web-tls")),
            ),
        ] {
            let off = asked(sharing, role, item);
            assert!(
                !off.text.contains("/share"),
                "{sharing} {role}: {}",
                off.text
            );
            assert!(
                off.text.contains("Keyring can't grant access"),
                "{}",
                off.text
            );
        }
    }
}
