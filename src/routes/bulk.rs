//! Change tags, expiry or enabled on many secrets, certificates or keys at
//! once (#216).
//!
//! The list's "With selected" form posts the ticked names and the change
//! to `{kind}/-/bulk`, which reads the list (properties only) and shows a
//! page with every item and exactly what will happen to it. That page's
//! form carries the names and the change in hidden fields to
//! `{kind}/-/bulk/apply`, which checks everything again, then for each
//! item reads its current properties and sends one `PATCH` as the person,
//! [`batch::CONCURRENCY`] at a time. Nothing is kept on the server between
//! the two posts.
//!
//! Key Vault replaces a version's tags as a whole, so a tag change is a
//! read then a write of the full set. The read is the same properties
//! call the edit pages use, never a value read. Someone else's change in
//! between can be overwritten; the window is the time between the two
//! calls for that item.
//!
//! Each item that reaches Key Vault gets its own audit event through
//! [`ItemEvents`], as an import does. Delete and purge are never offered
//! in bulk: one at a time is a feature there.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use crate::AppState;
use crate::audit::{self, ItemEvents, Outcome, Refusal};
use crate::auth::CurrentSession;
use crate::azure::AzureError;
use crate::azure::certs::CertsApi;
use crate::azure::keys::KeysApi;
use crate::azure::secrets::{
    Attributes, DateChange, SecretsApi, Timestamp, UpdateAttributes, UpdateProperties, now_ts,
};
use crate::azure::write_lock::NoClaim;
use crate::csv::CsvWriter;
use crate::dates;
use crate::routes::assets::render;
use crate::routes::batch::{self, Deadlines, Failure, Ran};
use crate::routes::error::{Halt, Need, PageError, PageResult, Problem};
use crate::routes::forms::{FieldErrors, once_id, spend_once};
use crate::routes::hints;
use crate::routes::lifecycle::Kind;
use crate::routes::secrets::form::{MAX_KEY_TAG_NAME, MAX_TAGS, new_expiry, one_tag, value_len};
use crate::routes::secrets::reveal::no_store;
use crate::routes::shell::Shell;
use crate::routes::vault_ctx::{self, azure_problem, check_csrf, is_valid_object_name};

/// Most items in one bulk change. The same as a list page holds.
pub(crate) const MAX_ITEMS: usize = 100;

/// Which list a bulk change is for. One marker type per kind, so the
/// router can name the handler for each.
pub(crate) trait Which {
    const KIND: Kind;
}

pub(crate) struct Secrets;
pub(crate) struct Certificates;
pub(crate) struct Keys;

impl Which for Secrets {
    const KIND: Kind = Kind::Secret;
}
impl Which for Certificates {
    const KIND: Kind = Kind::Certificate;
}
impl Which for Keys {
    const KIND: Kind = Kind::Key;
}

/// The audit action for applying a bulk change to `kind`.
pub(crate) fn action(kind: Kind) -> audit::Action {
    match kind {
        Kind::Secret => audit::Action::SecretBulkUpdate,
        Kind::Certificate => audit::Action::CertificateBulkUpdate,
        Kind::Key => audit::Action::KeyBulkUpdate,
    }
}

/// The permission hint for the "With selected" button and a refused item.
pub(crate) fn hint(kind: Kind) -> hints::Action {
    match kind {
        Kind::Secret => hints::Action::UpdateSecret,
        Kind::Certificate => hints::Action::UpdateCertificate,
        Kind::Key => hints::Action::UpdateKey,
    }
}

fn read_need(kind: Kind) -> Need {
    match kind {
        Kind::Secret => Need::ReadSecrets,
        Kind::Certificate => Need::ReadCertificates,
        Kind::Key => Need::ReadKeys,
    }
}

/// One change, the same for every item. `Debug` is written by hand so a
/// description never prints.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Op {
    SetTag(String, String),
    RemoveTag(String),
    /// Set the note in the `description` tag. Cleaned and checked.
    SetNote(String),
    RemoveNote,
    /// Set the `owner` tag: one checked address.
    SetOwner(String),
    RemoveOwner,
    /// Set the `notify` tag: checked addresses, joined.
    SetNotify(String),
    RemoveNotify,
    /// End of the chosen day, UTC.
    Expiry(Timestamp),
    Enable,
    Disable,
}

impl std::fmt::Debug for Op {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SetTag(k, v) => f.debug_tuple("SetTag").field(k).field(v).finish(),
            Self::RemoveTag(k) => f.debug_tuple("RemoveTag").field(k).finish(),
            // The note may hold sensitive context: never printed.
            Self::SetNote(_) => f.write_str("SetNote(..)"),
            Self::RemoveNote => f.write_str("RemoveNote"),
            // Addresses are personal data: never printed.
            Self::SetOwner(_) => f.write_str("SetOwner(..)"),
            Self::RemoveOwner => f.write_str("RemoveOwner"),
            Self::SetNotify(_) => f.write_str("SetNotify(..)"),
            Self::RemoveNotify => f.write_str("RemoveNotify"),
            Self::Expiry(e) => f.debug_tuple("Expiry").field(e).finish(),
            Self::Enable => f.write_str("Enable"),
            Self::Disable => f.write_str("Disable"),
        }
    }
}

impl Op {
    /// The change in words, for the page headings.
    fn describe(&self) -> String {
        match self {
            Self::SetTag(k, v) => format!("Set the tag {k}={v}"),
            Self::RemoveTag(k) => format!("Remove the tag {k}"),
            Self::SetNote(_) => "Set the description".into(),
            Self::RemoveNote => "Remove the description".into(),
            Self::SetOwner(_) => "Set the owner".into(),
            Self::RemoveOwner => "Remove the owner".into(),
            Self::SetNotify(_) => "Set the notify list".into(),
            Self::RemoveNotify => "Remove the notify list".into(),
            Self::Expiry(e) => format!("Set the expiry date to {}", dates::format_date(*e)),
            Self::Enable => "Enable".into(),
            Self::Disable => "Disable".into(),
        }
    }
}

/// What the forms post. The names come as repeated `item` fields, which
/// `serde_urlencoded` can't read into a list, so the body is read by hand.
/// `Debug` shows the change and how many items, never the form token, a
/// tag value, the description or an address.
#[derive(Default)]
struct Posted {
    csrf: String,
    /// See [`once_id`].
    once: String,
    items: Vec<String>,
    /// What the review showed of an item, by its name in lower case. See
    /// [`stamp`].
    seen: BTreeMap<String, String>,
    op: String,
    tag_name: String,
    tag_value: String,
    description: String,
    owner: String,
    notify: String,
    expires: String,
    confirm_count: String,
    /// The list that the items were ticked on, filters and all. See
    /// [`list_back`].
    back: String,
}

impl std::fmt::Debug for Posted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Posted")
            .field("op", &self.op)
            .field("items", &self.items.len())
            .finish_non_exhaustive()
    }
}

impl Posted {
    fn parse(body: &[u8]) -> Self {
        let mut p = Self::default();
        for (k, v) in url::form_urlencoded::parse(body) {
            let v = v.into_owned();
            match k.as_ref() {
                "csrf" => p.csrf = v,
                "once" => p.once = v,
                "item" => p.items.push(v),
                "seen" => {
                    if let Some(item) = p.items.last() {
                        p.seen.insert(item.to_ascii_lowercase(), v);
                    }
                }
                "op" => p.op = v,
                "tag_name" => p.tag_name = v,
                "tag_value" => p.tag_value = v,
                "description" => p.description = v,
                "owner" => p.owner = v,
                "notify" => p.notify = v,
                "expires" => p.expires = v,
                "confirm_count" => p.confirm_count = v,
                "back" => p.back = v,
                _ => {}
            }
        }
        p
    }

    /// What the review showed of `name`, for the hidden field after its name.
    fn seen_of(&self, name: &str) -> Option<&String> {
        self.seen.get(&name.to_ascii_lowercase())
    }

    /// The change asked for, checked. Expiry is refused for certificates,
    /// whose dates come from the certificate itself.
    fn op(&self, kind: Kind, now: Timestamp, rules: crate::owner::Rules<'_>) -> Result<Op, String> {
        match self.op.as_str() {
            "tag_set" => match one_tag(&self.tag_name, &self.tag_value)? {
                (k, _) if kind == Kind::Key && value_len(&k) > MAX_KEY_TAG_NAME => Err(format!(
                    "Tag names on a key can be up to {MAX_KEY_TAG_NAME} characters."
                )),
                (k, v) => Ok(Op::SetTag(k, v)),
            },
            "tag_remove" => one_tag(&self.tag_name, "").map(|(k, _)| Op::RemoveTag(k)),
            "description_set" => match crate::description::clean(&self.description)? {
                Some(n) => Ok(Op::SetNote(n)),
                None => Err(
                    "Type the description to set. To take it off, choose Remove the description."
                        .into(),
                ),
            },
            "description_remove" => Ok(Op::RemoveNote),
            "owner_set" => match crate::owner::clean_owner(&self.owner, rules)? {
                Some(a) => Ok(Op::SetOwner(a)),
                None if rules.require => Err("Type the owner's address to set.".into()),
                None => Err(
                    "Type the owner's address to set. To take it off, choose Remove the owner."
                        .into(),
                ),
            },
            "owner_remove" if rules.require => {
                audit::refuse(Refusal::OwnerRequired);
                Err(crate::owner::REMOVE_REFUSED.into())
            }
            "owner_remove" => Ok(Op::RemoveOwner),
            "notify_set" => match crate::owner::clean_notify(&self.notify, rules)? {
                Some(a) => Ok(Op::SetNotify(a)),
                None => Err(
                    "Type the addresses to set. To take the list off, choose Remove the notify list."
                        .into(),
                ),
            },
            "notify_remove" => Ok(Op::RemoveNotify),
            "expiry" if kind == Kind::Certificate => Err(
                "A certificate's expiry date comes from the certificate. Renew it to change it."
                    .into(),
            ),
            "expiry" => new_expiry(&self.expires, now).map(Op::Expiry),
            "enable" => Ok(Op::Enable),
            "disable" => Ok(Op::Disable),
            "" => Err("Choose what to change.".into()),
            _ => Err("Choose one of the changes in the list.".into()),
        }
    }

    /// The field on the form that this change is typed into, for a mistake in
    /// it. `None` for one that takes nothing, or that isn't in the list.
    fn field(&self) -> Option<&'static str> {
        match self.op.as_str() {
            "tag_set" | "tag_remove" => Some("tag_name"),
            "description_set" => Some("description"),
            "owner_set" => Some("owner"),
            "notify_set" => Some("notify"),
            "expiry" => Some("expires"),
            _ => None,
        }
    }

    /// The ticked names, each checked against Key Vault's rules, with any
    /// repeat (ignoring case, as Key Vault does) dropped.
    fn items(&self, kind: Kind) -> Result<Vec<String>, String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for name in &self.items {
            if !is_valid_object_name(name) {
                return Err(format!(
                    "The list held a name that isn't a {} name. Nothing was changed.",
                    kind.noun()
                ));
            }
            if seen.insert(name.to_ascii_lowercase()) {
                out.push(name.clone());
            }
        }
        if out.is_empty() {
            return Err(format!(
                "Tick at least one {} in the list first.",
                kind.noun()
            ));
        }
        if out.len() > MAX_ITEMS {
            return Err(format!(
                "You can change up to {MAX_ITEMS} {} at a time. {} were ticked.",
                kind.plural(),
                out.len()
            ));
        }
        Ok(out)
    }
}

/// What Keyring knows of one item before changing it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Current {
    pub name: String,
    pub version: String,
    /// When the current version was made.
    pub created: Option<Timestamp>,
    pub enabled: bool,
    pub expires: Option<Timestamp>,
    pub not_before: Option<Timestamp>,
    pub tags: BTreeMap<String, String>,
    /// A certificate's backing secret or key.
    pub managed: bool,
    /// A certificate that was never issued, which Key Vault has as disabled.
    pub unissued: bool,
}

impl Current {
    fn of(name: &str, version: &str, a: &Attributes, tags: &BTreeMap<String, String>) -> Self {
        Self {
            name: name.to_owned(),
            version: version.to_owned(),
            created: a.created,
            enabled: a.is_enabled(),
            expires: a.expires,
            not_before: a.not_before,
            tags: tags.clone(),
            managed: false,
            unissued: false,
        }
    }

    fn managed(mut self, managed: Option<bool>) -> Self {
        self.managed = managed.unwrap_or(false);
        self
    }
}

/// Why an item is left alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Blocked {
    Managed,
    TooManyTags,
    StartsAfter,
    Unissued,
}

/// What will happen to one item.
#[derive(Debug)]
pub(crate) enum Plan {
    Change(String, UpdateProperties),
    NoChange(String),
    Blocked(Blocked, String),
}

/// What `op` changes on `cur`, and what is there now, empty if nothing is.
fn before(op: &Op, cur: &Current) -> (String, String) {
    let tag = |field: &str, name: &str| {
        let was = cur
            .tags
            .get(name)
            .map(|s| {
                if name == crate::description::TAG {
                    crate::text::clean_multiline(s)
                } else {
                    crate::text::one_line(s)
                }
            })
            .unwrap_or_default();
        (field.to_owned(), was)
    };
    match op {
        Op::SetTag(k, _) | Op::RemoveTag(k) => tag(&format!("tag {}", crate::text::one_line(k)), k),
        Op::SetNote(_) | Op::RemoveNote => tag("description", crate::description::TAG),
        Op::SetOwner(_) | Op::RemoveOwner => tag("owner", crate::owner::OWNER_TAG),
        Op::SetNotify(_) | Op::RemoveNotify => tag("notify", crate::owner::NOTIFY_TAG),
        Op::Expiry(_) => (
            "expires".to_owned(),
            cur.expires.map(dates::format_datetime).unwrap_or_default(),
        ),
        Op::Enable | Op::Disable => (
            "enabled".to_owned(),
            if cur.enabled { "yes" } else { "no" }.to_owned(),
        ),
    }
}

/// A CSV of each item's name and what was there, as a link that holds the
/// file itself: Keyring keeps nothing, and works without the script.
fn before_csv<'a>(rows: impl Iterator<Item = (&'a str, &'a (String, String))>) -> String {
    let mut csv = CsvWriter::with_header("name,field,was\r\n", 4096);
    let mut any = false;
    for (name, (field, was)) in rows {
        csv.field(name);
        csv.field(field);
        csv.field(was);
        csv.end_row();
        any = true;
    }
    if !any {
        return String::new();
    }
    let bytes = crate::marking::csv(csv.into_string());
    let encoded: String = url::form_urlencoded::byte_serialize(bytes.as_bytes()).collect();
    // A space, which a form sends as `+`, is `%20` in a link to a file.
    format!(
        "data:text/csv;charset=utf-8,{}",
        encoded.replace('+', "%20")
    )
}

/// Work out the change for one item. Pure, so the review page and the
/// apply step agree, and so it is easy to test.
pub(crate) fn plan(kind: Kind, op: &Op, cur: &Current) -> Plan {
    if cur.managed {
        return Plan::Blocked(
            Blocked::Managed,
            format!(
                "This {} belongs to the certificate {}. Change it from the certificate.",
                kind.noun(),
                cur.name
            ),
        );
    }
    let mut body = UpdateProperties::default();
    let words = match op {
        Op::SetTag(k, v) => {
            let old = cur.tags.get(k);
            if old == Some(v) {
                return Plan::NoChange(format!("Already has {}.", tag_text(k, v)));
            }
            let mut tags = cur.tags.clone();
            tags.insert(k.clone(), v.clone());
            if tags.len() > MAX_TAGS {
                return Plan::Blocked(
                    Blocked::TooManyTags,
                    format!(
                        "Already has {} tags, the most Key Vault allows. Remove one first.",
                        cur.tags.len()
                    ),
                );
            }
            body.tags = Some(tags);
            match old {
                Some(o) => format!(
                    "Changes {} from {} to {}.",
                    crate::text::one_line(k),
                    shown(&crate::text::one_line(o)),
                    shown(&crate::text::one_line(v))
                ),
                None => format!("Adds {}.", tag_text(k, v)),
            }
        }
        Op::SetNote(note) => {
            let old = crate::description::of(&cur.tags);
            if old == Some(note.as_str()) {
                return Plan::NoChange("Already has this description.".into());
            }
            match crate::description::merge(&cur.tags, Some(note)) {
                Ok(tags) => body.tags = Some(tags),
                Err(m) => return Plan::Blocked(Blocked::TooManyTags, m),
            }
            match old {
                Some(o) => format!(
                    "Replaces its description, which was “{}”.",
                    crate::text::clean_multiline(o)
                ),
                None => "Adds the description.".into(),
            }
        }
        Op::RemoveNote => {
            let Some(old) = cur.tags.get(crate::description::TAG) else {
                return Plan::NoChange("Has no description.".into());
            };
            let words = format!(
                "Removes its description, “{}”.",
                crate::text::clean_multiline(old)
            );
            let mut tags = cur.tags.clone();
            tags.remove(crate::description::TAG);
            body.tags = Some(tags);
            words
        }
        // Key Vault keeps no earlier tags, so each row names what goes.
        // Review shows the checked replacement once above the rows.
        Op::SetOwner(v) | Op::SetNotify(v) => {
            let (tag, noun) = match op {
                Op::SetOwner(_) => (crate::owner::OWNER_TAG, "owner"),
                _ => (crate::owner::NOTIFY_TAG, "notify list"),
            };
            let old = cur.tags.get(tag);
            if old == Some(v) {
                return Plan::NoChange(format!("Already has this {noun}."));
            }
            match crate::owner::merge(&cur.tags, tag, Some(v)) {
                Ok(tags) => body.tags = Some(tags),
                Err(m) => return Plan::Blocked(Blocked::TooManyTags, m),
            }
            match old {
                Some(o) => format!("Replaces its {noun}, {}.", crate::text::one_line(o)),
                None => format!("Adds the {noun}."),
            }
        }
        Op::RemoveOwner | Op::RemoveNotify => {
            let (tag, noun) = match op {
                Op::RemoveOwner => (crate::owner::OWNER_TAG, "owner"),
                _ => (crate::owner::NOTIFY_TAG, "notify list"),
            };
            let Some(old) = cur.tags.get(tag) else {
                return Plan::NoChange(format!("Has no {noun}."));
            };
            let words = format!("Removes its {noun}, {}.", crate::text::one_line(old));
            let mut tags = cur.tags.clone();
            tags.remove(tag);
            body.tags = Some(tags);
            words
        }
        Op::RemoveTag(k) => {
            let Some(old) = cur.tags.get(k) else {
                return Plan::NoChange(format!("Has no {} tag.", crate::text::one_line(k)));
            };
            let words = format!("Removes {}.", tag_text(k, old));
            let mut tags = cur.tags.clone();
            tags.remove(k);
            body.tags = Some(tags);
            words
        }
        // The end of the day that was picked, whatever time of that day an
        // item has now. On one item's form a day may only have been left alone.
        Op::Expiry(exp) => match cur.expires {
            Some(now) if now == *exp => {
                return Plan::NoChange(format!(
                    "Already expires at the end of {}.",
                    dates::format_date(now)
                ));
            }
            _ => {
                let t = *exp;
                if let Some(nbf) = cur.not_before
                    && nbf >= t
                {
                    return Plan::Blocked(
                        Blocked::StartsAfter,
                        format!(
                            "Its start date, {}, isn't before that expiry date.",
                            dates::format_date(nbf)
                        ),
                    );
                }
                body.attributes.expires = DateChange::Set(t);
                match cur.expires {
                    Some(old) if dates::format_date(old) == dates::format_date(t) => format!(
                        "Moves expiry from {} to the end of that day.",
                        dates::format_datetime(old)
                    ),
                    Some(old) => format!(
                        "Changes expiry from {} to {}.",
                        dates::format_date(old),
                        dates::format_date(t)
                    ),
                    None => format!("Sets expiry to {}.", dates::format_date(t)),
                }
            }
        },
        Op::Enable | Op::Disable => {
            let on = *op == Op::Enable;
            // One that was turned on elsewhere can be turned off.
            if cur.unissued && (on || !cur.enabled) {
                return Plan::Blocked(
                    Blocked::Unissued,
                    "No certificate has been issued for it, so there is nothing to turn on or off. Its page says how its request is going.".into(),
                );
            }
            if cur.enabled == on {
                return Plan::NoChange(if on {
                    "Already enabled.".into()
                } else {
                    "Already disabled.".into()
                });
            }
            body.attributes = UpdateAttributes {
                enabled: Some(on),
                ..UpdateAttributes::default()
            };
            if on {
                "Enables it.".into()
            } else {
                "Disables it.".into()
            }
        }
    };
    Plan::Change(words, body)
}

/// A short name for the part of `cur` that `op` changes, as the review showed
/// it, for the apply step to tell that somebody changed it in between. For a
/// change that is about the value, that is which version it is for.
fn stamp(op: &Op, cur: &Current) -> String {
    let tag = |k: &str| format!("{:?}", cur.tags.get(k));
    crate::auth::crypto::short_tag(&match op {
        Op::SetTag(k, _) | Op::RemoveTag(k) => tag(k),
        Op::SetNote(_) | Op::RemoveNote => tag(crate::description::TAG),
        Op::SetOwner(_) | Op::RemoveOwner => tag(crate::owner::OWNER_TAG),
        Op::SetNotify(_) | Op::RemoveNotify => tag(crate::owner::NOTIFY_TAG),
        Op::Expiry(_) => format!("{:?} {:?}", cur.created, cur.expires),
        Op::Enable | Op::Disable => format!("{:?}", cur.created),
    })
}

fn tag_text(k: &str, v: &str) -> String {
    let k = crate::text::one_line(k);
    let v = crate::text::one_line(v);
    if v.is_empty() {
        format!("the tag {k}")
    } else {
        format!("{k}={v}")
    }
}

fn shown(v: &str) -> &str {
    if v.is_empty() { "empty" } else { v }
}

/// The calls one bulk change makes, for one vault, as the person.
#[derive(Clone)]
struct Vault {
    azure: crate::azure::AzureClient,
    session: std::sync::Arc<crate::auth::session::Session>,
    url: String,
}

impl Vault {
    fn new(state: &AppState, session: &CurrentSession, vault: &str) -> Self {
        Self {
            azure: state.azure.clone(),
            session: session.0.clone(),
            url: state.config.vault_url(vault),
        }
    }

    fn secrets(&self) -> SecretsApi<'_> {
        SecretsApi {
            azure: &self.azure,
            session: &self.session,
            vault_url: self.url.clone(),
        }
    }

    fn certs(&self) -> CertsApi<'_> {
        CertsApi {
            azure: &self.azure,
            session: &self.session,
            vault_url: self.url.clone(),
        }
    }

    fn keys(&self) -> KeysApi<'_> {
        KeysApi {
            azure: &self.azure,
            session: &self.session,
            vault_url: self.url.clone(),
        }
    }

    /// Every item of `kind`, from the list call: names and properties.
    async fn list(&self, kind: Kind) -> Result<Vec<Current>, AzureError> {
        let of = Current::of;
        Ok(match kind {
            Kind::Secret => {
                let all = self.secrets().list().await?;
                all.iter()
                    .map(|i| of(i.name(), i.version(), &i.attributes, i.tags()).managed(i.managed))
                    .collect()
            }
            Kind::Certificate => {
                // As the list that they were ticked on.
                let all = self.certs().list_with_pending().await?;
                all.iter()
                    .map(|i| Current {
                        unissued: i.unissued(),
                        ..of(i.name(), i.version(), &i.attributes, i.tags())
                    })
                    .collect()
            }
            Kind::Key => {
                let all = self.keys().list().await?;
                all.iter()
                    .map(|i| of(i.name(), i.version(), &i.attributes, i.tags()).managed(i.managed))
                    .collect()
            }
        })
    }

    /// One item's current version, with the call each item's own pages
    /// use. For a secret that is the versions list, which never carries a
    /// value.
    async fn read(&self, kind: Kind, name: &str) -> Result<Current, AzureError> {
        let none = BTreeMap::new();
        Ok(match kind {
            Kind::Secret => {
                let i = self.secrets().properties(name).await?;
                Current::of(i.name(), i.version(), &i.attributes, i.tags()).managed(i.managed)
            }
            Kind::Certificate => {
                let b = self.certs().get_cert(name, None).await?;
                let tags = b.tags.as_ref().unwrap_or(&none);
                Current {
                    unissued: b.unissued(),
                    ..Current::of(name, b.version(), &b.attributes, tags)
                }
            }
            Kind::Key => {
                let b = self.keys().get(name, None).await?;
                let tags = b.tags.as_ref().unwrap_or(&none);
                Current::of(name, b.version(), &b.attributes, tags).managed(b.managed)
            }
        })
    }

    async fn write(
        &self,
        kind: Kind,
        cur: &Current,
        body: UpdateProperties,
    ) -> Result<(), AzureError> {
        match kind {
            Kind::Secret => self
                .secrets()
                .update(&cur.name, &cur.version, &body)
                .await
                .map(|_| ()),
            Kind::Certificate => self
                .certs()
                .update(&cur.name, &cur.version, &body)
                .await
                .map(|_| ()),
            Kind::Key => self
                .keys()
                .update(&cur.name, &cur.version, &body)
                .await
                .map(|_| ()),
        }
    }
}

/// A refusal before anything is sent: the form couldn't be used.
fn bad_form(shell: Shell, kind: Kind, vault: &str, message: String) -> Halt {
    audit::refuse(Refusal::InvalidRequest);
    PageError::new(
        shell,
        Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Nothing was changed",
            message,
        )
        .returning_to(&kind.list_url(vault)),
    )
    .into()
}

/// A posted form that is fit to act on.
struct Checked {
    vault: String,
    shell: Shell,
    p: Posted,
    op: Op,
    names: Vec<String>,
}

/// `back` when it is this list with a filter, and the plain list if not.
fn list_back(kind: Kind, vault: &str, back: &str) -> String {
    let list = kind.list_url(vault);
    let query = back.strip_prefix(&list).and_then(|q| q.strip_prefix('?'));
    let Some(query) = query.filter(|_| crate::auth::return_to::sanitise(Some(back)) == back) else {
        return list;
    };
    // A page of the whole list is found from where the pages before it ended,
    // which a change to the vault forgets. A filter finds its pages anew.
    let filters = url::form_urlencoded::parse(query.as_bytes());
    if filters
        .into_iter()
        .any(|(k, v)| k != "page" && !v.is_empty())
    {
        back.to_owned()
    } else {
        list
    }
}

/// The checks both posts start with: the vault, the form token, the change
/// asked for, and the items it is for.
fn checked(
    state: &AppState,
    session: &CurrentSession,
    shell: Shell,
    kind: Kind,
    vault: &str,
    body: &Bytes,
    now: Timestamp,
) -> Result<Checked, Halt> {
    let (vault, shell) = vault_ctx::path_vault(session, shell, kind.section(), vault)?;
    let mut p = Posted::parse(body);
    p.back = list_back(kind, &vault, &p.back);
    let shell = check_csrf(session, &vault, &p.csrf, shell)?;
    let op = p.op(kind, now, crate::owner::Rules::of(&state.config));
    match (op, p.items(kind)) {
        (Ok(op), Ok(names)) => Ok(Checked {
            vault,
            shell,
            p,
            op,
            names,
        }),
        // A slip in the one thing that was typed: it is asked for again, with
        // everything that was ticked still ticked.
        (Err(m), Ok(names))
            if p.field().is_some() && !(kind == Kind::Certificate && p.op == "expiry") =>
        {
            audit::refuse(Refusal::InvalidRequest);
            let field = p.field().unwrap_or_default();
            Err(fix_page(shell, vault, kind, p, names, field, m).into())
        }
        (Err(m), _) | (_, Err(m)) => Err(bad_form(shell, kind, &vault, m)),
    }
}

#[derive(Template)]
#[template(path = "bulk/fix.html")]
struct FixPage {
    shell: Shell,
    vault: String,
    kind: Kind,
    names: Vec<String>,
    field: &'static str,
    heading: String,
    p: Posted,
    errors: FieldErrors,
}

impl FixPage {
    /// The change that the message says to choose instead: a button that
    /// posts the same ticks with it in place of this one.
    fn instead(&self) -> Option<(&'static str, &'static str)> {
        // A tag name with changes of its own, or the field one is typed in.
        let (what, set) = match self.field {
            "tag_name" => (self.p.tag_name.trim(), self.p.op == "tag_set"),
            field => (field, false),
        };
        match (what, set) {
            ("description", true) => Some(("description_set", "Set the description")),
            ("description", false) => Some(("description_remove", "Remove the description")),
            ("owner", true) => Some(("owner_set", "Set the owner")),
            ("owner", false) if self.shell.require_owner => None,
            ("owner", false) => Some(("owner_remove", "Remove the owner")),
            ("notify", true) => Some(("notify_set", "Set the notify list")),
            ("notify", false) => Some(("notify_remove", "Remove the notify list")),
            _ => None,
        }
    }
}

fn fix_page(
    shell: Shell,
    vault: String,
    kind: Kind,
    p: Posted,
    names: Vec<String>,
    field: &'static str,
    message: String,
) -> Response {
    let these = crate::text::count(names.len(), kind.noun());
    let heading = match p.op.as_str() {
        "tag_set" => format!("Add or change a tag on {these}"),
        "tag_remove" => format!("Remove a tag from {these}"),
        "description_set" => format!("Set the description on {these}"),
        "owner_set" => format!("Set the owner on {these}"),
        "notify_set" => format!("Set the notify list on {these}"),
        "disable" => format!("Disable {these}"),
        _ => format!("Set the expiry date on {these}"),
    };
    let page = render(&FixPage {
        shell,
        vault,
        kind,
        names,
        field,
        heading,
        p,
        errors: FieldErrors::one(field, message),
    });
    no_store((StatusCode::UNPROCESSABLE_ENTITY, page).into_response())
}

/// One row of the review page.
pub(crate) struct ReviewRow {
    pub name: String,
    pub kind: RowKind,
    pub why: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RowKind {
    Change,
    NoChange,
    Blocked,
    NotFound,
}

#[derive(Template)]
#[template(path = "bulk/review.html")]
struct ReviewPage {
    shell: Shell,
    /// See [`once_id`].
    once: String,
    vault: String,
    kind: Kind,
    change: String,
    proposed: Option<(&'static str, String)>,
    rows: Vec<ReviewRow>,
    /// Names that will be changed, each with its [`stamp`], in the form's
    /// hidden fields.
    changing: Vec<(String, String)>,
    disable: bool,
    /// [`before_csv`] of what will change.
    before: String,
    op: String,
    tag_name: String,
    tag_value: String,
    description: String,
    owner: String,
    notify: String,
    expires: String,
    back: String,
}

impl ReviewPage {
    /// The change and how many it is for: "Set the owner on 2 secrets",
    /// "Remove the owner from 1 key", "Disable 3 certificates".
    fn asked(&self) -> String {
        let joined = match self.op.as_str() {
            "enable" | "disable" => " ",
            op if op.ends_with("_remove") => " from ",
            _ => " on ",
        };
        let these = crate::text::count(self.changing.len(), self.kind.noun());
        format!("{}{joined}{these}", self.change)
    }
}

/// The "With selected" post from a list: show what will happen. Reads the
/// list only; changes nothing.
pub(crate) async fn review<K: Which>(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
    body: Bytes,
) -> PageResult {
    let kind = K::KIND;
    let now = now_ts();
    let Checked {
        vault,
        shell,
        p,
        op,
        names,
    } = checked(&state, &session, shell, kind, &vault, &body, now)?;
    let all = match Vault::new(&state, &session, &vault).list(kind).await {
        Ok(all) => all,
        Err(err) => {
            return Err(azure_problem(
                shell,
                &err,
                read_need(kind),
                &kind.list_url(&vault),
            ));
        }
    };
    let by_name: std::collections::HashMap<String, usize> = all
        .iter()
        .enumerate()
        .map(|(idx, c)| (c.name.to_ascii_lowercase(), idx))
        .collect();
    let mut rows = Vec::with_capacity(names.len());
    let mut changing = Vec::new();
    let mut befores = Vec::new();
    for name in names {
        let found = by_name
            .get(&name.to_ascii_lowercase())
            .map(|&idx| &all[idx]);
        let row = match found {
            None => ReviewRow {
                name,
                kind: RowKind::NotFound,
                why: format!("There's no {} with this name now.", kind.noun()),
            },
            Some(cur) => match plan(kind, &op, cur) {
                Plan::Change(why, _) => {
                    changing.push((cur.name.clone(), stamp(&op, cur)));
                    befores.push((cur.name.clone(), before(&op, cur)));
                    ReviewRow {
                        name: cur.name.clone(),
                        kind: RowKind::Change,
                        why,
                    }
                }
                Plan::NoChange(why) => ReviewRow {
                    name: cur.name.clone(),
                    kind: RowKind::NoChange,
                    why,
                },
                Plan::Blocked(_, why) => ReviewRow {
                    name: cur.name.clone(),
                    kind: RowKind::Blocked,
                    why,
                },
            },
        };
        rows.push(row);
    }
    let kept = before_csv(befores.iter().map(|(n, b)| (n.as_str(), b)));
    let page = render(&ReviewPage {
        shell,
        once: once_id(&session, ""),
        vault,
        kind,
        change: op.describe(),
        rows,
        changing,
        disable: op == Op::Disable,
        // Show what validation will save, separately from the heading and button.
        proposed: match op {
            Op::SetOwner(value) => Some(("New owner", value)),
            Op::SetNotify(value) => Some(("New notify list", value)),
            Op::SetNote(value) => Some(("New description", value)),
            _ => None,
        },
        before: kept,
        op: p.op,
        tag_name: p.tag_name,
        tag_value: p.tag_value,
        description: p.description,
        owner: p.owner,
        notify: p.notify,
        expires: p.expires,
        back: p.back,
    });
    Ok(no_store(page.into_response()))
}

/// How one item ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Done {
    Changed,
    NoChange,
    Blocked,
    NotFound,
    Denied,
    Failed,
    /// Not sent: Keyring ran out of time first.
    NotStarted,
    /// Sent, but Keyring stopped waiting for the answer, or Key Vault gave
    /// no clear one.
    Unknown,
}

pub(crate) struct ResultRow {
    pub name: String,
    pub done: Done,
    pub why: String,
}

#[derive(Template)]
#[template(path = "bulk/results.html")]
struct ResultsPage {
    shell: Shell,
    vault: String,
    kind: Kind,
    change: String,
    rows: Vec<ResultRow>,
    changed: usize,
    not_changed: usize,
    /// Items that may or may not have been changed.
    unknown: usize,
    /// [`before_csv`] of what did change, or may have.
    before: String,
    back: String,
}

/// What one item's work came to.
enum Worked {
    Changed(String),
    NoChange(String),
    Blocked(String),
}

/// For an item that isn't as the review showed it.
const CHANGED_SINCE: &str = "Somebody changed it after the review that you confirmed, so it was left as it is. Tick it again to see what would happen now.";

/// The second post, from the review page: change each item. Checks the
/// whole form again, since it comes back from the browser.
pub(crate) async fn apply<K: Which>(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path(vault): Path<String>,
    body: Bytes,
) -> PageResult {
    let kind = K::KIND;
    let now = now_ts();
    let Checked {
        vault,
        shell,
        mut p,
        op,
        names,
    } = checked(&state, &session, shell, kind, &vault, &body, now)?;
    if op == Op::Disable && p.confirm_count.trim() != names.len().to_string() {
        audit::refuse(Refusal::TypedNameMismatch);
        let message = format!(
            "Nothing was disabled. To confirm, type {} exactly, the number of {} to disable.",
            names.len(),
            kind.plural()
        );
        p.once = once_id(&session, &p.once);
        return Err(fix_page(shell, vault, kind, p, names, "confirm_count", message).into());
    }
    let see = match kind {
        Kind::Secret => "See the secrets",
        Kind::Certificate => "See the certificates",
        Kind::Key => "See the keys",
    };
    let shell = spend_once(&session, &p.once, shell, (&p.back, see))?;

    let api = Vault::new(&state, &session, &vault);
    let work_op = op.clone();
    // What each item had when it was sent, whatever became of the change.
    let sent = Arc::new(Mutex::new(HashMap::new()));
    let keep = sent.clone();
    let items: Vec<(String, (String, Option<String>))> = names
        .iter()
        .map(|n| (n.clone(), (n.clone(), p.seen_of(n).cloned())))
        .collect();
    let ran = batch::run_each(
        items,
        ItemEvents::for_request(action(kind), state.audit_sink.clone()),
        Deadlines::STANDARD,
        &state.stopping,
        move |(name, seen): (String, Option<String>)| {
            let api = api.clone();
            let op = work_op.clone();
            let keep = keep.clone();
            async move {
                // A secret with no versions comes back as a 404 that no
                // call sent, so say so in the item's event.
                let (writes, who) = (&api.azure.writes, api.session.who());
                let guard = if kind == Kind::Certificate {
                    let certs = api.certs();
                    writes
                        .acquire_certificate(&who, &api.url, &name, || certs.pending(&name))
                        .await?
                } else {
                    writes.acquire(&who, &api.url, &name).await?
                };
                let cur = api
                    .read(kind, &name)
                    .await
                    .inspect_err(audit::note_azure_error)?;
                match plan(kind, &op, &cur) {
                    Plan::Change(..) if seen.is_some_and(|s| s != stamp(&op, &cur)) => {
                        audit::refuse(Refusal::InvalidRequest);
                        Ok(Worked::Blocked(CHANGED_SINCE.into()))
                    }
                    Plan::Change(words, body) => {
                        audit::note_version(&cur.version);
                        crate::lock(&keep).insert(name.clone(), before(&op, &cur));
                        guard
                            .write(api.write(kind, &cur, body))
                            .await
                            .map_err(Failure::of_write)?;
                        Ok(Worked::Changed(words))
                    }
                    Plan::NoChange(words) => {
                        audit::end(Outcome::Success, audit::NO_CHANGE);
                        Ok(Worked::NoChange(words))
                    }
                    Plan::Blocked(why, words) => {
                        audit::refuse(match why {
                            Blocked::Managed => Refusal::ManagedItem,
                            Blocked::TooManyTags => Refusal::TagLimit,
                            Blocked::StartsAfter | Blocked::Unissued => Refusal::InvalidRequest,
                        });
                        Ok(Worked::Blocked(words))
                    }
                }
            }
        },
    )
    .await;

    let rows: Vec<ResultRow> = names
        .into_iter()
        .zip(ran)
        .map(|(name, ran)| {
            let (done, why) = outcome(kind, ran);
            ResultRow { name, done, why }
        })
        .collect();
    let named = |done: Done| -> Vec<String> {
        rows.iter()
            .filter(|r| r.done == done)
            .map(|r| r.name.clone())
            .collect()
    };
    let (changed, unsure) = (named(Done::Changed), named(Done::Unknown));
    let (changed, unknown) = {
        let counts = (changed.len(), unsure.len());
        audit::note_changed(changed, unsure);
        counts
    };
    let failed: Vec<&ResultRow> = rows
        .iter()
        .filter(|r| !matches!(r.done, Done::Changed | Done::NoChange))
        .collect();
    if changed + unknown == 0 {
        session.0.release_form(&p.once);
    }
    // The request's own event says how the change as a whole went.
    if !failed.is_empty() {
        let outcome = if changed == 0 && failed.iter().all(|r| r.done == Done::Denied) {
            Outcome::Denied
        } else {
            Outcome::Failed
        };
        // One in doubt may have been, so that isn't none.
        let code = if changed + unknown == 0 {
            "none_changed"
        } else {
            audit::PARTLY_CHANGED
        };
        audit::end(outcome, code);
    }
    let not_changed = rows.len() - changed - unknown;
    let kept = {
        let sent = crate::lock(&sent);
        before_csv(
            rows.iter()
                .filter(|r| matches!(r.done, Done::Changed | Done::Unknown))
                .filter_map(|r| Some((r.name.as_str(), sent.get(&r.name)?))),
        )
    };
    Ok(no_store(
        render(&ResultsPage {
            shell,
            vault,
            kind,
            change: op.describe(),
            rows: {
                // What is left to do comes first.
                let mut rows = rows;
                rows.sort_by_key(|r| matches!(r.done, Done::Changed | Done::NoChange));
                rows
            },
            changed,
            not_changed,
            unknown,
            before: kept,
            back: p.back,
        })
        .into_response(),
    ))
}

/// The result and its reason, never Azure's message.
fn outcome(kind: Kind, ran: Ran<Worked, Failure>) -> (Done, String) {
    match ran {
        Ran::Done(Ok(Worked::Changed(w))) => (Done::Changed, w),
        Ran::Done(Ok(Worked::NoChange(w))) => (Done::NoChange, w),
        Ran::Done(Ok(Worked::Blocked(w))) => (Done::Blocked, w),
        Ran::Done(Err(Failure::NotDone(e))) => failed(kind, &e),
        Ran::Done(Err(Failure::InDoubt)) => (Done::Unknown, batch::in_doubt(kind.noun())),
        Ran::NotStarted => (
            Done::NotStarted,
            "Not sent: Keyring ran out of time, or is restarting. Select the rest and try again."
                .into(),
        ),
        Ran::Unknown => (
            Done::Unknown,
            format!(
                "Keyring stopped waiting for Key Vault. Open the {} to see whether it changed.",
                kind.noun()
            ),
        ),
    }
}

fn failed(kind: Kind, e: &AzureError) -> (Done, String) {
    if let Some(claim) = NoClaim::of(e) {
        return (Done::Failed, claim.says().into());
    }
    match e {
        AzureError::Status { status: 404, .. } => (
            Done::NotFound,
            format!(
                "There's no {} with this name now. It may have been deleted.",
                kind.noun()
            ),
        ),
        e if e.blocked_by_network() => (Done::Failed, crate::azure::fanout::FIREWALL.to_owned()),
        AzureError::Status {
            status: 401 | 403, ..
        } => (
            Done::Denied,
            format!(
                "Azure said you can't change this {}. That needs the {} role, or an access policy that allows it.",
                kind.noun(),
                hint(kind).need().role()
            ),
        ),
        AzureError::Status { status: 429, .. } => (
            Done::Failed,
            "Key Vault was too busy. Try this one again later.".into(),
        ),
        AzureError::Status { status, code, .. } => (
            Done::Failed,
            match code {
                Some(c) => format!("Key Vault answered {status} ({}).", audit::safe_code(c)),
                None => format!("Key Vault answered {status}."),
            },
        ),
        AzureError::Token(t) => (Done::Failed, format!("{}.", t.in_short())),
        _ => (Done::Failed, "Keyring couldn't reach Key Vault.".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::azure::token::TokenError;

    /// Each way that one item can go has its own result and its own words,
    /// and none of them are Azure's.
    #[test]
    fn each_answer_for_an_item_is_said_as_what_it_is() {
        let azure = |status, code: Option<&str>| {
            Failure::NotDone(AzureError::Status {
                status,
                code: code.map(Into::into),
                message: Some("private detail".into()),
                inner_message: None,
            })
        };
        let token = || Failure::NotDone(AzureError::Token(TokenError::SignInAgain));
        let network = || Failure::NotDone(AzureError::Network("refused".into()));
        for (failure, done, says) in [
            (
                azure(404, Some("SecretNotFound")),
                Done::NotFound,
                "There's no key with this name now.",
            ),
            (
                azure(401, None),
                Done::Denied,
                "That needs the Key Vault Crypto Officer role, or an access policy",
            ),
            (
                azure(403, Some("Forbidden")),
                Done::Denied,
                "That needs the Key Vault Crypto Officer role, or an access policy",
            ),
            // No role gets through a firewall.
            (
                azure(403, Some("ForbiddenByFirewall")),
                Done::Failed,
                "The vault's firewall doesn't let Keyring in",
            ),
            (
                azure(429, Some("Throttled")),
                Done::Failed,
                "Key Vault was too busy.",
            ),
            (
                azure(400, Some("BadParameter")),
                Done::Failed,
                "Key Vault answered 400 (BadParameter).",
            ),
            (azure(409, None), Done::Failed, "Key Vault answered 409."),
            (
                azure(400, Some("a code\nwith <b>")),
                Done::Failed,
                "Key Vault answered 400 (unrecognised).",
            ),
            (token(), Done::Failed, "Sign in again."),
            (network(), Done::Failed, "couldn't reach Key Vault"),
            (
                Failure::InDoubt,
                Done::Unknown,
                "Open the key to see whether it changed",
            ),
        ] {
            let what = format!("{failure:?}");
            let (result, words) = outcome(Kind::Key, Ran::Done(Err(failure)));
            assert_eq!(result, done, "{what}: {words}");
            assert!(words.contains(says), "{what}: {words}");
            assert!(!words.contains("private detail"), "{what}: {words}");
        }
        let (result, words) = outcome(Kind::Key, Ran::NotStarted);
        assert!(result == Done::NotStarted && words.starts_with("Not sent"));
        let (result, words) = outcome(Kind::Key, Ran::Unknown);
        assert!(result == Done::Unknown && words.contains("stopped waiting"));
    }

    fn cur(tags: &[(&str, &str)]) -> Current {
        Current {
            name: "db".into(),
            version: "v".into(),
            enabled: true,
            tags: tags
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect(),
            ..Current::default()
        }
    }

    fn body(p: Plan) -> UpdateProperties {
        match p {
            Plan::Change(_, b) => b,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn debug_hides_the_description() {
        let op = Op::SetNote("TOPSECRETNOTE".into());
        assert_eq!(format!("{op:?}"), "SetNote(..)");
        let p =
            Posted::parse(b"op=description_set&description=TOPSECRETNOTE&item=a&item=b&csrf=TOKEN");
        let shown = format!("{p:?}");
        assert!(
            !shown.contains("TOPSECRETNOTE") && !shown.contains("TOKEN"),
            "{shown}"
        );
        assert!(
            shown.contains("description_set") && shown.contains("items: 2"),
            "{shown}"
        );
    }

    #[test]
    fn the_description_is_merged_and_counted() {
        let c = cur(&[("env", "prod")]);
        let Plan::Change(words, b) = plan(Kind::Key, &Op::SetNote("Signs invoices".into()), &c)
        else {
            panic!("should change");
        };
        assert_eq!(words, "Adds the description.");
        let tags = b.tags.unwrap();
        assert_eq!(tags["env"], "prod");
        assert_eq!(tags["description"], "Signs invoices");
        let noted = cur(&[("env", "prod"), ("description", "Signs invoices")]);
        assert!(matches!(
            plan(Kind::Key, &Op::SetNote("Signs invoices".into()), &noted),
            Plan::NoChange(_)
        ));
        let Plan::Change(_, b) = plan(Kind::Key, &Op::RemoveNote, &noted) else {
            panic!("should change");
        };
        assert_eq!(b.tags.unwrap().keys().collect::<Vec<_>>(), ["env"]);
        assert!(matches!(
            plan(Kind::Key, &Op::RemoveNote, &c),
            Plan::NoChange(_)
        ));
        let many: Vec<(String, String)> = (0..MAX_TAGS)
            .map(|i| (format!("k{i}"), "v".to_owned()))
            .collect();
        let refs: Vec<(&str, &str)> = many.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        assert!(matches!(
            plan(Kind::Key, &Op::SetNote("n".into()), &cur(&refs)),
            Plan::Blocked(Blocked::TooManyTags, _)
        ));
    }

    #[test]
    fn tags_are_written_back_whole() {
        let c = cur(&[("env", "prod"), ("team", "ops")]);
        let b = body(plan(
            Kind::Secret,
            &Op::SetTag("owner".into(), "a".into()),
            &c,
        ));
        let tags = b.tags.unwrap();
        assert_eq!(tags.len(), 3, "the others are kept");
        assert_eq!(tags["env"], "prod");
        assert_eq!(b.attributes, UpdateAttributes::default());
        let b = body(plan(Kind::Key, &Op::RemoveTag("env".into()), &c));
        assert_eq!(b.tags.unwrap().keys().collect::<Vec<_>>(), ["team"]);
        assert!(matches!(
            plan(Kind::Key, &Op::RemoveTag("nope".into()), &c),
            Plan::NoChange(_)
        ));
        assert!(matches!(
            plan(Kind::Key, &Op::SetTag("env".into(), "prod".into()), &c),
            Plan::NoChange(_)
        ));
    }

    #[test]
    fn a_sixteenth_tag_is_refused_not_dropped() {
        let many: Vec<(String, String)> = (0..MAX_TAGS)
            .map(|i| (format!("t{i}"), "x".into()))
            .collect();
        let refs: Vec<(&str, &str)> = many.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let c = cur(&refs);
        assert!(matches!(
            plan(Kind::Secret, &Op::SetTag("new".into(), "x".into()), &c),
            Plan::Blocked(Blocked::TooManyTags, _)
        ));
        // Changing one already there is fine.
        assert!(matches!(
            plan(Kind::Secret, &Op::SetTag("t0".into(), "y".into()), &c),
            Plan::Change(..)
        ));
    }

    #[test]
    fn managed_items_are_refused() {
        let mut c = cur(&[]);
        c.managed = true;
        for op in [Op::Enable, Op::Disable, Op::RemoveTag("a".into())] {
            assert!(matches!(
                plan(Kind::Secret, &op, &c),
                Plan::Blocked(Blocked::Managed, _)
            ));
        }
    }

    #[test]
    fn expiry_is_set_to_the_end_of_the_day_that_was_picked() {
        const DAY: i64 = 86_400;
        let mut c = cur(&[]);
        let exp = 20_000 * DAY + 86_399;
        let b = body(plan(Kind::Secret, &Op::Expiry(exp), &c));
        assert_eq!(b.attributes.expires, DateChange::Set(exp));
        assert!(b.tags.is_none(), "tags left alone");
        // Earlier that day isn't its end.
        c.expires = Some(20_000 * DAY + 3600);
        let Plan::Change(words, b) = plan(Kind::Secret, &Op::Expiry(exp), &c) else {
            panic!("left alone");
        };
        assert_eq!(b.attributes.expires, DateChange::Set(exp));
        assert!(
            words.contains("01:00 UTC to the end of that day"),
            "{words}"
        );
        c.expires = Some(exp);
        assert!(matches!(
            plan(Kind::Secret, &Op::Expiry(exp), &c),
            Plan::NoChange(_)
        ));
        c.not_before = Some(30_000 * DAY);
        assert!(matches!(
            plan(Kind::Key, &Op::Expiry(25_000 * DAY), &c),
            Plan::Blocked(Blocked::StartsAfter, _)
        ));
    }

    #[test]
    fn enable_and_disable_send_only_enabled() {
        let c = cur(&[("a", "b")]);
        assert!(matches!(
            plan(Kind::Key, &Op::Enable, &c),
            Plan::NoChange(_)
        ));
        let b = body(plan(Kind::Certificate, &Op::Disable, &c));
        assert_eq!(b.attributes.enabled, Some(false));
        assert!(b.tags.is_none());
        let json = serde_json::to_string(&b).unwrap();
        assert_eq!(json, r#"{"attributes":{"enabled":false}}"#);
    }

    const R: crate::owner::Rules<'static> = crate::owner::Rules::OFF;

    #[test]
    fn owner_and_notify_changes() {
        let p = |body: &str| Posted::parse(body.as_bytes());
        let now = 1_800_000_000;
        assert_eq!(
            p("op=owner_set&owner=Alex%40Example.COM")
                .op(Kind::Secret, now, R)
                .unwrap(),
            Op::SetOwner("Alex@example.com".into())
        );
        let e = p("op=owner_set&owner=Alex%20%3Ca%40example.com%3E")
            .op(Kind::Secret, now, R)
            .unwrap_err();
        assert!(
            e.contains("one plain email address") && !e.contains("Alex"),
            "{e}"
        );
        assert!(p("op=owner_set&owner=").op(Kind::Secret, now, R).is_err());
        assert_eq!(
            p("op=notify_set&notify=a%40example.com%2C%20b%40example.com")
                .op(Kind::Key, now, R)
                .unwrap(),
            Op::SetNotify("a@example.com, b@example.com".into())
        );
        let e = p("op=notify_set&notify=a%40example.com%2Cnope")
            .op(Kind::Key, now, R)
            .unwrap_err();
        assert!(e.contains("second address"), "{e}");
        let d = vec!["example.com".to_owned()];
        let strict = crate::owner::Rules {
            allowed: Some(&d),
            require: true,
        };
        assert!(
            p("op=owner_set&owner=a%40evil.com")
                .op(Kind::Key, now, strict)
                .is_err()
        );
        assert_eq!(
            p("op=owner_remove").op(Kind::Key, now, strict).unwrap_err(),
            crate::owner::REMOVE_REFUSED
        );
        assert_eq!(
            p("op=owner_remove").op(Kind::Key, now, R).unwrap(),
            Op::RemoveOwner
        );
        assert_eq!(
            p("op=notify_remove").op(Kind::Key, now, strict).unwrap(),
            Op::RemoveNotify
        );
        // Never printed.
        let op = Op::SetOwner("alex@example.com".into());
        assert!(!format!("{op:?}").contains("alex"));
        assert!(!format!("{:?}", Op::SetNotify("sam@example.com".into())).contains("sam"));
    }

    #[test]
    fn owner_plans_merge_and_name_the_one_that_goes() {
        let cur = Current {
            name: "db".into(),
            tags: [("env".to_owned(), "prod".to_owned())].into(),
            ..Current::default()
        };
        let set = Op::SetOwner("alex@example.com".into());
        let Plan::Change(why, body) = plan(Kind::Secret, &set, &cur) else {
            panic!()
        };
        assert_eq!(why, "Adds the owner.");
        let tags = body.tags.unwrap();
        assert_eq!(tags["env"], "prod");
        assert_eq!(tags["owner"], "alex@example.com");
        let other = Op::SetOwner("sam@example.com".into());
        let owned = Current {
            tags: tags.clone(),
            ..Current::default()
        };
        let Plan::Change(why, _) = plan(Kind::Secret, &other, &owned) else {
            panic!()
        };
        assert_eq!(why, "Replaces its owner, alex@example.com.");
        for (op, on, says) in [
            (Op::Enable, false, "Enables it."),
            (Op::Disable, true, "Disables it."),
            (Op::Enable, true, "Already enabled."),
            (Op::Disable, false, "Already disabled."),
        ] {
            let cur = Current {
                enabled: on,
                ..Current::default()
            };
            let (Plan::Change(why, _) | Plan::NoChange(why)) = plan(Kind::Secret, &op, &cur) else {
                panic!()
            };
            assert_eq!(why, says);
        }
        let with = Current {
            tags: tags.clone(),
            ..cur.clone()
        };
        assert!(matches!(plan(Kind::Secret, &set, &with), Plan::NoChange(_)));
        let Plan::Change(why, _) =
            plan(Kind::Secret, &Op::SetOwner("sam@example.com".into()), &with)
        else {
            panic!()
        };
        // The one that goes, and not the new one, which the heading has.
        assert_eq!(why, "Replaces its owner, alex@example.com.");
        let Plan::Change(_, body) = plan(Kind::Secret, &Op::RemoveOwner, &with) else {
            panic!()
        };
        assert_eq!(body.tags.unwrap(), cur.tags);
        assert!(matches!(
            plan(Kind::Key, &Op::RemoveNotify, &cur),
            Plan::NoChange(_)
        ));
        let full = Current {
            tags: (0..15).map(|i| (format!("k{i}"), "v".into())).collect(),
            ..cur
        };
        assert!(matches!(
            plan(Kind::Key, &Op::SetNotify("a@example.com".into()), &full),
            Plan::Blocked(Blocked::TooManyTags, _)
        ));
    }

    #[test]
    fn the_form_is_checked() {
        let p = |body: &str| Posted::parse(body.as_bytes());
        let now = 1_800_000_000;
        let f = p("csrf=t&item=a&item=b&item=A&op=tag_set&tag_name=team&tag_value=x");
        assert_eq!(f.items(Kind::Secret).unwrap(), ["a", "b"], "repeat dropped");
        assert_eq!(
            f.op(Kind::Secret, now, R).unwrap(),
            Op::SetTag("team".into(), "x".into())
        );
        for reserved in ["owner", "notify"] {
            let e = p(&format!("op=tag_set&tag_name={reserved}&tag_value=x"))
                .op(Kind::Key, now, R)
                .unwrap_err();
            assert!(e.contains("Set the owner"), "{e}");
        }
        assert!(p("item=a%2Fb&op=enable").items(Kind::Secret).is_err());
        assert!(p("item=-a&op=enable").items(Kind::Secret).is_err());
        assert!(p("op=enable").items(Kind::Secret).is_err());
        let many: String = (0..=MAX_ITEMS).map(|i| format!("item=s{i}&")).collect();
        let err = p(&many).items(Kind::Secret).unwrap_err();
        assert!(err.contains("up to 100"), "{err}");
        assert!(
            p("op=expiry&expires=2099-01-01")
                .op(Kind::Certificate, now, R)
                .is_err()
        );
        assert!(p("op=expiry&expires=").op(Kind::Key, now, R).is_err());
        assert!(
            p("op=expiry&expires=2000-01-01")
                .op(Kind::Key, now, R)
                .is_err()
        );
        assert!(
            p("op=expiry&expires=2099-01-01")
                .op(Kind::Key, now, R)
                .is_ok()
        );
        assert!(p("op=delete").op(Kind::Key, now, R).is_err());
        assert!(p("op=tag_set&tag_name=").op(Kind::Key, now, R).is_err());
        assert_eq!(
            p("op=description_set&description=Used%20by%20billing%0D%0Aand%20payroll")
                .op(Kind::Certificate, now, R)
                .unwrap(),
            Op::SetNote("Used by billing\nand payroll".into())
        );
        assert!(
            p("op=description_set&description=")
                .op(Kind::Key, now, R)
                .is_err()
        );
        assert!(
            p("op=description_set&description=a%E2%80%AEb")
                .op(Kind::Key, now, R)
                .is_err()
        );
        assert_eq!(
            p("op=description_remove").op(Kind::Key, now, R).unwrap(),
            Op::RemoveNote
        );
        assert!(
            p("op=tag_set&tag_name=description&tag_value=x")
                .op(Kind::Key, now, R)
                .is_err()
        );
        let long = "x".repeat(257);
        assert!(
            p(&format!("op=tag_set&tag_name=a&tag_value={long}"))
                .op(Kind::Key, now, R)
                .is_err()
        );
    }

    #[test]
    fn errors_name_the_role_and_never_azure_s_message() {
        let st = |status, code: Option<&str>| AzureError::Status {
            status,
            code: code.map(str::to_owned),
            message: Some("private detail".into()),
            inner_message: None,
        };
        let (d, why) = failed(Kind::Secret, &st(403, Some("ForbiddenByRbac")));
        assert_eq!(d, Done::Denied);
        assert!(why.contains("Key Vault Secrets Officer"), "{why}");
        let (d, _) = failed(Kind::Key, &st(404, Some("KeyNotFound")));
        assert_eq!(d, Done::NotFound);
        let (d, why) = failed(Kind::Certificate, &st(500, Some("InternalError")));
        assert_eq!(d, Done::Failed);
        assert!(
            why.contains("InternalError") && !why.contains("private"),
            "{why}"
        );
    }
}
