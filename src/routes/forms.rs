//! Form pieces shared by the secrets, certificates and keys pages: the
//! posted bodies that carry only a token, field errors, and name checks.

use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::auth::CurrentSession;
use crate::azure::authz::is_guid;
use crate::routes::error::{Halt, PageError, Problem};
use crate::routes::lifecycle::Kind;
use crate::routes::secrets::reveal::no_store;
use crate::routes::shell::Shell;
use crate::routes::vault_ctx::is_valid_object_name;

/// A link back to this list without one of its secondary filters.
pub(crate) struct FilterChip {
    pub label: String,
    pub query: String,
}

/// Invalid fields remain in their controls for correction, but do not
/// describe the result set or belong in a removal link.
pub(crate) fn applied(value: &str, invalid: bool) -> &str {
    if invalid { "" } else { value }
}

/// The template supplies the same (name, value) pairs as its GET form.
/// An empty label marks a field that stays visible or carries scope.
/// Never copy arbitrary URL parameters, page numbers or cursors to a link.
pub(crate) fn filter_chips(fields: &[(&str, &str, &str)]) -> Vec<FilterChip> {
    let mut chips = Vec::new();
    for &(name, value, label) in fields {
        if label.is_empty() || value.trim().is_empty() {
            continue;
        }
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        for &(other, kept, _) in fields {
            if other != name && !other.is_empty() && !kept.is_empty() {
                query.append_pair(other, kept);
            }
        }
        let label = match name {
            "mine" => label.to_owned(),
            "older" => {
                let Ok(days) = value.trim().parse::<u32>() else {
                    continue;
                };
                format!("{label} {}", crate::text::days(days))
            }
            _ => format!("{label}: {value}"),
        };
        chips.push(FilterChip {
            label,
            query: query.finish(),
        });
    }
    chips
}

/// The one-use ID for a form that is answered with a page of its own, not a
/// redirect. A browser sends such a form again on a reload of that page, and
/// Safari on Back to it, and it would do its work again, over what others have
/// changed since. A form shown again with an error is still the same one, so
/// it keeps the ID it was `posted` with, unless that is spent.
pub(crate) fn once_id(session: &CurrentSession, posted: &str) -> String {
    if is_guid(posted) && !session.0.form_is_spent(posted) {
        posted.to_owned()
    } else {
        crate::audit::new_uuid()
    }
}

/// Spend the ID a form was `posted` with, just before the first thing it
/// changes. When it is spent already, the page says so and leads to `see`, a
/// path and what to call it. One that changed nothing gives it back with
/// [`Session::release_form`]. A post with no ID came from no page of
/// Keyring's, so no page will send it again.
///
/// [`Session::release_form`]: crate::auth::session::Session::release_form
pub(crate) fn spend_once(
    session: &CurrentSession,
    posted: &str,
    shell: Shell,
    see: (&str, &'static str),
) -> Result<Shell, Halt> {
    if !is_guid(posted) || session.0.take_form(posted) {
        return Ok(shell);
    }
    Err(sent_already(shell, see))
}

/// The page for a form that Keyring took once before.
pub(crate) fn sent_already(shell: Shell, see: (&str, &'static str)) -> Halt {
    crate::audit::refuse(crate::audit::Refusal::InvalidRequest);
    PageError::new(
        shell,
        Problem::new(
            StatusCode::CONFLICT,
            "This form was sent already",
            "Keyring took it the first time, and did nothing now. Not everything it asked for may have been done, so see how things are before you open it again.",
        )
        .leading_to(see.0, see.1),
    )
    .into()
}

/// Outcome of reading a bounded secret multipart file part (such as a `.env`,
/// JSON, `.pfx` or `.pem` upload). The buffer is wiped on drop and across
/// reallocations; oversized parts are drained so remaining fields still parse.
/// Said of a file with nothing in it.
pub(crate) const EMPTY_FILE: &str = "That file is empty. Choose another.";

pub(crate) enum SecretPart {
    Empty,
    Bytes(Zeroizing<Vec<u8>>),
    TooBig,
}

/// Read one multipart file part into a zeroizing buffer capped at `max_bytes`.
pub(crate) async fn read_bounded_secret_part(
    field: &mut axum::extract::multipart::Field<'_>,
    max_bytes: usize,
) -> Result<SecretPart, axum::extract::multipart::MultipartError> {
    let mut buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    let mut too_big = false;
    while let Some(chunk) = field.chunk().await? {
        if too_big {
            continue;
        }
        if buf.len() + chunk.len() > max_bytes {
            too_big = true;
            // Wiped, and let go of, once.
            buf = Zeroizing::new(Vec::new());
            continue;
        }
        if buf.capacity() < buf.len() + chunk.len() {
            // Grow by hand so the previous heap buffer is wiped before dropping.
            let mut bigger = Zeroizing::new(Vec::with_capacity(
                (buf.len() + chunk.len())
                    .max(buf.capacity() * 2)
                    .min(max_bytes),
            ));
            bigger.extend_from_slice(&buf);
            buf = bigger;
        }
        buf.extend_from_slice(&chunk);
    }
    if too_big {
        Ok(SecretPart::TooBig)
    } else if buf.is_empty() {
        Ok(SecretPart::Empty)
    } else {
        Ok(SecretPart::Bytes(buf))
    }
}

/// Standard CSV download response (`text/csv; charset=utf-8`, `attachment`, `no-store`).
pub(crate) fn csv_response(filename: &str, body: String) -> Response {
    let mut res: Response = (StatusCode::OK, crate::marking::csv(body)).into_response();
    let h = res.headers_mut();
    h.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        h.insert(CONTENT_DISPOSITION, v);
    }
    no_store(res)
}

/// A form that posts only its token, such as recover or cancel.
#[derive(Deserialize)]
pub(crate) struct CsrfForm {
    #[serde(default)]
    pub csrf: String,
}

/// Optional `from` query parameter carrying an expiry dashboard URL back
/// through an item page and its save forms.
#[derive(Deserialize, Default)]
pub(crate) struct FromQuery {
    #[serde(default)]
    pub from: String,
}

impl FromQuery {
    pub(crate) fn expiry(&self) -> Option<String> {
        crate::auth::return_to::expiry_return(Some(&self.from))
    }
}

/// The enable and disable buttons.
#[derive(Deserialize)]
pub(crate) struct ToggleForm {
    #[serde(default)]
    pub csrf: String,
    /// `on` or `off`.
    #[serde(default)]
    pub state: String,
    /// The version on the page the button was on. Empty isn't checked.
    #[serde(default)]
    pub version: String,
    /// Optional expiry dashboard URL to return to after saving.
    #[serde(default)]
    pub from: String,
}

impl ToggleForm {
    /// `Some(true)` for `on`, `Some(false)` for `off`, `None` for anything
    /// else.
    pub(crate) fn enable(&self) -> Option<bool> {
        match self.state.as_str() {
            "on" => Some(true),
            "off" => Some(false),
            _ => None,
        }
    }
}

/// A fingerprint of something a form was filled in from, for a hidden field.
/// The save compares it with a fresh read, so one person's form can't undo
/// a change someone else saved after it was opened.
pub(crate) fn stamp(shown: &impl serde::Serialize) -> String {
    use base64::Engine;
    let bytes = serde_json::to_vec(shown).expect("a policy is serializable");
    let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

/// One problem with one field, in words for the person filling it in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldError {
    pub field: &'static str,
    pub message: String,
}

/// The problems with a form, in the order they were found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FieldErrors(Vec<FieldError>);

impl FieldErrors {
    pub fn new() -> Self {
        Self::default()
    }

    /// A list of one.
    pub fn one(field: &'static str, message: impl Into<String>) -> Self {
        let mut e = Self::new();
        e.push(field, message);
        e
    }

    pub fn push(&mut self, field: &'static str, message: impl Into<String>) {
        self.0.push(FieldError {
            field,
            message: message.into(),
        });
    }

    pub fn extend(&mut self, more: Self) {
        self.0.extend(more.0);
    }

    /// The first message for `field`, if there is one.
    pub fn error_for(&self, field: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|e| e.field == field)
            .map(|e| e.message.as_str())
    }

    pub fn retain(&mut self, keep: impl FnMut(&FieldError) -> bool) {
        self.0.retain(keep);
    }
}

impl std::ops::Deref for FieldErrors {
    type Target = [FieldError];

    fn deref(&self) -> &[FieldError] {
        &self.0
    }
}

impl<'a> IntoIterator for &'a FieldErrors {
    type Item = &'a FieldError;
    type IntoIter = std::slice::Iter<'a, FieldError>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

/// Explain what's wrong with a new item's name, or `None` if it's fine.
pub(crate) fn name_problem(kind: Kind, name: &str) -> Option<String> {
    if name.is_empty() {
        return Some(format!("Give the {} a name.", kind.noun()));
    }
    if name.len() > 127 {
        return Some(format!(
            "Names can be up to 127 characters. This one is {}.",
            name.len()
        ));
    }
    if name.starts_with('-') {
        return Some("Names can't start with a hyphen. Start with a letter.".into());
    }
    if !is_valid_object_name(name) {
        let shown: Vec<String> = name
            .chars()
            .filter(|c| !(c.is_ascii_alphanumeric() || *c == '-'))
            .take(5)
            .map(|c| {
                if c == ' ' {
                    "spaces".into()
                } else {
                    format!("\"{c}\"")
                }
            })
            .collect();
        return Some(format!(
            "Names can only use letters, numbers and hyphens. Remove {}.",
            shown.join(", ")
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_rules_explained() {
        assert_eq!(name_problem(Kind::Secret, "ok-name-1"), None);
        assert_eq!(
            name_problem(Kind::Secret, "").unwrap(),
            "Give the secret a name."
        );
        assert_eq!(
            name_problem(Kind::Certificate, "").unwrap(),
            "Give the certificate a name."
        );
        assert_eq!(name_problem(Kind::Key, "").unwrap(), "Give the key a name.");
        let bad = name_problem(Kind::Secret, "db_password").unwrap();
        assert!(bad.contains("\"_\""), "{bad}");
        assert!(
            name_problem(Kind::Key, "my secret")
                .unwrap()
                .contains("spaces")
        );
        assert!(
            name_problem(Kind::Secret, "-new")
                .unwrap()
                .contains("start with a hyphen")
        );
        assert!(
            name_problem(Kind::Key, &"a".repeat(128))
                .unwrap()
                .contains("127")
        );
    }

    #[test]
    fn field_errors() {
        let mut e = FieldErrors::new();
        assert!(e.is_empty());
        e.push("name", "first");
        e.push("name", "second");
        e.push("tags", "bad tags");
        assert_eq!(e.len(), 3);
        assert_eq!(e.error_for("name"), Some("first"));
        assert_eq!(e.error_for("value"), None);
        e.retain(|f| f.field != "name");
        assert_eq!(e.iter().map(|f| f.field).collect::<Vec<_>>(), ["tags"]);
    }

    #[test]
    fn toggle_states() {
        let t = |s: &str| ToggleForm {
            csrf: String::new(),
            state: s.into(),
            version: String::new(),
            from: String::new(),
        };
        assert_eq!(t("on").enable(), Some(true));
        assert_eq!(t("off").enable(), Some(false));
        assert_eq!(t("").enable(), None);
        assert_eq!(t("ON").enable(), None);
    }
}
