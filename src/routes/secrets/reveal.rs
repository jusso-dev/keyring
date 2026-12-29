//! Reveal a secret's value on request.
//!
//! Reveal is a form post, so it works without JavaScript and can't be
//! triggered by a link or a prefetch. The value is only in that one
//! response, which is marked `no-store`. It is never logged.

use askama::Template;
use axum::Form;
use axum::extract::{Path, State};
use axum::http::HeaderValue;
use axum::http::header::{CACHE_CONTROL, PRAGMA};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::AppState;
use crate::auth::CurrentSession;
use crate::azure::secrets::{is_managed, is_valid_version, now_ts};
use crate::dates;
use crate::routes::assets::render;
use crate::routes::error::{Need, PageError, PageResult, Problem};
use crate::routes::secrets::{SecretRow, api, azure_problem, checked_name, current_vault};
use crate::routes::shell::Shell;
use crate::routes::vault_ctx::{read_problem, vault_path};
use crate::secret::Secret;
use crate::secret_types::{ContentKind, SecretType, TypedValue, classify};

/// One field on the reveal page. Every one is part of the value.
pub(crate) struct ShownField {
    /// Element id, `field-<name>`.
    pub id: String,
    pub label: &'static str,
    pub multiline: bool,
    pub value: Secret,
}

impl ShownField {
    /// The value for a textarea, with the line break the HTML parser drops.
    fn text(&self) -> String {
        format!("\n{}", self.value.expose())
    }
}

/// How the reveal page shows a value.
enum Shown {
    Plain,
    Typed {
        kind: SecretType,
        fields: Vec<ShownField>,
        /// Database only: connection strings built from the fields.
        connections: Vec<ShownField>,
    },
    /// A Keyring content type whose value isn't in the type's shape, or a
    /// type or version this build doesn't know.
    Malformed,
}

fn shown(content_type: Option<&str>, value: &Secret) -> Shown {
    let kind = match classify(content_type) {
        ContentKind::Plain => return Shown::Plain,
        ContentKind::Unknown => return Shown::Malformed,
        ContentKind::Typed(k) => k,
    };
    let Ok(typed) = TypedValue::decode(kind, value) else {
        return Shown::Malformed;
    };
    let fields = typed
        .fields()
        .map(|(f, v)| ShownField {
            id: format!("field-{}", f.name),
            label: f.label,
            multiline: f.multiline,
            value: v.clone(),
        })
        .collect();
    let connections = [
        (
            "conn-sqlserver",
            "SQL Server connection string",
            typed.sql_server(),
        ),
        (
            "conn-postgres",
            "PostgreSQL connection string",
            typed.postgres(),
        ),
    ]
    .into_iter()
    .filter_map(|(id, label, v)| {
        v.map(|value| ShownField {
            id: id.into(),
            label,
            multiline: false,
            value,
        })
    })
    .collect();
    Shown::Typed {
        kind,
        fields,
        connections,
    }
}

/// Seconds before the page hides a revealed value and the clipboard is
/// cleared. Only enforced by the browser script.
pub(crate) const CLEAR_AFTER_SECS: u32 = 30;

#[derive(Deserialize)]
pub(crate) struct RevealForm {
    #[serde(default)]
    csrf: String,
    /// A specific version, or empty for the current one.
    #[serde(default)]
    version: String,
}

#[derive(Template)]
#[template(path = "secrets/revealed.html")]
struct RevealedPage {
    shell: Shell,
    vault: String,
    row: SecretRow,
    version: String,
    is_current: bool,
    created: String,
    /// Rendered into the page once, HTML-escaped by Askama.
    value: Secret,
    shown: Shown,
    clear_after: u32,
    /// `keyring-reveal=copy-only`: the value is only in hidden inputs for
    /// Copy, never on screen.
    copy_only: bool,
}

impl RevealedPage {
    /// The value for the textarea. The HTML parser drops one line break
    /// straight after `<textarea>`, so start with one. Otherwise a value
    /// that begins with a line break would lose it on screen and on Copy.
    fn value(&self) -> String {
        format!("\n{}", self.value.expose())
    }

    /// HTML has no CR LF, and a one-line box no line breaks at all, so what is
    /// on the page isn't quite what is stored.
    fn changed_by_a_browser(&self) -> bool {
        match &self.shown {
            Shown::Typed { fields, .. } => fields.iter().any(|f| {
                let v = f.value.expose();
                v.contains('\r') || (!f.multiline && v.contains('\n'))
            }),
            _ => self.value.expose().contains('\r'),
        }
    }

    /// True when the revealed value (or a single-line typed field) starts or
    /// ends with a space, tab, or line break.
    fn has_edge_whitespace(&self) -> bool {
        match &self.shown {
            Shown::Typed { fields, .. } => fields.iter().any(|f| {
                !f.multiline && crate::routes::secrets::form::has_edge_whitespace(f.value.expose())
            }),
            _ => crate::routes::secrets::form::plain_has_edge_whitespace(self.value.expose()),
        }
    }

    fn type_label(&self) -> &'static str {
        match &self.shown {
            Shown::Typed { kind, .. } => kind.label(),
            _ => "",
        }
    }

    fn fields(&self) -> &[ShownField] {
        match &self.shown {
            Shown::Typed { fields, .. } => fields,
            _ => &[],
        }
    }

    fn connections(&self) -> &[ShownField] {
        match &self.shown {
            Shown::Typed { connections, .. } => connections,
            _ => &[],
        }
    }

    fn is_malformed(&self) -> bool {
        matches!(self.shown, Shown::Malformed)
    }

    /// The content type looks like one of Keyring's own, but isn't one that
    /// this version knows, so its form is that of a plain value.
    fn is_unknown_type(&self) -> bool {
        crate::secret_types::classify(Some(&self.row.content_type))
            == crate::secret_types::ContentKind::Unknown
    }
}

/// The page shown when someone tries to read or change a certificate's
/// backing secret directly.
pub(crate) fn managed_problem(shell: Shell, vault: &str, name: &str) -> crate::routes::error::Halt {
    crate::audit::refuse(crate::audit::Refusal::ManagedItem);
    PageError::new(
        shell,
        Problem::new(
            axum::http::StatusCode::FORBIDDEN,
            "This secret belongs to a certificate",
            format!("{name} holds the certificate of the same name, including its private key. Use the certificate's page to download it, so you see the warning first."),
        )
        .with_next(crate::routes::error::NextStep::Go {
            url: vault_path(vault, &format!("/certificates/{name}")),
            label: "Open the certificate",
        }),
    )
    .into()
}

/// Mark a response so browsers and proxies keep no copy.
pub(crate) fn no_store(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    h.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    res
}

pub(crate) async fn reveal(
    State(state): State<AppState>,
    session: CurrentSession,
    shell: Shell,
    Path((vault, name)): Path<(String, String)>,
    Form(form): Form<RevealForm>,
) -> PageResult {
    let (vault, shell) = current_vault(&session, shell, &vault)?;
    let (name, shell) = checked_name(&name, shell)?;
    let shell = crate::routes::vault_ctx::check_csrf(&session, &vault, &form.csrf, shell)?;
    let shell = crate::routes::audit_gate::require_audit(&state, shell)?;
    let version = form.version.trim();
    if !version.is_empty() && !is_valid_version(version) {
        crate::audit::refuse(crate::audit::Refusal::InvalidRequest);
        return Err(PageError::new(shell, Problem::not_found()).into());
    }
    let path = vault_path(&vault, &format!("/secrets/{name}"));
    // Back to the page with the Reveal button: the versions list for an
    // older version, otherwise the secret's own page.
    let confirm = if version.is_empty() {
        path.clone()
    } else {
        format!("{path}/versions")
    };
    // The reveal limit, from the versions list (properties only): the
    // current version's tag or the asked-for version's, whichever is
    // stricter. Checked before step-up, so nobody signs in again for a
    // refusal, and before any value is read. A certificate's backing
    // secret holds its private key: that goes through the certificate's
    // own download, never through reveal.
    let secrets = api(&state, &session, &vault);
    let asked = (!version.is_empty()).then_some(version);
    let limit = match crate::routes::reveal_limit::of_secret(&secrets, &name, asked).await {
        Ok((_, items)) if is_managed(&items) => {
            return Err(managed_problem(shell, &vault, &name));
        }
        Ok((limit, items)) => {
            // Who watches the item comes from its current version's tags,
            // whichever version is read: Key Vault keeps tags per version,
            // and Keyring writes them to the current one. Used only if the
            // reveal ends as a success.
            crate::notify::activity::note_read(items.first().map(|i| i.tags()));
            limit
        }
        Err(err) => return Err(azure_problem(shell, &err, Need::ReadSecrets, &path)),
    };
    if limit.refuses_reveal() {
        return Err(crate::routes::reveal_limit::refused(
            shell, &vault, "secret", &path,
        ));
    }
    let shell = crate::routes::step_up::require(&state, &session.0, shell, &confirm, &confirm)?;
    let bundle = match secrets.get_value(&name, asked).await {
        Ok(b) => b,
        Err(err) => return Err(read_problem(shell, &err, Need::ReadSecrets, &path, asked)),
    };
    // Which version was read goes on the audit event, with the call that read
    // it. The value never does.
    crate::audit::note_version(bundle.item.version());
    crate::audit::keep_kv_request();
    // Checked again on what was read, so a tag added since the list was
    // read still stops it. For an older version the current version's tag
    // is read again too. A refused value is dropped here, unused.
    let mut limit = limit.max(crate::reveal_limit::of(bundle.item.tags()));
    if asked.is_some() {
        match crate::routes::reveal_limit::of_secret(&secrets, &name, None).await {
            Ok((now, _)) => limit = limit.max(now),
            Err(err) => {
                drop(bundle);
                return Err(azure_problem(shell, &err, Need::ReadSecrets, &path));
            }
        }
    }
    if limit.refuses_reveal() || bundle.item.managed.unwrap_or(false) {
        drop(bundle);
        if limit.refuses_reveal() {
            return Err(crate::routes::reveal_limit::refused_after_read(
                shell, &vault, "secret", &path,
            ));
        }
        return Err(managed_problem(shell, &vault, &name));
    }
    let now = now_ts();
    let page = RevealedPage {
        version: bundle.item.version().to_owned(),
        is_current: version.is_empty(),
        created: bundle
            .item
            .attributes
            .created
            .map(dates::format_datetime)
            .unwrap_or_default(),
        row: SecretRow::from_item(&bundle.item, now),
        shown: shown(bundle.item.content_type.as_deref(), &bundle.value),
        value: bundle.value,
        clear_after: CLEAR_AFTER_SECS,
        copy_only: limit.copy_only(),
        shell,
        vault,
    };
    Ok(no_store(render(&page).into_response()))
}
