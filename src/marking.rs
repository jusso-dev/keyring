//! Agency-selected protective marking. The display strings are also used in
//! CSV and HTML. They must never come from request data or free-form text.
use crate::config::ConfigError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Marking {
    Unofficial,
    Official,
    Sensitive,
    Protected,
}

impl Marking {
    pub(crate) fn parse(value: &str) -> Result<Self, ConfigError> {
        match value {
            "UNOFFICIAL" => Ok(Self::Unofficial),
            "OFFICIAL" => Ok(Self::Official),
            "OFFICIAL: Sensitive" => Ok(Self::Sensitive),
            "PROTECTED" => Ok(Self::Protected),
            _ => Err(ConfigError::Invalid {
                name: "KEYRING_PROTECTIVE_MARKING",
                reason: "expected UNOFFICIAL, OFFICIAL, OFFICIAL: Sensitive or PROTECTED".into(),
            }),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Unofficial => "UNOFFICIAL",
            Self::Official => "OFFICIAL",
            Self::Sensitive => "OFFICIAL: Sensitive",
            Self::Protected => "PROTECTED",
        }
    }

    // Australian Government Email Protective Marking Standard, section 7.
    pub(crate) fn header(self, sender: &crate::notify::Address) -> String {
        let sec = match self {
            Self::Sensitive => "OFFICIAL:Sensitive",
            _ => self.label(),
        };
        format!(
            "VER=2025.1, NS=gov.au, SEC={sec}, ORIGIN={}",
            sender.as_str()
        )
    }
}

tokio::task_local! {
    // Scope the entire HTTP render, including public pages and error paths
    // without a session. Background mail uses the notifier's own settings.
    pub(crate) static REQUEST: Option<Marking>;
}

pub(crate) fn label() -> Option<&'static str> {
    REQUEST
        .try_with(|m| m.map(Marking::label))
        .unwrap_or_default()
}

/// Prefix the completed document once, including header-only exports.
/// Keep the original rows, quoting and formula guards intact.
pub(crate) fn csv(mut document: String) -> String {
    if let Some(label) = label() {
        document.insert_str(0, &format!("Protective marking,{label}\r\n"));
    }
    document
}
