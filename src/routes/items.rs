//! Shared vault-item list scaffolding for secrets, certificates and keys:
//! common query filters (`q`, `tag`, `mine`), tag/owner metadata extraction,
//! status dropdown options, and tag suggestions.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::routes::tag_rows::{self, Suggestions};
use crate::routes::vault_ctx::vault_path;

/// Tag, description and owner metadata shared by `SecretRow`, `CertRow` and `KeyRow`.
pub(crate) struct ItemMeta {
    /// Tags, without `description`, `owner` and `notify`.
    pub tags: Vec<(String, String)>,
    /// The note in the `description` tag, or empty.
    pub description: String,
    /// The `owner` and `notify` tags.
    pub owners: crate::owner::OfItem,
    /// The tags the tag filter and search box match: every tag except
    /// `description` (`owner` and `notify` included).
    pub filter_tags: Vec<(String, String)>,
    pub filter_text: String,
}

impl ItemMeta {
    /// `content_type` is a secret's, and empty for the other kinds.
    pub(crate) fn from_item(
        name: &str,
        raw_tags: &BTreeMap<String, String>,
        content_type: &str,
    ) -> Self {
        let tags: Vec<(String, String)> = crate::owner::without_fields(raw_tags)
            .into_iter()
            .map(|(k, v)| (crate::text::one_line(&k), crate::text::one_line(&v)))
            .collect();
        let owners = crate::owner::OfItem::of(raw_tags);
        let description = crate::description::display(raw_tags);
        let filter_tags = tag_rows::filter_tags(raw_tags);
        let every = raw_tags.iter().map(|(k, v)| (k.as_str(), v.as_str()));
        let filter_text = tag_rows::filter_text(name, every, content_type);
        Self {
            tags,
            description,
            owners,
            filter_tags,
            filter_text,
        }
    }
}

/// Filter parameters shared by the Secrets, Certificates and Keys list pages.
///
/// Embedded via `#[serde(flatten)]` in each list's query struct; all fields are
/// strings so `serde_urlencoded` handles flattening cleanly.
#[derive(Debug, Default, Clone, Deserialize)]
pub(crate) struct CommonListFilter {
    #[serde(default)]
    pub q: String,
    /// `key` or `key=value`.
    #[serde(default)]
    pub tag: String,
    /// "Open it by its name", from the page shown when the list can't be
    /// read. Not a filter.
    #[serde(default)]
    pub open: Option<String>,
    /// "Owned by me": any value turns it on. Matched against the signed-in
    /// person's UPN, never a posted address.
    #[serde(default)]
    pub mine: String,
}

impl CommonListFilter {
    pub(crate) fn is_empty(&self) -> bool {
        self.q.trim().is_empty() && self.tag.trim().is_empty() && !self.mine()
    }

    pub(crate) fn mine(&self) -> bool {
        crate::owner::mine_on(&self.mine)
    }

    /// Match the shared filters (`mine`, `q`, `tag`) against one item row.
    /// `extra_q` lets a kind search an additional field (such as certificate
    /// thumbprint) alongside `filter_text`.
    pub(crate) fn matches(
        &self,
        filter_text: &str,
        filter_tags: &[(String, String)],
        owners: &crate::owner::OfItem,
        extra_q: Option<&str>,
        upn: Option<&str>,
    ) -> bool {
        if self.mine() && !owners.names(upn) {
            return false;
        }
        let q = self.q.trim().to_lowercase();
        if !q.is_empty()
            && !filter_text.contains(&q)
            && !extra_q.is_some_and(|e| e.to_lowercase().contains(&q))
        {
            return false;
        }
        tag_rows::matches_filter(&self.tag, filter_tags)
    }

    /// Build a paginated list URL preserving the shared filter parameters plus
    /// any kind-specific `extra_params` (each prefixed with `&`, or empty).
    pub(crate) fn page_url(
        &self,
        vault: &str,
        base: &str,
        extra_params: &str,
        page: usize,
    ) -> String {
        let enc = crate::auth::return_to::encode;
        vault_path(
            vault,
            &format!(
                "{base}?q={}&tag={}{extra_params}{}&page={page}",
                enc(&self.q),
                enc(&self.tag),
                if self.mine() { "&mine=1" } else { "" },
            ),
        )
    }
}

/// One option in a list page's Status dropdown (`show` filter).
pub(crate) struct ShowOption {
    pub value: &'static str,
    pub label: &'static str,
    pub selected: bool,
}

impl ShowOption {
    pub(crate) fn list(options: &[(&'static str, &'static str)], selected: &str) -> Vec<Self> {
        options
            .iter()
            .map(|&(value, label)| Self {
                value,
                label,
                selected: selected == value,
            })
            .collect()
    }
}

/// Build bulk-form tag suggestions and filter dropdown options from a list's
/// rows, including each item's `owner` tag.
pub(crate) fn tag_suggestions<'a>(
    rows: impl Iterator<Item = (&'a [(String, String)], &'a str)>,
) -> (Suggestions, Vec<String>) {
    let suggest = Suggestions::from_sets(rows.map(|(tags, owner)| {
        tags.iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .chain(std::iter::once((crate::owner::OWNER_TAG, owner)))
    }));
    let options = suggest.filter_options();
    (suggest, options)
}
