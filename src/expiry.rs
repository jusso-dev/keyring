//! Group secrets, certificates and keys by when they expire, and write the
//! result as CSV. Pure functions, tested with fixed dates.

use crate::dates;

const DAY: i64 = 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Group {
    Expired,
    Within7,
    Within30,
    Within90,
    Later,
    NoExpiry,
}

impl Group {
    pub(crate) const ALL: [Group; 6] = [
        Group::Expired,
        Group::Within7,
        Group::Within30,
        Group::Within90,
        Group::Later,
        Group::NoExpiry,
    ];

    pub(crate) fn of(expires: Option<i64>, now: i64) -> Self {
        match expires {
            None => Self::NoExpiry,
            Some(e) if e <= now => Self::Expired,
            Some(e) if e - now <= 7 * DAY => Self::Within7,
            Some(e) if e - now <= 30 * DAY => Self::Within30,
            Some(e) if e - now <= 90 * DAY => Self::Within90,
            Some(_) => Self::Later,
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Expired => "Expired",
            Self::Within7 => "Next 7 days",
            Self::Within30 => "8 to 30 days",
            Self::Within90 => "31 to 90 days",
            Self::Later => "More than 90 days",
            Self::NoExpiry => "No expiry set",
        }
    }

    pub(crate) fn slug(self) -> &'static str {
        match self {
            Self::Expired => "expired",
            Self::Within7 => "7",
            Self::Within30 => "30",
            Self::Within90 => "90",
            Self::Later => "later",
            Self::NoExpiry => "none",
        }
    }

    pub(crate) fn css(self) -> &'static str {
        match self {
            Self::Expired | Self::Within7 => "badge-error",
            Self::Within30 => "badge-warn",
            _ => "badge-muted",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum ItemType {
    Secret,
    Certificate,
    Key,
}

impl ItemType {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Secret => "Secret",
            Self::Certificate => "Certificate",
            Self::Key => "Key",
        }
    }
    pub(crate) fn slug(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Certificate => "certificate",
            Self::Key => "key",
        }
    }
    pub(crate) fn path(self) -> &'static str {
        match self {
            Self::Secret => "/secrets",
            Self::Certificate => "/certificates",
            Self::Key => "/keys",
        }
    }
}

/// One item with a date, from any vault. Properties only, never values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Item {
    pub vault: String,
    pub kind: ItemType,
    pub name: String,
    pub enabled: bool,
    pub expires: Option<i64>,
    pub not_before: Option<i64>,
    /// When the current version was made: when the value last changed.
    /// Key Vault gives it on the list calls.
    pub created: Option<i64>,
    /// A secret's content type. Empty for certificates and keys, whose list
    /// calls don't give one.
    pub content_type: String,
    /// A secret or key that backs a certificate.
    pub managed: bool,
    pub tags: Vec<(String, String)>,
}

impl Item {
    /// The note in the `description` tag, or empty.
    pub(crate) fn description(&self) -> &str {
        self.tags
            .iter()
            .find(|(k, _)| k == crate::description::TAG)
            .map_or("", |(_, v)| v.as_str())
    }
    /// The `owner` tag, or empty.
    pub(crate) fn owner(&self) -> &str {
        self.tag(crate::owner::OWNER_TAG)
    }
    /// The `notify` tag, or empty.
    pub(crate) fn notify(&self) -> &str {
        self.tag(crate::owner::NOTIFY_TAG)
    }
    fn tag(&self, name: &str) -> &str {
        self.tags
            .iter()
            .find(|(k, _)| k == name)
            .map_or("", |(_, v)| v.as_str())
    }
    pub(crate) fn group(&self, now: i64) -> Group {
        Group::of(self.expires, now)
    }
    pub(crate) fn expires_text(&self) -> String {
        self.expires.map(dates::format_date).unwrap_or_default()
    }
    pub(crate) fn expires_note(&self, now: i64) -> String {
        self.expires
            .map(|e| dates::relative_days(e, now))
            .unwrap_or_default()
    }
    /// True when the item has the tag `name`, or `name=value`, ignoring
    /// case, as the lists match ([`crate::routes::tag_rows::matches_filter`]):
    /// `owner` and `notify` are found like any tag, and a `notify` value
    /// matches any one address in it. An empty filter matches everything.
    pub(crate) fn has_tag(&self, filter: &str) -> bool {
        crate::routes::tag_rows::matches_filter(filter, &self.tags)
    }

    /// The tags as `name=value; ...`, without the description, owner and
    /// notify, which have their own columns.
    pub(crate) fn tags_text(&self) -> String {
        self.tags
            .iter()
            .filter(|(k, _)| !crate::owner::has_own_field(k))
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// Sort for display: soonest first, items with no expiry last, then by
/// vault and name.
pub(crate) fn sort(items: &mut [Item]) {
    items.sort_by(|a, b| {
        (a.expires.is_none(), a.expires, &a.vault, a.kind, &a.name).cmp(&(
            b.expires.is_none(),
            b.expires,
            &b.vault,
            b.kind,
            &b.name,
        ))
    });
}

/// Count items in each group, in [`Group::ALL`] order.
pub(crate) fn counts(items: &[Item], now: i64) -> [usize; 6] {
    let mut out = [0; 6];
    for i in items {
        let g = i.group(now);
        let idx = Group::ALL.iter().position(|x| *x == g).unwrap_or(5);
        out[idx] += 1;
    }
    out
}

fn needs_formula_guard(v: &str) -> bool {
    v.starts_with(['=', '+', '-', '@', '\t', '\r', '\n', '|'])
        || v.trim_start().starts_with(['=', '+', '-', '@', '|'])
}

/// Append one escaped CSV field directly to `out` with zero intermediate allocations.
pub(crate) fn push_csv_field(out: &mut String, v: &str) {
    let guard = needs_formula_guard(v);
    let quote = v.contains([',', '"', '\n', '\r']);
    if quote {
        out.push('"');
    }
    if guard {
        out.push('\'');
    }
    if quote && v.contains('"') {
        for ch in v.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
        }
    } else {
        out.push_str(v);
    }
    if quote {
        out.push('"');
    }
}

/// Streaming RFC 4180 CSV writer with formula-injection protection.
pub(crate) struct CsvWriter {
    out: String,
    col: usize,
}

impl CsvWriter {
    pub(crate) fn with_header(header: &str, capacity: usize) -> Self {
        let mut out = String::with_capacity(header.len() + capacity);
        out.push_str(header);
        Self { out, col: 0 }
    }

    pub(crate) fn field(&mut self, v: &str) {
        if self.col > 0 {
            self.out.push(',');
        }
        push_csv_field(&mut self.out, v);
        self.col += 1;
    }

    pub(crate) fn raw(&mut self, v: &str) {
        if self.col > 0 {
            self.out.push(',');
        }
        self.out.push_str(v);
        self.col += 1;
    }

    pub(crate) fn end_row(&mut self) {
        self.out.push_str("\r\n");
        self.col = 0;
    }

    pub(crate) fn row(&mut self, cols: &[&str]) {
        for &c in cols {
            self.field(c);
        }
        self.end_row();
    }

    pub(crate) fn into_string(self) -> String {
        self.out
    }
}

/// One CSV field. Quotes when needed, and stops spreadsheets treating a
/// value as a formula (CSV injection) by prefixing `'`.
pub(crate) fn csv_field(v: &str) -> String {
    let mut out = String::with_capacity(v.len() + 3);
    push_csv_field(&mut out, v);
    out
}

/// Format a `NOT READ` CSV row with `total_cols` columns (vault, `NOT READ`, reason, then blanks).
pub(crate) fn not_read_csv_row(vault: &str, reason: &str, total_cols: usize) -> String {
    let mut w = CsvWriter::with_header("", vault.len() + reason.len() + total_cols + 16);
    w.field(vault);
    w.raw("NOT READ");
    w.field(reason);
    for _ in 3..total_cols {
        w.raw("");
    }
    w.end_row();
    w.into_string()
}

/// CSV of items. Columns: vault, type, name, status, expires (ISO), group,
/// description, owner, notify, tags. No values.
pub(crate) fn to_csv(items: &[Item], now: i64) -> String {
    let mut w = CsvWriter::with_header(
        "Vault,Type,Name,Enabled,Expires (UTC),Group,Description,Owner,Notify,Tags\r\n",
        items.len() * 128,
    );
    for i in items {
        w.field(&i.vault);
        w.raw(i.kind.label());
        w.field(&i.name);
        w.raw(if i.enabled { "Yes" } else { "No" });
        if let Some(exp) = i.expires {
            w.raw(&dates::iso_date(exp));
        } else {
            w.raw("");
        }
        w.raw(i.group(now).label());
        w.field(i.description());
        w.field(i.owner());
        w.field(i.notify());
        w.field(&i.tags_text());
        w.end_row();
    }
    w.into_string()
}

/// A CSV row for a vault that isn't in the export, so the file can't be
/// taken for a complete report. The columns line up with [`to_csv`]: the
/// vault, `NOT READ` in the Type column and the reason in the Name column.
pub(crate) fn not_read_row(vault: &str, reason: &str) -> String {
    not_read_csv_row(vault, reason, 10)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn item(name: &str, exp: Option<i64>) -> Item {
        Item {
            vault: "kv".into(),
            kind: ItemType::Secret,
            name: name.into(),
            enabled: true,
            expires: exp,
            not_before: None,
            created: None,
            content_type: String::new(),
            managed: false,
            tags: vec![("env".into(), "prod".into())],
        }
    }

    #[test]
    fn groups_at_the_edges() {
        assert_eq!(Group::of(None, NOW), Group::NoExpiry);
        assert_eq!(Group::of(Some(NOW), NOW), Group::Expired);
        assert_eq!(Group::of(Some(NOW - 1), NOW), Group::Expired);
        assert_eq!(Group::of(Some(NOW + 1), NOW), Group::Within7);
        assert_eq!(Group::of(Some(NOW + 7 * DAY), NOW), Group::Within7);
        assert_eq!(Group::of(Some(NOW + 7 * DAY + 1), NOW), Group::Within30);
        assert_eq!(Group::of(Some(NOW + 30 * DAY), NOW), Group::Within30);
        assert_eq!(Group::of(Some(NOW + 30 * DAY + 1), NOW), Group::Within90);
        assert_eq!(Group::of(Some(NOW + 90 * DAY), NOW), Group::Within90);
        assert_eq!(Group::of(Some(NOW + 90 * DAY + 1), NOW), Group::Later);
    }

    #[test]
    fn counts_and_sorting() {
        let mut items = vec![
            item("none", None),
            item("later", Some(NOW + 200 * DAY)),
            item("gone", Some(NOW - DAY)),
            item("soon", Some(NOW + 2 * DAY)),
            item("month", Some(NOW + 20 * DAY)),
            item("quarter", Some(NOW + 60 * DAY)),
            item("gone2", Some(NOW - 5 * DAY)),
        ];
        assert_eq!(counts(&items, NOW), [2, 1, 1, 1, 1, 1]);
        sort(&mut items);
        let names: Vec<_> = items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["gone2", "gone", "soon", "month", "quarter", "later", "none"]
        );
    }

    #[test]
    fn csv_has_properties_only_and_is_safe() {
        let mut evil = item("=HYPERLINK(\"x\")", Some(NOW + DAY));
        evil.tags = vec![("note".into(), "a,b".into())];
        let csv = to_csv(&[item("db-password", Some(NOW + 3 * DAY)), evil], NOW);
        let lines: Vec<_> = csv.lines().collect();
        assert_eq!(
            lines[0],
            "Vault,Type,Name,Enabled,Expires (UTC),Group,Description,Owner,Notify,Tags"
        );
        assert_eq!(
            lines[1],
            "kv,Secret,db-password,Yes,2027-01-18,Next 7 days,,,,env=prod"
        );
        assert!(
            lines[2].starts_with("kv,Secret,\"'=HYPERLINK(\"\"x\"\")\""),
            "{}",
            lines[2]
        );
        assert!(lines[2].ends_with(",,\"note=a,b\""));
        // A description is guarded like every other free-text field, and
        // isn't repeated in the tags.
        let mut noted = item("noted", None);
        noted
            .tags
            .push(("description".into(), "=cmd|' /C calc'!A0\nline two".into()));
        let csv = to_csv(&[noted], NOW);
        let row = csv.split("\r\n").nth(1).unwrap();
        assert!(
            row.ends_with(",\"'=cmd|' /C calc'!A0\nline two\",,,env=prod"),
            "{row}"
        );
        assert_eq!(csv_field("-1+1"), "'-1+1");
        assert_eq!(csv_field("plain"), "plain");
    }
}
