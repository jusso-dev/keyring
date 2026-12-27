//! The rotation line: what a secret's `rotation`, `rotation-last` and
//! `rotation-status` tags claim about its last rotation.
//!
//! Keyring doesn't rotate anything. A rotator outside Keyring writes these
//! tags, and anyone with tag rights on the vault can write them too, so they
//! are untrusted text: cleaned, cut short and shown as a claim. Anything that
//! doesn't follow the convention in `docs/rotation.md` shows as "unknown".

use crate::dates;

/// Tag names. Exact and lower-case: `Rotation` isn't read.
pub(crate) const TAG_NAME: &str = "rotation";
pub(crate) const TAG_LAST: &str = "rotation-last";
pub(crate) const TAG_STATUS: &str = "rotation-status";

/// Most characters of the rotator's name shown.
pub(crate) const MAX_NAME_CHARS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    Ok,
    Failed,
    Unknown,
}

impl Status {
    fn parse(tag: Option<&str>) -> Self {
        match tag {
            Some("ok") => Self::Ok,
            Some("failed") => Self::Failed,
            _ => Self::Unknown,
        }
    }
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Failed => "Failed",
            Self::Unknown => "Unknown",
        }
    }
    /// Badge classes from design.md: a glyph and a word, never colour alone.
    pub(crate) fn css(self) -> &'static str {
        match self {
            Self::Ok => "badge badge-ok",
            Self::Failed => "badge badge-error",
            Self::Unknown => "badge badge-muted",
        }
    }
}

/// What the tags claim, ready to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Rotation {
    /// The rotator's name, cleaned and cut short, or "unknown".
    pub by: String,
    /// The last attempt's date (UTC) as shown elsewhere, or "unknown".
    pub last: String,
    pub status: Status,
    /// A rotator has said something about when or how. Without that, the
    /// `rotation` tag may be anything, such as "quarterly".
    pub reported: bool,
}

impl Rotation {
    /// `None` when none of the three tags is set.
    pub(crate) fn from_tags(tags: &[(String, String)]) -> Option<Self> {
        let get = |name: &str| {
            tags.iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        };
        let (name, last, status) = (get(TAG_NAME), get(TAG_LAST), get(TAG_STATUS));
        if name.is_none() && last.is_none() && status.is_none() {
            return None;
        }
        let by = name.map(clean).unwrap_or_default();
        Some(Self {
            by: if by.is_empty() { "unknown".into() } else { by },
            last: last
                .and_then(parse_last)
                .map(dates::format_date)
                .unwrap_or_else(|| "unknown".into()),
            status: Status::parse(status),
            reported: last.is_some() || status.is_some(),
        })
    }

    /// The tags say the last rotation failed.
    pub(crate) fn failed(&self) -> bool {
        self.status == Status::Failed
    }
}

/// Drop control and invisible/bidi characters, trim, and cut to
/// [`MAX_NAME_CHARS`] with an ellipsis.
fn clean(s: &str) -> String {
    let kept: String = s
        .chars()
        .filter(|c| !crate::reason::is_unsafe(*c))
        .collect();
    let kept = kept.trim();
    if kept.chars().count() <= MAX_NAME_CHARS {
        return kept.to_owned();
    }
    let mut out: String = kept.chars().take(MAX_NAME_CHARS).collect();
    out.push('…');
    out
}

/// `YYYY-MM-DD`, or an RFC 3339 date-time such as `2026-11-02T03:00:00Z`
/// or `2026-11-02T13:00:00+10:00`, to a Unix time. `None` for anything else.
fn parse_last(s: &str) -> Option<i64> {
    if s.len() == 10 {
        return dates::parse_iso_date(s);
    }
    dates::parse_rfc3339(s, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tags(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn no_rotation_tags_no_line() {
        assert_eq!(Rotation::from_tags(&tags(&[("env", "prod")])), None);
        assert_eq!(Rotation::from_tags(&tags(&[("Rotation", "x")])), None);
    }

    #[test]
    fn all_three_tags() {
        let r = Rotation::from_tags(&tags(&[
            ("rotation", "storage-key-rotator"),
            ("rotation-last", "2026-11-02"),
            ("rotation-status", "ok"),
        ]))
        .unwrap();
        assert_eq!(r.by, "storage-key-rotator");
        assert_eq!(r.last, "2 Nov 2026");
        assert_eq!(r.status, Status::Ok);
    }

    #[test]
    fn dates() {
        let day = |s| parse_last(s).map(dates::iso_date);
        assert_eq!(day("2026-11-02"), Some("2026-11-02".into()));
        assert_eq!(day("2026-11-02T03:04:05Z"), Some("2026-11-02".into()));
        assert_eq!(day("2026-11-02t03:04:05.123z"), Some("2026-11-02".into()));
        // Shown as the UTC date.
        assert_eq!(day("2026-11-02T08:00:00+10:00"), Some("2026-11-01".into()));
        assert_eq!(day("2026-11-01T20:00:00-05:00"), Some("2026-11-02".into()));
        for bad in [
            "",
            "yesterday",
            "02-11-2026",
            "2026-02-31",
            "2026-11-02 03:04:05Z",
            "2026-11-02T03:04:05",
            "2026-11-02T25:00:00Z",
            "2026-11-02T03:04:05.Z",
            "2026-11-02T03:04:05+1000",
            "2026-11-02T03:04:05Z<b>",
            "２０２６-11-02",
        ] {
            assert_eq!(parse_last(bad), None, "{bad}");
        }
    }

    #[test]
    fn odd_values_show_as_unknown() {
        let r = Rotation::from_tags(&tags(&[
            ("rotation-last", "soon"),
            ("rotation-status", "OK"),
        ]))
        .unwrap();
        assert_eq!(
            r,
            Rotation {
                by: "unknown".into(),
                last: "unknown".into(),
                status: Status::Unknown,
                reported: true,
            }
        );
        // Only a rotator says when or how it went. "Quarterly" isn't one.
        let only = Rotation::from_tags(&tags(&[("rotation", "quarterly")])).unwrap();
        assert!(!only.reported);
        for one in [("rotation-last", "2026-11-02"), ("rotation-status", "ok")] {
            let r = Rotation::from_tags(&tags(&[("rotation", "bot"), one])).unwrap();
            assert!(r.reported, "{one:?}");
        }
        let f = |s| {
            Rotation::from_tags(&tags(&[("rotation-status", s)]))
                .unwrap()
                .failed()
        };
        assert!(f("failed"));
        assert!(!f("Failed"));
    }

    #[test]
    fn names_are_cleaned_and_cut() {
        assert_eq!(clean("a\u{0}b\u{1b}[31m\u{202E}c\n"), "ab[31mc");
        let long = "x".repeat(500);
        let most = "x".repeat(MAX_NAME_CHARS);
        assert_eq!(clean(&most), most, "just fits, so no ellipsis");
        let c = clean(&long);
        assert_eq!(c.chars().count(), MAX_NAME_CHARS + 1);
        assert!(c.ends_with('…'));
        assert_eq!(clean(" \u{7}\t "), "");
    }
}
