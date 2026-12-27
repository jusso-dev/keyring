//! An edit form that comes again because somebody else is at the same item.
//! Nothing that was typed has to be remembered, but for a value, which no page
//! has put back in it.

use axum::http::StatusCode;

use crate::routes::error::Problem;
use crate::routes::tag_rows::{TagField, TagPost};

/// Why a form that was sent wasn't saved.
pub(crate) enum Unsaved {
    /// Somebody changed the item after the form was opened, and the form writes
    /// back everything it shows. It comes again with what the item has now.
    Outdated(Outdated),
    /// Another change to it is still going through, say. The form comes again
    /// as it was sent, under what is to be said.
    NotSent(Box<Problem>),
}

impl Unsaved {
    pub(crate) fn status(&self) -> StatusCode {
        match self {
            Self::Outdated(_) => StatusCode::CONFLICT,
            Self::NotSent(problem) => problem.status,
        }
    }
}

/// One field of the form that was posted, where it isn't what the item has
/// now.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Was {
    pub what: String,
    /// Empty for a field that was left or made empty.
    pub had: String,
}

/// What a posted form had where the item has something else.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Outdated(pub Vec<Was>);

impl Outdated {
    pub(crate) fn field(mut self, what: &str, had: &str, now: &str) -> Self {
        // A browser posts line breaks as CRLF.
        let had = had.trim().replace("\r\n", "\n");
        if had != now.trim().replace("\r\n", "\n") {
            self.0.push(Was {
                what: what.to_owned(),
                had,
            });
        }
        self
    }

    /// One that has something odd in it, which the browser may have changed,
    /// isn't different when nobody touched it.
    pub(crate) fn owners(mut self, had: &crate::owner::Fields, now: &crate::owner::Fields) -> Self {
        for (what, had, now) in [
            ("Owner", &had.owner, &now.owner),
            ("Notify", &had.notify, &now.notify),
        ] {
            if !crate::owner::untouched(had, Some(now)) {
                self = self.field(what, had, now);
            }
        }
        self
    }

    pub(crate) fn reveal(
        self,
        had: &crate::reveal_limit::Field,
        now: &crate::reveal_limit::Field,
    ) -> Self {
        self.field("Reveal limit", had.says(), now.says())
    }

    /// Tags by name, whichever row they were on, and every row that was typed
    /// in: two of one name, or one without a name yet.
    pub(crate) fn tags(mut self, had: &TagPost, now: &TagField) -> Self {
        let Some(had) = had.typed() else {
            return self;
        };
        let now: Vec<(&str, &str)> = (now.rows.iter())
            .filter(|r| !r.name.is_empty())
            .map(|r| (r.name.as_str(), r.value.as_str()))
            .collect();
        for (name, value) in &had {
            if !now.contains(&(name, value)) {
                self.0.push(Was {
                    what: if name.trim().is_empty() {
                        "Tag with no name".to_owned()
                    } else {
                        format!("Tag {name}")
                    },
                    had: (*value).to_owned(),
                });
            }
        }
        for (name, _) in &now {
            if !had.iter().any(|(n, _)| n == name) {
                self.0.push(Was {
                    what: format!("Tag {name}"),
                    had: "not there".to_owned(),
                });
            }
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tags(pairs: &[(&str, &str)]) -> TagField {
        let tags = pairs.iter().map(|(k, v)| ((*k).into(), (*v).into()));
        TagField::of(&tags.collect())
    }

    fn typed(pairs: &[(&str, &str)]) -> TagPost {
        let mut post = TagPost::default();
        post.take("tag-rows", "1".into());
        for (i, (k, v)) in pairs.iter().enumerate() {
            post.take(&format!("tag-name-{}", i + 1), (*k).into());
            post.take(&format!("tag-value-{}", i + 1), (*v).into());
        }
        post
    }

    #[test]
    fn only_what_differs_is_listed() {
        let same = Outdated::default()
            .field("Description", "Two\r\nlines ", "Two\nlines")
            .tags(
                &typed(&[("", ""), ("env", "prod")]),
                &tags(&[("env", "prod")]),
            )
            // With no tag rows in the form at all.
            .tags(&TagPost::default(), &tags(&[("env", "prod")]))
            .owners(
                &crate::owner::Fields {
                    notify: "a@example.comb@example.com".into(),
                    ..Default::default()
                },
                &crate::owner::Fields {
                    notify: "a@example.com\nb@example.com".into(),
                    ..Default::default()
                },
            );
        assert_eq!(same, Outdated::default());
        let was = Outdated::default()
            .field("Description", "", "A note")
            .field("Expires", "2027-01-03", "")
            .tags(
                &typed(&[("env", "prod"), ("team", "pay"), ("team", "ops"), ("", "x")]),
                &tags(&[("env", "test"), ("tier", "1")]),
            );
        let said: Vec<(&str, &str)> = (was.0.iter()).map(|w| (&*w.what, &*w.had)).collect();
        assert_eq!(
            said,
            [
                ("Description", ""),
                ("Expires", "2027-01-03"),
                ("Tag env", "prod"),
                ("Tag team", "pay"),
                ("Tag team", "ops"),
                ("Tag with no name", "x"),
                ("Tag tier", "not there"),
            ]
        );
    }
}
