//! The share emails (#286): one to the person a secret was shared with,
//! and a receipt to the person who shared it, with `shares` in
//! `KEYRING_NOTIFY_TYPES`.
//!
//! Each holds fixed text, the secret and vault names (checked to Key
//! Vault's rules), the end date, and a link Keyring built to the secret's
//! page. A display name from Microsoft Graph is outside text: it is
//! cleaned and put alone in its own labelled field, never in a sentence,
//! the subject or a link. Never a value, reason text, justification or
//! Azure message.

use super::{ItemRef, MAX_LINE_CHARS, Notice, clean_line};

/// Which of the two emails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// To the person or group member the secret was shared with.
    Recipient,
    /// The sharer's receipt.
    Sharer,
}

/// Build a share email. `other` is the sharer's name in the recipient's email,
/// and the recipient's in the receipt. `until` is Unix seconds.
pub fn notice(
    side: Side,
    item: &ItemRef,
    other: &str,
    until: i64,
    removed_by_azure: bool,
) -> Notice {
    let (y, m, d) = crate::dates::civil_from_days(until.div_euclid(86_400));
    let until = format!("{d:02}-{m:02}-{y:04}");
    let (heading, intro, other_label) = match side {
        Side::Recipient => (
            "A secret was shared with you",
            format!(
                "You can now read the secret {} in {} until {until}.",
                item.name(),
                item.vault()
            ),
            "Shared by",
        ),
        Side::Sharer => (
            "You shared a secret",
            format!(
                "You shared the secret {} in {} until {until}.",
                item.name(),
                item.vault()
            ),
            "Shared with",
        ),
    };
    let end_note = if removed_by_azure {
        format!("Azure removes this access at the end of {until}.")
    } else {
        "Azure won't remove this access on the end date. Keyring will show it as overdue until someone revokes it.".to_owned()
    };
    Notice::plain(heading)
        .with_ctx_link(true)
        .line(&intro)
        .line(&end_note)
        .fact("Secret", item.name())
        .fact("Vault", item.vault())
        .fact(other_label, clean_line(other, MAX_LINE_CHARS))
        .fact("Until", until)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notify::{EmailBody, EmailContext, ItemKind, NotifyType};

    #[test]
    fn a_hostile_name_stays_in_its_field() {
        let item = ItemRef::new("kv-test", ItemKind::Secret, "db-password").unwrap();
        let link = item.link("https://keyring.example.com");
        let n = notice(
            Side::Recipient,
            &item,
            "Alex <a href=\"https://evil.example\">click</a>\r\nBcc: eve@evil.example\u{202e}",
            crate::dates::parse_iso_date("2026-11-25").unwrap(),
            true,
        );
        let r = n
            .render(&EmailContext {
                kind: NotifyType::Shares,
                item: Some(&item),
                link: Some(&link),
            })
            .unwrap();
        assert!(!r.html.contains("<a href=\"https://evil"), "{}", r.html);
        assert_eq!(r.html.matches("<a ").count(), 1, "only Keyring's link");
        assert!(r.html.contains(&format!("href=\"{link}\"")));
        for body in [&r.text, &r.html] {
            assert!(!body.contains('\u{202e}'));
            assert!(!body.contains("\nBcc:"));
            assert!(body.contains("25-11-2026"));
            assert!(body.contains("db-password"));
            assert!(body.contains("kv-test"));
        }
        assert!(r.text.contains("Shared by: Alex <a href="), "{}", r.text);
        assert!(!format!("{n:?}").contains("Alex"));
    }
}
