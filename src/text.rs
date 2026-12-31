//! Wording: what depends on a number, and text made fit for one line.

use std::borrow::Borrow;

/// The ending a regular noun takes after `n`: "1 vault", "2 vaults",
/// "0 vaults".
pub(crate) fn s(n: impl Borrow<usize>) -> &'static str {
    // Templates pass a field by reference.
    if *n.borrow() == 1 { "" } else { "s" }
}

/// `n` and the noun, as in "1 vault" and "2 vaults".
pub(crate) fn count(n: impl Borrow<usize>, one: &str) -> String {
    let n = *n.borrow();
    format!("{n} {one}{}", s(n))
}

/// "1 day", "30 days": for a number that comes from a setting.
pub(crate) fn days(n: impl Borrow<u32>) -> String {
    count(*n.borrow() as usize, "day")
}

/// The parts as a sentence has them: "a", "a and b", "a, b and c".
pub(crate) fn and(parts: &[String]) -> String {
    match parts {
        [] => String::new(),
        [one] => one.clone(),
        [first @ .., last] => format!("{} and {last}", first.join(", ")),
    }
}

/// `s` with a capital, to start a sentence.
pub(crate) fn upper_first(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

/// `raw` on one line: each run of white space and control, format or other
/// invisible characters ([`crate::reason::is_unsafe`]) is one space, and
/// there is none at the ends.
pub(crate) fn one_line(raw: &str) -> String {
    let gap = |c: char| c.is_whitespace() || crate::reason::is_unsafe(c);
    let words = raw.split(gap).filter(|w| !w.is_empty());
    words.collect::<Vec<_>>().join(" ")
}

/// `raw` with hidden control, zero-width and bidirectional formatting
/// characters ([`crate::reason::is_unsafe`]) removed while preserving line
/// breaks (`\n`) and ordinary Unicode scripts.
pub(crate) fn clean_multiline(raw: &str) -> String {
    raw.replace("\r\n", "\n")
        .replace('\r', "\n")
        .split('\n')
        .map(|line| {
            line.chars()
                .filter(|&c| !crate::reason::is_unsafe(c))
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_are_joined_as_a_sentence_has_them() {
        let said = |parts: &[&str]| and(&parts.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>());
        assert_eq!(said(&[]), "");
        assert_eq!(said(&["a"]), "a");
        assert_eq!(said(&["a", "b"]), "a and b");
        assert_eq!(said(&["a", "b", "c"]), "a, b and c");
    }

    #[test]
    fn one_is_the_only_singular() {
        assert_eq!(
            [0, 1, 2, 21].map(|n| count(n, "vault")),
            ["0 vaults", "1 vault", "2 vaults", "21 vaults"]
        );
        assert_eq!([1, 30].map(days), ["1 day", "30 days"]);
    }

    #[test]
    fn clean_multiline_strips_bidi_and_keeps_lines_and_scripts() {
        assert_eq!(
            clean_multiline("Prod\u{202E}ved\u{200B}\r\nLine 2 \x1bمرحبا Größe 日本語"),
            "Prodved\nLine 2 مرحبا Größe 日本語"
        );
    }
}
