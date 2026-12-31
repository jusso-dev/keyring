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

fn is_visible_non_ascii(c: char) -> bool {
    !c.is_ascii() && !c.is_whitespace() && !crate::reason::is_unsafe(c)
}

fn is_variation_selector(c: char) -> bool {
    matches!(c, '\u{FE0E}' | '\u{FE0F}')
}

fn is_joiner(c: char) -> bool {
    matches!(c, '\u{200C}' | '\u{200D}')
}

/// True when `chars[i]` is safe to keep in display text, descriptions, and
/// editable tags. Strips every control, bidi, zero-width and invisible
/// character in [`crate::reason::is_unsafe`] except:
/// - text/emoji variation selectors (`U+FE0E`, `U+FE0F`) immediately after a
///   visible non-ASCII character (or before `U+20E3` keycap after ASCII
///   `0`–`9`, `#`, or `*`), and
/// - `U+200C` (ZWNJ) and `U+200D` (ZWJ) directly joining two visible non-ASCII
///   characters (with an optional variation selector before the joiner, as in
///   `🏳️‍🌈`), so Persian, Hindi/Indic scripts and multi-part emoji render intact
///   while ASCII, edge, and standalone invisible spoofs stay stripped.
fn is_safe_display_at(chars: &[char], i: usize) -> bool {
    let c = chars[i];
    if !crate::reason::is_unsafe(c) {
        return true;
    }
    if is_variation_selector(c) {
        let prev = i.checked_sub(1).and_then(|p| chars.get(p)).copied();
        let next = chars.get(i + 1).copied();
        if prev.is_some_and(is_visible_non_ascii) {
            return true;
        }
        return next == Some('\u{20E3}')
            && prev.is_some_and(|p| p.is_ascii_digit() || p == '#' || p == '*');
    }
    if is_joiner(c) {
        let prev_ok = i.checked_sub(1).is_some_and(|p| {
            is_visible_non_ascii(chars[p])
                || (is_variation_selector(chars[p])
                    && p.checked_sub(1)
                        .is_some_and(|pp| is_visible_non_ascii(chars[pp])))
        });
        let next_ok = chars.get(i + 1).copied().is_some_and(is_visible_non_ascii);
        return prev_ok && next_ok;
    }
    false
}

/// True when `raw` contains any hidden control, bidi, or unsafe invisible
/// character that display sanitization would strip.
pub(crate) fn has_unsafe_display(raw: &str) -> bool {
    let chars: Vec<char> = raw.chars().collect();
    (0..chars.len()).any(|i| !is_safe_display_at(&chars, i))
}

/// `raw` on one line: each run of white space and unsafe control, format or
/// invisible characters is one space, and there is none at the ends, while
/// preserving legitimate non-ASCII script joiners (ZWNJ/ZWJ) and emoji
/// variation selectors.
pub(crate) fn one_line(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len());
    let mut gap = false;
    for i in 0..chars.len() {
        let c = chars[i];
        if c.is_whitespace() || !is_safe_display_at(&chars, i) {
            gap = true;
            continue;
        }
        if gap && !out.is_empty() {
            out.push(' ');
        }
        gap = false;
        out.push(c);
    }
    out
}

/// `raw` with hidden control, zero-width and bidirectional formatting
/// characters removed while preserving line breaks (`\n`), ordinary Unicode
/// scripts (including Persian/Indic joiners), and multi-part emoji.
pub(crate) fn clean_multiline(raw: &str) -> String {
    raw.replace("\r\n", "\n")
        .replace('\r', "\n")
        .split('\n')
        .map(|line| {
            let chars: Vec<char> = line.chars().collect();
            (0..chars.len())
                .filter(|&i| is_safe_display_at(&chars, i))
                .map(|i| chars[i])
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

    #[test]
    fn display_sanitization_preserves_persian_hindi_and_multipart_emoji_while_stripping_spoofs() {
        for kept in [
            "می‌خواهم",
            "خانه‌ها",
            "क्\u{200D}ष",
            "क्\u{200C}ष",
            "مرحبا بالعالم",
            "צוות אבטחה",
            "👨‍👩‍👧‍👦",
            "👩‍💻",
            "🏳️‍🌈",
            "❤️",
            "1️⃣",
        ] {
            assert_eq!(one_line(kept), kept, "one_line({kept:?})");
            assert_eq!(clean_multiline(kept), kept, "clean_multiline({kept:?})");
            assert!(!has_unsafe_display(kept), "has_unsafe_display({kept:?})");
        }
        // Spoofed/edge/ASCII joiners, variation selectors, ZWSP and BiDi are still stripped.
        assert_eq!(one_line("admin\u{200D}prod"), "admin prod");
        assert_eq!(one_line("env\u{200C}"), "env");
        assert_eq!(one_line("\u{200D}\u{200D}"), "");
        assert_eq!(one_line("a\u{FE0F}b"), "a b");
        assert_eq!(clean_multiline("env\u{202E}prod\u{200B}"), "envprod");
        assert!(has_unsafe_display("admin\u{200D}prod"));
        assert!(has_unsafe_display("env\u{202E}"));
        assert!(has_unsafe_display("env\u{200B}"));
    }
}
