//! Passwords, GUIDs and API keys from the operating system's secure random
//! source (`ring::rand::SystemRandom`, which reads `getrandom`).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::{SecureRandom, SystemRandom};

use crate::secret::Secret;

pub(crate) const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
pub(crate) const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
pub(crate) const DIGITS: &str = "0123456789";
/// Symbols that are safe in most config files and shells when quoted.
pub(crate) const SYMBOLS: &str = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
/// Characters easy to mix up when read aloud or on screen.
pub(crate) const LOOK_ALIKES: &str = "0O1lI|";

pub(crate) const MIN_LENGTH: usize = 8;
pub(crate) const MAX_LENGTH: usize = 256;

fn fill(buf: &mut [u8]) {
    SystemRandom::new()
        .fill(buf)
        .expect("the operating system random number generator failed");
}

/// Buffered OS RNG to avoid one syscall per random byte.
struct RandBuf {
    buf: [u8; 128],
    pos: usize,
}

impl RandBuf {
    fn new() -> Self {
        let mut buf = [0u8; 128];
        fill(&mut buf);
        Self { buf, pos: 0 }
    }

    #[inline]
    fn next_u8(&mut self) -> u8 {
        if self.pos >= self.buf.len() {
            fill(&mut self.buf);
            self.pos = 0;
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        b
    }

    /// Uniform random index below `n`, by rejection sampling (no modulo bias).
    fn below(&mut self, n: usize) -> usize {
        assert!(n > 0 && n <= 256);
        let limit = 256 - (256 % n);
        loop {
            let b = self.next_u8() as usize;
            if b < limit {
                return b % n;
            }
        }
    }
}

#[cfg(test)]
fn below(n: usize) -> usize {
    RandBuf::new().below(n)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PasswordOptions {
    pub length: usize,
    pub lower: bool,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
    pub no_look_alikes: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 24,
            lower: true,
            upper: true,
            digits: true,
            symbols: true,
            no_look_alikes: true,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum GenError {
    NoCharacterSets,
    Length,
}

/// A password with at least one character from each chosen set.
pub(crate) fn password(o: &PasswordOptions) -> Result<Secret, GenError> {
    if !(MIN_LENGTH..=MAX_LENGTH).contains(&o.length) {
        return Err(GenError::Length);
    }
    let keep = |c: &char| !(o.no_look_alikes && LOOK_ALIKES.contains(*c));
    let sets: Vec<Vec<char>> = [
        (o.lower, LOWER),
        (o.upper, UPPER),
        (o.digits, DIGITS),
        (o.symbols, SYMBOLS),
    ]
    .into_iter()
    .filter(|(on, _)| *on)
    .map(|(_, s)| s.chars().filter(keep).collect::<Vec<_>>())
    .filter(|s| !s.is_empty())
    .collect();
    if sets.is_empty() {
        return Err(GenError::NoCharacterSets);
    }
    let all: Vec<char> = sets.iter().flatten().copied().collect();
    let mut rng = RandBuf::new();
    let mut out: Vec<char> = sets.iter().map(|s| s[rng.below(s.len())]).collect();
    while out.len() < o.length {
        out.push(all[rng.below(all.len())]);
    }
    // Shuffle so the guaranteed characters aren't always first.
    for i in (1..out.len()).rev() {
        out.swap(i, rng.below(i + 1));
    }
    Ok(Secret::new(out.into_iter().collect::<String>()))
}

/// A random (version 4) GUID.
pub(crate) fn guid() -> String {
    let mut b = [0u8; 16];
    fill(&mut b);
    crate::audit::format_uuid_v4(b)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyFormat {
    Base64Url,
    Hex,
}

pub(crate) const MIN_KEY_BYTES: usize = 16;
pub(crate) const MAX_KEY_BYTES: usize = 128;

/// An API key: `bytes` random bytes, optionally after a prefix.
pub(crate) fn api_key(bytes: usize, format: KeyFormat, prefix: &str) -> Result<Secret, GenError> {
    if !(MIN_KEY_BYTES..=MAX_KEY_BYTES).contains(&bytes) {
        return Err(GenError::Length);
    }
    let mut buf = vec![0u8; bytes];
    fill(&mut buf);
    let body = match format {
        KeyFormat::Base64Url => URL_SAFE_NO_PAD.encode(&buf),
        KeyFormat::Hex => buf.iter().map(|b| format!("{b:02x}")).collect(),
    };
    Ok(Secret::new(format!("{prefix}{body}")))
}

/// Prefixes may only use letters, digits, `_` and `-`, up to 16 characters.
pub(crate) fn is_valid_prefix(p: &str) -> bool {
    p.len() <= 16
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn password_length_and_sets() {
        for _ in 0..200 {
            let p = password(&PasswordOptions::default()).unwrap();
            let s = p.expose();
            assert_eq!(s.chars().count(), 24);
            assert!(s.chars().any(|c| c.is_ascii_lowercase()));
            assert!(s.chars().any(|c| c.is_ascii_uppercase()));
            assert!(s.chars().any(|c| c.is_ascii_digit()));
            assert!(s.chars().any(|c| SYMBOLS.contains(c)));
            assert!(!s.chars().any(|c| LOOK_ALIKES.contains(c)));
        }
        let digits = PasswordOptions {
            lower: false,
            upper: false,
            symbols: false,
            length: 12,
            ..Default::default()
        };
        let s = password(&digits).unwrap();
        assert!(s.expose().chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn password_options_are_checked() {
        let none = PasswordOptions {
            lower: false,
            upper: false,
            digits: false,
            symbols: false,
            ..Default::default()
        };
        assert_eq!(password(&none).err(), Some(GenError::NoCharacterSets));
        assert_eq!(
            password(&PasswordOptions {
                length: 4,
                ..Default::default()
            })
            .err(),
            Some(GenError::Length)
        );
        assert_eq!(
            password(&PasswordOptions {
                length: 300,
                ..Default::default()
            })
            .err(),
            Some(GenError::Length)
        );
    }

    #[test]
    fn values_are_unique() {
        let mut seen = HashSet::new();
        for _ in 0..2000 {
            assert!(
                seen.insert(
                    password(&PasswordOptions::default())
                        .unwrap()
                        .expose()
                        .to_owned()
                )
            );
            assert!(seen.insert(guid()));
            assert!(
                seen.insert(
                    api_key(32, KeyFormat::Base64Url, "")
                        .unwrap()
                        .expose()
                        .to_owned()
                )
            );
        }
    }

    #[test]
    fn guid_is_v4() {
        for _ in 0..100 {
            let g = guid();
            assert_eq!(g.len(), 36);
            assert_eq!(&g[14..15], "4");
            assert!(matches!(&g[19..20], "8" | "9" | "a" | "b"));
        }
    }

    #[test]
    fn api_keys() {
        let k = api_key(32, KeyFormat::Base64Url, "kr_").unwrap();
        assert!(k.expose().starts_with("kr_"));
        assert_eq!(k.expose().len(), 3 + 43);
        let k = api_key(16, KeyFormat::Hex, "").unwrap();
        assert_eq!(k.expose().len(), 32);
        assert!(k.expose().chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(api_key(8, KeyFormat::Hex, "").err(), Some(GenError::Length));
        assert!(is_valid_prefix("sk_live-1"));
        assert!(!is_valid_prefix("bad prefix"));
        assert!(is_valid_prefix(&"a".repeat(16)));
        assert!(!is_valid_prefix(&"a".repeat(17)));
    }

    #[test]
    fn distribution_is_roughly_even() {
        // 6000 draws over 6 values: each should land near 1000.
        let mut counts = [0usize; 6];
        for _ in 0..6000 {
            counts[below(6)] += 1;
        }
        assert!(counts.iter().all(|c| (800..1200).contains(c)), "{counts:?}");
    }

    /// A byte has 256 values, which 200 doesn't divide: without starting
    /// again on the last 56, the first 56 choices would come up twice as
    /// often as the rest.
    #[test]
    fn no_choice_is_favoured() {
        let mut rng = RandBuf::new();
        let low = (0..40_000).filter(|_| rng.below(200) < 56).count();
        assert!((10_500..11_900).contains(&low), "{low} of 40000, not 11200");
    }

    /// The characters that are there to meet a rule can be anywhere, so no
    /// place in a password tells what kind of character it has.
    #[test]
    fn every_place_can_have_every_kind_of_character() {
        let mut firsts = [0usize; 4];
        let mut lasts = [0usize; 4];
        let kind = |c: char| match c {
            c if c.is_ascii_lowercase() => 0,
            c if c.is_ascii_uppercase() => 1,
            c if c.is_ascii_digit() => 2,
            _ => 3,
        };
        for _ in 0..2000 {
            let p = password(&PasswordOptions::default()).unwrap();
            let mut chars = p.expose().chars();
            firsts[kind(chars.next().unwrap())] += 1;
            lasts[kind(chars.next_back().unwrap())] += 1;
        }
        for (first, last) in firsts.into_iter().zip(lasts) {
            assert!((100..1000).contains(&first), "{firsts:?}");
            assert!((100..1000).contains(&last), "{lasts:?}");
        }
    }

    #[test]
    fn only_the_os_random_source_is_used() {
        let src = include_str!("generator.rs");
        let code = src.split("#[cfg(test)]").next().unwrap();
        assert!(code.contains("SystemRandom::new()"));
        for weak in [
            "thread_rng",
            "SmallRng",
            "StdRng",
            "rand::random",
            "fastrand",
            "SystemTime",
        ] {
            assert!(!code.contains(weak), "generator must not use {weak}");
        }
    }
}
