//! A string wrapper that never prints its contents.

use std::fmt;

use zeroize::Zeroizing;

/// Holds a sensitive value such as a client secret or token.
///
/// `Debug` and `Display` print `[redacted]`, so the value can't end up in
/// logs or error messages by accident. Read it with [`Secret::expose`].
///
/// The memory is overwritten with zeros when the value is dropped, so a
/// token or uploaded private key doesn't linger in freed memory.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Returns the raw value. Only call this where the value is sent on to
    /// the place that needs it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// Read straight from a posted form or a JSON string, so the value is
/// only ever held as a `Secret`.
impl<'de> serde::Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(Self::new)
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([redacted])")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Freed memory can't be looked at from here, so this holds the type that
    /// overwrites it: a plain `String` inside would not compile.
    #[test]
    fn dropping_one_overwrites_it() {
        fn overwritten_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        overwritten_on_drop(&Secret::new("hunter2").0);
    }

    #[test]
    fn debug_and_display_redact() {
        let s = Secret::new("hunter2");
        assert!(!format!("{s:?}").contains("hunter2"));
        assert!(!format!("{s}").contains("hunter2"));
        assert_eq!(s.expose(), "hunter2");
    }
}
