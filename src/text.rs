//! Wording that depends on a number.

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_is_the_only_singular() {
        assert_eq!(
            [0, 1, 2, 21].map(|n| count(n, "vault")),
            ["0 vaults", "1 vault", "2 vaults", "21 vaults"]
        );
    }
}
