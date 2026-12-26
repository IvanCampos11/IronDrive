//! The password strength rule (§11.3).
//!
//! When a password is set or changed, clients require at least [`MIN_CHARS`]
//! characters and a `zxcvbn` score of at least [`MIN_SCORE`]. The rule lives
//! here so the browser and the desktop app agree. The server never sees the
//! password, so it can't check it: a modified client that skips the rule
//! only weakens its own account.

use alloc::string::String;

use unicode_normalization::UnicodeNormalization;

/// Fewest characters (Unicode scalar values, after NFC) a password may have.
pub const MIN_CHARS: usize = 10;
/// Lowest acceptable `zxcvbn` score (0 to 4).
pub const MIN_SCORE: u8 = 3;

/// What the rule found for one password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasswordCheck {
    /// Characters after NFC.
    pub chars: usize,
    /// The `zxcvbn` score, 0 to 4.
    pub score: u8,
}

impl PasswordCheck {
    /// Long enough and strong enough.
    pub fn acceptable(&self) -> bool {
        self.chars >= MIN_CHARS && self.score >= MIN_SCORE
    }
}

/// Check a password. `user_inputs` are words a guesser would try first: the
/// username, the email address, the server's name.
pub fn check_password(password: &str, user_inputs: &[&str]) -> PasswordCheck {
    // The same NFC form the KDF uses (§4.10).
    let nfc: String = password.nfc().collect();
    let chars = nfc.chars().count();
    let score = u8::from(zxcvbn::zxcvbn(&nfc, user_inputs).score());
    PasswordCheck { chars, score }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_or_common_passwords_are_refused() {
        assert!(!check_password("", &[]).acceptable());
        assert!(!check_password("Xq7#mP2!", &[]).acceptable(), "too short");
        assert!(!check_password("password123", &[]).acceptable());
        assert!(!check_password("qwertyuiop", &[]).acceptable());
        assert!(!check_password("alicealice2026", &["alice"]).acceptable());
    }

    #[test]
    fn long_unusual_passphrases_pass() {
        let check = check_password("vivid otter quartz harbor 1988 lantern", &["alice"]);
        assert!(check.acceptable(), "{check:?}");
        assert_eq!(check.score, 4);
    }

    #[test]
    fn characters_are_counted_after_nfc() {
        // "é" as e + combining acute is one character after NFC.
        let decomposed = "e\u{301}".repeat(10);
        assert_eq!(check_password(&decomposed, &[]).chars, 10);
        assert_eq!(check_password("ééééé", &[]).chars, 5);
    }
}
