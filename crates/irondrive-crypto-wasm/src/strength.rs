//! The password rule of §11.3 for the browser: at least 10 characters after
//! NFC and a zxcvbn score of at least 3, from the same crate code the
//! desktop app uses (`irondrive_crypto::strength`).

use irondrive_crypto::strength::{self, MIN_CHARS, MIN_SCORE};
use wasm_bindgen::prelude::*;

/// What the rule found for one password.
#[wasm_bindgen]
pub struct PasswordStrength {
    chars: u32,
    score: u8,
    acceptable: bool,
}

#[wasm_bindgen]
impl PasswordStrength {
    /// Characters after NFC.
    #[wasm_bindgen(getter)]
    pub fn chars(&self) -> u32 {
        self.chars
    }

    /// The zxcvbn score, 0 to 4.
    #[wasm_bindgen(getter)]
    pub fn score(&self) -> u8 {
        self.score
    }

    /// Long enough and strong enough.
    #[wasm_bindgen(getter)]
    pub fn acceptable(&self) -> bool {
        self.acceptable
    }
}

/// Check a password. `user_inputs` are words a guesser tries first: the
/// username, the email address, the server's name.
#[wasm_bindgen(js_name = checkPassword)]
pub fn check_password(password: &str, user_inputs: Vec<String>) -> PasswordStrength {
    let inputs: Vec<&str> = user_inputs.iter().map(String::as_str).collect();
    let check = strength::check_password(password, &inputs);
    PasswordStrength {
        chars: u32::try_from(check.chars).unwrap_or(u32::MAX),
        score: check.score,
        acceptable: check.acceptable(),
    }
}

/// Fewest characters a password may have.
#[wasm_bindgen(js_name = minPasswordChars)]
pub fn min_password_chars() -> u32 {
    MIN_CHARS as u32
}

/// Lowest acceptable score.
#[wasm_bindgen(js_name = minPasswordScore)]
pub fn min_password_score() -> u8 {
    MIN_SCORE
}
