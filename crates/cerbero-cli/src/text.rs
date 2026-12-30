// SPDX-License-Identifier: AGPL-3.0-only
//! Text that is safe to print to a terminal.

use zeroize::Zeroizing;

/// Longest escape of a control character: `\u{9b}`.
const MAX_ESCAPE_LEN: usize = 6;

/// Escapes control characters, so that a stored value cannot move the cursor,
/// recolor the screen or send commands to the terminal.
pub fn printable(text: &str) -> Zeroizing<String> {
    let controls = text.chars().filter(|c| c.is_control()).count();
    // The buffer never grows, because that would leave an unwiped copy behind.
    let mut safe = Zeroizing::new(String::with_capacity(
        text.len() + controls * MAX_ESCAPE_LEN,
    ));
    for character in text.chars() {
        if character.is_control() {
            safe.extend(character.escape_default());
        } else {
            safe.push(character);
        }
    }
    safe
}

/// The same for a field value, which can be binary.
pub fn printable_value(value: &[u8]) -> Zeroizing<String> {
    match std::str::from_utf8(value) {
        Ok(text) => printable(text),
        Err(_) => Zeroizing::new(format!("[{} bytes of binary data]", value.len())),
    }
}

#[cfg(test)]
mod tests {
    use super::{printable, printable_value};

    #[test]
    fn control_characters_are_escaped_and_the_rest_is_kept() {
        assert_eq!(*printable("contraseña ✓ \\"), "contraseña ✓ \\");
        assert_eq!(*printable("a\u{1b}[2J\nb\u{9b}"), "a\\u{1b}[2J\\nb\\u{9b}");
        assert_eq!(*printable_value(&[0xFF, 0]), "[2 bytes of binary data]");
    }
}
