//! Interactive input: passwords, secret values, confirmations, and text.
//!
//! With a terminal on stdin each prompt is interactive; with piped stdin
//! the answer is read from it (one line, or all of it for a secret value)
//! and the prompt goes to stderr, so scripts and tests drive every prompt.
//!
//! A password or secret value typed at the terminal is read with echo off
//! by `sesame_platform_unix::v1::hidden_entry`, a character at a time
//! straight into protected memory ([`SecureVec`]); the terminal is
//! restored however the entry ends, and the end of input is no password,
//! never a prompt asked again.

use std::io::{BufRead, IsTerminal, Read};

use anyhow::Context;
use sesame_crypto::v1::SecureVec;
use sesame_platform_unix::v1::hidden_entry::{self, Ended, Keystroke};
use zeroize::Zeroizing;

/// The most bytes of a secret value typed at the terminal; a longer value
/// is piped on stdin.
const MAX_TYPED_VALUE_BYTES: usize = 4096;

fn stdin_is_terminal() -> bool {
    std::io::stdin().is_terminal()
}

/// Remove one trailing line ending (`\n` or `\r\n`).
fn strip_line_ending(buf: &mut String) {
    if buf.ends_with('\n') {
        buf.pop();
        if buf.ends_with('\r') {
            buf.pop();
        }
    }
}

/// One line of piped stdin without its line ending.
fn piped_line(what: &str) -> anyhow::Result<Zeroizing<String>> {
    let mut buf = Zeroizing::new(String::new());
    std::io::stdin()
        .lock()
        .read_line(&mut buf)
        .with_context(|| format!("failed to read {what} from stdin"))?;
    strip_line_ending(&mut buf);
    Ok(buf)
}

/// What a hidden entry asks for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hidden {
    /// A password for an existing vault: entered once, never empty.
    Password,
    /// A new password: entered twice, never empty.
    NewPassword,
    /// A secret value: entered once, may be empty.
    Value,
}

impl Hidden {
    const fn capacity(self) -> usize {
        match self {
            Self::Password | Self::NewPassword => SecureVec::PASSWORD_CAPACITY,
            Self::Value => MAX_TYPED_VALUE_BYTES,
        }
    }
}

/// A buffer of `capacity` bytes in protected memory, for a hidden entry.
///
/// # Errors
///
/// When protected memory has no room for it: the locked-memory limit's
/// refusal, which names the limit.
fn buffer(capacity: usize) -> anyhow::Result<SecureVec> {
    SecureVec::try_with_capacity(capacity).context("no protected memory for the entry")
}

/// One hidden entry on the controlling terminal into `into`, emptied
/// first: whether a line was entered (not the end of input). A character
/// past `into`'s capacity is not taken, and the terminal's bell says so.
fn entry(prompt: &str, into: &mut SecureVec) -> anyhow::Result<bool> {
    into.clear();
    let ended =
        hidden_entry::read_hidden(&format!("{prompt}: "), &mut |keystroke| match keystroke {
            Keystroke::Char(ch) => into.push_char(ch).is_ok(),
            Keystroke::EraseChar => {
                into.pop_char();
                true
            }
            Keystroke::EraseLine => {
                into.clear();
                true
            }
        })
        .context("failed to read hidden input")?;
    Ok(ended == Ended::Line)
}

/// A hidden entry of `kind` on the controlling terminal. An empty
/// password is asked for again; the end of input is no entry.
fn hidden(prompt: &str, kind: Hidden) -> anyhow::Result<SecureVec> {
    loop {
        let mut entered = buffer(kind.capacity())?;
        anyhow::ensure!(
            entry(prompt, &mut entered)?,
            "nothing was entered ({prompt})"
        );
        if entered.is_empty() && kind != Hidden::Value {
            eprintln!("        An empty password is refused, try again");
            continue;
        }
        if kind == Hidden::NewPassword {
            let mut again = buffer(kind.capacity())?;
            anyhow::ensure!(
                entry("        Confirm", &mut again)?,
                "nothing was entered (Confirm)"
            );
            if again.as_bytes() != entered.as_bytes() {
                eprintln!("        Passwords don't match, try again");
                continue;
            }
        }
        return Ok(entered);
    }
}

/// One line of piped stdin as a password, read into a buffer sized once
/// (never reallocated, so no copy is freed unzeroed) and moved into
/// protected memory.
fn piped_password(prompt: &str) -> anyhow::Result<SecureVec> {
    // The password and its line ending.
    let room = SecureVec::PASSWORD_CAPACITY + 2;
    let bound = u64::try_from(room).context("the password bound")?;
    let mut line = Zeroizing::new(Vec::with_capacity(room));
    std::io::stdin()
        .lock()
        .take(bound)
        .read_until(b'\n', &mut line)
        .context("failed to read password from stdin")?;
    if line.last() == Some(&b'\n') {
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
    }
    let text = std::str::from_utf8(&line).context("the piped password is not UTF-8")?;
    let mut secure = buffer(SecureVec::PASSWORD_CAPACITY)?;
    for ch in text.chars() {
        secure
            .push_char(ch)
            .with_context(|| format!("the piped password is too long ({prompt})"))?;
    }
    Ok(secure)
}

/// A password, hidden on a terminal or one line of piped stdin, in locked
/// memory. Empty is refused.
fn read_password(prompt: &str, kind: Hidden) -> anyhow::Result<SecureVec> {
    let entered = if stdin_is_terminal() {
        hidden(prompt, kind)?
    } else {
        piped_password(prompt)?
    };
    anyhow::ensure!(!entered.is_empty(), "empty password refused ({prompt})");
    Ok(entered)
}

/// A password for an existing vault. Empty is refused.
///
/// # Errors
///
/// When input cannot be read, nothing was entered, or the password is
/// empty or longer than its buffer.
pub(crate) fn password(prompt: &str) -> anyhow::Result<SecureVec> {
    read_password(prompt, Hidden::Password)
}

/// A new password, entered twice on a terminal. Empty is refused.
///
/// # Errors
///
/// When input cannot be read, nothing was entered, or the password is
/// empty or longer than its buffer.
pub(crate) fn new_password(prompt: &str) -> anyhow::Result<SecureVec> {
    read_password(prompt, Hidden::NewPassword)
}

/// A secret value: hidden entry on a terminal, else all of stdin with one
/// trailing line ending removed. Empty is a valid value.
///
/// # Errors
///
/// When input cannot be read, nothing was entered at the terminal, or
/// what was entered is not UTF-8.
pub(crate) fn secret_value(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    if stdin_is_terminal() {
        let entered = hidden(prompt, Hidden::Value)?;
        let text =
            std::str::from_utf8(entered.as_bytes()).context("the secret value is not UTF-8")?;
        // Sized exactly once: no reallocation leaves a copy behind.
        let mut value = Zeroizing::new(String::with_capacity(text.len()));
        value.push_str(text);
        return Ok(value);
    }
    let mut buf = Zeroizing::new(String::new());
    std::io::stdin()
        .read_to_string(&mut buf)
        .context("failed to read secret value from stdin")?;
    strip_line_ending(&mut buf);
    Ok(buf)
}

/// A yes/no confirmation; anything but `y`/`yes` (any case) is no.
///
/// # Errors
///
/// When input cannot be read.
pub(crate) fn confirm(prompt: &str) -> anyhow::Result<bool> {
    if stdin_is_terminal() {
        return dialoguer::Confirm::new()
            .with_prompt(prompt)
            .default(false)
            .interact()
            .context("failed to read confirmation");
    }
    eprintln!("{prompt} [y/N]");
    Ok(is_yes(&piped_line("confirmation")?))
}

fn is_yes(answer: &str) -> bool {
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// A line of text.
///
/// # Errors
///
/// When input cannot be read.
pub(crate) fn text(prompt: &str) -> anyhow::Result<String> {
    if stdin_is_terminal() {
        return dialoguer::Input::new()
            .with_prompt(prompt)
            .interact_text()
            .context("failed to read input");
    }
    eprintln!("{prompt}:");
    Ok(piped_line("input")?.to_string())
}

/// Select one of `items` on a terminal; piped stdin cannot select.
///
/// # Errors
///
/// When stdin is not a terminal (`no_terminal` names the alternative) or
/// the selection is cancelled.
pub(crate) fn select(prompt: &str, items: &[String], no_terminal: &str) -> anyhow::Result<usize> {
    anyhow::ensure!(stdin_is_terminal(), "{no_terminal}");
    dialoguer::Select::new()
        .with_prompt(prompt)
        .items(items)
        .default(0)
        .interact()
        .context("selection cancelled")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_line_ending_is_stripped() {
        for (input, expected) in [
            ("value\n", "value"),
            ("value\r\n", "value"),
            ("value\n\n", "value\n"),
            ("value", "value"),
            ("\n", ""),
        ] {
            let mut buf = input.to_owned();
            strip_line_ending(&mut buf);
            assert_eq!(buf, expected, "{input:?}");
        }
    }

    #[test]
    fn only_y_or_yes_confirms() {
        for yes in ["y", "Y", "yes", " YES "] {
            assert!(is_yes(yes), "{yes}");
        }
        for no in ["", "n", "no", "yess", "sure"] {
            assert!(!is_yes(no), "{no}");
        }
    }
}
