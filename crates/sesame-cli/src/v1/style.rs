//! Terminal styling of the command line's output: color and weight, on a
//! terminal alone.
//!
//! A command's output is styled where a person reads it and plain where a
//! program does. [`decide`] makes the decision once for the process:
//! standard output is a terminal, and `NO_COLOR` is unset or empty, as
//! <https://no-color.org> states it. Output that is piped, redirected or
//! captured carries no escape sequence, so a script reads the same text a
//! person sees without the styling.
//!
//! Every styled value is a [`Painted`]: its `Display` writes the escape
//! sequences where styling is on and the value alone where it is off.

use std::fmt;
use std::sync::OnceLock;

/// Whether this process styles its output, decided by the first call.
static STYLED: OnceLock<bool> = OnceLock::new();

/// Whether output is styled for a process whose standard output is a
/// terminal or not, under a `NO_COLOR` of `no_color`: on a terminal, with
/// `NO_COLOR` unset or empty.
fn styled_for(terminal: bool, no_color: Option<&std::ffi::OsStr>) -> bool {
    terminal && no_color.is_none_or(std::ffi::OsStr::is_empty)
}

/// Decide, once, whether this process styles its output. Called first in
/// `main`. A value styled before it decides the same way.
#[expect(
    clippy::disallowed_methods,
    reason = "NO_COLOR is the terminal styling convention's variable, read once for the process"
)]
pub(crate) fn decide() -> bool {
    *STYLED.get_or_init(|| {
        styled_for(
            std::io::IsTerminal::is_terminal(&std::io::stdout()),
            std::env::var_os("NO_COLOR").as_deref(),
        )
    })
}

/// One style: the Select Graphic Rendition parameter that turns it on and
/// the one that turns it off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Style {
    on: &'static str,
    off: &'static str,
}

const GREEN: Style = Style {
    on: "32",
    off: "39",
};
const RED: Style = Style {
    on: "31",
    off: "39",
};
const YELLOW: Style = Style {
    on: "33",
    off: "39",
};
const CYAN: Style = Style {
    on: "36",
    off: "39",
};
const BOLD: Style = Style { on: "1", off: "0" };
const DIMMED: Style = Style { on: "2", off: "0" };

/// A value in one style. Styles nest: `"error".red().bold()` is bold
/// around red.
pub(crate) struct Painted<'a, T: ?Sized> {
    value: &'a T,
    style: Style,
}

impl<T: fmt::Display + ?Sized> Painted<'_, T> {
    /// Write the value, inside its style's sequences where `styled`.
    fn write(&self, f: &mut fmt::Formatter<'_>, styled: bool) -> fmt::Result {
        if styled {
            write!(f, "\x1b[{}m", self.style.on)?;
            self.value.fmt(f)?;
            write!(f, "\x1b[{}m", self.style.off)
        } else {
            self.value.fmt(f)
        }
    }
}

impl<T: fmt::Display + ?Sized> fmt::Display for Painted<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write(f, decide())
    }
}

/// The styles of the command line's output, on anything it prints.
pub(crate) trait Paint: fmt::Display {
    fn green(&self) -> Painted<'_, Self> {
        Painted {
            value: self,
            style: GREEN,
        }
    }
    fn red(&self) -> Painted<'_, Self> {
        Painted {
            value: self,
            style: RED,
        }
    }
    fn yellow(&self) -> Painted<'_, Self> {
        Painted {
            value: self,
            style: YELLOW,
        }
    }
    fn cyan(&self) -> Painted<'_, Self> {
        Painted {
            value: self,
            style: CYAN,
        }
    }
    fn bold(&self) -> Painted<'_, Self> {
        Painted {
            value: self,
            style: BOLD,
        }
    }
    fn dimmed(&self) -> Painted<'_, Self> {
        Painted {
            value: self,
            style: DIMMED,
        }
    }
}

impl<T: fmt::Display + ?Sized> Paint for T {}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `painted` writes with styling on or off.
    fn written<T: fmt::Display + ?Sized>(painted: &Painted<'_, T>, styled: bool) -> String {
        struct With<'a, 'b, T: ?Sized>(&'a Painted<'b, T>, bool);
        impl<T: fmt::Display + ?Sized> fmt::Display for With<'_, '_, T> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.write(f, self.1)
            }
        }
        With(painted, styled).to_string()
    }

    /// Output is styled on a terminal with `NO_COLOR` unset or empty, and
    /// nowhere else: a pipe is plain whatever the variable holds.
    #[test]
    fn output_is_styled_on_a_terminal_without_no_color_alone() {
        use std::ffi::OsStr;
        assert!(styled_for(true, None));
        assert!(styled_for(true, Some(OsStr::new(""))));
        assert!(!styled_for(true, Some(OsStr::new("1"))));
        assert!(!styled_for(false, None));
        assert!(!styled_for(false, Some(OsStr::new(""))));
    }

    /// A styled value is the value between its sequences, and the value
    /// alone where styling is off.
    #[test]
    fn a_value_is_written_plain_where_styling_is_off() {
        assert_eq!(written(&"ok".green(), true), "\x1b[32mok\x1b[39m");
        assert_eq!(written(&"ok".green(), false), "ok");
        assert_eq!(written(&"x".dimmed(), true), "\x1b[2mx\x1b[0m");
        let name = String::from("default");
        assert_eq!(written(&name.bold(), false), "default");
        for painted in [
            written(&"a".red(), false),
            written(&"a".yellow(), false),
            written(&"a".cyan(), false),
            written(&"a".bold(), false),
        ] {
            assert_eq!(painted, "a");
        }
    }
}
