//! The texts a record carries, each under one declared rule that construction,
//! decoding and inspection all read.
//!
//! Lookup keys keep their exact spelling, in a byte string: canonically
//! equivalent spellings can identify different files, triggers and vault
//! entries. Names of an ASCII alphabet are texts.

use dcbor::{Rule, RuledText, State, Step, ValueRule, Verbatim};

/// Text in the spelling it was given: user input, paths and arguments, whose
/// characters and byte offsets normalization would change. Secret text is
/// [`GuardedText`](crate::v1::GuardedText).
pub type Text = Verbatim;

/// A lookup key of 1 to `MAX` bytes without control characters
/// (`char::is_control`: C0, DEL and C1), its spelling kept: a [`Verbatim`]
/// text's rule.
pub enum Lookup<const MAX: usize = { usize::MAX }> {}

impl<const MAX: usize> ValueRule for Lookup<MAX> {
    const RULE: Rule = Rule::new(&[State::ending(&[
        Step::chars(' ', '~', 0),
        Step::chars('\u{A0}', char::MAX, 0),
    ])])
    .length(1, MAX);
}

/// A lookup key whose length the enclosing record bounds.
pub type Identifier = Verbatim<String, Lookup>;

/// Linux UAPI `include/uapi/linux/limits.h:12` (`NAME_MAX`, v7.2.15).
/// A persistent `/dev/disk/by-id` link and a staging entry each occupy one component.
pub const LINUX_NAME_MAX: usize = 255;

/// One Linux path component without control characters, its spelling kept: a
/// [`Verbatim`] text's rule. No component ends after `.` or `..` alone.
pub enum Component {}

impl ValueRule for Component {
    const RULE: Rule = {
        const ANY: &[Step] = &[
            Step::chars(' ', '.', 3),
            Step::chars('0', '~', 3),
            Step::chars('\u{A0}', char::MAX, 3),
        ];
        Rule::new(&[
            State::open(&[
                Step::chars(' ', '-', 3),
                Step::chars('.', '.', 1),
                Step::chars('0', '~', 3),
                Step::chars('\u{A0}', char::MAX, 3),
            ]),
            State::open(&[
                Step::chars(' ', '-', 3),
                Step::chars('.', '.', 2),
                Step::chars('0', '~', 3),
                Step::chars('\u{A0}', char::MAX, 3),
            ]),
            State::open(ANY),
            State::ending(ANY),
        ])
        .length(1, LINUX_NAME_MAX)
    };
}

/// A vault's key: no path separator, no NUL and no `..`, so that no key names
/// a path outside its vault. State 1 is a value whose last symbol is a dot.
pub enum SecretKeyRule {}

impl ValueRule for SecretKeyRule {
    const RULE: Rule = Rule::new(&[
        State::ending(&[
            Step::chars('\u{1}', '-', 0),
            Step::chars('.', '.', 1),
            Step::chars('0', '[', 0),
            Step::chars(']', char::MAX, 0),
        ]),
        State::ending(&[
            Step::chars('\u{1}', '-', 0),
            Step::chars('0', '[', 0),
            Step::chars(']', char::MAX, 0),
        ]),
    ])
    .length(1, 256);
}

/// A secret's name within its vault, in the spelling it was stored under.
pub type SecretKey = Verbatim<String, SecretKeyRule>;

/// A running or stopped process names a concrete service, never a template:
/// the name before `.service` neither begins nor ends with `@`.
///
/// State 1 is a name so far, state 2 one ending in `@`, after which no
/// `.service` may follow, and states 3 to 10 the letters of `.service` read,
/// any other symbol leading back to a name.
pub enum ConcreteService {}

/// The state after some of `.service`: `$letter` continues it.
macro_rules! suffix {
    ($before:literal, $letter:literal, $after:literal => $next:literal) => {
        State::open(&[
            Step::chars('-', '-', 1),
            Step::chars('.', '.', 3),
            Step::chars('0', ':', 1),
            Step::chars('@', '@', 2),
            Step::chars('A', 'Z', 1),
            Step::chars('\\', '\\', 1),
            Step::chars('_', '_', 1),
            Step::chars('a', $before, 1),
            Step::chars($letter, $letter, $next),
            Step::chars($after, 'z', 1),
        ])
    };
}

impl ValueRule for ConcreteService {
    const RULE: Rule = {
        const NAME: &[Step] = &[
            Step::chars('-', '-', 1),
            Step::chars('.', '.', 3),
            Step::chars('0', ':', 1),
            Step::chars('@', '@', 2),
            Step::chars('A', 'Z', 1),
            Step::chars('\\', '\\', 1),
            Step::chars('_', '_', 1),
            Step::chars('a', 'z', 1),
        ];
        Rule::new(&[
            State::open(&[
                Step::chars('-', '.', 1),
                Step::chars('0', ':', 1),
                Step::chars('A', 'Z', 1),
                Step::chars('\\', '\\', 1),
                Step::chars('_', '_', 1),
                Step::chars('a', 'z', 1),
            ]),
            State::open(NAME),
            State::open(&[
                Step::chars('-', '.', 1),
                Step::chars('0', ':', 1),
                Step::chars('@', '@', 2),
                Step::chars('A', 'Z', 1),
                Step::chars('\\', '\\', 1),
                Step::chars('_', '_', 1),
                Step::chars('a', 'z', 1),
            ]),
            suffix!('r', 's', 't' => 4),
            suffix!('d', 'e', 'f' => 5),
            suffix!('q', 'r', 's' => 6),
            suffix!('u', 'v', 'w' => 7),
            suffix!('h', 'i', 'j' => 8),
            suffix!('b', 'c', 'd' => 9),
            suffix!('d', 'e', 'f' => 10),
            State::ending(NAME),
        ])
        .length(1, sesame_product_identity::v1::MAX_UNIT_NAME_LENGTH)
    };
}

/// A systemd service unit's name.
pub type ServiceUnit = RuledText<ConcreteService>;

/// A reverse DNS name of two labels or more
/// (`sesame_product_identity::v1::validate_domain`): letters, digits and, but
/// at neither end of a label, hyphens.
///
/// States 0 to 2 are the first label's start, body and hyphens; states 3 to 5
/// those of a label after it, where a name may end.
pub enum ReverseDns {}

impl ValueRule for ReverseDns {
    const RULE: Rule = {
        use sesame_product_identity::v1::{MAX_IDENTIFIER_LENGTH, MAX_LABEL_LENGTH};
        const LABEL: u32 = {
            assert!(MAX_LABEL_LENGTH == 63);
            63
        };
        Rule::new(&[
            State::open(&[
                Step::chars('0', '9', 1),
                Step::chars('A', 'Z', 1),
                Step::chars('a', 'z', 1),
            ]),
            State::open(&[
                Step::chars('-', '-', 2),
                Step::chars('.', '.', 3),
                Step::chars('0', '9', 1),
                Step::chars('A', 'Z', 1),
                Step::chars('a', 'z', 1),
            ]),
            State::open(&[
                Step::chars('-', '-', 2),
                Step::chars('0', '9', 1),
                Step::chars('A', 'Z', 1),
                Step::chars('a', 'z', 1),
            ]),
            State::open(&[
                Step::chars('0', '9', 4),
                Step::chars('A', 'Z', 4),
                Step::chars('a', 'z', 4),
            ]),
            State::ending(&[
                Step::chars('-', '-', 5),
                Step::chars('.', '.', 3),
                Step::chars('0', '9', 4),
                Step::chars('A', 'Z', 4),
                Step::chars('a', 'z', 4),
            ]),
            State::open(&[
                Step::chars('-', '-', 5),
                Step::chars('0', '9', 4),
                Step::chars('A', 'Z', 4),
                Step::chars('a', 'z', 4),
            ]),
        ])
        .length(1, MAX_IDENTIFIER_LENGTH)
        .run(&[Step::chars('.', '.', 0)], LABEL)
    };
}

/// A product or organization domain, in reverse DNS order.
pub type ProductDomain = RuledText<ReverseDns>;

/// A well-known D-Bus name: two elements or more of letters, digits, `_` and
/// `-`, none beginning with a digit.
pub enum WellKnownBus {}

impl ValueRule for WellKnownBus {
    const RULE: Rule = Rule::new(&[
        State::open(&[
            Step::chars('-', '-', 1),
            Step::chars('A', 'Z', 1),
            Step::chars('_', '_', 1),
            Step::chars('a', 'z', 1),
        ]),
        State::open(&[
            Step::chars('-', '-', 1),
            Step::chars('.', '.', 2),
            Step::chars('0', '9', 1),
            Step::chars('A', 'Z', 1),
            Step::chars('_', '_', 1),
            Step::chars('a', 'z', 1),
        ]),
        State::open(&[
            Step::chars('-', '-', 3),
            Step::chars('A', 'Z', 3),
            Step::chars('_', '_', 3),
            Step::chars('a', 'z', 3),
        ]),
        State::ending(&[
            Step::chars('-', '-', 3),
            Step::chars('.', '.', 2),
            Step::chars('0', '9', 3),
            Step::chars('A', 'Z', 3),
            Step::chars('_', '_', 3),
            Step::chars('a', 'z', 3),
        ]),
    ])
    .length(1, 255);
}

/// The name an application answers activations under.
pub type BusName = RuledText<WellKnownBus>;

/// An operation's identifier: a letter, then letters, digits, `.`, `_`, `-`
/// and `:`.
pub enum OperationRule {}

impl ValueRule for OperationRule {
    const RULE: Rule = Rule::new(&[
        State::open(&[Step::chars('A', 'Z', 1), Step::chars('a', 'z', 1)]),
        State::ending(&[
            Step::chars('-', '.', 1),
            Step::chars('0', ':', 1),
            Step::chars('A', 'Z', 1),
            Step::chars('_', '_', 1),
            Step::chars('a', 'z', 1),
        ]),
    ]);
}

/// The name of an audited operation.
pub type Operation = RuledText<OperationRule>;

/// A build's label: a letter or digit, then letters, digits, `.`, `+`, `-`
/// and `_`.
pub enum BuildRule {}

impl ValueRule for BuildRule {
    const RULE: Rule = Rule::new(&[
        State::open(&[
            Step::chars('0', '9', 1),
            Step::chars('A', 'Z', 1),
            Step::chars('a', 'z', 1),
        ]),
        State::ending(&[
            Step::chars('+', '+', 1),
            Step::chars('-', '.', 1),
            Step::chars('0', '9', 1),
            Step::chars('A', 'Z', 1),
            Step::chars('_', '_', 1),
            Step::chars('a', 'z', 1),
        ]),
    ]);
}

/// Diagnostic only: the numeric protocol version alone selects compatibility.
pub type Build = RuledText<BuildRule>;

/// What `secret_env::env_var_name` makes of a key: uppercase ASCII letters,
/// digits and `_`.
pub enum VariableRule {}

impl ValueRule for VariableRule {
    const RULE: Rule = Rule::new(&[State::ending(&[
        Step::chars('0', '9', 0),
        Step::chars('A', 'Z', 0),
        Step::chars('_', '_', 0),
    ])])
    .length(1, usize::MAX);
}

/// An environment variable a secret maps to.
pub type Variable = RuledText<VariableRule>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::exact::test_seams::{BYTES, TEXT, string};
    use dcbor::bounded::decode::project::Project;
    use dcbor::bounded::governance::{Decodable, Governor};
    use dcbor::bounded::{Ceilings, encoding::Schema};

    /// Construction, decoding and inspection admit the same texts of the
    /// carrier `T`, in one wire form.
    fn agree<T: Decodable + Project + Schema + PartialEq + std::fmt::Debug>(
        major: u8,
        built: Option<T>,
        text: &str,
    ) {
        let wire = string(major, text.as_bytes());
        let governor = Governor::new(Ceilings::UNLIMITED);
        let mut scope = governor.serialization(Ceilings::UNLIMITED);
        assert_eq!(
            scope.inspect::<T>(&wire).is_ok(),
            built.is_some(),
            "{text:?}"
        );
        let decoded = scope.decode::<T>(&wire);
        assert_eq!(decoded.is_ok(), built.is_some(), "{text:?}");
        if let (Ok(decoded), Some(built)) = (decoded, built) {
            assert_eq!(decoded.value(), &built);
            assert_eq!(scope.encode(&built).unwrap().as_ref(), wire);
        }
    }

    fn spelled<R: ValueRule>(text: &str, valid: bool) {
        let built = Verbatim::<String, R>::new(text).ok();
        assert_eq!(built.is_some(), valid, "{text:?}");
        agree(BYTES, built, text);
    }

    fn ascii<R: ValueRule>(text: &str, valid: bool) {
        let built = RuledText::<R>::new(text).ok();
        assert_eq!(built.is_some(), valid, "{text:?}");
        agree(TEXT, built, text);
    }

    #[test]
    fn lookup_keys_and_components_keep_their_spelling() {
        let full = "x".repeat(255);
        let over = "x".repeat(256);
        for (text, lookup, component) in [
            ("e\u{301}", true, true),
            ("\u{e9}", true, true),
            ("a b", true, true),
            ("...", true, true),
            (full.as_str(), true, true),
            ("a/b", true, false),
            (".", true, false),
            ("..", true, false),
            ("", false, false),
            ("a\n", false, false),
            ("\u{7f}", false, false),
            ("\u{85}", false, false),
            (over.as_str(), false, false),
        ] {
            spelled::<Lookup<255>>(text, lookup);
            spelled::<Component>(text, component);
        }
    }

    #[test]
    fn a_secret_key_names_no_path() {
        for (key, valid) in [
            ("api-key", true),
            ("a.b.c", true),
            (".", true),
            ("a.", true),
            ("e\u{301}", true),
            ("a\nb", true),
            (&"x".repeat(256), true),
            (&"x".repeat(257), false),
            ("", false),
            ("..", false),
            ("a..b", false),
            ("a/b", false),
            ("a\\b", false),
            ("a\0b", false),
        ] {
            spelled::<SecretKeyRule>(key, valid);
            assert_eq!(
                crate::v1::validate_secret_key(key).is_ok(),
                valid,
                "{key:?}"
            );
        }
    }

    #[test]
    fn a_service_unit_is_concrete_and_ends_in_its_suffix() {
        for (name, valid) in [
            ("a.service", true),
            ("a\\x2db@1.service", true),
            ("a.serv.service", true),
            ("a..service", true),
            (".service.service", true),
            ("a.sservice.service", true),
            ("a@..service", true),
            (&format!("{}.service", "a".repeat(247)), true),
            (&format!("{}.service", "a".repeat(248)), false),
            (".service", false),
            ("@a.service", false),
            ("a@.service", false),
            ("a@@.service", false),
            ("a/b.service", false),
            ("a\nb.service", false),
            ("a.scope", false),
            ("a.servic", false),
            ("a.services", false),
            ("a.service.", false),
            ("", false),
        ] {
            ascii::<ConcreteService>(name, valid);
        }
    }

    #[test]
    fn a_domain_is_what_the_product_identity_admits() {
        let label = "a".repeat(63);
        let long = format!("{label}.{label}.{label}.{label}");
        for (domain, valid) in [
            ("a.b", true),
            ("zip.scopecreep.open-sesame", true),
            ("a--b.c", true),
            ("1.2", true),
            (&format!("{label}.b"), true),
            (long.as_str(), true),
            (&format!("{long}.a"), false),
            (&format!("{label}a.b"), false),
            ("", false),
            ("a", false),
            ("a.", false),
            (".a", false),
            ("a..b", false),
            ("-a.b", false),
            ("a-.b", false),
            ("a.b-", false),
            ("a_b.c", false),
            ("a.\u{e9}", false),
        ] {
            ascii::<ReverseDns>(domain, valid);
            let identity = sesame_product_identity::v1::validate_domain(domain);
            assert_eq!(identity.is_ok(), valid, "{domain:?}");
        }
    }

    #[test]
    fn ascii_names_are_admitted_by_their_own_alphabets() {
        for (name, bus, operation, build, variable) in [
            ("a.b-c_1", true, true, true, false),
            ("a", false, true, true, false),
            (":1.2", false, false, false, false),
            ("a..b", false, true, true, false),
            ("a.1", false, true, true, false),
            ("1.2+3", false, false, true, false),
            ("a:b", false, true, false, false),
            ("LD_PRELOAD", false, true, true, true),
            ("9_A", false, false, true, true),
            ("a.\u{e9}", false, false, false, false),
            ("", false, false, false, false),
        ] {
            ascii::<WellKnownBus>(name, bus);
            ascii::<OperationRule>(name, operation);
            ascii::<BuildRule>(name, build);
            ascii::<VariableRule>(name, variable);
        }
        ascii::<WellKnownBus>(&format!("a.{}", "x".repeat(253)), true);
        ascii::<WellKnownBus>(&format!("a.{}", "x".repeat(254)), false);
    }
}
