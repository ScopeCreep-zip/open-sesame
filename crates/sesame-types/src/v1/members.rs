//! A closed enum's members and sets of them, declared once.
//!
//! A set of members is the integer of its members' bits, each member's bit its
//! number: a set has one encoding, and a bit no member names is refused where
//! it is read. A member alone is its number. A list of members could repeat
//! one or state them in another order; a set cannot.
//!
//! This file holds the macro alone, so a compile-fail case can include it.

/// Declare the member enum `$member`, its configuration names and `$set`, the
/// set of its members. Each member states its number and its name once.
macro_rules! members {
    (
        $(#[$set_attr:meta])* $set:ident,
        $(#[$member_attr:meta])* $member:ident,
        $description:literal,
        $($(#[$attr:meta])* $name:ident = $code:literal => $label:literal),+ $(,)?
    ) => {
        $(#[$member_attr])*
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash,
            dcbor::CBORBoundedEncodable, dcbor::CBORBoundedDecodable,
        )]
        #[repr(u8)]
        pub enum $member { $($(#[$attr])* #[cbor(n = $code)] $name),+ }

        configuration_names!($member { $($name => $label),+ });
        // The numbers are dense from 0, so every integer up to `EVERY` is a
        // set of members and the range alone refuses any other bit.
        const _: () = assert!(
            $member::EVERY.count_ones() as usize == $member::ALL.len()
                && $member::EVERY.trailing_ones() == $member::EVERY.count_ones()
        );

        impl $member {
            /// Every member's bit.
            const EVERY: u32 = $((1 << $code))|+;

            /// The bit of the member's number, the one its encoding states.
            const fn bit(self) -> u32 {
                match self {
                    $(Self::$name => 1 << $code),+
                }
            }
        }

        $(#[$set_attr])*
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, Hash,
            dcbor::CBORBoundedEncodable, dcbor::CBORBoundedDecodable,
        )]
        pub struct $set(dcbor::deranged::RangedU32<0, { $member::EVERY }>);

        impl Default for $set {
            fn default() -> Self {
                Self::EMPTY
            }
        }

        impl $set {
            /// The set of no member.
            pub const EMPTY: Self = Self(dcbor::deranged::RangedU32::MIN);

            /// The set of every member.
            pub const ALL: Self = Self(dcbor::deranged::RangedU32::MAX);

            /// The set of `bits`, each a member's.
            const fn of_bits(bits: u32) -> Self {
                match dcbor::deranged::RangedU32::new(bits) {
                    Some(bits) => Self(bits),
                    None => panic!("every bit is a member's"),
                }
            }

            /// The set of `members`, a repeated one held once: what a
            /// constant declares.
            #[must_use]
            pub const fn of(mut members: &[$member]) -> Self {
                let mut bits = 0;
                while let [member, rest @ ..] = members {
                    bits |= member.bit();
                    members = rest;
                }
                Self::of_bits(bits)
            }

            /// # Errors
            /// Rejects repeated declarations before reporting the set.
            pub fn new(items: impl IntoIterator<Item = $member>) -> Result<Self, &'static str> {
                let mut bits = 0;
                for item in items {
                    if bits & item.bit() != 0 {
                        return Err(concat!("repeated ", $description));
                    }
                    bits |= item.bit();
                }
                Ok(Self::of_bits(bits))
            }

            #[must_use]
            pub const fn contains(&self, member: $member) -> bool {
                self.0.get() & member.bit() != 0
            }

            /// The members, in the order of their numbers.
            pub fn members(&self) -> impl Iterator<Item = $member> + '_ {
                $member::ALL.into_iter().filter(|member| self.contains(*member))
            }

            pub fn names(&self) -> impl Iterator<Item = &'static str> + '_ {
                self.members().map($member::name)
            }

            #[must_use]
            pub const fn is_empty(&self) -> bool {
                self.0.get() == 0
            }

            #[must_use]
            pub const fn len(&self) -> usize {
                self.0.get().count_ones() as usize
            }

            #[must_use]
            pub const fn union(self, other: Self) -> Self {
                Self::of_bits(self.0.get() | other.0.get())
            }

            #[must_use]
            pub const fn intersection(self, other: Self) -> Self {
                Self::of_bits(self.0.get() & other.0.get())
            }
        }

        impl FromIterator<$member> for $set {
            fn from_iter<I: IntoIterator<Item = $member>>(members: I) -> Self {
                Self::of_bits(members.into_iter().fold(0, |bits, member| bits | member.bit()))
            }
        }

        impl From<$member> for $set {
            fn from(member: $member) -> Self {
                Self::of_bits(member.bit())
            }
        }

        impl $crate::v1::MemberSet for $set {
            type Member = $member;

            fn contains(&self, member: $member) -> bool {
                Self::contains(self, member)
            }

            fn members(&self) -> impl Iterator<Item = $member> + '_ {
                Self::members(self)
            }

            fn is_empty(&self) -> bool {
                Self::is_empty(self)
            }

            fn len(&self) -> usize {
                Self::len(self)
            }

            fn union(self, other: Self) -> Self {
                Self::union(self, other)
            }

            fn intersection(self, other: Self) -> Self {
                Self::intersection(self, other)
            }
        }
    };
}
