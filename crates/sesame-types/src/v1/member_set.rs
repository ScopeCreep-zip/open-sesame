//! What generic code reads a set of one closed kind's members through. Each
//! kind and its set are declared by `members!`.

/// A set of one kind's members: what generic code reads a set through,
/// whatever kind it is of.
pub trait MemberSet:
    Copy + Default + PartialEq + Eq + std::fmt::Debug + FromIterator<Self::Member>
{
    /// The kind the set is of.
    type Member: Copy;

    /// Whether the set holds `member`.
    #[must_use]
    fn contains(&self, member: Self::Member) -> bool;

    /// The members, in the order of their numbers.
    fn members(&self) -> impl Iterator<Item = Self::Member> + '_;

    /// Whether the set holds no member.
    #[must_use]
    fn is_empty(&self) -> bool;

    /// How many members the set holds.
    #[must_use]
    fn len(&self) -> usize;

    /// Every member of either set.
    #[must_use]
    fn union(self, other: Self) -> Self;

    /// Every member of both sets.
    #[must_use]
    fn intersection(self, other: Self) -> Self;
}
