// The exhaustive match and the cases exercised come from the same
// independent fixture. A missing or repeated case is a compile error.
macro_rules! classifications {
    ($($effect:ident => $class:ident),+ $(,)?) => {
        const EFFECTS: &[StorageEffect] = &[$(StorageEffect::$effect),+];

        #[deny(unreachable_patterns)]
        const fn expected_class(effect: StorageEffect) -> AuthorizationRequirement {
            match effect {
                $(StorageEffect::$effect => AuthorizationRequirement::$class),+
            }
        }
    };
}
