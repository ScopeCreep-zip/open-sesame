/// A fixed destination belongs to one family. Explicit daemon requests
/// select their receiver separately in the request envelope.
macro_rules! served_by {
    ($(#[$meta:meta])* $($variant:ident($family:ident $(<$storage:ident>)?) = $code:literal => $daemon:ident),+ $(,)?) => {
        served_by!(@destinations $($daemon),+);
        const DAEMON_REQUEST_CODE: u8 = {
            let mut rest: &[u8] = &[$($code),+];
            let mut index = 0_u8;
            while let [first, tail @ ..] = rest {
                assert!(*first == index);
                rest = tail;
                index += 1;
            }
            index
        };
        request_families! {
            $(#[$meta])*
            $($variant($family $(<$storage>)?) = $code => $daemon),+
        }
    };
    (@destinations $($daemon:ident),+) => {
        #[deny(unreachable_patterns)]
        const _: fn(Daemon) = |daemon| match daemon {
            $(Daemon::$daemon => (),)+
        };
    };
}
