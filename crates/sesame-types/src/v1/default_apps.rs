//! Desktop application roles: what a desktop names a default application
//! for, independent of how a platform records its defaults (XDG MIME
//! associations on Linux, Launch Services on macOS, file and protocol
//! associations on Windows).

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone};
use std::fmt;

use super::exact::identifier::Identifier;

/// A user-facing application role a desktop holds a default for.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
    CBORTryClone,
)]
#[repr(u8)]
pub enum AppRole {
    #[cbor(n = 0)]
    WebBrowser,
    #[cbor(n = 1)]
    Files,
    #[cbor(n = 2)]
    Mail,
    #[cbor(n = 3)]
    Music,
    #[cbor(n = 4)]
    Video,
    #[cbor(n = 5)]
    Photos,
    #[cbor(n = 6)]
    Calendar,
    #[cbor(n = 7)]
    Terminal,
    #[cbor(n = 8)]
    TextEditor,
    #[cbor(n = 9)]
    AppStore,
    #[cbor(n = 10)]
    Settings,
    #[cbor(n = 11)]
    SystemMonitor,
}

configuration_names!(AppRole {
    WebBrowser => "web-browser",
    Files => "files",
    Mail => "mail",
    Music => "music",
    Video => "video",
    Photos => "photos",
    Calendar => "calendar",
    Terminal => "terminal",
    TextEditor => "text-editor",
    AppStore => "app-store",
    Settings => "settings",
    SystemMonitor => "system-monitor",
});

impl fmt::Display for AppRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The application a role resolves to on this desktop: the entry that
/// launches it and the window app ids its windows carry.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
pub struct DefaultApp {
    #[cbor(n = 0)]
    pub role: AppRole,
    /// The launch entry (the desktop-file ID on Linux, without `.desktop`).
    #[cbor(n = 1)]
    pub entry_id: Identifier,
    /// The app ids the application's windows report: the entry id and, when
    /// the entry declares another, its window class.
    #[cbor(n = 2)]
    pub window_app_ids: Vec<Identifier>,
}

/// What sesame-daemon-launcher resolves for a requester's key bindings
/// (`LaunchDefaultAppsResponse`): the one form the answer has on the bus
/// and at its consumer.
#[derive(
    Debug, Clone, Default, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
pub struct ResolvedApps {
    /// The application of each desktop role that resolves to an installed
    /// one; a role without one is absent.
    #[cbor(n = 0)]
    pub roles: Vec<DefaultApp>,
    /// The application of each launch name that resolves to one entry; a
    /// name that resolves to none, or to several, is absent.
    #[cbor(n = 1)]
    pub launches: Vec<super::rpc::LaunchApp>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use dcbor::bounded::{Ceilings, governance::Governor};

    #[test]
    fn each_role_has_one_number_and_one_name() {
        let governor = Governor::new(Ceilings::UNLIMITED);
        let mut scope = governor.serialization(Ceilings::UNLIMITED);
        let expected = [
            (0, "web-browser"),
            (1, "files"),
            (2, "mail"),
            (3, "music"),
            (4, "video"),
            (5, "photos"),
            (6, "calendar"),
            (7, "terminal"),
            (8, "text-editor"),
            (9, "app-store"),
            (10, "settings"),
            (11, "system-monitor"),
        ];
        assert_eq!(AppRole::ALL.len(), expected.len());
        for (number, name) in expected {
            let role = AppRole::named(name).unwrap();
            assert_eq!(role.to_string(), name);
            assert_eq!(scope.encode(&role).unwrap().as_ref(), [number]);
            assert_eq!(scope.decode::<AppRole>(&[number]).unwrap().value(), &role);
        }
        assert!(scope.decode::<AppRole>(&[12]).is_err());
        assert_eq!(AppRole::named("WebBrowser"), None);
    }

    #[test]
    fn an_application_is_named_only_by_checked_ids() {
        let governor = Governor::new(Ceilings::UNLIMITED);
        let mut scope = governor.serialization(Ceilings::UNLIMITED);
        let app = DefaultApp {
            role: AppRole::Files,
            entry_id: Identifier::new("f").unwrap(),
            window_app_ids: vec![Identifier::new("F").unwrap()],
        };
        let wire = b"\xa3\x00\x01\x01\x41f\x02\x81\x41F";
        assert_eq!(scope.encode(&app).unwrap().as_ref(), wire);
        assert_eq!(scope.decode::<DefaultApp>(wire).unwrap().value(), &app);
        for refused in [
            // An empty id, one with a control character, one missing, and a
            // field the record does not have.
            &b"\xa3\x00\x01\x01\x40\x02\x80"[..],
            b"\xa3\x00\x01\x01\x41f\x02\x81\x41\n",
            b"\xa2\x00\x01\x02\x80",
            b"\xa4\x00\x01\x01\x41f\x02\x80\x03\x00",
        ] {
            assert!(scope.decode::<DefaultApp>(refused).is_err());
        }
    }
}
