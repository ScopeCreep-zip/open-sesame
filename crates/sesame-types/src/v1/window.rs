use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};

use super::exact::identifier::Text;
use super::ids::{AppId, CompositorWorkspaceId, MonitorId, ProfileId, WindowId};

/// A toplevel window as the compositor reports it. A field the reporting
/// source does not observe is `None`, never a placeholder value.
#[derive(Debug, Clone, PartialEq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct Window {
    #[cbor(n = 0)]
    pub id: WindowId,
    #[cbor(n = 1)]
    pub app_id: AppId,
    #[cbor(n = 2)]
    pub title: Text,
    #[cbor(n = 3)]
    pub workspace_id: Option<CompositorWorkspaceId>,
    #[cbor(n = 4)]
    pub monitor_id: Option<MonitorId>,
    #[cbor(n = 5)]
    pub geometry: Option<Geometry>,
    #[cbor(n = 6)]
    pub is_focused: bool,
    #[cbor(n = 7)]
    pub is_minimized: Option<bool>,
    #[cbor(n = 8)]
    pub is_fullscreen: Option<bool>,
    #[cbor(n = 9)]
    pub profile_id: Option<ProfileId>,
}

impl Window {
    /// The window `id` of `app_id`, titled `title`, focused or not; every
    /// other field unobserved.
    #[must_use]
    pub fn new(id: WindowId, app_id: AppId, title: impl Into<Text>, is_focused: bool) -> Self {
        Self {
            id,
            app_id,
            title: title.into(),
            workspace_id: None,
            monitor_id: None,
            geometry: None,
            is_focused,
            is_minimized: None,
            is_fullscreen: None,
            profile_id: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct Geometry {
    #[cbor(n = 0)]
    pub x: i32,
    #[cbor(n = 1)]
    pub y: i32,
    #[cbor(n = 2)]
    pub width: u32,
    #[cbor(n = 3)]
    pub height: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct Padding {
    #[cbor(n = 0)]
    pub top: u32,
    #[cbor(n = 1)]
    pub right: u32,
    #[cbor(n = 2)]
    pub bottom: u32,
    #[cbor(n = 3)]
    pub left: u32,
}

#[test]
fn a_window_states_only_what_was_observed() {
    use super::exact::test_seams::{refuses, vector};
    use uuid::Uuid;

    let id = [&[0x50][..], &[0; 15], &[7]].concat();
    let mut window = Window::new(
        WindowId::from_uuid(Uuid::from_u128(7)),
        AppId::new("a").unwrap(),
        "e\u{301}",
        true,
    );
    // The title keeps its spelling, which is not NFC.
    let named = [&[0x00][..], &id, b"\x01\x41a\x02\x43e\xcc\x81"].concat();
    vector(&window, &[&[0xa4][..], &named, b"\x06\xf5"].concat());

    // A place left of the first monitor's origin.
    let geometry = b"\xa4\x00\x20\x01\x02\x02\x03\x03\x19\x01\x2c";
    window.geometry = Some(Geometry {
        x: -1,
        y: 2,
        width: 3,
        height: 300,
    });
    vector(
        &window,
        &[&[0xa5][..], &named, b"\x05", geometry, b"\x06\xf5"].concat(),
    );
    // A null place, and no word of the focus.
    refuses::<Window>(&[&[0xa5][..], &named, b"\x05\xf6\x06\xf5"].concat());
    refuses::<Window>(&[&[0xa3][..], &named].concat());
    refuses::<Geometry>(b"\xa4\x00\x00\x01\x00\x02\x20\x03\x00");
}
