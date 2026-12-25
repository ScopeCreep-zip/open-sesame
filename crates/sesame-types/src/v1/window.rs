use serde::{Deserialize, Serialize};

use super::ids::{AppId, CompositorWorkspaceId, MonitorId, ProfileId, WindowId};

/// A toplevel window as the compositor reports it. A field the reporting
/// source does not observe is `None`, never a placeholder value.
/// Wire keys: 0 `id`, 1 `app_id`, 2 `title` (opaque UTF-8), 3 `workspace_id`,
/// 4 `monitor_id`, 5 `geometry`, 6 `is_focused`, 7 `is_minimized`,
/// 8 `is_fullscreen`, 9 `profile_id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Window {
    pub id: WindowId,
    pub app_id: AppId,
    #[serde(with = "super::exact::opaque")]
    pub title: String,
    pub workspace_id: Option<CompositorWorkspaceId>,
    pub monitor_id: Option<MonitorId>,
    pub geometry: Option<Geometry>,
    pub is_focused: bool,
    pub is_minimized: Option<bool>,
    pub is_fullscreen: Option<bool>,
    pub profile_id: Option<ProfileId>,
}

impl Window {
    /// The window `id` of `app_id`, titled `title`, focused or not; every
    /// other field unobserved.
    #[must_use]
    pub fn new(id: WindowId, app_id: AppId, title: String, is_focused: bool) -> Self {
        Self {
            id,
            app_id,
            title,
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

/// Wire keys: 0 `x`, 1 `y`, 2 `width`, 3 `height`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Geometry {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

/// Wire keys: 0 `top`, 1 `right`, 2 `bottom`, 3 `left`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Padding {
    pub top: u32,
    pub right: u32,
    pub bottom: u32,
    pub left: u32,
}
