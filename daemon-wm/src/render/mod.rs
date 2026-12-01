//! Overlay rendering — pure pixel math on transparent pixmaps.
//!
//! One visual state: a centered card on full transparency. The compositor
//! provides the frosted glass backdrop via `ext_background_effect_v1`.
//! No screen-edge borders. No intermediate visual phases. The card appears
//! fully formed or not at all. A fresh pixmap is transparent (tiny-skia
//! zero-fills it), so the Armed phase draws nothing at all.

pub mod layout;
pub mod primitives;
pub mod text;

use crate::surface::wayland::{Caption, PickerRow, PickerView};
use cosmic_text::{Attrs, Family, FontSystem, SwashCache, Weight};
use layout::{Layout, Rect};
use primitives::{fill_rounded_rect, stroke_rounded_rect};
use std::ops::Range;
use text::{Fit, Marks, Text};

/// `value` (a count or pixel dimension) as `f32`, saturating at
/// `u16::MAX`: overlay geometry never approaches it, and below it the
/// conversion is exact.
pub(crate) fn real(value: impl TryInto<u16>) -> f32 {
    value.try_into().map_or(f32::from(u16::MAX), f32::from)
}

/// The nearest whole pixel to `value`.
#[expect(
    clippy::cast_possible_truncation,
    reason = "rounded first; `as` saturates at the i32 range and maps NaN to 0"
)]
pub(crate) fn whole(value: f32) -> i32 {
    value.round() as i32
}

// ---------------------------------------------------------------------------
// Color
// ---------------------------------------------------------------------------

/// An 8-bit straight-alpha RGBA color.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Color {
    #[must_use]
    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    #[must_use]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self::rgba(r, g, b, 255)
    }

    /// The color of `#RRGGBB` or `#RRGGBBAA` (the `#` optional); `None` for
    /// any other text, multibyte characters included.
    #[must_use]
    pub fn from_hex(hex: &str) -> Option<Self> {
        let hex = hex.strip_prefix('#').unwrap_or(hex);
        let channel = |at: usize| {
            hex.get(at..at + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        };
        match hex.len() {
            6 => Some(Self::rgb(channel(0)?, channel(2)?, channel(4)?)),
            8 => Some(Self::rgba(
                channel(0)?,
                channel(2)?,
                channel(4)?,
                channel(6)?,
            )),
            _ => None,
        }
    }

    /// This color with its alpha scaled to `percent` percent.
    #[must_use]
    pub fn faded(self, percent: u8) -> Self {
        let a = u16::from(self.a) * u16::from(percent.min(100)) / 100;
        Self {
            a: u8::try_from(a).unwrap_or(u8::MAX),
            ..self
        }
    }

    #[must_use]
    pub fn to_tiny_skia(self) -> tiny_skia::Color {
        tiny_skia::Color::from_rgba8(self.r, self.g, self.b, self.a)
    }

    #[must_use]
    pub const fn to_cosmic_text(self) -> cosmic_text::Color {
        cosmic_text::Color::rgba(self.r, self.g, self.b, self.a)
    }
}

// ---------------------------------------------------------------------------
// Theme
// ---------------------------------------------------------------------------

/// Platform-agnostic overlay theme. One material, one visual identity.
#[derive(Debug, Clone)]
pub struct OverlayTheme {
    /// Card material: semi-transparent surface over compositor blur.
    pub card_background: Color,
    /// Card border: subtle accent-colored edge.
    pub card_border: Color,
    /// Primary text on the card surface.
    pub text_primary: Color,
    /// Secondary text (reduced opacity of primary).
    pub text_secondary: Color,
    /// Badge pill background.
    pub badge_background: Color,
    /// Badge pill text.
    pub badge_text: Color,
    /// Badge of the rows of the family the picker is narrowed to (accent
    /// color).
    pub badge_matched_background: Color,
    /// Badge text of the narrowed family's rows.
    pub badge_matched_text: Color,
    /// The characters a search matched (accent color).
    pub text_matched: Color,
    /// Selection highlight: subtle white wash over the row.
    pub selection_highlight: Color,
    /// Card corner radius in logical pixels, from the system theme.
    pub corner_radius: f32,
    /// Interface font family from the system theme; `None` is sans-serif.
    pub font_family: Option<String>,
}

impl Default for OverlayTheme {
    fn default() -> Self {
        Self {
            card_background: Color::rgba(30, 30, 30, 120),
            card_border: Color::rgba(80, 80, 80, 180),
            text_primary: Color::rgb(255, 255, 255),
            text_secondary: Color::rgba(255, 255, 255, 180),
            badge_background: Color::rgba(100, 100, 100, 255),
            badge_text: Color::rgb(255, 255, 255),
            badge_matched_background: Color::rgba(76, 175, 80, 255),
            badge_matched_text: Color::rgb(255, 255, 255),
            text_matched: Color::rgb(76, 175, 80),
            selection_highlight: Color::rgba(255, 255, 255, 25),
            corner_radius: layout::CORNER_RADIUS,
            font_family: None,
        }
    }
}

impl OverlayTheme {
    /// The family the overlay shapes text in.
    #[must_use]
    pub fn family(&self) -> Family<'_> {
        self.font_family
            .as_deref()
            .map_or(Family::SansSerif, Family::Name)
    }

    /// The theme for `cfg`: the COSMIC system theme (or the defaults
    /// without one), overridden by each color `cfg` sets to other than its
    /// compiled default.
    #[must_use]
    pub fn from_config(cfg: &core_config::WmConfig) -> Self {
        let mut theme = Self::from_cosmic().unwrap_or_default();
        let defaults = core_config::WmConfig::default();
        let set = |value: &str, default: &str| {
            (value != default).then(|| Color::from_hex(value)).flatten()
        };
        if let Some(c) = set(&cfg.card_color, &defaults.card_color) {
            theme.card_background = c;
        }
        if let Some(c) = set(&cfg.border_color, &defaults.border_color) {
            theme.card_border = c;
        }
        if let Some(c) = set(&cfg.text_color, &defaults.text_color) {
            theme.text_primary = c;
            theme.badge_text = c;
            theme.badge_matched_text = c;
        }
        if let Some(c) = set(&cfg.hint_color, &defaults.hint_color) {
            theme.badge_background = c;
        }
        if let Some(c) = set(&cfg.hint_matched_color, &defaults.hint_matched_color) {
            theme.badge_matched_background = c;
            theme.text_matched = Color { a: 255, ..c };
        }
        theme
    }

    /// The COSMIC desktop system theme, when the desktop provides one: the
    /// COSMIC configuration of this process's layout.
    #[cfg(target_os = "linux")]
    fn from_cosmic() -> Option<Self> {
        let cosmic_dir = core_layout::Layout::from_process()
            .cosmic_config_dir()
            .ok()?;
        let t = platform_linux::cosmic_theme::CosmicTheme::load(&cosmic_dir)?;
        let color = |c: platform_linux::cosmic_theme::ThemeColor| Color::rgba(c.r, c.g, c.b, c.a);
        let opaque = |c: platform_linux::cosmic_theme::ThemeColor| Color::rgb(c.r, c.g, c.b);
        // The card is always translucent so the compositor blur shows
        // through: the theme's blurred alpha when frosted, half otherwise.
        let card_alpha = if t.frosted_panel || t.frosted_windows {
            t.blur_alpha
        } else {
            128
        };
        let primary = color(t.primary_on);
        Some(Self {
            card_background: Color {
                a: card_alpha,
                ..opaque(t.primary_base)
            },
            card_border: Color {
                a: 120,
                ..opaque(t.accent_base)
            },
            text_primary: primary,
            text_secondary: primary.faded(70),
            badge_background: opaque(t.secondary_component_base),
            badge_text: color(t.secondary_component_on),
            badge_matched_background: opaque(t.accent_base),
            badge_matched_text: color(t.accent_on),
            text_matched: opaque(t.accent_base),
            selection_highlight: Color::rgba(255, 255, 255, 25),
            corner_radius: t.radius_m[0],
            font_family: Some(t.font_family),
        })
    }

    #[cfg(not(target_os = "linux"))]
    fn from_cosmic() -> Option<Self> {
        None
    }
}

/// The window-list columns shown beside each hint badge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Columns {
    pub app_id: bool,
    pub title: bool,
}

impl Columns {
    /// The columns `config` enables.
    #[must_use]
    pub fn of(config: &core_config::WmConfig) -> Self {
        Self {
            app_id: config.show_app_id,
            title: config.show_title,
        }
    }
}

// ---------------------------------------------------------------------------
// Views
// ---------------------------------------------------------------------------

/// The rows of `len` a card of at most `capacity` rows shows, `selected`
/// among them (the top when no row is): from the first row while the
/// selected row fits, else the `capacity` rows ending at it, so the selected
/// row is always in view.
fn rows_in_view(len: usize, selected: Option<usize>, capacity: usize) -> Range<usize> {
    let selected = selected.unwrap_or(0);
    let start = (selected + 1).saturating_sub(capacity).min(len);
    start..len.min(start + capacity)
}

/// The marks of `ranges` in `attrs`; none when no range is.
fn marked<'t>(ranges: &'t [Range<usize>], attrs: &Attrs<'t>) -> Option<Marks<'t>> {
    (!ranges.is_empty()).then(|| Marks {
        ranges,
        attrs: attrs.clone(),
    })
}

/// The label after a row that launches its app rather than focusing a
/// window: the revealed launches and a search's applications alike.
const LAUNCH_LABEL: &str = "Launch";

/// How a caption piece is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tone {
    Primary,
    Secondary,
}

/// What `caption` says, piece by piece: the narrowed family's key; or a
/// search's `/` and query (what to do while it is empty) and its count,
/// items matched over items searched.
fn caption_pieces(caption: &Caption) -> Vec<(String, Tone)> {
    match caption {
        Caption::Family(key) => vec![(format!("\u{203a} {}", key.to_uppercase()), Tone::Primary)],
        Caption::Query {
            text,
            matched,
            total,
        } => {
            let mut pieces = vec![(format!("/ {text}"), Tone::Primary)];
            if text.is_empty() {
                pieces.push(("Type to search".to_owned(), Tone::Secondary));
            }
            pieces.push((format!("{matched}/{total}"), Tone::Secondary));
            pieces
        }
    }
}

/// The message of a failed launch.
#[must_use]
pub fn launch_error_text(reason: &str) -> String {
    format!("Launch failed\n\n{reason}\n\nPress any key to dismiss")
}

/// The password prompt's text: the profile, one dot per character (at most
/// 32), and the error of the last attempt.
fn unlock_prompt_text(profile: &str, password_len: usize, error: Option<&str>) -> String {
    let field = if password_len == 0 {
        "Enter password".to_owned()
    } else {
        vec!["\u{25CF}"; password_len.min(32)].join(" ")
    };
    let mut text = format!("Unlock \u{201C}{profile}\u{201D}\n\n{field}");
    if let Some(error) = error {
        text.push_str("\n\n");
        text.push_str(error);
    }
    text
}

/// Convert a tiny-skia RGBA pixel buffer to Wayland ARGB8888 in place.
pub fn convert_rgba_to_argb8888(buffer: &mut [u8]) {
    for pixel in buffer.chunks_exact_mut(4) {
        pixel.swap(0, 2);
    }
}

// ---------------------------------------------------------------------------
// Canvas
// ---------------------------------------------------------------------------

/// A frame being drawn: the pixmap, the fonts it is drawn with, the theme,
/// and the layout at the output scale. Each view returns the card it drew,
/// in buffer pixels.
pub struct Canvas<'a> {
    pixmap: tiny_skia::Pixmap,
    fonts: &'a mut FontSystem,
    glyphs: &'a mut SwashCache,
    theme: &'a OverlayTheme,
    layout: Layout,
    width: f32,
    height: f32,
}

impl<'a> Canvas<'a> {
    /// A transparent `width` x `height` canvas at `scale`; `None` when the
    /// size is zero or too large for a pixmap.
    #[must_use]
    pub fn new(
        width: u32,
        height: u32,
        scale: u8,
        fonts: &'a mut FontSystem,
        glyphs: &'a mut SwashCache,
        theme: &'a OverlayTheme,
    ) -> Option<Self> {
        Some(Self {
            pixmap: tiny_skia::Pixmap::new(width, height)?,
            fonts,
            glyphs,
            theme,
            layout: Layout::new(f32::from(scale), theme.corner_radius),
            width: real(width),
            height: real(height),
        })
    }

    /// The pixels drawn, premultiplied RGBA.
    #[must_use]
    pub fn into_pixels(self) -> Vec<u8> {
        self.pixmap.take()
    }

    /// The text attributes in the theme's family at `weight`.
    fn attrs(&self, weight: Weight) -> Attrs<'a> {
        Attrs::new().family(self.theme.family()).weight(weight)
    }

    /// One line of `content` at the text size and normal weight, as wide as
    /// it is.
    fn line<'t>(&self, content: &'t str) -> Text<'t>
    where
        'a: 't,
    {
        Text {
            content,
            size: self.layout.text_size,
            attrs: self.attrs(Weight::NORMAL),
            fit: Fit::Natural,
            marks: None,
        }
    }

    /// Draw the card material — the same everywhere — over `rect`.
    fn card(&mut self, rect: Rect, radius: f32) {
        fill_rounded_rect(&mut self.pixmap, rect, radius, self.theme.card_background);
        stroke_rounded_rect(
            &mut self.pixmap,
            rect,
            radius,
            self.theme.card_border,
            self.layout.border_width,
        );
    }

    /// Draw `text` at `origin` in `color`.
    fn text(&mut self, text: &Text<'_>, origin: (f32, f32), color: Color) {
        text.draw(&mut self.pixmap, self.fonts, self.glyphs, origin, color);
    }

    /// A centered card holding `message`.
    pub fn message(&mut self, message: &str) -> Rect {
        let text = Text {
            content: message,
            size: self.layout.text_size * 1.2,
            attrs: self.attrs(Weight::NORMAL),
            fit: Fit::Wrap((self.width * 0.6).min(500.0)),
            marks: None,
        };
        let (text_w, text_h) = text.extent(self.fonts);
        let pad = self.layout.padding * 2.0;
        let rect = Rect::centered(
            text_w + pad * 2.0,
            text_h + pad * 2.0,
            self.width,
            self.height,
        );
        self.card(rect, self.layout.corner_radius);
        let primary = self.theme.text_primary;
        self.text(&text, (rect.x + pad, rect.y + pad), primary);
        rect
    }

    /// The vault password prompt.
    pub fn unlock_prompt(
        &mut self,
        profile: &str,
        password_len: usize,
        error: Option<&str>,
    ) -> Rect {
        self.message(&unlock_prompt_text(profile, password_len, error))
    }

    /// The picker, whatever shows it: its rows on a card, scrolled to keep
    /// the selected row in view when more rows are shown than fit the
    /// screen, the view's `empty` text when it has none, and its caption in
    /// a pill below the card. A family's rows take the matched badge
    /// colors.
    pub fn picker(&mut self, view: &PickerView, columns: Columns) -> Rect {
        let shown = rows_in_view(
            view.rows.len(),
            view.selection,
            self.layout.max_rows(self.height),
        );
        let rows = &view.rows[shown.clone()];
        // Every badge is as wide as the widest, so an app with aliases shows
        // all its keys and the columns stay aligned.
        let widest = rows
            .iter()
            .map(|row| {
                let label = row.hint.to_uppercase();
                self.badge_text(&label).extent(self.fonts).0
            })
            .fold(0.0_f32, f32::max);
        self.layout.badge_width = self.layout.badge_width.max(widest + self.layout.padding);
        let card = self
            .layout
            .card(rows.len(), self.width, self.height, columns);
        self.card(card, self.layout.corner_radius);
        if rows.is_empty() {
            let layout = self.layout;
            let empty = self.line(&view.empty);
            let y = layout.row_y(card.y, 0) + (layout.row_height - layout.text_size) / 2.0;
            let secondary = self.theme.text_secondary;
            self.text(&empty, (card.x + layout.padding, y), secondary);
        }
        let narrowed = matches!(view.caption, Some(Caption::Family(_)));
        for (offset, row) in rows.iter().enumerate() {
            let selected = view.selection == Some(shown.start + offset);
            let y = self.layout.row_y(card.y, offset);
            self.row(&card, y, row, (selected, narrowed), columns);
        }
        if let Some(caption) = &view.caption {
            self.caption(&card, caption);
        }
        card
    }

    /// One picker row at `y`: the selection wash when `selected`, the hint
    /// badge (the matched colors when `narrowed` to a family), the enabled
    /// columns with the characters a search matched in `text_matched`, and
    /// `LAUNCH_LABEL` at the card's right for a row that launches.
    fn row(
        &mut self,
        card: &Rect,
        y: f32,
        row: &PickerRow,
        (selected, narrowed): (bool, bool),
        columns: Columns,
    ) {
        let layout = self.layout;
        let theme = self.theme;
        if selected {
            let wash = Rect {
                x: card.x + layout.padding / 2.0,
                y,
                width: card.width - layout.padding,
                height: layout.row_height,
            };
            fill_rounded_rect(
                &mut self.pixmap,
                wash,
                layout.badge_radius,
                theme.selection_highlight,
            );
        }

        let badge = Rect {
            x: card.x + layout.padding,
            y: y + (layout.row_height - layout.badge_height) / 2.0,
            width: layout.badge_width,
            height: layout.badge_height,
        };
        let (badge_background, badge_text) = if narrowed {
            (theme.badge_matched_background, theme.badge_matched_text)
        } else {
            (theme.badge_background, theme.badge_text)
        };
        fill_rounded_rect(
            &mut self.pixmap,
            badge,
            layout.badge_radius,
            badge_background,
        );
        let label = row.hint.to_uppercase();
        let hint = self.badge_text(&label);
        let (hint_w, _) = hint.extent(self.fonts);
        let hint_origin = (
            badge.x + (badge.width - hint_w) / 2.0,
            badge.y + (badge.height - layout.text_size) / 2.0,
        );
        self.text(&hint, hint_origin, badge_text);

        let text_y = y + (layout.row_height - layout.text_size) / 2.0;
        let mut right = card.x + card.width - layout.padding;
        if row.launch {
            let launch = self.line(LAUNCH_LABEL);
            let (launch_w, _) = launch.extent(self.fonts);
            self.text(&launch, (right - launch_w, text_y), theme.text_secondary);
            right -= launch_w + layout.column_gap;
        }
        let matched = self
            .attrs(Weight::BOLD)
            .color(theme.text_matched.to_cosmic_text());
        let mut x = badge.x + badge.width + layout.column_gap;
        if columns.app_id {
            let app = Text {
                content: &row.app,
                size: layout.text_size,
                attrs: self.attrs(Weight::NORMAL),
                fit: Fit::Ellipsize(layout.app_column_width),
                marks: marked(&row.app_matches, &matched),
            };
            self.text(&app, (x, text_y), theme.text_primary);
            x += layout.app_column_width + layout.column_gap;
        }
        let title_width = right - x;
        if columns.title && title_width > MIN_TITLE_DRAW_WIDTH {
            let title = Text {
                content: &row.title,
                size: layout.text_size,
                attrs: self.attrs(Weight::NORMAL),
                fit: Fit::Ellipsize(title_width),
                marks: marked(&row.title_matches, &matched),
            };
            self.text(&title, (x, text_y), theme.text_secondary);
        }
    }

    /// A badge's text: `keys` as the badge draws them.
    fn badge_text<'t>(&self, keys: &'t str) -> Text<'t>
    where
        'a: 't,
    {
        Text {
            content: keys,
            size: self.layout.text_size,
            attrs: self.attrs(Weight::SEMIBOLD),
            fit: Fit::Natural,
            marks: None,
        }
    }

    /// `caption` (`caption_pieces`) in a pill of card material below
    /// `card`, its pieces a column gap apart.
    fn caption(&mut self, card: &Rect, caption: &Caption) {
        let layout = self.layout;
        let pieces = caption_pieces(caption);
        let widths: Vec<f32> = pieces
            .iter()
            .map(|(content, _)| self.line(content).extent(self.fonts).0)
            .collect();
        let gap = layout.column_gap;
        let content_w = widths.iter().sum::<f32>() + gap * real(pieces.len().saturating_sub(1));
        let (pad_h, pad_v) = (layout.padding, layout.padding / 2.0);
        let width = content_w + pad_h * 2.0;
        let height = layout.text_size + pad_v * 2.0;
        let pill = Rect {
            x: card.x + (card.width - width) / 2.0,
            y: card.y + card.height + layout.padding,
            width,
            height,
        };
        self.card(pill, height / 2.0);
        let mut x = pill.x + pad_h;
        for ((content, tone), w) in pieces.iter().zip(widths) {
            let color = match tone {
                Tone::Primary => self.theme.text_primary,
                Tone::Secondary => self.theme.text_secondary,
            };
            let text = self.line(content);
            self.text(&text, (x, pill.y + pad_v), color);
            x += w + gap;
        }
    }
}

/// Narrowest title column worth drawing.
const MIN_TITLE_DRAW_WIDTH: f32 = 50.0;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn color_from_hex() {
        assert_eq!(
            Color::from_hex("#89b4fa"),
            Some(Color::rgb(0x89, 0xb4, 0xfa))
        );
        assert_eq!(
            Color::from_hex("89b4fa80"),
            Some(Color::rgba(0x89, 0xb4, 0xfa, 0x80))
        );
        assert_eq!(Color::from_hex("#89b4f"), None);
        assert_eq!(Color::from_hex("#zzzzzz"), None);
    }

    #[test]
    fn hex_colors_with_multibyte_characters_are_rejected() {
        // "ééé" is six bytes: a byte-indexed parse splits a code point.
        assert!(Color::from_hex("#ééé").is_none());
        assert!(Color::from_hex("#aé12345").is_none());
    }

    #[test]
    fn colors_fade_without_overflow() {
        let c = Color::rgba(250, 10, 0, 200);
        assert_eq!(c.faded(70).a, 140);
        assert_eq!(c.faded(200).a, 200, "fading never adds opacity");
    }

    #[test]
    fn default_theme_valid() {
        let theme = OverlayTheme::default();
        assert!(theme.corner_radius > 0.0);
    }

    #[test]
    fn text_uses_the_desktop_font_when_the_theme_names_one() {
        let mut theme = OverlayTheme::default();
        assert_eq!(theme.family(), Family::SansSerif);
        theme.font_family = Some("Inter".into());
        assert_eq!(theme.family(), Family::Name("Inter"));
    }

    #[test]
    fn rgba_to_argb_conversion() {
        let mut buf = [255u8, 0, 0, 128];
        convert_rgba_to_argb8888(&mut buf);
        assert_eq!(buf, [0, 0, 255, 128]);
    }

    /// The rows a card of `capacity` rows shows keep the selected row in
    /// view: from the top until it would fall below, then ending at it;
    /// never past the rows there are.
    #[test]
    fn a_long_list_scrolls_to_keep_the_selection_in_view() {
        assert_eq!(rows_in_view(6, Some(1), 3), 0..3);
        assert_eq!(rows_in_view(6, Some(2), 3), 0..3);
        assert_eq!(rows_in_view(6, Some(4), 3), 2..5);
        assert_eq!(rows_in_view(6, Some(5), 3), 3..6);
        assert_eq!(rows_in_view(6, None, 3), 0..3, "no selected row: the top");
        assert_eq!(rows_in_view(0, None, 3), 0..0, "no row");
        assert_eq!(
            rows_in_view(2, Some(7), 3),
            2..2,
            "a selection past the rows"
        );
    }

    #[test]
    fn captions_say_the_family_or_the_query_and_its_counts() {
        assert_eq!(
            caption_pieces(&Caption::Family('e')),
            [("\u{203a} E".to_owned(), Tone::Primary)]
        );
        let query = |text: &str| Caption::Query {
            text: text.into(),
            matched: 3,
            total: 43,
        };
        assert_eq!(
            caption_pieces(&query("fire")),
            [
                ("/ fire".to_owned(), Tone::Primary),
                ("3/43".to_owned(), Tone::Secondary)
            ]
        );
        assert_eq!(
            caption_pieces(&query(""))[1],
            ("Type to search".to_owned(), Tone::Secondary),
            "an empty query says what to do"
        );
    }

    /// Every picker draws its card, rows or none, and its caption, when it
    /// has one, below it.
    #[test]
    fn every_picker_draws_its_card_and_caption() {
        let mut fonts = FontSystem::new();
        let mut glyphs = SwashCache::new();
        let theme = OverlayTheme::default();
        let row = PickerRow {
            hint: "f".into(),
            app: "Firefox".into(),
            title: "GitHub - Mozilla Firefox".into(),
            app_matches: vec![0..4, 5..6],
            title_matches: vec![17..21, 22..23],
            launch: true,
        };
        let columns = Columns {
            app_id: true,
            title: true,
        };
        let captions = [
            None,
            Some(Caption::Family('f')),
            Some(Caption::Query {
                text: "fire".into(),
                matched: 1,
                total: 40,
            }),
        ];
        for caption in captions {
            for rows in [vec![row.clone()], Vec::new()] {
                let mut canvas =
                    Canvas::new(1280, 800, 1, &mut fonts, &mut glyphs, &theme).unwrap();
                let view = PickerView {
                    selection: (!rows.is_empty()).then_some(0),
                    rows,
                    empty: "No matches".into(),
                    caption: caption.clone(),
                };
                let card = canvas.picker(&view, columns);
                assert!(card.width > 0.0 && card.height > 0.0);
                let pixels = canvas.into_pixels();
                let drawn_at = |y: f32| {
                    let y = usize::try_from(whole(y)).unwrap();
                    pixels[y * 1280 * 4..(y + 1) * 1280 * 4]
                        .chunks_exact(4)
                        .any(|px| px[3] > 0)
                };
                assert_eq!(
                    drawn_at(card.y + card.height + 30.0),
                    caption.is_some(),
                    "the caption pill, under {caption:?}"
                );
            }
        }
    }

    #[test]
    fn the_unlock_prompt_shows_dots_and_the_error() {
        assert_eq!(
            unlock_prompt_text("work", 3, Some("Wrong password")),
            "Unlock \u{201C}work\u{201D}\n\n\u{25CF} \u{25CF} \u{25CF}\n\nWrong password"
        );
        assert!(unlock_prompt_text("work", 0, None).ends_with("Enter password"));
        assert_eq!(
            unlock_prompt_text("w", 100, None)
                .matches('\u{25CF}')
                .count(),
            32
        );
    }

    #[test]
    fn whole_pixels_round_and_saturate() {
        assert_eq!(whole(1.5), 2);
        assert_eq!(whole(-0.4), 0);
        assert_eq!(whole(f32::MAX), i32::MAX);
        assert_eq!(whole(f32::NAN), 0);
        assert!((real(3_u32) - 3.0).abs() < f32::EPSILON);
        assert!((real(usize::MAX) - f32::from(u16::MAX)).abs() < f32::EPSILON);
    }
}
