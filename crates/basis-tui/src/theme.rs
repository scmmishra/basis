//! Calm, minimal color palette for `basis-tui`.
//!
//! Designed around quiet whitespace and subtle semantic cues—no neon dashboard chrome.

use ratatui::style::{Color, Modifier, Style};

pub const FG_PRIMARY: Color = Color::Reset;
pub const FG_MUTED: Color = Color::DarkGray;
pub const FG_SUBTLE: Color = Color::Gray;
pub const FG_ACCENT: Color = Color::Cyan;
pub const FG_CODE: Color = Color::Rgb(210, 224, 238);
pub const BG_CODE: Color = Color::Rgb(28, 32, 38);
pub const FG_GUTTER: Color = Color::Rgb(92, 108, 128);
pub const FG_CLEAN: Color = Color::Green;
pub const FG_WARN: Color = Color::Yellow;
pub const FG_ERROR: Color = Color::Red;

#[must_use]
pub fn prose_style() -> Style {
    Style::default().fg(FG_PRIMARY)
}

#[must_use]
pub fn muted_style() -> Style {
    Style::default().fg(FG_MUTED)
}

#[must_use]
pub fn subtle_style() -> Style {
    Style::default().fg(FG_SUBTLE)
}

#[must_use]
pub fn heading_style(level: u8) -> Style {
    let base = Style::default().add_modifier(Modifier::BOLD);
    if level <= 2 {
        base.fg(FG_ACCENT)
    } else {
        base.fg(FG_PRIMARY)
    }
}

#[must_use]
pub fn inline_code_style() -> Style {
    Style::default().fg(FG_CODE).bg(BG_CODE)
}

#[must_use]
pub fn code_gutter_style() -> Style {
    Style::default().fg(FG_GUTTER)
}

#[must_use]
pub fn code_lang_style() -> Style {
    Style::default()
        .fg(FG_MUTED)
        .add_modifier(Modifier::ITALIC)
}

#[must_use]
pub fn code_body_style() -> Style {
    Style::default().fg(FG_CODE).bg(BG_CODE)
}

#[must_use]
pub fn user_prompt_marker_style() -> Style {
    Style::default()
        .fg(FG_ACCENT)
        .add_modifier(Modifier::BOLD)
}

#[must_use]
pub fn syscall_style() -> Style {
    Style::default().fg(FG_MUTED)
}

#[must_use]
pub fn clean_glyph_style() -> Style {
    Style::default().fg(FG_CLEAN)
}

#[must_use]
pub fn stale_glyph_style() -> Style {
    Style::default()
        .fg(FG_WARN)
        .add_modifier(Modifier::BOLD)
}

#[must_use]
pub fn approval_header_style() -> Style {
    Style::default()
        .fg(FG_WARN)
        .add_modifier(Modifier::BOLD)
}

#[must_use]
pub fn error_style() -> Style {
    Style::default().fg(FG_ERROR)
}

#[must_use]
pub fn divider_style() -> Style {
    Style::default().fg(FG_MUTED)
}
