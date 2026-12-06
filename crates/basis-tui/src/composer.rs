//! Single-line bottom input composer (`› _`) with `unicode-width`-accurate cursor placement
//! and input history navigation.

use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// Minimal, UTF-8-safe text composer for the bottom of the main TUI column.
#[derive(Debug, Clone, Default)]
pub struct Composer {
    buffer: String,
    cursor_byte: usize,
    history: Vec<String>,
    history_idx: Option<usize>,
}

impl Composer {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.buffer
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }

    /// Returns the display column width of the text preceding the cursor.
    #[must_use]
    pub fn cursor_display_col(&self) -> usize {
        UnicodeWidthStr::width(&self.buffer[..self.cursor_byte])
    }

    pub fn insert_char(&mut self, c: char) {
        if c == '\n' || c == '\r' || c == '\0' {
            return;
        }
        self.buffer.insert(self.cursor_byte, c);
        self.cursor_byte = self.cursor_byte.saturating_add(c.len_utf8());
        self.history_idx = None;
    }

    pub fn backspace(&mut self) {
        if self.cursor_byte == 0 {
            return;
        }
        let prev = prev_char_boundary(&self.buffer, self.cursor_byte);
        self.buffer.drain(prev..self.cursor_byte);
        self.cursor_byte = prev;
        self.history_idx = None;
    }

    pub fn delete(&mut self) {
        if self.cursor_byte >= self.buffer.len() {
            return;
        }
        let next = next_char_boundary(&self.buffer, self.cursor_byte);
        self.buffer.drain(self.cursor_byte..next);
        self.history_idx = None;
    }

    pub fn move_left(&mut self) {
        if self.cursor_byte > 0 {
            self.cursor_byte = prev_char_boundary(&self.buffer, self.cursor_byte);
        }
    }

    pub fn move_right(&mut self) {
        if self.cursor_byte < self.buffer.len() {
            self.cursor_byte = next_char_boundary(&self.buffer, self.cursor_byte);
        }
    }

    pub fn move_home(&mut self) {
        self.cursor_byte = 0;
    }

    pub fn move_end(&mut self) {
        self.cursor_byte = self.buffer.len();
    }

    pub fn history_prev(&mut self) {
        if self.history.is_empty() {
            return;
        }
        let next_idx = match self.history_idx {
            None => self.history.len().saturating_sub(1),
            Some(0) => 0,
            Some(i) => i.saturating_sub(1),
        };
        if let Some(entry) = self.history.get(next_idx) {
            self.buffer = entry.clone();
            self.cursor_byte = self.buffer.len();
            self.history_idx = Some(next_idx);
        }
    }

    pub fn history_next(&mut self) {
        let Some(idx) = self.history_idx else {
            return;
        };
        if idx + 1 >= self.history.len() {
            self.buffer.clear();
            self.cursor_byte = 0;
            self.history_idx = None;
        } else if let Some(entry) = self.history.get(idx + 1) {
            self.buffer = entry.clone();
            self.cursor_byte = self.buffer.len();
            self.history_idx = Some(idx + 1);
        }
    }

    /// Consumes the composer contents if non-empty (recording it in history).
    pub fn take_submission(&mut self) -> Option<String> {
        let trimmed = self.buffer.trim().to_owned();
        self.buffer.clear();
        self.cursor_byte = 0;
        self.history_idx = None;
        if trimmed.is_empty() {
            return None;
        }
        if self.history.last() != Some(&trimmed) {
            self.history.push(trimmed.clone());
        }
        Some(trimmed)
    }

    /// Computes a horizontally scrolled visible window fitting within `max_cols` display
    /// columns, returning `(visible_text, cursor_x_col_in_window)`.
    #[must_use]
    pub fn visible_window(&self, max_cols: usize) -> (String, usize) {
        let cap = max_cols.max(1);
        let cursor_col = self.cursor_display_col();
        let scroll_start_col = if cursor_col >= cap {
            cursor_col.saturating_sub(cap.saturating_sub(1))
        } else {
            0
        };

        let mut visible = String::new();
        let mut col = 0usize;
        let mut vis_w = 0usize;

        for ch in self.buffer.chars() {
            let cw = UnicodeWidthChar::width(ch).unwrap_or(0);
            let next_col = col.saturating_add(cw);
            if next_col <= scroll_start_col {
                col = next_col;
                continue;
            }
            if vis_w.saturating_add(cw) > cap {
                break;
            }
            visible.push(ch);
            vis_w = vis_w.saturating_add(cw);
            col = next_col;
        }

        let cursor_x = cursor_col
            .saturating_sub(scroll_start_col)
            .min(cap.saturating_sub(1));
        (visible, cursor_x)
    }
}

fn prev_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len()).saturating_sub(1);
    while i > 0 && !s.is_char_boundary(i) {
        i = i.saturating_sub(1);
    }
    i
}

fn next_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.saturating_add(1).min(s.len());
    while i < s.len() && !s.is_char_boundary(i) {
        i = i.saturating_add(1);
    }
    i
}
