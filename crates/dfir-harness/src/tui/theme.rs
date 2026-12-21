//! Every colour of the interface. Colours are the terminal's own sixteen, so the user's palette decides how
//! they look; with `NO_COLOR` there are none, and the symbols carry the meaning alone.

use ratatui::style::{Color, Modifier, Style};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Theme {
    pub plain: Style,
    pub dim: Style,
    pub accent: Style,
    pub user: Style,
    pub good: Style,
    pub attention: Style,
    pub failure: Style,
    pub selection: Style,
    /// Model text set as Markdown: headings, bold, italics, code, links.
    pub heading: Style,
    pub strong: Style,
    pub emphasis: Style,
    pub code: Style,
    pub link: Style,
}

impl Theme {
    pub fn from_env(no_color: bool) -> Theme {
        let colour = |colour: Color| if no_color { Style::new() } else { Style::new().fg(colour) };
        Theme {
            plain: Style::new(),
            // A modifier, not dark grey: that colour vanishes on some palettes.
            dim: Style::new().add_modifier(Modifier::DIM),
            accent: colour(Color::Cyan),
            user: Style::new().add_modifier(Modifier::BOLD),
            good: colour(Color::Green),
            attention: colour(Color::Yellow),
            failure: colour(Color::Red),
            selection: Style::new().add_modifier(Modifier::REVERSED),
            heading: colour(Color::Cyan).add_modifier(Modifier::BOLD),
            strong: Style::new().add_modifier(Modifier::BOLD),
            emphasis: Style::new().add_modifier(Modifier::ITALIC),
            // No state uses magenta, so code is not read as one.
            code: colour(Color::Magenta),
            link: colour(Color::Cyan).add_modifier(Modifier::UNDERLINED),
        }
    }

    #[cfg(test)]
    pub fn styles(&self) -> [Style; 13] {
        [
            self.plain,
            self.dim,
            self.accent,
            self.user,
            self.good,
            self.attention,
            self.failure,
            self.selection,
            self.heading,
            self.strong,
            self.emphasis,
            self.code,
            self.link,
        ]
    }
}

/// A state, always shown as its symbol in its colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Good,
    Attention,
    Failure,
    Neutral,
}

impl Status {
    pub fn symbol(self) -> &'static str {
        match self {
            Status::Good => "●",
            Status::Attention => "▲",
            Status::Failure => "✖",
            Status::Neutral => "○",
        }
    }

    pub fn style(self, theme: &Theme) -> Style {
        match self {
            Status::Good => theme.good,
            Status::Attention => theme.attention,
            Status::Failure => theme.failure,
            Status::Neutral => theme.plain,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn every_status_has_its_symbol() {
        assert_eq!(
            [Status::Good, Status::Attention, Status::Failure, Status::Neutral].map(Status::symbol),
            ["●", "▲", "✖", "○"]
        );
    }

    #[test]
    fn with_no_color_every_style_is_plain() {
        for style in Theme::from_env(true).styles() {
            assert_eq!((style.fg, style.bg), (None, None), "{style:?}");
        }
        // The states stay apart by their symbols.
        let theme = Theme::from_env(true);
        assert_eq!(Status::Failure.style(&theme), Status::Good.style(&theme));
    }

    #[test]
    fn the_theme_uses_only_the_sixteen_palette_colours() {
        let palette = [
            Color::Reset,
            Color::Black,
            Color::Red,
            Color::Green,
            Color::Yellow,
            Color::Blue,
            Color::Magenta,
            Color::Cyan,
            Color::Gray,
            Color::DarkGray,
            Color::LightRed,
            Color::LightGreen,
            Color::LightYellow,
            Color::LightBlue,
            Color::LightMagenta,
            Color::LightCyan,
            Color::White,
        ];
        for style in Theme::from_env(false).styles() {
            for colour in [style.fg, style.bg].into_iter().flatten() {
                assert!(palette.contains(&colour), "{colour:?}");
            }
        }
    }

    #[test]
    fn no_other_module_names_a_colour() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/tui");
        let mut checked = 0;
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "rs") && path.file_name().unwrap() != "theme.rs" {
                let source = std::fs::read_to_string(&path).unwrap();
                assert!(!source.contains("Color::"), "{} names a colour", path.display());
                checked += 1;
            }
        }
        assert!(checked > 0);
    }
}
