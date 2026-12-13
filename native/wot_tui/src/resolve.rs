//! `resolve` screen: 3-pane / unified conflict resolver with strict origin labels
//! (`your change: <k..z>`, `base: main@<N>`, `incoming: main@<M>`) — ZERO `"ours"`/`"theirs"`!
//! (§4.2, §8.1, §8.3, §24.2).

use crossterm::event::{KeyCode, KeyEvent};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use serde::{Deserialize, Serialize};

/// View layout for [`ResolveState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResolveViewMode {
    #[default]
    ThreePane,
    Unified,
}

/// User's chosen resolution for one conflicted file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictResolution {
    KeepMine,
    KeepIncoming,
    KeepBase,
    KeepBoth,
    Edited(String),
}

/// One conflicted file in [`ResolveState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictFileItem {
    pub path: String,
    /// Origin label e.g. `"your change: kmqw"`.
    pub your_label: String,
    /// Origin label e.g. `"base: main@4812"`.
    pub base_label: String,
    /// Origin label e.g. `"incoming: main@4815"`.
    pub incoming_label: String,
    pub your_content: String,
    pub base_content: String,
    pub incoming_content: String,
    pub is_sidecar: bool,
    pub sidecar_kind: Option<String>,
    pub resolution: Option<ConflictResolution>,
}

impl ConflictFileItem {
    /// Render jj-style inline conflict markers using the explicit origin labels.
    #[must_use]
    pub fn unified_markers(&self) -> String {
        format!(
            "<<<<<<< {}\n{}\n||||||| {}\n{}\n=======\n{}\n>>>>>>> {}\n",
            self.your_label,
            self.your_content.trim_end_matches('\n'),
            self.base_label,
            self.base_content.trim_end_matches('\n'),
            self.incoming_content.trim_end_matches('\n'),
            self.incoming_label,
        )
    }

    /// Produce the resolved text once a [`ConflictResolution`] is chosen.
    #[must_use]
    pub fn resolved_text(&self) -> Option<String> {
        match self.resolution.as_ref()? {
            ConflictResolution::KeepMine => Some(self.your_content.clone()),
            ConflictResolution::KeepIncoming => Some(self.incoming_content.clone()),
            ConflictResolution::KeepBase => Some(self.base_content.clone()),
            ConflictResolution::KeepBoth => {
                let mut out = self.your_content.clone();
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str(&self.incoming_content);
                Some(out)
            }
            ConflictResolution::Edited(s) => Some(s.clone()),
        }
    }
}

/// Action emitted by [`ResolveState::handle_key`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveAction {
    None,
    Confirm(Vec<(String, ConflictResolution)>),
    Cancel,
}

/// Stateful 3-pane / unified conflict resolver TUI (`wot resolve`).
#[derive(Debug, Clone)]
pub struct ResolveState {
    pub files: Vec<ConflictFileItem>,
    pub selected: usize,
    pub view_mode: ResolveViewMode,
    pub scroll: u16,
    pub editing: bool,
    pub edit_buffer: String,
    pub error_banner: Option<String>,
    pub last_action: ResolveAction,
}

impl ResolveState {
    /// Create a new [`ResolveState`].
    #[must_use]
    pub fn new(files: Vec<ConflictFileItem>) -> Self {
        Self {
            files,
            selected: 0,
            view_mode: ResolveViewMode::ThreePane,
            scroll: 0,
            editing: false,
            edit_buffer: String::new(),
            error_banner: None,
            last_action: ResolveAction::None,
        }
    }

    /// Current conflict item.
    #[must_use]
    pub fn current_file(&self) -> Option<&ConflictFileItem> {
        self.files.get(self.selected)
    }

    fn set_resolution(&mut self, res: ConflictResolution) {
        self.error_banner = None;
        if let Some(f) = self.files.get_mut(self.selected) {
            f.resolution = Some(res);
        }
    }

    /// Handle one keyboard event and return [`ResolveAction`].
    pub fn handle_key(&mut self, key: KeyEvent) -> ResolveAction {
        if self.editing {
            match key.code {
                KeyCode::Esc => {
                    self.editing = false;
                    self.edit_buffer.clear();
                }
                KeyCode::Backspace => {
                    self.edit_buffer.pop();
                }
                KeyCode::Enter => {
                    let edited = self.edit_buffer.clone();
                    self.editing = false;
                    self.edit_buffer.clear();
                    self.set_resolution(ConflictResolution::Edited(edited));
                }
                KeyCode::Char(c) => {
                    self.edit_buffer.push(c);
                }
                _ => {}
            }
            self.last_action = ResolveAction::None;
            return ResolveAction::None;
        }

        let act = match key.code {
            KeyCode::Char('j') | KeyCode::Down => {
                self.scroll = self.scroll.saturating_add(1);
                ResolveAction::None
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.scroll = self.scroll.saturating_sub(1);
                ResolveAction::None
            }
            KeyCode::Char('n') => {
                if self.selected + 1 < self.files.len() {
                    self.selected += 1;
                    self.scroll = 0;
                }
                ResolveAction::None
            }
            KeyCode::Char('p') => {
                if self.selected > 0 {
                    self.selected -= 1;
                    self.scroll = 0;
                }
                ResolveAction::None
            }
            KeyCode::Char('1') | KeyCode::Char('m') => {
                self.set_resolution(ConflictResolution::KeepMine);
                ResolveAction::None
            }
            KeyCode::Char('2') | KeyCode::Char('i') => {
                self.set_resolution(ConflictResolution::KeepIncoming);
                ResolveAction::None
            }
            KeyCode::Char('3') | KeyCode::Char('b') => {
                self.set_resolution(ConflictResolution::KeepBase);
                ResolveAction::None
            }
            KeyCode::Char('4') | KeyCode::Char('B') => {
                self.set_resolution(ConflictResolution::KeepBoth);
                ResolveAction::None
            }
            KeyCode::Char('v') => {
                self.view_mode = match self.view_mode {
                    ResolveViewMode::ThreePane => ResolveViewMode::Unified,
                    ResolveViewMode::Unified => ResolveViewMode::ThreePane,
                };
                ResolveAction::None
            }
            KeyCode::Char('e') => {
                if let Some(f) = self.current_file() {
                    self.edit_buffer = f
                        .resolved_text()
                        .unwrap_or_else(|| f.your_content.clone());
                    self.editing = true;
                }
                ResolveAction::None
            }
            KeyCode::Enter | KeyCode::Char('s') => {
                let unresolved: Vec<&str> = self
                    .files
                    .iter()
                    .filter(|f| f.resolution.is_none())
                    .map(|f| f.path.as_str())
                    .collect();
                if unresolved.is_empty() {
                    self.error_banner = None;
                    let out = self
                        .files
                        .iter()
                        .filter_map(|f| {
                            f.resolution
                                .as_ref()
                                .map(|r| (f.path.clone(), r.clone()))
                        })
                        .collect();
                    ResolveAction::Confirm(out)
                } else {
                    self.error_banner = Some(format!(
                        "Choose a resolution for remaining file(s): {}",
                        unresolved.join(", ")
                    ));
                    ResolveAction::None
                }
            }
            KeyCode::Char('q') | KeyCode::Esc => ResolveAction::Cancel,
            _ => ResolveAction::None,
        };
        self.last_action = act.clone();
        act
    }

    /// Render the 3-pane or unified conflict resolver into `frame`.
    pub fn render(&self, frame: &mut Frame<'_>, area: Rect) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(8),
                Constraint::Length(3),
                Constraint::Length(1),
            ])
            .split(area);

        let header_text = match self.current_file() {
            Some(f) => {
                let status = match &f.resolution {
                    Some(ConflictResolution::KeepMine) => format!("resolved ({})", f.your_label),
                    Some(ConflictResolution::KeepIncoming) => {
                        format!("resolved ({})", f.incoming_label)
                    }
                    Some(ConflictResolution::KeepBase) => format!("resolved ({})", f.base_label),
                    Some(ConflictResolution::KeepBoth) => "resolved (both sides)".to_owned(),
                    Some(ConflictResolution::Edited(_)) => "resolved (custom edit)".to_owned(),
                    None => "unresolved".to_owned(),
                };
                format!(
                    "Resolve [{}/{}] {} — {}",
                    self.selected + 1,
                    self.files.len(),
                    f.path,
                    status
                )
            }
            None => "No conflicts to resolve".to_owned(),
        };
        let header = Paragraph::new(header_text)
            .block(Block::default().borders(Borders::ALL).title(" Wot Resolve "));
        frame.render_widget(header, chunks[0]);

        if let Some(f) = self.current_file() {
            match self.view_mode {
                ResolveViewMode::ThreePane => {
                    let panes = Layout::default()
                        .direction(Direction::Horizontal)
                        .constraints([
                            Constraint::Ratio(1, 3),
                            Constraint::Ratio(1, 3),
                            Constraint::Ratio(1, 3),
                        ])
                        .split(chunks[1]);
                    let p_mine = Paragraph::new(f.your_content.clone())
                        .scroll((self.scroll, 0))
                        .block(
                            Block::default()
                                .borders(Borders::ALL)
                                .title(format!(" [1] {} ", f.your_label))
                                .border_style(Style::default().fg(Color::Green)),
                        )
                        .wrap(Wrap { trim: false });
                    let p_base = Paragraph::new(f.base_content.clone())
                        .scroll((self.scroll, 0))
                        .block(
                            Block::default()
                                .borders(Borders::ALL)
                                .title(format!(" [3] {} ", f.base_label))
                                .border_style(Style::default().fg(Color::Yellow)),
                        )
                        .wrap(Wrap { trim: false });
                    let p_inc = Paragraph::new(f.incoming_content.clone())
                        .scroll((self.scroll, 0))
                        .block(
                            Block::default()
                                .borders(Borders::ALL)
                                .title(format!(" [2] {} ", f.incoming_label))
                                .border_style(Style::default().fg(Color::Cyan)),
                        )
                        .wrap(Wrap { trim: false });
                    frame.render_widget(p_mine, panes[0]);
                    frame.render_widget(p_base, panes[1]);
                    frame.render_widget(p_inc, panes[2]);
                }
                ResolveViewMode::Unified => {
                    let text = if f.is_sidecar {
                        format!(
                            "Sidecar conflict ({}):\n{}",
                            f.sidecar_kind.as_deref().unwrap_or("non-text"),
                            f.unified_markers()
                        )
                    } else {
                        f.unified_markers()
                    };
                    let p = Paragraph::new(text)
                        .scroll((self.scroll, 0))
                        .block(
                            Block::default()
                                .borders(Borders::ALL)
                                .title(" Unified Origin-Labelled Conflict "),
                        )
                        .wrap(Wrap { trim: false });
                    frame.render_widget(p, chunks[1]);
                }
            }
        }

        let status_line: Line<'_> = if self.editing {
            Line::from(format!("Edit buffer (Enter to save): {}", self.edit_buffer))
        } else if let Some(err) = &self.error_banner {
            Line::from(Span::styled(
                err.clone(),
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ))
        } else if let Some(f) = self.current_file() {
            Line::from(format!(
                "Labels: [1] {} | [2] {} | [3] {} | [4] both",
                f.your_label, f.incoming_label, f.base_label
            ))
        } else {
            Line::from("All conflicts cleared.")
        };
        let status = Paragraph::new(status_line)
            .block(Block::default().borders(Borders::ALL).title(" Selection "));
        frame.render_widget(status, chunks[2]);

        let help = Paragraph::new(
            "1/m: keep your change | 2/i: keep incoming | 3/b: keep base | 4/B: both | e: edit | v: view | Enter: save | q: cancel",
        )
        .style(Style::default().fg(Color::Gray));
        frame.render_widget(help, chunks[3]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyModifiers;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    #[test]
    fn resolve_renders_origin_labels_with_zero_ours_or_theirs() {
        let item = ConflictFileItem {
            path: "src/auth.rs".into(),
            your_label: "your change: kmqw".into(),
            base_label: "base: main@4812".into(),
            incoming_label: "incoming: main@4815".into(),
            your_content: "fn auth() { true }\n".into(),
            base_content: "fn auth() { false }\n".into(),
            incoming_content: "fn auth() { check() }\n".into(),
            is_sidecar: false,
            sidecar_kind: None,
            resolution: None,
        };
        let mut state = ResolveState::new(vec![item]);

        // Render 3-pane view and verify origin labels and ZERO "ours"/"theirs".
        let backend = TestBackend::new(120, 22);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| state.render(f, f.area())).unwrap();
        let buf_3pane = format!("{:?}", terminal.backend().buffer());
        assert!(buf_3pane.contains("your change: kmqw"));
        assert!(buf_3pane.contains("base: main@4812"));
        assert!(buf_3pane.contains("incoming: main@4815"));
        assert!(!buf_3pane.to_ascii_lowercase().contains("ours"));
        assert!(!buf_3pane.to_ascii_lowercase().contains("theirs"));

        // Toggle to unified view and verify origin labels there too.
        state.handle_key(KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE));
        terminal.draw(|f| state.render(f, f.area())).unwrap();
        let buf_uni = format!("{:?}", terminal.backend().buffer());
        assert!(buf_uni.contains("<<<<<<< your change: kmqw"));
        assert!(buf_uni.contains("||||||| base: main@4812"));
        assert!(buf_uni.contains(">>>>>>> incoming: main@4815"));
        assert!(!buf_uni.to_ascii_lowercase().contains("ours"));
        assert!(!buf_uni.to_ascii_lowercase().contains("theirs"));

        // Choose incoming (2) and confirm.
        state.handle_key(KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE));
        let act = state.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(
            act,
            ResolveAction::Confirm(vec![(
                "src/auth.rs".into(),
                ConflictResolution::KeepIncoming
            )])
        );
    }
}
