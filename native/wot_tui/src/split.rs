//! `split` screen: interactive hunk & file selector dividing a change into two commits/changes
//! cleanly (§8.3, §24.2).

use crossterm::event::{KeyCode, KeyEvent};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};
use serde::{Deserialize, Serialize};
use similar::{ChangeTag, TextDiff};

/// One line in a split diff hunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitDiffLine {
    pub tag: char,
    pub text: String,
}

/// One selectable hunk inside a [`SplitFileItem`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitHunk {
    pub header: String,
    pub old_start: usize,
    pub old_count: usize,
    pub new_start: usize,
    pub new_count: usize,
    pub lines: Vec<SplitDiffLine>,
    /// True if assigned to the first (base) split change; false stays in the second change.
    pub selected: bool,
}

/// One changed file in the interactive `wot split` selector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitFileItem {
    pub path: String,
    pub op: String,
    pub old_content: String,
    pub new_content: String,
    pub hunks: Vec<SplitHunk>,
    pub whole_file_selected: bool,
    pub expanded: bool,
}

impl SplitFileItem {
    /// Build a [`SplitFileItem`] with computed hunks from `old_content` -> `new_content`.
    #[must_use]
    pub fn from_texts(
        path: impl Into<String>,
        op: impl Into<String>,
        old_content: impl Into<String>,
        new_content: impl Into<String>,
    ) -> Self {
        let old = old_content.into();
        let new = new_content.into();
        let diff = TextDiff::from_lines(&old, &new);
        let mut hunks = Vec::new();
        for group in diff.grouped_ops(3) {
            let first = group.first().expect("op");
            let last = group.last().expect("op");
            let old_start = first.old_range().start + 1;
            let old_count = last
                .old_range()
                .end
                .saturating_sub(first.old_range().start);
            let new_start = first.new_range().start + 1;
            let new_count = last
                .new_range()
                .end
                .saturating_sub(first.new_range().start);
            let header = format!("@@ -{old_start},{old_count} +{new_start},{new_count} @@");
            let mut lines = Vec::new();
            for op in &group {
                for ch in diff.iter_changes(op) {
                    let tag = match ch.tag() {
                        ChangeTag::Equal => ' ',
                        ChangeTag::Delete => '-',
                        ChangeTag::Insert => '+',
                    };
                    lines.push(SplitDiffLine {
                        tag,
                        text: ch.value().to_owned(),
                    });
                }
            }
            hunks.push(SplitHunk {
                header,
                old_start,
                old_count,
                new_start,
                new_count,
                lines,
                selected: false,
            });
        }
        Self {
            path: path.into(),
            op: op.into(),
            old_content: old,
            new_content: new,
            hunks,
            whole_file_selected: false,
            expanded: true,
        }
    }

    /// Recompute the file content for the first split change given currently selected hunks.
    #[must_use]
    pub fn apply_selected_hunks(&self) -> String {
        if self.hunks.is_empty() {
            return if self.whole_file_selected {
                self.new_content.clone()
            } else {
                self.old_content.clone()
            };
        }
        if self.hunks.iter().all(|h| h.selected) {
            return self.new_content.clone();
        }
        if self.hunks.iter().all(|h| !h.selected) {
            return self.old_content.clone();
        }

        // Apply selected hunks cleanly onto `old_content` line-by-line.
        let old_lines: Vec<&str> = self.old_content.split_inclusive('\n').collect();
        let mut out = String::new();
        let mut old_cursor = 0usize;
        for h in &self.hunks {
            let h_start = h.old_start.saturating_sub(1);
            while old_cursor < h_start && old_cursor < old_lines.len() {
                out.push_str(old_lines[old_cursor]);
                old_cursor += 1;
            }
            if h.selected {
                for l in &h.lines {
                    match l.tag {
                        ' ' | '+' => out.push_str(&l.text),
                        '-' => {}
                        _ => {}
                    }
                }
            } else {
                for l in &h.lines {
                    match l.tag {
                        ' ' | '-' => out.push_str(&l.text),
                        '+' => {}
                        _ => {}
                    }
                }
            }
            old_cursor = h_start + h.old_count;
        }
        while old_cursor < old_lines.len() {
            out.push_str(old_lines[old_cursor]);
            old_cursor += 1;
        }
        out
    }
}

/// Output of confirming [`SplitState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitSelection {
    /// Paths and target contents for the first (parent) change.
    pub first_files: Vec<(String, String)>,
    /// Original paths remaining modified in the second change (whose final tree stays intact).
    pub remaining_paths: Vec<String>,
}

/// Action emitted by [`SplitState::handle_key`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SplitAction {
    None,
    Confirm(SplitSelection),
    Cancel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CursorItem {
    File(usize),
    Hunk(usize, usize),
}

/// Stateful interactive hunk & file selector for `wot split`.
#[derive(Debug, Clone)]
pub struct SplitState {
    pub change_prefix: String,
    pub files: Vec<SplitFileItem>,
    pub cursor: usize,
    pub error_banner: Option<String>,
    pub last_action: SplitAction,
}

impl SplitState {
    /// Construct a new `SplitState` for `change_prefix`.
    #[must_use]
    pub fn new(change_prefix: impl Into<String>, files: Vec<SplitFileItem>) -> Self {
        Self {
            change_prefix: change_prefix.into(),
            files,
            cursor: 0,
            error_banner: None,
            last_action: SplitAction::None,
        }
    }

    fn flat_items(&self) -> Vec<CursorItem> {
        let mut items = Vec::new();
        for (fi, f) in self.files.iter().enumerate() {
            items.push(CursorItem::File(fi));
            if f.expanded {
                for hi in 0..f.hunks.len() {
                    items.push(CursorItem::Hunk(fi, hi));
                }
            }
        }
        items
    }

    /// Build the [`SplitSelection`] if at least one hunk/file is selected and not everything is
    /// selected.
    pub fn build_selection(&self) -> Result<SplitSelection, String> {
        let mut first_files = Vec::new();
        let mut remaining_paths = Vec::new();
        let mut any_selected = false;
        let mut any_unselected = false;

        for f in &self.files {
            if f.hunks.is_empty() {
                if f.whole_file_selected {
                    any_selected = true;
                    first_files.push((f.path.clone(), f.new_content.clone()));
                } else {
                    any_unselected = true;
                    remaining_paths.push(f.path.clone());
                }
                continue;
            }
            let sel_count = f.hunks.iter().filter(|h| h.selected).count();
            if sel_count > 0 {
                any_selected = true;
                first_files.push((f.path.clone(), f.apply_selected_hunks()));
            }
            if sel_count < f.hunks.len() {
                any_unselected = true;
                remaining_paths.push(f.path.clone());
            }
        }

        if !any_selected || !any_unselected {
            return Err(
                "Select some, but not all, hunks/files for the first change before confirming."
                    .to_owned(),
            );
        }
        Ok(SplitSelection {
            first_files,
            remaining_paths,
        })
    }

    /// Handle one key event.
    pub fn handle_key(&mut self, key: KeyEvent) -> SplitAction {
        let items = self.flat_items();
        let action = match key.code {
            KeyCode::Char('j') | KeyCode::Down => {
                if !items.is_empty() && self.cursor + 1 < items.len() {
                    self.cursor += 1;
                }
                SplitAction::None
            }
            KeyCode::Char('k') | KeyCode::Up => {
                if self.cursor > 0 {
                    self.cursor -= 1;
                }
                SplitAction::None
            }
            KeyCode::Char(' ') => {
                self.error_banner = None;
                if let Some(&item) = items.get(self.cursor) {
                    match item {
                        CursorItem::File(fi) => {
                            let f = &mut self.files[fi];
                            let target = if f.hunks.is_empty() {
                                !f.whole_file_selected
                            } else {
                                !f.hunks.iter().all(|h| h.selected)
                            };
                            f.whole_file_selected = target;
                            for h in &mut f.hunks {
                                h.selected = target;
                            }
                        }
                        CursorItem::Hunk(fi, hi) => {
                            let f = &mut self.files[fi];
                            if let Some(h) = f.hunks.get_mut(hi) {
                                h.selected = !h.selected;
                            }
                            f.whole_file_selected = !f.hunks.is_empty()
                                && f.hunks.iter().all(|h| h.selected);
                        }
                    }
                }
                SplitAction::None
            }
            KeyCode::Tab | KeyCode::Enter => {
                if let Some(CursorItem::File(fi)) = items.get(self.cursor).copied() {
                    self.files[fi].expanded = !self.files[fi].expanded;
                } else if key.code == KeyCode::Enter {
                    match self.build_selection() {
                        Ok(sel) => {
                            self.error_banner = None;
                            return self.set_action(SplitAction::Confirm(sel));
                        }
                        Err(msg) => self.error_banner = Some(msg),
                    }
                }
                SplitAction::None
            }
            KeyCode::Char('a') => {
                self.error_banner = None;
                if let Some(item) = items.get(self.cursor).copied() {
                    let fi = match item {
                        CursorItem::File(fi) | CursorItem::Hunk(fi, _) => fi,
                    };
                    let f = &mut self.files[fi];
                    let target = !f.whole_file_selected;
                    f.whole_file_selected = target;
                    for h in &mut f.hunks {
                        h.selected = target;
                    }
                }
                SplitAction::None
            }
            KeyCode::Char('c') => match self.build_selection() {
                Ok(sel) => {
                    self.error_banner = None;
                    SplitAction::Confirm(sel)
                }
                Err(msg) => {
                    self.error_banner = Some(msg);
                    SplitAction::None
                }
            },
            KeyCode::Char('q') | KeyCode::Esc => SplitAction::Cancel,
            _ => SplitAction::None,
        };
        self.set_action(action)
    }

    fn set_action(&mut self, action: SplitAction) -> SplitAction {
        self.last_action = action.clone();
        action
    }

    /// Render the split selector + hunk preview.
    pub fn render(&self, frame: &mut Frame<'_>, area: Rect) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Min(8),
                Constraint::Length(7),
                Constraint::Length(1),
            ])
            .split(area);

        let items = self.flat_items();
        let list_items: Vec<ListItem<'_>> = items
            .iter()
            .map(|it| match *it {
                CursorItem::File(fi) => {
                    let f = &self.files[fi];
                    let sel = if f.hunks.is_empty() {
                        f.whole_file_selected
                    } else {
                        f.hunks.iter().all(|h| h.selected)
                    };
                    let partial = !sel && f.hunks.iter().any(|h| h.selected);
                    let mark = if sel {
                        "[x]"
                    } else if partial {
                        "[-]"
                    } else {
                        "[ ]"
                    };
                    let fold = if f.expanded { "▾" } else { "▸" };
                    ListItem::new(Line::from(vec![
                        Span::styled(
                            format!("{mark} {fold} {} ", f.path),
                            Style::default().add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!("({})", f.op),
                            Style::default().fg(Color::Cyan),
                        ),
                    ]))
                }
                CursorItem::Hunk(fi, hi) => {
                    let h = &self.files[fi].hunks[hi];
                    let mark = if h.selected { "[x]" } else { "[ ]" };
                    ListItem::new(Line::from(vec![
                        Span::raw("    "),
                        Span::styled(
                            format!("{mark} Hunk #{} {}", hi + 1, h.header),
                            Style::default().fg(if h.selected {
                                Color::Green
                            } else {
                                Color::Yellow
                            }),
                        ),
                    ]))
                }
            })
            .collect();

        let list = List::new(list_items)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(format!(" Split Change {} ", self.change_prefix)),
            )
            .highlight_style(Style::default().bg(Color::DarkGray))
            .highlight_symbol("▶ ");

        let mut list_state = ListState::default();
        if !items.is_empty() {
            list_state.select(Some(self.cursor.min(items.len() - 1)));
        }
        frame.render_stateful_widget(list, chunks[0], &mut list_state);

        // Preview hunk or error banner.
        let preview_lines: Vec<Line<'_>> = if let Some(err) = &self.error_banner {
            vec![Line::from(Span::styled(
                err.clone(),
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ))]
        } else if let Some(&item) = items.get(self.cursor) {
            match item {
                CursorItem::Hunk(fi, hi) => self.files[fi].hunks[hi]
                    .lines
                    .iter()
                    .take(5)
                    .map(|l| {
                        let color = match l.tag {
                            '+' => Color::Green,
                            '-' => Color::Red,
                            _ => Color::Gray,
                        };
                        Line::from(Span::styled(
                            format!("{}{}", l.tag, l.text.trim_end_matches('\n')),
                            Style::default().fg(color),
                        ))
                    })
                    .collect(),
                CursorItem::File(fi) => vec![Line::from(format!(
                    "{}: {} hunk(s)",
                    self.files[fi].path,
                    self.files[fi].hunks.len()
                ))],
            }
        } else {
            vec![Line::from("No changed files")]
        };
        let preview = Paragraph::new(preview_lines)
            .block(Block::default().borders(Borders::ALL).title(" Hunk Preview "))
            .wrap(Wrap { trim: false });
        frame.render_widget(preview, chunks[1]);

        let help = Paragraph::new(
            "j/k: move | Space: toggle | a: toggle file | Tab: fold | c: confirm split | q: cancel",
        )
        .style(Style::default().fg(Color::Gray));
        frame.render_widget(help, chunks[2]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyModifiers;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    #[test]
    fn split_tui_selects_individual_hunk_and_reconstructs_first_change() {
        let old = "a1\na2\na3\na4\na5\na6\na7\na8\na9\na10\n";
        let new = "A1\na2\na3\na4\na5\na6\na7\na8\na9\nA10\n";
        let files = vec![SplitFileItem::from_texts("src/lib.rs", "mod", old, new)];
        assert_eq!(files[0].hunks.len(), 2);

        let mut state = SplitState::new("kmqw", files);
        // Cursor 0 is File(0), Cursor 1 is Hunk(0, 0).
        state.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
        state.handle_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));

        let backend = TestBackend::new(90, 20);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal
            .draw(|f| state.render(f, f.area()))
            .unwrap();
        let buf = format!("{:?}", terminal.backend().buffer());
        assert!(buf.contains("Split Change kmqw"));
        assert!(buf.contains("Hunk #1"));

        let act = state.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE));
        let SplitAction::Confirm(sel) = act else {
            panic!("expected Confirm, got {act:?}");
        };
        assert_eq!(sel.first_files.len(), 1);
        assert_eq!(
            sel.first_files[0].1,
            "A1\na2\na3\na4\na5\na6\na7\na8\na9\na10\n"
        );
        assert_eq!(sel.remaining_paths, vec!["src/lib.rs"]);
    }
}
