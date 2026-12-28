//! `log_graph` screen: DAG + `main@N` stack graph with `@` / `k..z` IDs, conflict/radar
//! badges, and keyboard navigation (§8.3, §24.2).

use crossterm::event::{KeyCode, KeyEvent};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};
use serde::{Deserialize, Serialize};
use wot_model::ChangeId;
use wot_proto::ObjectId;

/// One node in the DAG / stack graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphNode {
    pub rev_id: ObjectId,
    pub change_id: ChangeId,
    pub k_to_z_prefix: String,
    pub description: String,
    pub by: String,
    pub is_working_copy: bool,
    pub main_seq: Option<u64>,
    pub depth: usize,
    pub has_conflict: bool,
    #[serde(default)]
    pub is_dropped: bool,
    pub unsynced: bool,
    pub radar_warnings: Vec<String>,
    pub changed_paths: Vec<String>,
}

/// High-level action emitted by [`LogGraphState::handle_key`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphAction {
    None,
    Switch(ChangeId),
    Diff(ChangeId),
    Inspect(ChangeId),
    Quit,
}

/// Stateful model + renderer for `wot graph` / bare `wot` interactive TUI.
#[derive(Debug, Clone)]
pub struct LogGraphState {
    pub repo: String,
    pub nodes: Vec<GraphNode>,
    pub selected: usize,
    pub filter: String,
    pub filtering: bool,
    pub show_details: bool,
    pub last_action: GraphAction,
}

impl LogGraphState {
    /// Construct a new `LogGraphState` from ordered graph nodes (newest/top first).
    #[must_use]
    pub fn new(repo: impl Into<String>, nodes: Vec<GraphNode>) -> Self {
        let initial_sel = nodes
            .iter()
            .position(|n| n.is_working_copy)
            .unwrap_or(0);
        Self {
            repo: repo.into(),
            nodes,
            selected: initial_sel,
            filter: String::new(),
            filtering: false,
            show_details: true,
            last_action: GraphAction::None,
        }
    }

    /// Nodes matching the active filter (or all nodes if empty).
    #[must_use]
    pub fn visible_indices(&self) -> Vec<usize> {
        if self.filter.is_empty() {
            return (0..self.nodes.len()).collect();
        }
        let q = self.filter.to_ascii_lowercase();
        self.nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| {
                n.k_to_z_prefix.to_ascii_lowercase().contains(&q)
                    || n.description.to_ascii_lowercase().contains(&q)
                    || n.by.to_ascii_lowercase().contains(&q)
                    || n.main_seq
                        .is_some_and(|s| format!("main@{s}").contains(&q))
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// Currently selected node, if any.
    #[must_use]
    pub fn selected_node(&self) -> Option<&GraphNode> {
        let vis = self.visible_indices();
        vis.get(self.selected).and_then(|&idx| self.nodes.get(idx))
    }

    /// Handle one keyboard event and return the resulting [`GraphAction`].
    pub fn handle_key(&mut self, key: KeyEvent) -> GraphAction {
        let vis_len = self.visible_indices().len();
        if self.filtering {
            match key.code {
                KeyCode::Esc | KeyCode::Enter => {
                    self.filtering = false;
                }
                KeyCode::Backspace => {
                    self.filter.pop();
                    self.selected = 0;
                }
                KeyCode::Char(c) => {
                    self.filter.push(c);
                    self.selected = 0;
                }
                _ => {}
            }
            self.last_action = GraphAction::None;
            return GraphAction::None;
        }

        let action = match key.code {
            KeyCode::Char('j') | KeyCode::Down => {
                if vis_len > 0 && self.selected + 1 < vis_len {
                    self.selected += 1;
                }
                GraphAction::None
            }
            KeyCode::Char('k') | KeyCode::Up => {
                if self.selected > 0 {
                    self.selected -= 1;
                }
                GraphAction::None
            }
            KeyCode::Char('g') | KeyCode::Home => {
                self.selected = 0;
                GraphAction::None
            }
            KeyCode::Char('G') | KeyCode::End => {
                if vis_len > 0 {
                    self.selected = vis_len - 1;
                }
                GraphAction::None
            }
            KeyCode::Char('/') | KeyCode::Char('f') => {
                self.filtering = true;
                GraphAction::None
            }
            KeyCode::Tab => {
                self.show_details = !self.show_details;
                GraphAction::None
            }
            KeyCode::Enter => self
                .selected_node()
                .map_or(GraphAction::None, |n| GraphAction::Switch(n.change_id)),
            KeyCode::Char('d') => self
                .selected_node()
                .map_or(GraphAction::None, |n| GraphAction::Diff(n.change_id)),
            KeyCode::Char('i') => self
                .selected_node()
                .map_or(GraphAction::None, |n| GraphAction::Inspect(n.change_id)),
            KeyCode::Char('q') | KeyCode::Esc => GraphAction::Quit,
            _ => GraphAction::None,
        };
        self.last_action = action.clone();
        action
    }

    /// Render the DAG + details pane into `frame` at `area`.
    pub fn render(&self, frame: &mut Frame<'_>, area: Rect) {
        let chunks = if self.show_details {
            Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Min(6),
                    Constraint::Length(6),
                    Constraint::Length(1),
                ])
                .split(area)
        } else {
            Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(6), Constraint::Length(1)])
                .split(area)
        };

        let vis = self.visible_indices();
        let items: Vec<ListItem<'_>> = vis
            .iter()
            .filter_map(|&idx| self.nodes.get(idx))
            .map(|n| {
                let indent = "  ".repeat(n.depth.min(6));
                let glyph = if n.is_working_copy {
                    "@"
                } else if n.is_dropped {
                    "×"
                } else if n.has_conflict {
                    "!"
                } else if n.main_seq.is_some() {
                    "◆"
                } else {
                    "○"
                };
                let mut spans = vec![
                    Span::raw(indent),
                    Span::styled(
                        format!("{glyph} "),
                        Style::default().fg(if n.is_working_copy {
                            Color::Green
                        } else if n.has_conflict {
                            Color::Red
                        } else if n.main_seq.is_some() {
                            Color::Cyan
                        } else {
                            Color::Yellow
                        }),
                    ),
                    Span::styled(
                        n.k_to_z_prefix.clone(),
                        Style::default()
                            .fg(Color::Magenta)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(" "),
                ];
                if let Some(seq) = n.main_seq {
                    spans.push(Span::styled(
                        format!("[main@{seq}] "),
                        Style::default().fg(Color::Cyan),
                    ));
                }
                if n.unsynced {
                    spans.push(Span::styled(
                        "[local] ",
                        Style::default().fg(Color::Yellow),
                    ));
                }
                if n.has_conflict {
                    spans.push(Span::styled(
                        "[CONFLICT] ",
                        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                    ));
                }
                if !n.radar_warnings.is_empty() {
                    spans.push(Span::styled(
                        format!("[RADAR: {}] ", n.radar_warnings.join(", ")),
                        Style::default().fg(Color::LightRed),
                    ));
                }
                let title = if n.description.is_empty() {
                    "(no description)"
                } else {
                    n.description.as_str()
                };
                spans.push(Span::raw(format!("{title}  ({})", n.by)));
                ListItem::new(Line::from(spans))
            })
            .collect();

        let title = if self.filtering || !self.filter.is_empty() {
            format!(" Wot Graph ({}) — filter: {} ", self.repo, self.filter)
        } else {
            format!(" Wot Graph ({}) ", self.repo)
        };
        let list = List::new(items)
            .block(Block::default().borders(Borders::ALL).title(title))
            .highlight_style(
                Style::default()
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD),
            )
            .highlight_symbol("▶ ");

        let mut list_state = ListState::default();
        if !vis.is_empty() {
            list_state.select(Some(self.selected.min(vis.len() - 1)));
        }
        frame.render_stateful_widget(list, chunks[0], &mut list_state);

        if self.show_details {
            let detail_text = match self.selected_node() {
                Some(n) => {
                    let paths = if n.changed_paths.is_empty() {
                        "none".to_owned()
                    } else {
                        n.changed_paths.join(", ")
                    };
                    vec![
                        Line::from(format!(
                            "Change: {} ({})  Rev: {}  By: {}",
                            n.k_to_z_prefix, n.change_id, n.rev_id, n.by
                        )),
                        Line::from(format!("Files: {paths}")),
                        Line::from(if n.radar_warnings.is_empty() {
                            "Radar: clear".to_owned()
                        } else {
                            format!("Radar overlap: {}", n.radar_warnings.join("; "))
                        }),
                    ]
                }
                None => vec![Line::from("No changes match filter.")],
            };
            let details = Paragraph::new(detail_text)
                .block(Block::default().borders(Borders::ALL).title(" Details "))
                .wrap(Wrap { trim: true });
            frame.render_widget(details, chunks[1]);
        }

        let footer_idx = chunks.len() - 1;
        let help = Paragraph::new(
            "j/k: move | Enter: switch | d: diff | i: inspect | /: filter | Tab: details | q: quit",
        )
        .style(Style::default().fg(Color::Gray));
        frame.render_widget(help, chunks[footer_idx]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyModifiers;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn sample_nodes() -> (ChangeId, ChangeId, Vec<GraphNode>) {
        let c1 = ChangeId::new_v7();
        let c2 = ChangeId::new_v7();
        let nodes = vec![
            GraphNode {
                rev_id: ObjectId::hash_bytes(b"r2"),
                change_id: c2,
                k_to_z_prefix: "kmqw".into(),
                description: "add workstation daemon".into(),
                by: "user:alice".into(),
                is_working_copy: true,
                main_seq: None,
                depth: 1,
                has_conflict: true,
                is_dropped: false,
                unsynced: true,
                radar_warnings: vec!["agent s12: src/lib.rs".into()],
                changed_paths: vec!["src/lib.rs".into()],
            },
            GraphNode {
                rev_id: ObjectId::hash_bytes(b"r1"),
                change_id: c1,
                k_to_z_prefix: "kmnn".into(),
                description: "landed base".into(),
                by: "user:alice".into(),
                is_working_copy: false,
                main_seq: Some(4812),
                depth: 0,
                has_conflict: false,
                is_dropped: false,
                unsynced: false,
                radar_warnings: vec![],
                changed_paths: vec!["README.md".into()],
            },
        ];
        (c1, c2, nodes)
    }

    #[test]
    fn log_graph_renders_and_navigates_with_test_backend() {
        let (c1, _c2, nodes) = sample_nodes();
        let mut state = LogGraphState::new("wot", nodes);

        let backend = TestBackend::new(100, 20);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal
            .draw(|f| state.render(f, f.area()))
            .unwrap();
        let buf_str = format!("{:?}", terminal.backend().buffer());
        assert!(buf_str.contains("kmqw"));
        assert!(buf_str.contains("main@4812"));
        assert!(buf_str.contains("CONFLICT"));
        assert!(buf_str.contains("RADAR"));

        // Move down to c1 and press Enter -> Switch(c1).
        state.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
        let act = state.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(act, GraphAction::Switch(c1));
    }

    #[test]
    fn log_graph_renders_bang_for_conflict_and_cross_for_dropped() {
        let c_conf = ChangeId::new_v7();
        let c_drop = ChangeId::new_v7();
        let state = LogGraphState::new(
            "wot",
            vec![
                GraphNode {
                    rev_id: ObjectId::hash_bytes(b"rc"),
                    change_id: c_conf,
                    k_to_z_prefix: "kmcc".into(),
                    description: "conflicted non-wc".into(),
                    by: "user:alice".into(),
                    is_working_copy: false,
                    main_seq: None,
                    depth: 0,
                    has_conflict: true,
                    is_dropped: false,
                    unsynced: false,
                    radar_warnings: vec![],
                    changed_paths: vec![],
                },
                GraphNode {
                    rev_id: ObjectId::hash_bytes(b"rd"),
                    change_id: c_drop,
                    k_to_z_prefix: "kmdd".into(),
                    description: "dropped change".into(),
                    by: "user:alice".into(),
                    is_working_copy: false,
                    main_seq: None,
                    depth: 0,
                    has_conflict: false,
                    is_dropped: true,
                    unsynced: false,
                    radar_warnings: vec![],
                    changed_paths: vec![],
                },
            ],
        );
        let backend = TestBackend::new(100, 12);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| state.render(f, f.area())).unwrap();
        let buf = terminal.backend().buffer();
        let row0: String = (0..100).map(|x| buf[(x, 1)].symbol()).collect();
        let row1: String = (0..100).map(|x| buf[(x, 2)].symbol()).collect();
        assert!(row0.contains("! kmcc"), "expected '!' glyph on conflict row, got: {row0}");
        assert!(row1.contains("× kmdd"), "expected '×' glyph on dropped row, got: {row1}");
    }
}
