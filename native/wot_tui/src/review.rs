//! `review` screen: unified diff viewer with inline `review_comments` thread creation/reply
//! and one-key approval (enforcing user-session check, §8.3, §9.1, §9.2, §24.2).

use crossterm::event::{KeyCode, KeyEvent};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use serde::{Deserialize, Serialize};
use wot_model::ChangeId;
use wot_proto::{ObjectId, WireVerdict};

/// One comment inside a [`ReviewThread`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewCommentItem {
    pub seq: u32,
    pub by: String,
    pub body: String,
}

/// An inline or change-level review thread.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewThread {
    pub thread_id: String,
    pub path: Option<String>,
    pub line: Option<u32>,
    pub status: String,
    pub comments: Vec<ReviewCommentItem>,
}

/// One unified diff line in [`ReviewFileDiff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewDiffLine {
    pub old_line: Option<u32>,
    pub new_line: Option<u32>,
    pub tag: char,
    pub text: String,
}

/// One file diff shown in [`ReviewState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewFileDiff {
    pub path: String,
    pub op: String,
    pub lines: Vec<ReviewDiffLine>,
}

/// Action emitted by [`ReviewState::handle_key`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReviewAction {
    None,
    CreateComment {
        path: String,
        line: u32,
        body: String,
    },
    ReplyComment {
        thread_id: String,
        body: String,
    },
    Approve(WireVerdict),
    Quit,
}

/// Stateful unified diff + inline comment + one-key approval TUI (`wot review`).
#[derive(Debug, Clone)]
pub struct ReviewState {
    pub change_id: ChangeId,
    pub k_to_z_prefix: String,
    pub rev_id: ObjectId,
    pub description: String,
    pub by: String,
    /// Only a user's own session (`PrincipalKind::User` with empty `via`) may approve (§9.1).
    pub is_user_session: bool,
    pub files: Vec<ReviewFileDiff>,
    pub threads: Vec<ReviewThread>,
    pub file_idx: usize,
    pub line_idx: usize,
    pub composing: bool,
    pub reply_thread_id: Option<String>,
    pub input_buffer: String,
    pub approval_verdict: Option<WireVerdict>,
    pub error_banner: Option<String>,
    pub actions: Vec<ReviewAction>,
}

impl ReviewState {
    /// Construct a new [`ReviewState`].
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        change_id: ChangeId,
        k_to_z_prefix: impl Into<String>,
        rev_id: ObjectId,
        description: impl Into<String>,
        by: impl Into<String>,
        is_user_session: bool,
        files: Vec<ReviewFileDiff>,
        threads: Vec<ReviewThread>,
    ) -> Self {
        Self {
            change_id,
            k_to_z_prefix: k_to_z_prefix.into(),
            rev_id,
            description: description.into(),
            by: by.into(),
            is_user_session,
            files,
            threads,
            file_idx: 0,
            line_idx: 0,
            composing: false,
            reply_thread_id: None,
            input_buffer: String::new(),
            approval_verdict: None,
            error_banner: None,
            actions: Vec::new(),
        }
    }

    fn current_file(&self) -> Option<&ReviewFileDiff> {
        self.files.get(self.file_idx)
    }

    fn current_line_number(&self) -> u32 {
        self.current_file()
            .and_then(|f| f.lines.get(self.line_idx))
            .and_then(|l| l.new_line.or(l.old_line))
            .unwrap_or(1)
    }

    fn thread_at_cursor(&self) -> Option<&ReviewThread> {
        let f = self.current_file()?;
        let ln = self.current_line_number();
        self.threads
            .iter()
            .find(|t| t.path.as_deref() == Some(f.path.as_str()) && t.line == Some(ln))
    }

    /// Handle one keyboard event and return the emitted [`ReviewAction`].
    pub fn handle_key(&mut self, key: KeyEvent) -> ReviewAction {
        if self.composing {
            match key.code {
                KeyCode::Esc => {
                    self.composing = false;
                    self.reply_thread_id = None;
                    self.input_buffer.clear();
                    return ReviewAction::None;
                }
                KeyCode::Backspace => {
                    self.input_buffer.pop();
                    return ReviewAction::None;
                }
                KeyCode::Enter => {
                    let body = self.input_buffer.trim().to_owned();
                    self.composing = false;
                    let reply_id = self.reply_thread_id.take();
                    self.input_buffer.clear();
                    if body.is_empty() {
                        return ReviewAction::None;
                    }
                    let act = if let Some(tid) = reply_id {
                        if let Some(th) = self.threads.iter_mut().find(|t| t.thread_id == tid) {
                            let next_seq = th.comments.len() as u32;
                            th.comments.push(ReviewCommentItem {
                                seq: next_seq,
                                by: "you".to_owned(),
                                body: body.clone(),
                            });
                        }
                        ReviewAction::ReplyComment {
                            thread_id: tid,
                            body,
                        }
                    } else if let Some(f) = self.current_file() {
                        let path = f.path.clone();
                        let line = self.current_line_number();
                        let thread_id = format!("pending-{}", self.threads.len() + 1);
                        self.threads.push(ReviewThread {
                            thread_id,
                            path: Some(path.clone()),
                            line: Some(line),
                            status: "open".to_owned(),
                            comments: vec![ReviewCommentItem {
                                seq: 0,
                                by: "you".to_owned(),
                                body: body.clone(),
                            }],
                        });
                        ReviewAction::CreateComment { path, line, body }
                    } else {
                        ReviewAction::None
                    };
                    if act != ReviewAction::None {
                        self.actions.push(act.clone());
                    }
                    return act;
                }
                KeyCode::Char(c) => {
                    self.input_buffer.push(c);
                    return ReviewAction::None;
                }
                _ => return ReviewAction::None,
            }
        }

        let act = match key.code {
            KeyCode::Char('j') | KeyCode::Down => {
                if let Some(f) = self.current_file()
                    && self.line_idx + 1 < f.lines.len()
                {
                    self.line_idx += 1;
                }
                ReviewAction::None
            }
            KeyCode::Char('k') | KeyCode::Up => {
                if self.line_idx > 0 {
                    self.line_idx -= 1;
                }
                ReviewAction::None
            }
            KeyCode::Char('n') => {
                if self.file_idx + 1 < self.files.len() {
                    self.file_idx += 1;
                    self.line_idx = 0;
                }
                ReviewAction::None
            }
            KeyCode::Char('p') => {
                if self.file_idx > 0 {
                    self.file_idx -= 1;
                    self.line_idx = 0;
                }
                ReviewAction::None
            }
            KeyCode::Char('c') => {
                self.error_banner = None;
                if self.current_file().is_some() {
                    self.composing = true;
                    self.reply_thread_id = None;
                    self.input_buffer.clear();
                }
                ReviewAction::None
            }
            KeyCode::Char('r') => {
                self.error_banner = None;
                if let Some(tid) = self.thread_at_cursor().map(|t| t.thread_id.clone()) {
                    self.composing = true;
                    self.reply_thread_id = Some(tid);
                    self.input_buffer.clear();
                }
                ReviewAction::None
            }
            KeyCode::Char('a') => self.try_verdict(WireVerdict::Approve),
            KeyCode::Char('x') => self.try_verdict(WireVerdict::RequestChanges),
            KeyCode::Char('R') => self.try_verdict(WireVerdict::Reject),
            KeyCode::Char('q') | KeyCode::Esc => ReviewAction::Quit,
            _ => ReviewAction::None,
        };
        if act != ReviewAction::None {
            self.actions.push(act.clone());
        }
        act
    }

    fn try_verdict(&mut self, verdict: WireVerdict) -> ReviewAction {
        if !self.is_user_session {
            self.error_banner = Some(
                "user_session_required: review verdicts must come from the user's own session (not an agent session or token)."
                    .to_owned(),
            );
            return ReviewAction::None;
        }
        self.error_banner = None;
        self.approval_verdict = Some(verdict);
        ReviewAction::Approve(verdict)
    }

    /// Render the review screen into `frame`.
    pub fn render(&self, frame: &mut Frame<'_>, area: Rect) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(8),
                Constraint::Length(6),
                Constraint::Length(1),
            ])
            .split(area);

        let verdict_str = match self.approval_verdict {
            Some(WireVerdict::Approve) => " [APPROVED]",
            Some(WireVerdict::RequestChanges) => " [CHANGES REQUESTED]",
            Some(WireVerdict::Reject) => " [REJECTED]",
            None => "",
        };
        let header = Paragraph::new(format!(
            "Change {} — {}  (by {}){}",
            self.k_to_z_prefix, self.description, self.by, verdict_str
        ))
        .block(Block::default().borders(Borders::ALL).title(" Wot Review "));
        frame.render_widget(header, chunks[0]);

        let mut diff_lines = Vec::new();
        if let Some(f) = self.current_file() {
            for (idx, l) in f.lines.iter().enumerate() {
                let marker = if idx == self.line_idx { "▶" } else { " " };
                let ln = l
                    .new_line
                    .or(l.old_line)
                    .map_or_else(|| "   ".to_owned(), |n| format!("{n:>3}"));
                let color = match l.tag {
                    '+' => Color::Green,
                    '-' => Color::Red,
                    _ => Color::Reset,
                };
                let style = if idx == self.line_idx {
                    Style::default()
                        .fg(color)
                        .bg(Color::DarkGray)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(color)
                };
                diff_lines.push(Line::from(Span::styled(
                    format!("{marker} {ln} {}{}", l.tag, l.text.trim_end_matches('\n')),
                    style,
                )));
            }
        } else {
            diff_lines.push(Line::from("No diff files."));
        }
        let file_title = self.current_file().map_or_else(
            || " Diff ".to_owned(),
            |f| format!(" {} ({}) [{}/{}] ", f.path, f.op, self.file_idx + 1, self.files.len()),
        );
        let diff_widget = Paragraph::new(diff_lines)
            .block(Block::default().borders(Borders::ALL).title(file_title));
        frame.render_widget(diff_widget, chunks[1]);

        let bottom_title = if self.composing {
            if self.reply_thread_id.is_some() {
                " Reply to Thread (Enter to send, Esc to cancel) "
            } else {
                " New Inline Comment (Enter to send, Esc to cancel) "
            }
        } else {
            " Review Threads & Status "
        };
        let bottom_lines: Vec<Line<'_>> = if let Some(err) = &self.error_banner {
            vec![Line::from(Span::styled(
                err.clone(),
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ))]
        } else if self.composing {
            vec![Line::from(format!("> {}", self.input_buffer))]
        } else if let Some(th) = self.thread_at_cursor() {
            th.comments
                .iter()
                .map(|c| Line::from(format!("[{}] {}: {}", th.status, c.by, c.body)))
                .collect()
        } else {
            vec![Line::from(format!(
                "{} open thread(s) on this change. Press 'c' to comment on line {}.",
                self.threads.len(),
                self.current_line_number()
            ))]
        };
        let bottom = Paragraph::new(bottom_lines)
            .block(Block::default().borders(Borders::ALL).title(bottom_title))
            .wrap(Wrap { trim: true });
        frame.render_widget(bottom, chunks[2]);

        let help = Paragraph::new(
            "j/k: line | n/p: file | c: comment | r: reply | a: approve | x: request changes | R: reject | q: quit",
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

    fn sample_review(is_user_session: bool) -> ReviewState {
        ReviewState::new(
            ChangeId::new_v7(),
            "kmqw",
            ObjectId::hash_bytes(b"rev"),
            "fix auth check",
            "user:alice",
            is_user_session,
            vec![ReviewFileDiff {
                path: "src/auth.rs".into(),
                op: "mod".into(),
                lines: vec![
                    ReviewDiffLine {
                        old_line: Some(1),
                        new_line: Some(1),
                        tag: ' ',
                        text: "fn verify() {".into(),
                    },
                    ReviewDiffLine {
                        old_line: None,
                        new_line: Some(2),
                        tag: '+',
                        text: "    check_sig();".into(),
                    },
                ],
            }],
            vec![],
        )
    }

    #[test]
    fn review_enforces_user_session_for_approval_and_supports_inline_comments() {
        // Agent session cannot approve or request changes!
        let mut agent_rev = sample_review(false);
        let act = agent_rev.handle_key(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE));
        assert_eq!(act, ReviewAction::None);
        let x_act = agent_rev.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE));
        assert_eq!(x_act, ReviewAction::None);
        let r_act = agent_rev.handle_key(KeyEvent::new(KeyCode::Char('R'), KeyModifiers::SHIFT));
        assert_eq!(r_act, ReviewAction::None);
        assert!(agent_rev.approval_verdict.is_none());
        assert!(agent_rev
            .error_banner
            .as_deref()
            .unwrap()
            .contains("user_session_required"));

        // User session can comment, reply, and one-key approve.
        let mut user_rev = sample_review(true);
        user_rev.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
        user_rev.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE));
        for ch in "lgtm?".chars() {
            user_rev.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        let c_act = user_rev.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(
            c_act,
            ReviewAction::CreateComment {
                path: "src/auth.rs".into(),
                line: 2,
                body: "lgtm?".into(),
            }
        );

        let a_act = user_rev.handle_key(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE));
        assert_eq!(a_act, ReviewAction::Approve(WireVerdict::Approve));
        assert_eq!(user_rev.approval_verdict, Some(WireVerdict::Approve));

        let backend = TestBackend::new(100, 20);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| user_rev.render(f, f.area())).unwrap();
        let buf = format!("{:?}", terminal.backend().buffer());
        assert!(buf.contains("APPROVED"));
        assert!(buf.contains("lgtm?"));
        assert!(buf.contains("R: reject"));

        let rej_act = user_rev.handle_key(KeyEvent::new(KeyCode::Char('R'), KeyModifiers::SHIFT));
        assert_eq!(rej_act, ReviewAction::Approve(WireVerdict::Reject));
        assert_eq!(user_rev.approval_verdict, Some(WireVerdict::Reject));
        terminal.draw(|f| user_rev.render(f, f.area())).unwrap();
        let buf_rej = format!("{:?}", terminal.backend().buffer());
        assert!(buf_rej.contains("REJECTED"));
    }
}
