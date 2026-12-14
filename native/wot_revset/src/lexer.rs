//! Lexer for `wot_revset` expressions (§4.4, §22.2 item 4).

use std::str::FromStr;

use thiserror::Error;
use wot_model::ChangeId;
use wot_proto::ObjectId;

/// Byte offset span within the input revset string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

/// Token categories recognized by the revset lexer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    /// `@` (current workspace revision/change).
    At,
    /// `-` (postfix first-parent operator).
    Minus,
    /// `..` (range operator `x..y`).
    DotDot,
    /// `|` (set union).
    Pipe,
    /// `&` (set intersection).
    Amp,
    /// `~` (set negation / complement).
    Tilde,
    /// `(`
    LParen,
    /// `)`
    RParen,
    /// `,`
    Comma,
    /// `main`
    Main,
    /// `main@tip`
    MainTip,
    /// `main@<u64>`
    MainSeq(u64),
    /// `rev:<blake3>` or `rev:blake3:<64-lowercase-hex>`
    Rev(ObjectId),
    /// `change:<uuid>` or `change:<32-char-k..z>`
    Change(ChangeId),
    /// Identifier (`mine`, `by`, `kmqw`, `@brain`, export name, etc.).
    Ident(String),
    /// Quoted string literal (`"..."` or `'...'`).
    StringLit(String),
}

/// Token paired with its source `Span`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

/// Lexer errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum LexError {
    /// Unexpected character at byte offset.
    #[error("unexpected character `{ch}` at byte {offset}")]
    UnexpectedChar { ch: char, offset: usize },

    /// Unterminated string literal starting at byte offset.
    #[error("unterminated string literal starting at byte {offset}")]
    UnterminatedString { offset: usize },

    /// Invalid `main@...` selector.
    #[error("invalid `main@` selector `{selector}` at byte {offset}")]
    InvalidMainSelector { selector: String, offset: usize },

    /// Invalid `rev:...` BLAKE3 digest.
    #[error("invalid `rev:` digest `{raw}` at byte {offset}")]
    InvalidRevDigest { raw: String, offset: usize },

    /// Invalid `change:...` UUID or `k..z` ID.
    #[error("invalid `change:` identifier `{raw}` at byte {offset}")]
    InvalidChangeId { raw: String, offset: usize },
}

/// Tokenize a revset expression string into `Vec<Token>`.
pub fn tokenize(input: &str) -> Result<Vec<Token>, LexError> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        match b {
            b'@' => {
                // Support `@brain` reserved principal identifier cleanly while keeping `@`, `@-`, `@..` intact.
                if input[i..].starts_with("@brain")
                    && !bytes
                        .get(i + 6)
                        .is_some_and(|&c| is_ident_continue(c))
                {
                    tokens.push(Token {
                        kind: TokenKind::Ident("@brain".to_owned()),
                        span: Span {
                            start: i,
                            end: i + 6,
                        },
                    });
                    i += 6;
                } else {
                    tokens.push(Token {
                        kind: TokenKind::At,
                        span: Span {
                            start: i,
                            end: i + 1,
                        },
                    });
                    i += 1;
                }
            }
            b'-' => {
                tokens.push(Token {
                    kind: TokenKind::Minus,
                    span: Span {
                        start: i,
                        end: i + 1,
                    },
                });
                i += 1;
            }
            b'.' => {
                if bytes.get(i + 1) == Some(&b'.') {
                    tokens.push(Token {
                        kind: TokenKind::DotDot,
                        span: Span {
                            start: i,
                            end: i + 2,
                        },
                    });
                    i += 2;
                } else {
                    return Err(LexError::UnexpectedChar {
                        ch: '.',
                        offset: i,
                    });
                }
            }
            b'|' => {
                tokens.push(Token {
                    kind: TokenKind::Pipe,
                    span: Span {
                        start: i,
                        end: i + 1,
                    },
                });
                i += 1;
            }
            b'&' => {
                tokens.push(Token {
                    kind: TokenKind::Amp,
                    span: Span {
                        start: i,
                        end: i + 1,
                    },
                });
                i += 1;
            }
            b'~' => {
                tokens.push(Token {
                    kind: TokenKind::Tilde,
                    span: Span {
                        start: i,
                        end: i + 1,
                    },
                });
                i += 1;
            }
            b'(' => {
                tokens.push(Token {
                    kind: TokenKind::LParen,
                    span: Span {
                        start: i,
                        end: i + 1,
                    },
                });
                i += 1;
            }
            b')' => {
                tokens.push(Token {
                    kind: TokenKind::RParen,
                    span: Span {
                        start: i,
                        end: i + 1,
                    },
                });
                i += 1;
            }
            b',' => {
                tokens.push(Token {
                    kind: TokenKind::Comma,
                    span: Span {
                        start: i,
                        end: i + 1,
                    },
                });
                i += 1;
            }
            b'"' | b'\'' => {
                let quote = b;
                let start = i;
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < len {
                    let ch = input[i..].chars().next().expect("i < len");
                    i += ch.len_utf8();
                    if ch as u32 == u32::from(quote) {
                        closed = true;
                        break;
                    }
                    if ch == '\\' {
                        let Some(esc) = input[i..].chars().next() else {
                            return Err(LexError::UnterminatedString { offset: start });
                        };
                        i += esc.len_utf8();
                        match esc {
                            'n' => s.push('\n'),
                            'r' => s.push('\r'),
                            't' => s.push('\t'),
                            '\\' => s.push('\\'),
                            '"' => s.push('"'),
                            '\'' => s.push('\''),
                            other => s.push(other),
                        }
                    } else {
                        s.push(ch);
                    }
                }
                if !closed {
                    return Err(LexError::UnterminatedString { offset: start });
                }
                tokens.push(Token {
                    kind: TokenKind::StringLit(s),
                    span: Span { start, end: i },
                });
            }
            _ if is_ident_start(b) => {
                let start = i;
                while i < len {
                    let cur_word = &input[start..i];
                    if (cur_word == "rev" || cur_word == "change") && bytes[i] == b':' {
                        break;
                    }
                    let ch = bytes[i];
                    let cont = is_ident_continue(ch)
                        || (ch == b':' && bytes.get(i + 1) != Some(&b':'))
                        || (ch == b'.' && bytes.get(i + 1).is_some_and(u8::is_ascii_alphanumeric))
                        || (ch == b'-' && bytes.get(i + 1).is_some_and(u8::is_ascii_alphanumeric));
                    if !cont {
                        break;
                    }
                    i += 1;
                }
                let word = &input[start..i];

                if word == "rev" && bytes.get(i) == Some(&b':') {
                    i += 1; // skip ':'
                    let val_start = i;
                    if input[i..].starts_with("blake3:") {
                        i += 7;
                    }
                    let hex_start = i;
                    while i < len && bytes[i].is_ascii_alphanumeric() {
                        i += 1;
                    }
                    let hex_slice = &input[hex_start..i];
                    let raw = &input[val_start..i];
                    let oid = ObjectId::from_hex(hex_slice).map_err(|_| {
                        LexError::InvalidRevDigest {
                            raw: raw.to_owned(),
                            offset: start,
                        }
                    })?;
                    tokens.push(Token {
                        kind: TokenKind::Rev(oid),
                        span: Span { start, end: i },
                    });
                } else if word == "change" && bytes.get(i) == Some(&b':') {
                    i += 1; // skip ':'
                    let val_start = i;
                    // Canonical hyphenated UUID is 36 bytes (`8-4-4-4-12`). Match it without
                    // consuming any trailing `-` first-parent operator after byte 36!
                    let cid = if i + 36 <= len
                        && is_hyphenated_uuid_36(&bytes[i..i + 36])
                        && !bytes
                            .get(i + 36)
                            .is_some_and(u8::is_ascii_alphanumeric)
                    {
                        let raw = &input[i..i + 36];
                        i += 36;
                        ChangeId::from_str(raw).map_err(|_| LexError::InvalidChangeId {
                            raw: raw.to_owned(),
                            offset: start,
                        })?
                    } else {
                        while i < len && bytes[i].is_ascii_alphanumeric() {
                            i += 1;
                        }
                        let raw = &input[val_start..i];
                        ChangeId::from_str(raw).map_err(|_| LexError::InvalidChangeId {
                            raw: raw.to_owned(),
                            offset: start,
                        })?
                    };
                    tokens.push(Token {
                        kind: TokenKind::Change(cid),
                        span: Span { start, end: i },
                    });
                } else if word == "main" {
                    if bytes.get(i) == Some(&b'@') {
                        i += 1; // skip '@'
                        let sel_start = i;
                        while i < len && is_ident_continue(bytes[i]) {
                            i += 1;
                        }
                        let sel = &input[sel_start..i];
                        if sel == "tip" {
                            tokens.push(Token {
                                kind: TokenKind::MainTip,
                                span: Span { start, end: i },
                            });
                        } else if !sel.is_empty() && sel.bytes().all(|c| c.is_ascii_digit()) {
                            let seq = sel.parse::<u64>().map_err(|_| {
                                LexError::InvalidMainSelector {
                                    selector: sel.to_owned(),
                                    offset: start,
                                }
                            })?;
                            tokens.push(Token {
                                kind: TokenKind::MainSeq(seq),
                                span: Span { start, end: i },
                            });
                        } else {
                            return Err(LexError::InvalidMainSelector {
                                selector: sel.to_owned(),
                                offset: start,
                            });
                        }
                    } else {
                        tokens.push(Token {
                            kind: TokenKind::Main,
                            span: Span { start, end: i },
                        });
                    }
                } else {
                    tokens.push(Token {
                        kind: TokenKind::Ident(word.to_owned()),
                        span: Span { start, end: i },
                    });
                }
            }
            _ => {
                let ch = input[i..].chars().next().unwrap_or('?');
                return Err(LexError::UnexpectedChar { ch, offset: i });
            }
        }
    }

    Ok(tokens)
}

#[inline]
fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

#[inline]
fn is_ident_continue(b: u8) -> bool {
    // Deliberately excludes `-` and `.` so postfix `expr-` and infix `x..y` never collide with
    // identifiers (`kmqw-`, `main..@`, `kmqw..pqrs`).
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'/')
}

fn is_hyphenated_uuid_36(b: &[u8]) -> bool {
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}
