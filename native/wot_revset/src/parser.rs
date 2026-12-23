//! Recursive-descent parser for `wot_revset` expressions (§4.4, §22.2 item 4).
//!
//! Operator precedence from lowest to highest binding power:
//! 1. Union: `x | y` (left-associative)
//! 2. Intersection: `x & y` (left-associative)
//! 3. Negation: `~x` (prefix unary, right-associative)
//! 4. Range: `x..y` (`ancestors(y) \ ancestors(x)`, non-associative)
//! 5. First-parent: `x-` (postfix unary, chainable: `@-`, `@--`, `(x | y)-`)
//! 6. Primary: `@`, `main`, `main@N`, `main@tip`, `rev:<blake3>`, `change:<uuid>`,
//!    `<k..z>` prefix / export name, functions (`mine()`, `by(<user>)`, `delegated()`,
//!    `conflicts()`, `stack(<x>)`, `ancestors(<x>)`, `descendants(<x>)`), and `(x)`.

use thiserror::Error;
use wot_model::ChangeId;
use wot_proto::ObjectId;

use crate::lexer::{LexError, Token, TokenKind, tokenize};

/// Hard cap on raw revset query text size (`2 KiB`, §3.1).
pub const MAX_REVSET_QUERY_BYTES: usize = 2048;

/// Hard cap on parsed revset AST nesting depth (`16`, §3.1).
pub const MAX_REVSET_AST_DEPTH: usize = 16;

const MAX_PARSER_RECURSION: usize = 64;

/// Parsed revset abstract syntax tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevsetExpr {
    /// `@`: current workspace change / revision.
    At,
    /// `main` or `main@tip`: latest landed revision on `main`.
    MainTip,
    /// `main@N`: permanent landed revision `N` on `main`.
    MainSeq(u64),
    /// `rev:<blake3>`: exact immutable revision `ObjectId`.
    Rev(ObjectId),
    /// `change:<uuid>`: latest revision of a `ChangeId`.
    Change(ChangeId),
    /// `<k..z>` short change prefix (or export name fallback).
    Symbol(String),
    /// Postfix first-parent operator `x-` (chainable: `@--` = `FirstParent(FirstParent(At))`).
    FirstParent(Box<RevsetExpr>),
    /// `mine()`: revisions authored by the caller or agents delegated by the caller.
    Mine,
    /// `by(<user>)`: revisions whose `Revision.by` chain (`user_id` or `via`) matches `<user>`.
    By(String),
    /// `delegated()`: revisions authored through an agent session (`by.has_agent_session()`).
    Delegated,
    /// `conflicts()`: revisions whose root tree contains at least one `Conflict` entry.
    Conflicts,
    /// `stack(<x>)`: unlanded stack containing `<x>`:
    /// `let s = x \ ancestors(main); (ancestors(s) | descendants(s)) \ ancestors(main)`.
    Stack(Box<RevsetExpr>),
    /// `ancestors(<x>)`: reflexive-transitive parent closure of `<x>`.
    Ancestors(Box<RevsetExpr>),
    /// `descendants(<x>)`: reflexive-transitive child closure of `<x>` within the active graph.
    Descendants(Box<RevsetExpr>),
    /// `x..y`: git/jj ancestry difference `ancestors(y) \ ancestors(x)`.
    Range {
        from: Box<RevsetExpr>,
        to: Box<RevsetExpr>,
    },
    /// `~x`: set complement within the repository's active revision graph `U \ x`.
    Negate(Box<RevsetExpr>),
    /// `x & y`: set intersection.
    Intersect(Box<RevsetExpr>, Box<RevsetExpr>),
    /// `x | y`: set union.
    Union(Box<RevsetExpr>, Box<RevsetExpr>),
}

/// Syntax errors returned while parsing a revset string.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// Lexical error.
    #[error(transparent)]
    Lex(#[from] LexError),

    /// Empty revset input.
    #[error("empty revset expression")]
    EmptyExpression,

    /// Unexpected end of expression.
    #[error("unexpected end of revset expression, expected {expected}")]
    UnexpectedEof { expected: &'static str },

    /// Unexpected token encountered.
    #[error("unexpected token `{found}` at byte {offset}, expected {expected}")]
    UnexpectedToken {
        found: String,
        expected: &'static str,
        offset: usize,
    },

    /// Unknown function call name.
    #[error("unknown revset function `{name}()` at byte {offset}")]
    UnknownFunction { name: String, offset: usize },

    /// Wrong number of arguments to a built-in function.
    #[error("function `{name}()` takes {expected} argument(s) at byte {offset}")]
    FunctionArity {
        name: String,
        expected: usize,
        offset: usize,
    },

    /// Empty user argument in `by(...)`.
    #[error("`by()` requires a non-empty user identifier at byte {offset}")]
    EmptyByUser { offset: usize },

    /// Chained `a..b..c` without parentheses.
    #[error("chained range `..` at byte {offset} requires parentheses")]
    ChainedRange { offset: usize },

    /// Query text exceeded maximum byte limit (`MAX_REVSET_QUERY_BYTES`).
    #[error("revset query exceeds maximum size of {max} bytes (got {len})")]
    QueryTooLarge { len: usize, max: usize },

    /// AST nesting exceeded `MAX_REVSET_AST_DEPTH`.
    #[error("revset expression exceeds maximum AST nesting depth of {max}")]
    MaxDepthExceeded { max: usize },
}

/// Compute the maximum AST depth of a `RevsetExpr`.
#[must_use]
pub fn ast_depth(expr: &RevsetExpr) -> usize {
    match expr {
        RevsetExpr::At
        | RevsetExpr::MainTip
        | RevsetExpr::MainSeq(_)
        | RevsetExpr::Rev(_)
        | RevsetExpr::Change(_)
        | RevsetExpr::Symbol(_)
        | RevsetExpr::Mine
        | RevsetExpr::By(_)
        | RevsetExpr::Delegated
        | RevsetExpr::Conflicts => 1,
        RevsetExpr::FirstParent(e)
        | RevsetExpr::Stack(e)
        | RevsetExpr::Ancestors(e)
        | RevsetExpr::Descendants(e)
        | RevsetExpr::Negate(e) => 1 + ast_depth(e),
        RevsetExpr::Range { from, to } => 1 + ast_depth(from).max(ast_depth(to)),
        RevsetExpr::Intersect(a, b) | RevsetExpr::Union(a, b) => 1 + ast_depth(a).max(ast_depth(b)),
    }
}

/// Parse a revset string into a `RevsetExpr` AST, enforcing size (`<= 2 KiB`) and depth (`<= 16`) caps.
pub fn parse_revset(input: &str) -> Result<RevsetExpr, ParseError> {
    if input.len() > MAX_REVSET_QUERY_BYTES {
        return Err(ParseError::QueryTooLarge {
            len: input.len(),
            max: MAX_REVSET_QUERY_BYTES,
        });
    }
    let tokens = tokenize(input)?;
    if tokens.is_empty() {
        return Err(ParseError::EmptyExpression);
    }
    let mut parser = Parser {
        tokens,
        pos: 0,
        depth: 0,
    };
    let expr = parser.parse_union()?;
    if let Some(tok) = parser.peek() {
        return Err(ParseError::UnexpectedToken {
            found: describe_token(&tok.kind),
            expected: "end of expression",
            offset: tok.span.start,
        });
    }
    if ast_depth(&expr) > MAX_REVSET_AST_DEPTH {
        return Err(ParseError::MaxDepthExceeded {
            max: MAX_REVSET_AST_DEPTH,
        });
    }
    Ok(expr)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn enter_recursion<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T, ParseError>) -> Result<T, ParseError> {
        if self.depth >= MAX_PARSER_RECURSION {
            return Err(ParseError::MaxDepthExceeded {
                max: MAX_REVSET_AST_DEPTH,
            });
        }
        self.depth += 1;
        let res = f(self);
        self.depth -= 1;
        res
    }
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        if self.pos < self.tokens.len() {
            let tok = self.tokens[self.pos].clone();
            self.pos += 1;
            Some(tok)
        } else {
            None
        }
    }

    fn eat(&mut self, check: impl FnOnce(&TokenKind) -> bool) -> bool {
        if let Some(tok) = self.peek()
            && check(&tok.kind)
        {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_rparen(&mut self) -> Result<(), ParseError> {
        match self.next() {
            Some(Token {
                kind: TokenKind::RParen,
                ..
            }) => Ok(()),
            Some(tok) => Err(ParseError::UnexpectedToken {
                found: describe_token(&tok.kind),
                expected: "`)`",
                offset: tok.span.start,
            }),
            None => Err(ParseError::UnexpectedEof { expected: "`)`" }),
        }
    }

    fn parse_union(&mut self) -> Result<RevsetExpr, ParseError> {
        let mut left = self.parse_intersect()?;
        while self.eat(|k| matches!(k, TokenKind::Pipe)) {
            let right = self.parse_intersect()?;
            left = RevsetExpr::Union(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_intersect(&mut self) -> Result<RevsetExpr, ParseError> {
        let mut left = self.parse_negate()?;
        while self.eat(|k| matches!(k, TokenKind::Amp)) {
            let right = self.parse_negate()?;
            left = RevsetExpr::Intersect(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_negate(&mut self) -> Result<RevsetExpr, ParseError> {
        self.enter_recursion(|p| {
            if p.eat(|k| matches!(k, TokenKind::Tilde)) {
                let inner = p.parse_negate()?;
                return Ok(RevsetExpr::Negate(Box::new(inner)));
            }
            p.parse_range()
        })
    }

    fn parse_range(&mut self) -> Result<RevsetExpr, ParseError> {
        let left = self.parse_postfix()?;
        if self.eat(|k| matches!(k, TokenKind::DotDot)) {
            let right = self.parse_postfix()?;
            if let Some(tok) = self.peek()
                && matches!(tok.kind, TokenKind::DotDot)
            {
                return Err(ParseError::ChainedRange {
                    offset: tok.span.start,
                });
            }
            return Ok(RevsetExpr::Range {
                from: Box::new(left),
                to: Box::new(right),
            });
        }
        Ok(left)
    }

    fn parse_postfix(&mut self) -> Result<RevsetExpr, ParseError> {
        let mut expr = self.parse_primary()?;
        while self.eat(|k| matches!(k, TokenKind::Minus)) {
            expr = RevsetExpr::FirstParent(Box::new(expr));
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<RevsetExpr, ParseError> {
        let Some(tok) = self.next() else {
            return Err(ParseError::UnexpectedEof {
                expected: "revision, change prefix, function, or `(`",
            });
        };

        match tok.kind {
            TokenKind::At => Ok(RevsetExpr::At),
            TokenKind::Main | TokenKind::MainTip => Ok(RevsetExpr::MainTip),
            TokenKind::MainSeq(n) => Ok(RevsetExpr::MainSeq(n)),
            TokenKind::Rev(oid) => Ok(RevsetExpr::Rev(oid)),
            TokenKind::Change(cid) => Ok(RevsetExpr::Change(cid)),
            TokenKind::StringLit(s) => {
                if s.is_empty() {
                    return Err(ParseError::UnexpectedToken {
                        found: "\"\"".to_owned(),
                        expected: "non-empty change or export symbol",
                        offset: tok.span.start,
                    });
                }
                Ok(RevsetExpr::Symbol(s))
            }
            TokenKind::LParen => {
                let inner = self.enter_recursion(Self::parse_union)?;
                self.expect_rparen()?;
                Ok(inner)
            }
            TokenKind::Ident(name) => {
                if self.eat(|k| matches!(k, TokenKind::LParen)) {
                    self.parse_function_call(name, tok.span.start)
                } else {
                    Ok(RevsetExpr::Symbol(name))
                }
            }
            other => Err(ParseError::UnexpectedToken {
                found: describe_token(&other),
                expected: "revision, change prefix, function, or `(`",
                offset: tok.span.start,
            }),
        }
    }

    fn parse_function_call(
        &mut self,
        name: String,
        fn_offset: usize,
    ) -> Result<RevsetExpr, ParseError> {
        match name.as_str() {
            "mine" => {
                self.expect_zero_args(&name, fn_offset)?;
                Ok(RevsetExpr::Mine)
            }
            "delegated" => {
                self.expect_zero_args(&name, fn_offset)?;
                Ok(RevsetExpr::Delegated)
            }
            "conflicts" => {
                self.expect_zero_args(&name, fn_offset)?;
                Ok(RevsetExpr::Conflicts)
            }
            "by" => {
                let Some(arg_tok) = self.next() else {
                    return Err(ParseError::UnexpectedEof {
                        expected: "user identifier in `by(<user>)`",
                    });
                };
                if matches!(arg_tok.kind, TokenKind::RParen) {
                    return Err(ParseError::FunctionArity {
                        name,
                        expected: 1,
                        offset: fn_offset,
                    });
                }
                let user = match arg_tok.kind {
                    TokenKind::Ident(s) | TokenKind::StringLit(s) => s,
                    TokenKind::Main => "main".to_owned(),
                    other => {
                        return Err(ParseError::UnexpectedToken {
                            found: describe_token(&other),
                            expected: "user identifier or string literal in `by(<user>)`",
                            offset: arg_tok.span.start,
                        });
                    }
                };
                if user.is_empty() {
                    return Err(ParseError::EmptyByUser {
                        offset: arg_tok.span.start,
                    });
                }
                if let Some(peek) = self.peek()
                    && matches!(peek.kind, TokenKind::Comma)
                {
                    return Err(ParseError::FunctionArity {
                        name,
                        expected: 1,
                        offset: fn_offset,
                    });
                }
                self.expect_rparen()?;
                Ok(RevsetExpr::By(user))
            }
            "stack" => {
                let arg = self.parse_single_expr_arg(&name, fn_offset)?;
                Ok(RevsetExpr::Stack(Box::new(arg)))
            }
            "ancestors" => {
                let arg = self.parse_single_expr_arg(&name, fn_offset)?;
                Ok(RevsetExpr::Ancestors(Box::new(arg)))
            }
            "descendants" => {
                let arg = self.parse_single_expr_arg(&name, fn_offset)?;
                Ok(RevsetExpr::Descendants(Box::new(arg)))
            }
            _ => Err(ParseError::UnknownFunction {
                name,
                offset: fn_offset,
            }),
        }
    }

    fn expect_zero_args(&mut self, name: &str, fn_offset: usize) -> Result<(), ParseError> {
        match self.next() {
            Some(Token {
                kind: TokenKind::RParen,
                ..
            }) => Ok(()),
            Some(_) => Err(ParseError::FunctionArity {
                name: name.to_owned(),
                expected: 0,
                offset: fn_offset,
            }),
            None => Err(ParseError::UnexpectedEof { expected: "`)`" }),
        }
    }

    fn parse_single_expr_arg(
        &mut self,
        name: &str,
        fn_offset: usize,
    ) -> Result<RevsetExpr, ParseError> {
        if let Some(tok) = self.peek()
            && matches!(tok.kind, TokenKind::RParen)
        {
            return Err(ParseError::FunctionArity {
                name: name.to_owned(),
                expected: 1,
                offset: fn_offset,
            });
        }
        let expr = self.enter_recursion(Self::parse_union)?;
        if let Some(tok) = self.peek()
            && matches!(tok.kind, TokenKind::Comma)
        {
            return Err(ParseError::FunctionArity {
                name: name.to_owned(),
                expected: 1,
                offset: fn_offset,
            });
        }
        self.expect_rparen()?;
        Ok(expr)
    }
}

fn describe_token(kind: &TokenKind) -> String {
    match kind {
        TokenKind::At => "@".to_owned(),
        TokenKind::Minus => "-".to_owned(),
        TokenKind::DotDot => "..".to_owned(),
        TokenKind::Pipe => "|".to_owned(),
        TokenKind::Amp => "&".to_owned(),
        TokenKind::Tilde => "~".to_owned(),
        TokenKind::LParen => "(".to_owned(),
        TokenKind::RParen => ")".to_owned(),
        TokenKind::Comma => ",".to_owned(),
        TokenKind::Main => "main".to_owned(),
        TokenKind::MainTip => "main@tip".to_owned(),
        TokenKind::MainSeq(n) => format!("main@{n}"),
        TokenKind::Rev(id) => format!("rev:{id}"),
        TokenKind::Change(cid) => format!("change:{cid}"),
        TokenKind::Ident(s) => s.clone(),
        TokenKind::StringLit(s) => format!("\"{s}\""),
    }
}
