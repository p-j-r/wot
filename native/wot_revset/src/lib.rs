//! Project Wot revset query language: lexer, recursive-descent parser, and `StoreBackend`
//! evaluator over `main_seq`, `change_meta`, `change_ids`, and `export_names` (§4.4, §22.2 item 4).

pub mod eval;
pub mod lexer;
pub mod parser;

pub use eval::{
    ChangeMetaRecord, DEFAULT_MAX_SCANNED_TREE_ENTRIES, DEFAULT_MAX_VISITED_COMMITS,
    DEFAULT_QUERY_DEADLINE, EvalContext, QueryLimits, RevsetError, SHARD_COUNT,
    by_matches_query, by_matches_user, encode_change_ids_forward_key,
    encode_change_ids_reverse_key, encode_change_meta_key, encode_export_name_key,
    encode_main_seq_key, encode_main_seq_value, eval_expr, eval_expr_set, eval_revset,
    eval_revset_bounded, eval_revset_set, put_change_meta_entry, put_export_name_entry,
    put_main_seq_entry,
};
pub use lexer::{LexError, Span, Token, TokenKind, tokenize};
pub use parser::{MAX_REVSET_AST_DEPTH, MAX_REVSET_QUERY_BYTES, ParseError, RevsetExpr, parse_revset};
