//! Print canonical Wot Web & Control-Plane API schema artifacts.
//!
//! Usage:
//! - `cargo run -p wot_proto --example gen_schema -- --json`
//! - `cargo run -p wot_proto --example gen_schema -- --ts`
//! - `cargo run -p wot_proto --example gen_schema -- --ir`

use wot_proto::schema::{build_api_schema_ir, generate_json_schema, generate_typescript_sdk};

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "--json".to_owned());
    match mode.as_str() {
        "--ts" => println!("{}", generate_typescript_sdk()),
        "--ir" => println!(
            "{}",
            serde_json::to_string_pretty(&build_api_schema_ir()).expect("serialize schema IR")
        ),
        "--json" => println!(
            "{}",
            serde_json::to_string_pretty(&generate_json_schema()).expect("serialize JSON Schema")
        ),
        other => {
            eprintln!("unknown flag `{other}` (expected --json, --ts, or --ir)");
            std::process::exit(2);
        }
    }
}
