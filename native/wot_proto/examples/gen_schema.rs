//! Write or print canonical Wot Web & Control-Plane API schema artifacts.
//!
//! Usage:
//! - `cargo run -p wot_proto --example gen_schema` (writes `web/src/api/{wot-api.schema.json,client.ts}`)
//! - `cargo run -p wot_proto --example gen_schema -- --json`
//! - `cargo run -p wot_proto --example gen_schema -- --ts`
//! - `cargo run -p wot_proto --example gen_schema -- --ir`

use std::fs;
use std::path::Path;

use wot_proto::schema::{build_api_schema_ir, generate_json_schema, generate_typescript_sdk};

fn main() {
    match std::env::args().nth(1).as_deref() {
        None | Some("--write") => {
            let api_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/src/api");
            let json_path = api_dir.join("wot-api.schema.json");
            let ts_path = api_dir.join("client.ts");

            let json = serde_json::to_string_pretty(&generate_json_schema())
                .expect("serialize JSON Schema");
            let ts = generate_typescript_sdk();

            fs::write(&json_path, format!("{json}\n")).expect("write wot-api.schema.json");
            fs::write(&ts_path, format!("{ts}\n")).expect("write client.ts");
        }
        Some("--ts") => println!("{}", generate_typescript_sdk()),
        Some("--ir") => println!(
            "{}",
            serde_json::to_string_pretty(&build_api_schema_ir()).expect("serialize schema IR")
        ),
        Some("--json") => println!(
            "{}",
            serde_json::to_string_pretty(&generate_json_schema()).expect("serialize JSON Schema")
        ),
        Some(other) => {
            eprintln!("unknown flag `{other}` (expected --write, --json, --ts, or --ir)");
            std::process::exit(2);
        }
    }
}
