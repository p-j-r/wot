use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/build_bazel_remote_execution_v2.proto");
    println!("cargo:rerun-if-changed=proto/google_bytestream.proto");

    if std::env::var_os("PROTOC").is_none() {
        for candidate in [
            "/opt/homebrew/bin/protoc",
            "/usr/local/bin/protoc",
            "/usr/bin/protoc",
        ] {
            let p = Path::new(candidate);
            if p.exists() {
                // SAFETY: build.rs runs single-threaded before invoking `protoc`.
                unsafe {
                    std::env::set_var("PROTOC", p);
                }
                break;
            }
        }
    }

    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(
            &[
                "proto/build_bazel_remote_execution_v2.proto",
                "proto/google_bytestream.proto",
            ],
            &["proto"],
        )?;
    Ok(())
}
