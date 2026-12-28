//! `wot-web` — Optional standalone HTTP/2 + TLS 1.3 + SSE gateway binary.

use std::path::PathBuf;
use std::process;
use std::sync::Arc;

use clap::Parser;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use wot_web::{
    LiveUpstreamClient, S3MediaService, StaticAssetStore, TlsMode, WebFileConfig, WebGatewayState,
    build_tls_server_config, serve_gateway,
};

#[derive(Debug, Parser)]
#[command(name = "wot-web", about = "Wot Web Forge HTTP/2 + TLS 1.3 + SSE Gateway")]
struct Cli {
    /// Path to TOML configuration file (containing `[web]`).
    #[arg(long, value_name = "PATH", default_value = "config/wot-web.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let file_cfg = match WebFileConfig::from_toml_file(&cli.config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("wot-web: failed loading {}: {e}", cli.config.display());
            process::exit(2);
        }
    };
    let validated = match file_cfg.web.validate() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("wot-web: configuration validation failed: {e}");
            process::exit(2);
        }
    };

    let upstream = match LiveUpstreamClient::from_config(&validated.raw.upstream) {
        Ok(u) => Arc::new(u),
        Err(e) => {
            eprintln!("wot-web: invalid upstream configuration: {e}");
            process::exit(2);
        }
    };

    let static_assets = if let Some(dir) = &validated.static_dir {
        match StaticAssetStore::load_verified(dir, &validated.raw.static_manifest_pubkey_hex) {
            Ok(store) => {
                Some(store.with_blob_sandbox_origin(validated.blob_sandbox_origin.clone()))
            }
            Err(e) => {
                eprintln!("wot-web: static asset verification failed: {e}");
                process::exit(2);
            }
        }
    } else {
        None
    };

    let tls_acceptor = match validated.raw.tls_mode {
        TlsMode::PlainLoopbackOnly => None,
        TlsMode::Pem => {
            match build_tls_server_config(&validated.raw.tls_cert_path, &validated.raw.tls_key_path) {
                Ok(cfg) => Some(TlsAcceptor::from(Arc::new(cfg))),
                Err(e) => {
                    eprintln!("wot-web: failed initializing TLS 1.3 config: {e}");
                    process::exit(2);
                }
            }
        }
        TlsMode::Acme => {
            eprintln!(
                "wot-web: tls_mode = \"acme\" is not implemented; provision TLS certificates externally and use tls_mode = \"pem\""
            );
            process::exit(2);
        }
    };

    let listener = match TcpListener::bind(validated.listen_addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("wot-web: cannot bind {}: {e}", validated.listen_addr);
            process::exit(1);
        }
    };

    let s3_media = if validated.raw.media.s3.enabled {
        match S3MediaService::from_config(&validated.raw.media.s3) {
            Ok(svc) => Some(Arc::new(svc)),
            Err(e) => {
                eprintln!("wot-web: S3 media initialization failed: {e}");
                process::exit(2);
            }
        }
    } else {
        None
    };

    let addr = validated.listen_addr;
    let mut gw_state = WebGatewayState::new(validated, upstream, static_assets);
    if let Some(s3) = s3_media {
        gw_state = gw_state.with_s3_media(s3);
    }
    let state = Arc::new(gw_state);
    eprintln!("wot-web listening on {addr}");
    if let Err(e) = serve_gateway(state, listener, tls_acceptor).await {
        eprintln!("wot-web serve error: {e}");
        process::exit(1);
    }
}
