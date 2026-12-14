//! `wot` CLI binary entrypoint (§21.3).

use std::process::ExitCode as StdExitCode;

use clap::FromArgMatches;
use wot_cli::CliError;
use wot_cli::commands::{Cli, cli_command, dispatch};
use wot_proto::ExitCode;

fn emit_cli_error(err: &CliError, json_out: bool) {
    if json_out {
        eprintln!(
            "{}",
            serde_json::to_string_pretty(&err.to_json_error()).unwrap_or_else(|_| {
                "{\"ok\":false,\"exit_code\":1,\"error_name\":\"domain_error\"}".to_owned()
            })
        );
    } else {
        eprintln!("{}", err.format_three_part());
    }
}

fn main() -> StdExitCode {
    let raw_json_flag = std::env::args_os().any(|a| a == "--json");
    let matches = match cli_command().try_get_matches() {
        Ok(m) => m,
        Err(err) => {
            let is_help_or_version = matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            );
            if is_help_or_version {
                let _ = err.print();
                return ExitCode::Ok.into_process_exit_code();
            }
            if raw_json_flag {
                let cli_err = CliError::syntax(err.to_string().trim(), "wot --help");
                emit_cli_error(&cli_err, true);
            } else {
                let _ = err.print();
            }
            return ExitCode::CliSyntax.into_process_exit_code();
        }
    };

    let cli = match Cli::from_arg_matches(&matches) {
        Ok(c) => c,
        Err(err) => {
            if raw_json_flag {
                let cli_err = CliError::syntax(err.to_string().trim(), "wot --help");
                emit_cli_error(&cli_err, true);
            } else {
                let _ = err.print();
            }
            return ExitCode::CliSyntax.into_process_exit_code();
        }
    };

    let json_out = cli.json || raw_json_flag;
    match dispatch(cli) {
        Ok(()) => ExitCode::Ok.into_process_exit_code(),
        Err(err) => {
            emit_cli_error(&err, json_out);
            err.exit_code.into_process_exit_code()
        }
    }
}
