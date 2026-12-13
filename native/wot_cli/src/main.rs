//! `wot` CLI binary entrypoint (§21.3).

use std::process::ExitCode as StdExitCode;

use clap::FromArgMatches;
use wot_cli::commands::{Cli, cli_command, dispatch};
use wot_proto::ExitCode;

fn main() -> StdExitCode {
    let matches = match cli_command().try_get_matches() {
        Ok(m) => m,
        Err(err) => {
            let is_help_or_version = matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            );
            let _ = err.print();
            return if is_help_or_version {
                ExitCode::Ok.into_process_exit_code()
            } else {
                ExitCode::CliSyntax.into_process_exit_code()
            };
        }
    };

    let cli = match Cli::from_arg_matches(&matches) {
        Ok(c) => c,
        Err(err) => {
            let _ = err.print();
            return ExitCode::CliSyntax.into_process_exit_code();
        }
    };

    match dispatch(cli) {
        Ok(()) => ExitCode::Ok.into_process_exit_code(),
        Err(err) => {
            eprintln!("{}", err.format_three_part());
            err.exit_code.into_process_exit_code()
        }
    }
}
