//! Manpage generator (`wot manpages [--out <dir>]`, §8.3, §21.3).

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use clap::CommandFactory;
use clap_mangen::Man;

use crate::CliError;
use crate::commands::Cli;

/// Generate roff manpages using `clap_mangen`.
///
/// When `out_dir` is `Some(dir)`, writes `wot.1` and subcommand manpages (`wot-<subcmd>.1`)
/// into `dir` and returns the list of generated filenames. When `None`, writes `wot.1` to stdout.
pub fn generate_manpages(out_dir: Option<&Path>) -> Result<Vec<String>, CliError> {
    let cmd = Cli::command();
    match out_dir {
        Some(dir) => {
            fs::create_dir_all(dir)?;
            let mut written = Vec::new();
            let root_man = Man::new(cmd.clone());
            let mut buf = Vec::new();
            root_man.render(&mut buf)?;
            let root_name = "wot.1".to_owned();
            fs::write(dir.join(&root_name), buf)?;
            written.push(root_name);

            for sub in cmd.get_subcommands() {
                if sub.is_hide_set() {
                    continue;
                }
                let name = sub.get_name();
                let bin_name = format!("wot-{name}");
                let sub_cmd = sub.clone().bin_name(bin_name.clone());
                let man = Man::new(sub_cmd);
                let mut sbuf = Vec::new();
                man.render(&mut sbuf)?;
                let filename = format!("{bin_name}.1");
                fs::write(dir.join(&filename), sbuf)?;
                written.push(filename);
            }
            Ok(written)
        }
        None => {
            let man = Man::new(cmd);
            let mut buf = Vec::new();
            man.render(&mut buf)?;
            let mut stdout = io::stdout().lock();
            stdout.write_all(&buf)?;
            stdout.flush()?;
            Ok(vec!["wot.1".to_owned()])
        }
    }
}
