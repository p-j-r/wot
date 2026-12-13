//! Shell completions generator (`wot completions bash|zsh|fish|powershell`, §8.3, §21.3).

use std::io::Write;

use clap::CommandFactory;
use clap_complete::{Shell, generate};

use crate::CliError;
use crate::commands::Cli;

/// Supported shells for `wot completions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum CompletionShell {
    Bash,
    Zsh,
    Fish,
    #[value(name = "powershell")]
    PowerShell,
}

impl From<CompletionShell> for Shell {
    fn from(s: CompletionShell) -> Self {
        match s {
            CompletionShell::Bash => Shell::Bash,
            CompletionShell::Zsh => Shell::Zsh,
            CompletionShell::Fish => Shell::Fish,
            CompletionShell::PowerShell => Shell::PowerShell,
        }
    }
}

/// Generate shell completions for `shell` into `writer`.
pub fn write_completions<W: Write>(shell: CompletionShell, writer: &mut W) -> Result<(), CliError> {
    let mut cmd = Cli::command();
    generate(Shell::from(shell), &mut cmd, "wot", writer);
    Ok(())
}
