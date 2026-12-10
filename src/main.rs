mod cli;
mod executor;
mod format;
mod harness;
mod scanner;
mod tui;

use anyhow::Result;
use clap::Parser;
use cli::{Cli, Commands};

fn main() -> Result<()> {
    let cli = Cli::parse();
    let root = cli.resolved_root();
    let harness_pref = cli.harness.into();

    match cli.command {
        None => tui::run_tui(root, harness_pref, cli.model),
        Some(Commands::Harnesses) => {
            cli::run_harnesses_cmd();
            Ok(())
        }
        Some(Commands::Permissions { open }) => cli::run_permissions_cmd(open),
        Some(Commands::Scan { json }) => cli::run_scan_cmd(&root, cli.top, json),
        Some(Commands::Analyze { json, apply }) => {
            cli::run_analyze_cmd(&root, harness_pref, cli.model.as_deref(), json, apply)
        }
    }
}
