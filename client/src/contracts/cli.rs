//! CLI schema declarations only.
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    version,
    about = "marko-interconnect-dispatcher Linux/Windows client (sing-box routing, not a host kill switch)"
)]
pub struct Args {
    #[arg(long, default_value = "dispatcher-client.json")]
    pub settings: PathBuf,
    #[command(subcommand)]
    pub action: Action,
}
#[derive(Subcommand)]
pub enum Action {
    /// Create a settings template without overwriting any existing file.
    Init,
    /// Fetch, validate with sing-box, and atomically select a configuration.
    Sync,
    /// Synchronize periodically and supervise sing-box in the foreground.
    Run,
    /// Show the last downloaded revision (not a claim of active enforcement).
    Status,
    /// Ask the authenticated server which application policy matches.
    Explain {
        #[arg(long)]
        package_name: Option<String>,
        #[arg(long)]
        process_name: Option<String>,
        #[arg(long)]
        process_path: Option<String>,
    },
}
