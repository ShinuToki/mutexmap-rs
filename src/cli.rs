//! CLI argument definitions using Clap derive

use clap::{Args, Parser, Subcommand};

/// MutexMap - Windows DFIR tool for kernel synchronization object enumeration
#[derive(Parser)]
#[command(name = "mutexmap")]
#[command(author, version, about, long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Scan kernel objects and detect threats
    Scan(ScanArgs),
    /// Export all objects to a file
    Dump(DumpArgs),
    /// Check a single mutex name against detection rules
    Lookup(LookupArgs),
}

/// Shared filter arguments (allowlist control)
#[derive(Args, Clone)]
pub struct FilterArgs {
    /// Path to a custom allowlist JSON file (extends defaults)
    #[arg(short, long)]
    pub allowlist: Option<String>,

    /// Disable internal built-in filters (show everything)
    #[arg(long)]
    pub no_defaults: bool,
}

/// Shared detection arguments (YARA rules)
#[derive(Args, Clone)]
pub struct DetectionArgs {
    /// Path to a custom YARA rules file
    #[arg(short, long)]
    pub rules: Option<String>,
}

/// Arguments for the scan subcommand
#[derive(Parser)]
pub struct ScanArgs {
    /// Show all objects, not just suspicious ones
    #[arg(short, long)]
    pub verbose: bool,

    #[command(flatten)]
    pub detection: DetectionArgs,

    #[command(flatten)]
    pub filter: FilterArgs,
}

/// Arguments for the dump subcommand
#[derive(Parser)]
pub struct DumpArgs {
    /// Output format: json or csv
    #[arg(short, long, default_value = "json")]
    pub format: String,

    /// Output file path (if omitted, prints to stdout)
    #[arg(short, long)]
    pub output: Option<String>,

    #[command(flatten)]
    pub detection: DetectionArgs,

    #[command(flatten)]
    pub filter: FilterArgs,
}

/// Arguments for the lookup subcommand
#[derive(Parser)]
pub struct LookupArgs {
    /// The mutex/semaphore name to check
    pub name: String,

    #[command(flatten)]
    pub detection: DetectionArgs,

    #[command(flatten)]
    pub filter: FilterArgs,
}
