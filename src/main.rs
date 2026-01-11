//! MutexMap - Windows DFIR CLI for kernel synchronization object enumeration
//!
//! Enumerates Mutexes and Semaphores from Windows Object Manager namespace
//! with YARA-based threat detection.

mod allowlist;
mod cli;
mod collector;
mod detector;
mod output;
mod privileges;

use anyhow::{Context, Result};
use clap::Parser;

use allowlist::Allowlist;
use cli::{Cli, Commands};
use collector::enumerate_objects;
use detector::Detector;
use output::{format_csv, format_json, format_table};
use privileges::enable_debug_privilege;

fn main() -> Result<()> {
    let cli = Cli::parse();

    // Attempt to acquire SeDebugPrivilege for full access
    if let Err(e) = enable_debug_privilege() {
        eprintln!("[!] Warning: Could not enable SeDebugPrivilege: {}", e);
        eprintln!("[!] Some objects may not be visible. Run as Administrator.");
    }

    match cli.command {
        Commands::Scan(args) => cmd_scan(args),
        Commands::Dump(args) => cmd_dump(args),
        Commands::Lookup(args) => cmd_lookup(args),
    }
}

fn cmd_scan(args: cli::ScanArgs) -> Result<()> {
    // Load YARA rules
    let detector = if let Some(rules_path) = &args.detection.rules {
        Detector::from_file(rules_path).context("Failed to load YARA rules from file")?
    } else {
        Detector::with_default_rules().context("Failed to compile default YARA rules")?
    };

    println!("[+] Loaded {} detection rules.", detector.rule_count());

    // Build allowlist using hybrid approach
    let allowlist = if args.filter.no_defaults {
        println!("[*] Internal filters DISABLED. Showing all objects.");
        None
    } else {
        // Start with built-in defaults
        let mut al = Allowlist::with_defaults();

        // Extend with custom file if provided
        if let Some(ref path) = args.filter.allowlist {
            match Allowlist::load_from_file(path) {
                Ok(user_list) => {
                    println!("[+] Loaded custom allowlist from '{}'", path);
                    al.extend(user_list);
                }
                Err(e) => {
                    eprintln!("[!] {}", e);
                    eprintln!("[!] Continuing with default filters only...");
                }
            }
        }

        println!("[+] Loaded {} allowlist entries.", al.entry_count());
        Some(al)
    };

    // Enumerate kernel objects
    let objects = enumerate_objects().context("Failed to enumerate kernel objects")?;

    println!("[+] Found {} objects.", objects.len());

    // Scan each object
    let mut results = Vec::new();
    let mut skipped_by_allowlist = 0;

    for obj in &objects {
        // Skip if in allowlist
        if let Some(ref al) = allowlist
            && al.is_allowed(&obj.name)
        {
            skipped_by_allowlist += 1;
            continue;
        }

        let scan_result = detector.scan(obj);

        // Filter: only show suspicious objects unless verbose
        if !args.verbose && scan_result.is_clean() {
            continue;
        }

        results.push(scan_result);
    }

    if skipped_by_allowlist > 0 {
        println!(
            "[+] Skipped {} objects via allowlist.",
            skipped_by_allowlist
        );
    }

    // Output results
    println!();
    format_table(&results);

    let critical_count = results.iter().filter(|r| r.is_critical()).count();
    if critical_count > 0 {
        println!("\n[!] {} CRITICAL detections found!", critical_count);
    }

    Ok(())
}

fn cmd_dump(args: cli::DumpArgs) -> Result<()> {
    // Load YARA rules
    let detector = if let Some(rules_path) = &args.detection.rules {
        Detector::from_file(rules_path).context("Failed to load YARA rules from file")?
    } else {
        Detector::with_default_rules().context("Failed to compile default YARA rules")?
    };

    // Build allowlist using hybrid approach (same as scan)
    let allowlist = if args.filter.no_defaults {
        None
    } else {
        let mut al = Allowlist::with_defaults();
        if let Some(ref path) = args.filter.allowlist
            && let Ok(user_list) = Allowlist::load_from_file(path)
        {
            al.extend(user_list);
        }
        Some(al)
    };

    let objects = enumerate_objects().context("Failed to enumerate kernel objects")?;

    // Filter and scan objects
    let results: Vec<_> = objects
        .iter()
        .filter(|obj| {
            if let Some(ref al) = allowlist {
                !al.is_allowed(&obj.name)
            } else {
                true
            }
        })
        .map(|obj| detector.scan(obj))
        .collect();

    let output = match args.format.as_str() {
        "json" => format_json(&results)?,
        "csv" => format_csv(&results)?,
        _ => anyhow::bail!("Unsupported format: {}. Use 'json' or 'csv'.", args.format),
    };

    // Write to file or stdout
    if let Some(ref path) = args.output {
        std::fs::write(path, &output).with_context(|| format!("Failed to write to '{}'", path))?;
        eprintln!("[+] Dumped {} results to '{}'", results.len(), path);
    } else {
        println!("{}", output);
    }
    Ok(())
}

fn cmd_lookup(args: cli::LookupArgs) -> Result<()> {
    // Load YARA rules
    let detector = if let Some(rules_path) = &args.detection.rules {
        Detector::from_file(rules_path).context("Failed to load YARA rules from file")?
    } else {
        Detector::with_default_rules().context("Failed to compile default YARA rules")?
    };

    // Build allowlist using hybrid approach
    let allowlist = if args.filter.no_defaults {
        None
    } else {
        let mut al = Allowlist::with_defaults();
        if let Some(ref path) = args.filter.allowlist
            && let Ok(user_list) = Allowlist::load_from_file(path)
        {
            al.extend(user_list);
        }
        Some(al)
    };

    println!("[+] Loaded {} detection rules.", detector.rule_count());
    println!("[*] Checking: {}\n", args.name);

    // Check allowlist first
    if let Some(ref al) = allowlist
        && al.is_allowed(&args.name)
    {
        println!("Result: SKIPPED (Allowlisted)");
        println!("This name matches the allowlist and will be hidden during scans.");
        return Ok(());
    }

    let result = detector.scan_string(&args.name);

    if result.is_clean() {
        println!("Result: CLEAN");
        println!("No rules matched.");
    } else {
        println!("Result: {}", result.verdict);
        println!(
            "Matched Rule: {}",
            result.matched_rule.as_deref().unwrap_or("Unknown")
        );
    }

    Ok(())
}
