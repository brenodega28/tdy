use crate::executor::{execute_action, open_full_disk_access_settings};
use crate::format::{format_bytes, shorten_home, truncate_str};
use crate::harness::{HarnessPreference, detect_harnesses, resolve_harness};
use crate::scanner::{ScanReport, list_apfs_local_snapshots, probe_permissions, run_full_scan};
use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum HarnessArg {
    Auto,
    Agy,
    Claude,
}

impl From<HarnessArg> for HarnessPreference {
    fn from(value: HarnessArg) -> Self {
        match value {
            HarnessArg::Auto => HarnessPreference::Auto,
            HarnessArg::Agy => HarnessPreference::Agy,
            HarnessArg::Claude => HarnessPreference::Claude,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "tdy",
    version,
    about = "macOS storage space analyzer with AI-powered cleanup via Antigravity or Claude Code"
)]
pub struct Cli {
    /// Root directory for big-folders scan (defaults to `/` to include system & user folders)
    #[arg(short, long, global = true)]
    pub path: Option<PathBuf>,

    /// AI harness backend to use (auto-detects agy or claude by default)
    #[arg(long, value_enum, default_value_t = HarnessArg::Auto, global = true)]
    pub harness: HarnessArg,

    /// Optional model override forwarded to the AI harness
    #[arg(short, long, global = true)]
    pub model: Option<String>,

    /// Number of items to display in CLI tables
    #[arg(long, default_value_t = 20, global = true)]
    pub top: usize,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run a non-interactive storage scan and print a summary table (or JSON)
    Scan {
        /// Output raw JSON report
        #[arg(long)]
        json: bool,
    },
    /// Scan storage and run AI analysis via Antigravity (`agy`) or Claude Code (`claude`)
    Analyze {
        /// Output raw JSON AI analysis
        #[arg(long)]
        json: bool,
        /// Interactively confirm and run recommended cleanup actions
        #[arg(long)]
        apply: bool,
    },
    /// Detect installed AI harnesses (agy / claude)
    Harnesses,
    /// Check macOS Full Disk Access and root permissions for scanning system folders
    Permissions {
        /// Open macOS System Settings directly to Privacy & Security → Full Disk Access
        #[arg(long)]
        open: bool,
    },
}

impl Cli {
    pub fn resolved_root(&self) -> PathBuf {
        self.path.clone().unwrap_or_else(|| PathBuf::from("/"))
    }
}

pub fn run_permissions_cmd(open_settings: bool) -> Result<()> {
    let perms = probe_permissions();
    let snapshots = list_apfs_local_snapshots();

    println!("macOS Storage Scan Permissions:");
    println!(
        "  • Full Disk Access (TCC):  {}",
        if perms.has_full_disk_access {
            "Granted ✓"
        } else {
            "Not granted ✗ (blocks ~/.Trash, ~/Library/Mail, Messages, Safari, Containers, iOS Backups)"
        }
    );
    println!(
        "  • Root / System Access:    {}",
        if perms.is_root {
            "Running as root ✓ (full system scan takes more time)"
        } else {
            "Standard user (run `sudo tdy` to read root-only system dirs like /private/var/db & /private/var/vm; takes more time)"
        }
    );
    if !snapshots.is_empty() {
        println!(
            "  • APFS Local Snapshots:    {} snapshot(s) holding disk blocks (`tmutil listlocalsnapshots /`)",
            snapshots.len()
        );
    }

    if !perms.has_full_disk_access {
        println!(
            "\nTo grant Full Disk Access:\n  1. Open System Settings → Privacy & Security → Full Disk Access\n  2. Enable your terminal app (e.g. Terminal, iTerm2, Ghostty, Cursor, VS Code)\n  3. Restart your terminal and re-run `tdy`"
        );
        if open_settings {
            open_full_disk_access_settings()?;
            println!("\nOpened System Settings → Privacy & Security → Full Disk Access.");
        } else {
            println!("\nTip: run `tdy permissions --open` (or press `p` inside `tdy`) to open System Settings directly.");
        }
    } else if open_settings {
        open_full_disk_access_settings()?;
        println!("\nOpened System Settings → Privacy & Security → Full Disk Access.");
    }

    Ok(())
}

pub fn run_harnesses_cmd() {
    let found = detect_harnesses();
    if found.is_empty() {
        println!("No supported AI harnesses detected.");
        println!("Install Antigravity CLI (`agy`) or Claude Code (`claude`) to enable AI analysis.");
        return;
    }

    println!("Detected AI Harnesses:");
    for h in found {
        println!(
            "  • {:<22}  {}  ({})",
            h.kind.display_name(),
            h.binary_path.display(),
            h.version.as_deref().unwrap_or("unknown version")
        );
    }
}

pub fn run_scan_cmd(root: &Path, top: usize, as_json: bool) -> Result<()> {
    let cancel = AtomicBool::new(false);
    let report = run_full_scan(root, &cancel, |stage| {
        if !as_json {
            eprintln!("  … {}", stage.label());
        }
    })?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    print_scan_report(&report, top);
    Ok(())
}

pub fn run_analyze_cmd(
    root: &Path,
    pref: HarnessPreference,
    model: Option<&str>,
    as_json: bool,
    apply: bool,
) -> Result<()> {
    let harness = resolve_harness(pref)?;
    let cancel = AtomicBool::new(false);

    if !as_json {
        eprintln!(
            "Using AI harness: {} ({})",
            harness.info().kind.display_name(),
            harness.info().binary_path.display()
        );
    }

    let report = run_full_scan(root, &cancel, |stage| {
        if !as_json {
            eprintln!("  … {}", stage.label());
        }
    })?;

    if !as_json {
        eprintln!(
            "  … Requesting cleanup plan from {}...",
            harness.info().kind.short_name()
        );
    }

    let analysis = harness.analyze(&report, model)?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&analysis)?);
        return Ok(());
    }

    println!("\n=== AI Storage Summary ===");
    println!("{}\n", analysis.summary);
    println!(
        "Estimated reclaimable space: {}\n",
        format_bytes(analysis.estimated_reclaimable_bytes)
    );

    if !analysis.highlights.is_empty() {
        println!("Highlights:");
        for h in &analysis.highlights {
            println!("  • {}", h);
        }
        println!();
    }

    if analysis.actions.is_empty() {
        println!("No cleanup actions recommended.");
        return Ok(());
    }

    println!("Recommended Cleanup Actions:");
    for (idx, act) in analysis.actions.iter().enumerate() {
        println!(
            "\n{}. [{}] {} (~{})",
            idx + 1,
            act.risk.badge(),
            act.title,
            format_bytes(act.estimated_bytes)
        );
        println!("   Why: {}", act.rationale);
        println!("   Cmd: {}", act.command);
    }

    if !apply {
        println!("\nRun with `--apply` to interactively approve and execute actions, or run `tdy` for the TUI.");
        return Ok(());
    }

    println!("\n=== Interactive Cleanup Execution ===");
    let mut total_reclaimed: i64 = 0;

    for (idx, act) in analysis.actions.iter().enumerate() {
        print!(
            "\n[{}/{}] Run `{}` [{}]? (y/N): ",
            idx + 1,
            analysis.actions.len(),
            act.command,
            act.risk.badge()
        );
        io::stdout().flush()?;

        let mut input = String::new();
        io::stdin().read_line(&mut input)?;
        if matches!(input.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            println!("  Running...");
            let res = execute_action(act);
            if res.success {
                total_reclaimed += res.reclaimed_bytes;
                println!(
                    "  ✓ Done in {} ms (disk delta: {})",
                    res.duration_ms,
                    if res.reclaimed_bytes > 0 {
                        format!("+{} freed", format_bytes(res.reclaimed_bytes as u64))
                    } else {
                        "0 B".to_string()
                    }
                );
            } else {
                println!("  ✗ Failed (exit {:?}): {}", res.exit_code, res.stderr);
            }
            if !res.stdout.is_empty() {
                println!("  stdout: {}", truncate_str(&res.stdout, 300));
            }
        } else {
            println!("  Skipped.");
        }
    }

    if total_reclaimed > 0 {
        println!(
            "\nTotal disk space reclaimed: {}",
            format_bytes(total_reclaimed as u64)
        );
    }

    Ok(())
}

fn print_scan_report(report: &ScanReport, top: usize) {
    println!(
        "\nmacOS Disk ({}): {} used / {} total ({:.1}%) — {} available [scanned in {:.2}s]",
        report.disk.mount_point.display(),
        format_bytes(report.disk.used_bytes),
        format_bytes(report.disk.total_bytes),
        report.disk.used_percent(),
        format_bytes(report.disk.available_bytes),
        report.duration_ms as f64 / 1000.0,
    );

    println!("\nTop Applications (Bundle + ~/Library Data & Caches):");
    println!(
        "  {:<28} {:>10} {:>10} {:>10} {:>10}",
        "App", "Total", "Bundle", "App Data", "Caches"
    );
    println!("  {}", "─".repeat(72));
    for app in report.apps.iter().take(top) {
        println!(
            "  {:<28} {:>10} {:>10} {:>10} {:>10}",
            truncate_str(&app.name, 28),
            format_bytes(app.total_bytes),
            format_bytes(app.bundle_bytes),
            format_bytes(app.support_bytes),
            format_bytes(app.cache_bytes),
        );
    }

    println!("\nTop Folders under {}:", shorten_home(&report.scan_root));
    println!("  {:<42} {:>10} {:>10}", "Path", "Size", "Files");
    println!("  {}", "─".repeat(66));
    for folder in report.folders.iter().take(top) {
        let lock = if folder.denied_count > 0 { " 🔒" } else { "" };
        println!(
            "  {:<42} {:>10} {:>10}{}",
            truncate_str(&shorten_home(&folder.path), 42),
            format_bytes(folder.bytes),
            folder.file_count,
            lock,
        );
    }

    if report.unaccounted_bytes > 1_000_000_000 || report.permissions.total_denied_paths > 0 {
        println!(
            "\nPermissions & Unaccounted Space:\n  • Full Disk Access: {} | Root: {} | Denied paths: {}",
            if report.permissions.has_full_disk_access { "yes" } else { "NO" },
            if report.permissions.is_root { "yes" } else { "no" },
            report.permissions.total_denied_paths,
        );
        if report.unaccounted_bytes > 0 {
            println!(
                "  • Unaccounted disk usage: {} (permission-denied system/TCC dirs, APFS purgeable space, or snapshots)",
                format_bytes(report.unaccounted_bytes)
            );
        }
        if !report.apfs_snapshots.is_empty() {
            println!(
                "  • APFS local snapshots: {} (`tmutil listlocalsnapshots /`)",
                report.apfs_snapshots.len()
            );
        }
        if !report.permissions.has_full_disk_access || !report.permissions.is_root {
            println!("  • Tip: run `tdy permissions --open` for Full Disk Access, or `sudo tdy` for system folders.");
        }
    }

    if !report.caches.is_empty() {
        println!("\nDetected macOS & Developer Caches:");
        println!("  {:<32} {:<12} {:>10}", "Cache", "Category", "Size");
        println!("  {}", "─".repeat(58));
        for cache in report.caches.iter().take(top) {
            println!(
                "  {:<32} {:<12} {:>10}",
                truncate_str(&cache.name, 32),
                truncate_str(&cache.category, 12),
                format_bytes(cache.bytes),
            );
        }
    }
}
