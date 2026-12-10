use crate::harness::{CleanupAction, RiskLevel};
use crate::scanner::{CacheEntry, get_disk_overview};
use anyhow::{Result, bail};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct ActionExecutionResult {
    pub action_id: String,
    pub success: bool,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub reclaimed_bytes: i64,
    pub duration_ms: u128,
}

#[derive(Debug, Clone)]
pub struct DeleteAppResult {
    pub app_name: String,
    pub removed_count: usize,
    pub failed_paths: Vec<(PathBuf, String)>,
    pub reclaimed_bytes: i64,
    pub moved_to_trash: bool,
}

/// Reject obviously catastrophic commands as a last-line guardrail even after user confirmation.
pub fn validate_command_safety(cmd: &str) -> Result<()> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        bail!("Command is empty");
    }

    let lower = trimmed.to_ascii_lowercase();

    const BLOCKED_SUBSTRINGS: &[&str] = &[
        "mkfs",
        "diskutil erase",
        "diskutil apfs deletecontainer",
        "dd if=",
        ":(){",
        "> /dev/disk",
        "chmod -r 777 /",
        "chown -r ",
    ];

    for bad in BLOCKED_SUBSTRINGS {
        if lower.contains(bad) {
            bail!("Blocked dangerous command pattern: `{}`", bad);
        }
    }

    // Check dangerous rm targets token-by-token
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.iter().any(|t| *t == "rm" || t.ends_with("/rm")) {
        for tok in &tokens {
            let clean = tok.trim_matches(|c| c == '"' || c == '\'' || c == ';');
            if matches!(
                clean,
                "/" | "/*"
                    | "~"
                    | "~/"
                    | "~/*"
                    | "$HOME"
                    | "$HOME/"
                    | "$HOME/*"
                    | "${HOME}"
                    | "${HOME}/"
                    | "/System"
                    | "/System/*"
                    | "/Users"
                    | "/Users/*"
                    | "/Applications"
                    | "/Applications/*"
                    | "/Library"
                    | "/Library/*"
                    | "/private"
                    | "/private/*"
                    | "/private/var"
                    | "/private/var/*"
                    | "/usr"
                    | "/usr/*"
                    | "/opt"
                    | "/opt/*"
                    | "~/Library"
                    | "~/Library/"
                    | "~/Library/*"
                    | "~/Library/Application Support"
                    | "~/Library/Application Support/"
            ) {
                bail!("Blocked overly broad `rm` target: `{}`", clean);
            }
        }
    }

    Ok(())
}

/// Ensure a path is safe to delete (never a root/umbrella macOS directory).
pub fn validate_path_deletable(path: &Path) -> Result<()> {
    let home = crate::scanner::effective_home_dir();
    let blocked_exact: Vec<PathBuf> = {
        let mut v = vec![
            PathBuf::from("/"),
            PathBuf::from("/Applications"),
            PathBuf::from("/System"),
            PathBuf::from("/Users"),
            PathBuf::from("/Library"),
        ];
        if let Some(ref h) = home {
            v.push(h.clone());
            v.push(h.join("Applications"));
            v.push(h.join("Library"));
            v.push(h.join("Library/Application Support"));
            v.push(h.join("Library/Caches"));
            v.push(h.join("Library/Containers"));
            v.push(h.join("Library/Group Containers"));
            v.push(h.join("Library/Logs"));
        }
        v
    };

    if blocked_exact.iter().any(|b| b == path) {
        bail!("Refusing to delete protected directory: {}", path.display());
    }
    Ok(())
}

/// Delete an application bundle and its associated ~/Library paths.
/// When `move_to_trash` is true, uses macOS Finder so deletion is reversible via Trash.
pub fn delete_app_paths(
    app_name: &str,
    paths: &[PathBuf],
    move_to_trash: bool,
) -> DeleteAppResult {
    let before_avail = get_disk_overview(Path::new("/"))
        .map(|d| d.available_bytes)
        .unwrap_or(0);

    let mut removed_count = 0usize;
    let mut failed_paths = Vec::new();

    for path in paths {
        if !path.exists() {
            continue;
        }
        if let Err(err) = validate_path_deletable(path) {
            failed_paths.push((path.clone(), err.to_string()));
            continue;
        }

        let res = if move_to_trash {
            move_path_to_trash(path)
        } else if path.is_dir() {
            std::fs::remove_dir_all(path).map_err(|e| e.to_string())
        } else {
            std::fs::remove_file(path).map_err(|e| e.to_string())
        };

        match res {
            Ok(()) => removed_count += 1,
            Err(err) => failed_paths.push((path.clone(), err)),
        }
    }

    let after_avail = get_disk_overview(Path::new("/"))
        .map(|d| d.available_bytes)
        .unwrap_or(before_avail);

    DeleteAppResult {
        app_name: app_name.to_string(),
        removed_count,
        failed_paths,
        reclaimed_bytes: (after_avail as i64).saturating_sub(before_avail as i64),
        moved_to_trash: move_to_trash,
    }
}

fn move_path_to_trash(path: &Path) -> std::result::Result<(), String> {
    let path_str = path.to_string_lossy();
    let escaped = path_str.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!(
        "tell application \"Finder\" to delete POSIX file \"{}\"",
        escaped
    );
    let output = Command::new("osascript")
        .arg("-e")
        .arg(&script)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("Failed to invoke osascript: {}", e))?;

    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(if stderr.is_empty() {
            format!("Finder exited with {}", output.status)
        } else {
            stderr
        })
    }
}

/// Build an idiomatic macOS cleanup command for a detected cache entry.
pub fn cache_clear_action(cache: &CacheEntry) -> CleanupAction {
    let quoted_path = shell_single_quote(&cache.path.to_string_lossy());
    let (command, risk) = match cache.name.as_str() {
        "Homebrew Cache" => ("brew cleanup --prune=all".to_string(), RiskLevel::Safe),
        "CoreSimulator (iOS Simulators)" | "System CoreSimulator Runtimes" => (
            "xcrun simctl delete unavailable".to_string(),
            RiskLevel::Moderate,
        ),
        "npm Cache" => ("npm cache clean --force".to_string(), RiskLevel::Safe),
        "pnpm Store" => ("pnpm store prune".to_string(), RiskLevel::Safe),
        "Yarn Cache" => ("yarn cache clean".to_string(), RiskLevel::Safe),
        "Bun Cache" => ("bun pm cache rm".to_string(), RiskLevel::Safe),
        "pip Cache" => ("pip cache purge".to_string(), RiskLevel::Safe),
        "uv Cache" => ("uv cache prune".to_string(), RiskLevel::Safe),
        "Go Module Cache" => ("go clean -modcache".to_string(), RiskLevel::Safe),
        "Go Build Cache" => ("go clean -cache".to_string(), RiskLevel::Safe),
        "CocoaPods Cache" => ("pod cache clean --all".to_string(), RiskLevel::Safe),
        "Docker Desktop Disk Image" | "Docker Group Container" | "OrbStack VMs & Containers" => {
            ("docker system prune -af".to_string(), RiskLevel::Moderate)
        }
        "macOS Swap & Sleepimage" => (
            "echo 'macOS swapfiles in /private/var/vm are managed by the kernel and reclaimed automatically on reboot.'".to_string(),
            RiskLevel::Safe,
        ),
        "System Caches (/Library/Caches)" | "macOS Temp & App Caches (/var/folders)"
        | "macOS Staged Updates" | "System Logs (/var/log)" => (
            format!("find {} -mindepth 1 -maxdepth 1 -exec rm -rf {{}} +", quoted_path),
            RiskLevel::Destructive,
        ),
        "User Caches (All)" => (
            "find ~/Library/Caches -mindepth 1 -maxdepth 1 -not -name 'com.apple.*' -exec rm -rf {} +".to_string(),
            RiskLevel::Moderate,
        ),
        "Trash" => (
            "rm -rf ~/.Trash/* ~/.Trash/.[!.]* 2>/dev/null || true".to_string(),
            RiskLevel::Moderate,
        ),
        "Downloads Folder" | "iOS Device Backups" | "Xcode Archives" | "Ollama Models"
        | "LM Studio Models" | "Rustup Toolchains" => (
            format!("find {} -mindepth 1 -maxdepth 1 -exec rm -rf {{}} +", quoted_path),
            RiskLevel::Destructive,
        ),
        _ => (
            format!("find {} -mindepth 1 -maxdepth 1 -exec rm -rf {{}} +", quoted_path),
            RiskLevel::Safe,
        ),
    };

    CleanupAction {
        id: format!("clear-cache-{}", cache.name.to_ascii_lowercase().replace(' ', "-")),
        title: format!("Clear {}", cache.name),
        category: cache.category.to_ascii_lowercase(),
        risk,
        estimated_bytes: cache.bytes,
        rationale: cache.note.clone(),
        command,
        requires_sudo: false,
    }
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Execute a single user-approved cleanup action via `/bin/zsh -c`.
pub fn execute_action(action: &CleanupAction) -> ActionExecutionResult {
    let start = Instant::now();

    if let Err(err) = validate_command_safety(&action.command) {
        return ActionExecutionResult {
            action_id: action.id.clone(),
            success: false,
            exit_code: None,
            stdout: String::new(),
            stderr: format!("Safety check rejected command: {}", err),
            reclaimed_bytes: 0,
            duration_ms: start.elapsed().as_millis(),
        };
    }

    let before_avail = get_disk_overview(Path::new("/"))
        .map(|d| d.available_bytes)
        .unwrap_or(0);

    let output = Command::new("/bin/zsh")
        .arg("-c")
        .arg(&action.command)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();

    let after_avail = get_disk_overview(Path::new("/"))
        .map(|d| d.available_bytes)
        .unwrap_or(before_avail);

    let reclaimed_bytes = (after_avail as i64).saturating_sub(before_avail as i64);

    match output {
        Ok(out) => ActionExecutionResult {
            action_id: action.id.clone(),
            success: out.status.success(),
            exit_code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).trim().to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            reclaimed_bytes,
            duration_ms: start.elapsed().as_millis(),
        },
        Err(err) => ActionExecutionResult {
            action_id: action.id.clone(),
            success: false,
            exit_code: None,
            stdout: String::new(),
            stderr: format!("Failed to execute command: {}", err),
            reclaimed_bytes: 0,
            duration_ms: start.elapsed().as_millis(),
        },
    }
}

/// Reveal a file or folder in macOS Finder (`open -R`).
pub fn reveal_in_finder(path: &Path) -> Result<()> {
    Command::new("open")
        .arg("-R")
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(())
}

/// Open macOS System Settings directly to Privacy & Security → Full Disk Access.
pub fn open_full_disk_access_settings() -> Result<()> {
    Command::new("open")
        .arg("x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_catastrophic_commands() {
        assert!(validate_command_safety("rm -rf /").is_err());
        assert!(validate_command_safety("rm -rf ~").is_err());
        assert!(validate_command_safety("rm -rf $HOME/*").is_err());
        assert!(validate_command_safety("rm -rf ~/Library").is_err());
        assert!(validate_command_safety("diskutil eraseDisk APFS Test /dev/disk0").is_err());
    }

    #[test]
    fn allows_safe_targeted_commands() {
        assert!(validate_command_safety("brew cleanup --prune=all").is_ok());
        assert!(validate_command_safety("rm -rf ~/Library/Developer/Xcode/DerivedData/*").is_ok());
        assert!(validate_command_safety("xcrun simctl delete unavailable").is_ok());
    }

    #[test]
    fn blocks_deleting_umbrella_paths() {
        assert!(validate_path_deletable(Path::new("/")).is_err());
        assert!(validate_path_deletable(Path::new("/Applications")).is_err());
        assert!(validate_path_deletable(Path::new("/Applications/Spotify.app")).is_ok());
    }
}
