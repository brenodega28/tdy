use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::CString;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskOverview {
    pub mount_point: PathBuf,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
}

impl DiskOverview {
    pub fn used_percent(&self) -> f64 {
        if self.total_bytes == 0 {
            0.0
        } else {
            (self.used_bytes as f64 / self.total_bytes as f64) * 100.0
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct UsageStats {
    pub bytes: u64,
    pub file_count: u64,
    pub denied_count: u64,
    pub sample_denied: Vec<PathBuf>,
    pub large_files: Vec<LargeFile>,
}

pub const LARGE_FILE_MIN_BYTES: u64 = 500_000_000;
pub const LARGE_FILES_PER_ENTRY: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LargeFile {
    pub path: PathBuf,
    pub bytes: u64,
}

/// Insert `file` into `top`, keeping it sorted descending and capped at `LARGE_FILES_PER_ENTRY`.
pub fn push_large_file(top: &mut Vec<LargeFile>, file: LargeFile) {
    if file.bytes < LARGE_FILE_MIN_BYTES || top.iter().any(|f| f.path == file.path) {
        return;
    }
    let pos = top.partition_point(|f| f.bytes >= file.bytes);
    if pos >= LARGE_FILES_PER_ENTRY {
        return;
    }
    top.insert(pos, file);
    top.truncate(LARGE_FILES_PER_ENTRY);
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PermissionStatus {
    pub is_root: bool,
    pub has_full_disk_access: bool,
    pub total_denied_paths: u64,
    pub sample_denied_paths: Vec<PathBuf>,
}

/// Resolve the real user's home directory, even when invoked via `sudo tdy`.
pub fn effective_home_dir() -> Option<PathBuf> {
    if let Ok(sudo_user) = std::env::var("SUDO_USER") {
        let trimmed = sudo_user.trim();
        if !trimmed.is_empty() && trimmed != "root" {
            let candidate = PathBuf::from("/Users").join(trimmed);
            if candidate.is_dir() {
                return Some(candidate);
            }
        }
    }
    dirs::home_dir()
}

/// Detect whether `tdy` is running as root and whether the host terminal has macOS Full Disk Access.
pub fn probe_permissions() -> PermissionStatus {
    let is_root = unsafe { libc::geteuid() == 0 };

    // `/Library/Application Support/com.apple.TCC` is the canonical macOS Full Disk Access check.
    // We also fall back to TCC-protected user folders if needed.
    let mut probe_paths = vec![PathBuf::from("/Library/Application Support/com.apple.TCC")];
    if let Some(home) = effective_home_dir() {
        probe_paths.push(home.join("Library/Safari"));
        probe_paths.push(home.join("Library/Mail"));
        probe_paths.push(home.join("Library/Messages"));
        probe_paths.push(home.join(".Trash"));
    }

    let mut saw_allowed = false;
    let mut saw_denied = false;
    for path in probe_paths {
        match std::fs::read_dir(&path) {
            Ok(_) => saw_allowed = true,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                saw_denied = true;
                break;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(_) => {}
        }
    }

    PermissionStatus {
        is_root,
        has_full_disk_access: saw_allowed && !saw_denied,
        total_denied_paths: 0,
        sample_denied_paths: Vec::new(),
    }
}

/// List APFS local snapshots (Time Machine / macOS update snapshots) on `/`.
pub fn list_apfs_local_snapshots() -> Vec<String> {
    let Ok(output) = Command::new("tmutil")
        .args(["listlocalsnapshots", "/"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("com.apple."))
        .map(ToString::to_string)
        .collect()
}

/// Skip macOS virtual/external/duplicate mount points so scanning `/` never double-counts
/// APFS firmlinks (`/System/Volumes/Data`) or hangs on `/dev` or external `/Volumes`.
pub fn should_skip_system_mount(entry_path: &Path, walk_root: &Path) -> bool {
    if entry_path == walk_root {
        return false;
    }
    matches!(
        entry_path.to_str(),
        Some(
            "/dev"
                | "/Volumes"
                | "/System/Volumes"
                | "/net"
                | "/home"
                | "/cores"
                | "/.vol"
                | "/.nofollow"
                | "/.resolve"
        )
    )
}

/// Query filesystem capacity and free space using `statvfs`.
pub fn get_disk_overview(path: &Path) -> Result<DiskOverview> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .context("Invalid path containing interior NUL byte")?;

    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(anyhow::anyhow!(
            "statvfs failed for {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }

    let block_size = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };

    let total_bytes = (stat.f_blocks as u64).saturating_mul(block_size);
    let available_bytes = (stat.f_bavail as u64).saturating_mul(block_size);
    let used_bytes = total_bytes.saturating_sub(available_bytes);

    Ok(DiskOverview {
        mount_point: path.to_path_buf(),
        total_bytes,
        used_bytes,
        available_bytes,
    })
}

/// Compute actual allocated physical disk usage (in bytes) and file count for a file or directory.
pub fn path_disk_usage(path: &Path, cancel: &AtomicBool) -> (u64, u64) {
    let stats = path_disk_usage_detailed(path, cancel);
    (stats.bytes, stats.file_count)
}

/// Compute allocated physical disk usage (`st_blocks * 512`), file count, and permission-denied
/// counts while deduplicating hardlinks via `(st_dev, st_ino)` and skipping duplicate APFS mounts.
pub fn path_disk_usage_detailed(path: &Path, cancel: &AtomicBool) -> UsageStats {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            let mut stats = UsageStats::default();
            if e.kind() == ErrorKind::PermissionDenied {
                stats.denied_count = 1;
                stats.sample_denied.push(path.to_path_buf());
            }
            return stats;
        }
    };

    if meta.file_type().is_symlink() {
        return UsageStats::default();
    }

    if !meta.is_dir() {
        return UsageStats {
            bytes: meta.blocks().saturating_mul(512),
            file_count: 1,
            ..UsageStats::default()
        };
    }

    let mut stats = UsageStats::default();
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();

    let walker = WalkDir::new(path)
        .follow_links(false)
        .same_file_system(true)
        .into_iter()
        .filter_entry(|e| !should_skip_system_mount(e.path(), path));

    for (idx, entry) in walker.enumerate() {
        if idx % 256 == 0 && cancel.load(Ordering::Relaxed) {
            break;
        }
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                if err
                    .io_error()
                    .is_some_and(|io| io.kind() == ErrorKind::PermissionDenied)
                {
                    stats.denied_count += 1;
                    if stats.sample_denied.len() < 8
                        && let Some(p) = err.path()
                    {
                        stats.sample_denied.push(p.to_path_buf());
                    }
                }
                continue;
            }
        };
        if entry.path_is_symlink() {
            continue;
        }
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(err) => {
                if err
                    .io_error()
                    .is_some_and(|io| io.kind() == ErrorKind::PermissionDenied)
                {
                    stats.denied_count += 1;
                    if stats.sample_denied.len() < 8 {
                        stats.sample_denied.push(entry.path().to_path_buf());
                    }
                }
                continue;
            }
        };
        if meta.is_dir() {
            continue;
        }
        if meta.nlink() > 1 {
            let key = (meta.dev(), meta.ino());
            if !seen_inodes.insert(key) {
                continue;
            }
        }
        let file_bytes = meta.blocks().saturating_mul(512);
        stats.bytes = stats.bytes.saturating_add(file_bytes);
        stats.file_count += 1;
        if file_bytes >= LARGE_FILE_MIN_BYTES {
            push_large_file(
                &mut stats.large_files,
                LargeFile {
                    path: entry.path().to_path_buf(),
                    bytes: file_bytes,
                },
            );
        }
    }

    stats
}

/// Return whole days elapsed since `path` was last modified, if readable.
pub fn days_since_modified(path: &Path) -> Option<u64> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    let elapsed = modified.elapsed().ok()?;
    Some(elapsed.as_secs() / 86_400)
}
