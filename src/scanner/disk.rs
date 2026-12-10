use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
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
/// Uses `st_blocks * 512` (accurate on APFS for sparse files and iCloud dataless stubs)
/// and deduplicates hardlinks via `(st_dev, st_ino)`.
pub fn path_disk_usage(path: &Path, cancel: &AtomicBool) -> (u64, u64) {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return (0, 0),
    };

    if meta.file_type().is_symlink() {
        return (0, 0);
    }

    if !meta.is_dir() {
        return (meta.blocks().saturating_mul(512), 1);
    }

    let mut total_bytes: u64 = 0;
    let mut file_count: u64 = 0;
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();

    let walker = WalkDir::new(path)
        .follow_links(false)
        .same_file_system(true);

    for (idx, entry) in walker.into_iter().enumerate() {
        if idx % 256 == 0 && cancel.load(Ordering::Relaxed) {
            break;
        }
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        if entry.path_is_symlink() {
            continue;
        }
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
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
        total_bytes = total_bytes.saturating_add(meta.blocks().saturating_mul(512));
        file_count += 1;
    }

    (total_bytes, file_count)
}

/// Return whole days elapsed since `path` was last modified, if readable.
pub fn days_since_modified(path: &Path) -> Option<u64> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    let elapsed = modified.elapsed().ok()?;
    Some(elapsed.as_secs() / 86_400)
}
