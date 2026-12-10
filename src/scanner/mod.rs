pub mod apps;
pub mod disk;
pub mod folders;

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

pub use apps::AppEntry;
use disk::SubtreeCache;
pub use disk::{
    DiskOverview, LargeFile, PermissionStatus, effective_home_dir, get_disk_overview,
    list_apfs_local_snapshots, probe_permissions,
};
pub use folders::{CacheEntry, FolderEntry, largest_files_within, scan_folder_children};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub scanned_at: DateTime<Utc>,
    pub scan_root: PathBuf,
    pub duration_ms: u128,
    pub disk: DiskOverview,
    pub apps: Vec<AppEntry>,
    pub folders: Vec<FolderEntry>,
    pub notable_subfolders: Vec<FolderEntry>,
    pub caches: Vec<CacheEntry>,
    #[serde(default)]
    pub permissions: PermissionStatus,
    #[serde(default)]
    pub apfs_snapshots: Vec<String>,
    #[serde(default)]
    pub unaccounted_bytes: u64,
    #[serde(skip)]
    pub preloaded_folders: HashMap<PathBuf, Vec<FolderEntry>>,
}

#[derive(Debug, Clone)]
pub enum ScanStage {
    DiskOverview,
    Apps,
    Folders,
    Caches,
    Subfolders,
    Done,
}

impl ScanStage {
    pub fn label(&self) -> &'static str {
        match self {
            ScanStage::DiskOverview => "Reading macOS disk capacity & permissions...",
            ScanStage::Apps => "Scanning macOS apps & ~/Library footprints...",
            ScanStage::Folders => "Analyzing system & user folders...",
            ScanStage::Caches => "Inspecting system, macOS & developer caches...",
            ScanStage::Subfolders => "Drilling into top space-consuming subfolders...",
            ScanStage::Done => "Scan complete",
        }
    }

    pub fn step_index(&self) -> usize {
        match self {
            ScanStage::DiskOverview => 1,
            ScanStage::Apps => 2,
            ScanStage::Folders => 3,
            ScanStage::Caches => 4,
            ScanStage::Subfolders => 5,
            ScanStage::Done => 5,
        }
    }

    pub fn total_steps() -> usize {
        5
    }

    /// Approximate `(start, end)` fraction in `[0.0, 1.0]` for progress estimation.
    pub fn progress_range(&self) -> (f64, f64) {
        match self {
            ScanStage::DiskOverview => (0.02, 0.08),
            ScanStage::Apps => (0.08, 0.28),
            ScanStage::Folders => (0.28, 0.74),
            ScanStage::Caches => (0.74, 0.88),
            ScanStage::Subfolders => (0.88, 0.98),
            ScanStage::Done => (1.0, 1.0),
        }
    }
}

/// Run a full macOS storage scan, reporting progress stages via `on_stage`.
pub fn run_full_scan<F>(
    scan_root: &Path,
    cancel: &AtomicBool,
    mut on_stage: F,
) -> Result<ScanReport>
where
    F: FnMut(ScanStage),
{
    let start = Instant::now();

    on_stage(ScanStage::DiskOverview);
    let disk = get_disk_overview(Path::new("/"))?;
    let mut permissions = probe_permissions();
    let apfs_snapshots = list_apfs_local_snapshots();

    on_stage(ScanStage::Apps);
    let apps = if cancel.load(Ordering::Relaxed) {
        Vec::new()
    } else {
        apps::scan_apps(cancel)
    };

    on_stage(ScanStage::Folders);
    let subtree_cache = SubtreeCache::new(scan_root, folders::notable_extra_roots(scan_root));
    let (folders, sample_denied) = if cancel.load(Ordering::Relaxed) {
        (Vec::new(), Vec::new())
    } else {
        folders::scan_folder_children_with_denied(scan_root, cancel, Some(&subtree_cache))
    };

    permissions.total_denied_paths = folders.iter().map(|f| f.denied_count).sum();
    permissions.sample_denied_paths = sample_denied;

    // Pre-cache `/Users` children when scanning `/` so Big Folders can auto-expand `/Users`.
    let mut preloaded_folders = HashMap::new();
    if scan_root == Path::new("/") && !cancel.load(Ordering::Relaxed) {
        let users_dir = PathBuf::from("/Users");
        if users_dir.is_dir() {
            let users_children = folders::scan_folder_children_cached(&users_dir, cancel, &subtree_cache);
            if !users_children.is_empty() {
                preloaded_folders.insert(users_dir, users_children);
            }
        }
    }

    let scanned_root_bytes: u64 = folders.iter().map(|f| f.bytes).sum();
    let unaccounted_bytes = if scan_root == Path::new("/") {
        disk.used_bytes.saturating_sub(scanned_root_bytes)
    } else {
        0
    };

    on_stage(ScanStage::Caches);
    let caches = if cancel.load(Ordering::Relaxed) {
        Vec::new()
    } else {
        folders::scan_known_caches(cancel, &subtree_cache)
    };

    on_stage(ScanStage::Subfolders);
    let notable_subfolders = if cancel.load(Ordering::Relaxed) {
        Vec::new()
    } else {
        folders::scan_notable_subfolders(scan_root, &folders, cancel, &subtree_cache)
    };

    on_stage(ScanStage::Done);

    Ok(ScanReport {
        scanned_at: Utc::now(),
        scan_root: scan_root.to_path_buf(),
        duration_ms: start.elapsed().as_millis(),
        disk,
        apps,
        folders,
        notable_subfolders,
        caches,
        permissions,
        apfs_snapshots,
        unaccounted_bytes,
        preloaded_folders,
    })
}
