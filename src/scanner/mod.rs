pub mod apps;
pub mod disk;
pub mod folders;

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

pub use apps::AppEntry;
pub use disk::{DiskOverview, get_disk_overview};
pub use folders::{CacheEntry, FolderEntry, scan_folder_children};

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
            ScanStage::DiskOverview => "Reading macOS disk capacity...",
            ScanStage::Apps => "Scanning macOS apps & ~/Library footprints...",
            ScanStage::Folders => "Analyzing big folders...",
            ScanStage::Caches => "Inspecting developer & macOS caches...",
            ScanStage::Subfolders => "Drilling into top space-consuming subfolders...",
            ScanStage::Done => "Scan complete",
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

    on_stage(ScanStage::Apps);
    let apps = if cancel.load(Ordering::Relaxed) {
        Vec::new()
    } else {
        apps::scan_apps(cancel)
    };

    on_stage(ScanStage::Folders);
    let folders = if cancel.load(Ordering::Relaxed) {
        Vec::new()
    } else {
        folders::scan_folder_children(scan_root, cancel)
    };

    on_stage(ScanStage::Caches);
    let caches = if cancel.load(Ordering::Relaxed) {
        Vec::new()
    } else {
        folders::scan_known_caches(cancel)
    };

    on_stage(ScanStage::Subfolders);
    let notable_subfolders = if cancel.load(Ordering::Relaxed) {
        Vec::new()
    } else {
        folders::scan_notable_subfolders(scan_root, &folders, cancel)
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
    })
}
