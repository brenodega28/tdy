use crate::scanner::disk::{
    LargeFile, SubtreeCache, UsageStats, days_since_modified, effective_home_dir,
    path_disk_usage_cached, path_disk_usage_detailed, push_large_file,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderEntry {
    pub name: String,
    pub path: PathBuf,
    pub bytes: u64,
    pub file_count: u64,
    pub is_dir: bool,
    #[serde(default)]
    pub last_modified_days: Option<u64>,
    #[serde(default)]
    pub denied_count: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub large_files: Vec<LargeFile>,
}

/// Largest files found anywhere beneath `children`, including the children that are files themselves.
pub fn largest_files_within(children: &[FolderEntry]) -> Vec<LargeFile> {
    let mut top = Vec::new();
    for child in children {
        if child.is_dir {
            for file in &child.large_files {
                push_large_file(&mut top, file.clone());
            }
        } else {
            push_large_file(
                &mut top,
                LargeFile {
                    path: child.path.clone(),
                    bytes: child.bytes,
                },
            );
        }
    }
    top
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheEntry {
    pub name: String,
    pub category: String,
    pub path: PathBuf,
    pub bytes: u64,
    pub file_count: u64,
    pub note: String,
}

struct KnownCacheSpec {
    name: &'static str,
    category: &'static str,
    rel_path: &'static str,
    note: &'static str,
}

const KNOWN_MACOS_CACHES: &[KnownCacheSpec] = &[
    KnownCacheSpec {
        name: "Xcode DerivedData",
        category: "Developer",
        rel_path: "Library/Developer/Xcode/DerivedData",
        note: "Build intermediates & indexes; safely regenerated on next build",
    },
    KnownCacheSpec {
        name: "Xcode Archives",
        category: "Developer",
        rel_path: "Library/Developer/Xcode/Archives",
        note: "Past app release archives; review before removing",
    },
    KnownCacheSpec {
        name: "Xcode iOS DeviceSupport",
        category: "Developer",
        rel_path: "Library/Developer/Xcode/iOS DeviceSupport",
        note: "Debug symbols for older iOS versions; re-downloaded if needed",
    },
    KnownCacheSpec {
        name: "CoreSimulator (iOS Simulators)",
        category: "Developer",
        rel_path: "Library/Developer/CoreSimulator",
        note: "Simulator runtimes & devices; use `xcrun simctl delete unavailable`",
    },
    KnownCacheSpec {
        name: "Homebrew Cache",
        category: "Developer",
        rel_path: "Library/Caches/Homebrew",
        note: "Downloaded Homebrew bottles & archives; run `brew cleanup --prune=all`",
    },
    KnownCacheSpec {
        name: "Cargo Registry Cache",
        category: "Developer",
        rel_path: ".cargo/registry",
        note: "Downloaded Rust crate sources & archives; re-fetched on build",
    },
    KnownCacheSpec {
        name: "Cargo Git Checkouts",
        category: "Developer",
        rel_path: ".cargo/git",
        note: "Cached Rust git dependencies",
    },
    KnownCacheSpec {
        name: "Rustup Toolchains",
        category: "Developer",
        rel_path: ".rustup",
        note: "Installed Rust toolchains & docs; prune old toolchains with `rustup toolchain list`",
    },
    KnownCacheSpec {
        name: "npm Cache",
        category: "Developer",
        rel_path: ".npm",
        note: "npm package download cache; clean with `npm cache clean --force`",
    },
    KnownCacheSpec {
        name: "pnpm Store",
        category: "Developer",
        rel_path: "Library/pnpm/store",
        note: "pnpm global store; prune with `pnpm store prune`",
    },
    KnownCacheSpec {
        name: "pnpm Cache",
        category: "Developer",
        rel_path: "Library/Caches/pnpm",
        note: "pnpm metadata & download cache",
    },
    KnownCacheSpec {
        name: "Yarn Cache",
        category: "Developer",
        rel_path: "Library/Caches/Yarn",
        note: "Yarn package cache; clean with `yarn cache clean`",
    },
    KnownCacheSpec {
        name: "Bun Cache",
        category: "Developer",
        rel_path: ".bun/install/cache",
        note: "Bun package cache; clean with `bun pm cache rm`",
    },
    KnownCacheSpec {
        name: "pip Cache",
        category: "Developer",
        rel_path: "Library/Caches/pip",
        note: "Python pip wheels & downloads; clean with `pip cache purge`",
    },
    KnownCacheSpec {
        name: "uv Cache",
        category: "Developer",
        rel_path: ".cache/uv",
        note: "uv Python package cache; clean with `uv cache prune`",
    },
    KnownCacheSpec {
        name: "Poetry Cache",
        category: "Developer",
        rel_path: "Library/Caches/pypoetry",
        note: "Poetry package & virtualenv cache",
    },
    KnownCacheSpec {
        name: "Go Module Cache",
        category: "Developer",
        rel_path: "go/pkg/mod",
        note: "Go modules; clean with `go clean -modcache`",
    },
    KnownCacheSpec {
        name: "Go Build Cache",
        category: "Developer",
        rel_path: "Library/Caches/go-build",
        note: "Go compiler build cache; clean with `go clean -cache`",
    },
    KnownCacheSpec {
        name: "Gradle Caches",
        category: "Developer",
        rel_path: ".gradle/caches",
        note: "Gradle dependency & build caches",
    },
    KnownCacheSpec {
        name: "Maven Repository",
        category: "Developer",
        rel_path: ".m2/repository",
        note: "Downloaded Maven artifacts",
    },
    KnownCacheSpec {
        name: "CocoaPods Cache",
        category: "Developer",
        rel_path: "Library/Caches/CocoaPods",
        note: "CocoaPods cache; clean with `pod cache clean --all`",
    },
    KnownCacheSpec {
        name: "Docker Desktop Disk Image",
        category: "Containers",
        rel_path: "Library/Containers/com.docker.docker/Data",
        note: "Docker VM disk; prune with `docker system prune -af`",
    },
    KnownCacheSpec {
        name: "Docker Group Container",
        category: "Containers",
        rel_path: "Library/Group Containers/group.com.docker",
        note: "Docker Desktop shared container data; prune with `docker system prune -af`",
    },
    KnownCacheSpec {
        name: "OrbStack VMs & Containers",
        category: "Containers",
        rel_path: ".orbstack",
        note: "OrbStack Linux VMs & Docker images; prune via `docker system prune -af` or OrbStack",
    },
    KnownCacheSpec {
        name: "Colima Container VMs",
        category: "Containers",
        rel_path: ".colima",
        note: "Colima container VM disk images",
    },
    KnownCacheSpec {
        name: "HuggingFace Cache",
        category: "AI Models",
        rel_path: ".cache/huggingface",
        note: "Downloaded ML/LLM weights & tokenizers",
    },
    KnownCacheSpec {
        name: "Ollama Models",
        category: "AI Models",
        rel_path: ".ollama/models",
        note: "Local Ollama LLM models; manage with `ollama list` / `ollama rm`",
    },
    KnownCacheSpec {
        name: "LM Studio Models",
        category: "AI Models",
        rel_path: ".lmstudio/models",
        note: "Local GGUF/MLX models",
    },
    KnownCacheSpec {
        name: "Trash",
        category: "macOS",
        rel_path: ".Trash",
        note: "Deleted items still occupying disk space",
    },
    KnownCacheSpec {
        name: "User Caches (All)",
        category: "macOS",
        rel_path: "Library/Caches",
        note: "Aggregate macOS app caches; clear selectively rather than all at once",
    },
    KnownCacheSpec {
        name: "User Logs",
        category: "macOS",
        rel_path: "Library/Logs",
        note: "Application & crash logs",
    },
    KnownCacheSpec {
        name: "iOS Device Backups",
        category: "macOS",
        rel_path: "Library/Application Support/MobileSync/Backup",
        note: "Local iPhone/iPad backups; remove old ones via Finder or carefully",
    },
    KnownCacheSpec {
        name: "Mail Downloads",
        category: "macOS",
        rel_path: "Library/Containers/com.apple.mail/Data/Library/Mail Downloads",
        note: "Cached Apple Mail attachments",
    },
    KnownCacheSpec {
        name: "Downloads Folder",
        category: "User Files",
        rel_path: "Downloads",
        note: "Often accumulates old installers (.dmg/.pkg) and archives",
    },
];

const KNOWN_SYSTEM_CACHES: &[KnownCacheSpec] = &[
    KnownCacheSpec {
        name: "System CoreSimulator Runtimes",
        category: "Developer",
        rel_path: "/Library/Developer/CoreSimulator",
        note: "System-wide Xcode simulator images; manage with `xcrun simctl runtime list`",
    },
    KnownCacheSpec {
        name: "System Caches (/Library/Caches)",
        category: "System",
        rel_path: "/Library/Caches",
        note: "System-wide caches shared across macOS services (may require sudo)",
    },
    KnownCacheSpec {
        name: "macOS Staged Updates",
        category: "System",
        rel_path: "/Library/Updates",
        note: "Downloaded macOS software update payloads",
    },
    KnownCacheSpec {
        name: "macOS Swap & Sleepimage",
        category: "System",
        rel_path: "/private/var/vm",
        note: "Virtual memory swapfiles & sleepimage; automatically reclaimed on reboot",
    },
    KnownCacheSpec {
        name: "macOS Temp & App Caches (/var/folders)",
        category: "System",
        rel_path: "/private/var/folders",
        note: "macOS per-user temporary files & caches; safe items cleared on reboot",
    },
    KnownCacheSpec {
        name: "System Logs (/var/log)",
        category: "System",
        rel_path: "/private/var/log",
        note: "System daemon & diagnostic log files",
    },
];

/// Scan immediate children (directories & files) of `root` in parallel and sort by size descending.
pub fn scan_folder_children(root: &Path, cancel: &AtomicBool) -> Vec<FolderEntry> {
    scan_folder_children_with_denied(root, cancel, None).0
}

pub fn scan_folder_children_cached(
    root: &Path,
    cancel: &AtomicBool,
    cache: &SubtreeCache,
) -> Vec<FolderEntry> {
    scan_folder_children_with_denied(root, cancel, Some(cache)).0
}

fn measure(path: &Path, cancel: &AtomicBool, cache: Option<&SubtreeCache>) -> UsageStats {
    match cache {
        Some(cache) => path_disk_usage_cached(path, cancel, cache),
        None => path_disk_usage_detailed(path, cancel),
    }
}

/// Scan immediate children of `root` and also return sample paths that failed with PermissionDenied.
pub fn scan_folder_children_with_denied(
    root: &Path,
    cancel: &AtomicBool,
    cache: Option<&SubtreeCache>,
) -> (Vec<FolderEntry>, Vec<PathBuf>) {
    let rd = match std::fs::read_dir(root) {
        Ok(rd) => rd,
        Err(e) => {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                return (Vec::new(), vec![root.to_path_buf()]);
            }
            return (Vec::new(), Vec::new());
        }
    };

    let skip_names: &[&str] = if root == Path::new("/") {
        &[
            "dev", "Volumes", "cores", "net", "home", ".vol", ".nofollow", ".resolve",
        ]
    } else if root == Path::new("/System") {
        // Avoid double-counting `/System/Volumes/Data` (firmlinked at /Users, /Applications, /Library, etc.)
        &["Volumes"]
    } else {
        &[]
    };

    let items: Vec<(String, PathBuf, bool)> = rd
        .flatten()
        .filter_map(|entry| {
            let ft = entry.file_type().ok()?;
            if ft.is_symlink() {
                return None;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if skip_names.contains(&name.as_str()) {
                return None;
            }
            Some((name, entry.path(), ft.is_dir()))
        })
        .collect();

    let raw_results: Vec<(FolderEntry, Vec<PathBuf>)> = items
        .into_par_iter()
        .filter_map(|(name, path, is_dir)| {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            let stats = measure(&path, cancel, cache);
            if stats.bytes == 0 && stats.denied_count == 0 {
                return None;
            }
            let last_modified_days = days_since_modified(&path);
            Some((
                FolderEntry {
                    name,
                    path,
                    bytes: stats.bytes,
                    file_count: stats.file_count,
                    is_dir,
                    last_modified_days,
                    denied_count: stats.denied_count,
                    large_files: stats.large_files,
                },
                stats.sample_denied,
            ))
        })
        .collect();

    let mut results = Vec::with_capacity(raw_results.len());
    let mut sample_denied = Vec::new();
    for (entry, denied) in raw_results {
        results.push(entry);
        for p in denied {
            if sample_denied.len() < 12 && !sample_denied.contains(&p) {
                sample_denied.push(p);
            }
        }
    }

    results.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    (results, sample_denied)
}

/// Scan notable high-impact subdirectories inside system folders, `~/Library`, and top large folders
/// so the AI has concrete leaf-level visibility for recommendations.
pub fn notable_extra_roots(root: &Path) -> Vec<PathBuf> {
    let mut extras = Vec::new();
    if root == Path::new("/") {
        extras.extend([
            PathBuf::from("/Library/Developer"),
            PathBuf::from("/Library/Application Support"),
            PathBuf::from("/Library/Caches"),
            PathBuf::from("/private/var"),
            PathBuf::from("/opt"),
        ]);
    }
    if let Some(home) = effective_home_dir() {
        if root == home || root == Path::new("/") {
            extras.extend([
                home.clone(),
                home.join("Library/Application Support"),
                home.join("Library/Caches"),
                home.join("Library/Developer"),
            ]);
        }
    }
    extras
}

pub fn scan_notable_subfolders(
    root: &Path,
    top_folders: &[FolderEntry],
    cancel: &AtomicBool,
    cache: &SubtreeCache,
) -> Vec<FolderEntry> {
    let mut sub_roots: Vec<PathBuf> = top_folders
        .iter()
        .filter(|f| f.is_dir && f.bytes >= 500_000_000) // >= 500 MB
        .take(6)
        .map(|f| f.path.clone())
        .collect();

    for extra in notable_extra_roots(root) {
        if extra.exists() && !sub_roots.contains(&extra) {
            sub_roots.push(extra);
        }
    }

    let mut all_subs = Vec::new();
    for sr in sub_roots {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let children = scan_folder_children_cached(&sr, cancel, cache);
        for child in children.into_iter().take(10) {
            if child.bytes >= 100_000_000 {
                // >= 100 MB
                all_subs.push(child);
            }
        }
    }

    all_subs.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    all_subs.dedup_by(|a, b| a.path == b.path);
    all_subs.truncate(35);
    all_subs
}

/// Scan known macOS & developer cache locations (both user and system) in parallel.
pub fn scan_known_caches(cancel: &AtomicBool, cache: &SubtreeCache) -> Vec<CacheEntry> {
    let mut existing: Vec<(&KnownCacheSpec, PathBuf)> = Vec::new();

    if let Some(home) = effective_home_dir() {
        for spec in KNOWN_MACOS_CACHES {
            let p = home.join(spec.rel_path);
            if p.exists() {
                existing.push((spec, p));
            }
        }
    }

    for spec in KNOWN_SYSTEM_CACHES {
        let p = PathBuf::from(spec.rel_path);
        if p.exists() {
            existing.push((spec, p));
        }
    }

    let mut entries: Vec<CacheEntry> = existing
        .into_par_iter()
        .filter_map(|(spec, path)| {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            let UsageStats {
                bytes, file_count, ..
            } = path_disk_usage_cached(&path, cancel, cache);
            if bytes < 1_000_000 {
                // Ignore < 1 MB
                return None;
            }
            Some(CacheEntry {
                name: spec.name.to_string(),
                category: spec.category.to_string(),
                path,
                bytes,
                file_count,
                note: spec.note.to_string(),
            })
        })
        .collect();

    entries.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    entries
}
