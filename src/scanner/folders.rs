use crate::scanner::disk::{days_since_modified, path_disk_usage};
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

/// Scan immediate children (directories & files) of `root` in parallel and sort by size descending.
pub fn scan_folder_children(root: &Path, cancel: &AtomicBool) -> Vec<FolderEntry> {
    let Ok(rd) = std::fs::read_dir(root) else {
        return Vec::new();
    };

    let skip_root_names: &[&str] = if root == Path::new("/") {
        &["dev", "Volumes", "System", "cores", "net", "home"]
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
            if skip_root_names.contains(&name.as_str()) {
                return None;
            }
            Some((name, entry.path(), ft.is_dir()))
        })
        .collect();

    let mut results: Vec<FolderEntry> = items
        .into_par_iter()
        .filter_map(|(name, path, is_dir)| {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            let (bytes, file_count) = path_disk_usage(&path, cancel);
            if bytes == 0 {
                return None;
            }
            let last_modified_days = days_since_modified(&path);
            Some(FolderEntry {
                name,
                path,
                bytes,
                file_count,
                is_dir,
                last_modified_days,
            })
        })
        .collect();

    results.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    results
}

/// Scan notable high-impact subdirectories inside `~/Library` and top large folders
/// so the AI has concrete leaf-level visibility for recommendations.
pub fn scan_notable_subfolders(root: &Path, top_folders: &[FolderEntry], cancel: &AtomicBool) -> Vec<FolderEntry> {
    let mut sub_roots: Vec<PathBuf> = top_folders
        .iter()
        .filter(|f| f.is_dir && f.bytes >= 500_000_000) // >= 500 MB
        .take(6)
        .map(|f| f.path.clone())
        .collect();

    // Always inspect ~/Library/Application Support and ~/Library/Caches children if home is root
    if let Some(home) = dirs::home_dir() {
        if root == home {
            for extra in [
                home.join("Library/Application Support"),
                home.join("Library/Caches"),
                home.join("Library/Developer"),
            ] {
                if extra.exists() && !sub_roots.contains(&extra) {
                    sub_roots.push(extra);
                }
            }
        }
    }

    let mut all_subs = Vec::new();
    for sr in sub_roots {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let children = scan_folder_children(&sr, cancel);
        for child in children.into_iter().take(10) {
            if child.bytes >= 100_000_000 {
                // >= 100 MB
                all_subs.push(child);
            }
        }
    }

    all_subs.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    all_subs.dedup_by(|a, b| a.path == b.path);
    all_subs.truncate(30);
    all_subs
}

/// Scan known macOS & developer cache locations in parallel.
pub fn scan_known_caches(cancel: &AtomicBool) -> Vec<CacheEntry> {
    let Some(home) = dirs::home_dir() else {
        return Vec::new();
    };

    let existing: Vec<(&KnownCacheSpec, PathBuf)> = KNOWN_MACOS_CACHES
        .iter()
        .filter_map(|spec| {
            let p = home.join(spec.rel_path);
            if p.exists() {
                Some((spec, p))
            } else {
                None
            }
        })
        .collect();

    let mut entries: Vec<CacheEntry> = existing
        .into_par_iter()
        .filter_map(|(spec, path)| {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            let (bytes, file_count) = path_disk_usage(&path, cancel);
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
