use crate::scanner::disk::{days_since_modified, effective_home_dir, path_disk_usage};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LocationKind {
    Bundle,
    AppSupport,
    Container,
    GroupContainer,
    Cache,
    Logs,
    SavedState,
    WebKit,
    HttpStorage,
}

impl LocationKind {
    pub fn label(&self) -> &'static str {
        match self {
            LocationKind::Bundle => "App Bundle",
            LocationKind::AppSupport => "App Support",
            LocationKind::Container => "Container",
            LocationKind::GroupContainer => "Group Container",
            LocationKind::Cache => "Cache",
            LocationKind::Logs => "Logs",
            LocationKind::SavedState => "Saved State",
            LocationKind::WebKit => "WebKit",
            LocationKind::HttpStorage => "HTTP Storage",
        }
    }

    pub fn is_cache_like(&self) -> bool {
        matches!(
            self,
            LocationKind::Cache
                | LocationKind::Logs
                | LocationKind::SavedState
                | LocationKind::WebKit
                | LocationKind::HttpStorage
        )
    }

    pub fn is_support_like(&self) -> bool {
        matches!(
            self,
            LocationKind::AppSupport | LocationKind::Container | LocationKind::GroupContainer
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppLocation {
    pub kind: LocationKind,
    pub path: PathBuf,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppEntry {
    pub name: String,
    pub bundle_id: Option<String>,
    pub version: Option<String>,
    pub bundle_path: PathBuf,
    pub bundle_bytes: u64,
    pub support_bytes: u64,
    pub cache_bytes: u64,
    pub total_bytes: u64,
    pub locations: Vec<AppLocation>,
    #[serde(default)]
    pub last_modified_days: Option<u64>,
}

struct DiscoveredApp {
    name: String,
    bundle_id: Option<String>,
    version: Option<String>,
    bundle_path: PathBuf,
    aliases: Vec<String>,
}

/// Discover installed `.app` bundles under `/Applications` and `~/Applications`
/// and account for their associated `~/Library/*` data and caches.
pub fn scan_apps(cancel: &AtomicBool) -> Vec<AppEntry> {
    let mut app_roots = vec![PathBuf::from("/Applications")];
    if let Some(home) = effective_home_dir() {
        let user_apps = home.join("Applications");
        if user_apps.exists() {
            app_roots.push(user_apps);
        }
    }

    let mut discovered = Vec::new();
    let mut seen_bundles = HashSet::new();

    for root in &app_roots {
        collect_app_bundles(root, 0, &mut seen_bundles, &mut discovered);
    }

    // Build an index of ~/Library subdirectories so we can associate them with apps
    // without walking the same directory repeatedly.
    let library_candidates = index_library_dirs();
    let mut claimed_paths: HashSet<PathBuf> = HashSet::new();

    // Map each discovered app to its candidate paths (bundle + matched Library paths).
    let app_jobs: Vec<(DiscoveredApp, Vec<(LocationKind, PathBuf)>)> = discovered
        .into_iter()
        .map(|app| {
            let mut matched = Vec::new();
            for (kind, entry_name, full_path) in &library_candidates {
                if claimed_paths.contains(full_path) {
                    continue;
                }
                if matches_app(&app, *kind, entry_name) {
                    claimed_paths.insert(full_path.clone());
                    matched.push((*kind, full_path.clone()));
                }
            }
            // Add well-known nested paths (e.g. Google/Chrome, BraveSoftware/Brave-Browser)
            if let Some(home) = effective_home_dir() {
                for (kind, rel) in known_nested_paths(&app) {
                    let full = home.join(rel);
                    if full.exists() && !claimed_paths.contains(&full) {
                        claimed_paths.insert(full.clone());
                        matched.push((kind, full));
                    }
                }
            }
            (app, matched)
        })
        .collect();

    // Compute sizes in parallel across all apps.
    let mut entries: Vec<AppEntry> = app_jobs
        .into_par_iter()
        .filter_map(|(app, extra_paths)| {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            let (bundle_bytes, _) = path_disk_usage(&app.bundle_path, cancel);

            let mut locations = vec![AppLocation {
                kind: LocationKind::Bundle,
                path: app.bundle_path.clone(),
                bytes: bundle_bytes,
            }];

            let mut support_bytes: u64 = 0;
            let mut cache_bytes: u64 = 0;

            for (kind, path) in extra_paths {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let (bytes, _) = path_disk_usage(&path, cancel);
                if bytes == 0 {
                    continue;
                }
                if kind.is_support_like() {
                    support_bytes = support_bytes.saturating_add(bytes);
                } else if kind.is_cache_like() {
                    cache_bytes = cache_bytes.saturating_add(bytes);
                }
                locations.push(AppLocation { kind, path, bytes });
            }

            locations.sort_by(|a, b| b.bytes.cmp(&a.bytes));
            let last_modified_days = locations
                .iter()
                .filter_map(|loc| days_since_modified(&loc.path))
                .min();
            let total_bytes = bundle_bytes
                .saturating_add(support_bytes)
                .saturating_add(cache_bytes);

            Some(AppEntry {
                name: app.name,
                bundle_id: app.bundle_id,
                version: app.version,
                bundle_path: app.bundle_path,
                bundle_bytes,
                support_bytes,
                cache_bytes,
                total_bytes,
                locations,
                last_modified_days,
            })
        })
        .collect();

    entries.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes));
    entries
}

fn collect_app_bundles(
    dir: &Path,
    depth: usize,
    seen: &mut HashSet<PathBuf>,
    out: &mut Vec<DiscoveredApp>,
) {
    if depth > 2 {
        return;
    }
    let read_dir = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return,
    };

    for entry in read_dir.flatten() {
        let path = entry.path();
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(_) => continue,
        };
        if file_type.is_symlink() || !file_type.is_dir() {
            continue;
        }
        let is_app = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("app"))
            .unwrap_or(false);

        if is_app {
            let canonical = path.canonicalize().unwrap_or_else(|_| path.clone());
            if seen.insert(canonical) {
                out.push(read_app_metadata(path));
            }
        } else if depth < 2 {
            collect_app_bundles(&path, depth + 1, seen, out);
        }
    }
}

fn read_app_metadata(bundle_path: PathBuf) -> DiscoveredApp {
    let stem = bundle_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Unknown")
        .to_string();

    let plist_path = bundle_path.join("Contents/Info.plist");
    let mut name = stem.clone();
    let mut bundle_id: Option<String> = None;
    let mut version: Option<String> = None;

    if let Ok(plist::Value::Dictionary(dict)) = plist::Value::from_file(&plist_path) {
        if let Some(display) = dict
            .get("CFBundleDisplayName")
            .or_else(|| dict.get("CFBundleName"))
            .and_then(|v| v.as_string())
        {
            if !display.trim().is_empty() {
                name = display.trim().to_string();
            }
        }
        if let Some(id) = dict.get("CFBundleIdentifier").and_then(|v| v.as_string()) {
            if !id.trim().is_empty() {
                bundle_id = Some(id.trim().to_string());
            }
        }
        if let Some(ver) = dict
            .get("CFBundleShortVersionString")
            .or_else(|| dict.get("CFBundleVersion"))
            .and_then(|v| v.as_string())
        {
            if !ver.trim().is_empty() {
                version = Some(ver.trim().to_string());
            }
        }
    }

    let mut aliases = vec![name.clone(), stem];
    if let Some(ref bid) = bundle_id {
        for alias in extra_aliases_for_bundle_id(bid) {
            aliases.push((*alias).to_string());
        }
    }
    aliases.sort();
    aliases.dedup();

    DiscoveredApp {
        name,
        bundle_id,
        version,
        bundle_path,
        aliases,
    }
}

fn extra_aliases_for_bundle_id(bundle_id: &str) -> &'static [&'static str] {
    match bundle_id {
        "com.microsoft.VSCode" => &["Code", "Visual Studio Code"],
        "com.microsoft.VSCodeInsiders" => &["Code - Insiders"],
        "com.todesktop.230313mzl4w4u92" => &["Cursor"],
        "com.tinyspeck.slackmacgap" => &["Slack"],
        "com.spotify.client" => &["Spotify"],
        "com.hnc.Discord" => &["discord"],
        "md.obsidian" => &["obsidian"],
        "com.docker.docker" => &["Docker Desktop", "Docker"],
        "com.figma.Desktop" => &["Figma"],
        "notion.id" => &["Notion"],
        "com.linear" => &["Linear"],
        "com.postmanlabs.mac" => &["Postman"],
        "org.mozilla.firefox" => &["Firefox"],
        "com.apple.dt.Xcode" => &["Xcode"],
        "com.googlecode.iterm2" => &["iTerm2"],
        "dev.warp.Warp-Stable" => &["Warp"],
        "net.whatsapp.WhatsApp" => &["WhatsApp"],
        "ru.keepcoder.Telegram" => &["Telegram"],
        "us.zoom.xos" => &["zoom.us"],
        _ => &[],
    }
}

fn known_nested_paths(app: &DiscoveredApp) -> Vec<(LocationKind, &'static str)> {
    match app.bundle_id.as_deref() {
        Some("com.google.Chrome") => vec![
            (LocationKind::AppSupport, "Library/Application Support/Google/Chrome"),
            (LocationKind::Cache, "Library/Caches/Google/Chrome"),
        ],
        Some("com.brave.Browser") => vec![
            (LocationKind::AppSupport, "Library/Application Support/BraveSoftware/Brave-Browser"),
            (LocationKind::Cache, "Library/Caches/BraveSoftware/Brave-Browser"),
        ],
        Some("com.microsoft.edgemac") => vec![
            (LocationKind::AppSupport, "Library/Application Support/Microsoft Edge"),
            (LocationKind::Cache, "Library/Caches/Microsoft Edge"),
        ],
        Some("com.apple.dt.Xcode") => vec![
            (LocationKind::AppSupport, "Library/Developer/Xcode"),
        ],
        _ => Vec::new(),
    }
}

fn index_library_dirs() -> Vec<(LocationKind, String, PathBuf)> {
    let Some(home) = effective_home_dir() else {
        return Vec::new();
    };
    let lib = home.join("Library");
    let sources = [
        (LocationKind::AppSupport, lib.join("Application Support")),
        (LocationKind::Cache, lib.join("Caches")),
        (LocationKind::Container, lib.join("Containers")),
        (LocationKind::GroupContainer, lib.join("Group Containers")),
        (LocationKind::Logs, lib.join("Logs")),
        (LocationKind::SavedState, lib.join("Saved Application State")),
        (LocationKind::WebKit, lib.join("WebKit")),
        (LocationKind::HttpStorage, lib.join("HTTPStorages")),
    ];

    let mut out = Vec::new();
    for (kind, dir) in sources {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let path = entry.path();
            if path.is_symlink() {
                continue;
            }
            out.push((kind, name, path));
        }
    }
    out
}

fn normalize(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

fn matches_app(app: &DiscoveredApp, kind: LocationKind, entry_name: &str) -> bool {
    let entry_lower = entry_name.to_ascii_lowercase();

    if let Some(ref bid) = app.bundle_id {
        let bid_lower = bid.to_ascii_lowercase();
        if entry_lower == bid_lower {
            return true;
        }
        if kind == LocationKind::SavedState
            && entry_lower == format!("{}.savedstate", bid_lower)
        {
            return true;
        }
        if kind == LocationKind::GroupContainer {
            // e.g. "UBF8T346G9.com.microsoft.teams" or "group.com.apple.notes"
            if entry_lower.ends_with(&format!(".{}", bid_lower))
                || entry_lower.contains(&bid_lower)
            {
                return true;
            }
        }
        if entry_lower.starts_with(&format!("{}.", bid_lower)) {
            return true;
        }
    }

    // Avoid matching generic short names in Containers/Group Containers
    if matches!(
        kind,
        LocationKind::Container | LocationKind::GroupContainer | LocationKind::SavedState
    ) {
        return false;
    }

    let entry_norm = normalize(entry_name);
    if entry_norm.len() < 3 {
        return false;
    }

    // Avoid claiming umbrella vendor dirs (like "Apple", "Google", "Microsoft") for a single app
    const UMBRELLA_DIRS: &[&str] = &[
        "apple",
        "google",
        "microsoft",
        "adobe",
        "jetbrains",
        "bravesoftware",
        "mozilla",
        "cloudkit",
        "comapple",
    ];
    if UMBRELLA_DIRS.contains(&entry_norm.as_str()) {
        return false;
    }

    for alias in &app.aliases {
        if entry_lower == alias.to_ascii_lowercase() {
            return true;
        }
        let alias_norm = normalize(alias);
        if alias_norm.len() >= 4 && entry_norm == alias_norm {
            return true;
        }
    }

    false
}

