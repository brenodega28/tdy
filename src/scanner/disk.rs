use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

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
    bulk::path_disk_usage_bulk(path, cancel, None)
}

pub struct SubtreeCache {
    scan_root: PathBuf,
    expanded: HashSet<PathBuf>,
    measured: Mutex<HashMap<PathBuf, UsageStats>>,
}

impl SubtreeCache {
    pub fn new(scan_root: &Path, expanded: impl IntoIterator<Item = PathBuf>) -> Self {
        Self {
            scan_root: scan_root.to_path_buf(),
            expanded: expanded.into_iter().collect(),
            measured: Mutex::new(HashMap::new()),
        }
    }

    fn records_children_of(&self, dir: &Path) -> bool {
        dir.parent() == Some(self.scan_root.as_path()) || self.expanded.contains(dir)
    }

    fn get(&self, path: &Path) -> Option<UsageStats> {
        self.measured.lock().ok()?.get(path).cloned()
    }

    fn insert(&self, path: PathBuf, stats: UsageStats) {
        if let Ok(mut measured) = self.measured.lock() {
            measured.entry(path).or_insert(stats);
        }
    }
}

pub fn path_disk_usage_cached(
    path: &Path,
    cancel: &AtomicBool,
    cache: &SubtreeCache,
) -> UsageStats {
    if let Some(stats) = cache.get(path) {
        return stats;
    }
    let stats = bulk::path_disk_usage_bulk(path, cancel, Some(cache));
    if !cancel.load(Ordering::Relaxed) {
        cache.insert(path.to_path_buf(), stats.clone());
    }
    stats
}

/// Return whole days elapsed since `path` was last modified, if readable.
pub fn days_since_modified(path: &Path) -> Option<u64> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    let elapsed = modified.elapsed().ok()?;
    Some(elapsed.as_secs() / 86_400)
}

mod bulk {
    use super::{LargeFile, SubtreeCache, UsageStats, push_large_file, should_skip_system_mount};
    use std::collections::HashSet;
    use std::ffi::CString;
    use std::io::ErrorKind;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::rc::Rc;
    use std::sync::atomic::{AtomicBool, Ordering};

    const ATTR_CMN_ERROR: libc::attrgroup_t = 0x2000_0000;
    const VDIR: u32 = 2;
    const VLNK: u32 = 5;
    const BUFFER_BYTES: usize = 256 * 1024;
    const MAX_SAMPLE_DENIED: usize = 8;

    struct Entry<'a> {
        name: &'a [u8],
        object_type: u32,
        file_id: u64,
        link_count: u32,
        alloc_bytes: u64,
        error: u32,
    }

    struct Cursor<'a> {
        bytes: &'a [u8],
        pos: usize,
    }

    impl<'a> Cursor<'a> {
        fn u32(&mut self) -> u32 {
            let v = u32::from_ne_bytes(self.bytes[self.pos..self.pos + 4].try_into().unwrap());
            self.pos += 4;
            v
        }

        fn u64(&mut self) -> u64 {
            let v = u64::from_ne_bytes(self.bytes[self.pos..self.pos + 8].try_into().unwrap());
            self.pos += 8;
            v
        }

        fn attr_reference(&mut self) -> &'a [u8] {
            let start = self.pos;
            let offset = i32::from_ne_bytes(self.bytes[start..start + 4].try_into().unwrap());
            let length = self.u32_at(start + 4) as usize;
            self.pos += 8;
            let data_start = (start as isize + offset as isize) as usize;
            let raw = &self.bytes[data_start..data_start + length];
            raw.strip_suffix(&[0]).unwrap_or(raw)
        }

        fn u32_at(&self, at: usize) -> u32 {
            u32::from_ne_bytes(self.bytes[at..at + 4].try_into().unwrap())
        }
    }

    fn parse_entry(record: &[u8]) -> Entry<'_> {
        let mut cursor = Cursor {
            bytes: record,
            pos: 4,
        };
        let common = cursor.u32();
        let _volume = cursor.u32();
        let _directory = cursor.u32();
        let file = cursor.u32();
        let _fork = cursor.u32();

        let error = if common & ATTR_CMN_ERROR != 0 {
            cursor.u32()
        } else {
            0
        };
        let name = if common & libc::ATTR_CMN_NAME != 0 {
            cursor.attr_reference()
        } else {
            &[]
        };
        let object_type = if common & libc::ATTR_CMN_OBJTYPE != 0 {
            cursor.u32()
        } else {
            0
        };
        let file_id = if common & libc::ATTR_CMN_FILEID != 0 {
            cursor.u64()
        } else {
            0
        };
        let link_count = if file & libc::ATTR_FILE_LINKCOUNT != 0 {
            cursor.u32()
        } else {
            1
        };
        let alloc_bytes = if file & libc::ATTR_FILE_ALLOCSIZE != 0 {
            cursor.u64()
        } else {
            0
        };

        Entry {
            name,
            object_type,
            file_id,
            link_count,
            alloc_bytes,
            error,
        }
    }

    fn requested_attributes() -> libc::attrlist {
        libc::attrlist {
            bitmapcount: libc::ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: libc::ATTR_CMN_RETURNED_ATTRS
                | libc::ATTR_CMN_NAME
                | ATTR_CMN_ERROR
                | libc::ATTR_CMN_OBJTYPE
                | libc::ATTR_CMN_FILEID,
            volattr: 0,
            dirattr: 0,
            fileattr: libc::ATTR_FILE_LINKCOUNT | libc::ATTR_FILE_ALLOCSIZE,
            forkattr: 0,
        }
    }

    fn record_denied(stats: &mut UsageStats, path: PathBuf) {
        stats.denied_count += 1;
        if stats.sample_denied.len() < MAX_SAMPLE_DENIED {
            stats.sample_denied.push(path);
        }
    }

    fn open_directory(path: &Path) -> std::io::Result<libc::c_int> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::from(ErrorKind::InvalidInput))?;
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(fd)
        }
    }

    fn device_of(fd: libc::c_int) -> Option<u64> {
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        (unsafe { libc::fstat(fd, &mut stat) } == 0).then_some(stat.st_dev as u64)
    }

    struct Subtree {
        path: PathBuf,
        stats: UsageStats,
        complete: bool,
    }

    struct PendingDir {
        path: PathBuf,
        subtrees: Rc<Vec<usize>>,
        own_subtree: Option<usize>,
    }

    fn for_each_target(
        stats: &mut UsageStats,
        subtrees: &mut [Subtree],
        targets: &[usize],
        mut apply: impl FnMut(&mut UsageStats),
    ) {
        apply(stats);
        for &index in targets {
            apply(&mut subtrees[index].stats);
        }
    }

    pub fn path_disk_usage_bulk(
        root: &Path,
        cancel: &AtomicBool,
        cache: Option<&SubtreeCache>,
    ) -> UsageStats {
        let mut stats = UsageStats::default();
        let root_meta = match std::fs::symlink_metadata(root) {
            Ok(m) => m,
            Err(e) => {
                if e.kind() == ErrorKind::PermissionDenied {
                    record_denied(&mut stats, root.to_path_buf());
                }
                return stats;
            }
        };
        if root_meta.file_type().is_symlink() {
            return stats;
        }
        if !root_meta.is_dir() {
            stats.bytes = root_meta.blocks().saturating_mul(512);
            stats.file_count = 1;
            return stats;
        }

        let root_device = root_meta.dev();
        let attributes = requested_attributes();
        let mut buffer = vec![0u8; BUFFER_BYTES];
        let mut seen_inodes: HashSet<u64> = HashSet::new();
        let mut subtrees: Vec<Subtree> = Vec::new();
        let mut pending = vec![PendingDir {
            path: root.to_path_buf(),
            subtrees: Rc::new(Vec::new()),
            own_subtree: None,
        }];

        while let Some(dir) = pending.pop() {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let fd = match open_directory(&dir.path) {
                Ok(fd) => fd,
                Err(e) => {
                    if e.kind() == ErrorKind::PermissionDenied {
                        for_each_target(&mut stats, &mut subtrees, &dir.subtrees, |s| {
                            record_denied(s, dir.path.clone())
                        });
                    }
                    continue;
                }
            };
            if device_of(fd) != Some(root_device) {
                if let Some(index) = dir.own_subtree {
                    subtrees[index].complete = false;
                }
                unsafe { libc::close(fd) };
                continue;
            }
            let records_children = cache.is_some_and(|c| c.records_children_of(&dir.path));

            loop {
                let count = unsafe {
                    libc::getattrlistbulk(
                        fd,
                        &attributes as *const libc::attrlist as *mut libc::c_void,
                        buffer.as_mut_ptr() as *mut libc::c_void,
                        buffer.len(),
                        0,
                    )
                };
                if count <= 0 {
                    if count < 0
                        && std::io::Error::last_os_error().kind() == ErrorKind::PermissionDenied
                    {
                        for_each_target(&mut stats, &mut subtrees, &dir.subtrees, |s| {
                            record_denied(s, dir.path.clone())
                        });
                    }
                    break;
                }

                let mut offset = 0usize;
                for _ in 0..count {
                    let length =
                        u32::from_ne_bytes(buffer[offset..offset + 4].try_into().unwrap()) as usize;
                    let entry = parse_entry(&buffer[offset..offset + length]);
                    offset += length;

                    let child = || dir.path.join(std::ffi::OsStr::from_bytes(entry.name));
                    if entry.error != 0 {
                        if entry.error as i32 == libc::EACCES || entry.error as i32 == libc::EPERM {
                            let path = child();
                            for_each_target(&mut stats, &mut subtrees, &dir.subtrees, |s| {
                                record_denied(s, path.clone())
                            });
                        }
                        continue;
                    }
                    match entry.object_type {
                        VLNK => {}
                        VDIR => {
                            let path = child();
                            if should_skip_system_mount(&path, root) {
                                continue;
                            }
                            let (child_subtrees, own_subtree) = if records_children {
                                subtrees.push(Subtree {
                                    path: path.clone(),
                                    stats: UsageStats::default(),
                                    complete: true,
                                });
                                let index = subtrees.len() - 1;
                                let mut targets = dir.subtrees.as_ref().clone();
                                targets.push(index);
                                (Rc::new(targets), Some(index))
                            } else {
                                (Rc::clone(&dir.subtrees), None)
                            };
                            pending.push(PendingDir {
                                path,
                                subtrees: child_subtrees,
                                own_subtree,
                            });
                        }
                        _ => {
                            if entry.link_count > 1 && !seen_inodes.insert(entry.file_id) {
                                continue;
                            }
                            let bytes = entry.alloc_bytes;
                            let large_file =
                                (bytes >= super::LARGE_FILE_MIN_BYTES).then(|| LargeFile {
                                    path: child(),
                                    bytes,
                                });
                            for_each_target(&mut stats, &mut subtrees, &dir.subtrees, |s| {
                                s.bytes = s.bytes.saturating_add(bytes);
                                s.file_count += 1;
                                if let Some(file) = &large_file {
                                    push_large_file(&mut s.large_files, file.clone());
                                }
                            });
                        }
                    }
                }
            }
            unsafe { libc::close(fd) };
        }

        if let Some(cache) = cache
            && !cancel.load(Ordering::Relaxed)
        {
            for subtree in subtrees.into_iter().filter(|s| s.complete) {
                cache.insert(subtree.path, subtree.stats);
            }
        }

        stats
    }
}
