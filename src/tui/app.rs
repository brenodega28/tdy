use crate::executor::{
    ActionExecutionResult, DeleteAppResult, cache_clear_action, delete_app_paths, execute_action,
    open_full_disk_access_settings, reveal_in_finder,
};
use crate::format::{format_bytes, shorten_home};
use crate::harness::{
    ChatContextMessage, ChatTurnResponse, CleanupAction, DetectedHarness, HarnessKind,
    HarnessPreference, INITIAL_SUGGESTIONS_PROMPT, RiskLevel, detect_harnesses, resolve_harness,
};
use crate::scanner::{
    AppEntry, CacheEntry, DiskOverview, FolderEntry, LargeFile, ScanReport, ScanStage,
    get_disk_overview, largest_files_within, run_full_scan, scan_folder_children,
};
use ratatui::layout::Rect;
use ratatui::widgets::TableState;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Apps,
    Folders,
    Caches,
}

impl ActiveTab {
    pub fn all() -> &'static [ActiveTab] {
        &[ActiveTab::Apps, ActiveTab::Folders, ActiveTab::Caches]
    }

    pub fn index(self) -> usize {
        match self {
            ActiveTab::Apps => 0,
            ActiveTab::Folders => 1,
            ActiveTab::Caches => 2,
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            ActiveTab::Apps => "1 Apps",
            ActiveTab::Folders => "2 Big Folders",
            ActiveTab::Caches => "3 Caches & Dev",
        }
    }

    pub fn next(self) -> ActiveTab {
        match self {
            ActiveTab::Apps => ActiveTab::Folders,
            ActiveTab::Folders => ActiveTab::Caches,
            ActiveTab::Caches => ActiveTab::Apps,
        }
    }

    pub fn prev(self) -> ActiveTab {
        match self {
            ActiveTab::Apps => ActiveTab::Caches,
            ActiveTab::Folders => ActiveTab::Apps,
            ActiveTab::Caches => ActiveTab::Folders,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusPane {
    Explorer,
    AiInput,
    AiActions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppSort {
    Total,
    Bundle,
    Support,
    Cache,
    Name,
}

impl AppSort {
    pub fn next(self) -> Self {
        match self {
            AppSort::Total => AppSort::Bundle,
            AppSort::Bundle => AppSort::Support,
            AppSort::Support => AppSort::Cache,
            AppSort::Cache => AppSort::Name,
            AppSort::Name => AppSort::Total,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            AppSort::Total => "Total",
            AppSort::Bundle => "Bundle",
            AppSort::Support => "Data",
            AppSort::Cache => "Cache",
            AppSort::Name => "Name",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatRole {
    User,
    Assistant,
    System,
}

#[derive(Debug, Clone)]
pub struct ChatMessage {
    pub role: ChatRole,
    pub text: String,
}

#[derive(Debug, Clone)]
pub enum ModalState {
    None,
    ConfirmExecute(Vec<CleanupAction>),
    ConfirmDeleteApp(AppEntry),
    ConfirmClearCache {
        cache: CacheEntry,
        action: CleanupAction,
    },
    Permissions,
    Help,
}

#[derive(Debug, Default, Clone)]
pub struct UiHitboxes {
    pub explorer_area: Rect,
    pub folder_rows_area: Rect,
    pub ai_panel_area: Rect,
    pub ai_input_area: Rect,
    pub ai_actions_area: Rect,
    pub tab_rects: [Rect; 3],
    pub delete_app_btn: Option<Rect>,
    pub clear_cache_btn: Option<Rect>,
    pub run_ai_btn: Option<Rect>,
    pub quick_audit_btn: Option<Rect>,
}

#[derive(Debug)]
pub enum BgEvent {
    ScanStage(ScanStage),
    ScanFinished(Result<ScanReport, String>),
    FolderLoaded {
        path: PathBuf,
        entries: Vec<FolderEntry>,
        generation: u64,
    },
    ChatFinished(Result<ChatTurnResponse, String>),
    ExecProgress {
        current: usize,
        total: usize,
        title: String,
    },
    ExecActionDone(ActionExecutionResult),
    ExecAllDone {
        updated_disk: Option<DiskOverview>,
    },
    AppDeleteDone {
        bundle_path: PathBuf,
        result: DeleteAppResult,
        updated_disk: Option<DiskOverview>,
    },
    CacheClearDone {
        cache_path: PathBuf,
        cache_name: String,
        result: ActionExecutionResult,
        updated_disk: Option<DiskOverview>,
    },
}

#[derive(Debug, Clone)]
pub struct FolderTreeRow {
    pub entry: FolderEntry,
    pub depth: usize,
    pub is_expanded: bool,
    pub is_loading: bool,
    pub is_nested_file: bool,
    pub is_last_sibling: bool,
    pub ancestor_has_next: Vec<bool>,
    pub parent_total_bytes: u64,
    pub sibling_max_bytes: u64,
    pub parent_path: PathBuf,
}

pub struct App {
    pub scan_root: PathBuf,
    pub model: Option<String>,
    pub detected_harnesses: Vec<DetectedHarness>,
    pub active_harness_idx: usize,

    pub focus: FocusPane,
    pub active_tab: ActiveTab,
    pub report: Option<ScanReport>,
    pub disk_override: Option<DiskOverview>,

    // Scan state
    pub scanning: bool,
    pub is_root: bool,
    pub scan_stage: String,
    pub scan_stage_enum: ScanStage,
    pub stage_started_at: Instant,
    pub scan_progress_floor: f64,
    pub scan_error: Option<String>,
    pub scan_generation: u64,
    pub cancel_flag: Arc<AtomicBool>,

    // Apps tab state
    pub app_selected: usize,
    pub app_sort: AppSort,
    pub filter_mode: bool,
    pub filter_query: String,

    // Folders tab state (nested tree view)
    pub folder_root: Option<PathBuf>,
    pub folder_cache: HashMap<PathBuf, Vec<FolderEntry>>,
    pub expanded_folders: HashSet<PathBuf>,
    pub folder_loading: HashSet<PathBuf>,
    pub folder_selected: usize,
    pub folder_table_state: TableState,

    // Caches tab state
    pub cache_selected: usize,

    // Right AI Chat panel state
    pub chat_messages: Vec<ChatMessage>,
    pub chat_input: String,
    pub chat_scroll: u16,
    pub chat_auto_scroll: bool,
    pub ai_loading: bool,
    pub ai_loading_label: Option<String>,
    pub initial_audit_triggered: bool,
    pub ai_actions: Vec<CleanupAction>,
    pub ai_action_selected: usize,
    pub checked_actions: HashSet<String>,

    // Execution state
    pub executing: bool,
    pub exec_status: Option<String>,
    pub exec_results: HashMap<String, ActionExecutionResult>,
    pub exec_batch_summary: Vec<(String, bool, i64)>,

    // UI chrome & mouse hitboxes
    pub modal: ModalState,
    pub toast: Option<String>,
    pub hitboxes: UiHitboxes,
    pub started_at: Instant,
    pub tick: usize,
    pub should_quit: bool,

    tx: Sender<BgEvent>,
    rx: Receiver<BgEvent>,
}

impl App {
    pub fn new(scan_root: PathBuf, pref: HarnessPreference, model: Option<String>) -> Self {
        let (tx, rx) = mpsc::channel();
        let detected_harnesses = detect_harnesses();
        let active_harness_idx = match pref {
            HarnessPreference::Auto => 0,
            HarnessPreference::Agy => detected_harnesses
                .iter()
                .position(|h| h.kind == HarnessKind::Agy)
                .unwrap_or(0),
            HarnessPreference::Claude => detected_harnesses
                .iter()
                .position(|h| h.kind == HarnessKind::Claude)
                .unwrap_or(0),
        };

        let welcome = match detected_harnesses.get(active_harness_idx) {
            Some(h) => format!(
                "Hi! I'm connected via {}. Once the initial scan finishes, I'll review your storage and suggest cleanup opportunities (unused apps, stale or unusual folders, Trash, caches, and more).\n\nYou can also ask me anything or press [a] for a fresh audit anytime.",
                h.kind.display_name()
            ),
            None => "No AI harness (`agy` or `claude`) detected in PATH. Install Antigravity CLI or Claude Code to chat with AI here.".to_string(),
        };

        let now = Instant::now();
        let is_root = unsafe { libc::geteuid() == 0 };

        let mut app = Self {
            scan_root,
            model,
            detected_harnesses,
            active_harness_idx,
            focus: FocusPane::Explorer,
            active_tab: ActiveTab::Apps,
            report: None,
            disk_override: None,
            scanning: false,
            is_root,
            scan_stage: "Starting scan...".to_string(),
            scan_stage_enum: ScanStage::DiskOverview,
            stage_started_at: now,
            scan_progress_floor: 0.0,
            scan_error: None,
            scan_generation: 0,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            app_selected: 0,
            app_sort: AppSort::Total,
            filter_mode: false,
            filter_query: String::new(),
            folder_root: None,
            folder_cache: HashMap::new(),
            expanded_folders: HashSet::new(),
            folder_loading: HashSet::new(),
            folder_selected: 0,
            folder_table_state: TableState::default(),
            cache_selected: 0,
            chat_messages: vec![ChatMessage {
                role: ChatRole::Assistant,
                text: welcome,
            }],
            chat_input: String::new(),
            chat_scroll: 0,
            chat_auto_scroll: true,
            ai_loading: false,
            ai_loading_label: None,
            initial_audit_triggered: false,
            ai_actions: Vec::new(),
            ai_action_selected: 0,
            checked_actions: HashSet::new(),
            executing: false,
            exec_status: None,
            exec_results: HashMap::new(),
            exec_batch_summary: Vec::new(),
            modal: ModalState::None,
            toast: None,
            hitboxes: UiHitboxes::default(),
            started_at: now,
            tick: 0,
            should_quit: false,
            tx,
            rx,
        };

        app.start_scan();
        app
    }

    pub fn active_harness(&self) -> Option<&DetectedHarness> {
        self.detected_harnesses.get(self.active_harness_idx)
    }

    pub fn cycle_harness(&mut self) {
        if self.detected_harnesses.len() > 1 {
            self.active_harness_idx = (self.active_harness_idx + 1) % self.detected_harnesses.len();
            if let Some(h) = self.active_harness() {
                self.toast = Some(format!("Switched AI harness to {}", h.kind.display_name()));
            }
        } else if let Some(h) = self.active_harness() {
            self.toast = Some(format!("Only {} is installed", h.kind.display_name()));
        } else {
            self.toast = Some("No AI harness (agy/claude) detected".to_string());
        }
    }

    pub fn ai_chat_disabled(&self) -> bool {
        self.scanning || self.ai_loading
    }

    pub fn ai_chat_disabled_reason(&self) -> &'static str {
        if self.scanning {
            "Scanning storage — AI chat is disabled until analysis completes."
        } else {
            "AI is analyzing — chat is disabled until the response finishes."
        }
    }

    pub fn focus_ai_input(&mut self) {
        if self.ai_chat_disabled() {
            if self.focus == FocusPane::AiInput {
                self.focus = FocusPane::Explorer;
            }
            self.toast = Some(self.ai_chat_disabled_reason().to_string());
            return;
        }
        self.focus = FocusPane::AiInput;
        self.filter_mode = false;
    }

    pub fn cycle_focus(&mut self) {
        if self.ai_chat_disabled() {
            self.focus = match self.focus {
                FocusPane::Explorer if !self.ai_actions.is_empty() => FocusPane::AiActions,
                FocusPane::AiActions => FocusPane::Explorer,
                _ => {
                    self.toast = Some(self.ai_chat_disabled_reason().to_string());
                    FocusPane::Explorer
                }
            };
            return;
        }
        self.focus = match self.focus {
            FocusPane::Explorer => FocusPane::AiInput,
            FocusPane::AiInput => {
                if self.ai_actions.is_empty() {
                    FocusPane::Explorer
                } else {
                    FocusPane::AiActions
                }
            }
            FocusPane::AiActions => FocusPane::Explorer,
        };
    }

    pub fn current_disk(&self) -> Option<&DiskOverview> {
        self.disk_override
            .as_ref()
            .or_else(|| self.report.as_ref().map(|r| &r.disk))
    }

    pub fn spinner_char(&self) -> &'static str {
        const FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
        FRAMES[self.tick % FRAMES.len()]
    }

    /// Estimate smooth monotonic scan progress in `[0.0, 1.0]` using current stage + elapsed easing.
    pub fn estimated_scan_progress(&self) -> f64 {
        if !self.scanning {
            return 1.0;
        }
        let (start, end) = self.scan_stage_enum.progress_range();
        let tau = match self.scan_stage_enum {
            ScanStage::DiskOverview => 1.5,
            ScanStage::Apps => if self.is_root { 6.0 } else { 4.0 },
            ScanStage::Folders => if self.is_root { 20.0 } else { 10.0 },
            ScanStage::Caches => if self.is_root { 6.0 } else { 4.0 },
            ScanStage::Subfolders => if self.is_root { 7.0 } else { 4.0 },
            ScanStage::Done => 1.0,
        };
        let elapsed = self.stage_started_at.elapsed().as_secs_f64();
        let ceiling = (end - 0.01).max(start);
        let eased = start + (ceiling - start) * (1.0 - (-elapsed / tau).exp());
        eased.max(self.scan_progress_floor).clamp(0.0, 0.99)
    }

    pub fn start_scan(&mut self) {
        if self.scanning {
            return;
        }
        self.cancel_flag.store(false, Ordering::Relaxed);
        self.scanning = true;
        if self.focus == FocusPane::AiInput {
            self.focus = FocusPane::Explorer;
        }
        self.scan_error = None;
        self.scan_generation = self.scan_generation.wrapping_add(1);
        self.scan_stage = "Starting macOS storage scan...".to_string();
        self.scan_stage_enum = ScanStage::DiskOverview;
        self.stage_started_at = Instant::now();
        self.scan_progress_floor = 0.02;
        self.disk_override = None;

        let root = self.scan_root.clone();
        let tx = self.tx.clone();
        let cancel = self.cancel_flag.clone();

        thread::spawn(move || {
            let res = run_full_scan(&root, &cancel, |stage| {
                let _ = tx.send(BgEvent::ScanStage(stage));
            });
            match res {
                Ok(report) => {
                    let _ = tx.send(BgEvent::ScanFinished(Ok(report)));
                }
                Err(err) => {
                    let _ = tx.send(BgEvent::ScanFinished(Err(err.to_string())));
                }
            }
        });
    }

    /// Build a short description of what the user currently has highlighted in the Explorer.
    fn selected_item_context(&self) -> Option<String> {
        match self.active_tab {
            ActiveTab::Apps => self.visible_apps().get(self.app_selected).map(|a| {
                format!(
                    "Tab: Apps | Selected App: {} (total {}, bundle {}, data {}, cache {}, path: {})",
                    a.name,
                    format_bytes(a.total_bytes),
                    format_bytes(a.bundle_bytes),
                    format_bytes(a.support_bytes),
                    format_bytes(a.cache_bytes),
                    shorten_home(&a.bundle_path)
                )
            }),
            ActiveTab::Folders => self.selected_folder_entry().map(|e| {
                format!(
                    "Tab: Big Folders | Selected {}: {} ({}, {} files)",
                    if e.is_dir { "Folder" } else { "File" },
                    shorten_home(&e.path),
                    format_bytes(e.bytes),
                    e.file_count
                )
            }),
            ActiveTab::Caches => self
                .report
                .as_ref()
                .and_then(|r| r.caches.get(self.cache_selected))
                .map(|c| {
                    format!(
                        "Tab: Caches & Dev | Selected Cache: {} [{}] ({}, path: {})",
                        c.name,
                        c.category,
                        format_bytes(c.bytes),
                        shorten_home(&c.path)
                    )
                }),
        }
    }

    pub fn send_quick_audit(&mut self) {
        if self.ai_chat_disabled() {
            self.toast = Some(self.ai_chat_disabled_reason().to_string());
            return;
        }
        self.send_chat_message(
            "Summarize what is using the most space on my Mac and suggest the highest-impact safe cleanup commands to run."
                .to_string(),
        );
    }

    pub fn request_initial_suggestions(&mut self) {
        if self.ai_loading || self.active_harness().is_none() {
            return;
        }
        self.spawn_ai_chat_request(
            INITIAL_SUGGESTIONS_PROMPT.to_string(),
            false,
            Some("analyzing scan for cleanup suggestions...".to_string()),
        );
    }

    pub fn submit_chat_input(&mut self) {
        if self.ai_chat_disabled() {
            self.toast = Some(self.ai_chat_disabled_reason().to_string());
            return;
        }
        let msg = self.chat_input.trim().to_string();
        if msg.is_empty() {
            return;
        }
        if msg == "/run" {
            self.chat_input.clear();
            self.request_execute_checked();
            return;
        }
        if msg == "/clear" {
            self.chat_input.clear();
            self.chat_messages.clear();
            self.ai_actions.clear();
            self.checked_actions.clear();
            self.exec_results.clear();
            self.toast = Some("Cleared AI chat history.".to_string());
            return;
        }
        self.chat_input.clear();
        self.send_chat_message(msg);
    }

    pub fn send_chat_message(&mut self, user_message: String) {
        if self.ai_chat_disabled() {
            self.toast = Some(self.ai_chat_disabled_reason().to_string());
            return;
        }
        self.spawn_ai_chat_request(user_message, true, None);
    }

    fn spawn_ai_chat_request(
        &mut self,
        prompt_message: String,
        push_user_bubble: bool,
        loading_label: Option<String>,
    ) {
        let history: Vec<ChatContextMessage> = self
            .chat_messages
            .iter()
            .map(|m| ChatContextMessage {
                role: match m.role {
                    ChatRole::User => "user".to_string(),
                    ChatRole::Assistant => "assistant".to_string(),
                    ChatRole::System => "system".to_string(),
                },
                text: m.text.clone(),
            })
            .collect();

        if push_user_bubble {
            self.chat_messages.push(ChatMessage {
                role: ChatRole::User,
                text: prompt_message.clone(),
            });
        }
        self.chat_auto_scroll = true;
        self.ai_loading = true;
        self.ai_loading_label = loading_label;
        if self.focus == FocusPane::AiInput {
            self.focus = FocusPane::Explorer;
        }
        self.toast = None;

        let pref = match self.active_harness().map(|h| h.kind) {
            Some(HarnessKind::Agy) => HarnessPreference::Agy,
            Some(HarnessKind::Claude) => HarnessPreference::Claude,
            None => HarnessPreference::Auto,
        };
        let report = self.report.clone();
        let selected_ctx = if push_user_bubble {
            self.selected_item_context()
        } else {
            None
        };
        let model = self.model.clone();
        let tx = self.tx.clone();

        thread::spawn(move || {
            let result = resolve_harness(pref)
                .and_then(|h| {
                    h.chat(
                        report.as_ref(),
                        selected_ctx.as_deref(),
                        &history,
                        &prompt_message,
                        model.as_deref(),
                    )
                })
                .map_err(|e| format!("{:#}", e));
            let _ = tx.send(BgEvent::ChatFinished(result));
        });
    }

    pub fn request_delete_selected_app(&mut self) {
        if self.executing {
            return;
        }
        if let Some(app_entry) = self.visible_apps().get(self.app_selected).cloned() {
            self.modal = ModalState::ConfirmDeleteApp((*app_entry).clone());
        }
    }

    pub fn confirm_delete_app(&mut self, move_to_trash: bool) {
        let ModalState::ConfirmDeleteApp(entry) =
            std::mem::replace(&mut self.modal, ModalState::None)
        else {
            return;
        };

        self.executing = true;
        self.exec_status = Some(format!(
            "{} {}...",
            if move_to_trash {
                "Moving to Trash:"
            } else {
                "Deleting"
            },
            entry.name
        ));

        let paths: Vec<PathBuf> = entry.locations.iter().map(|l| l.path.clone()).collect();
        let app_name = entry.name.clone();
        let bundle_path = entry.bundle_path.clone();
        let tx = self.tx.clone();

        thread::spawn(move || {
            let result = delete_app_paths(&app_name, &paths, move_to_trash);
            let updated_disk = get_disk_overview(std::path::Path::new("/")).ok();
            let _ = tx.send(BgEvent::AppDeleteDone {
                bundle_path,
                result,
                updated_disk,
            });
        });
    }

    pub fn request_clear_selected_cache(&mut self) {
        if self.executing {
            return;
        }
        let Some(cache) = self
            .report
            .as_ref()
            .and_then(|r| r.caches.get(self.cache_selected))
            .cloned()
        else {
            return;
        };
        let action = cache_clear_action(&cache);
        self.modal = ModalState::ConfirmClearCache { cache, action };
    }

    pub fn confirm_clear_cache(&mut self) {
        let ModalState::ConfirmClearCache { cache, action } =
            std::mem::replace(&mut self.modal, ModalState::None)
        else {
            return;
        };

        self.executing = true;
        self.exec_status = Some(format!("Clearing {}...", cache.name));
        let tx = self.tx.clone();
        let cache_path = cache.path.clone();
        let cache_name = cache.name.clone();

        thread::spawn(move || {
            let result = execute_action(&action);
            let updated_disk = get_disk_overview(std::path::Path::new("/")).ok();
            let _ = tx.send(BgEvent::CacheClearDone {
                cache_path,
                cache_name,
                result,
                updated_disk,
            });
        });
    }

    pub fn request_execute_checked(&mut self) {
        if self.executing {
            return;
        }
        let actions: Vec<CleanupAction> = self
            .ai_actions
            .iter()
            .filter(|a| self.checked_actions.contains(&a.id))
            .cloned()
            .collect();

        if actions.is_empty() {
            self.toast = Some(
                "No commands selected. Toggle with Space (or press S for Safe) then x to run."
                    .to_string(),
            );
            return;
        }

        self.modal = ModalState::ConfirmExecute(actions);
    }

    pub fn confirm_execute(&mut self) {
        let ModalState::ConfirmExecute(actions) =
            std::mem::replace(&mut self.modal, ModalState::None)
        else {
            return;
        };

        if actions.is_empty() {
            return;
        }

        self.executing = true;
        self.exec_batch_summary.clear();
        self.exec_status = Some(format!("Executing {} command(s)...", actions.len()));
        let tx = self.tx.clone();

        thread::spawn(move || {
            let total = actions.len();
            for (idx, act) in actions.iter().enumerate() {
                let _ = tx.send(BgEvent::ExecProgress {
                    current: idx + 1,
                    total,
                    title: act.title.clone(),
                });
                let result = execute_action(act);
                let _ = tx.send(BgEvent::ExecActionDone(result));
            }
            let updated_disk = get_disk_overview(std::path::Path::new("/")).ok();
            let _ = tx.send(BgEvent::ExecAllDone { updated_disk });
        });
    }

    pub fn poll_events(&mut self) -> bool {
        // Drive animation tick from wall-clock time so mouse motion never speeds up animations.
        self.tick = (self.started_at.elapsed().as_millis() / 80) as usize;
        let mut received_any = false;

        while let Ok(ev) = self.rx.try_recv() {
            received_any = true;
            match ev {
                BgEvent::ScanStage(stage) => {
                    let cur = self.estimated_scan_progress();
                    let (start, _) = stage.progress_range();
                    self.scan_progress_floor = cur.max(start);
                    self.scan_stage = stage.label().to_string();
                    self.scan_stage_enum = stage;
                    self.stage_started_at = Instant::now();
                }
                BgEvent::ScanFinished(Ok(report)) => {
                    self.scanning = false;
                    self.is_root = report.permissions.is_root;
                    self.scan_stage_enum = ScanStage::Done;
                    self.scan_progress_floor = 1.0;
                    self.scan_stage = format!(
                        "{} apps · {} caches · {:.1}s",
                        report.apps.len(),
                        report.caches.len(),
                        report.duration_ms as f64 / 1000.0
                    );
                    let root_path = report.scan_root.clone();
                    let root_entries = report.folders.clone();
                    self.folder_cache.clear();
                    self.expanded_folders.clear();
                    self.folder_loading.clear();
                    self.folder_cache.insert(root_path.clone(), root_entries);
                    for (pre_path, pre_entries) in &report.preloaded_folders {
                        self.folder_cache
                            .insert(pre_path.clone(), pre_entries.clone());
                    }
                    if root_path == Path::new("/") {
                        let users_path = PathBuf::from("/Users");
                        if self
                            .folder_cache
                            .get(&users_path)
                            .is_some_and(|e| !e.is_empty())
                        {
                            self.expanded_folders.insert(users_path);
                        }
                    }
                    self.folder_root = Some(root_path);
                    self.folder_selected = 0;
                    self.folder_table_state = TableState::default();
                    self.app_selected = 0;
                    self.cache_selected = 0;
                    let missing_perms = !report.permissions.has_full_disk_access
                        && report.permissions.total_denied_paths > 0;
                    let denied_count = report.permissions.total_denied_paths;
                    self.report = Some(report);

                    if missing_perms {
                        self.toast = Some(format!(
                            "{} path(s) blocked by macOS permissions. Press p to grant Full Disk Access.",
                            denied_count
                        ));
                    }

                    if !self.initial_audit_triggered {
                        self.initial_audit_triggered = true;
                        self.request_initial_suggestions();
                    }
                }
                BgEvent::ScanFinished(Err(err)) => {
                    self.scanning = false;
                    self.scan_error = Some(err);
                }
                BgEvent::FolderLoaded {
                    path,
                    entries,
                    generation,
                } => {
                    if generation != self.scan_generation {
                        continue;
                    }
                    self.folder_loading.remove(&path);
                    let selected_path = self.selected_folder_entry().map(|e| e.path);
                    if entries.is_empty() {
                        let name = path
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| shorten_home(&path));
                        self.folder_cache.insert(path, entries);
                        self.toast = Some(format!("{} is empty or inaccessible", name));
                    } else {
                        self.folder_cache.insert(path.clone(), entries);
                        refresh_ancestor_sizes(&mut self.folder_cache, &path);
                        self.expanded_folders.insert(path);
                        if let Some(sel_path) = selected_path {
                            let rows = self.visible_folder_rows();
                            if let Some(idx) = rows.iter().position(|r| r.entry.path == sel_path) {
                                self.folder_selected = idx;
                            }
                        }
                    }
                }
                BgEvent::ChatFinished(Ok(turn)) => {
                    self.ai_loading = false;
                    self.ai_loading_label = None;
                    self.chat_messages.push(ChatMessage {
                        role: ChatRole::Assistant,
                        text: turn.reply,
                    });
                    self.chat_auto_scroll = true;

                    if !turn.actions.is_empty() {
                        // Replace pending actions with the latest suggested set and pre-select SAFE ones
                        self.ai_actions = turn.actions;
                        self.ai_action_selected = 0;
                        self.checked_actions.clear();
                        self.exec_results.clear();
                        for act in &self.ai_actions {
                            if act.risk == RiskLevel::Safe {
                                self.checked_actions.insert(act.id.clone());
                            }
                        }
                        let safe_count = self.checked_actions.len();
                        self.toast = Some(format!(
                            "AI suggested {} command(s) ({} safe pre-selected). Press Ctrl+X (or Tab → x) to run.",
                            self.ai_actions.len(),
                            safe_count
                        ));
                    }
                }
                BgEvent::ChatFinished(Err(err)) => {
                    self.ai_loading = false;
                    self.ai_loading_label = None;
                    self.chat_messages.push(ChatMessage {
                        role: ChatRole::System,
                        text: format!("AI error: {}", err),
                    });
                    self.chat_auto_scroll = true;
                }
                BgEvent::ExecProgress {
                    current,
                    total,
                    title,
                } => {
                    self.exec_status = Some(format!("Running [{}/{}]: {}", current, total, title));
                }
                BgEvent::ExecActionDone(res) => {
                    let title = self
                        .ai_actions
                        .iter()
                        .find(|a| a.id == res.action_id)
                        .map(|a| a.title.clone())
                        .unwrap_or_else(|| res.action_id.clone());
                    self.exec_batch_summary
                        .push((title, res.success, res.reclaimed_bytes));
                    self.checked_actions.remove(&res.action_id);
                    self.exec_results.insert(res.action_id.clone(), res);
                }
                BgEvent::ExecAllDone { updated_disk } => {
                    self.executing = false;
                    self.exec_status = None;
                    if let Some(d) = updated_disk {
                        self.disk_override = Some(d);
                    }
                    let ok_count = self.exec_batch_summary.iter().filter(|x| x.1).count();
                    let fail_count = self.exec_batch_summary.iter().filter(|x| !x.1).count();
                    let reclaimed: i64 = self.exec_batch_summary.iter().map(|x| x.2).sum();
                    let reclaimed_str = if reclaimed > 0 {
                        format!(" (~{} freed)", format_bytes(reclaimed as u64))
                    } else {
                        String::new()
                    };
                    let mut log = format!(
                        "Ran {} command(s): {} succeeded, {} failed{}.",
                        self.exec_batch_summary.len(),
                        ok_count,
                        fail_count,
                        reclaimed_str
                    );
                    for (title, ok, delta) in &self.exec_batch_summary {
                        let mark = if *ok { "✓" } else { "✗" };
                        let d = if *delta > 0 {
                            format!(" (+{})", format_bytes(*delta as u64))
                        } else {
                            String::new()
                        };
                        log.push_str(&format!("\n  {} {}{}", mark, title, d));
                    }
                    self.prune_completed_ai_actions();
                    self.chat_messages.push(ChatMessage {
                        role: ChatRole::System,
                        text: log,
                    });
                    self.chat_auto_scroll = true;
                    self.toast = Some(format!(
                        "Execution finished: {} ok, {} failed{}. Press r to re-scan.",
                        ok_count, fail_count, reclaimed_str
                    ));
                }
                BgEvent::AppDeleteDone {
                    bundle_path,
                    result,
                    updated_disk,
                } => {
                    self.executing = false;
                    self.exec_status = None;
                    if let Some(d) = updated_disk {
                        self.disk_override = Some(d);
                    }
                    if result.failed_paths.is_empty() {
                        if let Some(rep) = &mut self.report {
                            rep.apps.retain(|a| a.bundle_path != bundle_path);
                        }
                        let len = self.visible_apps().len();
                        if len > 0 && self.app_selected >= len {
                            self.app_selected = len - 1;
                        }
                        let verb = if result.moved_to_trash {
                            "Moved to Trash"
                        } else {
                            "Deleted"
                        };
                        let msg = format!(
                            "{} {} ({} path(s){}).",
                            verb,
                            result.app_name,
                            result.removed_count,
                            if result.reclaimed_bytes > 0 {
                                format!(", {} freed", format_bytes(result.reclaimed_bytes as u64))
                            } else {
                                String::new()
                            }
                        );
                        self.chat_messages.push(ChatMessage {
                            role: ChatRole::System,
                            text: msg.clone(),
                        });
                        self.chat_auto_scroll = true;
                        self.toast = Some(msg);
                    } else {
                        let errs: Vec<String> = result
                            .failed_paths
                            .iter()
                            .map(|(p, e)| format!("{}: {}", shorten_home(p), e))
                            .collect();
                        let msg = format!(
                            "Partially removed {} ({} ok, {} failed): {}",
                            result.app_name,
                            result.removed_count,
                            result.failed_paths.len(),
                            errs.join("; ")
                        );
                        self.chat_messages.push(ChatMessage {
                            role: ChatRole::System,
                            text: msg.clone(),
                        });
                        self.chat_auto_scroll = true;
                        self.toast = Some(msg);
                    }
                }
                BgEvent::CacheClearDone {
                    cache_path,
                    cache_name,
                    result,
                    updated_disk,
                } => {
                    self.executing = false;
                    self.exec_status = None;
                    if let Some(d) = updated_disk {
                        self.disk_override = Some(d);
                    }
                    if result.success {
                        // Re-measure the cache path quickly or remove if empty
                        let new_size = crate::scanner::disk::path_disk_usage(
                            &cache_path,
                            &AtomicBool::new(false),
                        );
                        if let Some(rep) = &mut self.report {
                            if new_size.0 < 1_000_000 {
                                rep.caches.retain(|c| c.path != cache_path);
                            } else if let Some(entry) =
                                rep.caches.iter_mut().find(|c| c.path == cache_path)
                            {
                                entry.bytes = new_size.0;
                                entry.file_count = new_size.1;
                            }
                            rep.caches.sort_by(|a, b| b.bytes.cmp(&a.bytes));
                            if !rep.caches.is_empty() && self.cache_selected >= rep.caches.len() {
                                self.cache_selected = rep.caches.len() - 1;
                            }
                        }
                        let freed = if result.reclaimed_bytes > 0 {
                            format!(" (+{} freed)", format_bytes(result.reclaimed_bytes as u64))
                        } else {
                            String::new()
                        };
                        let msg = format!("Cleared {}{}.", cache_name, freed);
                        self.chat_messages.push(ChatMessage {
                            role: ChatRole::System,
                            text: msg.clone(),
                        });
                        self.chat_auto_scroll = true;
                        self.toast = Some(msg);
                    } else {
                        let msg = format!(
                            "Failed to clear {} (exit {:?}): {}",
                            cache_name, result.exit_code, result.stderr
                        );
                        self.chat_messages.push(ChatMessage {
                            role: ChatRole::System,
                            text: msg.clone(),
                        });
                        self.chat_auto_scroll = true;
                        self.toast = Some(msg);
                    }
                }
            }
        }
        received_any
    }

    /// Return filtered and sorted apps for the Apps tab.
    pub fn visible_apps(&self) -> Vec<&AppEntry> {
        let Some(report) = &self.report else {
            return Vec::new();
        };
        let q = self.filter_query.trim().to_ascii_lowercase();
        let mut apps: Vec<&AppEntry> = report
            .apps
            .iter()
            .filter(|a| {
                if q.is_empty() {
                    return true;
                }
                a.name.to_ascii_lowercase().contains(&q)
                    || a.bundle_id
                        .as_deref()
                        .map(|b| b.to_ascii_lowercase().contains(&q))
                        .unwrap_or(false)
            })
            .collect();

        match self.app_sort {
            AppSort::Total => apps.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes)),
            AppSort::Bundle => apps.sort_by(|a, b| b.bundle_bytes.cmp(&a.bundle_bytes)),
            AppSort::Support => apps.sort_by(|a, b| b.support_bytes.cmp(&a.support_bytes)),
            AppSort::Cache => apps.sort_by(|a, b| b.cache_bytes.cmp(&a.cache_bytes)),
            AppSort::Name => apps.sort_by(|a, b| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            }),
        }
        apps
    }

    pub fn visible_folder_rows(&self) -> Vec<FolderTreeRow> {
        let Some(root) = &self.folder_root else {
            return Vec::new();
        };
        let Some(root_entries) = self.folder_cache.get(root) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut ancestor_has_next = Vec::new();
        flatten_folder_tree(
            root,
            root_entries,
            &self.folder_cache,
            &self.expanded_folders,
            &self.folder_loading,
            0,
            &mut ancestor_has_next,
            &mut out,
        );
        out
    }

    pub fn folder_root_total_bytes(&self) -> u64 {
        self.folder_root
            .as_ref()
            .and_then(|root| self.folder_cache.get(root))
            .map(|entries| entries.iter().map(|e| e.bytes).sum())
            .unwrap_or(0)
    }

    pub fn selected_folder_entry(&self) -> Option<FolderEntry> {
        let rows = self.visible_folder_rows();
        rows.get(self.folder_selected).map(|r| r.entry.clone())
    }

    pub fn toggle_selected_folder(&mut self) {
        let rows = self.visible_folder_rows();
        let Some(row) = rows.get(self.folder_selected).cloned() else {
            return;
        };
        if !row.entry.is_dir {
            self.toast = Some(format!(
                "{} is a file (press o to reveal in Finder)",
                row.entry.name
            ));
            return;
        }
        if row.is_expanded {
            self.expanded_folders.remove(&row.entry.path);
            return;
        }
        self.expand_folder_path(row.entry.path, row.entry.name);
    }

    pub fn expand_selected_folder(&mut self) {
        let rows = self.visible_folder_rows();
        let Some(row) = rows.get(self.folder_selected).cloned() else {
            return;
        };
        if !row.entry.is_dir {
            self.toast = Some(format!(
                "{} is a file (press o to reveal in Finder)",
                row.entry.name
            ));
            return;
        }
        if row.is_expanded {
            if self.folder_selected + 1 < rows.len() {
                self.folder_selected += 1;
            }
            return;
        }
        self.expand_folder_path(row.entry.path, row.entry.name);
    }

    fn expand_folder_path(&mut self, target: PathBuf, name: String) {
        if self.folder_loading.contains(&target) {
            return;
        }
        if let Some(cached) = self.folder_cache.get(&target) {
            if cached.is_empty() {
                self.toast = Some(format!("{} is empty or inaccessible", name));
            } else {
                self.expanded_folders.insert(target);
            }
            return;
        }

        self.folder_loading.insert(target.clone());
        let tx = self.tx.clone();
        let cancel = self.cancel_flag.clone();
        let generation = self.scan_generation;
        thread::spawn(move || {
            let entries = scan_folder_children(&target, &cancel);
            let _ = tx.send(BgEvent::FolderLoaded {
                path: target,
                entries,
                generation,
            });
        });
    }

    pub fn collapse_or_parent_folder(&mut self) {
        let rows = self.visible_folder_rows();
        let Some(row) = rows.get(self.folder_selected).cloned() else {
            return;
        };
        if row.is_expanded {
            self.expanded_folders.remove(&row.entry.path);
            return;
        }
        if row.depth > 0
            && let Some(parent_idx) = rows.iter().position(|r| r.entry.path == row.parent_path)
        {
            self.folder_selected = parent_idx;
        }
    }

    pub fn move_explorer_selection(&mut self, delta: isize) {
        match self.active_tab {
            ActiveTab::Apps => {
                let len = self.visible_apps().len();
                self.app_selected = clamp_move(self.app_selected, len, delta);
            }
            ActiveTab::Folders => {
                let len = self.visible_folder_rows().len();
                self.folder_selected = clamp_move(self.folder_selected, len, delta);
            }
            ActiveTab::Caches => {
                let len = self.report.as_ref().map(|r| r.caches.len()).unwrap_or(0);
                self.cache_selected = clamp_move(self.cache_selected, len, delta);
            }
        }
    }

    /// Remove all suggested commands that completed successfully, keeping failed (and un-run) ones.
    pub fn prune_completed_ai_actions(&mut self) {
        let completed_ids: HashSet<String> = self
            .exec_results
            .iter()
            .filter(|(_, res)| res.success)
            .map(|(id, _)| id.clone())
            .collect();

        if completed_ids.is_empty() {
            return;
        }

        self.ai_actions.retain(|a| !completed_ids.contains(&a.id));
        for id in &completed_ids {
            self.checked_actions.remove(id);
            self.exec_results.remove(id);
        }

        if self.ai_actions.is_empty() {
            self.ai_action_selected = 0;
            if self.focus == FocusPane::AiActions {
                self.focus = FocusPane::Explorer;
            }
        } else {
            self.ai_action_selected = self.ai_action_selected.min(self.ai_actions.len() - 1);
        }
    }

    pub fn move_ai_action_selection(&mut self, delta: isize) {
        let len = self.ai_actions.len();
        self.ai_action_selected = clamp_move(self.ai_action_selected, len, delta);
    }

    pub fn scroll_chat(&mut self, delta: isize) {
        self.chat_auto_scroll = false;
        let next = (self.chat_scroll as isize + delta).max(0);
        self.chat_scroll = next as u16;
    }

    pub fn toggle_current_action(&mut self) {
        if let Some(act) = self.ai_actions.get(self.ai_action_selected) {
            if self.checked_actions.contains(&act.id) {
                self.checked_actions.remove(&act.id);
            } else {
                self.checked_actions.insert(act.id.clone());
            }
        }
    }

    pub fn select_all_safe_actions(&mut self) {
        for act in &self.ai_actions {
            if act.risk == RiskLevel::Safe {
                self.checked_actions.insert(act.id.clone());
            }
        }
        let count = self.checked_actions.len();
        self.toast = Some(format!(
            "Selected {} safe action(s). Press x to review & run.",
            count
        ));
    }

    pub fn clear_checked_actions(&mut self) {
        self.checked_actions.clear();
        self.toast = Some("Cleared action selection.".to_string());
    }

    pub fn open_permissions_settings(&mut self) {
        match open_full_disk_access_settings() {
            Ok(()) => {
                self.toast = Some(
                    "Opened System Settings → Full Disk Access. Enable your terminal & restart tdy."
                        .to_string(),
                );
            }
            Err(e) => {
                self.toast = Some(format!("Could not open System Settings: {}", e));
            }
        }
    }

    pub fn reveal_selected_in_finder(&mut self) {
        let target: Option<PathBuf> = match self.active_tab {
            ActiveTab::Apps => self
                .visible_apps()
                .get(self.app_selected)
                .map(|a| a.bundle_path.clone()),
            ActiveTab::Folders => self.selected_folder_entry().map(|e| e.path),
            ActiveTab::Caches => self
                .report
                .as_ref()
                .and_then(|r| r.caches.get(self.cache_selected))
                .map(|c| c.path.clone()),
        };

        if let Some(path) = target {
            match reveal_in_finder(&path) {
                Ok(_) => {
                    self.toast = Some(format!("Revealed {} in Finder", shorten_home(&path)));
                }
                Err(e) => {
                    self.toast = Some(format!("Could not open Finder: {}", e));
                }
            }
        }
    }
}

/// Re-derive each cached ancestor's size from its freshly scanned children so parents never
/// show stale totals that their listed contents can't add up to.
fn refresh_ancestor_sizes(cache: &mut HashMap<PathBuf, Vec<FolderEntry>>, path: &Path) {
    let mut current = path.to_path_buf();
    while let Some(parent) = current.parent().map(Path::to_path_buf) {
        let Some(children) = cache.get(&current) else {
            return;
        };
        let bytes = children.iter().map(|e| e.bytes).sum();
        let file_count = children.iter().map(|e| e.file_count).sum();
        let large_files = largest_files_within(children);
        let Some(siblings) = cache.get_mut(&parent) else {
            return;
        };
        let Some(entry) = siblings.iter_mut().find(|e| e.path == current) else {
            return;
        };
        entry.bytes = bytes;
        entry.file_count = file_count;
        entry.large_files = large_files;
        siblings.sort_by(|a, b| b.bytes.cmp(&a.bytes));
        current = parent;
    }
}

/// Large files buried inside collapsed sibling folders, surfaced at this level of the tree.
fn nested_large_files(
    parent_path: &Path,
    entries: &[FolderEntry],
    expanded: &HashSet<PathBuf>,
) -> Vec<FolderEntry> {
    let mut files: Vec<&LargeFile> = entries
        .iter()
        .filter(|e| e.is_dir && !expanded.contains(&e.path))
        .flat_map(|e| e.large_files.iter())
        .collect();
    files.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    files.truncate(MAX_NESTED_FILES_PER_LEVEL);
    files
        .into_iter()
        .map(|f| FolderEntry {
            name: f
                .path
                .strip_prefix(parent_path)
                .unwrap_or(&f.path)
                .to_string_lossy()
                .to_string(),
            path: f.path.clone(),
            bytes: f.bytes,
            file_count: 1,
            is_dir: false,
            last_modified_days: None,
            denied_count: 0,
            large_files: Vec::new(),
        })
        .collect()
}

const MAX_NESTED_FILES_PER_LEVEL: usize = 8;

#[allow(clippy::too_many_arguments)]
fn flatten_folder_tree(
    parent_path: &Path,
    entries: &[FolderEntry],
    cache: &HashMap<PathBuf, Vec<FolderEntry>>,
    expanded: &HashSet<PathBuf>,
    loading: &HashSet<PathBuf>,
    depth: usize,
    ancestor_has_next: &mut Vec<bool>,
    out: &mut Vec<FolderTreeRow>,
) {
    let parent_total = entries.iter().map(|e| e.bytes).sum::<u64>().max(1);
    let sibling_max = entries.iter().map(|e| e.bytes).max().unwrap_or(1).max(1);
    let nested_files = nested_large_files(parent_path, entries, expanded);
    let count = entries.len() + nested_files.len();

    for (idx, entry) in entries.iter().enumerate() {
        let is_last = idx + 1 == count;
        let is_loading = entry.is_dir && loading.contains(&entry.path);
        let is_expanded = entry.is_dir
            && expanded.contains(&entry.path)
            && cache.get(&entry.path).is_some_and(|c| !c.is_empty());

        out.push(FolderTreeRow {
            entry: entry.clone(),
            depth,
            is_expanded,
            is_loading,
            is_nested_file: false,
            is_last_sibling: is_last,
            ancestor_has_next: ancestor_has_next.clone(),
            parent_total_bytes: parent_total,
            sibling_max_bytes: sibling_max,
            parent_path: parent_path.to_path_buf(),
        });

        if is_expanded
            && let Some(children) = cache.get(&entry.path)
        {
            if depth >= 1 {
                ancestor_has_next.push(!is_last);
            }
            flatten_folder_tree(
                &entry.path,
                children,
                cache,
                expanded,
                loading,
                depth + 1,
                ancestor_has_next,
                out,
            );
            if depth >= 1 {
                ancestor_has_next.pop();
            }
        }
    }

    for (idx, file) in nested_files.into_iter().enumerate() {
        out.push(FolderTreeRow {
            entry: file,
            depth,
            is_expanded: false,
            is_loading: false,
            is_nested_file: true,
            is_last_sibling: entries.len() + idx + 1 == count,
            ancestor_has_next: ancestor_has_next.clone(),
            parent_total_bytes: parent_total,
            sibling_max_bytes: sibling_max,
            parent_path: parent_path.to_path_buf(),
        });
    }
}

fn clamp_move(cur: usize, len: usize, delta: isize) -> usize {
    if len == 0 {
        return 0;
    }
    let next = (cur as isize + delta).clamp(0, (len - 1) as isize);
    next as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(path: &str, bytes: u64) -> FolderEntry {
        let p = PathBuf::from(path);
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        FolderEntry {
            name,
            path: p,
            bytes,
            file_count: 10,
            is_dir: true,
            last_modified_days: None,
            denied_count: 0,
            large_files: Vec::new(),
        }
    }

    fn file(path: &str, bytes: u64) -> FolderEntry {
        let p = PathBuf::from(path);
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        FolderEntry {
            name,
            path: p,
            bytes,
            file_count: 1,
            is_dir: false,
            last_modified_days: None,
            denied_count: 0,
            large_files: Vec::new(),
        }
    }

    #[test]
    fn flattens_nested_expanded_folders_with_tree_guides() {
        let root = PathBuf::from("/root");
        let mut cache = HashMap::new();
        cache.insert(
            root.clone(),
            vec![dir("/root/Library", 1000), dir("/root/Downloads", 200)],
        );
        cache.insert(
            PathBuf::from("/root/Library"),
            vec![
                dir("/root/Library/AppSupport", 600),
                dir("/root/Library/Caches", 400),
            ],
        );
        cache.insert(
            PathBuf::from("/root/Library/AppSupport"),
            vec![dir("/root/Library/AppSupport/Google", 500), file("/root/Library/AppSupport/db", 100)],
        );
        cache.insert(
            PathBuf::from("/root/Library/Caches"),
            vec![file("/root/Library/Caches/pkg.tar", 400)],
        );

        let mut expanded = HashSet::new();
        expanded.insert(PathBuf::from("/root/Library"));
        expanded.insert(PathBuf::from("/root/Library/AppSupport"));
        expanded.insert(PathBuf::from("/root/Library/Caches"));

        let loading = HashSet::new();
        let mut out = Vec::new();
        let mut anc = Vec::new();
        flatten_folder_tree(
            &root,
            &cache[&root],
            &cache,
            &expanded,
            &loading,
            0,
            &mut anc,
            &mut out,
        );

        let names: Vec<(&str, usize, bool, Vec<bool>)> = out
            .iter()
            .map(|r| {
                (
                    r.entry.name.as_str(),
                    r.depth,
                    r.is_last_sibling,
                    r.ancestor_has_next.clone(),
                )
            })
            .collect();

        assert_eq!(
            names,
            vec![
                ("Library", 0, false, vec![]),
                ("AppSupport", 1, false, vec![]),
                ("Google", 2, false, vec![true]),
                ("db", 2, true, vec![true]),
                ("Caches", 1, true, vec![]),
                ("pkg.tar", 2, true, vec![false]),
                ("Downloads", 0, true, vec![]),
            ]
        );
    }

    fn big_file(path: &str, bytes: u64) -> LargeFile {
        LargeFile {
            path: PathBuf::from(path),
            bytes,
        }
    }

    #[test]
    fn surfaces_large_files_from_collapsed_folders() {
        let root = PathBuf::from("/private");
        let mut var = dir("/private/var", 30_000_000_000);
        var.large_files = vec![
            big_file("/private/var/vm/swapfile0", 2_000_000_000),
            big_file("/private/var/vm/sleepimage", 1_000_000_000),
        ];
        let mut cache = HashMap::new();
        cache.insert(root.clone(), vec![var, dir("/private/tmp", 100)]);

        let mut out = Vec::new();
        flatten_folder_tree(
            &root,
            &cache[&root],
            &cache,
            &HashSet::new(),
            &HashSet::new(),
            0,
            &mut Vec::new(),
            &mut out,
        );

        let rows: Vec<(&str, bool, bool)> = out
            .iter()
            .map(|r| (r.entry.name.as_str(), r.is_nested_file, r.is_last_sibling))
            .collect();
        assert_eq!(
            rows,
            vec![
                ("var", false, false),
                ("tmp", false, false),
                ("var/vm/swapfile0", true, false),
                ("var/vm/sleepimage", true, true),
            ]
        );
        assert_eq!(out[2].parent_total_bytes, 30_000_000_100);
    }

    #[test]
    fn expanded_folder_hides_its_large_files_from_parent_level() {
        let root = PathBuf::from("/private");
        let mut var = dir("/private/var", 3_000);
        var.large_files = vec![big_file("/private/var/vm/swapfile0", 2_000_000_000)];
        let mut cache = HashMap::new();
        cache.insert(root.clone(), vec![var]);
        cache.insert(PathBuf::from("/private/var"), vec![dir("/private/var/db", 3_000)]);
        let mut expanded = HashSet::new();
        expanded.insert(PathBuf::from("/private/var"));

        let mut out = Vec::new();
        flatten_folder_tree(
            &root,
            &cache[&root],
            &cache,
            &expanded,
            &HashSet::new(),
            0,
            &mut Vec::new(),
            &mut out,
        );

        let names: Vec<&str> = out.iter().map(|r| r.entry.name.as_str()).collect();
        assert_eq!(names, vec!["var", "db"]);
    }

    #[test]
    fn loaded_children_refresh_stale_ancestor_sizes() {
        let mut cache = HashMap::new();
        cache.insert(
            PathBuf::from("/"),
            vec![dir("/private", 38_000), dir("/Users", 20_000)],
        );
        cache.insert(
            PathBuf::from("/private"),
            vec![dir("/private/var", 6_000), file("/private/big.img", 4_000)],
        );

        refresh_ancestor_sizes(&mut cache, Path::new("/private"));

        let top = &cache[Path::new("/")];
        assert_eq!(top[0].path, PathBuf::from("/Users"));
        assert_eq!(top[1].bytes, 10_000);
    }

    #[test]
    fn collapsing_parent_hides_nested_descendants() {
        let root = PathBuf::from("/root");
        let mut cache = HashMap::new();
        cache.insert(
            root.clone(),
            vec![dir("/root/Library", 1000), dir("/root/Downloads", 200)],
        );
        cache.insert(
            PathBuf::from("/root/Library"),
            vec![dir("/root/Library/AppSupport", 600)],
        );
        cache.insert(
            PathBuf::from("/root/Library/AppSupport"),
            vec![file("/root/Library/AppSupport/db", 100)],
        );

        // AppSupport is in expanded set, but Library is collapsed
        let mut expanded = HashSet::new();
        expanded.insert(PathBuf::from("/root/Library/AppSupport"));

        let loading = HashSet::new();
        let mut out = Vec::new();
        let mut anc = Vec::new();
        flatten_folder_tree(
            &root,
            &cache[&root],
            &cache,
            &expanded,
            &loading,
            0,
            &mut anc,
            &mut out,
        );

        let names: Vec<&str> = out.iter().map(|r| r.entry.name.as_str()).collect();
        assert_eq!(names, vec!["Library", "Downloads"]);
    }

    #[test]
    fn prunes_completed_ai_actions_and_keeps_failed_and_unrun() {
        let (tx, rx) = mpsc::channel();
        let make_action = |id: &str| CleanupAction {
            id: id.to_string(),
            title: id.to_string(),
            category: "cache".to_string(),
            risk: RiskLevel::Safe,
            estimated_bytes: 100,
            rationale: "test".to_string(),
            command: "echo ok".to_string(),
            requires_sudo: false,
        };
        let make_res = |id: &str, success: bool| ActionExecutionResult {
            action_id: id.to_string(),
            success,
            exit_code: Some(if success { 0 } else { 1 }),
            stdout: String::new(),
            stderr: String::new(),
            reclaimed_bytes: 0,
            duration_ms: 1,
        };

        let mut app = App {
            scan_root: PathBuf::from("/"),
            model: None,
            detected_harnesses: Vec::new(),
            active_harness_idx: 0,
            focus: FocusPane::AiActions,
            active_tab: ActiveTab::Apps,
            report: None,
            disk_override: None,
            scanning: false,
            is_root: false,
            scan_stage: String::new(),
            scan_stage_enum: ScanStage::Done,
            stage_started_at: Instant::now(),
            scan_progress_floor: 1.0,
            scan_error: None,
            scan_generation: 0,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            app_selected: 0,
            app_sort: AppSort::Total,
            filter_mode: false,
            filter_query: String::new(),
            folder_root: None,
            folder_cache: HashMap::new(),
            expanded_folders: HashSet::new(),
            folder_loading: HashSet::new(),
            folder_selected: 0,
            folder_table_state: TableState::default(),
            cache_selected: 0,
            chat_messages: Vec::new(),
            chat_input: String::new(),
            chat_scroll: 0,
            chat_auto_scroll: true,
            ai_loading: false,
            ai_loading_label: None,
            initial_audit_triggered: false,
            ai_actions: vec![make_action("ok-1"), make_action("fail-1"), make_action("unrun-1")],
            ai_action_selected: 2,
            checked_actions: HashSet::from(["ok-1".to_string(), "fail-1".to_string()]),
            executing: false,
            exec_status: None,
            exec_results: HashMap::from([
                ("ok-1".to_string(), make_res("ok-1", true)),
                ("fail-1".to_string(), make_res("fail-1", false)),
            ]),
            exec_batch_summary: Vec::new(),
            modal: ModalState::None,
            toast: None,
            hitboxes: UiHitboxes::default(),
            started_at: Instant::now(),
            tick: 0,
            should_quit: false,
            tx,
            rx,
        };

        app.prune_completed_ai_actions();
        let remaining: Vec<&str> = app.ai_actions.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(remaining, vec!["fail-1", "unrun-1"]);
        assert!(!app.exec_results.contains_key("ok-1"));
        assert!(app.exec_results.contains_key("fail-1"));
        assert_eq!(app.ai_action_selected, 1);

        // If all remaining succeed, actions clear and focus returns to Explorer
        app.exec_results.insert("fail-1".to_string(), make_res("fail-1", true));
        app.exec_results.insert("unrun-1".to_string(), make_res("unrun-1", true));
        app.prune_completed_ai_actions();
        assert!(app.ai_actions.is_empty());
        assert_eq!(app.focus, FocusPane::Explorer);
    }
}
