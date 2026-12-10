use crate::executor::{
    ActionExecutionResult, DeleteAppResult, cache_clear_action, delete_app_paths, execute_action,
    reveal_in_finder,
};
use crate::format::{format_bytes, shorten_home};
use crate::harness::{
    ChatContextMessage, ChatTurnResponse, CleanupAction, DetectedHarness, HarnessKind,
    HarnessPreference, RiskLevel, detect_harnesses, resolve_harness,
};
use crate::scanner::{
    AppEntry, CacheEntry, DiskOverview, FolderEntry, ScanReport, ScanStage, get_disk_overview,
    run_full_scan, scan_folder_children,
};
use ratatui::layout::Rect;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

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
    Help,
}

#[derive(Debug, Default, Clone)]
pub struct UiHitboxes {
    pub explorer_area: Rect,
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

pub struct FolderFrame {
    pub path: PathBuf,
    pub entries: Vec<FolderEntry>,
    pub selected: usize,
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
    pub scan_stage: String,
    pub scan_error: Option<String>,
    pub cancel_flag: Arc<AtomicBool>,

    // Apps tab state
    pub app_selected: usize,
    pub app_sort: AppSort,
    pub filter_mode: bool,
    pub filter_query: String,

    // Folders tab state
    pub folder_stack: Vec<FolderFrame>,
    pub folder_cache: HashMap<PathBuf, Vec<FolderEntry>>,
    pub folder_loading: bool,

    // Caches tab state
    pub cache_selected: usize,

    // Right AI Chat panel state
    pub chat_messages: Vec<ChatMessage>,
    pub chat_input: String,
    pub chat_scroll: u16,
    pub chat_auto_scroll: bool,
    pub ai_loading: bool,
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
                "Hi! I'm connected via {}. Tell me what you want to clean or ask what's using your space — I'll suggest commands and run the ones you approve.\n\nTry: \"Free up 15 GB safely\" or press [a] for a quick audit.",
                h.kind.display_name()
            ),
            None => "No AI harness (`agy` or `claude`) detected in PATH. Install Antigravity CLI or Claude Code to chat with AI here.".to_string(),
        };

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
            scan_stage: "Starting scan...".to_string(),
            scan_error: None,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            app_selected: 0,
            app_sort: AppSort::Total,
            filter_mode: false,
            filter_query: String::new(),
            folder_stack: Vec::new(),
            folder_cache: HashMap::new(),
            folder_loading: false,
            cache_selected: 0,
            chat_messages: vec![ChatMessage {
                role: ChatRole::Assistant,
                text: welcome,
            }],
            chat_input: String::new(),
            chat_scroll: 0,
            chat_auto_scroll: true,
            ai_loading: false,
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

    pub fn cycle_focus(&mut self) {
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

    pub fn start_scan(&mut self) {
        if self.scanning {
            return;
        }
        self.cancel_flag.store(false, Ordering::Relaxed);
        self.scanning = true;
        self.scan_error = None;
        self.scan_stage = "Starting macOS storage scan...".to_string();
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
            ActiveTab::Folders => self
                .folder_stack
                .last()
                .and_then(|f| f.entries.get(f.selected))
                .map(|e| {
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
        self.send_chat_message(
            "Summarize what is using the most space on my Mac and suggest the highest-impact safe cleanup commands to run."
                .to_string(),
        );
    }

    pub fn submit_chat_input(&mut self) {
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
            self.toast = Some("Cleared AI chat history.".to_string());
            return;
        }
        self.chat_input.clear();
        self.send_chat_message(msg);
    }

    pub fn send_chat_message(&mut self, user_message: String) {
        if self.ai_loading {
            self.toast = Some("AI is still responding — please wait a moment.".to_string());
            return;
        }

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

        self.chat_messages.push(ChatMessage {
            role: ChatRole::User,
            text: user_message.clone(),
        });
        self.chat_auto_scroll = true;
        self.ai_loading = true;
        self.toast = None;

        let pref = match self.active_harness().map(|h| h.kind) {
            Some(HarnessKind::Agy) => HarnessPreference::Agy,
            Some(HarnessKind::Claude) => HarnessPreference::Claude,
            None => HarnessPreference::Auto,
        };
        let report = self.report.clone();
        let selected_ctx = self.selected_item_context();
        let model = self.model.clone();
        let tx = self.tx.clone();

        thread::spawn(move || {
            let result = resolve_harness(pref)
                .and_then(|h| {
                    h.chat(
                        report.as_ref(),
                        selected_ctx.as_deref(),
                        &history,
                        &user_message,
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

    pub fn poll_events(&mut self) {
        self.tick = self.tick.wrapping_add(1);

        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                BgEvent::ScanStage(stage) => {
                    self.scan_stage = stage.label().to_string();
                }
                BgEvent::ScanFinished(Ok(report)) => {
                    self.scanning = false;
                    self.scan_stage = format!(
                        "{} apps · {} caches · {:.1}s",
                        report.apps.len(),
                        report.caches.len(),
                        report.duration_ms as f64 / 1000.0
                    );
                    let root_path = report.scan_root.clone();
                    let root_entries = report.folders.clone();
                    self.folder_cache.clear();
                    self.folder_cache
                        .insert(root_path.clone(), root_entries.clone());
                    self.folder_stack = vec![FolderFrame {
                        path: root_path,
                        entries: root_entries,
                        selected: 0,
                    }];
                    self.app_selected = 0;
                    self.cache_selected = 0;
                    self.report = Some(report);
                }
                BgEvent::ScanFinished(Err(err)) => {
                    self.scanning = false;
                    self.scan_error = Some(err);
                }
                BgEvent::FolderLoaded { path, entries } => {
                    self.folder_loading = false;
                    self.folder_cache.insert(path.clone(), entries.clone());
                    self.folder_stack.push(FolderFrame {
                        path,
                        entries,
                        selected: 0,
                    });
                }
                BgEvent::ChatFinished(Ok(turn)) => {
                    self.ai_loading = false;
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

    pub fn current_folder_frame(&self) -> Option<&FolderFrame> {
        self.folder_stack.last()
    }

    pub fn drill_into_selected_folder(&mut self) {
        if self.folder_loading {
            return;
        }
        let target = {
            let Some(frame) = self.folder_stack.last() else {
                return;
            };
            let Some(entry) = frame.entries.get(frame.selected) else {
                return;
            };
            if !entry.is_dir {
                self.toast = Some(format!("{} is a file (press o to reveal in Finder)", entry.name));
                return;
            }
            entry.path.clone()
        };

        if let Some(cached) = self.folder_cache.get(&target).cloned() {
            self.folder_stack.push(FolderFrame {
                path: target,
                entries: cached,
                selected: 0,
            });
            return;
        }

        self.folder_loading = true;
        let tx = self.tx.clone();
        let cancel = self.cancel_flag.clone();
        thread::spawn(move || {
            let entries = scan_folder_children(&target, &cancel);
            let _ = tx.send(BgEvent::FolderLoaded {
                path: target,
                entries,
            });
        });
    }

    pub fn pop_folder(&mut self) {
        if self.folder_stack.len() > 1 {
            self.folder_stack.pop();
        }
    }

    pub fn move_explorer_selection(&mut self, delta: isize) {
        match self.active_tab {
            ActiveTab::Apps => {
                let len = self.visible_apps().len();
                self.app_selected = clamp_move(self.app_selected, len, delta);
            }
            ActiveTab::Folders => {
                if let Some(frame) = self.folder_stack.last_mut() {
                    let len = frame.entries.len();
                    frame.selected = clamp_move(frame.selected, len, delta);
                }
            }
            ActiveTab::Caches => {
                let len = self.report.as_ref().map(|r| r.caches.len()).unwrap_or(0);
                self.cache_selected = clamp_move(self.cache_selected, len, delta);
            }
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

    pub fn reveal_selected_in_finder(&mut self) {
        let target: Option<PathBuf> = match self.active_tab {
            ActiveTab::Apps => self
                .visible_apps()
                .get(self.app_selected)
                .map(|a| a.bundle_path.clone()),
            ActiveTab::Folders => self
                .folder_stack
                .last()
                .and_then(|f| f.entries.get(f.selected))
                .map(|e| e.path.clone()),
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

fn clamp_move(cur: usize, len: usize, delta: isize) -> usize {
    if len == 0 {
        return 0;
    }
    let next = (cur as isize + delta).clamp(0, (len - 1) as isize);
    next as usize
}
