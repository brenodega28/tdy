pub mod app;
pub mod ui;

use crate::harness::HarnessPreference;
use crate::tui::app::{ActiveTab, App, FocusPane, ModalState};
use anyhow::Result;
use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::Rect;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

pub fn run_tui(scan_root: PathBuf, pref: HarnessPreference, model: Option<String>) -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;

    // Ensure terminal & mouse capture state are restored even if a panic occurs
    let orig_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, DisableMouseCapture);
        orig_hook(info);
    }));

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let mut app = App::new(scan_root, pref, model);
    let run_result = event_loop(&mut terminal, &mut app);

    app.cancel_flag.store(true, Ordering::Relaxed);
    disable_raw_mode()?;
    execute!(
        terminal.backend_mut(),
        LeaveAlternateScreen,
        DisableMouseCapture
    )?;
    terminal.show_cursor()?;

    run_result
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
) -> Result<()> {
    let frame_duration = Duration::from_millis(80);
    let mut last_draw = Instant::now() - frame_duration;

    while !app.should_quit {
        let had_bg = app.poll_events();
        let now = Instant::now();
        if had_bg || now.duration_since(last_draw) >= frame_duration {
            terminal.draw(|f| ui::render(f, app))?;
            last_draw = now;
        }

        let wait = frame_duration
            .saturating_sub(last_draw.elapsed())
            .min(Duration::from_millis(40));
        if event::poll(wait)? {
            let mut needs_redraw = false;
            loop {
                match event::read()? {
                    Event::Key(key) if key.kind == KeyEventKind::Press => {
                        handle_key(app, key);
                        needs_redraw = true;
                    }
                    Event::Mouse(mouse) => {
                        if !matches!(mouse.kind, MouseEventKind::Moved) {
                            handle_mouse(app, mouse);
                            needs_redraw = true;
                        }
                    }
                    Event::Resize(_, _) => {
                        needs_redraw = true;
                    }
                    _ => {}
                }
                if !event::poll(Duration::ZERO)? {
                    break;
                }
            }
            if needs_redraw && !app.should_quit {
                app.poll_events();
                terminal.draw(|f| ui::render(f, app))?;
                last_draw = Instant::now();
            }
        }
    }
    Ok(())
}

fn rect_contains(rect: Rect, col: u16, row: u16) -> bool {
    col >= rect.x
        && col < rect.x.saturating_add(rect.width)
        && row >= rect.y
        && row < rect.y.saturating_add(rect.height)
}

fn handle_mouse(app: &mut App, mouse: MouseEvent) {
    if !matches!(app.modal, ModalState::None) {
        return;
    }

    let col = mouse.column;
    let row = mouse.row;

    match mouse.kind {
        MouseEventKind::Down(MouseButton::Left) => {
            // Check clickable action buttons first
            if let Some(btn) = app.hitboxes.delete_app_btn {
                if rect_contains(btn, col, row) {
                    app.focus = FocusPane::Explorer;
                    app.request_delete_selected_app();
                    return;
                }
            }
            if let Some(btn) = app.hitboxes.clear_cache_btn {
                if rect_contains(btn, col, row) {
                    app.focus = FocusPane::Explorer;
                    app.request_clear_selected_cache();
                    return;
                }
            }
            if let Some(btn) = app.hitboxes.run_ai_btn {
                if rect_contains(btn, col, row) {
                    app.request_execute_checked();
                    return;
                }
            }
            if let Some(btn) = app.hitboxes.quick_audit_btn {
                if rect_contains(btn, col, row) {
                    app.send_quick_audit();
                    return;
                }
            }

            // Tab header clicks
            for (idx, rect) in app.hitboxes.tab_rects.iter().enumerate() {
                if rect.width > 0 && rect_contains(*rect, col, row) {
                    app.active_tab = ActiveTab::all()[idx];
                    app.focus = FocusPane::Explorer;
                    return;
                }
            }

            // Focus AI input / actions / explorer by click region
            if rect_contains(app.hitboxes.ai_input_area, col, row) {
                app.focus_ai_input();
            } else if app.hitboxes.ai_actions_area.height > 0
                && rect_contains(app.hitboxes.ai_actions_area, col, row)
            {
                app.focus = FocusPane::AiActions;
                app.filter_mode = false;
            } else if rect_contains(app.hitboxes.ai_panel_area, col, row) {
                app.focus_ai_input();
            } else if rect_contains(app.hitboxes.explorer_area, col, row) {
                app.focus = FocusPane::Explorer;
                if app.active_tab == ActiveTab::Folders
                    && app.hitboxes.folder_rows_area.height > 0
                    && rect_contains(app.hitboxes.folder_rows_area, col, row)
                {
                    let clicked = app.folder_table_state.offset()
                        + (row - app.hitboxes.folder_rows_area.y) as usize;
                    let len = app.visible_folder_rows().len();
                    if clicked < len {
                        if clicked == app.folder_selected {
                            app.toggle_selected_folder();
                        } else {
                            app.folder_selected = clicked;
                        }
                    }
                }
            }
        }
        MouseEventKind::ScrollUp => {
            if rect_contains(app.hitboxes.ai_panel_area, col, row) {
                app.scroll_chat(-3);
            } else if rect_contains(app.hitboxes.explorer_area, col, row) {
                app.move_explorer_selection(-3);
            }
        }
        MouseEventKind::ScrollDown => {
            if rect_contains(app.hitboxes.ai_panel_area, col, row) {
                app.scroll_chat(3);
            } else if rect_contains(app.hitboxes.explorer_area, col, row) {
                app.move_explorer_selection(3);
            }
        }
        _ => {}
    }
}

fn handle_key(app: &mut App, key: KeyEvent) {
    // Ctrl+C always quits cleanly
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        app.should_quit = true;
        return;
    }

    // Handle active modal first
    match app.modal {
        ModalState::ConfirmExecute(_) => {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => app.confirm_execute(),
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    app.modal = ModalState::None;
                }
                _ => {}
            }
            return;
        }
        ModalState::ConfirmDeleteApp(_) => {
            match key.code {
                KeyCode::Char('t') | KeyCode::Char('T') | KeyCode::Char('y')
                | KeyCode::Char('Y') => {
                    app.confirm_delete_app(true);
                }
                KeyCode::Char('P') => {
                    app.confirm_delete_app(false);
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    app.modal = ModalState::None;
                }
                _ => {}
            }
            return;
        }
        ModalState::ConfirmClearCache { .. } => {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    app.confirm_clear_cache();
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    app.modal = ModalState::None;
                }
                _ => {}
            }
            return;
        }
        ModalState::Permissions => {
            match key.code {
                KeyCode::Char('o') | KeyCode::Char('O') | KeyCode::Enter => {
                    app.open_permissions_settings();
                }
                KeyCode::Esc | KeyCode::Char('p') | KeyCode::Char('q') => {
                    app.modal = ModalState::None;
                }
                _ => {}
            }
            return;
        }
        ModalState::Help => {
            match key.code {
                KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') | KeyCode::Enter => {
                    app.modal = ModalState::None;
                }
                _ => {}
            }
            return;
        }
        ModalState::None => {}
    }

    // Handle inline filter input in Apps tab
    if app.filter_mode {
        match key.code {
            KeyCode::Esc => {
                app.filter_mode = false;
                app.filter_query.clear();
                app.app_selected = 0;
            }
            KeyCode::Enter => {
                app.filter_mode = false;
            }
            KeyCode::Backspace => {
                app.filter_query.pop();
                app.app_selected = 0;
            }
            KeyCode::Char(c) => {
                app.filter_query.push(c);
                app.app_selected = 0;
            }
            _ => {}
        }
        return;
    }

    // Focus-specific handling for AI Chat Input
    if app.focus == FocusPane::AiInput {
        if app.ai_chat_disabled() {
            app.focus = FocusPane::Explorer;
        } else {
            if key.modifiers.contains(KeyModifiers::CONTROL) {
                match key.code {
                    KeyCode::Char('x') => {
                        app.request_execute_checked();
                        return;
                    }
                    KeyCode::Char('u') => {
                        app.chat_input.clear();
                        return;
                    }
                    _ => {}
                }
            }
            match key.code {
                KeyCode::Esc => {
                    app.focus = FocusPane::Explorer;
                }
                KeyCode::Tab => {
                    app.cycle_focus();
                }
                KeyCode::BackTab => {
                    app.focus = FocusPane::Explorer;
                }
                KeyCode::Enter => {
                    app.submit_chat_input();
                }
                KeyCode::Backspace => {
                    app.chat_input.pop();
                }
                KeyCode::Up => {
                    if !app.ai_actions.is_empty() {
                        app.focus = FocusPane::AiActions;
                    } else {
                        app.scroll_chat(-3);
                    }
                }
                KeyCode::PageUp => app.scroll_chat(-6),
                KeyCode::PageDown => app.scroll_chat(6),
                KeyCode::Char(c) => {
                    app.chat_input.push(c);
                }
                _ => {}
            }
            return;
        }
    }

    // Focus-specific handling for AI Suggested Commands
    if app.focus == FocusPane::AiActions {
        match key.code {
            KeyCode::Char('q') => app.should_quit = true,
            KeyCode::Char('?') => app.modal = ModalState::Help,
            KeyCode::Char('p') => app.modal = ModalState::Permissions,
            KeyCode::Esc | KeyCode::BackTab => app.focus = FocusPane::Explorer,
            KeyCode::Tab => app.cycle_focus(),
            KeyCode::Char('i') => app.focus_ai_input(),
            KeyCode::Char('a') => app.send_quick_audit(),
            KeyCode::Char('H') => app.cycle_harness(),
            KeyCode::Up | KeyCode::Char('k') => app.move_ai_action_selection(-1),
            KeyCode::Down | KeyCode::Char('j') => app.move_ai_action_selection(1),
            KeyCode::PageUp => app.scroll_chat(-6),
            KeyCode::PageDown => app.scroll_chat(6),
            KeyCode::Char(' ') => app.toggle_current_action(),
            KeyCode::Char('S') => app.select_all_safe_actions(),
            KeyCode::Char('c') => app.clear_checked_actions(),
            KeyCode::Char('x') | KeyCode::Enter => app.request_execute_checked(),
            KeyCode::Left => {
                app.focus = FocusPane::Explorer;
                app.active_tab = app.active_tab.prev();
            }
            KeyCode::Right => {
                app.focus = FocusPane::Explorer;
                app.active_tab = app.active_tab.next();
            }
            _ => {}
        }
        return;
    }

    // FocusPane::Explorer (Left Tabs & Lists)
    if key.code == KeyCode::Esc && app.active_tab == ActiveTab::Apps && !app.filter_query.is_empty()
    {
        app.filter_query.clear();
        app.app_selected = 0;
        return;
    }

    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('x') {
        app.request_execute_checked();
        return;
    }

    match key.code {
        KeyCode::Char('q') => app.should_quit = true,
        KeyCode::Char('?') => app.modal = ModalState::Help,
        KeyCode::Char('p') => app.modal = ModalState::Permissions,

        // Left / Right arrows navigate between tabs!
        KeyCode::Left => app.active_tab = app.active_tab.prev(),
        KeyCode::Right => app.active_tab = app.active_tab.next(),
        KeyCode::Char('1') => app.active_tab = ActiveTab::Apps,
        KeyCode::Char('2') => app.active_tab = ActiveTab::Folders,
        KeyCode::Char('3') => app.active_tab = ActiveTab::Caches,

        // Focus AI chat panel
        KeyCode::Tab => app.cycle_focus(),
        KeyCode::Char('i') => app.focus_ai_input(),
        KeyCode::Char('a') => app.send_quick_audit(),
        KeyCode::Char('H') => app.cycle_harness(),

        // List movement
        KeyCode::Up | KeyCode::Char('k') => app.move_explorer_selection(-1),
        KeyCode::Down | KeyCode::Char('j') => app.move_explorer_selection(1),
        KeyCode::PageUp => app.move_explorer_selection(-10),
        KeyCode::PageDown => app.move_explorer_selection(10),
        KeyCode::Home | KeyCode::Char('g') => app.move_explorer_selection(-10_000),
        KeyCode::End | KeyCode::Char('G') => app.move_explorer_selection(10_000),

        KeyCode::Char('r') => app.start_scan(),
        KeyCode::Char('o') => app.reveal_selected_in_finder(),

        // Apps tab actions
        KeyCode::Char('s') if app.active_tab == ActiveTab::Apps => {
            app.app_sort = app.app_sort.next();
            app.app_selected = 0;
        }
        KeyCode::Char('/') if app.active_tab == ActiveTab::Apps => {
            app.filter_mode = true;
        }
        KeyCode::Char('d') | KeyCode::Delete if app.active_tab == ActiveTab::Apps => {
            app.request_delete_selected_app();
        }

        // Big Folders nested tree expand/collapse
        KeyCode::Enter | KeyCode::Char(' ') if app.active_tab == ActiveTab::Folders => {
            app.toggle_selected_folder();
        }
        KeyCode::Char('l') if app.active_tab == ActiveTab::Folders => {
            app.expand_selected_folder();
        }
        KeyCode::Backspace | KeyCode::Char('h') if app.active_tab == ActiveTab::Folders => {
            app.collapse_or_parent_folder();
        }

        // Caches tab clear action
        KeyCode::Char('d') | KeyCode::Delete if app.active_tab == ActiveTab::Caches => {
            app.request_clear_selected_cache();
        }
        _ => {}
    }
}
