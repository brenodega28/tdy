use crate::format::{format_bytes, shorten_home, size_bar, truncate_start, truncate_str};
use crate::harness::{CleanupAction, RiskLevel};
use crate::scanner::{AppEntry, CacheEntry};
use crate::tui::app::{ActiveTab, App, ChatRole, FocusPane, ModalState};
use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, Gauge, List, ListItem, Paragraph, Row, Table, TableState, Tabs,
    Wrap,
};

const ACCENT: Color = Color::Cyan;
const MUTED: Color = Color::DarkGray;
const HIGHLIGHT_BG: Color = Color::Rgb(30, 50, 70);

pub fn render(f: &mut Frame, app: &mut App) {
    // Reset dynamic hitboxes each frame
    app.hitboxes.explorer_area = Rect::default();
    app.hitboxes.folder_rows_area = Rect::default();
    app.hitboxes.ai_panel_area = Rect::default();
    app.hitboxes.ai_input_area = Rect::default();
    app.hitboxes.ai_actions_area = Rect::default();
    app.hitboxes.tab_rects = [Rect::default(); 3];
    app.hitboxes.delete_app_btn = None;
    app.hitboxes.clear_cache_btn = None;
    app.hitboxes.run_ai_btn = None;
    app.hitboxes.quick_audit_btn = None;

    // Full-screen Saturn-inspired launch screen during the initial storage scan
    if app.scanning && app.report.is_none() {
        render_launch_screen(f, app);
        return;
    }

    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Top header + disk gauge
            Constraint::Min(12),   // Split main area: Explorer (left) + AI Chat (right)
            Constraint::Length(2), // Footer hints / toast
        ])
        .split(f.area());

    render_header(f, app, root[0]);

    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(root[1]);

    app.hitboxes.explorer_area = body[0];
    app.hitboxes.ai_panel_area = body[1];

    render_explorer_pane(f, app, body[0]);
    render_ai_chat_panel(f, app, body[1]);
    render_footer(f, app, root[2]);

    match &app.modal {
        ModalState::None => {}
        ModalState::ConfirmExecute(actions) => render_confirm_execute_modal(f, actions),
        ModalState::ConfirmDeleteApp(entry) => render_confirm_delete_app_modal(f, entry),
        ModalState::ConfirmClearCache { cache, action } => {
            render_confirm_clear_cache_modal(f, cache, action)
        }
        ModalState::Permissions => render_permissions_modal(f, app),
        ModalState::Help => render_help_modal(f),
    }
}

fn render_header(f: &mut Frame, app: &App, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Length(25),
            Constraint::Min(28),
            Constraint::Length(24),
        ])
        .split(area);

    let root_badge = if app.is_root {
        Span::styled(
            " root ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(" user", Style::default().fg(MUTED))
    };

    let title = Paragraph::new(Line::from(vec![
        Span::styled(
            " tdy ",
            Style::default()
                .fg(Color::Black)
                .bg(ACCENT)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            " macOS ",
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
        root_badge,
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(MUTED)),
    );
    f.render_widget(title, cols[0]);

    if let Some(disk) = app.current_disk() {
        let pct = disk.used_percent();
        let ratio = (pct / 100.0).clamp(0.0, 1.0);
        let bar_color = if pct >= 90.0 {
            Color::Red
        } else if pct >= 75.0 {
            Color::Yellow
        } else {
            Color::Green
        };
        let label = format!(
            "{} / {} ({:.1}%) · {} free",
            format_bytes(disk.used_bytes),
            format_bytes(disk.total_bytes),
            pct,
            format_bytes(disk.available_bytes)
        );
        let gauge = Gauge::default()
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Macintosh HD ")
                    .border_style(Style::default().fg(MUTED)),
            )
            .gauge_style(Style::default().fg(bar_color).bg(Color::Rgb(35, 35, 45)))
            .ratio(ratio)
            .label(label);
        f.render_widget(gauge, cols[1]);
    } else {
        let loading = Paragraph::new(format!(" {} {}", app.spinner_char(), app.scan_stage))
            .block(Block::default().borders(Borders::ALL).title(" Disk "));
        f.render_widget(loading, cols[1]);
    }

    let harness_label = match app.active_harness() {
        Some(h) => Line::from(vec![
            Span::styled(" AI: ", Style::default().fg(MUTED)),
            Span::styled(
                h.kind.short_name(),
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                if app.detected_harnesses.len() > 1 {
                    " [H]"
                } else {
                    " ready"
                },
                Style::default().fg(MUTED),
            ),
        ]),
        None => Line::from(vec![
            Span::styled(" AI: ", Style::default().fg(MUTED)),
            Span::styled("none", Style::default().fg(Color::Yellow)),
        ]),
    };

    let harness_box = Paragraph::new(harness_label).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Harness ")
            .border_style(Style::default().fg(MUTED)),
    );
    f.render_widget(harness_box, cols[2]);
}

fn render_explorer_pane(f: &mut Frame, app: &mut App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(10)])
        .split(area);

    render_tabs(f, app, chunks[0]);

    if let Some(err) = &app.scan_error {
        let p = Paragraph::new(format!(
            "Scan failed: {}\n\nPress r to retry or q to quit.",
            err
        ))
        .style(Style::default().fg(Color::Red))
        .block(Block::default().borders(Borders::ALL).title(" Error "))
        .wrap(Wrap { trim: true });
        f.render_widget(p, chunks[1]);
    } else {
        match app.active_tab {
            ActiveTab::Apps => render_apps_tab(f, app, chunks[1]),
            ActiveTab::Folders => render_folders_tab(f, app, chunks[1]),
            ActiveTab::Caches => render_caches_tab(f, app, chunks[1]),
        }
    }
}

fn render_tabs(f: &mut Frame, app: &mut App, area: Rect) {
    let is_focused = app.focus == FocusPane::Explorer;
    let border_color = if is_focused { ACCENT } else { MUTED };

    let mut labels = Vec::new();
    for t in ActiveTab::all() {
        let mut label = t.title().to_string();
        if *t == ActiveTab::Apps {
            if let Some(r) = &app.report {
                label = format!("{} ({})", label, r.apps.len());
            }
        } else if *t == ActiveTab::Caches {
            if let Some(r) = &app.report {
                label = format!("{} ({})", label, r.caches.len());
            }
        }
        labels.push(label);
    }

    // Approximate clickable tab rects inside the tab bar for mouse clicks
    let mut cursor_x = area.x + 2;
    for (idx, lbl) in labels.iter().enumerate() {
        let w = (lbl.chars().count() as u16).min(area.width.saturating_sub(cursor_x - area.x));
        app.hitboxes.tab_rects[idx] = Rect::new(cursor_x, area.y + 1, w, 1);
        cursor_x = cursor_x.saturating_add(w + 3);
    }

    let titles: Vec<Line> = labels.into_iter().map(Line::from).collect();

    let status_right = if app.scanning {
        format!(" {} {} ", app.spinner_char(), app.scan_stage)
    } else if let Some(st) = &app.exec_status {
        format!(" {} {} ", app.spinner_char(), st)
    } else {
        format!(" ←/→ tabs · {} ", app.scan_stage)
    };

    let tabs = Tabs::new(titles)
        .select(app.active_tab.index())
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title_bottom(Line::from(status_right).right_aligned())
                .border_style(Style::default().fg(border_color)),
        )
        .highlight_style(
            Style::default()
                .fg(ACCENT)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        )
        .divider(" │ ");

    f.render_widget(tabs, area);
}

const LAUNCH_BG: Color = Color::Rgb(8, 9, 12);

const BROOM_FRAMES: [&[&str]; 8] = [
    // Frame 0: far left sweep
    &[
        "              /           ",
        "             /            ",
        "            /             ",
        "           /              ",
        "         _===_            ",
        "        /|||||\\           ",
        "       /|||||||\\   ·      ",
        "    *  '\"\"\"\"\"\"\"'  .  +    ",
    ],
    // Frame 1: mid-left moving right
    &[
        "             /            ",
        "            /             ",
        "           /              ",
        "           |              ",
        "         _===_            ",
        "        /|||||\\           ",
        "       /|||||||\\  · *     ",
        "       '\"\"\"\"\"\"\"'   +  .   ",
    ],
    // Frame 2: center sweeping right
    &[
        "            |             ",
        "            |             ",
        "            |             ",
        "            |             ",
        "          _===_           ",
        "         /|||||\\          ",
        "        /|||||||\\   * ·   ",
        "        '\"\"\"\"\"\"\"'    · .  ",
    ],
    // Frame 3: mid-right sweeping right
    &[
        "           \\              ",
        "            \\             ",
        "             \\            ",
        "              |           ",
        "            _===_         ",
        "           /|||||\\   ·    ",
        "          /|||||||\\ * +   ",
        "          '\"\"\"\"\"\"\"'  · .  ",
    ],
    // Frame 4: far right peak with sparkle burst
    &[
        "           \\              ",
        "            \\             ",
        "             \\            ",
        "              \\           ",
        "             _===_    *   ",
        "            /|||||\\  · +  ",
        "           /|||||||\\  ·   ",
        "           '\"\"\"\"\"\"\"' .    ",
    ],
    // Frame 5: mid-right returning left
    &[
        "           \\              ",
        "            \\             ",
        "             \\            ",
        "              |           ",
        "            _===_         ",
        "           /|||||\\    ·   ",
        "        · /|||||||\\       ",
        "       .  '\"\"\"\"\"\"\"'       ",
    ],
    // Frame 6: center returning left
    &[
        "            |             ",
        "            |             ",
        "            |             ",
        "            |             ",
        "          _===_           ",
        "      ·  /|||||\\          ",
        "     *  /|||||||\\         ",
        "    .   '\"\"\"\"\"\"\"'         ",
    ],
    // Frame 7: mid-left returning left
    &[
        "             /            ",
        "            /             ",
        "           /              ",
        "           |              ",
        "         _===_            ",
        "     ·  /|||||\\           ",
        "    +  /|||||||\\          ",
        "   . * '\"\"\"\"\"\"\"'          ",
    ],
];

fn style_broom_line(row_idx: usize, raw: &str) -> Line<'static> {
    let spans: Vec<Span<'static>> = raw
        .chars()
        .map(|ch| {
            let style = match ch {
                ' ' => Style::default().bg(LAUNCH_BG),
                '*' | '+' => Style::default()
                    .fg(Color::Rgb(160, 222, 255))
                    .bg(LAUNCH_BG)
                    .add_modifier(Modifier::BOLD),
                '·' | '.' => Style::default().fg(Color::Rgb(86, 128, 175)).bg(LAUNCH_BG),
                '=' | '_' if row_idx == 4 => Style::default()
                    .fg(Color::Rgb(135, 205, 255))
                    .bg(LAUNCH_BG)
                    .add_modifier(Modifier::BOLD),
                '\'' | '"' => Style::default().fg(Color::Rgb(170, 214, 255)).bg(LAUNCH_BG),
                '/' | '\\' | '|' if row_idx < 4 => {
                    Style::default().fg(Color::Rgb(212, 224, 240)).bg(LAUNCH_BG)
                }
                _ => Style::default()
                    .fg(Color::Rgb(236, 244, 255))
                    .bg(LAUNCH_BG),
            };
            Span::styled(ch.to_string(), style)
        })
        .collect();
    Line::from(spans)
}

fn build_shimmer_progress_line(width: usize, progress: f64, tick: usize) -> Line<'static> {
    let filled = ((progress.clamp(0.0, 1.0) * width as f64).round() as usize).clamp(1, width);
    let cycle = width + 10;
    let comet = (tick % cycle) as isize - 5;
    let mut spans = Vec::with_capacity(width);
    for i in 0..width {
        let dist = (i as isize - comet).abs();
        let (ch, color) = if i < filled {
            match dist {
                0 => ("━", Color::Rgb(240, 248, 255)),
                1 => ("━", Color::Rgb(165, 218, 255)),
                _ => ("━", Color::Rgb(105, 178, 240)),
            }
        } else {
            match dist {
                0 => ("─", Color::Rgb(140, 185, 230)),
                1 => ("─", Color::Rgb(78, 108, 148)),
                _ => ("─", Color::Rgb(34, 38, 46)),
            }
        };
        spans.push(Span::styled(ch, Style::default().fg(color).bg(LAUNCH_BG)));
    }
    Line::from(spans)
}

fn render_launch_screen(f: &mut Frame, app: &App) {
    let area = f.area();
    f.render_widget(
        Block::default().style(Style::default().bg(LAUNCH_BG)),
        area,
    );

    let frame = BROOM_FRAMES[(app.tick / 2) % BROOM_FRAMES.len()];
    let progress = app.estimated_scan_progress();
    let pct = (progress * 100.0).round() as u8;
    let step = app.scan_stage_enum.step_index();
    let total_steps = crate::scanner::ScanStage::total_steps();

    let mut hero_lines: Vec<Line> = Vec::with_capacity(19);

    for (idx, raw) in frame.iter().enumerate() {
        hero_lines.push(style_broom_line(idx, raw));
    }

    hero_lines.push(Line::from(""));

    let logo_style = Style::default()
        .fg(Color::Rgb(245, 248, 255))
        .bg(LAUNCH_BG)
        .add_modifier(Modifier::BOLD);
    hero_lines.push(Line::from(Span::styled("▀█▀  █▀▄  █ █", logo_style)));
    hero_lines.push(Line::from(Span::styled(" █   █ █  ▀▄▀", logo_style)));
    hero_lines.push(Line::from(Span::styled(" ▀   █▄▀   █ ", logo_style)));

    hero_lines.push(Line::from(""));
    hero_lines.push(build_shimmer_progress_line(32, progress, app.tick));
    hero_lines.push(Line::from(""));
    hero_lines.push(Line::from(vec![
        Span::styled(
            format!("Step {}/{} · ", step, total_steps),
            Style::default().fg(Color::Rgb(115, 170, 225)).bg(LAUNCH_BG),
        ),
        Span::styled(
            app.scan_stage.as_str(),
            Style::default().fg(Color::Rgb(145, 152, 166)).bg(LAUNCH_BG),
        ),
        Span::styled(
            format!("  {}%", pct),
            Style::default()
                .fg(Color::Rgb(185, 200, 220))
                .bg(LAUNCH_BG)
                .add_modifier(Modifier::BOLD),
        ),
    ]));

    hero_lines.push(Line::from(""));
    if app.is_root {
        hero_lines.push(Line::from(vec![
            Span::styled(
                "Root access: enabled",
                Style::default()
                    .fg(Color::Rgb(235, 195, 105))
                    .bg(LAUNCH_BG)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                " · scanning protected system folders (takes more time)",
                Style::default().fg(Color::Rgb(118, 126, 140)).bg(LAUNCH_BG),
            ),
        ]));
    } else {
        hero_lines.push(Line::from(vec![
            Span::styled(
                "Root access: none",
                Style::default().fg(Color::Rgb(126, 134, 148)).bg(LAUNCH_BG),
            ),
            Span::styled(
                " · run `sudo tdy` for full system scan (takes more time)",
                Style::default().fg(Color::Rgb(88, 95, 108)).bg(LAUNCH_BG),
            ),
        ]));
    }

    let hero_height = hero_lines.len() as u16;
    let footer_reserved = 3u16;
    let usable_h = area.height.saturating_sub(footer_reserved);
    let top_pad = usable_h.saturating_sub(hero_height) / 2;

    let hero_area = Rect::new(
        area.x,
        area.y.saturating_add(top_pad),
        area.width,
        hero_height.min(usable_h),
    );
    f.render_widget(
        Paragraph::new(hero_lines)
            .alignment(Alignment::Center)
            .style(Style::default().bg(LAUNCH_BG)),
        hero_area,
    );

    if area.height >= 4 {
        let version_area = Rect::new(
            area.x,
            area.y + area.height.saturating_sub(2),
            area.width,
            1,
        );
        let version_line = Line::from(Span::styled(
            concat!("v", env!("CARGO_PKG_VERSION")),
            Style::default().fg(Color::Rgb(76, 82, 94)).bg(LAUNCH_BG),
        ));
        f.render_widget(
            Paragraph::new(version_line)
                .alignment(Alignment::Center)
                .style(Style::default().bg(LAUNCH_BG)),
            version_area,
        );
    }
}

fn render_apps_tab(f: &mut Frame, app: &mut App, area: Rect) {
    let is_focused = app.focus == FocusPane::Explorer;
    let border_color = if is_focused { ACCENT } else { MUTED };

    let panes = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(9), Constraint::Length(8)])
        .split(area);

    let apps = app.visible_apps();
    let max_bytes = apps.iter().map(|a| a.total_bytes).max().unwrap_or(1).max(1);

    let header = Row::new(vec![
        Cell::from("Application"),
        Cell::from("Total").style(Style::default().fg(ACCENT)),
        Cell::from("Bundle"),
        Cell::from("Data"),
        Cell::from("Cache"),
        Cell::from("Share"),
    ])
    .style(
        Style::default()
            .fg(Color::White)
            .add_modifier(Modifier::BOLD),
    )
    .bottom_margin(1);

    let rows: Vec<Row> = apps
        .iter()
        .map(|entry| {
            let ratio = entry.total_bytes as f64 / max_bytes as f64;
            Row::new(vec![
                Cell::from(truncate_str(&entry.name, 22)),
                Cell::from(format_bytes(entry.total_bytes))
                    .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                Cell::from(format_bytes(entry.bundle_bytes)),
                Cell::from(format_bytes(entry.support_bytes)),
                Cell::from(format_bytes(entry.cache_bytes)).style(Style::default().fg(Color::Cyan)),
                Cell::from(size_bar(ratio, 8)).style(Style::default().fg(ACCENT)),
            ])
        })
        .collect();

    let title = if app.filter_mode {
        format!(
            " Applications [Sort: {}] · Filter: {}▌ ",
            app.app_sort.label(),
            app.filter_query
        )
    } else if !app.filter_query.is_empty() {
        format!(
            " Applications [Sort: {}] · Filter: \"{}\" (Esc clear) ",
            app.app_sort.label(),
            app.filter_query
        )
    } else {
        format!(" Applications [Sort: {} (s) · Filter (/)] ", app.app_sort.label())
    };

    let table = Table::new(
        rows,
        [
            Constraint::Min(15),
            Constraint::Length(10),
            Constraint::Length(9),
            Constraint::Length(9),
            Constraint::Length(9),
            Constraint::Length(9),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(title)
            .border_style(Style::default().fg(border_color)),
    )
    .row_highlight_style(
        Style::default()
            .bg(HIGHLIGHT_BG)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("▸ ");

    let mut state = TableState::default();
    if !apps.is_empty() {
        state.select(Some(app.app_selected.min(apps.len() - 1)));
    }
    f.render_stateful_widget(table, panes[0], &mut state);

    // Bottom detail & action bar with clickable [d] Delete App button
    let selected_clone = apps.get(app.app_selected).cloned().cloned();
    let detail_block = Block::default()
        .borders(Borders::ALL)
        .title(" Selected App & Actions ")
        .border_style(Style::default().fg(MUTED));
    let inner = detail_block.inner(panes[1]);
    f.render_widget(detail_block, panes[1]);

    if let Some(selected) = selected_clone {
        let rows_layout = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(3), Constraint::Length(1)])
            .split(inner);

        let mut lines = vec![Line::from(vec![
            Span::styled(
                selected.name.clone(),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(
                    "  {}  ({})",
                    format_bytes(selected.total_bytes),
                    selected.bundle_id.as_deref().unwrap_or("no bundle id")
                ),
                Style::default().fg(Color::Yellow),
            ),
        ])];

        for loc in selected.locations.iter().take(4) {
            lines.push(Line::from(vec![
                Span::styled(
                    format!(" {:>9} ", format_bytes(loc.bytes)),
                    Style::default().fg(Color::Green),
                ),
                Span::styled(format!("[{}] ", loc.kind.label()), Style::default().fg(MUTED)),
                Span::styled(
                    truncate_str(&shorten_home(&loc.path), 46),
                    Style::default().fg(Color::Gray),
                ),
            ]));
        }
        f.render_widget(Paragraph::new(lines), rows_layout[0]);

        // Action buttons row
        let btn_text = " [d] Delete App ";
        let btn_line = Line::from(vec![
            Span::styled(
                btn_text,
                Style::default()
                    .fg(Color::White)
                    .bg(Color::Red)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("  "),
            Span::styled(
                " [o] Reveal in Finder ",
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Gray)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("  ({} location(s))", selected.locations.len()),
                Style::default().fg(MUTED),
            ),
        ]);
        app.hitboxes.delete_app_btn = Some(Rect::new(
            rows_layout[1].x,
            rows_layout[1].y,
            btn_text.len() as u16,
            1,
        ));
        f.render_widget(Paragraph::new(btn_line), rows_layout[1]);
    } else {
        f.render_widget(
            Paragraph::new("No applications matched.").style(Style::default().fg(MUTED)),
            inner,
        );
    }
}

fn render_folders_tab(f: &mut Frame, app: &mut App, area: Rect) {
    let is_focused = app.focus == FocusPane::Explorer;
    let border_color = if is_focused { ACCENT } else { MUTED };

    let Some(root_path) = app.folder_root.clone() else {
        let p = Paragraph::new("No folders scanned yet.").block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Big Folders ")
                .border_style(Style::default().fg(border_color)),
        );
        f.render_widget(p, area);
        return;
    };

    let tree_rows = app.visible_folder_rows();
    let root_total = app.folder_root_total_bytes();
    let spinner = app.spinner_char();
    let name_col_width = area.width.saturating_sub(45).max(16) as usize;

    let header = Row::new(vec![
        Cell::from("Name"),
        Cell::from("Size").style(Style::default().fg(ACCENT)),
        Cell::from("% Dir"),
        Cell::from("Files"),
        Cell::from("Usage"),
    ])
    .style(
        Style::default()
            .fg(Color::White)
            .add_modifier(Modifier::BOLD),
    )
    .bottom_margin(1);

    let rows: Vec<Row> = tree_rows
        .iter()
        .map(|row| {
            let pct = (row.entry.bytes as f64 / row.parent_total_bytes as f64) * 100.0;
            let ratio = row.entry.bytes as f64 / row.sibling_max_bytes as f64;

            let mut tree_guide = String::new();
            if row.depth > 0 {
                for &has_next in &row.ancestor_has_next {
                    tree_guide.push_str(if has_next { "│ " } else { "  " });
                }
                tree_guide.push_str(if row.is_last_sibling { "└─" } else { "├─" });
            }

            let icon_span = if row.is_loading {
                Span::styled(
                    format!("{} ", spinner),
                    Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                )
            } else if row.is_nested_file {
                Span::styled("◆ ", Style::default().fg(Color::Rgb(230, 170, 90)))
            } else if row.entry.is_dir {
                if row.is_expanded {
                    Span::styled("▾ ", Style::default().fg(ACCENT))
                } else {
                    Span::styled("▸ ", Style::default().fg(Color::Gray))
                }
            } else {
                Span::styled("  ", Style::default().fg(MUTED))
            };

            let lock_suffix = if row.entry.denied_count > 0 { " 🔒" } else { "" };
            let prefix_width = tree_guide.chars().count() + 2 + if lock_suffix.is_empty() { 0 } else { 3 };
            let max_name = name_col_width.saturating_sub(prefix_width).max(8);
            let display_name = if row.is_nested_file {
                truncate_start(&row.entry.name, max_name)
            } else {
                truncate_str(&row.entry.name, max_name)
            };

            let name_style = if row.entry.is_dir {
                if row.is_expanded {
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::White)
                }
            } else if row.is_nested_file {
                Style::default()
                    .fg(Color::Rgb(230, 170, 90))
                    .add_modifier(Modifier::ITALIC)
            } else {
                Style::default().fg(Color::Gray)
            };

            let size_style = if row.depth == 0 {
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Yellow)
            };

            let bar_color = if row.depth == 0 {
                ACCENT
            } else {
                Color::Rgb(80, 170, 200)
            };

            let mut name_spans = vec![
                Span::styled(tree_guide, Style::default().fg(MUTED)),
                icon_span,
                Span::styled(display_name, name_style),
            ];
            if !lock_suffix.is_empty() {
                name_spans.push(Span::styled(lock_suffix, Style::default().fg(Color::Yellow)));
            }
            let name_cell = Cell::from(Line::from(name_spans));

            Row::new(vec![
                name_cell,
                Cell::from(format_bytes(row.entry.bytes)).style(size_style),
                Cell::from(format!("{:>5.1}%", pct)),
                Cell::from(format!("{}", row.entry.file_count)).style(Style::default().fg(MUTED)),
                Cell::from(size_bar(ratio, 10)).style(Style::default().fg(bar_color)),
            ])
        })
        .collect();

    let breadcrumb = shorten_home(&root_path);
    let unaccounted = app
        .report
        .as_ref()
        .map(|r| r.unaccounted_bytes)
        .unwrap_or(0);
    let denied_total = app
        .report
        .as_ref()
        .map(|r| r.permissions.total_denied_paths)
        .unwrap_or(0);

    let title = if !app.folder_loading.is_empty() {
        format!(
            " {} ({}) · {} Loading... ",
            breadcrumb,
            format_bytes(root_total),
            spinner
        )
    } else if denied_total > 0 && unaccounted > 1_000_000_000 {
        format!(
            " {} ({} scanned · {} unaccounted · 🔒 {} denied · p: permissions) ",
            breadcrumb,
            format_bytes(root_total),
            format_bytes(unaccounted),
            denied_total
        )
    } else if denied_total > 0 {
        format!(
            " {} ({} · 🔒 {} denied · p: permissions) ",
            breadcrumb,
            format_bytes(root_total),
            denied_total
        )
    } else if unaccounted > 1_000_000_000 {
        format!(
            " {} ({} scanned · {} purgeable/snapshots · p: info) ",
            breadcrumb,
            format_bytes(root_total),
            format_bytes(unaccounted)
        )
    } else {
        format!(
            " {} ({} · Enter: expand/collapse · Backspace: collapse/up) ",
            breadcrumb,
            format_bytes(root_total)
        )
    };

    if !tree_rows.is_empty() {
        let idx = app.folder_selected.min(tree_rows.len() - 1);
        app.folder_selected = idx;
        app.folder_table_state.select(Some(idx));
    } else {
        app.folder_selected = 0;
        app.folder_table_state.select(None);
    }

    let mut block = Block::default()
        .borders(Borders::ALL)
        .title(title)
        .border_style(Style::default().fg(border_color));

    if let Some(sel) = tree_rows.get(app.folder_selected) {
        let path_label = truncate_str(&shorten_home(&sel.entry.path), area.width.saturating_sub(6) as usize);
        block = block.title_bottom(Line::from(Span::styled(
            format!(" {} ", path_label),
            Style::default().fg(MUTED),
        )));
    }

    let table = Table::new(
        rows,
        [
            Constraint::Min(20),
            Constraint::Length(11),
            Constraint::Length(7),
            Constraint::Length(8),
            Constraint::Length(11),
        ],
    )
    .header(header)
    .block(block)
    .row_highlight_style(
        Style::default()
            .bg(HIGHLIGHT_BG)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("▸ ");

    if area.height > 4 && area.width > 2 {
        app.hitboxes.folder_rows_area = Rect::new(
            area.x + 1,
            area.y + 3,
            area.width.saturating_sub(2),
            area.height.saturating_sub(4),
        );
    }

    f.render_stateful_widget(table, area, &mut app.folder_table_state);
}

fn render_caches_tab(f: &mut Frame, app: &mut App, area: Rect) {
    let is_focused = app.focus == FocusPane::Explorer;
    let border_color = if is_focused { ACCENT } else { MUTED };

    let Some(report) = &app.report else {
        return;
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(8), Constraint::Length(7)])
        .split(area);

    let max_bytes = report
        .caches
        .iter()
        .map(|c| c.bytes)
        .max()
        .unwrap_or(1)
        .max(1);

    let header = Row::new(vec![
        Cell::from("Cache / Artifact"),
        Cell::from("Category"),
        Cell::from("Size").style(Style::default().fg(ACCENT)),
        Cell::from("Bar"),
    ])
    .style(
        Style::default()
            .fg(Color::White)
            .add_modifier(Modifier::BOLD),
    )
    .bottom_margin(1);

    let rows: Vec<Row> = report
        .caches
        .iter()
        .map(|c| {
            let ratio = c.bytes as f64 / max_bytes as f64;
            Row::new(vec![
                Cell::from(truncate_str(&c.name, 28)),
                Cell::from(c.category.clone()).style(Style::default().fg(Color::Magenta)),
                Cell::from(format_bytes(c.bytes))
                    .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                Cell::from(size_bar(ratio, 10)).style(Style::default().fg(ACCENT)),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Min(22),
            Constraint::Length(11),
            Constraint::Length(11),
            Constraint::Length(11),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" macOS & Developer Caches ")
            .border_style(Style::default().fg(border_color)),
    )
    .row_highlight_style(
        Style::default()
            .bg(HIGHLIGHT_BG)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("▸ ");

    let mut state = TableState::default();
    if !report.caches.is_empty() {
        state.select(Some(app.cache_selected.min(report.caches.len() - 1)));
    }
    f.render_stateful_widget(table, chunks[0], &mut state);

    let selected_cache = report.caches.get(app.cache_selected).cloned();
    let detail_block = Block::default()
        .borders(Borders::ALL)
        .title(" Cache Details & Actions ")
        .border_style(Style::default().fg(MUTED));
    let inner = detail_block.inner(chunks[1]);
    f.render_widget(detail_block, chunks[1]);

    if let Some(c) = selected_cache {
        let rows_layout = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(3), Constraint::Length(1)])
            .split(inner);

        let lines = vec![
            Line::from(vec![
                Span::styled(
                    &c.name,
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("  ({}) · {} files", format_bytes(c.bytes), c.file_count),
                    Style::default().fg(Color::Yellow),
                ),
            ]),
            Line::from(vec![
                Span::styled("Path: ", Style::default().fg(MUTED)),
                Span::raw(shorten_home(&c.path)),
            ]),
            Line::from(vec![
                Span::styled("Note: ", Style::default().fg(ACCENT)),
                Span::raw(&c.note),
            ]),
        ];
        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), rows_layout[0]);

        let btn_text = " [d] Clear Cache ";
        let btn_line = Line::from(vec![
            Span::styled(
                btn_text,
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("  "),
            Span::styled(
                " [o] Reveal in Finder ",
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Gray)
                    .add_modifier(Modifier::BOLD),
            ),
        ]);
        app.hitboxes.clear_cache_btn = Some(Rect::new(
            rows_layout[1].x,
            rows_layout[1].y,
            btn_text.len() as u16,
            1,
        ));
        f.render_widget(Paragraph::new(btn_line), rows_layout[1]);
    } else {
        f.render_widget(
            Paragraph::new("No notable macOS or developer caches detected (> 1 MB).")
                .style(Style::default().fg(MUTED)),
            inner,
        );
    }
}

fn render_ai_chat_panel(f: &mut Frame, app: &mut App, area: Rect) {
    let ai_focused = matches!(app.focus, FocusPane::AiInput | FocusPane::AiActions);
    let panel_border = if ai_focused { ACCENT } else { MUTED };

    let has_actions = !app.ai_actions.is_empty();
    let actions_height = if has_actions {
        (app.ai_actions.len() as u16 + 5).clamp(7, 13)
    } else {
        0
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(8),                 // Chat transcript
            Constraint::Length(actions_height), // Suggested commands (if any)
            Constraint::Length(3),              // Chat input box
        ])
        .split(area);

    // 1. Chat Transcript
    let harness_tag = app
        .active_harness()
        .map(|h| h.kind.short_name())
        .unwrap_or("no harness");

    let chat_disabled = app.ai_chat_disabled();
    let audit_btn = " [a] Quick Audit ";
    let audit_btn_style = if chat_disabled {
        Style::default()
            .fg(Color::DarkGray)
            .bg(Color::Rgb(35, 35, 40))
    } else {
        Style::default()
            .fg(Color::Black)
            .bg(ACCENT)
            .add_modifier(Modifier::BOLD)
    };
    let title_left = format!(" AI Chat ({}) ", harness_tag);
    let chat_block = Block::default()
        .borders(Borders::ALL)
        .title(title_left)
        .title_top(
            Line::from(Span::styled(audit_btn, audit_btn_style)).right_aligned(),
        )
        .border_style(Style::default().fg(panel_border));

    // Record hitbox for [a] Quick Audit button on top-right of AI panel border
    let audit_w = audit_btn.len() as u16;
    if !chat_disabled && chunks[0].width > audit_w + 2 {
        app.hitboxes.quick_audit_btn = Some(Rect::new(
            chunks[0].x + chunks[0].width.saturating_sub(audit_w + 1),
            chunks[0].y,
            audit_w,
            1,
        ));
    }

    let chat_inner = chat_block.inner(chunks[0]);
    f.render_widget(chat_block, chunks[0]);

    let mut lines: Vec<Line> = Vec::new();
    for msg in &app.chat_messages {
        let (badge, badge_style, text_style) = match msg.role {
            ChatRole::User => (
                "You",
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
                Style::default().fg(Color::White),
            ),
            ChatRole::Assistant => (
                "AI",
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Green)
                    .add_modifier(Modifier::BOLD),
                Style::default().fg(Color::White),
            ),
            ChatRole::System => (
                "Run",
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
                Style::default().fg(Color::Gray),
            ),
        };

        lines.push(Line::from(Span::styled(format!(" {} ", badge), badge_style)));
        for raw_line in msg.text.lines() {
            lines.push(Line::from(Span::styled(raw_line.to_string(), text_style)));
        }
        lines.push(Line::from(""));
    }

    if app.ai_loading {
        let label = app
            .ai_loading_label
            .as_deref()
            .unwrap_or("is thinking...");
        lines.push(Line::from(vec![
            Span::styled(
                format!(" {} ", app.spinner_char()),
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{} {}", harness_tag, label),
                Style::default().fg(Color::Cyan),
            ),
        ]));
    }

    // Estimate wrapped height so auto-scroll lands cleanly at the bottom
    let wrap_width = chat_inner.width.max(1) as usize;
    let total_visual_lines: usize = lines
        .iter()
        .map(|l| {
            let chars = l.width();
            if chars == 0 {
                1
            } else {
                chars.div_ceil(wrap_width)
            }
        })
        .sum();
    let max_scroll = total_visual_lines.saturating_sub(chat_inner.height as usize) as u16;
    if app.chat_auto_scroll {
        app.chat_scroll = max_scroll;
    } else if app.chat_scroll > max_scroll {
        app.chat_scroll = max_scroll;
    }

    let chat_para = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .scroll((app.chat_scroll, 0));
    f.render_widget(chat_para, chat_inner);

    // 2. Suggested Commands sub-panel (when present)
    app.hitboxes.ai_actions_area = chunks[1];
    if has_actions && chunks[1].height >= 5 {
        let actions_focused = app.focus == FocusPane::AiActions;
        let act_border = if actions_focused {
            Color::Yellow
        } else {
            MUTED
        };
        let checked_count = app.checked_actions.len();
        let run_btn = format!(" [x] Run ({}) ", checked_count);

        let act_block = Block::default()
            .borders(Borders::ALL)
            .title(" Suggested Commands (Space: toggle) ")
            .title_bottom(
                Line::from(Span::styled(
                    run_btn.clone(),
                    Style::default()
                        .fg(Color::Black)
                        .bg(if checked_count > 0 {
                            Color::Green
                        } else {
                            Color::DarkGray
                        })
                        .add_modifier(Modifier::BOLD),
                ))
                .right_aligned(),
            )
            .border_style(Style::default().fg(act_border));

        let run_w = run_btn.len() as u16;
        if chunks[1].width > run_w + 2 {
            app.hitboxes.run_ai_btn = Some(Rect::new(
                chunks[1].x + chunks[1].width.saturating_sub(run_w + 1),
                chunks[1].y + chunks[1].height.saturating_sub(1),
                run_w,
                1,
            ));
        }

        let act_inner = act_block.inner(chunks[1]);
        f.render_widget(act_block, chunks[1]);

        let act_layout = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(2), Constraint::Length(2)])
            .split(act_inner);

        let items: Vec<ListItem> = app
            .ai_actions
            .iter()
            .enumerate()
            .map(|(i, act)| {
                let checked = app.checked_actions.contains(&act.id);
                let box_str = if checked { "[x] " } else { "[ ] " };
                let risk_color = match act.risk {
                    RiskLevel::Safe => Color::Green,
                    RiskLevel::Moderate => Color::Yellow,
                    RiskLevel::Destructive => Color::Red,
                };
                let status = match app.exec_results.get(&act.id) {
                    Some(r) if r.success => Span::styled(" ✓", Style::default().fg(Color::Green)),
                    Some(_) => Span::styled(" ✗", Style::default().fg(Color::Red)),
                    None => Span::raw(""),
                };
                let line = Line::from(vec![
                    Span::styled(
                        box_str,
                        Style::default().fg(if checked { ACCENT } else { MUTED }),
                    ),
                    Span::styled(
                        format!("{} ", short_risk(act.risk)),
                        Style::default().fg(risk_color).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        truncate_str(&act.title, 22),
                        Style::default().fg(Color::White),
                    ),
                    Span::styled(
                        format!(" ~{}", format_bytes(act.estimated_bytes)),
                        Style::default().fg(Color::Yellow),
                    ),
                    status,
                ]);
                let style = if actions_focused && i == app.ai_action_selected {
                    Style::default()
                        .bg(HIGHLIGHT_BG)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };
                ListItem::new(line).style(style)
            })
            .collect();
        f.render_widget(List::new(items), act_layout[0]);

        // Preview exact command of selected action
        if let Some(sel) = app.ai_actions.get(app.ai_action_selected) {
            let cmd_preview = Paragraph::new(Line::from(vec![
                Span::styled("$ ", Style::default().fg(ACCENT)),
                Span::styled(
                    sel.command.as_str(),
                    Style::default().fg(Color::LightCyan),
                ),
            ]))
            .wrap(Wrap { trim: true });
            f.render_widget(cmd_preview, act_layout[1]);
        }
    }

    // 3. Chat Input Box
    app.hitboxes.ai_input_area = chunks[2];
    let input_focused = !chat_disabled && app.focus == FocusPane::AiInput;
    let input_border = if input_focused {
        Color::Green
    } else {
        MUTED
    };

    let input_line = if chat_disabled {
        let status_text = if app.scanning {
            "Scanning storage — chat disabled until analysis completes..."
        } else {
            "Analyzing storage — chat disabled until done..."
        };
        Line::from(Span::styled(
            format!(" {} {}", app.spinner_char(), status_text),
            Style::default().fg(MUTED),
        ))
    } else if input_focused {
        Line::from(vec![
            Span::styled("> ", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
            Span::raw(&app.chat_input),
            Span::styled("▌", Style::default().fg(Color::Green)),
        ])
    } else if app.chat_input.is_empty() {
        Line::from(Span::styled(
            " Press `i` or click here to chat with AI...",
            Style::default().fg(MUTED),
        ))
    } else {
        Line::from(vec![
            Span::styled("> ", Style::default().fg(MUTED)),
            Span::styled(&app.chat_input, Style::default().fg(Color::Gray)),
        ])
    };

    let input_title = if chat_disabled {
        if app.scanning {
            " Ask AI (disabled while scanning) "
        } else {
            " Ask AI (disabled while analyzing) "
        }
    } else if input_focused {
        " Message AI (Enter: send · Ctrl+X: run · Esc: tabs) "
    } else {
        " Ask AI (i to type · Tab to switch panel) "
    };

    let input_box = Paragraph::new(input_line).block(
        Block::default()
            .borders(Borders::ALL)
            .title(input_title)
            .border_style(Style::default().fg(input_border)),
    );
    f.render_widget(input_box, chunks[2]);
}

fn short_risk(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Safe => "SAFE",
        RiskLevel::Moderate => "MOD",
        RiskLevel::Destructive => "HIGH",
    }
}

fn render_footer(f: &mut Frame, app: &App, area: Rect) {
    let hints = match app.focus {
        FocusPane::Explorer => match app.active_tab {
            ActiveTab::Apps => {
                "←/→ tabs · ↑/↓ move · d Delete App · s sort · / filter · o Finder · p Perms · i AI Chat · r rescan · q quit"
            }
            ActiveTab::Folders => {
                "←/→ tabs · ↑/↓ move · Enter expand/collapse · Backspace up · o Finder · p Perms · i AI Chat · r rescan · q quit"
            }
            ActiveTab::Caches => {
                "←/→ tabs · ↑/↓ move · d Clear Cache · o Finder · p Perms · i AI Chat · r rescan · q quit"
            }
        },
        FocusPane::AiInput => {
            "Type message + Enter to send · Ctrl+X run suggested cmds · ↑/Tab pick commands · PgUp/PgDn scroll · Esc back to tabs"
        }
        FocusPane::AiActions => {
            "↑/↓ select cmd · Space toggle · S select Safe · x Run Selected · i type message · Tab back to tabs · q quit"
        }
    };

    let mut lines = Vec::new();
    if let Some(toast) = &app.toast {
        lines.push(Line::from(Span::styled(
            format!(" {}", toast),
            Style::default().fg(Color::Yellow),
        )));
    } else {
        let focus_badge = match app.focus {
            FocusPane::Explorer => "Focus: Explorer (Tab / i → AI Chat)",
            FocusPane::AiInput => "Focus: AI Chat Input",
            FocusPane::AiActions => "Focus: AI Suggested Commands",
        };
        lines.push(Line::from(Span::styled(
            format!(" {} · ? Help", focus_badge),
            Style::default().fg(MUTED),
        )));
    }
    lines.push(Line::from(Span::styled(
        format!(" {}", hints),
        Style::default().fg(Color::Gray),
    )));

    f.render_widget(Paragraph::new(lines), area);
}

fn render_confirm_execute_modal(f: &mut Frame, actions: &[CleanupAction]) {
    let area = centered_rect(76, 68, f.area());
    f.render_widget(Clear, area);

    let mut lines = vec![
        Line::from(Span::styled(
            format!(
                "Confirm executing {} command(s) via /bin/zsh:",
                actions.len()
            ),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
    ];

    for (i, act) in actions.iter().enumerate() {
        let risk_color = match act.risk {
            RiskLevel::Safe => Color::Green,
            RiskLevel::Moderate => Color::Yellow,
            RiskLevel::Destructive => Color::Red,
        };
        lines.push(Line::from(vec![
            Span::styled(format!("{}. ", i + 1), Style::default().fg(MUTED)),
            Span::styled(
                format!("[{}] ", act.risk.badge()),
                Style::default().fg(risk_color).add_modifier(Modifier::BOLD),
            ),
            Span::styled(&act.title, Style::default().fg(Color::White)),
        ]));
        lines.push(Line::from(Span::styled(
            format!("   $ {}", act.command),
            Style::default().fg(Color::LightCyan),
        )));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled(
            "  [y] RUN commands  ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("   "),
        Span::styled(
            "  [n / Esc] Cancel  ",
            Style::default()
                .fg(Color::White)
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        ),
    ]));

    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Confirm Command Execution ")
                .border_style(Style::default().fg(Color::Yellow)),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(modal, area);
}

fn render_confirm_delete_app_modal(f: &mut Frame, entry: &AppEntry) {
    let area = centered_rect(74, 66, f.area());
    f.render_widget(Clear, area);

    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                format!("Delete {} ", entry.name),
                Style::default()
                    .fg(Color::Red)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("(total {})?", format_bytes(entry.total_bytes)),
                Style::default().fg(Color::Yellow),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "The following app bundle and ~/Library paths will be removed:",
            Style::default().fg(Color::Gray),
        )),
    ];

    for loc in entry.locations.iter().take(10) {
        lines.push(Line::from(vec![
            Span::styled(
                format!("  {:>9} ", format_bytes(loc.bytes)),
                Style::default().fg(Color::Green),
            ),
            Span::styled(format!("[{}] ", loc.kind.label()), Style::default().fg(MUTED)),
            Span::raw(shorten_home(&loc.path)),
        ]));
    }
    if entry.locations.len() > 10 {
        lines.push(Line::from(Span::styled(
            format!("  ... and {} more path(s)", entry.locations.len() - 10),
            Style::default().fg(MUTED),
        )));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled(
            "  [t / y] Move to Trash (Safe)  ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(
            "  [P] Permanent Delete  ",
            Style::default()
                .fg(Color::White)
                .bg(Color::Red)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(
            "  [Esc] Cancel  ",
            Style::default()
                .fg(Color::White)
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        ),
    ]));

    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Delete Application ")
                .border_style(Style::default().fg(Color::Red)),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(modal, area);
}

fn render_confirm_clear_cache_modal(
    f: &mut Frame,
    cache: &CacheEntry,
    action: &CleanupAction,
) {
    let area = centered_rect(72, 54, f.area());
    f.render_widget(Clear, area);

    let risk_color = match action.risk {
        RiskLevel::Safe => Color::Green,
        RiskLevel::Moderate => Color::Yellow,
        RiskLevel::Destructive => Color::Red,
    };

    let lines = vec![
        Line::from(vec![
            Span::styled(
                format!("Clear {} ", cache.name),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("({})", format_bytes(cache.bytes)),
                Style::default().fg(Color::Green),
            ),
        ]),
        Line::from(vec![
            Span::styled("Risk: ", Style::default().fg(MUTED)),
            Span::styled(
                action.risk.badge(),
                Style::default().fg(risk_color).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("  ·  Path: {}", shorten_home(&cache.path)),
                Style::default().fg(MUTED),
            ),
        ]),
        Line::from(""),
        Line::from(Span::raw(&cache.note)),
        Line::from(""),
        Line::from(Span::styled(
            "Command to run:",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            format!("  $ {}", action.command),
            Style::default().fg(Color::LightCyan),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "  [y] Clear Cache  ",
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("   "),
            Span::styled(
                "  [n / Esc] Cancel  ",
                Style::default()
                    .fg(Color::White)
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
    ];

    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Clear Cache ")
                .border_style(Style::default().fg(Color::Yellow)),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(modal, area);
}

fn render_permissions_modal(f: &mut Frame, app: &App) {
    let area = centered_rect(76, 72, f.area());
    f.render_widget(Clear, area);

    let mut lines = vec![
        Line::from(Span::styled(
            "macOS System Folder Permissions & Unaccounted Space",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
    ];

    if let Some(report) = &app.report {
        let fda_ok = report.permissions.has_full_disk_access;
        let root_ok = report.permissions.is_root;

        lines.push(Line::from(vec![
            Span::styled("  Full Disk Access (TCC):  ", Style::default().fg(Color::White)),
            if fda_ok {
                Span::styled(
                    "✓ Granted",
                    Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled(
                    "✗ Not granted",
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                )
            },
        ]));
        if !fda_ok {
            lines.push(Line::from(Span::styled(
                "    Blocks ~/.Trash, ~/Library/Mail, Messages, Safari, Containers, iOS Backups.",
                Style::default().fg(Color::Gray),
            )));
            lines.push(Line::from(Span::styled(
                "    Enable your terminal in System Settings → Privacy & Security → Full Disk Access.",
                Style::default().fg(Color::Yellow),
            )));
        }

        lines.push(Line::from(vec![
            Span::styled("  Root / System Access:    ", Style::default().fg(Color::White)),
            if root_ok {
                Span::styled(
                    "✓ Running as root (full system scan takes more time)",
                    Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled(
                    "Standard user (run `sudo tdy` for root-only dirs; takes more time)",
                    Style::default().fg(Color::Yellow),
                )
            },
        ]));
        if !root_ok {
            lines.push(Line::from(Span::styled(
                "    Needed for /private/var/db, /private/var/vm, other users' /var/folders, etc.",
                Style::default().fg(Color::Gray),
            )));
        }

        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled("  Denied paths in scan:    ", Style::default().fg(Color::White)),
            Span::styled(
                format!("{}", report.permissions.total_denied_paths),
                Style::default().fg(if report.permissions.total_denied_paths > 0 {
                    Color::Yellow
                } else {
                    Color::Green
                }),
            ),
        ]));
        if report.unaccounted_bytes > 0 {
            lines.push(Line::from(vec![
                Span::styled("  Unaccounted disk space:  ", Style::default().fg(Color::White)),
                Span::styled(
                    format_bytes(report.unaccounted_bytes),
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                ),
            ]));
            lines.push(Line::from(Span::styled(
                "    Usually: permission-denied folders, APFS purgeable space, or local snapshots.",
                Style::default().fg(Color::Gray),
            )));
        }
        if !report.apfs_snapshots.is_empty() {
            lines.push(Line::from(vec![
                Span::styled("  APFS local snapshots:    ", Style::default().fg(Color::White)),
                Span::styled(
                    format!("{} snapshot(s) (`tmutil listlocalsnapshots /`)", report.apfs_snapshots.len()),
                    Style::default().fg(Color::Cyan),
                ),
            ]));
        }

        if !report.permissions.sample_denied_paths.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "  Sample unreadable paths:",
                Style::default().fg(MUTED),
            )));
            for p in report.permissions.sample_denied_paths.iter().take(6) {
                lines.push(Line::from(Span::styled(
                    format!("    🔒 {}", shorten_home(p)),
                    Style::default().fg(Color::Gray),
                )));
            }
        }
    } else {
        lines.push(Line::from(Span::styled(
            "  Waiting for scan to finish...",
            Style::default().fg(MUTED),
        )));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled(
            "  [o / Enter] Open Full Disk Access Settings  ",
            Style::default()
                .fg(Color::Black)
                .bg(ACCENT)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("   "),
        Span::styled(
            "  [Esc] Close  ",
            Style::default()
                .fg(Color::White)
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        ),
    ]));

    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Permissions & System Coverage ")
                .border_style(Style::default().fg(ACCENT)),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(modal, area);
}

fn render_help_modal(f: &mut Frame) {
    let area = centered_rect(68, 70, f.area());
    f.render_widget(Clear, area);

    let lines = vec![
        Line::from(Span::styled(
            "tdy — macOS Storage Analyzer & AI Chat Assistant",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from("Navigation & Panels:"),
        Line::from("  ← / → or 1-3     Switch Explorer tabs (Apps, Big Folders, Caches)"),
        Line::from("  Tab              Cycle focus: Explorer → AI Input → AI Commands"),
        Line::from("  i                Jump straight into AI Chat input"),
        Line::from("  ↑/↓ or j/k       Navigate list or commands"),
        Line::from("  Mouse click      Click tabs, Delete/Clear/Run buttons, or AI input"),
        Line::from(""),
        Line::from("Explorer Actions:"),
        Line::from("  d                Delete selected App (Apps) or Clear selected Cache (Caches)"),
        Line::from("  s / /            Sort or filter apps (Apps tab)"),
        Line::from("  Enter / Backspace  Expand/collapse nested folder tree (Big Folders tab)"),
        Line::from("  o                Reveal selected item in macOS Finder"),
        Line::from("  p                Check Full Disk Access / system folder permissions"),
        Line::from("  r                Re-scan disk usage"),
        Line::from(""),
        Line::from("AI Chat Panel:"),
        Line::from("  Enter            Send chat message (or type /run, /clear)"),
        Line::from("  a                Send Quick Audit request to AI"),
        Line::from("  Space / S / x    Toggle cmd / Select Safe / Run checked cmds"),
        Line::from("  Ctrl+X           Run checked AI commands from anywhere in chat"),
        Line::from("  H                Switch AI harness (agy / claude)"),
        Line::from("  q / Ctrl+C       Quit"),
        Line::from(""),
        Line::from(Span::styled(
            "Press Esc or ? to close help.",
            Style::default().fg(MUTED),
        )),
    ];

    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Help ")
                .border_style(Style::default().fg(ACCENT)),
        )
        .wrap(Wrap { trim: true });
    f.render_widget(modal, area);
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}
