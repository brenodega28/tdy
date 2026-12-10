<h1 align="center">tdy</h1>

<div align="center">

```
           \
            \
             \
              \
             _===_    *
            /|||||\  · +
           /|||||||\  ·
           '"""""""' .

         ▀█▀  █▀▄  █ █
          █   █ █  ▀▄▀
          ▀   █▄▀   █
```

</div>

<p align="center">A macOS storage analyzer for the terminal that shows what actually eats your disk — with an AI chat next to it to help you clean it safely.</p>

`tdy` is a native macOS terminal app written in Rust. On the left, you browse apps with their real `~/Library` footprints, drill into big folders, and inspect developer and system caches. On the right, an AI chat panel powered by your own **Antigravity (`agy`)** or **Claude Code (`claude`)** install reads the scan, answers questions about what is safe to remove, and proposes exact shell commands. Nothing runs until you confirm it, and you can delete apps or clear caches directly from the UI.

## What you get

- **True app footprints.** Scans `/Applications` and `~/Applications`, reads each bundle's `Info.plist`, and attributes its data across `~/Library/Application Support`, `Caches`, `Containers`, `Group Containers`, `Logs`, `WebKit`, `HTTPStorages`, and `Saved Application State`.
- **Delete apps cleanly.** Remove any app and its matched `~/Library` files straight from the Apps tab — either safely to macOS Trash via Finder or permanently, with a confirmation listing every path first.
- **APFS-accurate accounting.** Measures physical allocated blocks (`st_blocks * 512`) and deduplicates hardlinks by inode, so sparse images and iCloud Drive cloud-only files aren't miscounted as local SSD usage.
- **Big folders, nested tree.** Scans folders in parallel with `rayon`, sorts by size, expands subdirectories nested inline in the same panel (`Enter` / `Space`), collapses or jumps to parent (`Backspace`), surfaces large files (≥ 500 MB) buried inside collapsed folders (`◆`), and reveals any item in Finder (`o`).
- **Dev and macOS caches in one place.** Automatically surfaces Xcode DerivedData, Archives, CoreSimulator, Homebrew, Cargo/Rustup, npm/pnpm/Yarn/Bun, pip/uv/Poetry, Go, Gradle/Maven, CocoaPods, Docker Desktop, Ollama/HuggingFace models, Trash, and iOS Backups — with one-key clearing using the right command for each cache.
- **AI chat beside your tabs.** Tell the AI what you want done in plain language (*"Free up 20 GB safely"*, *"Clean my npm and brew caches"*, *"What's inside this folder?"*). It sees your scan telemetry and the item you currently have selected.
- **Suggests and runs — only on your say-so.** AI replies come back with selectable commands tagged `SAFE`, `MOD`, or `HIGH`, plus estimated space savings. Toggle the ones you want, review the confirmation modal, and watch live results and freed disk space log right back into the chat.
- **Safety guardrails.** Every command passes a hard-coded check before touching `/bin/zsh` that blocks catastrophic targets (`/`, `~`, `/System`, `/Applications`, `~/Library`, `diskutil erase`, etc.). App deletion refuses umbrella directories.
- **Your own AI harness.** Drives the `agy` (Antigravity CLI) or `claude` (Claude Code) binary already signed in on your Mac. Auto-detects what you have installed, or switch between them with `--harness` or `H`. No API keys to manage separately, no reselling.
- **TUI or CLI.** Run `tdy` for the full split-pane terminal app, or use `tdy scan`, `tdy analyze`, and `tdy analyze --apply` in scripts and pipelines (with `--json` output).
- **Keyboard and mouse.** Navigate tabs with `←`/`→`, jump panes with `Tab`, or click tabs, buttons (`[d] Delete App`, `[d] Clear Cache`, `[a] Quick Audit`, `[x] Run`), and the chat box directly.

## Getting started

### Requirements

- macOS (Apple silicon or Intel)
- Rust toolchain (`rustc` / `cargo`) to build from source
- At least one supported AI harness for the chat panel and `tdy analyze` (optional for scanning, deleting apps, and clearing caches):
  - [Antigravity CLI](https://antigravity.google) (`agy`), signed in
  - [Claude Code](https://docs.anthropic.com/en/docs/claude-code) (`claude`), signed in

### Install

There are no prebuilt releases yet, so build from source for now:

```sh
git clone https://github.com/brenodega28/tdy.git
cd tdy
cargo install --path .
```

This installs the `tdy` binary into `~/.cargo/bin`. Verify your AI harness is picked up:

```sh
tdy harnesses
```

### How it works

1. **Launch `tdy`.** The app reads your disk capacity and scans `/Applications`, `~/Library`, big folders under `$HOME`, and known developer caches in the background while the UI stays responsive.
2. **Browse with `←` / `→`.** Switch across **Apps**, **Big Folders**, and **Caches & Dev**. Sort or filter apps (`s`, `/`), expand/collapse nested folders inline (`Enter` / `Backspace`), or reveal anything in Finder (`o`).
3. **Clean directly when you already know what to remove.** Press `d` (or click the button) on an app to move it and its `~/Library` data to Trash, or on a cache to run its cleanup command.
4. **Chat with AI on the right.** Press `i` (or click the chat box) and ask what's safe to delete, or press `a` for a quick storage audit.
5. **Pick the commands you trust.** AI-suggested commands appear below the chat with risk badges and exact `zsh` previews. Toggle items with `Space`, select all safe actions with `S`, and press `x` / `Ctrl+X` to review the confirmation modal.
6. **Run and verify.** Approved commands execute sequentially, the freed space updates in the header gauge and chat log, and `r` triggers a fresh scan whenever you want.

### CLI & Shortcuts

```sh
tdy                                # Interactive split-pane TUI
tdy --path ~/code                  # Scan a custom root for Big Folders
tdy --harness agy                  # Force Antigravity CLI (or `claude`)
tdy --model <model>                # Forward a specific model to the harness

tdy scan                           # Non-interactive storage tables
tdy scan --json                    # Raw JSON scan report
tdy analyze                        # Scan + AI summary & recommended commands
tdy analyze --apply                # Scan + AI plan with per-command y/N prompts
tdy harnesses                      # List detected AI harnesses
tdy permissions --open             # Check Full Disk Access & open macOS System Settings
sudo tdy                           # Run with root access to inspect root-only system folders
```

| Key / Mouse | Action |
| --- | --- |
| `←` / `→` or `1`–`3` (or click tab) | Switch between Apps, Big Folders, and Caches & Dev |
| `Tab` | Cycle focus: Explorer → AI Chat Input → AI Commands |
| `i` (or click input) | Focus AI Chat input (`Enter` to send, `/run`, `/clear`) |
| `↑` / `↓` or `j` / `k` | Navigate lists or commands (scroll wheel works on either pane) |
| `d` (or click button) | Delete selected app (Apps) or Clear selected cache (Caches) |
| `s` / `/` | Cycle sort column or filter apps (Apps tab) |
| `Enter` / `Space` / `Backspace` (or `l` / `h`) | Expand/collapse nested folders or jump to parent (Big Folders tab) |
| `o` | Reveal selected item in macOS Finder |
| `p` | Check Full Disk Access / system folder permissions & open System Settings |
| `a` (or click `[a] Quick Audit`) | Ask AI for an automatic storage audit and cleanup plan |
| `Space` / `S` / `c` | Toggle command / Select all `SAFE` / Clear selection |
| `x` / `Ctrl+X` (or click `[x] Run`) | Confirm and execute selected AI commands |
| `H` | Switch between installed AI harnesses (`agy` / `claude`) |
| `r` | Re-scan disk usage |
| `?` / `q` | Toggle help / Quit |

## Development

Requirements: macOS and Rust (`cargo`, edition 2024).

```sh
# Run unit tests
cargo test

# Run in release mode
cargo run --release --

# Build optimized binary at target/release/tdy
cargo build --release
```

### Layout

```
src/
  main.rs              Entrypoint dispatching to TUI or CLI subcommands
  cli.rs               clap flags and non-interactive scan / analyze / harnesses modes
  format.rs            macOS decimal byte formatting, home path shortening, bars
  executor.rs          Safety guardrails, app Trash/delete, cache cleanup, zsh command runner
  harness/
    mod.rs             AiHarness trait, agy & claude backends, structured JSON schema & parser
  scanner/
    mod.rs             Full scan orchestrator and progress stage reporting
    disk.rs            statvfs volume overview and APFS block-based directory sizing
    apps.rs            .app Info.plist discovery and ~/Library footprint attribution
    folders.rs         Parallel folder sizing and curated macOS/developer cache registry
  tui/
    mod.rs             Event loop, keyboard navigation, and mouse click/scroll handling
    app.rs             App state, async background threads, chat history, and modals
    ui.rs              Ratatui split-pane layout, hitboxes, tables, chat panel, and modals
```
