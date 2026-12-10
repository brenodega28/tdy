use crate::format::{format_bytes, shorten_home};
use crate::scanner::{ScanReport, effective_home_dir};
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HarnessKind {
    Agy,
    Claude,
}

impl HarnessKind {
    pub fn display_name(&self) -> &'static str {
        match self {
            HarnessKind::Agy => "Antigravity (agy)",
            HarnessKind::Claude => "Claude Code (claude)",
        }
    }

    pub fn short_name(&self) -> &'static str {
        match self {
            HarnessKind::Agy => "agy",
            HarnessKind::Claude => "claude",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HarnessPreference {
    Auto,
    Agy,
    Claude,
}

#[derive(Debug, Clone)]
pub struct DetectedHarness {
    pub kind: HarnessKind,
    pub binary_path: PathBuf,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    Safe,
    Moderate,
    Destructive,
}

impl RiskLevel {
    pub fn badge(&self) -> &'static str {
        match self {
            RiskLevel::Safe => "SAFE",
            RiskLevel::Moderate => "MODERATE",
            RiskLevel::Destructive => "DESTRUCTIVE",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupAction {
    pub id: String,
    pub title: String,
    pub category: String,
    pub risk: RiskLevel,
    #[serde(default)]
    pub estimated_bytes: u64,
    pub rationale: String,
    pub command: String,
    #[serde(default)]
    pub requires_sudo: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiAnalysis {
    pub summary: String,
    #[serde(default)]
    pub estimated_reclaimable_bytes: u64,
    #[serde(default)]
    pub highlights: Vec<String>,
    #[serde(default)]
    pub actions: Vec<CleanupAction>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatTurnResponse {
    pub reply: String,
    #[serde(default)]
    pub actions: Vec<CleanupAction>,
}

#[derive(Debug, Clone)]
pub struct ChatContextMessage {
    pub role: String, // "user" | "assistant" | "system"
    pub text: String,
}

pub trait AiHarness: Send + Sync {
    fn info(&self) -> &DetectedHarness;
    fn analyze(&self, report: &ScanReport, model: Option<&str>) -> Result<AiAnalysis>;
    fn chat(
        &self,
        report: Option<&ScanReport>,
        selected_context: Option<&str>,
        history: &[ChatContextMessage],
        user_message: &str,
        model: Option<&str>,
    ) -> Result<ChatTurnResponse>;
}

const AI_ANALYSIS_JSON_SCHEMA: &str = r#"{
  "type": "object",
  "additionalProperties": false,
  "required": ["summary", "estimated_reclaimable_bytes", "highlights", "actions"],
  "properties": {
    "summary": {
      "type": "string",
      "description": "Concise 2-4 sentence executive summary of macOS storage usage and top cleanup opportunities."
    },
    "estimated_reclaimable_bytes": {
      "type": "integer",
      "minimum": 0,
      "description": "Total estimated reclaimable space in bytes across all recommended actions."
    },
    "highlights": {
      "type": "array",
      "items": { "type": "string" },
      "description": "3-6 concise bullet-point findings from the scan."
    },
    "actions": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["id", "title", "category", "risk", "estimated_bytes", "rationale", "command", "requires_sudo"],
        "properties": {
          "id": { "type": "string" },
          "title": { "type": "string" },
          "category": { "type": "string", "enum": ["cache", "dev", "app", "downloads", "system", "other"] },
          "risk": { "type": "string", "enum": ["safe", "moderate", "destructive"] },
          "estimated_bytes": { "type": "integer", "minimum": 0 },
          "rationale": { "type": "string" },
          "command": { "type": "string", "description": "Exact single-line zsh command to perform this cleanup safely on macOS." },
          "requires_sudo": { "type": "boolean" }
        }
      }
    }
  }
}"#;

const AI_CHAT_JSON_SCHEMA: &str = r#"{
  "type": "object",
  "additionalProperties": false,
  "required": ["reply", "actions"],
  "properties": {
    "reply": {
      "type": "string",
      "description": "Helpful, concise conversational reply addressing the user's request about their macOS storage."
    },
    "actions": {
      "type": "array",
      "description": "Zero or more concrete macOS zsh commands the user can approve and execute directly from tdy.",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["id", "title", "category", "risk", "estimated_bytes", "rationale", "command", "requires_sudo"],
        "properties": {
          "id": { "type": "string" },
          "title": { "type": "string" },
          "category": { "type": "string", "enum": ["cache", "dev", "app", "downloads", "system", "other"] },
          "risk": { "type": "string", "enum": ["safe", "moderate", "destructive"] },
          "estimated_bytes": { "type": "integer", "minimum": 0 },
          "rationale": { "type": "string" },
          "command": { "type": "string", "description": "Exact single-line zsh command to execute on macOS." },
          "requires_sudo": { "type": "boolean" }
        }
      }
    }
  }
}"#;

/// Detect all installed AI harnesses (`agy`, `claude`).
pub fn detect_harnesses() -> Vec<DetectedHarness> {
    let mut found = Vec::new();
    if let Some(path) = find_binary("agy") {
        let version = probe_version(&path);
        found.push(DetectedHarness {
            kind: HarnessKind::Agy,
            binary_path: path,
            version,
        });
    }
    if let Some(path) = find_binary("claude") {
        let version = probe_version(&path);
        found.push(DetectedHarness {
            kind: HarnessKind::Claude,
            binary_path: path,
            version,
        });
    }
    found
}

/// Resolve the preferred harness into a boxed `AiHarness` implementation.
pub fn resolve_harness(pref: HarnessPreference) -> Result<Box<dyn AiHarness>> {
    let detected = detect_harnesses();
    let chosen = match pref {
        HarnessPreference::Auto => detected.into_iter().next(),
        HarnessPreference::Agy => detected.into_iter().find(|h| h.kind == HarnessKind::Agy),
        HarnessPreference::Claude => detected.into_iter().find(|h| h.kind == HarnessKind::Claude),
    };

    let info = chosen.ok_or_else(|| match pref {
        HarnessPreference::Auto => anyhow!(
            "No AI harness found. Install Antigravity CLI (`agy`) or Claude Code (`claude`) and ensure it is in PATH."
        ),
        HarnessPreference::Agy => {
            anyhow!("Antigravity CLI (`agy`) not found in PATH or ~/.local/bin.")
        }
        HarnessPreference::Claude => {
            anyhow!("Claude Code (`claude`) not found in PATH or ~/.local/bin.")
        }
    })?;

    match info.kind {
        HarnessKind::Agy => Ok(Box::new(AgyHarness { info })),
        HarnessKind::Claude => Ok(Box::new(ClaudeHarness { info })),
    }
}

fn find_binary(name: &str) -> Option<PathBuf> {
    if let Ok(path) = which::which(name) {
        return Some(path);
    }
    let mut candidates = vec![
        PathBuf::from(format!("/opt/homebrew/bin/{}", name)),
        PathBuf::from(format!("/usr/local/bin/{}", name)),
    ];
    if let Some(home) = effective_home_dir() {
        candidates.push(home.join(".local/bin").join(name));
        candidates.push(home.join(".claude/local").join(name));
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn probe_version(path: &PathBuf) -> Option<String> {
    let output = Command::new(path)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text.lines().next()?.trim();
    if line.is_empty() {
        None
    } else {
        Some(line.to_string())
    }
}

pub struct AgyHarness {
    info: DetectedHarness,
}

impl AgyHarness {
    fn invoke(&self, prompt: &str, schema: &str, model: Option<&str>) -> Result<String> {
        let mut cmd = Command::new(&self.info.binary_path);
        cmd.arg("-p")
            .arg(prompt)
            .arg("--output-format")
            .arg("json")
            .arg("--json-schema")
            .arg(schema)
            .arg("--mode")
            .arg("plan")
            .arg("--disable-slash-commands");

        if let Some(m) = model {
            cmd.arg("--model").arg(m);
        }

        let output = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .with_context(|| format!("Failed to spawn {}", self.info.binary_path.display()))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            bail!(
                "agy exited with status {}.\nstderr: {}\nstdout: {}",
                output.status,
                stderr.trim(),
                stdout.trim()
            );
        }

        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }
}

impl AiHarness for AgyHarness {
    fn info(&self) -> &DetectedHarness {
        &self.info
    }

    fn analyze(&self, report: &ScanReport, model: Option<&str>) -> Result<AiAnalysis> {
        let prompt = build_analysis_prompt(report);
        let raw = self.invoke(&prompt, AI_ANALYSIS_JSON_SCHEMA, model)?;
        parse_structured::<AiAnalysis>(&raw).with_context(|| {
            format!(
                "Failed to parse structured JSON response from agy. Raw output:\n{}",
                raw.chars().take(1200).collect::<String>()
            )
        })
    }

    fn chat(
        &self,
        report: Option<&ScanReport>,
        selected_context: Option<&str>,
        history: &[ChatContextMessage],
        user_message: &str,
        model: Option<&str>,
    ) -> Result<ChatTurnResponse> {
        let prompt = build_chat_prompt(report, selected_context, history, user_message);
        let raw = self.invoke(&prompt, AI_CHAT_JSON_SCHEMA, model)?;
        parse_chat_response(&raw)
    }
}

pub struct ClaudeHarness {
    info: DetectedHarness,
}

impl ClaudeHarness {
    fn invoke(&self, prompt: &str, schema: &str, model: Option<&str>) -> Result<String> {
        let mut cmd = Command::new(&self.info.binary_path);
        cmd.arg("-p")
            .arg(prompt)
            .arg("--output-format")
            .arg("json")
            .arg("--json-schema")
            .arg(schema)
            .arg("--permission-mode")
            .arg("plan")
            .arg("--tools")
            .arg("");

        if let Some(m) = model {
            cmd.arg("--model").arg(m);
        }

        let output = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .with_context(|| format!("Failed to spawn {}", self.info.binary_path.display()))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            bail!(
                "claude exited with status {}.\nstderr: {}\nstdout: {}",
                output.status,
                stderr.trim(),
                stdout.trim()
            );
        }

        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }
}

impl AiHarness for ClaudeHarness {
    fn info(&self) -> &DetectedHarness {
        &self.info
    }

    fn analyze(&self, report: &ScanReport, model: Option<&str>) -> Result<AiAnalysis> {
        let prompt = build_analysis_prompt(report);
        let raw = self.invoke(&prompt, AI_ANALYSIS_JSON_SCHEMA, model)?;
        parse_structured::<AiAnalysis>(&raw).with_context(|| {
            format!(
                "Failed to parse structured JSON response from claude. Raw output:\n{}",
                raw.chars().take(1200).collect::<String>()
            )
        })
    }

    fn chat(
        &self,
        report: Option<&ScanReport>,
        selected_context: Option<&str>,
        history: &[ChatContextMessage],
        user_message: &str,
        model: Option<&str>,
    ) -> Result<ChatTurnResponse> {
        let prompt = build_chat_prompt(report, selected_context, history, user_message);
        let raw = self.invoke(&prompt, AI_CHAT_JSON_SCHEMA, model)?;
        parse_chat_response(&raw)
    }
}

pub const INITIAL_SUGGESTIONS_PROMPT: &str = "\
The initial macOS storage scan just finished. Proactively review the scan telemetry and suggest \
concrete things the user can clean up or investigate, specifically looking for:
- Trash (if non-empty) and large regenerable developer/system caches (including system /Library/Developer/CoreSimulator, /Library/Caches, Docker/OrbStack, APFS local snapshots if present)
- Potentially unused or rarely used apps (e.g., large apps with old last-active timestamps or heavy caches)
- Unused/stale folders, old downloads, or leftover/orphaned directories
- Strange, unexpected, or unusually large folders in the user's home directory, /Library, /opt, or /private/var
- If significant space is unaccounted for due to missing Full Disk Access or non-root access, briefly note that the user can press `p` for Full Disk Access or run `sudo tdy`

Organize `reply` into concise, scannable bullet points citing specific names and sizes, and populate \
`actions` with concrete commands the user can approve (mark regenerable caches `safe`, Trash/stale \
folders/simulators `moderate`, and uninstalling apps or deleting user/unfamiliar folders `destructive`). \
Never mark deleting ambiguous or unfamiliar folders as `safe`.";

fn format_age_tag(days: Option<u64>, label: &str) -> String {
    match days {
        Some(0) => format!(" | {}=today", label),
        Some(1) => format!(" | {}=1d ago", label),
        Some(d) => format!(" | {}={}d ago", label, d),
        None => String::new(),
    }
}

fn append_scan_telemetry(out: &mut String, report: &ScanReport) {
    out.push_str(&format!(
        "## Disk Overview ({})\n- Total: {} ({} bytes)\n- Used: {} ({:.1}%)\n- Available: {}\n- Permissions: Full Disk Access={}, root={}, denied_paths={}\n",
        report.disk.mount_point.display(),
        format_bytes(report.disk.total_bytes),
        report.disk.total_bytes,
        format_bytes(report.disk.used_bytes),
        report.disk.used_percent(),
        format_bytes(report.disk.available_bytes),
        report.permissions.has_full_disk_access,
        report.permissions.is_root,
        report.permissions.total_denied_paths,
    ));
    if report.unaccounted_bytes > 0 {
        out.push_str(&format!(
            "- Unaccounted used space: {} (permission-denied folders, APFS purgeable space, or local snapshots)\n",
            format_bytes(report.unaccounted_bytes),
        ));
    }
    if !report.apfs_snapshots.is_empty() {
        out.push_str(&format!(
            "- APFS Local Snapshots ({}): {}\n",
            report.apfs_snapshots.len(),
            report.apfs_snapshots.iter().take(5).cloned().collect::<Vec<_>>().join(", "),
        ));
    }
    out.push('\n');

    out.push_str("## Top macOS Applications (with ~/Library data & caches)\n");
    for app in report.apps.iter().take(20) {
        out.push_str(&format!(
            "- {} | total={} ({} B) | bundle={} | data={} | cache={}{} | path={}\n",
            app.name,
            format_bytes(app.total_bytes),
            app.total_bytes,
            format_bytes(app.bundle_bytes),
            format_bytes(app.support_bytes),
            format_bytes(app.cache_bytes),
            format_age_tag(app.last_modified_days, "last_active"),
            shorten_home(&app.bundle_path),
        ));
        for loc in app.locations.iter().skip(1).take(3) {
            if loc.bytes >= 50_000_000 {
                out.push_str(&format!(
                    "    * [{}] {} ({})\n",
                    loc.kind.label(),
                    shorten_home(&loc.path),
                    format_bytes(loc.bytes),
                ));
            }
        }
    }

    out.push_str("\n## Detected macOS & Developer Caches\n");
    for cache in report.caches.iter().take(25) {
        out.push_str(&format!(
            "- [{}] {} | {} ({} B) | {} | {}\n",
            cache.category,
            cache.name,
            format_bytes(cache.bytes),
            cache.bytes,
            shorten_home(&cache.path),
            cache.note,
        ));
    }

    out.push_str(&format!(
        "\n## Top Folders under {}\n",
        shorten_home(&report.scan_root)
    ));
    for folder in report.folders.iter().take(25) {
        let denied_tag = if folder.denied_count > 0 {
            format!(" | denied={}", folder.denied_count)
        } else {
            String::new()
        };
        out.push_str(&format!(
            "- {} | {} ({} B) | {} files{}{}\n",
            shorten_home(&folder.path),
            format_bytes(folder.bytes),
            folder.bytes,
            folder.file_count,
            format_age_tag(folder.last_modified_days, "modified"),
            denied_tag,
        ));
    }

    if !report.notable_subfolders.is_empty() {
        out.push_str("\n## Notable Large Subfolders\n");
        for sub in report.notable_subfolders.iter().take(25) {
            out.push_str(&format!(
                "- {} | {} ({} B){}\n",
                shorten_home(&sub.path),
                format_bytes(sub.bytes),
                sub.bytes,
                format_age_tag(sub.last_modified_days, "modified"),
            ));
        }
    }
}

/// Build a compact, token-efficient prompt containing the macOS scan telemetry.
pub fn build_analysis_prompt(report: &ScanReport) -> String {
    let mut out = String::with_capacity(8192);
    out.push_str(
        "You are a macOS storage optimization expert embedded in the `tdy` terminal utility.\n\
         Analyze the storage scan below and return ONLY valid JSON matching the requested schema.\n\
         DO NOT run any shell commands or tools yourself; only analyze the provided scan data.\n\n\
         Rules for recommended cleanup actions:\n\
         1. Provide 3 to 10 concrete, high-impact macOS cleanup actions ordered from highest safe value to most invasive.\n\
         2. Prefer safe, idiomatic macOS & developer CLI commands (e.g., `brew cleanup --prune=all`, \
            `xcrun simctl delete unavailable`, `npm cache clean --force`, `pip cache purge`, `uv cache prune`, \
            `go clean -cache`, `docker system prune -af`, targeted `rm -rf ~/Library/Developer/Xcode/DerivedData/*`).\n\
         3. Mark regenerable caches as `safe`, commands that remove old simulators/tool/docker images or empty Trash as `moderate`, \
            and uninstalling apps or deleting user data/backups/downloads as `destructive`.\n\
         4. NEVER suggest wiping `/` or `~` or `/System` or entire `~/Library` or `~/Library/Application Support`.\n\
         5. Quote paths with spaces properly in zsh commands.\n\
         6. Base `estimated_bytes` strictly on the actual scanned sizes below.\n\n",
    );
    append_scan_telemetry(&mut out, report);
    out
}

/// Build a conversational prompt with live scan telemetry, selected UI item, and recent chat history.
pub fn build_chat_prompt(
    report: Option<&ScanReport>,
    selected_context: Option<&str>,
    history: &[ChatContextMessage],
    user_message: &str,
) -> String {
    let mut out = String::with_capacity(10240);
    out.push_str(
        "You are `tdy`'s interactive macOS storage assistant living in the right-hand chat panel of the terminal app.\n\
         Respond conversationally to the user's message and return ONLY valid JSON matching the requested schema (`reply` and `actions`).\n\
         DO NOT execute shell commands yourself — instead, place any commands you want to run inside the `actions` array so `tdy` can let the user confirm and run them.\n\n\
         Guidelines:\n\
         1. Keep `reply` concise, direct, and friendly (2-5 sentences or short bullets).\n\
         2. Whenever the user asks to clean, free space, delete something, or fix an issue, include exact single-line macOS `zsh` commands in `actions`.\n\
         3. If the user is only asking an informational question and no command is needed, return an empty `actions` array.\n\
         4. Give every action a unique short `id` (e.g. `clean-npm-1`), accurate `estimated_bytes` from the scan, and honest `risk` (`safe`, `moderate`, `destructive`).\n\
         5. Prefer idiomatic macOS commands (`brew cleanup --prune=all`, `npm cache clean --force`, `uv cache prune`, `yarn cache clean`, `pnpm store prune`, `xcrun simctl delete unavailable`, `go clean -cache`, or targeted `rm -rf` on specific caches).\n\
         6. NEVER suggest wiping `/`, `~`, `/System`, `/Applications`, or all of `~/Library`.\n\
         7. Always quote paths containing spaces.\n\n",
    );

    if let Some(rep) = report {
        append_scan_telemetry(&mut out, rep);
    } else {
        out.push_str("## Disk Scan\n(Scan is still in progress or unavailable.)\n\n");
    }

    if let Some(sel) = selected_context {
        out.push_str("\n## Currently Selected Item in UI\n");
        out.push_str(sel);
        out.push('\n');
    }

    if !history.is_empty() {
        out.push_str("\n## Recent Conversation\n");
        for msg in history.iter().rev().take(10).rev() {
            out.push_str(&format!("{}: {}\n", msg.role, msg.text));
        }
    }

    out.push_str("\n## Latest User Message\n");
    out.push_str(user_message);
    out.push('\n');
    out
}

/// Parse a chat turn response, falling back gracefully to plain text if the CLI returned prose.
pub fn parse_chat_response(raw: &str) -> Result<ChatTurnResponse> {
    if let Ok(parsed) = parse_structured::<ChatTurnResponse>(raw) {
        return Ok(parsed);
    }

    // Fallback: if harness returned a JSON envelope with plain text in `result`/`response`, show it as a chat reply.
    let trimmed = raw.trim();
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
        if let Some(obj) = val.as_object() {
            for key in ["result", "response", "text", "output", "message"] {
                if let Some(serde_json::Value::String(s)) = obj.get(key) {
                    if !s.trim().is_empty() {
                        return Ok(ChatTurnResponse {
                            reply: s.trim().to_string(),
                            actions: Vec::new(),
                        });
                    }
                }
            }
        }
    }

    if !trimmed.is_empty() {
        return Ok(ChatTurnResponse {
            reply: trimmed.to_string(),
            actions: Vec::new(),
        });
    }

    bail!("Empty response from AI harness")
}

/// Robustly parse any structured type `T` from raw stdout emitted by `agy` or `claude`.
pub fn parse_structured<T: for<'de> Deserialize<'de>>(raw: &str) -> Result<T> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("Empty response from AI harness");
    }

    if let Ok(parsed) = serde_json::from_str::<T>(trimmed) {
        return Ok(parsed);
    }

    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
        if let Some(found) = extract_from_json_value::<T>(&val) {
            return Ok(found);
        }
    }

    for line in trimmed.lines().rev() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<T>(line) {
            return Ok(parsed);
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(line) {
            if let Some(found) = extract_from_json_value::<T>(&val) {
                return Ok(found);
            }
        }
    }

    if let Some(json_slice) = extract_json_object_str(trimmed) {
        if let Ok(parsed) = serde_json::from_str::<T>(json_slice) {
            return Ok(parsed);
        }
    }

    bail!("Could not locate a valid structured JSON object in harness output")
}

fn extract_from_json_value<T: for<'de> Deserialize<'de>>(val: &serde_json::Value) -> Option<T> {
    if let Ok(parsed) = serde_json::from_value::<T>(val.clone()) {
        return Some(parsed);
    }

    let obj = val.as_object()?;
    for key in [
        "structured_output",
        "result",
        "response",
        "output",
        "content",
        "text",
        "message",
        "data",
    ] {
        if let Some(child) = obj.get(key) {
            match child {
                serde_json::Value::Object(_) => {
                    if let Some(found) = extract_from_json_value::<T>(child) {
                        return Some(found);
                    }
                }
                serde_json::Value::String(s) => {
                    if let Ok(parsed) = serde_json::from_str::<T>(s.trim()) {
                        return Some(parsed);
                    }
                    if let Some(slice) = extract_json_object_str(s) {
                        if let Ok(parsed) = serde_json::from_str::<T>(slice) {
                            return Some(parsed);
                        }
                    }
                }
                serde_json::Value::Array(items) => {
                    for item in items.iter().rev() {
                        if let Some(found) = extract_from_json_value::<T>(item) {
                            return Some(found);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    None
}

fn extract_json_object_str(text: &str) -> Option<&str> {
    if let Some(start_fence) = text.find("```") {
        let after_fence = &text[start_fence + 3..];
        let body_start = after_fence.find('\n').map(|i| i + 1).unwrap_or(0);
        let body = &after_fence[body_start..];
        if let Some(end_fence) = body.find("```") {
            let candidate = body[..end_fence].trim();
            if candidate.starts_with('{') && candidate.ends_with('}') {
                return Some(candidate);
            }
        }
    }

    let start = text.find('{')?;
    let end = text.rfind('}')?;
    if end > start {
        Some(&text[start..=end])
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_ANALYSIS: &str = r#"{
        "summary": "Your Mac has 18 GB of reclaimable caches.",
        "estimated_reclaimable_bytes": 18000000000,
        "highlights": ["Xcode DerivedData is 12 GB", "Homebrew cache is 6 GB"],
        "actions": [
            {
                "id": "xcode-derived",
                "title": "Clean Xcode DerivedData",
                "category": "dev",
                "risk": "safe",
                "estimated_bytes": 12000000000,
                "rationale": "Regenerated automatically by Xcode.",
                "command": "rm -rf ~/Library/Developer/Xcode/DerivedData/*",
                "requires_sudo": false
            }
        ]
    }"#;

    const SAMPLE_CHAT: &str = r#"{
        "reply": "I can safely clean your npm and Homebrew caches to free ~16.5 GB.",
        "actions": [
            {
                "id": "clean-npm",
                "title": "Clean npm cache",
                "category": "dev",
                "risk": "safe",
                "estimated_bytes": 13700000000,
                "rationale": "npm re-downloads packages as needed.",
                "command": "npm cache clean --force",
                "requires_sudo": false
            }
        ]
    }"#;

    #[test]
    fn parses_direct_json() {
        let parsed = parse_structured::<AiAnalysis>(SAMPLE_ANALYSIS).unwrap();
        assert_eq!(parsed.actions.len(), 1);
        assert_eq!(parsed.actions[0].risk, RiskLevel::Safe);
    }

    #[test]
    fn parses_claude_structured_output_envelope() {
        let envelope = format!(
            r#"{{"type":"result","subtype":"success","structured_output":{}}}"#,
            SAMPLE_ANALYSIS
        );
        let parsed = parse_structured::<AiAnalysis>(&envelope).unwrap();
        assert_eq!(parsed.estimated_reclaimable_bytes, 18_000_000_000);
    }

    #[test]
    fn parses_result_string_with_markdown_fence() {
        let wrapped = serde_json::json!({
            "result": format!("Here is the plan:\n```json\n{}\n```", SAMPLE_ANALYSIS)
        });
        let parsed = parse_structured::<AiAnalysis>(&wrapped.to_string()).unwrap();
        assert_eq!(parsed.highlights.len(), 2);
    }

    #[test]
    fn parses_chat_turn_response() {
        let envelope = format!(
            r#"{{"type":"result","structured_output":{}}}"#,
            SAMPLE_CHAT
        );
        let parsed = parse_chat_response(&envelope).unwrap();
        assert!(parsed.reply.contains("16.5 GB"));
        assert_eq!(parsed.actions.len(), 1);
        assert_eq!(parsed.actions[0].command, "npm cache clean --force");
    }

    #[test]
    fn formats_age_tags_for_telemetry() {
        assert_eq!(format_age_tag(Some(0), "last_active"), " | last_active=today");
        assert_eq!(format_age_tag(Some(1), "modified"), " | modified=1d ago");
        assert_eq!(
            format_age_tag(Some(180), "last_active"),
            " | last_active=180d ago"
        );
        assert_eq!(format_age_tag(None, "modified"), "");
    }
}
