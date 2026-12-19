use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use serde_json::{Value, json};

use crate::store::SignMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Harness {
    /// Claude Code (~/.claude/settings.json SessionStart + PreToolUse hooks)
    Claude,
    /// Cursor (~/.cursor/hooks.json preToolUse hook, failClosed)
    Cursor,
    /// VS Code / GitHub Copilot (~/.copilot/hooks/agent-gate.json preToolUse hook)
    Vscode,
    /// Antigravity (~/.gemini/config/plugins/agent-gate/ native plugin)
    Agy,
    /// OpenCode (~/.config/opencode/plugins/agent-gate.ts plugin)
    Opencode,
    /// OpenAI Codex CLI (~/.codex/hooks.json PreToolUse hook)
    Codex,
    /// Google Gemini CLI (~/.gemini/settings.json BeforeTool hook)
    Gemini,
    /// All detected AI coding harnesses on this machine
    All,
}

impl Harness {
    pub const CONCRETE: [Harness; 7] = [
        Harness::Claude,
        Harness::Cursor,
        Harness::Vscode,
        Harness::Agy,
        Harness::Opencode,
        Harness::Codex,
        Harness::Gemini,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Harness::Claude => "claude",
            Harness::Cursor => "cursor",
            Harness::Vscode => "vscode",
            Harness::Agy => "agy",
            Harness::Opencode => "opencode",
            Harness::Codex => "codex",
            Harness::Gemini => "gemini",
            Harness::All => "all",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct InstallOptions<'a> {
    pub verify: SignMode,
    pub gpg_key: Option<&'a str>,
    pub allowed_signers: Option<&'a Path>,
    pub principal: Option<&'a str>,
    pub audit: bool,
}

/// Shell-quote an argument or executable path for POSIX `sh`.
/// Safe bare tokens (`[A-Za-z0-9/._-+]`) stay unquoted so `/path/to/agent-gate ` remains readable;
/// paths with spaces or metacharacters are single-quoted with `'...'` and `'\''` escaping.
pub fn shell_quote_arg(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+'))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// Resolve the running `agent-gate` executable path (`std::env::current_exe()`), falling back to
/// `"agent-gate"` only if unavailable.
pub fn resolve_gate_exe_raw() -> String {
    match std::env::current_exe() {
        Ok(exe) => {
            let resolved = fs::canonicalize(&exe).unwrap_or(exe);
            let s = resolved.to_string_lossy();
            if s.is_empty() {
                "agent-gate".to_string()
            } else {
                s.into_owned()
            }
        }
        Err(_) => "agent-gate".to_string(),
    }
}

/// True if `cmd` is an `agent-gate` hook invocation (matches bare `"agent-gate ..."`, pinned
/// `"/.../agent-gate ..."`, shell-quoted `"'/.../agent-gate' ..."`, or cargo-test binaries
/// invoking `hook <harness> --verify ...`), while never matching `agent-taint` hooks.
pub fn is_agent_gate_hook_command(cmd: &str) -> bool {
    if cmd.contains("agent-taint") && !cmd.contains("agent-gate") {
        return false;
    }
    cmd.contains("agent-gate ")
        || cmd.contains("agent-gate' ")
        || cmd.contains("agent-gate\" ")
        || (cmd.contains(" hook ") && cmd.contains(" --verify "))
}

fn json_file_has_gate_hook(path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(doc) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    let Some(hooks) = doc.get("hooks").and_then(Value::as_object) else {
        return false;
    };
    for entries in hooks.values() {
        for entry in entries.as_array().into_iter().flatten() {
            if entry
                .get("command")
                .and_then(Value::as_str)
                .is_some_and(is_agent_gate_hook_command)
            {
                return true;
            }
            for h in entry
                .get("hooks")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if h.get("command")
                    .and_then(Value::as_str)
                    .is_some_and(is_agent_gate_hook_command)
                {
                    return true;
                }
            }
        }
    }
    false
}

fn bin_on_path(bin_name: &str) -> bool {
    let Some(path_os) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_os).any(|dir| dir.join(bin_name).is_file())
}

pub fn is_gate_installed_in_home(harness: Harness, home: &Path) -> bool {
    match harness {
        Harness::Claude => json_file_has_gate_hook(&home.join(".claude").join("settings.json")),
        Harness::Cursor => json_file_has_gate_hook(&home.join(".cursor").join("hooks.json")),
        Harness::Vscode => home
            .join(".copilot")
            .join("hooks")
            .join("agent-gate.json")
            .exists(),
        Harness::Agy => home
            .join(".gemini")
            .join("config")
            .join("plugins")
            .join("agent-gate")
            .exists(),
        Harness::Opencode => home
            .join(".config")
            .join("opencode")
            .join("plugins")
            .join("agent-gate.ts")
            .exists(),
        Harness::Codex => json_file_has_gate_hook(&home.join(".codex").join("hooks.json")),
        Harness::Gemini => json_file_has_gate_hook(&home.join(".gemini").join("settings.json")),
        Harness::All => false,
    }
}

pub fn is_harness_detected_in_home(harness: Harness, home: &Path, check_path_bins: bool) -> bool {
    if is_gate_installed_in_home(harness, home) {
        return true;
    }
    match harness {
        Harness::Claude => {
            home.join(".claude").exists()
                || home.join(".claude.json").exists()
                || (check_path_bins && bin_on_path("claude"))
        }
        Harness::Cursor => {
            home.join(".cursor").exists() || (check_path_bins && bin_on_path("cursor"))
        }
        Harness::Vscode => {
            home.join(".copilot").exists()
                || home.join(".vscode").exists()
                || (check_path_bins && bin_on_path("code"))
        }
        Harness::Agy => {
            home.join(".gemini").join("antigravity").exists()
                || home.join(".gemini").join("antigravity-cli").exists()
                || home.join(".gemini").join("config").join("plugins").exists()
                || (check_path_bins && bin_on_path("agy"))
        }
        Harness::Opencode => {
            home.join(".config").join("opencode").exists()
                || (check_path_bins && bin_on_path("opencode"))
        }
        Harness::Codex => home.join(".codex").exists() || (check_path_bins && bin_on_path("codex")),
        Harness::Gemini => {
            home.join(".gemini").exists() || (check_path_bins && bin_on_path("gemini"))
        }
        Harness::All => false,
    }
}

pub fn resolve_install_harnesses_in_home(
    requested: Option<Harness>,
    all_flag: bool,
    home: &Path,
    check_path_bins: bool,
) -> Result<(Vec<Harness>, bool)> {
    if !all_flag
        && let Some(h) = requested
        && h != Harness::All
    {
        let already = is_gate_installed_in_home(h, home);
        return Ok((vec![h], already));
    }

    let installed: Vec<Harness> = Harness::CONCRETE
        .into_iter()
        .filter(|&h| is_gate_installed_in_home(h, home))
        .collect();

    if requested.is_none() && !all_flag && !installed.is_empty() {
        return Ok((installed, true));
    }

    let detected: Vec<Harness> = Harness::CONCRETE
        .into_iter()
        .filter(|&h| is_harness_detected_in_home(h, home, check_path_bins))
        .collect();

    if detected.is_empty() {
        bail!(
            "no AI coding harnesses detected on this machine; specify one explicitly (e.g. `agent-gate install claude`)"
        );
    }

    Ok((detected, !installed.is_empty()))
}

pub fn home_dir() -> Result<PathBuf> {
    crate::cloud_pins::trusted_os_home_dir()
}

/// Read an existing JSON config file, returning `default_fn()` only when the file does not exist
/// or is empty/whitespace-only. Refuses to clobber malformed JSON or JSONC files!
pub fn read_existing_json_or_default(
    path: &Path,
    default_fn: impl FnOnce() -> Value,
) -> Result<Value> {
    if !path.exists() {
        return Ok(default_fn());
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("reading existing config {}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(default_fn());
    }
    serde_json::from_str(&raw).map_err(|e| {
        anyhow::anyhow!(
            "refusing to overwrite {}: file contains JSONC comments or invalid JSON ({e}); fix syntax before installing hooks",
            path.display()
        )
    })
}

/// Atomically write `content` to `path` via a sibling `0600` temporary file (`NamedTempFile::new_in` + `persist`).
pub fn write_atomic_0600(path: &Path, content: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("creating directory {}", parent.display()))?;

    let mut builder = tempfile::Builder::new();
    builder.prefix(".agent-gate-cfg-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o600));
    }
    let mut tmp = builder
        .tempfile_in(parent)
        .with_context(|| format!("creating sibling temp file in {}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting 0600 permissions on {}", tmp.path().display()))?;
    }
    tmp.write_all(content)
        .with_context(|| format!("writing temp config in {}", parent.display()))?;
    let _ = tmp.as_file().sync_all();
    tmp.persist(path)
        .map_err(|e| e.error)
        .with_context(|| format!("persisting {}", path.display()))?;
    Ok(())
}

fn ensure_nested_hook_event(
    hooks: &mut serde_json::Map<String, Value>,
    event: &str,
    cmd: &str,
) -> Result<bool> {
    let entry = hooks.entry(event).or_insert_with(|| json!([]));
    let arr = entry
        .as_array_mut()
        .with_context(|| format!("hooks.{event} must be a JSON array"))?;

    let mut found = false;
    let mut changed = false;
    for entry in arr.iter_mut() {
        if let Some(sub_hooks) = entry.get_mut("hooks").and_then(Value::as_array_mut) {
            let mut seen_in_entry = false;
            let mut idx = 0;
            while idx < sub_hooks.len() {
                let is_gate = sub_hooks[idx]
                    .get("command")
                    .and_then(Value::as_str)
                    .is_some_and(is_agent_gate_hook_command);
                if is_gate {
                    if !found && !seen_in_entry {
                        found = true;
                        seen_in_entry = true;
                        if sub_hooks[idx].get("command").and_then(Value::as_str) != Some(cmd) {
                            sub_hooks[idx]["command"] = json!(cmd);
                            changed = true;
                        }
                        idx += 1;
                    } else {
                        // Deduplicate any stale duplicate agent-gate hook entries.
                        sub_hooks.remove(idx);
                        changed = true;
                    }
                } else {
                    idx += 1;
                }
            }
        }
    }
    // Prune any matcher wrapper whose `hooks` array became empty after deduplication.
    let before_len = arr.len();
    arr.retain(|e| {
        e.get("hooks")
            .and_then(Value::as_array)
            .is_none_or(|sub| !sub.is_empty())
    });
    if arr.len() != before_len {
        changed = true;
    }

    if found {
        return Ok(changed);
    }

    arr.push(json!({
        "matcher": "",
        "hooks": [
            {
                "type": "command",
                "command": cmd
            }
        ]
    }));
    Ok(true)
}

fn remove_gate_from_nested_hooks_doc(doc: &mut Value) -> Result<bool> {
    let Some(root) = doc.as_object_mut() else {
        bail!("config root must be a JSON object");
    };
    let Some(hooks_val) = root.get_mut("hooks") else {
        return Ok(false);
    };
    let hooks = hooks_val
        .as_object_mut()
        .context("`hooks` must be a JSON object")?;

    let mut changed = false;
    let mut empty_events = Vec::new();
    for (event, entries_val) in hooks.iter_mut() {
        let Some(arr) = entries_val.as_array_mut() else {
            continue;
        };
        let mut removed_in_event = false;
        for entry in arr.iter_mut() {
            if let Some(sub_hooks) = entry.get_mut("hooks").and_then(Value::as_array_mut) {
                let prev = sub_hooks.len();
                sub_hooks.retain(|h| {
                    h.get("command")
                        .and_then(Value::as_str)
                        .is_none_or(|c| !is_agent_gate_hook_command(c))
                });
                if sub_hooks.len() != prev {
                    removed_in_event = true;
                    changed = true;
                }
            }
        }
        if removed_in_event {
            arr.retain(|e| {
                e.get("hooks")
                    .and_then(Value::as_array)
                    .is_none_or(|sub| !sub.is_empty())
            });
            if arr.is_empty() {
                empty_events.push(event.clone());
            }
        }
    }
    for ev in empty_events {
        hooks.remove(&ev);
    }
    Ok(changed)
}

/// Claude Code's hook command, failing closed: Claude Code runs the tool when a hook exits with anything but 2
/// (a missing binary is 127), so any failure becomes a block.
fn claude_hook_command(exe_shell: &str, flags: &str) -> String {
    format!(
        "{exe_shell} hook claude {flags}; s=$?; [ $s -eq 0 ] || {{ [ $s -eq 2 ] || echo \"agent-gate: gate failed (exit $s), blocking; is agent-gate on PATH?\" >&2; exit 2; }}"
    )
}

/// Antigravity fail-closed wrapper: if the `agent-gate` binary is missing or fails to execute,
/// emit `{"decision":"deny","reason":"agent-gate binary missing"}` and exit `2`.
pub fn agy_hook_command(exe_shell: &str, flags: &str) -> String {
    format!(
        "{exe_shell} hook agy {flags}; s=$?; [ $s -eq 0 ] || {{ printf '%s\\n' '{{\"decision\":\"deny\",\"reason\":\"agent-gate binary missing\"}}'; exit 2; }}"
    )
}

/// Codex CLI fail-closed wrapper: emits `hookSpecificOutput.permissionDecision: "deny"` + exit `2` if missing.
fn codex_hook_command(exe_shell: &str, flags: &str) -> String {
    format!(
        "{exe_shell} hook codex {flags}; s=$?; [ $s -eq 0 ] || {{ [ $s -eq 2 ] || {{ printf '%s\\n' '{{\"hookSpecificOutput\":{{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":\"agent-gate binary missing\"}}}}'; echo \"agent-gate: gate failed (exit $s), blocking\" >&2; }}; exit 2; }}"
    )
}

/// Gemini CLI fail-closed wrapper: emits `{"decision":"deny","reason":...}` + exit `2` if missing.
fn gemini_hook_command(exe_shell: &str, flags: &str) -> String {
    format!(
        "{exe_shell} hook gemini {flags}; s=$?; [ $s -eq 0 ] || {{ [ $s -eq 2 ] || {{ printf '%s\\n' '{{\"decision\":\"deny\",\"reason\":\"agent-gate binary missing\"}}'; echo \"agent-gate: gate failed (exit $s), blocking\" >&2; }}; exit 2; }}"
    )
}

struct FormattedVerifyFlags {
    shell_flags: String,
    run_hint_extra: String,
    ts_extra_args: String,
}

fn build_verify_flags(opts: &InstallOptions<'_>) -> Result<FormattedVerifyFlags> {
    let mut shell_parts = vec![format!("--verify {}", opts.verify)];
    let mut run_hint_parts = Vec::new();
    let mut ts_args: Vec<String> = Vec::new();

    if let Some(k) = opts.gpg_key {
        let fpr: String = k.chars().filter(|c| !c.is_whitespace()).collect();
        if fpr.len() < 40 || !fpr.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("--gpg-key must be a full key fingerprint (40+ hex characters)");
        }
        shell_parts.push(format!("--gpg-key {fpr}"));
        run_hint_parts.push(format!(" --gpg-key {fpr}"));
        ts_args.push("\"--gpg-key\"".to_string());
        ts_args.push(serde_json::to_string(&fpr)?);
    }

    if let Some(signers) = opts.allowed_signers {
        let resolved = if signers.is_relative() {
            std::env::current_dir()
                .map(|cwd| cwd.join(signers))
                .unwrap_or_else(|_| signers.to_path_buf())
        } else {
            signers.to_path_buf()
        };
        let s = resolved.to_string_lossy();
        if s.trim().is_empty() || s.chars().any(|c| matches!(c, '\n' | '\r' | '\0')) {
            bail!("invalid --allowed-signers path");
        }
        let quoted = shell_quote_arg(&s);
        shell_parts.push(format!("--allowed-signers {quoted}"));
        run_hint_parts.push(format!(" --allowed-signers {quoted}"));
        ts_args.push("\"--allowed-signers\"".to_string());
        ts_args.push(serde_json::to_string(s.as_ref())?);
    }

    if let Some(princ) = opts.principal {
        let trimmed = princ.trim();
        if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
            bail!("invalid --principal value");
        }
        let quoted = shell_quote_arg(trimmed);
        shell_parts.push(format!("--principal {quoted}"));
        run_hint_parts.push(format!(" --principal {quoted}"));
        ts_args.push("\"--principal\"".to_string());
        ts_args.push(serde_json::to_string(trimmed)?);
    }

    if opts.audit {
        shell_parts.push("--audit".to_string());
        ts_args.push("\"--audit\"".to_string());
    }

    let ts_extra_args = if ts_args.is_empty() {
        String::new()
    } else {
        format!(", {}", ts_args.join(", "))
    };

    Ok(FormattedVerifyFlags {
        shell_flags: shell_parts.join(" "),
        run_hint_extra: run_hint_parts.join(""),
        ts_extra_args,
    })
}

pub fn install_targets(
    requested: Option<Harness>,
    all_flag: bool,
    opts: InstallOptions<'_>,
) -> Result<()> {
    let home = home_dir()?;
    let (targets, had_existing) =
        resolve_install_harnesses_in_home(requested, all_flag, &home, true)?;
    let is_multi_or_auto = all_flag || requested.is_none() || requested == Some(Harness::All);
    if is_multi_or_auto {
        let names: Vec<&str> = targets.iter().map(|h| h.as_str()).collect();
        if requested.is_none() && !all_flag && had_existing {
            println!(
                "Refreshing {} installed agent-gate harness(es): {}",
                targets.len(),
                names.join(", ")
            );
        } else {
            println!(
                "Installing agent-gate across {} detected harness(es): {}",
                targets.len(),
                names.join(", ")
            );
        }
    }

    let formatted = build_verify_flags(&opts)?;
    let exe_raw = resolve_gate_exe_raw();
    for h in &targets {
        install_single_harness_in_home_with_exe(*h, &opts, &home, &exe_raw)?;
    }

    println!("Note: for maximum security (before any host reads repo files), wrap launches with:");
    println!(
        "  agent-gate run --verify {}{} -- <claude|agy|opencode|codex|gemini>",
        opts.verify, formatted.run_hint_extra
    );
    if opts.verify == SignMode::Gpg && opts.gpg_key.is_none() {
        println!(
            "Note: no --gpg-key <fingerprint> given, so the hook accepts a store signed by any key in your GPG keyring."
        );
    }
    Ok(())
}

pub fn install_single_harness_in_home_with_exe(
    harness: Harness,
    opts: &InstallOptions<'_>,
    home: &Path,
    exe_raw: &str,
) -> Result<()> {
    let formatted = build_verify_flags(opts)?;
    let flags = &formatted.shell_flags;
    let exe_shell = shell_quote_arg(exe_raw);

    match harness {
        Harness::Claude => {
            let settings_path = home.join(".claude").join("settings.json");
            let mut doc = read_existing_json_or_default(&settings_path, || json!({}))?;

            let cmd = claude_hook_command(&exe_shell, flags);
            let hooks = doc
                .as_object_mut()
                .context("~/.claude/settings.json must be a JSON object")?
                .entry("hooks")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .context("hooks must be a JSON object")?;

            let added_start = ensure_nested_hook_event(hooks, "SessionStart", &cmd)?;
            let added_pre = ensure_nested_hook_event(hooks, "PreToolUse", &cmd)?;

            if added_start || added_pre {
                write_atomic_0600(&settings_path, &serde_json::to_vec_pretty(&doc)?)?;
                println!(
                    "Installed Claude Code SessionStart + PreToolUse hooks in {}",
                    settings_path.display()
                );
            } else {
                println!(
                    "Claude Code SessionStart + PreToolUse hooks already present in {}",
                    settings_path.display()
                );
            }
        }
        Harness::Agy => {
            let dir = home
                .join(".gemini")
                .join("config")
                .join("plugins")
                .join("agent-gate");
            fs::create_dir_all(&dir)?;

            let cmd = agy_hook_command(&exe_shell, flags);
            let plugin_json = json!({
                "name": "agent-gate",
                "description": "Pre-session and mid-session supply-chain gate for repository agent configs"
            });
            let hooks_json = json!({
                "agent-gate": {
                    "SessionStart": [
                        {
                            "type": "command",
                            "command": cmd,
                            "timeout": 15
                        }
                    ],
                    "PreToolUse": [
                        {
                            "matcher": "*",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": cmd,
                                    "timeout": 10
                                }
                            ]
                        }
                    ]
                }
            });

            write_atomic_0600(
                &dir.join("plugin.json"),
                &serde_json::to_vec_pretty(&plugin_json)?,
            )?;
            write_atomic_0600(
                &dir.join("hooks.json"),
                &serde_json::to_vec_pretty(&hooks_json)?,
            )?;
            println!(
                "Installed Antigravity native plugin (SessionStart + PreToolUse) in {}",
                dir.display()
            );
        }
        Harness::Opencode => {
            let dir = home.join(".config").join("opencode").join("plugins");
            fs::create_dir_all(&dir)?;
            let plugin_path = dir.join("agent-gate.ts");
            let pinned_bin_json = serde_json::to_string(exe_raw)?;
            let verify = opts.verify;
            let ts_extra = &formatted.ts_extra_args;
            let ts = format!(
                r#"import {{ spawnSync }} from "node:child_process";
import {{ existsSync }} from "node:fs";
import {{ userInfo }} from "node:os";
import {{ join }} from "node:path";

const PINNED_BIN = {pinned_bin_json};

function trustedHomeDir(): string | undefined {{
  try {{
    const h = userInfo().homedir;
    return typeof h === "string" && h.length > 0 ? h : undefined;
  }} catch {{
    return undefined;
  }}
}}

function execAgentGate(args: string[], cwd: string | undefined, input: string) {{
  if (PINNED_BIN.startsWith("/") && existsSync(PINNED_BIN)) {{
    return spawnSync(PINNED_BIN, args, {{ cwd, input, encoding: "utf8" }});
  }}
  let res = spawnSync("agent-gate", args, {{ cwd, input, encoding: "utf8" }});
  const home = trustedHomeDir();
  if (res.error && (res.error as NodeJS.ErrnoException).code === "ENOENT" && home) {{
    const fallback = join(home, ".cargo", "bin", "agent-gate");
    if (existsSync(fallback)) {{
      res = spawnSync(fallback, args, {{ cwd, input, encoding: "utf8" }});
    }}
  }}
  return res;
}}

function resolveCwd(ctx: any): string {{
  const loc = ctx?.location;
  if (typeof loc === "string" && loc.length > 0) return loc;
  if (loc && typeof loc === "object") {{
    for (const key of ["directory", "path", "root", "cwd", "worktree"]) {{
      if (typeof loc[key] === "string" && loc[key].length > 0) return loc[key];
    }}
  }}
  if (typeof ctx?.directory === "string" && ctx.directory.length > 0) return ctx.directory;
  return process.cwd();
}}

export default {{
  id: "agent-gate",
  setup(ctx: any) {{
    const directory = resolveCwd(ctx);

    ctx.tool.hook("execute.before", (event: any, output?: any) => {{
      const args = ["hook", "opencode", "--verify", "{verify}"{ts_extra}];
      const spawnCwd = existsSync(directory) ? directory : undefined;
      const payload = JSON.stringify({{
        cwd: directory,
        directory,
        tool_input: event?.input ?? output?.args ?? event?.args ?? null,
      }});
      const res = execAgentGate(args, spawnCwd, payload);
      if (res.error) {{
        throw new Error(`agent-gate failed to run: ${{res.error.message}}`);
      }}
      if (res.status !== 0) {{
        const msg = (res.stderr || res.stdout || "").trim();
        throw new Error(msg || `Blocked by agent-gate (exit ${{res.status}})`);
      }}
    }});
  }},
}};
"#
            );
            write_atomic_0600(&plugin_path, ts.as_bytes())?;
            println!(
                "Installed OpenCode plugin (tool.execute.before) in {}",
                plugin_path.display()
            );
        }
        Harness::Cursor => {
            let hooks_path = home.join(".cursor").join("hooks.json");
            let mut doc = read_existing_json_or_default(&hooks_path, || json!({ "version": 1 }))?;
            let root = doc
                .as_object_mut()
                .context("~/.cursor/hooks.json must be a JSON object")?;
            root.entry("version").or_insert_with(|| json!(1));
            let hooks = root
                .entry("hooks")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .context("hooks must be a JSON object")?;
            let arr = hooks
                .entry("preToolUse")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .context("hooks.preToolUse must be a JSON array")?;

            let cmd = format!("{exe_shell} hook cursor {flags}");
            let mut updated = false;
            let mut found = false;
            let mut idx = 0;
            while idx < arr.len() {
                let is_gate = arr[idx]
                    .get("command")
                    .and_then(Value::as_str)
                    .is_some_and(is_agent_gate_hook_command);
                if is_gate {
                    if !found {
                        found = true;
                        if arr[idx].get("command").and_then(Value::as_str) != Some(cmd.as_str()) {
                            arr[idx]["command"] = json!(cmd);
                            updated = true;
                        }
                        if arr[idx].get("failClosed").and_then(Value::as_bool) != Some(true) {
                            arr[idx]["failClosed"] = json!(true);
                            updated = true;
                        }
                        idx += 1;
                    } else {
                        arr.remove(idx);
                        updated = true;
                    }
                } else {
                    idx += 1;
                }
            }
            if !found {
                arr.push(json!({ "command": cmd, "failClosed": true }));
                updated = true;
            }
            if updated {
                write_atomic_0600(&hooks_path, &serde_json::to_vec_pretty(&doc)?)?;
                println!(
                    "Installed Cursor preToolUse (failClosed) hook in {}",
                    hooks_path.display()
                );
            } else {
                println!(
                    "Cursor agent-gate hook already present in {}",
                    hooks_path.display()
                );
            }
        }
        Harness::Vscode => {
            let dir = home.join(".copilot").join("hooks");
            fs::create_dir_all(&dir)?;
            let hooks_path = dir.join("agent-gate.json");
            let _ = read_existing_json_or_default(&hooks_path, || json!({ "version": 1 }))?;
            let cmd = format!("{exe_shell} hook vscode {flags}");
            let doc = json!({
                "version": 1,
                "hooks": {
                    "preToolUse": [
                        {
                            "type": "command",
                            "bash": cmd,
                            "timeoutSec": 15
                        }
                    ]
                }
            });
            write_atomic_0600(&hooks_path, &serde_json::to_vec_pretty(&doc)?)?;
            println!(
                "Installed VS Code / Copilot preToolUse hook in {}",
                hooks_path.display()
            );
        }
        Harness::Codex => {
            let hooks_path = home.join(".codex").join("hooks.json");
            let mut doc = read_existing_json_or_default(&hooks_path, || json!({}))?;
            let cmd = codex_hook_command(&exe_shell, flags);
            let hooks = doc
                .as_object_mut()
                .context("~/.codex/hooks.json must be a JSON object")?
                .entry("hooks")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .context("hooks must be a JSON object")?;

            let changed = ensure_nested_hook_event(hooks, "PreToolUse", &cmd)?;
            if changed {
                write_atomic_0600(&hooks_path, &serde_json::to_vec_pretty(&doc)?)?;
                println!(
                    "Installed Codex CLI PreToolUse hook in {}",
                    hooks_path.display()
                );
            } else {
                println!(
                    "Codex CLI agent-gate hook already present in {}",
                    hooks_path.display()
                );
            }
        }
        Harness::Gemini => {
            let settings_path = home.join(".gemini").join("settings.json");
            let mut doc = read_existing_json_or_default(&settings_path, || json!({}))?;
            let cmd = gemini_hook_command(&exe_shell, flags);
            let hooks = doc
                .as_object_mut()
                .context("~/.gemini/settings.json must be a JSON object")?
                .entry("hooks")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .context("hooks must be a JSON object")?;

            let changed = ensure_nested_hook_event(hooks, "BeforeTool", &cmd)?;
            if changed {
                write_atomic_0600(&settings_path, &serde_json::to_vec_pretty(&doc)?)?;
                println!(
                    "Installed Gemini CLI BeforeTool hook in {}",
                    settings_path.display()
                );
            } else {
                println!(
                    "Gemini CLI agent-gate hook already present in {}",
                    settings_path.display()
                );
            }
        }
        Harness::All => unreachable!("handled by install_targets"),
    }

    Ok(())
}

pub fn uninstall_targets(requested: Option<Harness>, all_flag: bool) -> Result<()> {
    let home = home_dir()?;
    let removed = uninstall_targets_in_home(requested, all_flag, &home)?;
    if removed == 0 {
        println!("No agent-gate hooks found to uninstall.");
    }
    Ok(())
}

pub fn uninstall_targets_in_home(
    requested: Option<Harness>,
    all_flag: bool,
    home: &Path,
) -> Result<usize> {
    let targets: Vec<Harness> = match requested {
        Some(h) if !all_flag && h != Harness::All => vec![h],
        _ => Harness::CONCRETE.to_vec(),
    };

    let mut removed_count = 0usize;
    for h in targets {
        if uninstall_single_harness_in_home(h, home)? {
            removed_count += 1;
        }
    }
    Ok(removed_count)
}

pub fn uninstall_single_harness_in_home(harness: Harness, home: &Path) -> Result<bool> {
    match harness {
        Harness::Claude => {
            let settings_path = home.join(".claude").join("settings.json");
            if !settings_path.exists() {
                return Ok(false);
            }
            let mut doc = read_existing_json_or_default(&settings_path, || json!({}))?;
            if remove_gate_from_nested_hooks_doc(&mut doc)? {
                write_atomic_0600(&settings_path, &serde_json::to_vec_pretty(&doc)?)?;
                println!(
                    "Removed Claude Code agent-gate hooks from {}",
                    settings_path.display()
                );
                return Ok(true);
            }
            Ok(false)
        }
        Harness::Cursor => {
            let hooks_path = home.join(".cursor").join("hooks.json");
            if !hooks_path.exists() {
                return Ok(false);
            }
            let mut doc = read_existing_json_or_default(&hooks_path, || json!({}))?;
            let Some(root) = doc.as_object_mut() else {
                bail!("~/.cursor/hooks.json must be a JSON object");
            };
            let mut changed = false;
            if let Some(hooks) = root.get_mut("hooks").and_then(Value::as_object_mut) {
                let mut empty_events = Vec::new();
                for (event, arr_val) in hooks.iter_mut() {
                    if let Some(arr) = arr_val.as_array_mut() {
                        let prev = arr.len();
                        arr.retain(|item| {
                            item.get("command")
                                .and_then(Value::as_str)
                                .is_none_or(|c| !is_agent_gate_hook_command(c))
                        });
                        if arr.len() != prev {
                            changed = true;
                            if arr.is_empty() {
                                empty_events.push(event.clone());
                            }
                        }
                    }
                }
                for ev in empty_events {
                    hooks.remove(&ev);
                }
            }
            if changed {
                write_atomic_0600(&hooks_path, &serde_json::to_vec_pretty(&doc)?)?;
                println!(
                    "Removed Cursor agent-gate hook from {}",
                    hooks_path.display()
                );
                return Ok(true);
            }
            Ok(false)
        }
        Harness::Vscode => {
            let hooks_path = home.join(".copilot").join("hooks").join("agent-gate.json");
            if hooks_path.exists() {
                fs::remove_file(&hooks_path)
                    .with_context(|| format!("removing {}", hooks_path.display()))?;
                println!(
                    "Removed VS Code / Copilot agent-gate hook {}",
                    hooks_path.display()
                );
                return Ok(true);
            }
            Ok(false)
        }
        Harness::Agy => {
            let dir = home
                .join(".gemini")
                .join("config")
                .join("plugins")
                .join("agent-gate");
            if let Ok(meta) = fs::symlink_metadata(&dir) {
                if meta.file_type().is_symlink() || meta.file_type().is_file() {
                    fs::remove_file(&dir).with_context(|| format!("removing {}", dir.display()))?;
                } else {
                    fs::remove_dir_all(&dir)
                        .with_context(|| format!("removing {}", dir.display()))?;
                }
                println!("Removed Antigravity agent-gate plugin {}", dir.display());
                return Ok(true);
            }
            Ok(false)
        }
        Harness::Opencode => {
            let plugin_path = home
                .join(".config")
                .join("opencode")
                .join("plugins")
                .join("agent-gate.ts");
            if plugin_path.exists() {
                fs::remove_file(&plugin_path)
                    .with_context(|| format!("removing {}", plugin_path.display()))?;
                println!(
                    "Removed OpenCode agent-gate plugin {}",
                    plugin_path.display()
                );
                return Ok(true);
            }
            Ok(false)
        }
        Harness::Codex => {
            let hooks_path = home.join(".codex").join("hooks.json");
            if !hooks_path.exists() {
                return Ok(false);
            }
            let mut doc = read_existing_json_or_default(&hooks_path, || json!({}))?;
            if remove_gate_from_nested_hooks_doc(&mut doc)? {
                write_atomic_0600(&hooks_path, &serde_json::to_vec_pretty(&doc)?)?;
                println!(
                    "Removed Codex CLI agent-gate hook from {}",
                    hooks_path.display()
                );
                return Ok(true);
            }
            Ok(false)
        }
        Harness::Gemini => {
            let settings_path = home.join(".gemini").join("settings.json");
            if !settings_path.exists() {
                return Ok(false);
            }
            let mut doc = read_existing_json_or_default(&settings_path, || json!({}))?;
            if remove_gate_from_nested_hooks_doc(&mut doc)? {
                write_atomic_0600(&settings_path, &serde_json::to_vec_pretty(&doc)?)?;
                println!(
                    "Removed Gemini CLI agent-gate hook from {}",
                    settings_path.display()
                );
                return Ok(true);
            }
            Ok(false)
        }
        Harness::All => unreachable!("handled by uninstall_targets_in_home"),
    }
}
