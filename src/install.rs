use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::ValueEnum;
use serde_json::{Value, json};

use crate::store::SignMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Harness {
    /// Claude Code (~/.claude/settings.json SessionStart hook + plugin bundle)
    Claude,
    /// Cursor (~/.cursor/hooks.json preToolUse hook, failClosed)
    Cursor,
    /// VS Code / GitHub Copilot (~/.copilot/hooks/agent-gate.json preToolUse hook)
    Vscode,
    /// Antigravity (~/.gemini/config/plugins/agent-gate/ native plugin)
    Agy,
    /// OpenCode (~/.config/opencode/plugins/agent-gate.ts plugin)
    Opencode,
}

pub fn home_dir() -> Result<PathBuf> {
    let h = std::env::var("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(h))
}

fn ensure_claude_event(
    hooks: &mut serde_json::Map<String, Value>,
    event: &str,
    cmd: &str,
) -> Result<bool> {
    let entry = hooks.entry(event).or_insert_with(|| json!([]));
    let arr = entry
        .as_array_mut()
        .with_context(|| format!("hooks.{event} must be a JSON array"))?;

    for entry in arr.iter_mut() {
        if let Some(sub_hooks) = entry.get_mut("hooks").and_then(Value::as_array_mut) {
            for h in sub_hooks.iter_mut() {
                if h.get("command")
                    .and_then(Value::as_str)
                    .is_some_and(|c| c.contains("agent-gate "))
                {
                    if h.get("command").and_then(Value::as_str) != Some(cmd) {
                        h["command"] = json!(cmd);
                        return Ok(true);
                    }
                    return Ok(false);
                }
            }
        }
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

/// Claude Code's hook command, failing closed: Claude Code runs the tool when a hook exits with anything but 2
/// (a missing binary is 127), so any failure becomes a block.
fn claude_hook_command(flags: &str) -> String {
    format!(
        "agent-gate hook claude {flags}; s=$?; [ $s -eq 0 ] || {{ [ $s -eq 2 ] || echo \"agent-gate: gate failed (exit $s), blocking; is agent-gate on PATH?\" >&2; exit 2; }}"
    )
}

pub fn install_harness(
    harness: Harness,
    verify: SignMode,
    gpg_key: Option<&str>,
    audit: bool,
) -> Result<()> {
    let home = home_dir()?;
    let audit_flag = if audit { " --audit" } else { "" };
    let signer: Option<String> = match gpg_key {
        Some(k) => {
            let fpr: String = k.chars().filter(|c| !c.is_whitespace()).collect();
            if fpr.len() < 40 || !fpr.bytes().all(|b| b.is_ascii_hexdigit()) {
                anyhow::bail!("--gpg-key must be a full key fingerprint (40+ hex characters)");
            }
            Some(fpr)
        }
        None => None,
    };
    let signer_flag = signer
        .as_deref()
        .map(|f| format!(" --gpg-key {f}"))
        .unwrap_or_default();
    let flags = format!("--verify {verify}{signer_flag}{audit_flag}");

    match harness {
        Harness::Claude => {
            let settings_path = home.join(".claude").join("settings.json");
            if let Some(parent) = settings_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut doc: Value = if settings_path.exists() {
                let raw = fs::read_to_string(&settings_path)?;
                serde_json::from_str(&raw).unwrap_or_else(|_| json!({}))
            } else {
                json!({})
            };

            let cmd = claude_hook_command(&flags);
            let hooks = doc
                .as_object_mut()
                .context("~/.claude/settings.json must be a JSON object")?
                .entry("hooks")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .context("hooks must be a JSON object")?;

            let added_start = ensure_claude_event(hooks, "SessionStart", &cmd)?;
            let added_pre = ensure_claude_event(hooks, "PreToolUse", &cmd)?;

            if added_start || added_pre {
                fs::write(&settings_path, serde_json::to_vec_pretty(&doc)?)?;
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

            let cmd = format!("agent-gate hook agy {flags}");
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

            fs::write(
                dir.join("plugin.json"),
                serde_json::to_vec_pretty(&plugin_json)?,
            )?;
            fs::write(
                dir.join("hooks.json"),
                serde_json::to_vec_pretty(&hooks_json)?,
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
            let opencode_signer = signer
                .as_deref()
                .map(|f| format!(", \"--gpg-key\", \"{f}\""))
                .unwrap_or_default();
            let ts = format!(
                r#"import {{ spawnSync }} from "node:child_process";
import {{ existsSync }} from "node:fs";
import {{ join }} from "node:path";

function execAgentGate(args: string[], cwd: string) {{
  let res = spawnSync("agent-gate", args, {{ cwd, encoding: "utf8" }});
  if (res.error && (res.error as NodeJS.ErrnoException).code === "ENOENT" && process.env.HOME) {{
    const fallback = join(process.env.HOME, ".cargo", "bin", "agent-gate");
    if (existsSync(fallback)) {{
      res = spawnSync(fallback, args, {{ cwd, encoding: "utf8" }});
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

    const runGate = (quiet: boolean) => {{
      const args = ["check"];
      if (quiet) args.push("--quiet");
      args.push("--verify", "{verify}"{opencode_signer}, ".");
      const res = execAgentGate(args, directory);
      if (res.error) {{
        throw new Error(`agent-gate failed to run: ${{res.error.message}}`);
      }}
      if (res.status !== 0) {{
        const msg = (res.stderr || res.stdout || "").trim();
        throw new Error(msg || `Blocked by agent-gate (exit ${{res.status}})`);
      }}
    }};

    ctx.tool.hook("execute.before", () => {{
      runGate(true);
    }});
  }},
}};
"#
            );
            fs::write(&plugin_path, ts)?;
            println!(
                "Installed OpenCode plugin (session.created + tool.execute.before) in {}",
                plugin_path.display()
            );
        }
        Harness::Cursor => {
            let hooks_path = home.join(".cursor").join("hooks.json");
            if let Some(parent) = hooks_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut doc: Value = if hooks_path.exists() {
                let raw = fs::read_to_string(&hooks_path)?;
                serde_json::from_str(&raw).unwrap_or_else(|_| json!({ "version": 1 }))
            } else {
                json!({ "version": 1 })
            };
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

            let cmd = format!("agent-gate hook cursor {flags}");
            let mut updated = false;
            let mut found = false;
            for item in arr.iter_mut() {
                if item
                    .get("command")
                    .and_then(Value::as_str)
                    .is_some_and(|c| c.contains("agent-gate "))
                {
                    found = true;
                    if item.get("command").and_then(Value::as_str) != Some(cmd.as_str()) {
                        item["command"] = json!(cmd);
                        updated = true;
                    }
                    if item.get("failClosed").and_then(Value::as_bool) != Some(true) {
                        item["failClosed"] = json!(true);
                        updated = true;
                    }
                    break;
                }
            }
            if !found {
                arr.push(json!({ "command": cmd, "failClosed": true }));
                updated = true;
            }
            if updated {
                fs::write(&hooks_path, serde_json::to_vec_pretty(&doc)?)?;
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
            let cmd = format!("agent-gate hook vscode {flags}");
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
            fs::write(&hooks_path, serde_json::to_vec_pretty(&doc)?)?;
            println!(
                "Installed VS Code / Copilot preToolUse hook in {}",
                hooks_path.display()
            );
        }
    }

    println!("Note: for maximum security (before any host reads repo files), wrap launches with:");
    println!("  agent-gate run --verify {verify}{signer_flag} -- <claude|agy|opencode>");
    if verify == SignMode::Gpg && signer.is_none() {
        println!(
            "Note: no --gpg-key <fingerprint> given, so the hook accepts a store signed by any key in your GPG keyring."
        );
    }
    Ok(())
}
