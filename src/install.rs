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
    /// Antigravity (~/.gemini/config/plugins/agent-gate/ native plugin)
    Agy,
    /// OpenCode (~/.config/opencode/plugins/agent-gate.ts plugin)
    Opencode,
}

fn home_dir() -> Result<PathBuf> {
    let h = std::env::var("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(h))
}

fn ensure_claude_event(hooks: &mut serde_json::Map<String, Value>, event: &str, cmd: &str) -> Result<bool> {
    let entry = hooks
        .entry(event)
        .or_insert_with(|| json!([]));
    let arr = entry
        .as_array_mut()
        .with_context(|| format!("hooks.{event} must be a JSON array"))?;

    if arr.iter().any(|v| v.to_string().contains("agent-gate ")) {
        return Ok(false);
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

pub fn install_harness(harness: Harness, verify: SignMode) -> Result<()> {
    let home = home_dir()?;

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

            let cmd = format!("agent-gate hook claude --verify {verify}");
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

            let cmd = format!("agent-gate hook agy --verify {verify}");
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
            let dir = home
                .join(".config")
                .join("opencode")
                .join("plugins");
            fs::create_dir_all(&dir)?;
            let plugin_path = dir.join("agent-gate.ts");
            let ts = format!(
                r#"import {{ execSync }} from "node:child_process";

export const AgentGatePlugin = async ({{ directory }}: {{ directory: string }}) => {{
  const runGate = (quiet: boolean) => {{
    const flag = quiet ? " --quiet" : "";
    execSync(`agent-gate check${{flag}} --verify {verify} .`, {{
      cwd: directory,
      stdio: "inherit",
    }});
  }};

  return {{
    "session.created": async () => {{
      runGate(false);
    }},
    "tool.execute.before": async () => {{
      runGate(true);
    }},
  }};
}};
"#
            );
            fs::write(&plugin_path, ts)?;
            println!(
                "Installed OpenCode plugin (session.created + tool.execute.before) in {}",
                plugin_path.display()
            );
        }
    }

    println!("Note: for maximum security (before any host reads repo files), wrap launches with:");
    println!("  agent-gate run --verify {verify} -- <claude|agy|opencode>");
    Ok(())
}
