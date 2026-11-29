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

fn check_command(verify: SignMode) -> String {
    format!("agent-gate check --verify {verify} .")
}

pub fn install_harness(harness: Harness, verify: SignMode) -> Result<()> {
    let home = home_dir()?;
    let cmd = check_command(verify);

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

            let hook_entry = json!({
                "matcher": "",
                "hooks": [
                    {
                        "type": "command",
                        "command": cmd
                    }
                ]
            });

            let hooks = doc
                .as_object_mut()
                .context("~/.claude/settings.json must be a JSON object")?
                .entry("hooks")
                .or_insert_with(|| json!({}));
            let session_start = hooks
                .as_object_mut()
                .context("hooks must be a JSON object")?
                .entry("SessionStart")
                .or_insert_with(|| json!([]));
            let arr = session_start
                .as_array_mut()
                .context("hooks.SessionStart must be a JSON array")?;

            let already = arr.iter().any(|v| v.to_string().contains("agent-gate check"));
            if !already {
                arr.push(hook_entry);
                fs::write(&settings_path, serde_json::to_vec_pretty(&doc)?)?;
                println!("Installed Claude Code SessionStart hook in {}", settings_path.display());
            } else {
                println!("Claude Code SessionStart hook already present in {}", settings_path.display());
            }
        }
        Harness::Agy => {
            let dir = home
                .join(".gemini")
                .join("config")
                .join("plugins")
                .join("agent-gate");
            fs::create_dir_all(&dir)?;

            let plugin_json = json!({
                "name": "agent-gate",
                "description": "Pre-session supply-chain gate for repository agent configs"
            });
            let hooks_json = json!({
                "agent-gate": {
                    "SessionStart": [
                        {
                            "type": "command",
                            "command": cmd,
                            "timeout": 15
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
            println!("Installed Antigravity native plugin in {}", dir.display());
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
  const runGate = () => {{
    execSync("agent-gate check --verify {verify} .", {{
      cwd: directory,
      stdio: "inherit",
    }});
  }};

  return {{
    "session.created": async () => {{
      runGate();
    }},
  }};
}};
"#
            );
            fs::write(&plugin_path, ts)?;
            println!("Installed OpenCode plugin in {}", plugin_path.display());
        }
    }

    println!("Note: for maximum security (before any host reads repo files), wrap launches with:");
    println!("  agent-gate run --verify {verify} -- <claude|agy|opencode>");
    Ok(())
}
