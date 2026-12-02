//! The runtime guard (agent-taint) as approved: its binary and its hooks in each harness. Recorded at `approve`,
//! re-checked with every `check`/hook, so disabling or swapping agent-taint stops the next tool call.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

const GUARD_BIN: &str = "agent-taint";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardSnapshot {
    /// BLAKE3 of the `agent-taint` binary found on `PATH`, by its path.
    pub binary: Option<(String, String)>,
    /// agent-taint hook commands in `~/.claude/settings.json`, sorted.
    pub claude_hooks: Vec<String>,
    /// BLAKE3 of agent-taint's plugin files for other harnesses that exist, by path.
    pub plugin_files: BTreeMap<String, String>,
}

impl GuardSnapshot {
    /// Whether agent-taint is installed at all (only then is a snapshot recorded).
    pub fn is_installed(&self) -> bool {
        self.binary.is_some()
    }
}

fn hash_file(p: &Path) -> Option<String> {
    fs::read(p)
        .ok()
        .map(|b| blake3::hash(&b).to_hex().to_string())
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

fn claude_hook_commands(settings: &Path) -> Vec<String> {
    let Some(doc) = fs::read(settings)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(hooks) = doc.get("hooks").and_then(Value::as_object) {
        for (event, entries) in hooks {
            for entry in entries.as_array().into_iter().flatten() {
                for h in entry
                    .get("hooks")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    if let Some(c) = h.get("command").and_then(Value::as_str)
                        && c.contains("agent-taint hook")
                    {
                        out.push(format!("{event}: {c}"));
                    }
                }
            }
        }
    }
    out.sort();
    out
}

/// The guard as it is now, under `home`.
pub fn snapshot(home: &Path) -> GuardSnapshot {
    let binary =
        find_on_path(GUARD_BIN).and_then(|p| hash_file(&p).map(|h| (p.display().to_string(), h)));
    let claude_hooks = claude_hook_commands(&home.join(".claude").join("settings.json"));
    let plugin_files = [
        home.join(".gemini/config/plugins/agent-taint/hooks.json"),
        home.join(".config/opencode/plugins/agent-taint.ts"),
        home.join(".cursor/hooks.json"),
        home.join(".copilot/hooks/agent-taint.json"),
    ]
    .into_iter()
    .filter_map(|p| hash_file(&p).map(|h| (p.display().to_string(), h)))
    .collect();
    GuardSnapshot {
        binary,
        claude_hooks,
        plugin_files,
    }
}

/// What changed from the approved guard to `now`; empty when it matches.
#[cfg(test)]
pub fn diff(approved: &GuardSnapshot, now: &GuardSnapshot) -> Vec<String> {
    diff_with_allowlist(approved, now, &[])
}

/// Like `diff`, but also permits `now.binary` if its BLAKE3 hash is in `allowed_binary_hashes`
/// (so MDM/fleet upgrades of `agent-taint` don't lock out active sessions).
pub fn diff_with_allowlist(
    approved: &GuardSnapshot,
    now: &GuardSnapshot,
    allowed_binary_hashes: &[String],
) -> Vec<String> {
    let mut out = Vec::new();
    match (&approved.binary, &now.binary) {
        (Some(_), None) => out.push(format!("{GUARD_BIN} binary no longer on PATH")),
        (Some((ap, ah)), Some((np, nh))) if ap != np || ah != nh => {
            let preapproved = allowed_binary_hashes
                .iter()
                .any(|h| h.eq_ignore_ascii_case(nh));
            if !preapproved {
                out.push(format!("{GUARD_BIN} binary changed ({np})"));
            }
        }
        _ => {}
    }
    for h in &approved.claude_hooks {
        if !now.claude_hooks.contains(h) {
            out.push(format!("Claude Code hook removed or changed: {h}"));
        }
    }
    for (p, h) in &approved.plugin_files {
        match now.plugin_files.get(p) {
            None => out.push(format!("plugin file removed: {p}")),
            Some(nh) if nh != h => out.push(format!("plugin file changed: {p}")),
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_removed_hook_and_changed_binary() {
        let dir = tempfile::tempdir().expect("tmp");
        let home = dir.path();
        fs::create_dir_all(home.join(".claude")).expect("mkdir");
        let settings = home.join(".claude").join("settings.json");
        fs::write(
            &settings,
            r#"{"hooks":{"PreToolUse":[{"matcher":"","hooks":[{"type":"command","command":"agent-taint hook claude pre"}]}]}}"#,
        )
        .expect("write");
        let mut approved = snapshot(home);
        approved.binary = Some(("/bin/agent-taint".into(), "aa".into()));
        assert_eq!(approved.claude_hooks.len(), 1);

        let mut now = approved.clone();
        assert!(diff(&approved, &now).is_empty());

        now.binary = Some(("/bin/agent-taint".into(), "bb".into()));
        assert_eq!(diff(&approved, &now).len(), 1);
        now.binary = None;
        assert!(diff(&approved, &now)[0].contains("no longer on PATH"));

        fs::write(&settings, r#"{"hooks":{}}"#).expect("write");
        let mut now = snapshot(home);
        now.binary = approved.binary.clone();
        assert!(diff(&approved, &now)[0].contains("hook removed"));
    }

    #[test]
    fn pins_cursor_and_vscode_hook_files_and_detects_tamper() {
        let dir = tempfile::tempdir().expect("tmp");
        let home = dir.path();
        fs::create_dir_all(home.join(".cursor")).expect("mkdir");
        fs::create_dir_all(home.join(".copilot/hooks")).expect("mkdir");
        let cursor_hooks = home.join(".cursor/hooks.json");
        let vscode_hooks = home.join(".copilot/hooks/agent-taint.json");
        fs::write(&cursor_hooks, r#"{"hooks":{}}"#).expect("write");
        fs::write(&vscode_hooks, r#"{"hooks":{}}"#).expect("write");

        let approved = snapshot(home);
        assert!(
            approved
                .plugin_files
                .contains_key(&cursor_hooks.display().to_string())
        );
        assert!(
            approved
                .plugin_files
                .contains_key(&vscode_hooks.display().to_string())
        );

        fs::write(&cursor_hooks, r#"{"hooks":{"tampered":true}}"#).expect("write");
        fs::remove_file(&vscode_hooks).expect("rm");

        let now = snapshot(home);
        let diffs = diff(&approved, &now);
        assert_eq!(diffs.len(), 2);
        assert!(diffs.iter().any(|d| d.contains("plugin file changed")));
        assert!(diffs.iter().any(|d| d.contains("plugin file removed")));
    }

    #[test]
    fn diff_with_allowlist_permits_preapproved_upgrade_hash_and_blocks_unknown() {
        let approved = GuardSnapshot {
            binary: Some(("/usr/local/bin/agent-taint".into(), "aa".repeat(32))),
            claude_hooks: vec!["PreToolUse: agent-taint hook claude pre".into()],
            ..Default::default()
        };

        let upgrade_hash = "bb".repeat(32);
        let mut now = approved.clone();
        now.binary = Some(("/opt/bin/agent-taint".into(), upgrade_hash.clone()));

        // Without allowlist, changed binary is blocked
        assert_eq!(diff(&approved, &now).len(), 1);

        // With pre-approved hash (case-insensitive), upgrade is allowed
        assert!(
            diff_with_allowlist(&approved, &now, &[upgrade_hash.to_ascii_uppercase()]).is_empty()
        );

        // Unknown tampered hash is still blocked
        now.binary = Some(("/usr/local/bin/agent-taint".into(), "cc".repeat(32)));
        assert_eq!(
            diff_with_allowlist(&approved, &now, std::slice::from_ref(&upgrade_hash)).len(),
            1
        );

        // Missing binary is still blocked
        now.binary = None;
        assert!(
            diff_with_allowlist(&approved, &now, std::slice::from_ref(&upgrade_hash))[0]
                .contains("no longer on PATH")
        );

        // Hook tampering is still blocked even when binary hash is allowlisted
        now.binary = Some(("/usr/local/bin/agent-taint".into(), upgrade_hash.clone()));
        now.claude_hooks.clear();
        assert!(diff_with_allowlist(&approved, &now, &[upgrade_hash])[0].contains("hook removed"));
    }
}
