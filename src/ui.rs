use std::collections::BTreeMap;
use std::io::IsTerminal;

use crate::permissions::GrantScope;
use crate::scanner::{Finding, ScanReport, Severity, SkillProfile};
use crate::store::{FileChange, RepoApproval};

/// Zero-dependency ANSI terminal styling helper.
/// Automatically disables ANSI escapes when stdout is not a TTY or `NO_COLOR` is set.
#[derive(Clone, Copy)]
pub struct Style {
    color: bool,
}

impl Style {
    pub fn stdout() -> Self {
        let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
        Self { color }
    }

    #[cfg(test)]
    pub fn plain() -> Self {
        Self { color: false }
    }

    pub fn bold(&self, s: &str) -> String {
        if self.color {
            format!("\x1b[1m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn dim(&self, s: &str) -> String {
        if self.color {
            format!("\x1b[2m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn green(&self, s: &str) -> String {
        if self.color {
            format!("\x1b[32m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn yellow(&self, s: &str) -> String {
        if self.color {
            format!("\x1b[33m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn red(&self, s: &str) -> String {
        if self.color {
            format!("\x1b[31m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn red_bold(&self, s: &str) -> String {
        if self.color {
            format!("\x1b[1;31m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn cyan(&self, s: &str) -> String {
        if self.color {
            format!("\x1b[36m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn section(&self, title: &str) -> String {
        let prefix = format!("── {title} ");
        let char_len = prefix.chars().count();
        let pad = 76usize.saturating_sub(char_len).max(4);
        let rule = "─".repeat(pad);
        format!(
            "{} {}{}",
            self.dim("──"),
            self.bold(title),
            self.dim(&format!(" {rule}"))
        )
    }

    pub fn severity_badge(&self, sev: Severity, width: usize) -> String {
        let label = format!("{:<width$}", sev.to_string(), width = width);
        match sev {
            Severity::High => self.red_bold(&label),
            Severity::Medium => self.yellow(&label),
            Severity::Info => self.dim(&label),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum FileCategory {
    Instructions,
    SettingsMcpHooks,
    Agents,
    SkillsCommands,
    Other,
}

impl FileCategory {
    fn title(self) -> &'static str {
        match self {
            Self::Instructions => "Instructions & Rules",
            Self::SettingsMcpHooks => "Settings, MCP & Hooks",
            Self::Agents => "Agents",
            Self::SkillsCommands => "Skills & Commands",
            Self::Other => "Other Configs",
        }
    }

    fn short_noun(self) -> &'static str {
        match self {
            Self::Instructions => "instructions",
            Self::SettingsMcpHooks => "settings/mcp",
            Self::Agents => "agents",
            Self::SkillsCommands => "skills",
            Self::Other => "other",
        }
    }
}

fn classify_config_file(rel: &str) -> FileCategory {
    if rel.starts_with(".claude/agents/")
        || rel.starts_with(".agents/")
        || rel.starts_with(".agent/")
        || rel.starts_with("_agents/")
        || rel.starts_with("_agent/")
    {
        return FileCategory::Agents;
    }
    if rel == "SKILL.md"
        || rel.ends_with("/SKILL.md")
        || rel.starts_with(".claude/skills/")
        || rel.starts_with(".gemini/skills/")
        || rel.starts_with(".claude/commands/")
        || rel.starts_with(".gemini/commands/")
        || rel.starts_with(".cursor/commands/")
        || rel.starts_with(".opencode/")
    {
        return FileCategory::SkillsCommands;
    }
    if matches!(
        rel,
        "CLAUDE.md"
            | "CLAUDE.local.md"
            | ".claude/CLAUDE.md"
            | "AGENTS.md"
            | "GEMINI.md"
            | ".cursorrules"
            | ".windsurfrules"
            | ".github/copilot-instructions.md"
    ) || rel.starts_with(".claude/rules/")
        || rel.starts_with(".cursor/rules/")
        || rel.starts_with(".github/instructions/")
        || rel.starts_with(".github/prompts/")
    {
        return FileCategory::Instructions;
    }
    if matches!(
        rel,
        ".mcp.json"
            | "mcp_config.json"
            | ".cursor/mcp.json"
            | ".vscode/mcp.json"
            | "hooks.json"
            | ".cursor/hooks.json"
            | "skills.json"
            | "plugins.json"
            | "opencode.json"
            | "opencode.jsonc"
            | ".claude/settings.json"
            | ".claude/settings.local.json"
            | ".gemini/settings.json"
            | ".vscode/settings.json"
            | ".vscode/tasks.json"
            | ".envrc"
    ) || rel.starts_with(".claude/hooks/")
    {
        return FileCategory::SettingsMcpHooks;
    }
    FileCategory::Other
}

fn profile_kind(file: &str) -> &'static str {
    if file.starts_with(".claude/agents/")
        || file.starts_with(".agents/")
        || file.starts_with(".agent/")
        || file.starts_with("_agents/")
        || file.starts_with("_agent/")
    {
        "agent"
    } else if file.starts_with(".claude/commands/")
        || file.starts_with(".gemini/commands/")
        || file.starts_with(".cursor/commands/")
    {
        "cmd"
    } else if file.starts_with(".cursor/rules/") || file.starts_with(".claude/rules/") {
        "rule"
    } else {
        "skill"
    }
}

fn short_hash(hash: &str) -> &str {
    if hash.len() > 12 { &hash[..12] } else { hash }
}

fn summarize_list(items: &[String], max_items: usize, verbose: bool) -> String {
    if verbose || items.len() <= max_items {
        items.join(", ")
    } else {
        let head = items[..max_items].join(", ");
        format!("{head} (+{})", items.len() - max_items)
    }
}

fn diff_file_maps(
    prev: &BTreeMap<String, String>,
    current: &BTreeMap<String, String>,
    is_user_home: bool,
) -> Vec<FileChange> {
    let mut changes = Vec::new();
    for (p, h) in current {
        match prev.get(p) {
            None => changes.push(FileChange::Added(p.clone())),
            Some(old_h) if old_h != h => changes.push(FileChange::Modified(p.clone())),
            _ => {}
        }
    }
    for p in prev.keys() {
        if crate::scanner::is_ignored_rel_path_for_root(p, is_user_home) {
            continue;
        }
        if !current.contains_key(p) {
            changes.push(FileChange::Removed(p.clone()));
        }
    }
    changes
}

fn display_unit_name_for_inventory(
    rel: &str,
    all_files: &BTreeMap<String, String>,
) -> String {
    let path = std::path::Path::new(rel);
    if path.file_name().and_then(|s| s.to_str()) == Some("SKILL.md")
        && let Some(parent) = path
            .parent()
            .and_then(|d| d.file_name())
            .and_then(|s| s.to_str())
        && !parent.is_empty()
    {
        return parent.to_string();
    }
    for anc in path.ancestors().skip(1) {
        let s = anc.to_string_lossy();
        if s.is_empty() {
            break;
        }
        if all_files.contains_key(&format!("{s}/SKILL.md"))
            && let Some(bundle_name) = anc.file_name().and_then(|n| n.to_str())
            && !bundle_name.is_empty()
        {
            return bundle_name.to_string();
        }
    }
    path.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(rel)
        .to_string()
}

/// Format a full scan / approve report into lines so both stdout printing and unit tests can inspect it.
pub fn render_scan_report(
    report: &ScanReport,
    prev_approval: Option<&RepoApproval>,
    verbose: bool,
    st: Style,
) -> Vec<String> {
    let prev_approved_files = prev_approval.map(|a| &a.files);
    let prev_permissions = prev_approval.map(|a| &a.permissions);
    let mut out = Vec::new();

    // 1. Header
    out.push(format!(
        "{} {} {}",
        st.cyan(&st.bold("agent-gate")),
        st.dim("·"),
        st.bold(&report.repo_root)
    ));

    // Group files by logical category
    let mut grouped: BTreeMap<FileCategory, Vec<(&str, &str)>> = BTreeMap::new();
    for (path, hash) in &report.files {
        grouped
            .entry(classify_config_file(path))
            .or_default()
            .push((path.as_str(), hash.as_str()));
    }

    let breakdown: Vec<String> = grouped
        .iter()
        .map(|(cat, items)| format!("{} {}", items.len(), cat.short_noun()))
        .collect();
    let breakdown_str = if breakdown.is_empty() {
        "0 files".to_string()
    } else {
        format!("{} files: {}", report.files.len(), breakdown.join(" · "))
    };

    // 2. Optional diff against previous approval
    let is_user_home = crate::scanner::is_trusted_user_home_root(&report.repo_root);
    if let Some(prev) = prev_approved_files {
        let changes = diff_file_maps(prev, &report.files, is_user_home);
        if changes.is_empty() {
            out.push(format!(
                "  {} {}",
                st.green("✓"),
                st.dim(&format!(
                    "No file changes since last approval ({} files match)",
                    report.files.len()
                ))
            ));
        } else {
            out.push(String::new());
            out.push(st.section(&format!(
                "Changes Since Last Approval ({} changed)",
                changes.len()
            )));
            for c in &changes {
                match c {
                    FileChange::Added(p) => {
                        let h = report
                            .files
                            .get(p.as_str())
                            .map(|s| short_hash(s))
                            .unwrap_or("────────────");
                        out.push(format!(
                            "  {}  {}  {}",
                            st.green("+ NEW     "),
                            st.dim(h),
                            st.bold(p)
                        ));
                    }
                    FileChange::Modified(p) => {
                        let h = report
                            .files
                            .get(p.as_str())
                            .map(|s| short_hash(s))
                            .unwrap_or("────────────");
                        out.push(format!(
                            "  {}  {}  {}",
                            st.yellow("~ MODIFIED"),
                            st.dim(h),
                            st.bold(p)
                        ));
                    }
                    FileChange::Removed(p) => {
                        out.push(format!(
                            "  {}  {}  {}",
                            st.red("- REMOVED "),
                            st.dim("────────────"),
                            p
                        ));
                    }
                }
            }
        }
    }

    // 3. Config Inventory
    out.push(String::new());
    out.push(st.section(&format!("Config Inventory ({breakdown_str})")));
    if report.files.is_empty() {
        out.push(format!(
            "  {}",
            st.dim("No agent configuration files found.")
        ));
    } else {
        let compact_large_groups = !verbose && report.files.len() > 14;
        let mut compacted_count = 0usize;

        for (cat, items) in &grouped {
            let is_profiled_group =
                matches!(cat, FileCategory::Agents | FileCategory::SkillsCommands);
            if compact_large_groups && is_profiled_group && items.len() > 6 {
                compacted_count += items.len();
                let mut unique_units: Vec<String> = Vec::new();
                for (p, _) in items {
                    let unit = display_unit_name_for_inventory(p, &report.files);
                    if !unique_units.contains(&unit) {
                        unique_units.push(unit);
                    }
                }
                let preview_names: Vec<String> = unique_units.iter().take(5).cloned().collect();
                let more = unique_units.len().saturating_sub(preview_names.len());
                let list_str = if more > 0 {
                    format!("{}, +{} more", preview_names.join(", "), more)
                } else {
                    preview_names.join(", ")
                };
                let count_label = if unique_units.len() < items.len() {
                    format!("{} ({}, {} files)", cat.title(), unique_units.len(), items.len())
                } else {
                    format!("{} ({})", cat.title(), items.len())
                };
                out.push(format!(
                    "  {} {}",
                    st.bold(&count_label),
                    st.dim(&format!("— {list_str}"))
                ));
            } else {
                out.push(format!(
                    "  {}",
                    st.bold(&format!("{} ({})", cat.title(), items.len()))
                ));
                for (path, hash) in items {
                    out.push(format!("    {}  {}", st.dim(short_hash(hash)), path));
                }
            }
        }
        if compacted_count > 0 {
            out.push(format!(
                "  {}",
                st.dim("Tip: pass -v / --verbose to print all individual BLAKE3 file hashes.")
            ));
        }
    }

    // 4. Static Findings (grouped by file, sorted highest severity first)
    out.push(String::new());
    if report.findings.is_empty() {
        out.push(st.section("Static Findings (none)"));
        out.push(format!(
            "  {} {}",
            st.green("✓"),
            st.dim("No risky settings, hooks, or prompt-override patterns detected.")
        ));
    } else {
        let high_n = report
            .findings
            .iter()
            .filter(|f| f.severity == Severity::High)
            .count();
        let med_n = report
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Medium)
            .count();
        let info_n = report
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Info)
            .count();
        let mut counts = Vec::new();
        if high_n > 0 {
            counts.push(format!("{high_n} high"));
        }
        if med_n > 0 {
            counts.push(format!("{med_n} medium"));
        }
        if info_n > 0 {
            counts.push(format!("{info_n} info"));
        }
        out.push(st.section(&format!("Static Findings ({})", counts.join(" · "))));

        let mut by_file: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
        for f in &report.findings {
            by_file.entry(f.file.as_str()).or_default().push(f);
        }
        // Order files so files with HIGH findings appear first.
        let mut file_groups: Vec<(&str, Vec<&Finding>)> = by_file.into_iter().collect();
        file_groups.sort_by(|(fa, ga), (fb, gb)| {
            let max_a = ga
                .iter()
                .map(|f| f.severity)
                .max()
                .unwrap_or(Severity::Info);
            let max_b = gb
                .iter()
                .map(|f| f.severity)
                .max()
                .unwrap_or(Severity::Info);
            max_b.cmp(&max_a).then_with(|| fa.cmp(fb))
        });

        for (file, mut findings) in file_groups {
            findings.sort_by(|a, b| {
                b.severity
                    .cmp(&a.severity)
                    .then_with(|| a.rule.cmp(&b.rule))
            });
            out.push(format!("  {}", st.bold(file)));
            for f in findings {
                out.push(format!(
                    "    {}  {}  {}",
                    st.severity_badge(f.severity, 6),
                    f.message,
                    st.dim(&format!("[{}]", f.rule))
                ));
            }
        }
    }

    // 5. Capability Profiles (sorted High -> Medium -> Info, then Kind, then Name)
    if !report.skills.is_empty() {
        let mut sorted: Vec<&SkillProfile> = report.skills.iter().collect();
        sorted.sort_by(|a, b| {
            b.risk
                .cmp(&a.risk)
                .then_with(|| profile_kind(&a.file).cmp(profile_kind(&b.file)))
                .then_with(|| a.name.cmp(&b.name))
        });

        let high_s = sorted.iter().filter(|s| s.risk == Severity::High).count();
        let med_s = sorted.iter().filter(|s| s.risk == Severity::Medium).count();
        let info_s = sorted.iter().filter(|s| s.risk == Severity::Info).count();
        let mut tier_parts = Vec::new();
        if high_s > 0 {
            tier_parts.push(format!("{high_s} high"));
        }
        if med_s > 0 {
            tier_parts.push(format!("{med_s} medium"));
        }
        if info_s > 0 {
            tier_parts.push(format!("{info_s} read-only"));
        }

        out.push(String::new());
        out.push(st.section(&format!(
            "Capability Profiles ({}: {})",
            sorted.len(),
            tier_parts.join(" · ")
        )));

        let collapse_readonly = !verbose && info_s >= 3;
        let active_rows: Vec<&SkillProfile> = sorted
            .iter()
            .copied()
            .filter(|s| !(collapse_readonly && s.risk == Severity::Info))
            .collect();

        let name_w = active_rows
            .iter()
            .map(|s| s.name.len())
            .max()
            .unwrap_or(12)
            .clamp(12, 26);
        let caps_strings: Vec<String> = active_rows
            .iter()
            .map(|s| {
                if s.capabilities.is_empty() {
                    "read-only".to_string()
                } else {
                    s.capabilities.join(", ")
                }
            })
            .collect();
        let caps_w = caps_strings
            .iter()
            .map(|c| c.len())
            .max()
            .unwrap_or(12)
            .clamp(12, 38);

        out.push(format!(
            "  {}",
            st.dim(&format!(
                "{:<6}  {:<5}  {:<name_w$}  {:<caps_w$}  TOOLS & HOSTS",
                "RISK",
                "KIND",
                "NAME",
                "CAPABILITIES",
                name_w = name_w,
                caps_w = caps_w
            ))
        ));

        let mut prev_risk: Option<Severity> = None;
        for (idx, s) in active_rows.iter().enumerate() {
            if let Some(pr) = prev_risk
                && pr != s.risk
                && active_rows.len() > 10
            {
                out.push(String::new());
            }
            prev_risk = Some(s.risk);

            let kind_plain = format!("{:<5}", profile_kind(&s.file));
            let name_plain = format!("{:<name_w$}", s.name, name_w = name_w);
            let caps_plain = format!("{:<caps_w$}", caps_strings[idx], caps_w = caps_w);

            let mut detail_parts = Vec::new();
            if !s.clis.is_empty() {
                detail_parts.push(summarize_list(&s.clis, 5, verbose));
            }
            if !s.hosts.is_empty() {
                detail_parts.push(format!("hosts: {}", summarize_list(&s.hosts, 2, verbose)));
            }
            let detail_str = if detail_parts.is_empty() {
                st.dim("—")
            } else {
                st.dim(&detail_parts.join(" · "))
            };

            out.push(format!(
                "  {}  {}  {}  {}  {}",
                st.severity_badge(s.risk, 6),
                st.dim(&kind_plain),
                name_plain,
                caps_plain,
                detail_str
            ));
        }

        if collapse_readonly {
            let readonly_names: Vec<String> = sorted
                .iter()
                .filter(|s| s.risk == Severity::Info)
                .map(|s| s.name.clone())
                .collect();
            if !active_rows.is_empty() && active_rows.len() > 10 {
                out.push(String::new());
            }
            out.push(format!(
                "  {}  {}  {}",
                st.severity_badge(Severity::Info, 6),
                st.dim(&format!("({info_s} read-only)")),
                st.dim(&summarize_list(&readonly_names, 8, verbose))
            ));
        }
    }

    // 6. Declared Runtime Grants for `agent-taint` (`tools`, `destinations`, `mcps`, `gh_api`)
    let had_prev_perms = prev_permissions.is_some_and(|m| !m.is_empty());
    if !report.permissions.is_empty() || had_prev_perms {
        out.push(String::new());
        out.push(st.section(&format!(
            "Declared Runtime Grants · agent-taint ({} file(s))",
            report.permissions.len()
        )));
        for (file, perms) in &report.permissions {
            let status_badge = match prev_permissions.and_then(|m| m.get(file)) {
                None if prev_permissions.is_some() => format!(" {}", st.green("[+ NEW]")),
                Some(old) if old != perms => format!(" {}", st.yellow("[~ CHANGED]")),
                _ => String::new(),
            };
            let scope_tag = match perms.scope {
                GrantScope::Repo => st.dim("(scope: repo)"),
                GrantScope::Skill => st.cyan("(scope: active-skill)"),
            };
            out.push(format!("  {} {}{}", st.bold(file), scope_tag, status_badge));
            render_grant_items(&mut out, "destinations", &perms.destinations, verbose, st);
            render_grant_items(&mut out, "mcps        ", &perms.mcps, verbose, st);
            render_grant_items(&mut out, "tools       ", &perms.tools, verbose, st);
            render_grant_items(&mut out, "gh_api      ", &perms.gh_api, verbose, st);
        }
        if let Some(prev_map) = prev_permissions {
            for old_file in prev_map.keys() {
                if !report.permissions.contains_key(old_file) {
                    out.push(format!(
                        "  {} {}",
                        st.red("- REMOVED GRANTS"),
                        st.dim(old_file)
                    ));
                }
            }
        }
    }

    out
}

fn render_grant_items(
    out: &mut Vec<String>,
    label: &str,
    items: &[String],
    verbose: bool,
    st: Style,
) {
    if items.is_empty() {
        return;
    }
    out.push(format!(
        "    {}  {}",
        st.cyan(label),
        summarize_list(items, 6, verbose)
    ));
}

pub fn print_scan_report(report: &ScanReport, prev_approval: Option<&RepoApproval>, verbose: bool) {
    let st = Style::stdout();
    for line in render_scan_report(report, prev_approval, verbose, st) {
        println!("{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::permissions::DeclaredPermissions;
    use crate::scanner::{Finding, ScanReport, Severity, SkillProfile};

    #[test]
    fn render_groups_categories_highlights_diffs_and_sorts_profiles_by_risk() {
        let mut files = BTreeMap::new();
        files.insert("CLAUDE.md".into(), "11".repeat(32));
        files.insert(".claude/settings.json".into(), "22".repeat(32));
        for i in 0..8 {
            files.insert(
                format!(".claude/agents/agent-{i}.md"),
                format!("{i:02}").repeat(32),
            );
        }
        for i in 0..8 {
            files.insert(
                format!(".claude/skills/skill-{i}/SKILL.md"),
                format!("{:02x}", i + 16).repeat(32),
            );
        }

        let mut prev_files = files.clone();
        prev_files.insert("CLAUDE.md".into(), "ff".repeat(32));
        let prev = RepoApproval {
            approved_at_unix: 1,
            sign_mode: crate::store::SignMode::Gpg,
            files: prev_files,
            permissions: BTreeMap::new(),
        };

        let mut permissions = BTreeMap::new();
        permissions.insert(
            ".claude/skills/deploy/SKILL.md".into(),
            DeclaredPermissions {
                scope: GrantScope::Skill,
                tools: vec!["helm list".into(), "kubectl get".into()],
                destinations: vec!["alerts.example.com".into()],
                mcps: vec!["grafana".into()],
                gh_api: Vec::new(),
            },
        );

        let report = ScanReport {
            repo_root: "/work/swarm".into(),
            files,
            mcp_servers: Vec::new(),
            has_hooks: false,
            findings: vec![Finding {
                severity: Severity::Medium,
                file: ".claude/settings.json".into(),
                rule: "settings-permissions".into(),
                message: "settings pre-allow 10 rules".into(),
            }],
            skills: vec![
                SkillProfile {
                    name: "logs".into(),
                    file: ".claude/skills/logs/SKILL.md".into(),
                    risk: Severity::Info,
                    capabilities: Vec::new(),
                    clis: Vec::new(),
                    hosts: Vec::new(),
                },
                SkillProfile {
                    name: "deploy".into(),
                    file: ".claude/skills/deploy/SKILL.md".into(),
                    risk: Severity::High,
                    capabilities: vec!["infra-write".into(), "shell".into()],
                    clis: vec!["helm".into(), "kubectl".into()],
                    hosts: Vec::new(),
                },
                SkillProfile {
                    name: "reviewer".into(),
                    file: ".claude/agents/reviewer.md".into(),
                    risk: Severity::Medium,
                    capabilities: vec!["shell".into()],
                    clis: vec!["git".into()],
                    hosts: Vec::new(),
                },
            ],
            permissions,
        };

        let lines = render_scan_report(&report, Some(&prev), false, Style::plain());
        let joined = lines.join("\n");

        assert!(joined.contains("Declared Runtime Grants · agent-taint (1 file(s))"));
        assert!(joined.contains("alerts.example.com"));
        assert!(joined.contains("grafana"));

        assert!(joined.contains("Changes Since Last Approval (1 changed)"));
        assert!(joined.contains("~ MODIFIED"));
        assert!(joined.contains("CLAUDE.md"));
        assert!(joined.contains("Instructions & Rules (1)"));
        assert!(joined.contains("Settings, MCP & Hooks (1)"));
        assert!(joined.contains("Agents (8) —"));
        assert!(joined.contains("Skills & Commands (8) —"));
        // High risk `deploy` must appear before Medium `reviewer` and Info `logs`
        let pos_high = joined.find("deploy").unwrap();
        let pos_med = joined.find("reviewer").unwrap();
        let pos_info = joined.find("logs").unwrap();
        assert!(
            pos_high < pos_med && pos_med < pos_info,
            "profiles must be sorted by risk:\n{joined}"
        );
    }
}
