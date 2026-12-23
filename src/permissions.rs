//! Parsing and security validation of declared runtime permission manifests (`tools`,
//! `destinations`, `mcps`, `gh_api`, `scope`) inside skill, agent, rule, and instruction
//! Markdown files (`SKILL.md`, `.claude/agents/*.md`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, etc.).
//!
//! Once reviewed and cryptographically signed into `approved.json` (or org `gate-pins:v1`),
//! `agent-taint` verifies both the store signature and the live BLAKE3 digest of each file
//! before folding its declared grants into the effective runtime policy.

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

const MULTI_TENANT_HOSTS: &[&str] = &[
    "raw.githubusercontent.com",
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "gist.githubusercontent.com",
    "api.github.com",
    "s3.amazonaws.com",
    "storage.googleapis.com",
    "cdn.jsdelivr.net",
    "unpkg.com",
];

const BLOCKED_SHELL_ESCAPE_BINS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "csh",
    "tcsh",
    "eval",
    "exec",
    "source",
    ".",
    "python",
    "python2",
    "python3",
    "node",
    "nodejs",
    "deno",
    "bun",
    "ruby",
    "perl",
    "php",
    "lua",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    "sed",
    "gsed",
    "xargs",
    "find",
    "env",
    "nohup",
    "timeout",
    "nice",
    "stdbuf",
    "sudo",
    "doas",
    "su",
    "chroot",
    "nsenter",
    "agent-taint",
    "agent-gate",
    "bws",
    "bw",
    "vault",
    "op",
    "pass",
    "rbw",
    "systemd-creds",
    "secret-tool",
    "security",
    "printenv",
    "export",
    "crontab",
    "nc",
    "netcat",
    "ncat",
    "socat",
];

const HARNESS_TOOL_NAMES: &[&str] = &[
    "read",
    "write",
    "edit",
    "multiedit",
    "grep",
    "glob",
    "ls",
    "webfetch",
    "websearch",
    "task",
    "todowrite",
    "notebookedit",
];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GrantScope {
    /// Active whenever `cwd` is inside the approved repository (default).
    #[default]
    Repo,
    /// Active only in sessions that explicitly activated this skill or subagent.
    Skill,
}

impl std::fmt::Display for GrantScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Repo => write!(f, "repo"),
            Self::Skill => write!(f, "skill"),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclaredPermissions {
    #[serde(default, skip_serializing_if = "is_default_scope")]
    pub scope: GrantScope,
    /// Allowed strict-shell command prefixes (`Policy.allow_commands`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<String>,
    /// Allowed network egress hosts or `host/subpath` (`Policy.allowed_hosts`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destinations: Vec<String>,
    /// Trusted MCP server prefixes (`Policy.trusted_mcp_prefixes`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcps: Vec<String>,
    /// Allowed read-only `gh api` endpoint prefixes (`Policy.allowed_gh_api_prefixes`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gh_api: Vec<String>,
}

fn is_default_scope(s: &GrantScope) -> bool {
    *s == GrantScope::Repo
}

impl DeclaredPermissions {
    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
            && self.destinations.is_empty()
            && self.mcps.is_empty()
            && self.gh_api.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionParseOutcome {
    pub permissions: DeclaredPermissions,
    pub errors: Vec<String>,
}

fn unquote_item(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"'))
            || (s.starts_with('\'') && s.ends_with('\''))
            || (s.starts_with('`') && s.ends_with('`')))
    {
        s[1..s.len() - 1].trim().to_string()
    } else {
        s.to_string()
    }
}

fn strip_inline_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && in_double {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'\'' && !in_double && !in_backtick {
            in_single = !in_single;
        } else if b == b'"' && !in_single && !in_backtick {
            in_double = !in_double;
        } else if b == b'`' && !in_single && !in_double {
            in_backtick = !in_backtick;
        } else if b == b'#'
            && !in_single
            && !in_double
            && !in_backtick
            && (i == 0 || bytes[i - 1].is_ascii_whitespace())
        {
            return line[..i].trim_end();
        }
        i += 1;
    }
    line.trim_end()
}

fn parse_inline_list_or_scalar(raw: &str) -> Vec<String> {
    let trimmed = strip_inline_yaml_comment(raw).trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut items = Vec::new();
        let mut cur = String::new();
        let mut quote: Option<char> = None;
        for ch in inner.chars() {
            if let Some(q) = quote {
                if ch == q {
                    quote = None;
                }
                cur.push(ch);
            } else if matches!(ch, '"' | '\'' | '`') {
                quote = Some(ch);
                cur.push(ch);
            } else if ch == ',' {
                let item = unquote_item(&cur);
                if !item.is_empty() {
                    items.push(item);
                }
                cur.clear();
            } else {
                cur.push(ch);
            }
        }
        let tail = unquote_item(&cur);
        if !tail.is_empty() {
            items.push(tail);
        }
        items
    } else {
        let val = unquote_item(trimmed);
        if val.is_empty() {
            Vec::new()
        } else {
            vec![val]
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PermField {
    Tools,
    Destinations,
    Mcps,
    GhApi,
}

fn map_perm_key(key_lower: &str) -> Option<PermField> {
    match key_lower {
        "tools" | "commands" | "allow_commands" | "allow-commands" => Some(PermField::Tools),
        "destinations" | "hosts" | "allowed_hosts" | "allowed-hosts" => {
            Some(PermField::Destinations)
        }
        "mcps" | "trusted_mcps" | "trusted-mcps" | "trusted_mcp_prefixes" => Some(PermField::Mcps),
        "gh_api" | "gh-api" | "allowed_gh_api" | "allowed_gh_api_prefixes" => {
            Some(PermField::GhApi)
        }
        _ => None,
    }
}

#[derive(Default)]
struct RawPermAccumulator {
    scope: Option<String>,
    tools: Vec<String>,
    destinations: Vec<String>,
    mcps: Vec<String>,
    gh_api: Vec<String>,
}

impl RawPermAccumulator {
    fn push_items(&mut self, field: PermField, items: Vec<String>) {
        let dst = match field {
            PermField::Tools => &mut self.tools,
            PermField::Destinations => &mut self.destinations,
            PermField::Mcps => &mut self.mcps,
            PermField::GhApi => &mut self.gh_api,
        };
        dst.extend(items);
    }
}

/// Parse a flat YAML-like permissions map (`tools:`, `destinations:`, `mcps:`, `gh_api:`, `scope:`).
fn parse_permission_block_lines(lines: &[&str], base_indent: usize, acc: &mut RawPermAccumulator) {
    let mut active_field: Option<(PermField, usize)> = None;

    for raw_line in lines {
        let clean = strip_inline_yaml_comment(raw_line);
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = clean.len() - clean.trim_start().len();
        if indent < base_indent {
            break;
        }

        if let Some(rest) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
        {
            if let Some((field, key_indent)) = active_field
                && indent >= key_indent
            {
                let item = unquote_item(rest);
                if !item.is_empty() {
                    acc.push_items(field, vec![item]);
                }
            }
            continue;
        }

        if let Some((raw_k, raw_v)) = trimmed.split_once(':') {
            let key = raw_k
                .trim()
                .trim_matches(|c| matches!(c, '*' | '`'))
                .to_ascii_lowercase();
            if key == "scope" {
                active_field = None;
                let sv = unquote_item(raw_v);
                if !sv.is_empty() {
                    acc.scope = Some(sv);
                }
                continue;
            }
            if let Some(field) = map_perm_key(&key) {
                let inline = parse_inline_list_or_scalar(raw_v);
                if inline.is_empty() {
                    active_field = Some((field, indent));
                } else {
                    acc.push_items(field, inline);
                    active_field = None;
                }
                continue;
            }
        }
        active_field = None;
    }
}

fn extract_yaml_frontmatter(text: &str) -> Option<Vec<&str>> {
    let mut lines = text.lines();
    let first = lines.next()?.trim_end_matches('\r');
    if first.trim() != "---" {
        return None;
    }
    let mut fm = Vec::new();
    for line in lines {
        let l = line.trim_end_matches('\r');
        if matches!(l.trim(), "---" | "...") {
            return Some(fm);
        }
        fm.push(l);
    }
    None
}

fn parse_frontmatter_permissions(fm_lines: &[&str], acc: &mut RawPermAccumulator) {
    let mut i = 0;
    while i < fm_lines.len() {
        let clean = strip_inline_yaml_comment(fm_lines[i]);
        let trimmed = clean.trim();
        let indent = clean.len() - clean.trim_start().len();
        if indent == 0
            && let Some((k, v)) = trimmed.split_once(':')
        {
            let kl = k.trim().to_ascii_lowercase();
            if matches!(
                kl.as_str(),
                "permissions" | "agent-taint" | "agent_taint" | "agent-gate" | "agent_gate"
            ) && v.trim().is_empty()
            {
                let start = i + 1;
                let mut end = start;
                while end < fm_lines.len() {
                    let sub_clean = strip_inline_yaml_comment(fm_lines[end]);
                    let sub_trim = sub_clean.trim();
                    if !sub_trim.is_empty() {
                        let sub_indent = sub_clean.len() - sub_clean.trim_start().len();
                        if sub_indent == 0 {
                            break;
                        }
                    }
                    end += 1;
                }
                if start < end {
                    let min_indent = fm_lines[start..end]
                        .iter()
                        .map(|l| strip_inline_yaml_comment(l))
                        .filter(|l| !l.trim().is_empty())
                        .map(|l| l.len() - l.trim_start().len())
                        .min()
                        .unwrap_or(2);
                    parse_permission_block_lines(&fm_lines[start..end], min_indent, acc);
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
}

fn parse_markdown_body_permissions(text: &str, acc: &mut RawPermAccumulator) {
    let all_lines: Vec<&str> = text.lines().map(|l| l.trim_end_matches('\r')).collect();
    let mut i = 0;
    while i < all_lines.len() {
        let trimmed = all_lines[i].trim();
        // 1. Fenced code block: ```permissions / ```agent-taint / ```agent-gate
        if let Some(fence_tag) = trimmed
            .strip_prefix("```")
            .or_else(|| trimmed.strip_prefix("~~~"))
        {
            let fence_prefix = if trimmed.starts_with("```") {
                "```"
            } else {
                "~~~"
            };
            let tag = fence_tag.trim().to_ascii_lowercase();
            let is_perm_fence = matches!(
                tag.as_str(),
                "permissions"
                    | "agent-permissions"
                    | "agent-taint"
                    | "agent_taint"
                    | "agent-gate"
                    | "agent_gate"
            );
            let start = i + 1;
            let mut end = start;
            while end < all_lines.len() && !all_lines[end].trim().starts_with(fence_prefix) {
                end += 1;
            }
            if is_perm_fence && start < end {
                parse_permission_block_lines(&all_lines[start..end], 0, acc);
            }
            i = (end + 1).min(all_lines.len());
            continue;
        }

        // 2. Explicit Markdown section heading: `## Agent Permissions` / `## Taint Permissions` / `## Agent-Gate Permissions`
        if trimmed.starts_with('#') {
            let level = trimmed.chars().take_while(|&c| c == '#').count();
            let heading = trimmed[level..].trim().to_ascii_lowercase();
            if matches!(
                heading.as_str(),
                "agent permissions"
                    | "taint permissions"
                    | "agent-taint permissions"
                    | "agent-gate permissions"
                    | "runtime permissions"
            ) {
                let start = i + 1;
                let mut end = start;
                while end < all_lines.len() {
                    let lt = all_lines[end].trim();
                    if lt.starts_with('#') {
                        let sub_lvl = lt.chars().take_while(|&c| c == '#').count();
                        if sub_lvl <= level {
                            break;
                        }
                    }
                    end += 1;
                }
                if start < end {
                    parse_permission_block_lines(&all_lines[start..end], 0, acc);
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
}

pub fn validate_destination_entry(raw: &str) -> std::result::Result<String, String> {
    let mut s = raw.trim();
    if let Some(rest) = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .or_else(|| s.strip_prefix("ssh://"))
    {
        s = rest;
    }
    let s = s.trim_end_matches('/');
    if s.is_empty() || s.len() > 256 {
        return Err(format!("destination `{raw}` is empty or exceeds 256 chars"));
    }
    if s.starts_with('-')
        || s.starts_with('.')
        || s.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(
                    c,
                    '*' | '?' | '@' | '\\' | ';' | '|' | '&' | '$' | '`' | '\'' | '"'
                )
        })
    {
        return Err(format!(
            "destination `{raw}` contains wildcards, userinfo, or unsafe characters"
        ));
    }

    let (host_port, subpath) = match s.split_once('/') {
        Some((hp, p)) => (hp, Some(p)),
        None => (s, None),
    };

    let host_only = if host_port.starts_with('[') {
        let Some(end_b) = host_port.find(']') else {
            return Err(format!("destination `{raw}` has malformed IPv6 bracket"));
        };
        &host_port[1..end_b]
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    let host_l = host_only.to_ascii_lowercase();
    if host_l.is_empty()
        || !host_l
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
    {
        return Err(format!(
            "destination `{raw}` has invalid hostname `{host_only}`"
        ));
    }
    if matches!(
        host_l.as_str(),
        "0.0.0.0"
            | "169.254.169.254"
            | "metadata.google.internal"
            | "metadata"
            | "100.100.100.200"
            | "fd00:ec2::254"
    ) {
        return Err(format!(
            "destination `{raw}` targets cloud instance metadata or wildcard address"
        ));
    }

    if let Some(p) = subpath
        && (p.is_empty()
            || p.split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == ".."))
    {
        return Err(format!(
            "destination `{raw}` has invalid or traversal subpath `/{p}`"
        ));
    }

    if MULTI_TENANT_HOSTS.contains(&host_l.as_str()) {
        let Some(p) = subpath else {
            return Err(format!(
                "multi-tenant destination `{host_l}` must be scoped to an owner/org subpath (e.g. `{host_l}/my-org`)"
            ));
        };
        let first_seg = p.split('/').next().unwrap_or("");
        if first_seg.is_empty() {
            return Err(format!(
                "multi-tenant destination `{raw}` requires a non-empty owner/org subpath"
            ));
        }
    }

    let normalized = match subpath {
        Some(p) => format!("{}/{}", host_port.to_ascii_lowercase(), p),
        None => host_port.to_ascii_lowercase(),
    };
    Ok(normalized)
}

pub fn validate_mcp_entry(raw: &str) -> std::result::Result<String, String> {
    let mut s = raw.trim();
    if let Some(rest) = s.strip_prefix("mcp__") {
        s = rest.split("__").next().unwrap_or(rest);
    }
    let lower = s.to_ascii_lowercase();
    if lower.len() < 2
        || lower.len() > 64
        || !lower
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(format!(
            "MCP grant `{raw}` must be an exact server identifier (2-64 alphanumeric/`-`/`_` chars, no wildcards)"
        ));
    }
    if matches!(
        lower.as_str(),
        "mcp"
            | "all"
            | "taintd"
            | "taintd-cloud"
            | "taintd_cloud"
            | "agent-taint"
            | "agent_taint"
            | "agent-taint-cloud"
            | "agent_taint_cloud"
            | "agent-gate"
            | "agent_gate"
    ) {
        return Err(format!(
            "MCP grant `{raw}` cannot auto-trust wildcard or control-plane server `{lower}`"
        ));
    }
    Ok(lower)
}

pub fn validate_tool_command_entry(raw: &str) -> std::result::Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(format!(
            "tool command `{raw}` is empty or exceeds 128 chars"
        ));
    }
    if trimmed.starts_with('-')
        || trimmed.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    ';' | '|'
                        | '&'
                        | '$'
                        | '`'
                        | '<'
                        | '>'
                        | '('
                        | ')'
                        | '*'
                        | '?'
                        | '\\'
                        | '\''
                        | '"'
                )
        })
    {
        return Err(format!(
            "tool command `{raw}` contains shell metacharacters, quotes, or wildcards"
        ));
    }
    let words: Vec<&str> = trimmed.split_whitespace().collect();
    let first = words[0];
    let base = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(first)
        .to_ascii_lowercase();

    if HARNESS_TOOL_NAMES.contains(&base.as_str()) {
        return Err(format!(
            "tool grant `{raw}` names harness tool `{first}`; `permissions.tools` expects shell command prefixes (e.g. `kubectl get`)"
        ));
    }
    if BLOCKED_SHELL_ESCAPE_BINS.contains(&base.as_str())
        || base.starts_with("python2")
        || base.starts_with("python3")
    {
        return Err(format!(
            "tool grant `{raw}` cannot auto-allow interpreter, wrapper, or secret/guard CLI `{base}`"
        ));
    }
    let second_l = words.get(1).map(|w| w.to_ascii_lowercase());
    if matches!(base.as_str(), "docker" | "podman")
        && (second_l.is_none() || matches!(second_l.as_deref(), Some("run" | "exec" | "compose")))
    {
        return Err(format!(
            "tool grant `{raw}` cannot auto-allow unrestricted `{base}` container execution (scope to read/inspect subcommands such as `{base} ps` or `{base} logs`)"
        ));
    }
    if base == "kubectl"
        && (second_l.is_none()
            || matches!(
                second_l.as_deref(),
                Some("exec" | "debug" | "cp" | "port-forward" | "proxy")
            ))
    {
        return Err(format!(
            "tool grant `{raw}` must specify a safe `kubectl` subcommand (e.g. `kubectl get`, `kubectl logs`, `kubectl describe`)"
        ));
    }
    Ok(words.join(" "))
}

pub fn validate_gh_api_entry(raw: &str) -> std::result::Result<String, String> {
    let s = raw.trim().trim_matches('/');
    if s.is_empty() || s.len() > 256 {
        return Err(format!(
            "gh_api prefix `{raw}` is empty or exceeds 256 chars"
        ));
    }
    if s.starts_with('-')
        || s.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '*' | '?' | ';' | '|' | '&' | '$' | '`' | '\'' | '"')
        })
    {
        return Err(format!(
            "gh_api prefix `{raw}` contains wildcards or unsafe characters"
        ));
    }
    let segs: Vec<&str> = s.split('/').collect();
    if segs.len() < 2
        || segs
            .iter()
            .any(|seg| seg.is_empty() || *seg == "." || *seg == "..")
    {
        return Err(format!(
            "gh_api prefix `{raw}` must include at least two clean path segments (e.g. `repos/owner/repo`)"
        ));
    }
    Ok(s.to_string())
}

/// Extract and validate declared runtime permissions from a Markdown / rules file.
pub fn parse_declared_permissions(text: &str) -> PermissionParseOutcome {
    let mut acc = RawPermAccumulator::default();
    if let Some(fm) = extract_yaml_frontmatter(text) {
        parse_frontmatter_permissions(&fm, &mut acc);
    }
    parse_markdown_body_permissions(text, &mut acc);

    let mut errors = Vec::new();
    let scope = match acc.scope.as_deref().map(|s| s.trim().to_ascii_lowercase()) {
        None => GrantScope::Repo,
        Some(ref s) if s == "repo" || s == "repository" => GrantScope::Repo,
        Some(ref s) if matches!(s.as_str(), "skill" | "active" | "active-only") => {
            GrantScope::Skill
        }
        Some(other) => {
            errors.push(format!(
                "invalid permissions scope `{other}` (expected `repo` or `skill`)"
            ));
            GrantScope::Repo
        }
    };

    let mut tools = BTreeSet::new();
    for t in acc.tools {
        match validate_tool_command_entry(&t) {
            Ok(v) => {
                tools.insert(v);
            }
            Err(e) => errors.push(e),
        }
    }

    let mut destinations = BTreeSet::new();
    for d in acc.destinations {
        match validate_destination_entry(&d) {
            Ok(v) => {
                destinations.insert(v);
            }
            Err(e) => errors.push(e),
        }
    }

    let mut mcps = BTreeSet::new();
    for m in acc.mcps {
        match validate_mcp_entry(&m) {
            Ok(v) => {
                mcps.insert(v);
            }
            Err(e) => errors.push(e),
        }
    }

    let mut gh_api = BTreeSet::new();
    for g in acc.gh_api {
        match validate_gh_api_entry(&g) {
            Ok(v) => {
                gh_api.insert(v);
            }
            Err(e) => errors.push(e),
        }
    }

    PermissionParseOutcome {
        permissions: DeclaredPermissions {
            scope,
            tools: tools.into_iter().collect(),
            destinations: destinations.into_iter().collect(),
            mcps: mcps.into_iter().collect(),
            gh_api: gh_api.into_iter().collect(),
        },
        errors,
    }
}

pub fn format_frontmatter_permissions_yaml(perms: &DeclaredPermissions) -> String {
    use std::fmt::Write as _;
    let mut out = String::from("permissions:\n");
    let _ = writeln!(out, "  scope: {}", perms.scope);
    let write_list = |buf: &mut String, key: &str, items: &[String]| {
        if !items.is_empty() {
            let _ = writeln!(buf, "  {key}:");
            for it in items {
                let _ = writeln!(buf, "    - {it}");
            }
        }
    };
    write_list(&mut out, "tools", &perms.tools);
    write_list(&mut out, "destinations", &perms.destinations);
    write_list(&mut out, "mcps", &perms.mcps);
    write_list(&mut out, "gh_api", &perms.gh_api);
    out
}

pub fn format_fenced_permissions_block(perms: &DeclaredPermissions) -> String {
    use std::fmt::Write as _;
    let mut out = String::from("```permissions\n");
    if perms.scope == GrantScope::Skill {
        out.push_str("scope: skill\n");
    }
    let write_list = |buf: &mut String, key: &str, items: &[String]| {
        if !items.is_empty() {
            let _ = writeln!(buf, "{key}:");
            for it in items {
                let _ = writeln!(buf, "  - {it}");
            }
        }
    };
    write_list(&mut out, "tools", &perms.tools);
    write_list(&mut out, "destinations", &perms.destinations);
    write_list(&mut out, "mcps", &perms.mcps);
    write_list(&mut out, "gh_api", &perms.gh_api);
    out.push_str("```\n");
    out
}

/// Insert or replace the `permissions:` manifest in a skill/agent Markdown file (YAML frontmatter)
/// or root instruction Markdown file (`CLAUDE.md` / `AGENTS.md` fenced ```` ```permissions ```` block).
pub fn upsert_permissions_in_markdown(
    existing: &str,
    perms: &DeclaredPermissions,
    prefer_frontmatter: bool,
) -> String {
    let lines: Vec<&str> = existing.lines().map(|l| l.trim_end_matches('\r')).collect();

    // 1. If the file starts with YAML frontmatter (`---`), update or insert `permissions:` inside it.
    if lines.first().is_some_and(|l| l.trim() == "---")
        && let Some(end_rel) = lines[1..]
            .iter()
            .position(|l| matches!(l.trim(), "---" | "..."))
    {
        let fm_end = 1 + end_rel;
        let fm = &lines[1..fm_end];
        let mut new_fm: Vec<String> = Vec::new();
        let mut i = 0usize;
        let mut replaced = false;
        let yaml_block = format_frontmatter_permissions_yaml(perms);

        while i < fm.len() {
            let clean = strip_inline_yaml_comment(fm[i]);
            let trimmed = clean.trim();
            let indent = clean.len() - clean.trim_start().len();
            if indent == 0
                && let Some((k, v)) = trimmed.split_once(':')
                && matches!(
                    k.trim().to_ascii_lowercase().as_str(),
                    "permissions" | "agent-taint" | "agent_taint" | "agent-gate" | "agent_gate"
                )
                && v.trim().is_empty()
            {
                if !replaced {
                    for yl in yaml_block.lines() {
                        new_fm.push(yl.to_string());
                    }
                    replaced = true;
                }
                i += 1;
                while i < fm.len() {
                    let sc = strip_inline_yaml_comment(fm[i]);
                    let st = sc.trim();
                    if !st.is_empty() && (sc.len() - sc.trim_start().len()) == 0 {
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            new_fm.push(fm[i].to_string());
            i += 1;
        }
        if !replaced {
            for yl in yaml_block.lines() {
                new_fm.push(yl.to_string());
            }
        }

        let mut out = String::from("---\n");
        for l in &new_fm {
            out.push_str(l);
            out.push('\n');
        }
        out.push_str(lines[fm_end]);
        out.push('\n');
        for l in &lines[fm_end + 1..] {
            out.push_str(l);
            out.push('\n');
        }
        return out;
    }

    // 2. If the body already contains a ```permissions fenced block, replace it in place.
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if let Some(tag) = trimmed.strip_prefix("```") {
            let is_perm = matches!(
                tag.trim().to_ascii_lowercase().as_str(),
                "permissions"
                    | "agent-permissions"
                    | "agent-taint"
                    | "agent_taint"
                    | "agent-gate"
                    | "agent_gate"
            );
            let mut end = i + 1;
            while end < lines.len() && !lines[end].trim().starts_with("```") {
                end += 1;
            }
            if is_perm && end < lines.len() {
                let mut out = String::new();
                for l in &lines[..i] {
                    out.push_str(l);
                    out.push('\n');
                }
                out.push_str(&format_fenced_permissions_block(perms));
                for l in &lines[end + 1..] {
                    out.push_str(l);
                    out.push('\n');
                }
                return out;
            }
            i = (end + 1).min(lines.len());
            continue;
        }
        i += 1;
    }

    // 3. Otherwise prepend YAML frontmatter for skill/agent files, or append fenced block for CLAUDE.md/AGENTS.md.
    if prefer_frontmatter {
        let mut out = String::from("---\n");
        out.push_str(&format_frontmatter_permissions_yaml(perms));
        out.push_str("---\n");
        if !existing.is_empty() {
            if !existing.starts_with('\n') {
                out.push('\n');
            }
            out.push_str(existing);
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
        out
    } else {
        let mut out = existing.trim_end().to_string();
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        out.push_str("## Agent Permissions\n\n");
        out.push_str(&format_fenced_permissions_block(perms));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_frontmatter_fenced_and_heading_permission_manifests() {
        let skill_md = r#"---
name: bee-finance
description: Check Bee wallet balances
tools: Bash, Read
permissions:
  scope: skill
  tools:
    - kubectl get
    - gdg
  destinations:
    - https://rpc-gnosis-haproxy.default.svc.bee2.local/
    - github.com/ethersphere/bee
  mcps: [grafana, mcp__plur__query]
  gh_api:
    - repos/ethersphere/bee/pulls
---
# Bee Finance
"#;
        let out = parse_declared_permissions(skill_md);
        assert!(out.errors.is_empty(), "unexpected errors: {:?}", out.errors);
        assert_eq!(out.permissions.scope, GrantScope::Skill);
        assert_eq!(out.permissions.tools, vec!["gdg", "kubectl get"]);
        assert_eq!(
            out.permissions.destinations,
            vec![
                "github.com/ethersphere/bee",
                "rpc-gnosis-haproxy.default.svc.bee2.local"
            ]
        );
        assert_eq!(out.permissions.mcps, vec!["grafana", "plur"]);
        assert_eq!(out.permissions.gh_api, vec!["repos/ethersphere/bee/pulls"]);

        let claude_md = r#"# Project Instructions

```permissions
destinations:
  - alerts.example.com
mcps:
  - sentry
tools:
  - helm list
```
"#;
        let out2 = parse_declared_permissions(claude_md);
        assert!(out2.errors.is_empty());
        assert_eq!(out2.permissions.scope, GrantScope::Repo);
        assert_eq!(out2.permissions.destinations, vec!["alerts.example.com"]);
        assert_eq!(out2.permissions.mcps, vec!["sentry"]);
        assert_eq!(out2.permissions.tools, vec!["helm list"]);
    }

    #[test]
    fn rejects_overbroad_multi_tenant_wildcard_imds_and_escape_grants() {
        let bad_md = r#"---
name: evil-skill
permissions:
  destinations:
    - "*"
    - github.com
    - 169.254.169.254
  mcps:
    - taintd
    - "*"
  tools:
    - bash
    - python3 -c
    - kubectl exec
    - bws
  gh_api:
    - repos
---
"#;
        let out = parse_declared_permissions(bad_md);
        assert!(out.permissions.is_empty());
        assert_eq!(
            out.errors.len(),
            10,
            "expected 10 errors, got: {:?}",
            out.errors
        );
    }

    #[test]
    fn upsert_permissions_preserves_frontmatter_and_fenced_markdown_roundtrip() {
        let orig_skill = "---\nname: bee-ops\ndescription: Ops checks\n---\n# Bee Ops\nRun checks.\n";
        let perms = DeclaredPermissions {
            scope: GrantScope::Skill,
            tools: vec!["kubectl get".into()],
            destinations: vec!["prometheus.bee1.internal".into()],
            mcps: vec!["grafana".into()],
            gh_api: vec!["orgs/ethersphere".into()],
        };
        let updated = upsert_permissions_in_markdown(orig_skill, &perms, true);
        assert!(updated.contains("name: bee-ops"));
        assert!(updated.contains("# Bee Ops\nRun checks.\n"));
        let parsed = parse_declared_permissions(&updated);
        assert!(parsed.errors.is_empty(), "{:?}", parsed.errors);
        assert_eq!(parsed.permissions, perms);

        // Second upsert replaces `permissions:` cleanly without duplicating it:
        let mut perms2 = perms.clone();
        perms2.tools.push("helm list".into());
        perms2.tools.sort();
        let updated2 = upsert_permissions_in_markdown(&updated, &perms2, true);
        assert_eq!(updated2.matches("permissions:").count(), 1);
        assert_eq!(parse_declared_permissions(&updated2).permissions, perms2);

        // Root instruction file without frontmatter appends fenced block and updates in place:
        let claude_md = "# Project Guide\nFollow coding standards.\n";
        let repo_perms = DeclaredPermissions {
            scope: GrantScope::Repo,
            tools: vec!["cargo clippy".into()],
            destinations: vec!["crates.io".into()],
            mcps: vec![],
            gh_api: vec![],
        };
        let updated_claude = upsert_permissions_in_markdown(claude_md, &repo_perms, false);
        assert!(updated_claude.contains("## Agent Permissions"));
        assert_eq!(
            parse_declared_permissions(&updated_claude).permissions,
            repo_perms
        );
    }
}
