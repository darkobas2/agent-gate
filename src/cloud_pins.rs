//! Cryptographic verification of org-signed gate pins (`gate-pins:v1` from `agent-taint-cloud`)
//! and admin/CI push (`POST /api/v1/gate-pins`).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::scanner::{ScanReport, scan_repo};
use crate::store::FileChange;

/// Signed `GET /api/v1/gate-pins` envelope written by `agent-taint sync` to
/// `~/.config/agent-gate/org-pins.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgPinsEnvelope {
    pub version: i64,
    pub updated_at: String,
    pub pins: BTreeMap<String, String>,
    #[serde(alias = "public_key_b64")]
    pub server_pubkey_b64: String,
    pub signature_b64: String,
}

/// Subset of `~/.config/agent-taint/cloud.json` used by `agent-gate`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CloudConfig {
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub server_pubkey_b64: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub api_token: Option<String>,
    #[serde(default)]
    pub admin_token: Option<String>,
}

/// Subset of `~/.config/agent-taint/fleet-policy.json` governing local `agent-gate` autonomy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FleetGatePolicy {
    #[serde(default)]
    pub lock_local_policy: bool,
    #[serde(default)]
    pub managed_paths: Vec<String>,
    #[serde(default)]
    pub managed_remotes: Vec<String>,
}

/// Cloud-enrollment governance state for a target repository on this endpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CloudGateGovernance {
    /// True when this endpoint is enrolled in `agent-taint-cloud` and the target repository falls
    /// within the fleet policy's managed scope (all paths when `managed_paths`/`managed_remotes` are empty).
    pub managed_by_cloud: bool,
    /// True when local `agent-gate approve` / `approved.json` is disabled (`lock_local_policy: true`
    /// in `fleet-policy.json` or endpoint `kind == "agent"`), requiring `gate-pins:v1` org pins.
    pub lock_local_approvals: bool,
}

/// Single file pin entry sent in `POST /api/v1/gate-pins`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatePinPushEntry {
    pub scope: String,
    pub path: String,
    pub kind: String,
    pub name: String,
    pub hash_hex: String,
}

/// Request body for `POST /api/v1/gate-pins`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatePinPushRequest {
    pub pins: Vec<GatePinPushEntry>,
}

/// Result of checking a repository `ScanReport` against `org-pins.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrgPinOutcome {
    /// `org-pins.json` does not exist on disk.
    NotConfigured,
    /// Verified `gate-pins:v1` manifest has a non-empty pin set for `scope` equal to `report.files`.
    Approved { scope: String, version: i64 },
    /// Verified `gate-pins:v1` manifest has pins for `scope`, but `report.files` differs.
    Drifted {
        scope: String,
        version: i64,
        changes: Vec<FileChange>,
    },
    /// Verified `gate-pins:v1` manifest has no pins for any candidate scope of this repo.
    ScopeNotPinned {
        version: i64,
        candidates: Vec<String>,
    },
    /// `org-pins.json` exists, but failed pubkey pinning, Ed25519 signature verification, or parsing.
    InvalidManifest(String),
}

/// Ensure a resolved home directory is absolute and free of `.` / `..` traversal components.
pub fn validate_safe_home_path(path: &Path) -> Result<()> {
    let raw = path.as_os_str().as_encoded_bytes();
    let has_dot_seg = raw
        .split(|&b| b == b'/' || b == b'\\')
        .any(|seg| seg == b"." || seg == b"..");
    if !path.as_os_str().is_empty()
        && path.is_absolute()
        && !has_dot_seg
        && !path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Ok(());
    }
    bail!(
        "refusing unsafe home directory path `{}` (must be absolute without `.` or `..`)",
        path.display()
    );
}

/// Resolve the current user's real home directory from the OS password database (`getpwuid_r` on
/// `geteuid()`), ignoring untrusted `HOME` / `XDG_CONFIG_HOME` overrides that a malicious repo
/// config or environment might inject to spoof `cloud.json` or `org-pins.json`.
pub fn trusted_os_home_dir() -> Result<PathBuf> {
    #[cfg(unix)]
    {
        use std::ffi::{CStr, OsStr};
        use std::os::unix::ffi::OsStrExt;

        let uid = unsafe { libc::geteuid() };
        let mut buf_len = 4096usize;
        while buf_len <= 65_536 {
            let mut buf = vec![0 as libc::c_char; buf_len];
            let mut pwd = std::mem::MaybeUninit::<libc::passwd>::zeroed();
            let mut result: *mut libc::passwd = std::ptr::null_mut();
            let rc = unsafe {
                libc::getpwuid_r(
                    uid,
                    pwd.as_mut_ptr(),
                    buf.as_mut_ptr(),
                    buf.len(),
                    &mut result,
                )
            };
            if rc == 0 && !result.is_null() {
                let pw_dir = unsafe { (*result).pw_dir };
                if !pw_dir.is_null() {
                    let cstr = unsafe { CStr::from_ptr(pw_dir) };
                    let path = PathBuf::from(OsStr::from_bytes(cstr.to_bytes()));
                    validate_safe_home_path(&path)?;
                    return Ok(path);
                }
                break;
            } else if rc == libc::ERANGE {
                buf_len *= 2;
                continue;
            } else {
                break;
            }
        }
    }

    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .context("cannot determine OS home directory via getpwuid_r or HOME")?;
    validate_safe_home_path(&home)?;
    Ok(home)
}

pub fn default_org_pins_path() -> Result<PathBuf> {
    Ok(trusted_os_home_dir()?
        .join(".config")
        .join("agent-gate")
        .join("org-pins.json"))
}

pub fn default_cloud_config_path() -> Result<PathBuf> {
    Ok(trusted_os_home_dir()?
        .join(".config")
        .join("agent-taint")
        .join("cloud.json"))
}

pub fn load_cloud_config(path: &Path) -> Result<Option<CloudConfig>> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("reading cloud config {}", path.display()))?;
    let cfg: CloudConfig = serde_json::from_str(&raw)
        .with_context(|| format!("parsing cloud config {}", path.display()))?;
    Ok(Some(cfg))
}

fn expand_home_pattern(pattern: &str, home: Option<&Path>) -> PathBuf {
    let trimmed = pattern.trim();
    if trimmed == "~"
        && let Some(h) = home
    {
        return h.to_path_buf();
    }
    if let Some(rest) = trimmed.strip_prefix("~/")
        && let Some(h) = home
    {
        return h.join(rest);
    }
    PathBuf::from(trimmed)
}

fn path_matches_managed_pattern(pattern: &str, canon_repo: &Path, home: Option<&Path>) -> bool {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return false;
    }
    let stripped = trimmed
        .strip_suffix("/**")
        .or_else(|| trimmed.strip_suffix("/*"))
        .unwrap_or(trimmed);
    let base = expand_home_pattern(stripped, home);
    let canon_base = fs::canonicalize(&base).unwrap_or(base);
    canon_repo.starts_with(&canon_base)
}

fn remote_matches_managed_pattern(pattern: &str, slug: &str) -> bool {
    let pat = pattern
        .trim()
        .trim_end_matches('/')
        .to_ascii_lowercase();
    let s = slug.trim().trim_end_matches('/').to_ascii_lowercase();
    if pat.is_empty() || s.is_empty() {
        return false;
    }
    if let Some(prefix) = pat.strip_suffix("/*") {
        s == prefix || s.starts_with(&format!("{prefix}/"))
    } else if let Some(prefix) = pat.strip_suffix('*') {
        s.starts_with(prefix)
    } else {
        let norm_pat = normalize_git_remote_url(&pat).unwrap_or(pat);
        s == norm_pat
    }
}

/// Evaluate whether `repo_root` is governed by `agent-taint-cloud` enrollment (`cloud.json` +
/// optional sibling `fleet-policy.json`).
pub fn evaluate_cloud_enrollment_for_repo(
    repo_root: &Path,
    cloud_config_path: &Path,
) -> Result<CloudGateGovernance> {
    let Some(cfg) = load_cloud_config(cloud_config_path)? else {
        return Ok(CloudGateGovernance::default());
    };
    if cfg.server.trim().is_empty() && cfg.server_pubkey_b64.trim().is_empty() {
        return Ok(CloudGateGovernance::default());
    }

    let is_agent = cfg.kind.trim().eq_ignore_ascii_case("agent");
    let fleet_path = cloud_config_path
        .parent()
        .map(|p| p.join("fleet-policy.json"));
    let fleet: FleetGatePolicy = match fleet_path {
        Some(ref fp) if fp.exists() => {
            let raw = fs::read_to_string(fp)
                .with_context(|| format!("reading fleet policy {}", fp.display()))?;
            serde_json::from_str(&raw)
                .with_context(|| format!("parsing fleet policy {}", fp.display()))?
        }
        _ => FleetGatePolicy::default(),
    };

    if is_agent {
        return Ok(CloudGateGovernance {
            managed_by_cloud: true,
            lock_local_approvals: true,
        });
    }

    let scoped = !fleet.managed_paths.is_empty() || !fleet.managed_remotes.is_empty();
    let in_scope = if !scoped {
        true
    } else {
        let canon_repo = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
        let home = trusted_os_home_dir().ok();
        let path_hit = fleet
            .managed_paths
            .iter()
            .any(|pat| path_matches_managed_pattern(pat, &canon_repo, home.as_deref()));
        let (_, slugs) = extract_git_remote_slugs(&canon_repo);
        let remote_hit = !path_hit
            && !fleet.managed_remotes.is_empty()
            && slugs.iter().any(|slug| {
                fleet
                    .managed_remotes
                    .iter()
                    .any(|pat| remote_matches_managed_pattern(pat, slug))
            });
        path_hit || remote_hit
    };

    if !in_scope {
        return Ok(CloudGateGovernance::default());
    }

    Ok(CloudGateGovernance {
        managed_by_cloud: true,
        lock_local_approvals: fleet.lock_local_policy,
    })
}

/// Canonical `gate-pins:v1` signed message (matches `agent-taint-cloud::signing::gate_pins_message`
/// and `agent-taint::sync`):
/// `gate-pins:v1:[<version>,"<updated_at>","<canonical pins json>"]`
/// where `pins` is a `BTreeMap<String, String>` so keys are deterministically sorted.
pub fn canonical_gate_pins_message(
    version: i64,
    updated_at: &str,
    pins: &BTreeMap<String, String>,
) -> Result<String> {
    let payload_json = serde_json::to_string(pins)?;
    Ok(format!(
        "gate-pins:v1:{}",
        serde_json::json!([version, updated_at, payload_json])
    ))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Resolve the pinned org Ed25519 public key from `--org-pubkey` / `AGENT_GATE_ORG_PUBKEY`
/// or `~/.config/agent-taint/cloud.json` (`server_pubkey_b64`). Never trusts `org-pins.json`'s
/// own `server_pubkey_b64` field unpinned.
pub fn resolve_pinned_org_pubkey(
    explicit_pubkey: Option<&str>,
    cloud_config_path: &Path,
) -> Result<String> {
    if let Some(pk) = explicit_pubkey {
        let trimmed = pk.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    if let Some(cfg) = load_cloud_config(cloud_config_path)? {
        let trimmed = cfg.server_pubkey_b64.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    bail!(
        "no pinned org public key configured (set --org-pubkey / AGENT_GATE_ORG_PUBKEY or enroll via `agent-taint enroll` to populate {})",
        cloud_config_path.display()
    )
}

/// Verify an `OrgPinsEnvelope` against `pinned_pubkey_b64` using `VerifyingKey::verify_strict`,
/// and group its pins into `scope -> (rel_path -> lowercase_64_hex_blake3)`.
pub fn verify_org_pins_envelope(
    env: &OrgPinsEnvelope,
    pinned_pubkey_b64: &str,
) -> Result<BTreeMap<String, BTreeMap<String, String>>> {
    if env.version < 1 {
        bail!("invalid org-pins version {} (expected >= 1)", env.version);
    }
    let pinned = pinned_pubkey_b64.trim();
    let env_pk = env.server_pubkey_b64.trim();
    if pinned.is_empty() || !constant_time_eq(pinned.as_bytes(), env_pk.as_bytes()) {
        bail!(
            "org-pins server_pubkey_b64 `{env_pk}` does not match pinned org public key `{pinned}`"
        );
    }

    let pk_bytes: [u8; 32] = B64
        .decode(pinned)
        .context("decoding pinned base64 Ed25519 public key")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("Ed25519 public key must be 32 bytes"))?;
    let sig_bytes: [u8; 64] = B64
        .decode(env.signature_b64.trim())
        .context("decoding base64 Ed25519 signature in org-pins.json")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("Ed25519 signature must be 64 bytes"))?;

    let vk = VerifyingKey::from_bytes(&pk_bytes).context("invalid Ed25519 public key")?;
    let sig = Signature::from_bytes(&sig_bytes);
    let msg = canonical_gate_pins_message(env.version, &env.updated_at, &env.pins)?;
    vk.verify_strict(msg.as_bytes(), &sig)
        .context("Ed25519 signature verification failed for gate-pins:v1 manifest")?;

    let mut by_scope: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for (pin_key, hash) in &env.pins {
        let Some((scope, rel_path)) = pin_key.split_once("::") else {
            bail!("invalid pin key `{pin_key}` in org-pins.json (expected `<scope>::<rel_path>`)");
        };
        if scope.is_empty()
            || rel_path.is_empty()
            || rel_path.starts_with('/')
            || rel_path.contains('\\')
            || rel_path
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            bail!("invalid scope or relative path in pin key `{pin_key}`");
        }
        let h = hash.trim();
        if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("invalid 64-hex BLAKE3 digest for pin `{pin_key}`");
        }
        by_scope
            .entry(scope.to_string())
            .or_default()
            .insert(rel_path.to_string(), h.to_ascii_lowercase());
    }
    Ok(by_scope)
}

fn strip_dot_git(path: &str) -> &str {
    if path.len() > 4 && path[path.len() - 4..].eq_ignore_ascii_case(".git") {
        &path[..path.len() - 4]
    } else {
        path
    }
}

/// Normalize a Git remote URL (SSH SCP-style or `https://` / `ssh://` / `git://` / `http://`)
/// into `"host/owner/repo"` (lowercased, without `.git` or trailing slashes).
///
/// Examples:
/// - `git@github.com:AcmeOrg/infra.git` -> `Some("github.com/acmeorg/infra")`
/// - `https://github.com/AcmeOrg/infra.git` -> `Some("github.com/acmeorg/infra")`
/// - `https://github.com/Org/Repo` -> `Some("github.com/org/repo")`
pub fn normalize_git_remote_url(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }

    let (host, raw_path) = if let Some((scheme, rest)) = s.split_once("://") {
        if !matches!(
            scheme.to_ascii_lowercase().as_str(),
            "https" | "http" | "ssh" | "git"
        ) {
            return None;
        }
        let (authority, path_part) = rest.split_once('/')?;
        let host_port = authority
            .rsplit_once('@')
            .map(|(_, hp)| hp)
            .unwrap_or(authority);
        let host = if let Some(bracketed) = host_port.strip_prefix('[') {
            let (ipv6, _) = bracketed.split_once(']')?;
            ipv6
        } else {
            host_port.split(':').next()?
        };
        (host, path_part)
    } else {
        let colon_idx = s.find(':')?;
        let left = &s[..colon_idx];
        if left.contains('/') || left.contains('\\') {
            return None;
        }
        let host = left.rsplit_once('@').map(|(_, h)| h).unwrap_or(left);
        // Reject Windows drive letters like `C:foo` and bare local aliases without a domain dot.
        if host.len() <= 1 || !host.contains('.') {
            return None;
        }
        (host, &s[colon_idx + 1..])
    };

    let host = host.trim_end_matches('.');
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return None;
    }

    let without_query = raw_path.split(['?', '#']).next().unwrap_or(raw_path);
    let trimmed = without_query.trim_matches('/');
    let ungit = strip_dot_git(trimmed).trim_matches('/');
    let segs: Vec<&str> = ungit.split('/').collect();
    if segs.len() < 2
        || segs
            .iter()
            .any(|seg| seg.is_empty() || *seg == "." || *seg == "..")
    {
        return None;
    }

    Some(format!(
        "{}/{}",
        host.to_ascii_lowercase(),
        ungit.to_ascii_lowercase()
    ))
}

fn resolve_git_config_path(repo_root: &Path) -> Option<PathBuf> {
    let dot_git = repo_root.join(".git");
    if dot_git.is_dir() {
        let cfg = dot_git.join("config");
        if cfg.is_file() {
            return Some(cfg);
        }
        return None;
    }
    if dot_git.is_file() {
        let raw = fs::read_to_string(&dot_git).ok()?;
        for line in raw.lines() {
            if let Some(rest) = line.trim().strip_prefix("gitdir:") {
                let rel_or_abs = Path::new(rest.trim());
                let gitdir = if rel_or_abs.is_absolute() {
                    rel_or_abs.to_path_buf()
                } else {
                    repo_root.join(rel_or_abs)
                };
                let direct_cfg = gitdir.join("config");
                if direct_cfg.is_file() {
                    return Some(direct_cfg);
                }
                let commondir_file = gitdir.join("commondir");
                if let Ok(common_raw) = fs::read_to_string(&commondir_file) {
                    let common_rel = Path::new(common_raw.trim());
                    let commondir = if common_rel.is_absolute() {
                        common_rel.to_path_buf()
                    } else {
                        gitdir.join(common_rel)
                    };
                    let common_cfg = commondir.join("config");
                    if common_cfg.is_file() {
                        return Some(common_cfg);
                    }
                }
            }
        }
    }
    None
}

/// Parse `<repo_root>/.git/config` and return `(origin_slug, all_unique_slugs_origin_first)`.
fn extract_git_remote_slugs(repo_root: &Path) -> (Option<String>, Vec<String>) {
    let Some(cfg_path) = resolve_git_config_path(repo_root) else {
        return (None, Vec::new());
    };
    let Ok(raw) = fs::read_to_string(&cfg_path) else {
        return (None, Vec::new());
    };

    let mut current_remote: Option<String> = None;
    let mut origin_slug: Option<String> = None;
    let mut other_slugs: Vec<String> = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(section) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let section = section.trim();
            if let Some(rest) = section.strip_prefix("remote")
                && rest.starts_with(char::is_whitespace)
            {
                let name = rest.trim().trim_matches('"');
                if !name.is_empty() {
                    current_remote = Some(name.to_string());
                    continue;
                }
            }
            current_remote = None;
            continue;
        }

        if let Some(remote_name) = &current_remote
            && let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("url")
        {
            let url_val = v.trim().trim_matches('"');
            if let Some(slug) = normalize_git_remote_url(url_val) {
                if remote_name == "origin" && origin_slug.is_none() {
                    origin_slug = Some(slug);
                } else if !other_slugs.contains(&slug) {
                    other_slugs.push(slug);
                }
            }
        }
    }

    let mut all = Vec::new();
    if let Some(orig) = &origin_slug {
        all.push(orig.clone());
    }
    for slug in other_slugs {
        if !all.contains(&slug) {
            all.push(slug);
        }
    }
    (origin_slug, all)
}

/// Return normalized git remote slugs from `<repo_root>/.git/config` (`origin` first)
/// followed by the canonicalized repository path string.
pub fn repo_scope_candidates(repo_root: &Path) -> Vec<String> {
    let (_, mut out) = extract_git_remote_slugs(repo_root);
    let canon = fs::canonicalize(repo_root)
        .unwrap_or_else(|_| repo_root.to_path_buf())
        .to_string_lossy()
        .to_string();
    if !canon.is_empty() && !out.contains(&canon) {
        out.push(canon);
    }
    out
}

/// Resolve the repository root for org-pin checking when `canon_cwd` may be a clean subdirectory
/// inside a Git repository. Refuses to inherit an ancestor Git root if any intermediate
/// subdirectory contains its own agent config files (mirroring `resolve_approved_root`).
pub fn resolve_org_check_root(canon_cwd: &Path) -> Result<Option<PathBuf>> {
    if canon_cwd.join(".git").symlink_metadata().is_ok() {
        return Ok(Some(canon_cwd.to_path_buf()));
    }

    let mut traversed: Vec<&Path> = vec![canon_cwd];
    let mut git_ancestor: Option<&Path> = None;
    for ancestor in canon_cwd.ancestors().skip(1) {
        if ancestor.join(".git").symlink_metadata().is_ok() {
            git_ancestor = Some(ancestor);
            break;
        }
        traversed.push(ancestor);
    }

    let Some(root) = git_ancestor else {
        return Ok(Some(canon_cwd.to_path_buf()));
    };

    for dir in traversed {
        let sub_report = scan_repo(dir)?;
        if !sub_report.files.is_empty() || !sub_report.findings.is_empty() {
            // Subdirectory has its own agent configs; only allow if `dir` itself is pinned by path.
            return Ok(None);
        }
    }

    Ok(Some(root.to_path_buf()))
}

fn diff_against_org_files(
    report: &ScanReport,
    org_files: &BTreeMap<String, String>,
) -> Vec<FileChange> {
    let mut changes = Vec::new();
    for (path, hash) in &report.files {
        match org_files.get(path) {
            None => changes.push(FileChange::Added(path.clone())),
            Some(expected) if !expected.eq_ignore_ascii_case(hash) => {
                changes.push(FileChange::Modified(path.clone()))
            }
            Some(_) => {}
        }
    }
    for path in org_files.keys() {
        if !report.files.contains_key(path) {
            changes.push(FileChange::Removed(path.clone()));
        }
    }
    changes
}

/// Verify `org_pins_path` under the pinned org Ed25519 public key and check whether `report`
/// matches a non-empty pin set for one of `repo_scope_candidates(repo_root)` with 100% `BTreeMap` equality.
pub fn verify_repo_against_org_pins(
    repo_root: &Path,
    report: &ScanReport,
    org_pins_path: &Path,
    cloud_config_path: &Path,
    explicit_org_pubkey: Option<&str>,
) -> OrgPinOutcome {
    if !org_pins_path.exists() {
        return OrgPinOutcome::NotConfigured;
    }

    if report
        .findings
        .iter()
        .any(|f| matches!(f.rule.as_str(), "symlink-escape" | "dangling-symlink"))
    {
        return OrgPinOutcome::InvalidManifest(
            "repository contains escaping or dangling symlink(s)".to_string(),
        );
    }

    let raw = match fs::read_to_string(org_pins_path) {
        Ok(s) => s,
        Err(e) => {
            return OrgPinOutcome::InvalidManifest(format!(
                "reading {}: {e}",
                org_pins_path.display()
            ));
        }
    };
    let env: OrgPinsEnvelope = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            return OrgPinOutcome::InvalidManifest(format!(
                "parsing {}: {e}",
                org_pins_path.display()
            ));
        }
    };
    let pinned_pk = match resolve_pinned_org_pubkey(explicit_org_pubkey, cloud_config_path) {
        Ok(pk) => pk,
        Err(e) => return OrgPinOutcome::InvalidManifest(format!("{e:#}")),
    };
    let grouped = match verify_org_pins_envelope(&env, &pinned_pk) {
        Ok(g) => g,
        Err(e) => return OrgPinOutcome::InvalidManifest(format!("{e:#}")),
    };

    let candidates = repo_scope_candidates(repo_root);
    let mut first_drift: Option<(String, Vec<FileChange>)> = None;

    for cand in &candidates {
        let matched = grouped.get_key_value(cand).or_else(|| {
            if cand.starts_with('/') {
                None
            } else {
                grouped
                    .iter()
                    .find(|(k, _)| !k.starts_with('/') && k.eq_ignore_ascii_case(cand))
            }
        });

        if let Some((scope_key, org_files)) = matched
            && !org_files.is_empty()
        {
            if *org_files == report.files {
                return OrgPinOutcome::Approved {
                    scope: scope_key.clone(),
                    version: env.version,
                };
            }
            if first_drift.is_none() {
                first_drift = Some((scope_key.clone(), diff_against_org_files(report, org_files)));
            }
        }
    }

    if let Some((scope, changes)) = first_drift {
        OrgPinOutcome::Drifted {
            scope,
            version: env.version,
            changes,
        }
    } else {
        OrgPinOutcome::ScopeNotPinned {
            version: env.version,
            candidates,
        }
    }
}

/// Resolve the `scope` identifier when pushing pins for `repo_root`:
/// 1. Explicit `--scope` override
/// 2. Normalized `origin` Git remote slug (`"github.com/owner/repo"`)
/// 3. First normalized Git remote slug if `origin` is absent
/// 4. Canonical repository directory path (falling back to directory basename if needed)
pub fn resolve_push_scope(repo_root: &Path, explicit_scope: Option<&str>) -> Result<String> {
    if let Some(raw) = explicit_scope {
        let s = raw.trim();
        if !s.is_empty() {
            if s.contains("::") {
                bail!("invalid --scope `{s}` (cannot contain `::`)");
            }
            return Ok(s.to_string());
        }
    }

    let (origin, mut slugs) = extract_git_remote_slugs(repo_root);
    if let Some(orig) = origin {
        return Ok(orig);
    }
    if !slugs.is_empty() {
        return Ok(slugs.swap_remove(0));
    }

    let canon = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let s = canon.to_string_lossy().to_string();
    if s.is_empty() || s.contains("::") {
        let base = canon
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty() && !n.contains("::"))
            .context("cannot derive valid scope from repository path; pass --scope explicitly")?;
        return Ok(base.to_string());
    }
    Ok(s)
}

/// Classify a repository agent config path into `(kind, name)` for `POST /api/v1/gate-pins`.
pub fn classify_gate_file(rel: &str) -> (&'static str, String) {
    let p = Path::new(rel);
    let file_name = p.file_name().and_then(|s| s.to_str()).unwrap_or(rel);
    let file_stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or(file_name);

    if rel == "SKILL.md"
        || rel.ends_with("/SKILL.md")
        || rel.starts_with(".claude/skills/")
        || rel.starts_with(".gemini/skills/")
        || rel.starts_with(".agents/")
        || rel.starts_with(".agent/")
        || rel.starts_with("_agents/")
        || rel.starts_with("_agent/")
    {
        let skill_name = if file_name == "SKILL.md" {
            p.parent()
                .and_then(|d| d.file_name())
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("SKILL")
        } else {
            file_stem
        };
        return ("skill", skill_name.to_string());
    }
    if rel.starts_with(".claude/agents/") {
        return ("agent", file_stem.to_string());
    }
    if rel.starts_with(".claude/commands/")
        || rel.starts_with(".gemini/commands/")
        || rel.starts_with(".cursor/commands/")
        || rel.starts_with(".github/prompts/")
    {
        return ("command", file_stem.to_string());
    }
    if rel.ends_with("hooks.json")
        || rel.starts_with(".claude/hooks/")
        || rel.starts_with(".opencode/plugins/")
        || rel == "plugins.json"
    {
        return ("hook", file_name.to_string());
    }
    if rel.ends_with("mcp.json")
        || rel.ends_with("mcp_config.json")
        || rel == "opencode.json"
        || rel == "opencode.jsonc"
    {
        return ("mcp", file_name.to_string());
    }
    if rel.ends_with("settings.json")
        || rel.ends_with("settings.local.json")
        || rel.ends_with("tasks.json")
        || rel == ".envrc"
    {
        return ("settings", file_name.to_string());
    }
    ("instructions", file_name.to_string())
}

pub fn build_push_request(report: &ScanReport, scope: &str) -> Result<GatePinPushRequest> {
    let scope = scope.trim();
    if scope.is_empty() || scope.contains("::") {
        bail!("invalid scope `{scope}`");
    }
    if report.files.is_empty() {
        bail!(
            "no agent config files found in {} to push",
            report.repo_root
        );
    }
    let mut pins = Vec::with_capacity(report.files.len());
    for (path, hash) in &report.files {
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("refusing to push non-regular/escaping entry `{path}` (digest `{hash}`)");
        }
        let (kind, name) = classify_gate_file(path);
        pins.push(GatePinPushEntry {
            scope: scope.to_string(),
            path: path.clone(),
            kind: kind.to_string(),
            name,
            hash_hex: hash.to_ascii_lowercase(),
        });
    }
    Ok(GatePinPushRequest { pins })
}

fn is_loopback_http_url(url: &str) -> bool {
    for prefix in ["http://127.0.0.1", "http://localhost", "http://[::1]"] {
        if let Some(rest) = url.strip_prefix(prefix)
            && (rest.is_empty() || rest.starts_with(':') || rest.starts_with('/'))
        {
            return true;
        }
    }
    false
}

/// Validate the control-plane base URL and return `(normalized_base_url, curl_proto_arg)`.
pub fn validate_push_server_url(raw: &str) -> Result<(String, &'static str)> {
    let base = raw.trim().trim_end_matches('/');
    if base.is_empty() || base.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("invalid control-plane server URL `{raw}`");
    }
    if let Some(rest) = base.strip_prefix("https://") {
        if rest.is_empty() || rest.starts_with('/') {
            bail!("invalid control-plane server URL `{raw}`");
        }
        return Ok((base.to_string(), "=https"));
    }
    if is_loopback_http_url(base) {
        return Ok((base.to_string(), "=http"));
    }
    bail!(
        "refusing non-HTTPS control-plane URL `{base}` (only https://, or http://127.0.0.1 / http://localhost for local dev, is allowed)"
    )
}

pub struct PushResult {
    pub server: String,
    pub scope: String,
    pub count: usize,
}

/// Push scanned repository pins to `<server>/api/v1/gate-pins`.
pub fn push_gate_pins(
    repo_path: &Path,
    report: &ScanReport,
    explicit_server: Option<&str>,
    explicit_token: Option<&str>,
    explicit_scope: Option<&str>,
    cloud_config_path: &Path,
) -> Result<PushResult> {
    let canon_root = fs::canonicalize(repo_path)
        .with_context(|| format!("cannot resolve repo path {}", repo_path.display()))?;
    let scope = resolve_push_scope(&canon_root, explicit_scope)?;
    let req = build_push_request(report, &scope)?;

    let cloud_cfg = load_cloud_config(cloud_config_path)?.unwrap_or_default();

    let server_raw = explicit_server
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("AGENT_GATE_SERVER")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            let s = cloud_cfg.server.trim();
            (!s.is_empty()).then(|| s.to_string())
        })
        .with_context(|| {
            format!(
                "no control-plane server URL specified (pass --server <url>, set AGENT_TAINT_SERVER, or enroll via `agent-taint enroll` to populate {})",
                cloud_config_path.display()
            )
        })?;

    let (base_url, proto_flag) = validate_push_server_url(&server_raw)?;
    let endpoint = format!("{base_url}/api/v1/gate-pins");

    let token = explicit_token
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("AGENT_TAINT_ADMIN_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            std::env::var("AGENT_TAINT_API_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            cloud_cfg
                .admin_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .or_else(|| {
            cloud_cfg
                .api_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });

    let mut hdr_temp: Option<tempfile::NamedTempFile> = None;
    if let Some(tok) = token {
        if tok.contains(['\r', '\n']) {
            bail!("bearer token must not contain newline characters");
        }
        let mut tmp = tempfile::Builder::new()
            .prefix(".agent-gate-hdr-")
            .permissions(fs::Permissions::from_mode(0o600))
            .tempfile()
            .context("creating temporary 0600 header file for curl")?;
        writeln!(tmp, "Authorization: Bearer {tok}")?;
        tmp.flush()?;
        hdr_temp = Some(tmp);
    }

    let body_bytes = serde_json::to_vec(&req)?;
    let mut cmd = Command::new("curl");
    cmd.args([
        "-fsS",
        "--max-time",
        "15",
        "--proto",
        proto_flag,
        "--max-redirs",
        "0",
        "-X",
        "POST",
        "-H",
        "Content-Type: application/json",
        "--data-binary",
        "@-",
    ]);
    if let Some(hdr) = &hdr_temp {
        cmd.arg("-H").arg(format!("@{}", hdr.path().display()));
    }
    cmd.arg("--").arg(&endpoint);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .context("failed to execute `curl` to push gate pins")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(&body_bytes)
            .context("writing gate-pins JSON payload to curl stdin")?;
    }
    let out = child
        .wait_with_output()
        .context("waiting for `curl` gate-pins push")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        bail!(
            "POST {endpoint} failed ({}): {} {}",
            out.status,
            stderr.trim(),
            stdout.trim()
        );
    }

    Ok(PushResult {
        server: base_url,
        scope,
        count: req.pins.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn make_signed_envelope(
        signing_key: &SigningKey,
        version: i64,
        updated_at: &str,
        pins: BTreeMap<String, String>,
    ) -> OrgPinsEnvelope {
        let server_pubkey_b64 = B64.encode(signing_key.verifying_key().to_bytes());
        let msg = canonical_gate_pins_message(version, updated_at, &pins).unwrap();
        let sig = signing_key.sign(msg.as_bytes());
        OrgPinsEnvelope {
            version,
            updated_at: updated_at.to_string(),
            pins,
            server_pubkey_b64,
            signature_b64: B64.encode(sig.to_bytes()),
        }
    }

    #[test]
    fn git_remote_url_normalization_handles_ssh_and_https() {
        assert_eq!(
            normalize_git_remote_url("git@github.com:Org/Repo.git").as_deref(),
            Some("github.com/org/repo")
        );
        assert_eq!(
            normalize_git_remote_url("https://github.com/Org/Repo").as_deref(),
            Some("github.com/org/repo")
        );
        assert_eq!(
            normalize_git_remote_url("git@github.com:AcmeOrg/infra.git").as_deref(),
            Some("github.com/acmeorg/infra")
        );
        assert_eq!(
            normalize_git_remote_url("https://github.com/AcmeOrg/infra.git/").as_deref(),
            Some("github.com/acmeorg/infra")
        );
        assert_eq!(
            normalize_git_remote_url("ssh://git@GitLab.com:2222/Group/SubGroup/Proj.git")
                .as_deref(),
            Some("gitlab.com/group/subgroup/proj")
        );
        assert_eq!(normalize_git_remote_url("/local/filesystem/path"), None);
        assert_eq!(
            normalize_git_remote_url("https://github.com/only-owner"),
            None
        );
    }

    #[test]
    fn repo_scope_candidates_extracts_git_remotes_and_canonical_path() {
        let repo = tempfile::tempdir().unwrap();
        let canon = fs::canonicalize(repo.path()).unwrap();
        fs::create_dir_all(canon.join(".git")).unwrap();
        fs::write(
            canon.join(".git/config"),
            r#"
[core]
    repositoryformatversion = 0
[remote "upstream"]
    url = https://github.com/UpstreamOrg/Swarm
[remote "origin"]
    url = git@github.com:AcmeOrg/infra.git
"#,
        )
        .unwrap();

        let candidates = repo_scope_candidates(&canon);
        assert_eq!(
            candidates,
            vec![
                "github.com/acmeorg/infra".to_string(),
                "github.com/upstreamorg/swarm".to_string(),
                canon.to_string_lossy().to_string(),
            ]
        );
        assert_eq!(
            resolve_push_scope(&canon, None).unwrap(),
            "github.com/acmeorg/infra"
        );
        assert_eq!(
            resolve_push_scope(&canon, Some("custom.org/team/repo")).unwrap(),
            "custom.org/team/repo"
        );
    }

    #[test]
    fn safe_home_validation_rejects_relative_and_traversal_paths() {
        assert!(validate_safe_home_path(Path::new("/home/alice")).is_ok());
        assert!(validate_safe_home_path(Path::new("relative/home")).is_err());
        assert!(validate_safe_home_path(Path::new("./alice")).is_err());
        assert!(validate_safe_home_path(Path::new("/home/alice/../evil")).is_err());
        assert!(validate_safe_home_path(Path::new("/home/./alice")).is_err());
    }

    #[test]
    fn build_push_request_populates_scope_path_kind_name_and_hash_hex() {
        let repo = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(repo.path()).unwrap();
        fs::create_dir_all(root.join(".claude/skills/deploy")).unwrap();
        fs::write(root.join("CLAUDE.md"), "# Team rules\n").unwrap();
        fs::write(root.join(".mcp.json"), r#"{"mcpServers":{}}"#).unwrap();
        fs::write(root.join(".claude/skills/deploy/SKILL.md"), "# Deploy\n").unwrap();

        let report = scan_repo(&root).unwrap();
        let req = build_push_request(&report, "github.com/org/repo").unwrap();
        assert_eq!(req.pins.len(), 3);
        assert!(req.pins.iter().any(|p| {
            p.scope == "github.com/org/repo"
                && p.path == "CLAUDE.md"
                && p.kind == "instructions"
                && p.name == "CLAUDE.md"
                && p.hash_hex.len() == 64
        }));
        assert!(req.pins.iter().any(|p| {
            p.scope == "github.com/org/repo"
                && p.path == ".mcp.json"
                && p.kind == "mcp"
                && p.name == ".mcp.json"
                && p.hash_hex.len() == 64
        }));
        assert!(req.pins.iter().any(|p| {
            p.scope == "github.com/org/repo"
                && p.path == ".claude/skills/deploy/SKILL.md"
                && p.kind == "skill"
                && p.name == "deploy"
                && p.hash_hex.len() == 64
        }));
    }

    #[test]
    fn push_url_validation_enforces_https_except_loopback() {
        assert_eq!(
            validate_push_server_url("https://taint.example.com/").unwrap(),
            ("https://taint.example.com".to_string(), "=https")
        );
        assert_eq!(
            validate_push_server_url("http://127.0.0.1:8787/").unwrap(),
            ("http://127.0.0.1:8787".to_string(), "=http")
        );
        assert_eq!(
            validate_push_server_url("http://localhost:3000").unwrap(),
            ("http://localhost:3000".to_string(), "=http")
        );
        assert!(validate_push_server_url("http://evil.example.com").is_err());
        assert!(validate_push_server_url("http://localhost.evil.com").is_err());
        assert!(validate_push_server_url("http://127.0.0.1.evil.com").is_err());
    }

    #[test]
    fn verify_org_pins_rejects_tampered_sig_and_mismatched_pubkey() {
        let org_key = SigningKey::from_bytes(&[7u8; 32]);
        let rogue_key = SigningKey::from_bytes(&[9u8; 32]);
        let org_pub_b64 = B64.encode(org_key.verifying_key().to_bytes());

        let repo = tempfile::tempdir().unwrap();
        let canon = fs::canonicalize(repo.path()).unwrap();
        fs::create_dir_all(canon.join(".git")).unwrap();
        fs::write(
            canon.join(".git/config"),
            "[remote \"origin\"]\n\turl = git@github.com:Org/Repo.git\n",
        )
        .unwrap();
        fs::write(canon.join("CLAUDE.md"), "# Approved rules\n").unwrap();
        let report = scan_repo(&canon).unwrap();

        let mut pins = BTreeMap::new();
        for (rel, hash) in &report.files {
            pins.insert(format!("github.com/org/repo::{rel}"), hash.clone());
        }

        let cfg_dir = tempfile::tempdir().unwrap();
        let cloud_json = cfg_dir.path().join("cloud.json");
        let org_pins_json = cfg_dir.path().join("org-pins.json");

        fs::write(
            &cloud_json,
            serde_json::to_vec(&CloudConfig {
                server: "https://taint.example.com".into(),
                server_pubkey_b64: org_pub_b64.clone(),
                kind: String::new(),
                api_token: None,
                admin_token: None,
            })
            .unwrap(),
        )
        .unwrap();

        // 1. Valid signature under pinned key passes.
        let valid_env = make_signed_envelope(&org_key, 3, "2026-12-09T00:00:00Z", pins.clone());
        fs::write(&org_pins_json, serde_json::to_vec(&valid_env).unwrap()).unwrap();
        assert_eq!(
            verify_repo_against_org_pins(&canon, &report, &org_pins_json, &cloud_json, None),
            OrgPinOutcome::Approved {
                scope: "github.com/org/repo".into(),
                version: 3,
            }
        );

        // 2. Signed by rogue key (server_pubkey_b64 != cloud.json) fails.
        let rogue_env = make_signed_envelope(&rogue_key, 3, "2026-12-09T00:00:00Z", pins.clone());
        fs::write(&org_pins_json, serde_json::to_vec(&rogue_env).unwrap()).unwrap();
        match verify_repo_against_org_pins(&canon, &report, &org_pins_json, &cloud_json, None) {
            OrgPinOutcome::InvalidManifest(msg) => {
                assert!(
                    msg.contains("does not match pinned org public key"),
                    "{msg}"
                );
            }
            other => panic!("expected InvalidManifest, got {other:?}"),
        }

        // 3. Tampered pin hash with original signature fails verify_strict.
        let mut tampered_env = valid_env;
        tampered_env
            .pins
            .insert("github.com/org/repo::CLAUDE.md".into(), "ff".repeat(32));
        fs::write(&org_pins_json, serde_json::to_vec(&tampered_env).unwrap()).unwrap();
        match verify_repo_against_org_pins(&canon, &report, &org_pins_json, &cloud_json, None) {
            OrgPinOutcome::InvalidManifest(msg) => {
                assert!(
                    msg.contains("signature verification failed"),
                    "unexpected message: {msg}"
                );
            }
            other => panic!("expected InvalidManifest, got {other:?}"),
        }
    }

    #[test]
    fn evaluate_cloud_enrollment_respects_managed_scopes_and_lock_local_policy() {
        let cfg_dir = tempfile::tempdir().unwrap();
        let cloud_json = cfg_dir.path().join("cloud.json");
        let fleet_json = cfg_dir.path().join("fleet-policy.json");

        let work_repo = tempfile::tempdir().unwrap();
        let work_root = fs::canonicalize(work_repo.path()).unwrap();
        fs::create_dir_all(work_root.join(".git")).unwrap();
        fs::write(
            work_root.join(".git/config"),
            "[remote \"origin\"]\n\turl = git@github.com:AcmeOrg/infra.git\n",
        )
        .unwrap();

        let personal_repo = tempfile::tempdir().unwrap();
        let personal_root = fs::canonicalize(personal_repo.path()).unwrap();

        // 1. Unenrolled -> unmanaged
        assert_eq!(
            evaluate_cloud_enrollment_for_repo(&work_root, &cloud_json).unwrap(),
            CloudGateGovernance::default()
        );

        // 2. Enrolled developer without scope restriction -> all repos managed, local approve unlocked
        fs::write(
            &cloud_json,
            r#"{"server":"https://taint.example.com","server_pubkey_b64":"AAAA","kind":"developer"}"#,
        )
        .unwrap();
        assert_eq!(
            evaluate_cloud_enrollment_for_repo(&personal_root, &cloud_json).unwrap(),
            CloudGateGovernance {
                managed_by_cloud: true,
                lock_local_approvals: false,
            }
        );

        // 3. Scoped fleet policy + lock_local_policy: true -> work repo locked, personal repo unmanaged
        fs::write(
            &fleet_json,
            r#"{"lock_local_policy":true,"managed_remotes":["github.com/acmeorg/*"]}"#,
        )
        .unwrap();
        assert_eq!(
            evaluate_cloud_enrollment_for_repo(&work_root, &cloud_json).unwrap(),
            CloudGateGovernance {
                managed_by_cloud: true,
                lock_local_approvals: true,
            }
        );
        assert_eq!(
            evaluate_cloud_enrollment_for_repo(&personal_root, &cloud_json).unwrap(),
            CloudGateGovernance {
                managed_by_cloud: false,
                lock_local_approvals: false,
            }
        );

        // 4. Standalone agent (`kind: "agent"`) -> always managed and locked
        fs::write(
            &cloud_json,
            r#"{"server":"https://taint.example.com","server_pubkey_b64":"AAAA","kind":"agent"}"#,
        )
        .unwrap();
        assert_eq!(
            evaluate_cloud_enrollment_for_repo(&personal_root, &cloud_json).unwrap(),
            CloudGateGovernance {
                managed_by_cloud: true,
                lock_local_approvals: true,
            }
        );
    }
}
