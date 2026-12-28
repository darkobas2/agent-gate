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

/// Cloud-controlled `agent-gate` enforcement mode in `fleet-policy.json` / `fleet-policy.json.sig`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudGateMode {
    /// Local `agent-gate approve` allowed (0 HIGH findings) + org `gate-pins:v1`; `--force` disabled.
    #[default]
    Hybrid,
    /// Allows local GPG/SSH-signed `agent-gate approve --force` on developer workstations.
    AllowGpgForce,
    /// Disables local `agent-gate approve`; only org-signed `gate-pins:v1` pins permitted.
    OrgLocked,
    /// Non-blocking `agent-gate` hook audit mode during onboarding (logs drift without blocking).
    Audit,
}

fn default_fleet_profile() -> String {
    "default".to_string()
}

/// Ed25519-signed `policy:v2` envelope persisted to `fleet-policy.json.sig` by `agent-taint sync`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedFleetPolicyEnvelope {
    #[serde(default = "default_fleet_profile")]
    pub profile: String,
    pub version: i64,
    pub updated_at: String,
    pub policy: serde_json::Value,
    pub signature_b64: String,
}

/// Subset of `~/.config/agent-taint/fleet-policy.json` governing local `agent-gate` autonomy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FleetGatePolicy {
    #[serde(default)]
    pub gate_mode: Option<CloudGateMode>,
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
    /// True when local `agent-gate approve` / `approved.json` is disabled (`gate_mode == "org_locked"`,
    /// `lock_local_policy: true` without explicit `gate_mode`, or endpoint `kind == "agent"`).
    pub lock_local_approvals: bool,
    /// Effective `agent-gate` mode for this repository (`Hybrid` when unmanaged).
    pub gate_mode: CloudGateMode,
}

/// Single file pin entry sent in `POST /api/v1/gate-pins`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatePinPushEntry {
    pub scope: String,
    pub path: String,
    pub kind: String,
    pub name: String,
    pub hash_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<crate::permissions::DeclaredPermissions>,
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

/// Check whether `candidate` is a safe `XDG_CONFIG_HOME` override for `home` and optional `cwd`:
/// 1. Non-empty, absolute path without `.` or `..` traversal components;
/// 2. Exists on disk (`symlink_metadata`), is a real directory (not a symlink), owned by `geteuid()`,
///    and not group- or world-writable (`(mode & 0o022) == 0`);
/// 3. Canonical path is strictly inside canonical `home` (`norm_cand.starts_with(&norm_home) && norm_cand != norm_home`);
/// 4. Repo-injection guard: when `cwd` canonicalizes strictly inside `home`, `norm_cand` must not equal
///    or sit inside `norm_cwd` (while `cwd = /` from GUI IDEs still permits `~/.custom-xdg`).
pub fn is_trusted_xdg_override_for(home: &Path, cwd: Option<&Path>, candidate: &Path) -> bool {
    if candidate.as_os_str().is_empty()
        || !candidate.is_absolute()
        || candidate
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return false;
    }

    let Ok(meta) = fs::symlink_metadata(candidate) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return false;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid || (meta.mode() & 0o022) != 0 {
            return false;
        }
    }

    let norm_home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let Ok(norm_cand) = fs::canonicalize(candidate) else {
        return false;
    };
    if !norm_cand.starts_with(&norm_home) || norm_cand == norm_home {
        return false;
    }

    if let Some(cwd_path) = cwd
        && let Ok(norm_cwd) = fs::canonicalize(cwd_path)
        && norm_cwd.starts_with(&norm_home)
        && norm_cwd != norm_home
        && (norm_cand == norm_cwd || norm_cand.starts_with(&norm_cwd))
    {
        return false;
    }

    true
}

/// Resolve the trusted user config base directory: accepts `XDG_CONFIG_HOME` only when it passes
/// [`is_trusted_xdg_override_for`], falling back to `trusted_os_home_dir().join(".config")`.
pub fn trusted_config_base_dir() -> Result<PathBuf> {
    let home = trusted_os_home_dir()?;
    let cwd = std::env::current_dir().ok();
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        let cand = PathBuf::from(xdg);
        if is_trusted_xdg_override_for(&home, cwd.as_deref(), &cand) {
            return Ok(cand);
        }
    }
    Ok(home.join(".config"))
}

pub fn default_taint_dir() -> Result<PathBuf> {
    Ok(trusted_config_base_dir()?.join("agent-taint"))
}

pub fn default_gate_dir() -> Result<PathBuf> {
    Ok(trusted_config_base_dir()?.join("agent-gate"))
}

pub fn default_org_pins_path() -> Result<PathBuf> {
    Ok(default_gate_dir()?.join("org-pins.json"))
}

pub fn default_cloud_config_path() -> Result<PathBuf> {
    Ok(default_taint_dir()?.join("cloud.json"))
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

/// Canonical `policy:v2` signed message (matches `agent-taint-cloud::signing::policy_message`
/// and `agent-taint::sync::verify_signed_policy`):
/// `policy:v2:["<profile>",<version>,"<updated_at>","<canonical policy json>"]`
pub fn canonical_fleet_policy_message(
    profile: &str,
    version: i64,
    updated_at: &str,
    policy: &serde_json::Value,
) -> Result<String> {
    let canonical = serde_json::to_string(policy)?;
    Ok(format!(
        "policy:v2:{}",
        serde_json::json!([profile, version, updated_at, canonical])
    ))
}

fn verify_signed_fleet_policy_envelope(
    sig_path: &Path,
    pinned_pubkey_b64: &str,
) -> Result<FleetGatePolicy> {
    let trimmed_pk = pinned_pubkey_b64.trim();
    if trimmed_pk.is_empty() {
        bail!(
            "cannot verify {}: `server_pubkey_b64` is missing from cloud.json",
            sig_path.display()
        );
    }
    let pk_raw = B64
        .decode(trimmed_pk)
        .context("decoding pinned org Ed25519 public key from cloud.json")?;
    let pk_bytes: [u8; 32] = pk_raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("pinned org Ed25519 public key must be 32 bytes"))?;
    let vk = VerifyingKey::from_bytes(&pk_bytes)
        .context("invalid pinned org Ed25519 public key in cloud.json")?;

    let raw = fs::read_to_string(sig_path)
        .with_context(|| format!("reading signed fleet policy {}", sig_path.display()))?;
    let env: SignedFleetPolicyEnvelope = serde_json::from_str(&raw)
        .with_context(|| format!("parsing signed fleet policy {}", sig_path.display()))?;

    let sig_raw = B64
        .decode(env.signature_b64.trim())
        .with_context(|| format!("decoding signature in {}", sig_path.display()))?;
    let sig_bytes: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("fleet policy Ed25519 signature must be 64 bytes"))?;
    let sig = Signature::from_bytes(&sig_bytes);

    let msg =
        canonical_fleet_policy_message(&env.profile, env.version, &env.updated_at, &env.policy)?;
    vk.verify_strict(msg.as_bytes(), &sig).map_err(|e| {
        anyhow::anyhow!(
            "Ed25519 signature verification failed for {} ({} v{}): {e}",
            sig_path.display(),
            env.profile,
            env.version
        )
    })?;

    serde_json::from_value(env.policy)
        .with_context(|| format!("parsing policy payload inside {}", sig_path.display()))
}

/// Evaluate whether `repo_root` is governed by `agent-taint-cloud` enrollment (`cloud.json` +
/// Ed25519-signed `fleet-policy.json.sig` or legacy sibling `fleet-policy.json`).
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
    let cfg_dir = cloud_config_path.parent();
    let fleet_sig_path = cfg_dir.map(|p| p.join("fleet-policy.json.sig"));
    let fleet_path = cfg_dir.map(|p| p.join("fleet-policy.json"));

    let (fleet, verified_sig): (FleetGatePolicy, bool) = match fleet_sig_path {
        Some(ref sp) if sp.exists() => (
            verify_signed_fleet_policy_envelope(sp, &cfg.server_pubkey_b64)?,
            true,
        ),
        _ => match fleet_path {
            Some(ref fp) if fp.exists() => {
                let raw = fs::read_to_string(fp)
                    .with_context(|| format!("reading fleet policy {}", fp.display()))?;
                let parsed: FleetGatePolicy = serde_json::from_str(&raw)
                    .with_context(|| format!("parsing fleet policy {}", fp.display()))?;
                (parsed, false)
            }
            _ => (FleetGatePolicy::default(), false),
        },
    };

    if is_agent {
        return Ok(CloudGateGovernance {
            managed_by_cloud: true,
            lock_local_approvals: true,
            gate_mode: CloudGateMode::OrgLocked,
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

    let fallback_mode = if fleet.lock_local_policy {
        CloudGateMode::OrgLocked
    } else {
        CloudGateMode::Hybrid
    };
    let raw_mode = fleet.gate_mode.unwrap_or(fallback_mode);
    // Security invariant: relaxing modes (`allow_gpg_force`, `audit`) are ONLY honored when backed
    // by an Ed25519-verified `fleet-policy.json.sig` under `cloud.json`'s `server_pubkey_b64`.
    let gate_mode = match raw_mode {
        CloudGateMode::AllowGpgForce | CloudGateMode::Audit if !verified_sig => fallback_mode,
        other => other,
    };
    let lock_local_approvals = gate_mode == CloudGateMode::OrgLocked;

    Ok(CloudGateGovernance {
        managed_by_cloud: true,
        lock_local_approvals,
        gate_mode,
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

/// Ed25519-verified `gate-pins:v1` catalog with per-scope isolation for malformed pin entries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifiedOrgPins {
    pub version: i64,
    /// Valid pins grouped by `scope -> (rel_path -> lowercase_64_hex_blake3)`.
    /// For `scope == "global"`, keys are the validated relative suffixes after `~/`.
    pub by_scope: BTreeMap<String, BTreeMap<String, String>>,
    /// First validation error recorded per scope so malformed pins in an unrelated scope do not
    /// brick unrelated repositories while any matching scope (or `global`) still fails closed.
    pub invalid_scopes: BTreeMap<String, String>,
}

fn is_valid_rel_posix_path(rel_path: &str) -> bool {
    !rel_path.is_empty()
        && !rel_path.starts_with('/')
        && !rel_path.contains('\\')
        && !rel_path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

/// Parse `<scope>::<path>` from `org-pins.json`.
/// - For `scope == "global"`, requires `path` to start with `"~/"` followed by a safe relative POSIX path
///   (returning `("global", rel_after_home)`).
/// - For repository scopes, requires `path` to be a safe relative POSIX path.
///
/// On error, returns `(attributed_scope, reason)`.
pub fn parse_pin_key(pin_key: &str) -> std::result::Result<(&str, &str), (Option<&str>, String)> {
    let Some((scope, raw_path)) = pin_key.split_once("::") else {
        return Err((
            None,
            format!("invalid pin key `{pin_key}` in org-pins.json (expected `<scope>::<rel_path>`)"),
        ));
    };
    if scope.is_empty() {
        return Err((
            None,
            format!("invalid empty scope in pin key `{pin_key}`"),
        ));
    }
    if scope == "global" {
        let Some(rel_after_home) = raw_path.strip_prefix("~/") else {
            return Err((
                Some(scope),
                format!(
                    "invalid global path in pin key `{pin_key}` (expected `global::~/...`)"
                ),
            ));
        };
        if !is_valid_rel_posix_path(rel_after_home) {
            return Err((
                Some(scope),
                format!("invalid global relative path in pin key `{pin_key}`"),
            ));
        }
        Ok((scope, rel_after_home))
    } else {
        if !is_valid_rel_posix_path(raw_path) {
            return Err((
                Some(scope),
                format!("invalid scope or relative path in pin key `{pin_key}`"),
            ));
        }
        Ok((scope, raw_path))
    }
}

/// Verify an `OrgPinsEnvelope`'s Ed25519 signature against `pinned_pubkey_b64` using
/// `VerifyingKey::verify_strict`, and partition entries into valid `by_scope` pins plus
/// per-scope `invalid_scopes` errors.
pub fn verify_org_pins_envelope_scoped(
    env: &OrgPinsEnvelope,
    pinned_pubkey_b64: &str,
) -> Result<VerifiedOrgPins> {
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
    let mut invalid_scopes: BTreeMap<String, String> = BTreeMap::new();
    for (pin_key, hash) in &env.pins {
        match parse_pin_key(pin_key) {
            Ok((scope, rel_path)) => {
                let h = hash.trim();
                if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                    invalid_scopes
                        .entry(scope.to_string())
                        .or_insert_with(|| format!("invalid 64-hex BLAKE3 digest for pin `{pin_key}`"));
                    continue;
                }
                by_scope
                    .entry(scope.to_string())
                    .or_default()
                    .insert(rel_path.to_string(), h.to_ascii_lowercase());
            }
            Err((Some(bad_scope), reason)) => {
                invalid_scopes
                    .entry(bad_scope.to_string())
                    .or_insert(reason);
            }
            Err((None, reason)) => {
                invalid_scopes
                    .entry(pin_key.clone())
                    .or_insert(reason);
            }
        }
    }
    Ok(VerifiedOrgPins {
        version: env.version,
        by_scope,
        invalid_scopes,
    })
}

/// Verify an `OrgPinsEnvelope` against `pinned_pubkey_b64` using `VerifyingKey::verify_strict`,
/// and group its valid pins into `scope -> (rel_path -> lowercase_64_hex_blake3)`.
/// Fails only if `global` contains an invalid entry (unrelated scope syntax errors are isolated
/// in [`verify_org_pins_envelope_scoped`]).
#[allow(dead_code)]
pub fn verify_org_pins_envelope(
    env: &OrgPinsEnvelope,
    pinned_pubkey_b64: &str,
) -> Result<BTreeMap<String, BTreeMap<String, String>>> {
    let verified = verify_org_pins_envelope_scoped(env, pinned_pubkey_b64)?;
    if let Some(err) = verified.invalid_scopes.get("global") {
        bail!("{err}");
    }
    Ok(verified.by_scope)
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
    let is_user_home = crate::scanner::is_trusted_user_home_root(&report.repo_root);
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
        if crate::scanner::is_ignored_rel_path_for_root(path, is_user_home) {
            continue;
        }
        if !report.files.contains_key(path) {
            changes.push(FileChange::Removed(path.clone()));
        }
    }
    changes
}

/// Enforce `global::~/...` pins against `home`: every pinned global file must exist inside `home`
/// (rejecting symlinks that escape `home`), be a regular file, and match its pinned BLAKE3 digest.
pub fn verify_global_org_pins(
    home: &Path,
    global_pins: &BTreeMap<String, String>,
    version: i64,
) -> Option<OrgPinOutcome> {
    if global_pins.is_empty() {
        return None;
    }
    let canon_home = match fs::canonicalize(home) {
        Ok(h) => h,
        Err(e) => {
            return Some(OrgPinOutcome::InvalidManifest(format!(
                "cannot resolve trusted home directory {}: {e}",
                home.display()
            )));
        }
    };

    let mut changes = Vec::new();
    for (rel_after_home, expected_hash) in global_pins {
        let display_path = format!("~/{rel_after_home}");
        let mut cur = canon_home.clone();
        let mut segment_failed = false;

        for seg in rel_after_home.split('/') {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    changes.push(FileChange::Removed(display_path.clone()));
                    segment_failed = true;
                    break;
                }
                Err(_) => {
                    changes.push(FileChange::Modified(display_path.clone()));
                    segment_failed = true;
                    break;
                }
                Ok(meta) if meta.file_type().is_symlink() => match fs::canonicalize(&cur) {
                    Ok(resolved) if resolved.starts_with(&canon_home) => {}
                    Ok(_) => {
                        changes.push(FileChange::Modified(format!(
                            "{display_path} (symlink escapes home)"
                        )));
                        segment_failed = true;
                        break;
                    }
                    Err(_) => {
                        changes.push(FileChange::Removed(format!(
                            "{display_path} (dangling symlink)"
                        )));
                        segment_failed = true;
                        break;
                    }
                },
                Ok(_) => {}
            }
        }

        if segment_failed {
            continue;
        }

        let Ok(canon_target) = fs::canonicalize(&cur) else {
            changes.push(FileChange::Removed(display_path));
            continue;
        };
        if !canon_target.starts_with(&canon_home) || !canon_target.is_file() {
            changes.push(FileChange::Modified(display_path));
            continue;
        }

        match fs::read(&canon_target) {
            Ok(bytes) => {
                let actual = blake3::hash(&bytes).to_hex().to_string();
                if !actual.eq_ignore_ascii_case(expected_hash) {
                    changes.push(FileChange::Modified(display_path));
                }
            }
            Err(_) => {
                changes.push(FileChange::Modified(display_path));
            }
        }
    }

    if changes.is_empty() {
        None
    } else {
        Some(OrgPinOutcome::Drifted {
            scope: "global".to_string(),
            version,
            changes,
        })
    }
}

fn find_scope_entry<'a, V>(
    map: &'a BTreeMap<String, V>,
    cand: &str,
) -> Option<(&'a String, &'a V)> {
    map.get_key_value(cand).or_else(|| {
        if cand.starts_with('/') {
            None
        } else {
            map.iter()
                .find(|(k, _)| !k.starts_with('/') && k.eq_ignore_ascii_case(cand))
        }
    })
}

/// Verify `org_pins_path` under the pinned org Ed25519 public key, enforce any `global::~/...`
/// pins under `trusted_os_home_dir()`, and check whether `report` matches a non-empty pin set
/// for one of `repo_scope_candidates(repo_root)` with 100% `BTreeMap` equality.
pub fn verify_repo_against_org_pins(
    repo_root: &Path,
    report: &ScanReport,
    org_pins_path: &Path,
    cloud_config_path: &Path,
    explicit_org_pubkey: Option<&str>,
) -> OrgPinOutcome {
    verify_repo_against_org_pins_with_home(
        repo_root,
        report,
        org_pins_path,
        cloud_config_path,
        explicit_org_pubkey,
        None,
    )
}

pub fn verify_repo_against_org_pins_with_home(
    repo_root: &Path,
    report: &ScanReport,
    org_pins_path: &Path,
    cloud_config_path: &Path,
    explicit_org_pubkey: Option<&str>,
    home_override: Option<&Path>,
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
    let verified = match verify_org_pins_envelope_scoped(&env, &pinned_pk) {
        Ok(v) => v,
        Err(e) => return OrgPinOutcome::InvalidManifest(format!("{e:#}")),
    };

    if let Some(global_err) = verified.invalid_scopes.get("global") {
        return OrgPinOutcome::InvalidManifest(global_err.clone());
    }
    if let Some(global_pins) = verified.by_scope.get("global")
        && !global_pins.is_empty()
    {
        let home_buf;
        let home = match home_override {
            Some(h) => h,
            None => match trusted_os_home_dir() {
                Ok(h) => {
                    home_buf = h;
                    home_buf.as_path()
                }
                Err(e) => return OrgPinOutcome::InvalidManifest(format!("{e:#}")),
            },
        };
        if let Some(drift_or_err) = verify_global_org_pins(home, global_pins, verified.version) {
            return drift_or_err;
        }
    }

    let candidates = repo_scope_candidates(repo_root);
    for cand in &candidates {
        if let Some((bad_scope, err)) = find_scope_entry(&verified.invalid_scopes, cand) {
            return OrgPinOutcome::InvalidManifest(format!(
                "invalid pin in scope `{bad_scope}`: {err}"
            ));
        }
    }

    let mut first_drift: Option<(String, Vec<FileChange>)> = None;
    for cand in &candidates {
        if let Some((scope_key, org_files)) = find_scope_entry(&verified.by_scope, cand)
            && !org_files.is_empty()
        {
            let drift = diff_against_org_files(report, org_files);
            if drift.is_empty() {
                return OrgPinOutcome::Approved {
                    scope: scope_key.clone(),
                    version: verified.version,
                };
            }
            if first_drift.is_none() {
                first_drift = Some((scope_key.clone(), drift));
            }
        }
    }

    if let Some((scope, changes)) = first_drift {
        OrgPinOutcome::Drifted {
            scope,
            version: verified.version,
            changes,
        }
    } else {
        OrgPinOutcome::ScopeNotPinned {
            version: verified.version,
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
        let permissions = report
            .permissions
            .get(path)
            .filter(|p| !p.is_empty())
            .cloned();
        pins.push(GatePinPushEntry {
            scope: scope.to_string(),
            path: path.clone(),
            kind: kind.to_string(),
            name,
            hash_hex: hash.to_ascii_lowercase(),
            permissions,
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

pub const ADMIN_TOKEN_REQUIRED_MSG: &str = "pushing org gate pins requires an operator admin token (pass --token <ADMIN_TOKEN> or set AGENT_TAINT_ADMIN_TOKEN; Ed25519 device enrollment keys in cloud.json are read-only for gate-pins:v1)";

pub struct PushResult {
    pub server: String,
    pub scope: String,
    pub count: usize,
}

fn extract_server_error_message(raw_body: &str) -> String {
    let trimmed = raw_body.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
        if let Some(err) = val.get("error").and_then(|v| v.as_str())
            && !err.trim().is_empty()
        {
            return err.trim().to_string();
        }
        if let Some(msg) = val.get("message").and_then(|v| v.as_str())
            && !msg.trim().is_empty()
        {
            return msg.trim().to_string();
        }
    }
    trimmed.to_string()
}

pub fn parse_push_curl_response(
    endpoint: &str,
    exit_success: bool,
    exit_desc: &str,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<()> {
    if !exit_success {
        let stderr_str = String::from_utf8_lossy(stderr);
        let stdout_str = String::from_utf8_lossy(stdout);
        bail!(
            "POST {endpoint} failed ({exit_desc}): {} {}",
            stderr_str.trim(),
            stdout_str.trim()
        );
    }

    let stdout_str = String::from_utf8_lossy(stdout);
    let (body_part, code_part) = match stdout_str.rsplit_once('\n') {
        Some((b, c)) => (b, c.trim()),
        None => ("", stdout_str.trim()),
    };

    let status: u16 = code_part.parse().with_context(|| {
        format!("POST {endpoint} returned unparseable HTTP status `{code_part}`")
    })?;

    if (200..300).contains(&status) {
        return Ok(());
    }

    let server_err = extract_server_error_message(body_part);
    if status == 401 || status == 403 {
        if server_err.is_empty() {
            bail!("POST {endpoint} failed (HTTP {status}): {ADMIN_TOKEN_REQUIRED_MSG}");
        } else {
            bail!(
                "POST {endpoint} failed (HTTP {status}: {server_err}): {ADMIN_TOKEN_REQUIRED_MSG}"
            );
        }
    }

    if server_err.is_empty() {
        bail!("POST {endpoint} failed (HTTP {status})");
    } else {
        bail!("POST {endpoint} failed (HTTP {status}): {server_err}");
    }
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
            std::env::var("AGENT_TAINT_SERVER")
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
            std::env::var("AGENT_GATE_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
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

    let Some(tok) = token else {
        bail!("{ADMIN_TOKEN_REQUIRED_MSG}");
    };
    if tok.contains(['\r', '\n']) {
        bail!("bearer token must not contain newline characters");
    }
    let mut hdr_temp = tempfile::Builder::new()
        .prefix(".agent-gate-hdr-")
        .permissions(fs::Permissions::from_mode(0o600))
        .tempfile()
        .context("creating temporary 0600 header file for curl")?;
    writeln!(hdr_temp, "Authorization: Bearer {tok}")?;
    hdr_temp.flush()?;

    let body_bytes = serde_json::to_vec(&req)?;
    let mut cmd = Command::new("curl");
    cmd.args([
        "-sS",
        "-w",
        "\n%{http_code}",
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
    cmd.arg("-H").arg(format!("@{}", hdr_temp.path().display()));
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
    parse_push_curl_response(
        &endpoint,
        out.status.success(),
        &out.status.to_string(),
        &out.stdout,
        &out.stderr,
    )?;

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
        fs::write(
            root.join(".claude/skills/deploy/SKILL.md"),
            "---\nname: deploy\npermissions:\n  scope: skill\n  tools: [kubectl get]\n  destinations: [api.prod.internal]\n---\n# Deploy\n",
        )
        .unwrap();

        let report = scan_repo(&root).unwrap();
        let req = build_push_request(&report, "github.com/org/repo").unwrap();
        assert_eq!(req.pins.len(), 3);
        assert!(req.pins.iter().any(|p| {
            p.scope == "github.com/org/repo"
                && p.path == "CLAUDE.md"
                && p.kind == "instructions"
                && p.name == "CLAUDE.md"
                && p.hash_hex.len() == 64
                && p.permissions.is_none()
        }));
        assert!(req.pins.iter().any(|p| {
            p.scope == "github.com/org/repo"
                && p.path == ".mcp.json"
                && p.kind == "mcp"
                && p.name == ".mcp.json"
                && p.hash_hex.len() == 64
                && p.permissions.is_none()
        }));
        assert!(req.pins.iter().any(|p| {
            p.scope == "github.com/org/repo"
                && p.path == ".claude/skills/deploy/SKILL.md"
                && p.kind == "skill"
                && p.name == "deploy"
                && p.hash_hex.len() == 64
                && p.permissions.as_ref().is_some_and(|perm| {
                    perm.scope == crate::permissions::GrantScope::Skill
                        && perm.tools == vec!["kubectl get"]
                        && perm.destinations == vec!["api.prod.internal"]
                })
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
                gate_mode: CloudGateMode::Hybrid,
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
                gate_mode: CloudGateMode::OrgLocked,
            }
        );
        assert_eq!(
            evaluate_cloud_enrollment_for_repo(&personal_root, &cloud_json).unwrap(),
            CloudGateGovernance {
                managed_by_cloud: false,
                lock_local_approvals: false,
                gate_mode: CloudGateMode::Hybrid,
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
                gate_mode: CloudGateMode::OrgLocked,
            }
        );
    }

    #[test]
    fn signed_fleet_policy_enforces_ed25519_for_relaxing_gate_modes_and_rejects_tamper() {
        let org_key = SigningKey::from_bytes(&[21u8; 32]);
        let rogue_key = SigningKey::from_bytes(&[22u8; 32]);
        let org_pub_b64 = B64.encode(org_key.verifying_key().to_bytes());

        let cfg_dir = tempfile::tempdir().unwrap();
        let cloud_json = cfg_dir.path().join("cloud.json");
        let fleet_json = cfg_dir.path().join("fleet-policy.json");
        let fleet_sig_json = cfg_dir.path().join("fleet-policy.json.sig");

        let repo = tempfile::tempdir().unwrap();
        let repo_root = fs::canonicalize(repo.path()).unwrap();

        fs::write(
            &cloud_json,
            serde_json::to_vec(&CloudConfig {
                server: "https://taint.example.com".into(),
                server_pubkey_b64: org_pub_b64,
                kind: "developer".into(),
                api_token: None,
                admin_token: None,
            })
            .unwrap(),
        )
        .unwrap();

        // 1. Unsigned `fleet-policy.json` attempting `gate_mode: "audit"` or `"allow_gpg_force"`
        //    MUST be clamped back to `Hybrid` (cannot relax gate without Ed25519 signature!).
        fs::write(&fleet_json, r#"{"gate_mode":"audit"}"#).unwrap();
        assert_eq!(
            evaluate_cloud_enrollment_for_repo(&repo_root, &cloud_json)
                .unwrap()
                .gate_mode,
            CloudGateMode::Hybrid
        );
        fs::write(&fleet_json, r#"{"gate_mode":"allow_gpg_force"}"#).unwrap();
        assert_eq!(
            evaluate_cloud_enrollment_for_repo(&repo_root, &cloud_json)
                .unwrap()
                .gate_mode,
            CloudGateMode::Hybrid
        );

        // 2. Valid Ed25519-signed `fleet-policy.json.sig` unlocks `allow_gpg_force` and `audit`.
        for (mode_str, expected) in [
            ("allow_gpg_force", CloudGateMode::AllowGpgForce),
            ("audit", CloudGateMode::Audit),
            ("org_locked", CloudGateMode::OrgLocked),
        ] {
            let pol = serde_json::json!({ "gate_mode": mode_str });
            let msg = canonical_fleet_policy_message("default", 5, "2026-12-18T20:00:00Z", &pol)
                .unwrap();
            let sig = org_key.sign(msg.as_bytes());
            let env = SignedFleetPolicyEnvelope {
                profile: "default".into(),
                version: 5,
                updated_at: "2026-12-18T20:00:00Z".into(),
                policy: pol,
                signature_b64: B64.encode(sig.to_bytes()),
            };
            fs::write(&fleet_sig_json, serde_json::to_vec(&env).unwrap()).unwrap();
            let gov = evaluate_cloud_enrollment_for_repo(&repo_root, &cloud_json).unwrap();
            assert_eq!(gov.gate_mode, expected);
            assert_eq!(gov.lock_local_approvals, expected == CloudGateMode::OrgLocked);
        }

        // 3. Tampered `fleet-policy.json.sig` (or wrong signing key) MUST fail closed with Err!
        let pol = serde_json::json!({ "gate_mode": "hybrid" });
        let rogue_msg =
            canonical_fleet_policy_message("default", 6, "2026-12-18T20:01:00Z", &pol).unwrap();
        let rogue_sig = rogue_key.sign(rogue_msg.as_bytes());
        let tampered = SignedFleetPolicyEnvelope {
            profile: "default".into(),
            version: 6,
            updated_at: "2026-12-18T20:01:00Z".into(),
            policy: serde_json::json!({ "gate_mode": "audit" }),
            signature_b64: B64.encode(rogue_sig.to_bytes()),
        };
        fs::write(&fleet_sig_json, serde_json::to_vec(&tampered).unwrap()).unwrap();
        let err = evaluate_cloud_enrollment_for_repo(&repo_root, &cloud_json).unwrap_err();
        assert!(
            err.to_string()
                .contains("Ed25519 signature verification failed"),
            "{err:#}"
        );
    }
}
