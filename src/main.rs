mod cloud_pins;
mod guards;
mod install;
mod permissions;
mod scanner;
mod slab_backend;
mod store;
mod ui;

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::{Value, json};

use crate::cloud_pins::{
    CloudGateGovernance, CloudGateMode, OrgPinOutcome, default_cloud_config_path,
    default_org_pins_path, evaluate_cloud_enrollment_for_repo, push_gate_pins,
    resolve_org_check_root, trusted_os_home_dir, verify_repo_against_org_pins,
    verify_repo_against_org_pins_with_home,
};
use crate::install::{Harness, InstallOptions, install_targets, shell_quote_arg, uninstall_targets};
use crate::scanner::{
    ScanReport, discover_recursive_targets, has_agent_config_candidates, scan_repo,
    should_skip_walk_dir,
};
use crate::slab_backend::{
    SlabConfig, check_against_policy, fetch_policy_feed, policy_from_scan, publish_policy_feed,
    record_boot_attestation,
};
use crate::store::{
    ApprovalStore, ApprovedRoot, FileChange, RepoApproval, SignMode, default_store_path,
    diff_against_approval, load_verified, now_unix, resolve_approved_root, save_and_sign,
};
use crate::ui::{Style, print_scan_report};

#[derive(Parser)]
#[command(
    name = "agent-gate",
    version,
    about = "Pre-session supply-chain gate for AI coding agent configs (local by default; experimental Slab backend)"
)]
struct Cli {
    /// Path to the local approval store (default: ~/.config/agent-gate/approved.json)
    #[arg(long, global = true)]
    store: Option<PathBuf>,

    /// Path to the `slab` CLI binary (for experimental Slab backend)
    #[arg(long, global = true, default_value = "slab", env = "SLAB_BIN")]
    slab_bin: PathBuf,

    /// Slab peer override (repeatable; defaults to --testnet when omitted)
    #[arg(long, global = true)]
    slab_peer: Vec<String>,

    /// Pinned org Ed25519 public key (base64) for verifying `~/.config/agent-gate/org-pins.json`
    /// (defaults to `server_pubkey_b64` in `~/.config/agent-taint/cloud.json`)
    #[arg(long, global = true, env = "AGENT_GATE_ORG_PUBKEY")]
    org_pubkey: Option<String>,

    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan a repository's agent config files and report BLAKE3 hashes & static findings
    Scan {
        /// Repository path (default: current directory)
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Emit JSON output
        #[arg(long)]
        json: bool,
        /// CI / PR gate mode: exit non-zero if HIGH findings or repo hooks are present
        #[arg(long)]
        ci: bool,
        /// Show all individual BLAKE3 file hashes and un-truncated CLI/host lists
        #[arg(long, short = 'v')]
        verbose: bool,
    },
    /// Synthesize narrow `permissions:` manifests for repository skills & instruction files from static profiles + `audit.jsonl`
    SuggestPermissions {
        /// Repository path (default: current directory)
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Optional path to `agent-taint` `audit.jsonl` (default: `~/.cache/agent-taint/audit.jsonl`)
        #[arg(long)]
        audit_log: Option<PathBuf>,
        /// Filter suggestions to a single skill name
        #[arg(long)]
        skill: Option<String>,
        /// Write/merge suggested `permissions:` blocks directly into existing skill/instruction Markdown files
        #[arg(long)]
        apply: bool,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Remove stale/deleted repository & worktree paths from the approval store and re-sign it
    Prune {
        /// How to re-sign the local approval store (default: gpg)
        #[arg(long, value_enum, default_value_t = SignMode::Gpg)]
        sign: SignMode,
        /// GPG key ID / fingerprint for `--sign gpg`
        #[arg(long)]
        gpg_key: Option<String>,
        /// SSH private key path for `--sign ssh`
        #[arg(long)]
        ssh_key: Option<PathBuf>,
        /// Show stale entries without modifying or re-signing the store
        #[arg(long)]
        dry_run: bool,
    },
    /// Re-pin the installed agent-taint binary & hooks in the approval store (e.g. after upgrading agent-taint)
    RefreshGuards {
        /// How to re-sign the local approval store (default: gpg)
        #[arg(long, value_enum, default_value_t = SignMode::Gpg)]
        sign: SignMode,
        /// GPG key ID / fingerprint for `--sign gpg`
        #[arg(long)]
        gpg_key: Option<String>,
        /// SSH private key path for `--sign ssh`
        #[arg(long)]
        ssh_key: Option<PathBuf>,
        /// Pre-approve an upcoming agent-taint BLAKE3 binary hash (repeatable, for fleet upgrades)
        #[arg(long = "allow-hash")]
        allow_hashes: Vec<String>,
    },
    /// Approve one or more repositories' agent config hashes in the local store
    Approve {
        /// Repository path(s) or `<dir>/**` recursive pattern (default: current directory)
        #[arg(default_value = ".", value_name = "PATH")]
        paths: Vec<PathBuf>,
        /// Recursively discover and approve nested `.git` repositories and config-bearing subdirectories in one signature
        #[arg(long, short = 'r')]
        recursive: bool,
        /// How to sign the local approval store (default: gpg)
        #[arg(long, value_enum, default_value_t = SignMode::Gpg)]
        sign: SignMode,
        /// GPG key ID / fingerprint for `--sign gpg`
        #[arg(long)]
        gpg_key: Option<String>,
        /// SSH private key path for `--sign ssh` (supports FIDO2 / YubiKey ed25519-sk)
        #[arg(long)]
        ssh_key: Option<PathBuf>,
        /// Allow approving even when HIGH severity static findings are present
        #[arg(long)]
        force: bool,
        /// Also push approved config hashes to `agent-taint-cloud` (`POST /api/v1/gate-pins`)
        #[arg(long)]
        push: bool,
        /// `agent-taint-cloud` server base URL for `--push` (default: `server` in `~/.config/agent-taint/cloud.json`)
        #[arg(long, env = "AGENT_TAINT_SERVER")]
        server: Option<String>,
        /// Admin/API bearer token for `--push` (default: `AGENT_TAINT_ADMIN_TOKEN` or `api_token` in `cloud.json`)
        #[arg(long, env = "AGENT_TAINT_ADMIN_TOKEN")]
        token: Option<String>,
        /// Repository scope for `--push` (default: normalized `origin` git remote slug `"github.com/owner/repo"`, else canonical path)
        #[arg(long)]
        scope: Option<String>,
        /// Show all individual BLAKE3 file hashes and un-truncated CLI/host lists
        #[arg(long, short = 'v')]
        verbose: bool,
    },
    /// Scan a repository's agent config files and push BLAKE3 pins to `agent-taint-cloud` (`POST /api/v1/gate-pins`)
    Push {
        /// Repository path (default: current directory)
        #[arg(default_value = ".")]
        path: PathBuf,
        /// `agent-taint-cloud` server base URL (default: `server` in `~/.config/agent-taint/cloud.json`)
        #[arg(long, env = "AGENT_TAINT_SERVER")]
        server: Option<String>,
        /// Admin/API bearer token (default: `AGENT_TAINT_ADMIN_TOKEN` or `api_token` in `cloud.json`)
        #[arg(long, env = "AGENT_TAINT_ADMIN_TOKEN")]
        token: Option<String>,
        /// Repository scope override (default: normalized `origin` git remote slug `"github.com/owner/repo"`, else canonical path)
        #[arg(long)]
        scope: Option<String>,
        /// Allow pushing even when HIGH severity static findings are present
        #[arg(long)]
        force: bool,
        /// Show all individual BLAKE3 file hashes and un-truncated CLI/host lists
        #[arg(long, short = 'v')]
        verbose: bool,
    },
    /// Verify a repository's agent config against local signed approvals and/or an experimental Slab policy feed
    Check {
        /// Repository path (default: current directory)
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Local signature verification mode (default: gpg)
        #[arg(long, value_enum, default_value_t = SignMode::Gpg)]
        verify: SignMode,
        /// Full GPG fingerprint the approval store must be signed by (`--verify gpg`); without it any key in the keyring is accepted
        #[arg(long)]
        gpg_key: Option<String>,
        /// SSH allowed_signers file for `--verify ssh`
        #[arg(long)]
        allowed_signers: Option<PathBuf>,
        /// SSH principal name for `--verify ssh` (default: agent-gate)
        #[arg(long)]
        principal: Option<String>,
        /// [experimental] Verify against an Ed25519-signed Slab policy feed (`<64-hex-owner>/<topic>`)
        #[arg(long)]
        policy_feed: Option<String>,
        /// [experimental] Minimum acceptable feed sequence number (rollback protection)
        #[arg(long)]
        min_seq: Option<u64>,
        /// [experimental] Upload a signed boot attestation to Slab after checking (needs --wallet)
        #[arg(long)]
        record: bool,
        /// [experimental] Slab wallet or budget.json file for `--record`
        #[arg(long)]
        wallet: Option<PathBuf>,
        /// Suppress output when verification passes (failures still print diagnostics)
        #[arg(long, short = 'q')]
        quiet: bool,
        /// Show all individual BLAKE3 file hashes and un-truncated CLI/host lists
        #[arg(long, short = 'v')]
        verbose: bool,
    },
    /// Run `check` first and execute `<command>` only if verification passes
    Run {
        /// Repository path (default: current directory)
        #[arg(long, default_value = ".")]
        path: PathBuf,
        /// Local signature verification mode (default: gpg)
        #[arg(long, value_enum, default_value_t = SignMode::Gpg)]
        verify: SignMode,
        /// Full GPG fingerprint the approval store must be signed by (`--verify gpg`); without it any key in the keyring is accepted
        #[arg(long)]
        gpg_key: Option<String>,
        /// SSH allowed_signers file for `--verify ssh`
        #[arg(long)]
        allowed_signers: Option<PathBuf>,
        /// SSH principal name for `--verify ssh`
        #[arg(long)]
        principal: Option<String>,
        /// [experimental] Verify against an Ed25519-signed Slab policy feed (`<64-hex-owner>/<topic>`)
        #[arg(long)]
        policy_feed: Option<String>,
        /// [experimental] Minimum acceptable feed sequence number (rollback protection)
        #[arg(long)]
        min_seq: Option<u64>,
        /// [experimental] Upload a boot attestation to Slab before launching
        #[arg(long)]
        record: bool,
        /// [experimental] Slab wallet or budget.json file for `--record`
        #[arg(long)]
        wallet: Option<PathBuf>,
        /// Suppress check output when verification passes (now the default; kept for compatibility)
        #[arg(long, short = 'q')]
        quiet: bool,
        /// Show full scanned file list even when verification passes
        #[arg(long, short = 'v')]
        verbose: bool,
        /// Command to run after verification passes (after `--`)
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Print shell wrapper functions so `claude`, `opencode`, `agy`, etc. run through `agent-gate` automatically
    InitShell {
        /// Local signature verification mode (default: gpg)
        #[arg(long, value_enum, default_value_t = SignMode::Gpg)]
        verify: SignMode,
        /// Optional SSH allowed_signers file to pin in generated `agent-gate run` wrappers (`--verify ssh`)
        #[arg(long)]
        allowed_signers: Option<PathBuf>,
        /// Optional SSH principal name to pin in generated `agent-gate run` wrappers (`--verify ssh`)
        #[arg(long)]
        principal: Option<String>,
        /// Commands to wrap (default: claude opencode agy)
        commands: Vec<String>,
    },
    /// Run as a lifecycle hook (reads harness JSON from stdin; blocks on config tamper)
    Hook {
        /// Target AI coding harness protocol
        #[arg(value_enum)]
        harness: HookHarness,
        /// Local signature verification mode (default: gpg)
        #[arg(long, value_enum, default_value_t = SignMode::Gpg)]
        verify: SignMode,
        /// Full GPG fingerprint the approval store must be signed by (`--verify gpg`); without it any key in the keyring is accepted
        #[arg(long)]
        gpg_key: Option<String>,
        /// SSH allowed_signers file for `--verify ssh`
        #[arg(long)]
        allowed_signers: Option<PathBuf>,
        /// SSH principal name for `--verify ssh`
        #[arg(long)]
        principal: Option<String>,
        /// [experimental] Verify against an Ed25519-signed Slab policy feed (`<64-hex-owner>/<topic>`)
        #[arg(long)]
        policy_feed: Option<String>,
        /// [experimental] Minimum acceptable feed sequence number (rollback protection)
        #[arg(long)]
        min_seq: Option<u64>,
        /// Audit/learn mode: log would-be blocks to audit.jsonl without blocking tool calls
        #[arg(long)]
        audit: bool,
    },
    /// Install or refresh user-level plugin/hook for Claude Code, Cursor, VS Code, Antigravity (agy), OpenCode, Codex, or Gemini
    Install {
        /// Target AI coding harness (omit to refresh installed harnesses, or pass `all` / `--all` for all detected harnesses)
        #[arg(value_enum)]
        harness: Option<Harness>,
        /// Install/refresh hooks across all detected AI coding harnesses on this machine
        #[arg(long)]
        all: bool,
        /// Verification mode the hook will enforce (default: gpg)
        #[arg(long, value_enum, default_value_t = SignMode::Gpg)]
        verify: SignMode,
        /// Full GPG fingerprint the hook requires the approval store to be signed by
        #[arg(long)]
        gpg_key: Option<String>,
        /// Optional SSH allowed_signers file to pin in installed hooks (`--verify ssh`)
        #[arg(long)]
        allowed_signers: Option<PathBuf>,
        /// Optional SSH principal name to pin in installed hooks (`--verify ssh`)
        #[arg(long)]
        principal: Option<String>,
        /// Install hook in audit/learn mode (logs would-be blocks without blocking)
        #[arg(long)]
        audit: bool,
    },
    /// Remove user-level `agent-gate` hooks/plugins while preserving `agent-taint` and user settings
    Uninstall {
        /// Target AI coding harness (omit or pass `all` / `--all` to uninstall from all harnesses)
        #[arg(value_enum)]
        harness: Option<Harness>,
        /// Uninstall `agent-gate` hooks across all harnesses
        #[arg(long)]
        all: bool,
    },
    /// [experimental] Manage Slab-backed policy feeds
    Slab {
        #[command(subcommand)]
        sub: SlabCmd,
    },
}

#[derive(Subcommand)]
enum SlabCmd {
    /// Generate a starter policy manifest JSON from a trusted repository checkout
    InitPolicy {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long, short = 'o')]
        out: PathBuf,
    },
    /// Upload a policy manifest JSON to Slab and update an Ed25519-signed feed
    PublishPolicy {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        feed_key: PathBuf,
        #[arg(long)]
        topic: String,
        #[arg(long)]
        wallet: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum HookHarness {
    /// Claude Code lifecycle hook (stdin JSON with cwd; exit code 2 blocks on failure)
    Claude,
    /// Cursor lifecycle hook (~/.cursor/hooks.json preToolUse; JSON permission + exit 2 on failure)
    Cursor,
    /// VS Code / GitHub Copilot lifecycle hook (~/.copilot/hooks/agent-gate.json preToolUse)
    Vscode,
    /// Antigravity lifecycle hook (stdin JSON with cwd/workspacePaths & hookEventName; stdout JSON decision)
    Agy,
    /// OpenCode plugin lifecycle hook (stdin JSON with cwd/directory; exit code 2 blocks on failure)
    Opencode,
    /// OpenAI Codex CLI lifecycle hook (~/.codex/hooks.json PreToolUse; JSON hookSpecificOutput + exit 2 on failure)
    Codex,
    /// Google Gemini CLI lifecycle hook (~/.gemini/settings.json BeforeTool; JSON decision + exit 2 on failure)
    Gemini,
}

fn peek_previous_repo_approval(store_path: &Path, repo_root: &str) -> Option<RepoApproval> {
    let raw = fs::read_to_string(store_path).ok()?;
    let parsed: ApprovalStore = serde_json::from_str(&raw).ok()?;
    parsed.repos.get(repo_root).cloned()
}

struct CheckOpts<'a> {
    path: &'a Path,
    store_path: &'a Path,
    org_pins_path: Option<&'a Path>,
    cloud_config_path: Option<&'a Path>,
    org_pubkey: Option<&'a str>,
    home_override: Option<&'a Path>,
    verify: SignMode,
    gpg_signer: Option<&'a str>,
    allowed_signers: Option<&'a Path>,
    principal: Option<&'a str>,
    policy_feed: Option<&'a str>,
    min_seq: Option<u64>,
    record: bool,
    wallet: Option<&'a Path>,
    quiet: bool,
    verbose: bool,
    slab_cfg: &'a SlabConfig,
}

fn format_file_change(c: &FileChange) -> String {
    match c {
        FileChange::Added(p) => format!("  + NEW      {p}"),
        FileChange::Modified(p) => format!("  ~ MODIFIED {p}"),
        FileChange::Removed(p) => format!("  - REMOVED  {p}"),
    }
}

fn try_org_pins(repo_root: &Path, report: &ScanReport, opts: &CheckOpts<'_>) -> OrgPinOutcome {
    let Some(org_pins) = opts.org_pins_path else {
        return OrgPinOutcome::NotConfigured;
    };
    let empty_cloud = Path::new("");
    let cloud_cfg = opts.cloud_config_path.unwrap_or(empty_cloud);
    verify_repo_against_org_pins_with_home(
        repo_root,
        report,
        org_pins,
        cloud_cfg,
        opts.org_pubkey,
        opts.home_override,
    )
}

fn cloud_governance_for(repo_root: &Path, opts: &CheckOpts<'_>) -> Result<CloudGateGovernance> {
    match opts.cloud_config_path {
        Some(p) => evaluate_cloud_enrollment_for_repo(repo_root, p),
        None => Ok(CloudGateGovernance::default()),
    }
}

fn enforce_cloud_approve_governance(
    scanned: &[(PathBuf, ScanReport, Option<RepoApproval>)],
    force: bool,
    sign: SignMode,
    push: bool,
    cloud_cfg_path: Option<&Path>,
    org_pins_path: Option<&Path>,
    org_pubkey: Option<&str>,
) -> Result<()> {
    let Some(cfg_path) = cloud_cfg_path else {
        return Ok(());
    };
    for (target, report, _) in scanned {
        let gov = evaluate_cloud_enrollment_for_repo(target, cfg_path)?;
        if !gov.managed_by_cloud {
            continue;
        }
        if gov.lock_local_approvals {
            bail!(
                "refusing local `agent-gate approve` for {}: local approvals are locked by cloud fleet policy (`gate_mode: org_locked`; only org-signed `gate-pins:v1` pins from agent-taint-cloud are permitted)",
                report.repo_root
            );
        }
        if force {
            if gov.gate_mode == CloudGateMode::AllowGpgForce {
                if sign == SignMode::Unsigned {
                    bail!(
                        "refusing `--force` with `--sign unsigned` on cloud-enrolled endpoint ({}): `gate_mode: allow_gpg_force` requires a cryptographic GPG or SSH signature",
                        report.repo_root
                    );
                }
            } else {
                if report.high_count() > 0 {
                    bail!(
                        "refusing `--force` on cloud-enrolled endpoint ({}): {} HIGH-severity static finding(s) cannot be overridden locally under `gate_mode: {:?}`; remove the risky config, pin via `agent-gate push --force`, or switch `gate_mode` to `allow_gpg_force` in Policies & Templates on agent-taint-cloud",
                        report.repo_root,
                        report.high_count(),
                        gov.gate_mode
                    );
                }
                bail!(
                    "refusing `--force` on cloud-enrolled endpoint ({}): `--force` is disabled under `gate_mode: {:?}` (0 HIGH static findings detected; run `agent-gate approve` without `--force`)",
                    report.repo_root,
                    gov.gate_mode
                );
            }
        }
        if !push
            && let Some(org_pins) = org_pins_path
        {
            match verify_repo_against_org_pins(target, report, org_pins, cfg_path, org_pubkey) {
                OrgPinOutcome::Drifted { scope, version, .. } => {
                    bail!(
                        "refusing local `agent-gate approve` for {}: scope `{scope}` is centrally pinned in org-signed `gate-pins:v1` (v{version}) with different hashes; local approvals cannot override org pins",
                        report.repo_root
                    );
                }
                OrgPinOutcome::InvalidManifest(reason) => {
                    bail!(
                        "refusing local `agent-gate approve` for {}: org-signed `gate-pins:v1` manifest failed verification ({reason})",
                        report.repo_root
                    );
                }
                OrgPinOutcome::NotConfigured
                | OrgPinOutcome::Approved { .. }
                | OrgPinOutcome::ScopeNotPinned { .. } => {}
            }
        }
    }
    Ok(())
}

fn append_org_pin_diagnostics(outcome: &OrgPinOutcome, details: &mut Vec<String>) {
    match outcome {
        OrgPinOutcome::NotConfigured | OrgPinOutcome::Approved { .. } => {}
        OrgPinOutcome::Drifted {
            scope,
            version,
            changes,
        } => {
            details.push(format!(
                "  ! Org-signed manifest (v{version}, scope {scope}): {} difference(s):",
                changes.len()
            ));
            for c in changes {
                details.push(format!("  {}", format_file_change(c)));
            }
        }
        OrgPinOutcome::ScopeNotPinned { version, .. } => {
            details.push(format!(
                "  ! Org-signed manifest (v{version}): no matching scope pinned for this repo"
            ));
        }
        OrgPinOutcome::InvalidManifest(reason) => {
            details.push(format!("  ! Org-signed manifest rejected: {reason}"));
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum GlobArg {
    Plain(PathBuf),
    OneLevel(PathBuf),
    Recursive(PathBuf),
}

fn parse_glob_arg(raw: &Path) -> GlobArg {
    let s = raw.to_string_lossy();
    let trimmed = if s == "/" || s == "\\" {
        s.as_ref()
    } else {
        s.trim_end_matches(['/', '\\'])
    };

    if trimmed == "**" {
        return GlobArg::Recursive(PathBuf::from("."));
    }
    if trimmed == "*" {
        return GlobArg::OneLevel(PathBuf::from("."));
    }
    if let Some(prefix) = trimmed
        .strip_suffix("/**")
        .or_else(|| trimmed.strip_suffix(r"\**"))
    {
        let base = if prefix.is_empty() { "/" } else { prefix };
        return GlobArg::Recursive(PathBuf::from(base));
    }
    if let Some(prefix) = trimmed
        .strip_suffix("/*")
        .or_else(|| trimmed.strip_suffix(r"\*"))
    {
        let base = if prefix.is_empty() { "/" } else { prefix };
        return GlobArg::OneLevel(PathBuf::from(base));
    }
    GlobArg::Plain(raw.to_path_buf())
}

struct ResolvedApproveTargets {
    targets: Vec<PathBuf>,
    skipped_files: usize,
}

fn resolve_approve_targets(
    raw_paths: &[PathBuf],
    recursive: bool,
) -> Result<ResolvedApproveTargets> {
    let multi = raw_paths.len() > 1;
    let mut targets = BTreeSet::new();
    let mut skipped_files = 0usize;

    for raw in raw_paths {
        match parse_glob_arg(raw) {
            GlobArg::Recursive(base) => {
                for dir in discover_recursive_targets(&base)? {
                    targets.insert(dir);
                }
            }
            GlobArg::OneLevel(base) => {
                if recursive {
                    for dir in discover_recursive_targets(&base)? {
                        targets.insert(dir);
                    }
                } else {
                    let canon_base = fs::canonicalize(&base)
                        .with_context(|| format!("cannot resolve repo path {}", base.display()))?;
                    if !canon_base.is_dir() {
                        bail!("repo path {} is not a directory", canon_base.display());
                    }
                    targets.insert(canon_base.clone());
                    for entry in fs::read_dir(&canon_base)
                        .with_context(|| format!("reading directory {}", canon_base.display()))?
                    {
                        let entry = entry?;
                        let Ok(ft) = entry.file_type() else {
                            continue;
                        };
                        if !ft.is_dir() {
                            continue;
                        }
                        let name = entry.file_name();
                        if should_skip_walk_dir(&canon_base, &name.to_string_lossy()) {
                            continue;
                        }
                        if let Ok(canon_child) = fs::canonicalize(entry.path()) {
                            targets.insert(canon_child);
                        }
                    }
                }
            }
            GlobArg::Plain(p) => {
                if multi {
                    // Unquoted shell globs (`dir/*` or `dir/**` in bash) expand to both files
                    // and directories (and potentially dangling symlinks). Skip non-directories
                    // while preserving the enclosing workspace root if it contains agent configs.
                    match fs::metadata(&p) {
                        Ok(m) if m.is_dir() => {}
                        Ok(_) => {
                            skipped_files += 1;
                            let parent = p
                                .parent()
                                .filter(|par| !par.as_os_str().is_empty())
                                .unwrap_or_else(|| Path::new("."));
                            if has_agent_config_candidates(parent)
                                && let Ok(canon_parent) = fs::canonicalize(parent)
                                && canon_parent.is_dir()
                            {
                                targets.insert(canon_parent);
                            }
                            continue;
                        }
                        Err(_) if p.symlink_metadata().is_ok() => {
                            // Dangling symlink matched by shell glob expansion.
                            skipped_files += 1;
                            continue;
                        }
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!("cannot resolve repo path {}", p.display())
                            });
                        }
                    }
                }

                if recursive {
                    for dir in discover_recursive_targets(&p)? {
                        targets.insert(dir);
                    }
                } else {
                    let canon = fs::canonicalize(&p)
                        .with_context(|| format!("cannot resolve repo path {}", p.display()))?;
                    if !canon.is_dir() {
                        bail!("repo path {} is not a directory", canon.display());
                    }
                    targets.insert(canon);
                }
            }
        }
    }

    Ok(ResolvedApproveTargets {
        targets: targets.into_iter().collect(),
        skipped_files,
    })
}

struct CheckOutcome {
    report: ScanReport,
    ok: bool,
    hard_tamper_block: bool,
    header_lines: Vec<String>,
    summary: String,
    details: Vec<String>,
}

/// Changes to agent-taint since it was pinned at approval; `None` when not pinned or unchanged.
fn guard_changes(store: &ApprovalStore, home_override: Option<&Path>) -> Option<Vec<String>> {
    let approved = store.guards.as_ref()?;
    let home_buf;
    let home = match home_override {
        Some(h) => h,
        None => {
            home_buf = trusted_os_home_dir().ok()?;
            home_buf.as_path()
        }
    };
    let changed = guards::diff_with_allowlist(
        approved,
        &guards::snapshot(home),
        &store.allowed_guard_hashes,
    );
    (!changed.is_empty()).then_some(changed)
}

fn is_clean_zero_config_report(report: &ScanReport) -> bool {
    report.files.is_empty() && report.findings.is_empty()
}

fn evaluate_check(opts: &CheckOpts<'_>) -> Result<CheckOutcome> {
    evaluate_check_with_targets(opts, &[])
}

fn evaluate_check_with_targets(
    opts: &CheckOpts<'_>,
    extra_targets: &[PathBuf],
) -> Result<CheckOutcome> {
    let mut header_lines = Vec::new();
    let mut details = Vec::new();
    let mut report;
    let mut ok;
    let mut hard_tamper_block = false;
    let mut summary;

    if let Some(feed) = opts.policy_feed {
        report = scan_repo(opts.path)?;
        header_lines.push(format!(
            "\n[experimental] Checking against Slab policy feed: {feed}"
        ));
        let feed_state = opts.store_path.parent().map(|p| p.join("feed-seq.json"));
        let fetched = fetch_policy_feed(opts.slab_cfg, feed, opts.min_seq, feed_state.as_deref())?;
        header_lines.push(format!(
            "  fetched policy seq={} uri={}",
            fetched.seq, fetched.uri
        ));
        let violations = check_against_policy(&report, &fetched.policy);
        if violations.is_empty() {
            ok = true;
            summary = "  policy check: PASS".to_string();
        } else {
            ok = false;
            summary = format!("  policy check: FAIL ({} violation(s))", violations.len());
            for v in violations {
                details.push(format!("    - {v}"));
            }
        }
    } else {
        let canon_path = fs::canonicalize(opts.path)
            .with_context(|| format!("cannot resolve repo path {}", opts.path.display()))?;
        let mut checked_root: Option<PathBuf> = None;
        let mut loaded_store: Option<ApprovalStore> = None;

        if !opts.store_path.exists() {
            let org_root = resolve_org_check_root(&canon_path)?;
            let check_root = org_root.as_deref().unwrap_or(&canon_path);
            let candidate_report = scan_repo(check_root)?;
            match try_org_pins(check_root, &candidate_report, opts) {
                OrgPinOutcome::Approved { scope, version } => {
                    checked_root = Some(check_root.to_path_buf());
                    report = candidate_report;
                    ok = true;
                    summary = format!(
                        "Org-signed approval (gate-pins:v1, scope {scope}, v{version}): PASS ({} files verified)",
                        report.files.len()
                    );
                }
                OrgPinOutcome::Drifted {
                    scope,
                    version,
                    changes,
                } => {
                    report = candidate_report;
                    ok = false;
                    hard_tamper_block = true;
                    summary = format!(
                        "Org-signed approval (gate-pins:v1, scope {scope}, v{version}): FAIL ({} change(s) detected; no local store at {})",
                        changes.len(),
                        opts.store_path.display()
                    );
                    details.extend(changes.iter().map(format_file_change));
                }
                OrgPinOutcome::InvalidManifest(reason) => {
                    report = candidate_report;
                    ok = false;
                    hard_tamper_block = true;
                    summary = format!(
                        "Org-signed approval (gate-pins:v1): FAIL ({reason}; no local store at {})",
                        opts.store_path.display()
                    );
                }
                ref org_outcome @ (OrgPinOutcome::NotConfigured
                | OrgPinOutcome::ScopeNotPinned { .. }) => {
                    let gov = cloud_governance_for(check_root, opts)?;
                    if gov.lock_local_approvals {
                        if let OrgPinOutcome::ScopeNotPinned { version, .. } = org_outcome
                            && is_clean_zero_config_report(&candidate_report)
                        {
                            checked_root = Some(check_root.to_path_buf());
                            report = candidate_report;
                            ok = true;
                            summary = format!(
                                "Org-signed approval (gate-pins:v1, v{version}, org_locked): PASS (clean repository with 0 agent config files)"
                            );
                        } else {
                            report = candidate_report;
                            ok = false;
                            summary = format!(
                                "Cloud fleet policy: FAIL (local approvals locked; repo {} is not pinned in org-signed gate-pins:v1)",
                                report.repo_root
                            );
                            append_org_pin_diagnostics(org_outcome, &mut details);
                        }
                    } else if gov.managed_by_cloud && gov.gate_mode == CloudGateMode::Audit {
                        report = candidate_report;
                        ok = false;
                        summary = format!(
                            "Local approval: FAIL (no approval store at {}; run `agent-gate approve`)",
                            opts.store_path.display()
                        );
                    } else {
                        // Fall through to `load_verified` to produce the standard missing-store error.
                        let _ = load_verified(
                            opts.store_path,
                            opts.verify,
                            opts.gpg_signer,
                            opts.allowed_signers,
                            opts.principal,
                            opts.quiet,
                        )?;
                        unreachable!("load_verified must fail when store_path does not exist");
                    }
                }
            }
        } else {
            let store = load_verified(
                opts.store_path,
                opts.verify,
                opts.gpg_signer,
                opts.allowed_signers,
                opts.principal,
                opts.quiet,
            )?;
            let runtime_guard_err = guard_changes(&store, opts.home_override);

            match resolve_approved_root(&canon_path, &store)? {
                ApprovedRoot::NotApproved => {
                    if let Some(changed) = runtime_guard_err {
                        report = scan_repo(&canon_path)?;
                        ok = false;
                        hard_tamper_block = true;
                        summary = format!(
                            "Runtime guard: FAIL ({} change(s) to agent-taint since approval; run `agent-gate refresh-guards` after upgrading)",
                            changed.len()
                        );
                        details.extend(changed.into_iter().map(|c| format!("  ! {c}")));
                    } else {
                        let org_root = resolve_org_check_root(&canon_path)?;
                        let check_root = org_root.as_deref().unwrap_or(&canon_path);
                        let candidate_report = scan_repo(check_root)?;
                        let org_outcome = try_org_pins(check_root, &candidate_report, opts);
                        match org_outcome {
                            OrgPinOutcome::Approved { scope, version } => {
                                checked_root = Some(check_root.to_path_buf());
                                report = candidate_report;
                                ok = true;
                                summary = format!(
                                    "Org-signed approval (gate-pins:v1, scope {scope}, v{version}): PASS ({} files verified)",
                                    report.files.len()
                                );
                            }
                            OrgPinOutcome::Drifted {
                                scope,
                                version,
                                changes,
                            } => {
                                report = candidate_report;
                                ok = false;
                                hard_tamper_block = true;
                                summary = format!(
                                    "Org-signed approval (gate-pins:v1, scope {scope}, v{version}): FAIL ({} change(s) from org pin)",
                                    changes.len()
                                );
                                details.extend(changes.iter().map(format_file_change));
                            }
                            OrgPinOutcome::InvalidManifest(reason) => {
                                report = candidate_report;
                                ok = false;
                                hard_tamper_block = true;
                                summary = format!(
                                    "Org-signed approval (gate-pins:v1): FAIL ({reason})"
                                );
                            }
                            OrgPinOutcome::NotConfigured
                            | OrgPinOutcome::ScopeNotPinned { .. } => {
                                let gov = cloud_governance_for(check_root, opts)?;
                                if let OrgPinOutcome::ScopeNotPinned { version, .. } = org_outcome
                                    && gov.lock_local_approvals
                                    && is_clean_zero_config_report(&candidate_report)
                                {
                                    checked_root = Some(check_root.to_path_buf());
                                    report = candidate_report;
                                    ok = true;
                                    summary = format!(
                                        "Org-signed approval (gate-pins:v1, v{version}, org_locked): PASS (clean repository with 0 agent config files)"
                                    );
                                } else {
                                    report = if check_root == canon_path {
                                        candidate_report
                                    } else {
                                        scan_repo(&canon_path)?
                                    };
                                    ok = false;
                                    summary = if gov.lock_local_approvals {
                                        format!(
                                            "Cloud fleet policy: FAIL (local approvals locked; repo {} must be pinned in org-signed gate-pins:v1)",
                                            report.repo_root
                                        )
                                    } else {
                                        format!(
                                            "Local approval: FAIL (repo {} not approved in {}; run `agent-gate approve`)",
                                            report.repo_root,
                                            opts.store_path.display()
                                        )
                                    };
                                    append_org_pin_diagnostics(&org_outcome, &mut details);
                                }
                            }
                        }
                    }
                }
                ApprovedRoot::NestedGitRepo {
                    nested_root,
                    ancestor,
                } => {
                    report = scan_repo(&nested_root)?;
                    if let Some(changed) = runtime_guard_err {
                        ok = false;
                        hard_tamper_block = true;
                        summary = format!(
                            "Runtime guard: FAIL ({} change(s) to agent-taint since approval; run `agent-gate refresh-guards` after upgrading)",
                            changed.len()
                        );
                        details.extend(changed.into_iter().map(|c| format!("  ! {c}")));
                    } else {
                        let org_outcome = try_org_pins(&nested_root, &report, opts);
                        match org_outcome {
                            OrgPinOutcome::Approved { scope, version } => {
                                checked_root = Some(nested_root);
                                ok = true;
                                summary = format!(
                                    "Org-signed approval (gate-pins:v1, scope {scope}, v{version}): PASS ({} files verified)",
                                    report.files.len()
                                );
                            }
                            OrgPinOutcome::Drifted {
                                scope,
                                version,
                                changes,
                            } => {
                                ok = false;
                                hard_tamper_block = true;
                                summary = format!(
                                    "Org-signed approval (gate-pins:v1, scope {scope}, v{version}): FAIL ({} change(s) from org pin)",
                                    changes.len()
                                );
                                details.extend(changes.iter().map(format_file_change));
                            }
                            OrgPinOutcome::InvalidManifest(reason) => {
                                ok = false;
                                hard_tamper_block = true;
                                summary = format!(
                                    "Org-signed approval (gate-pins:v1): FAIL ({reason})"
                                );
                            }
                            OrgPinOutcome::NotConfigured
                            | OrgPinOutcome::ScopeNotPinned { .. } => {
                                let gov = cloud_governance_for(&nested_root, opts)?;
                                if let OrgPinOutcome::ScopeNotPinned { version, .. } = org_outcome
                                    && gov.lock_local_approvals
                                    && is_clean_zero_config_report(&report)
                                {
                                    checked_root = Some(nested_root);
                                    ok = true;
                                    summary = format!(
                                        "Org-signed approval (gate-pins:v1, v{version}, org_locked): PASS (clean nested repository with 0 agent config files)"
                                    );
                                } else {
                                    ok = false;
                                    summary = if gov.lock_local_approvals {
                                        format!(
                                            "Cloud fleet policy: FAIL (local approvals locked; nested repo {} must be pinned in org-signed gate-pins:v1)",
                                            nested_root.display()
                                        )
                                    } else {
                                        format!(
                                            "Local approval: FAIL ({} is a nested git repository inside approved {}; run `agent-gate approve {}`)",
                                            nested_root.display(),
                                            ancestor.display(),
                                            nested_root.display()
                                        )
                                    };
                                    append_org_pin_diagnostics(&org_outcome, &mut details);
                                }
                            }
                        }
                    }
                }
                ApprovedRoot::SubdirHasConfigs {
                    subdir,
                    ancestor,
                    files,
                } => {
                    report = scan_repo(&subdir)?;
                    if let Some(changed) = runtime_guard_err {
                        ok = false;
                        hard_tamper_block = true;
                        summary = format!(
                            "Runtime guard: FAIL ({} change(s) to agent-taint since approval; run `agent-gate refresh-guards` after upgrading)",
                            changed.len()
                        );
                        details.extend(changed.into_iter().map(|c| format!("  ! {c}")));
                    } else {
                        let org_outcome = try_org_pins(&subdir, &report, opts);
                        match org_outcome {
                            OrgPinOutcome::Approved { scope, version } => {
                                checked_root = Some(subdir);
                                ok = true;
                                summary = format!(
                                    "Org-signed approval (gate-pins:v1, scope {scope}, v{version}): PASS ({} files verified)",
                                    report.files.len()
                                );
                            }
                            OrgPinOutcome::Drifted {
                                scope,
                                version,
                                changes,
                            } => {
                                ok = false;
                                hard_tamper_block = true;
                                summary = format!(
                                    "Org-signed approval (gate-pins:v1, scope {scope}, v{version}): FAIL ({} change(s) from org pin)",
                                    changes.len()
                                );
                                details.extend(changes.iter().map(format_file_change));
                            }
                            OrgPinOutcome::InvalidManifest(reason) => {
                                ok = false;
                                hard_tamper_block = true;
                                summary = format!(
                                    "Org-signed approval (gate-pins:v1): FAIL ({reason})"
                                );
                            }
                            OrgPinOutcome::NotConfigured
                            | OrgPinOutcome::ScopeNotPinned { .. } => {
                                ok = false;
                                summary = format!(
                                    "Local approval: FAIL (subdir {} inside approved {} contains unapproved agent config(s): {}; run `agent-gate approve {}`)",
                                    subdir.display(),
                                    ancestor.display(),
                                    files.join(", "),
                                    subdir.display()
                                );
                                append_org_pin_diagnostics(&org_outcome, &mut details);
                            }
                        }
                    }
                }
                ApprovedRoot::Approved { root, approval } => {
                    report = scan_repo(&root)?;
                    if let Some(changed) = runtime_guard_err {
                        ok = false;
                        hard_tamper_block = true;
                        summary = format!(
                            "Runtime guard: FAIL ({} change(s) to agent-taint since approval; run `agent-gate refresh-guards` after upgrading)",
                            changed.len()
                        );
                        details.extend(changed.into_iter().map(|c| format!("  ! {c}")));
                    } else {
                        let gov = cloud_governance_for(&root, opts)?;
                        let org_outcome = try_org_pins(&root, &report, opts);
                        match org_outcome {
                            OrgPinOutcome::Approved { scope, version } => {
                                checked_root = Some(root.clone());
                                ok = true;
                                summary = format!(
                                    "Org-signed approval (gate-pins:v1, scope {scope}, v{version}): PASS ({} files verified)",
                                    report.files.len()
                                );
                            }
                            OrgPinOutcome::Drifted {
                                ref scope,
                                version,
                                ref changes,
                            } => {
                                ok = false;
                                hard_tamper_block = true;
                                summary = format!(
                                    "Org-signed approval (gate-pins:v1, scope {scope}, v{version}): FAIL ({} change(s) from org pin; local approval cannot override)",
                                    changes.len()
                                );
                                details.extend(changes.iter().map(format_file_change));
                            }
                            OrgPinOutcome::InvalidManifest(ref reason) => {
                                ok = false;
                                hard_tamper_block = true;
                                summary = format!(
                                    "Org-signed approval (gate-pins:v1): FAIL ({reason})"
                                );
                            }
                            OrgPinOutcome::NotConfigured | OrgPinOutcome::ScopeNotPinned { .. } => {
                                if gov.lock_local_approvals {
                                    if let OrgPinOutcome::ScopeNotPinned { version, .. } =
                                        org_outcome
                                        && is_clean_zero_config_report(&report)
                                    {
                                        checked_root = Some(root.clone());
                                        ok = true;
                                        summary = format!(
                                            "Org-signed approval (gate-pins:v1, v{version}, org_locked): PASS (clean repository with 0 agent config files)"
                                        );
                                    } else {
                                        ok = false;
                                        summary = format!(
                                            "Cloud fleet policy: FAIL (local approvals locked; repo {} is not pinned in org-signed gate-pins:v1)",
                                            report.repo_root
                                        );
                                        append_org_pin_diagnostics(&org_outcome, &mut details);
                                    }
                                } else {
                                    let diff = diff_against_approval(&report, approval);
                                    if diff.is_clean() {
                                        checked_root = Some(root.clone());
                                        ok = true;
                                        summary = format!(
                                            "Local approval ({}): PASS ({} files verified)",
                                            opts.verify,
                                            report.files.len()
                                        );
                                    } else {
                                        ok = false;
                                        summary = format!(
                                            "Local approval ({}): FAIL ({} change(s) detected)",
                                            opts.verify,
                                            diff.changes.len()
                                        );
                                        details.extend(diff.changes.iter().map(format_file_change));
                                        append_org_pin_diagnostics(&org_outcome, &mut details);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            loaded_store = Some(store);
        }

        // When invoked as a PreToolUse hook with tool target paths inside the checked workspace,
        // verify those subdirectories so newly appeared `.git` repos or unapproved nested
        // `CLAUDE.md` dirs cannot be read while `cwd` remains at the parent workspace root
        // (applies regardless of whether the parent passed via local store, org-pins, or org_locked 0-config).
        if ok
            && !extra_targets.is_empty()
            && let Some(root) = checked_root
        {
            let mut effective_store = loaded_store.unwrap_or_else(|| ApprovalStore {
                version: 1,
                ..Default::default()
            });
            let root_key = root.to_string_lossy().to_string();
            effective_store
                .repos
                .entry(root_key)
                .or_insert_with(|| RepoApproval {
                    approved_at_unix: 0,
                    sign_mode: opts.verify,
                    files: report.files.clone(),
                    permissions: Default::default(),
                });

            let target_dirs = resolve_scoped_target_dirs(&canon_path, &root, extra_targets);
            let mut verified_roots = BTreeSet::new();
            verified_roots.insert(root.clone());

            for target_dir in target_dirs {
                match resolve_approved_root(&target_dir, &effective_store)? {
                    ApprovedRoot::NotApproved => {}
                    ApprovedRoot::NestedGitRepo {
                        nested_root,
                        ancestor,
                    } => {
                        let sub_rep = scan_repo(&nested_root)?;
                        let org_outcome = try_org_pins(&nested_root, &sub_rep, opts);
                        match org_outcome {
                            OrgPinOutcome::Approved { .. } => {}
                            OrgPinOutcome::Drifted {
                                scope,
                                version,
                                changes,
                            } => {
                                report = sub_rep;
                                ok = false;
                                hard_tamper_block = true;
                                summary = format!(
                                    "Org-signed approval (gate-pins:v1, scope {scope}, v{version}): FAIL ({} change(s) from org pin in {})",
                                    changes.len(),
                                    nested_root.display()
                                );
                                details.extend(changes.iter().map(format_file_change));
                                break;
                            }
                            OrgPinOutcome::InvalidManifest(reason) => {
                                report = sub_rep;
                                ok = false;
                                hard_tamper_block = true;
                                summary = format!(
                                    "Org-signed approval (gate-pins:v1): FAIL ({reason})"
                                );
                                break;
                            }
                            OrgPinOutcome::NotConfigured
                            | OrgPinOutcome::ScopeNotPinned { .. } => {
                                let sub_gov = cloud_governance_for(&nested_root, opts)?;
                                if matches!(org_outcome, OrgPinOutcome::ScopeNotPinned { .. })
                                    && sub_gov.lock_local_approvals
                                    && is_clean_zero_config_report(&sub_rep)
                                {
                                    continue;
                                }
                                report = sub_rep;
                                ok = false;
                                summary = if sub_gov.lock_local_approvals {
                                    format!(
                                        "Cloud fleet policy: FAIL (local approvals locked; nested repo {} must be pinned in org-signed gate-pins:v1)",
                                        nested_root.display()
                                    )
                                } else {
                                    format!(
                                        "Local approval: FAIL ({} is a nested git repository inside approved {}; run `agent-gate approve {}`)",
                                        nested_root.display(),
                                        ancestor.display(),
                                        nested_root.display()
                                    )
                                };
                                append_org_pin_diagnostics(&org_outcome, &mut details);
                                break;
                            }
                        }
                    }
                    ApprovedRoot::SubdirHasConfigs {
                        subdir,
                        ancestor,
                        files,
                    } => {
                        let sub_rep = scan_repo(&subdir)?;
                        let org_outcome = try_org_pins(&subdir, &sub_rep, opts);
                        match org_outcome {
                            OrgPinOutcome::Approved { .. } => {}
                            OrgPinOutcome::Drifted {
                                scope,
                                version,
                                changes,
                            } => {
                                report = sub_rep;
                                ok = false;
                                hard_tamper_block = true;
                                summary = format!(
                                    "Org-signed approval (gate-pins:v1, scope {scope}, v{version}): FAIL ({} change(s) from org pin in {})",
                                    changes.len(),
                                    subdir.display()
                                );
                                details.extend(changes.iter().map(format_file_change));
                                break;
                            }
                            OrgPinOutcome::InvalidManifest(reason) => {
                                report = sub_rep;
                                ok = false;
                                hard_tamper_block = true;
                                summary = format!(
                                    "Org-signed approval (gate-pins:v1): FAIL ({reason})"
                                );
                                break;
                            }
                            OrgPinOutcome::NotConfigured
                            | OrgPinOutcome::ScopeNotPinned { .. } => {
                                report = sub_rep;
                                ok = false;
                                summary = format!(
                                    "Local approval: FAIL (subdir {} inside approved {} contains unapproved agent config(s): {}; run `agent-gate approve {}`)",
                                    subdir.display(),
                                    ancestor.display(),
                                    files.join(", "),
                                    subdir.display()
                                );
                                append_org_pin_diagnostics(&org_outcome, &mut details);
                                break;
                            }
                        }
                    }
                    ApprovedRoot::Approved {
                        root: sub_root,
                        approval: sub_approval,
                    } => {
                        if verified_roots.insert(sub_root.clone()) {
                            let sub_rep = scan_repo(&sub_root)?;
                            let sub_gov = cloud_governance_for(&sub_root, opts)?;
                            let org_outcome = try_org_pins(&sub_root, &sub_rep, opts);
                            match org_outcome {
                                OrgPinOutcome::Approved { .. } => {}
                                OrgPinOutcome::Drifted {
                                    ref scope,
                                    version,
                                    ref changes,
                                } => {
                                    report = sub_rep;
                                    ok = false;
                                    hard_tamper_block = true;
                                    summary = format!(
                                        "Org-signed approval (gate-pins:v1, scope {scope}, v{version}): FAIL ({} change(s) from org pin in {}; local approval cannot override)",
                                        changes.len(),
                                        sub_root.display()
                                    );
                                    details.extend(changes.iter().map(format_file_change));
                                    break;
                                }
                                OrgPinOutcome::InvalidManifest(ref reason) => {
                                    report = sub_rep;
                                    ok = false;
                                    hard_tamper_block = true;
                                    summary = format!(
                                        "Org-signed approval (gate-pins:v1): FAIL ({reason})"
                                    );
                                    break;
                                }
                                OrgPinOutcome::NotConfigured
                                | OrgPinOutcome::ScopeNotPinned { .. } => {
                                    if sub_gov.lock_local_approvals {
                                        if matches!(
                                            org_outcome,
                                            OrgPinOutcome::ScopeNotPinned { .. }
                                        ) && is_clean_zero_config_report(&sub_rep)
                                        {
                                            continue;
                                        }
                                        report = sub_rep;
                                        ok = false;
                                        summary = format!(
                                            "Cloud fleet policy: FAIL (local approvals locked; nested repo {} is not pinned in org-signed gate-pins:v1)",
                                            sub_root.display()
                                        );
                                        append_org_pin_diagnostics(&org_outcome, &mut details);
                                        break;
                                    }
                                    let diff = diff_against_approval(&sub_rep, sub_approval);
                                    if !diff.is_clean() {
                                        report = sub_rep;
                                        ok = false;
                                        summary = format!(
                                            "Local approval ({}): FAIL ({} change(s) detected in {})",
                                            opts.verify,
                                            diff.changes.len(),
                                            sub_root.display()
                                        );
                                        details.extend(diff.changes.iter().map(format_file_change));
                                        append_org_pin_diagnostics(&org_outcome, &mut details);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(CheckOutcome {
        report,
        ok,
        hard_tamper_block,
        header_lines,
        summary,
        details,
    })
}

fn run_check(opts: &CheckOpts<'_>) -> Result<bool> {
    let outcome = evaluate_check(opts)?;

    if !opts.quiet {
        let st = Style::stdout();
        let prev = peek_previous_repo_approval(opts.store_path, &outcome.report.repo_root);
        print_scan_report(&outcome.report, prev.as_ref(), opts.verbose);
        println!();
        println!("{}", st.section("Verification Verdict"));
        for line in &outcome.header_lines {
            println!("  {line}");
        }
        let icon = if outcome.ok {
            st.green("✓")
        } else {
            st.red_bold("✗")
        };
        println!("  {icon} {}", st.bold(&outcome.summary));
        for d in &outcome.details {
            println!("  {d}");
        }
    } else if !outcome.ok {
        eprintln!("{}", outcome.summary);
        for d in &outcome.details {
            eprintln!("{d}");
        }
    }

    if opts.record {
        let w = opts
            .wallet
            .context("--wallet <wallet|budget.json> is required with --record")?;
        let verdict = if outcome.ok { "pass" } else { "fail" };
        if !opts.quiet {
            println!("\n[experimental] Recording immutable boot attestation to Slab...");
        }
        let uri =
            record_boot_attestation(opts.slab_cfg, w, &outcome.report, opts.policy_feed, verdict)?;
        if !opts.quiet {
            println!("  attestation: {uri}");
        }
    }

    Ok(outcome.ok)
}

fn read_hook_payload() -> Value {
    if io::stdin().is_terminal() {
        return Value::Null;
    }
    let mut buf = String::new();
    if io::stdin().read_to_string(&mut buf).is_err() || buf.trim().is_empty() {
        return Value::Null;
    }
    serde_json::from_str(&buf).unwrap_or(Value::Null)
}

fn extract_hook_repo_path(payload: &Value) -> PathBuf {
    for key in ["cwd", "directory"] {
        if let Some(cwd) = payload.get(key).and_then(|v| v.as_str())
            && !cwd.is_empty()
        {
            return PathBuf::from(cwd);
        }
    }
    for key in ["workspacePaths", "workspace_roots"] {
        if let Some(first) = payload
            .get(key)
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.first())
            .and_then(|v| v.as_str())
            && !first.is_empty()
        {
            return PathBuf::from(first);
        }
    }
    PathBuf::from(".")
}

fn append_gate_audit(store_path: &Path, harness: HookHarness, path: &Path, msg: &str) {
    let audit_path = store_path
        .parent()
        .map(|p| p.join("audit.jsonl"))
        .unwrap_or_else(|| PathBuf::from("audit.jsonl"));
    if let Some(parent) = audit_path.parent() {
        let _ = fs::create_dir_all(parent);
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let entry = json!({
        "ts_unix": now_unix(),
        "harness": format!("{harness:?}").to_lowercase(),
        "path": path.to_string_lossy(),
        "audit_only": true,
        "message": msg,
    });
    if let Ok(line) = serde_json::to_string(&entry)
        && let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&audit_path)
    {
        let _ = writeln!(f, "{line}");
        let _ = fs::set_permissions(&audit_path, fs::Permissions::from_mode(0o600));
    }
}

fn extract_hook_target_paths(payload: &Value) -> Vec<PathBuf> {
    let raw_candidate = payload
        .get("tool_input")
        .or_else(|| payload.get("toolInput"))
        .or_else(|| payload.get("parameters"))
        .or_else(|| payload.get("arguments"))
        .or_else(|| payload.get("args"))
        .or_else(|| payload.get("input"));
    let parsed_str_obj: Option<Value>;
    let tool_args = match raw_candidate {
        Some(Value::Object(_)) => raw_candidate,
        Some(Value::String(s)) => {
            parsed_str_obj = serde_json::from_str::<Value>(s).ok();
            parsed_str_obj.as_ref().filter(|v| v.is_object())
        }
        _ => None,
    };

    let Some(args) = tool_args else {
        return Vec::new();
    };

    let mut raw_strings: Vec<&str> = Vec::new();
    for key in [
        "file_path",
        "filePath",
        "file",
        "path",
        "Path",
        "SearchPath",
        "SearchDirectory",
        "DirectoryPath",
        "AbsolutePath",
        "TargetFile",
        "notebook_path",
        "directory",
        "dir",
        "cwd",
        "workdir",
        "working_directory",
        "WorkingDirectory",
    ] {
        if let Some(s) = args.get(key).and_then(|v| v.as_str()) {
            raw_strings.push(s);
        }
    }
    for key in ["paths", "files", "file_paths"] {
        if let Some(arr) = args.get(key).and_then(|v| v.as_array()) {
            for elem in arr {
                if let Some(s) = elem.as_str() {
                    raw_strings.push(s);
                }
            }
        }
    }

    let trusted_home = trusted_os_home_dir().ok();
    let mut out = Vec::new();
    for raw in raw_strings {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.contains("://") {
            continue;
        }
        let expanded = if let Some(rest) = trimmed.strip_prefix("~/")
            && let Some(ref home) = trusted_home
        {
            home.join(rest)
        } else {
            PathBuf::from(trimmed)
        };
        if !out.contains(&expanded) {
            out.push(expanded);
        }
    }
    out
}

/// Resolve tool target paths (files, directories, globs, or not-yet-created files) into unique
/// canonicalized existing directories strictly inside `approved_root`.
fn resolve_scoped_target_dirs(
    canon_cwd: &Path,
    approved_root: &Path,
    extra_targets: &[PathBuf],
) -> Vec<PathBuf> {
    let mut dirs = BTreeSet::new();
    for raw in extra_targets {
        let joined = if raw.is_absolute() {
            raw.clone()
        } else {
            canon_cwd.join(raw)
        };
        // Walk up ancestors to find the deepest existing non-glob directory on disk.
        for anc in joined.ancestors() {
            if anc.as_os_str().is_empty() {
                break;
            }
            let s = anc.to_string_lossy();
            if s.contains('*') || s.contains('?') || s.contains('[') {
                continue;
            }
            if let Ok(meta) = fs::metadata(anc) {
                let dir_cand = if meta.is_dir() {
                    Some(anc)
                } else {
                    anc.parent()
                };
                if let Some(d) = dir_cand
                    && let Ok(canon_dir) = fs::canonicalize(d)
                    && canon_dir != canon_cwd
                    && canon_dir != approved_root
                    && canon_dir.starts_with(approved_root)
                {
                    dirs.insert(canon_dir);
                }
                break;
            }
        }
    }
    dirs.into_iter().collect()
}

/// True when a check failure is a non-tamper repo approval/drift gap that may be downgraded to
/// an audit log entry under Ed25519-signed `gate_mode: "audit"` (runtime guard tampering,
/// org-pinned repo/global file drift, and cryptographic manifest signature failures always stay hard-blocked).
fn is_auditable_repo_drift_outcome(outcome: &CheckOutcome) -> bool {
    !outcome.hard_tamper_block
        && !outcome.summary.starts_with("Runtime guard: FAIL")
        && !outcome.summary.starts_with("Org-signed approval (gate-pins:v1")
}

fn cloud_audit_mode_for_hook(opts: &CheckOpts<'_>, repo_path: &Path) -> bool {
    let Some(cfg_path) = opts.cloud_config_path else {
        return false;
    };
    evaluate_cloud_enrollment_for_repo(repo_path, cfg_path)
        .map(|g| g.managed_by_cloud && g.gate_mode == CloudGateMode::Audit)
        .unwrap_or(false)
}

fn format_hook_response(
    harness: HookHarness,
    payload: &Value,
    failure_msg: Option<&str>,
) -> (Option<String>, Option<String>, ExitCode) {
    match harness {
        HookHarness::Claude | HookHarness::Opencode => match failure_msg {
            None => (None, None, ExitCode::SUCCESS),
            Some(msg) => (None, Some(msg.to_string()), ExitCode::from(2)),
        },
        HookHarness::Codex => match failure_msg {
            None => (Some("{}".to_string()), None, ExitCode::SUCCESS),
            Some(msg) => (
                Some(
                    json!({
                        "hookSpecificOutput": {
                            "hookEventName": "PreToolUse",
                            "permissionDecision": "deny",
                            "permissionDecisionReason": msg,
                        }
                    })
                    .to_string(),
                ),
                Some(msg.to_string()),
                ExitCode::from(2),
            ),
        },
        HookHarness::Gemini => match failure_msg {
            None => (Some("{}".to_string()), None, ExitCode::SUCCESS),
            Some(msg) => (
                Some(
                    json!({
                        "decision": "deny",
                        "reason": msg,
                    })
                    .to_string(),
                ),
                Some(msg.to_string()),
                ExitCode::from(2),
            ),
        },
        HookHarness::Cursor => match failure_msg {
            None => (
                Some(json!({ "permission": "allow", "decision": "allow" }).to_string()),
                None,
                ExitCode::SUCCESS,
            ),
            Some(msg) => (
                Some(
                    json!({
                        "permission": "deny",
                        "decision": "deny",
                        "reason": msg,
                        "user_message": msg,
                        "agent_message": msg,
                    })
                    .to_string(),
                ),
                None,
                ExitCode::from(2),
            ),
        },
        HookHarness::Vscode => match failure_msg {
            None => (
                Some(json!({ "permissionDecision": "allow" }).to_string()),
                None,
                ExitCode::SUCCESS,
            ),
            Some(msg) => (
                Some(
                    json!({
                        "permissionDecision": "deny",
                        "permissionDecisionReason": msg
                    })
                    .to_string(),
                ),
                None,
                ExitCode::SUCCESS,
            ),
        },
        HookHarness::Agy => {
            let event = payload
                .get("hookEventName")
                .and_then(|v| v.as_str())
                .unwrap_or("PreToolUse");
            let out = match (event, failure_msg) {
                ("PreToolUse", None) => json!({ "decision": "allow" }),
                ("PreToolUse", Some(reason)) => json!({ "decision": "deny", "reason": reason }),
                ("PreInvocation", None) => json!({}),
                ("PreInvocation", Some(msg)) => json!({
                    "injectSteps": [{ "errorMessage": { "userMessage": msg } }],
                    "terminationBehavior": "terminate"
                }),
                (_, None) => json!({}),
                (_, Some(msg)) => json!({
                    "injectSteps": [{ "errorMessage": { "userMessage": msg } }]
                }),
            };
            (Some(out.to_string()), None, ExitCode::SUCCESS)
        }
    }
}

fn run_hook(harness: HookHarness, opts: &CheckOpts<'_>, audit: bool) -> ExitCode {
    let payload = read_hook_payload();
    let repo_path = extract_hook_repo_path(&payload);
    let target_paths = extract_hook_target_paths(&payload);
    let check_opts = CheckOpts {
        path: &repo_path,
        store_path: opts.store_path,
        org_pins_path: opts.org_pins_path,
        cloud_config_path: opts.cloud_config_path,
        org_pubkey: opts.org_pubkey,
        home_override: opts.home_override,
        verify: opts.verify,
        gpg_signer: opts.gpg_signer,
        allowed_signers: opts.allowed_signers,
        principal: opts.principal,
        policy_feed: opts.policy_feed,
        min_seq: opts.min_seq,
        record: false,
        wallet: None,
        quiet: true,
        verbose: false,
        slab_cfg: opts.slab_cfg,
    };

    let mut can_cloud_audit = false;
    let mut failure_msg: Option<String> =
        match evaluate_check_with_targets(&check_opts, &target_paths) {
            Ok(outcome) if outcome.ok => None,
            Ok(outcome) => {
                can_cloud_audit = is_auditable_repo_drift_outcome(&outcome)
                    && cloud_audit_mode_for_hook(&check_opts, &repo_path);
                let mut msg = format!("agent-gate: BLOCKED — {}", outcome.summary.trim());
                if !outcome.details.is_empty() {
                    msg.push('\n');
                    msg.push_str(&outcome.details.join("\n"));
                }
                Some(msg)
            }
            Err(e) => Some(format!("agent-gate: BLOCKED — {e:#}")),
        };

    if (audit || can_cloud_audit)
        && let Some(msg) = failure_msg.take()
    {
        append_gate_audit(opts.store_path, harness, &repo_path, &msg);
    }

    let (stdout_line, stderr_line, code) =
        format_hook_response(harness, &payload, failure_msg.as_deref());
    if let Some(out) = stdout_line {
        println!("{out}");
    }
    if let Some(err) = stderr_line {
        eprintln!("{err}");
    }
    code
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
struct AuditLogEntry {
    #[serde(default)]
    phase: String,
    #[serde(default)]
    mcp_server: Option<String>,
    #[serde(default)]
    target_host: Option<String>,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    detail: Option<String>,
    #[serde(default)]
    skill: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
struct SuggestedFileManifest {
    file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    skill: Option<String>,
    scope: permissions::GrantScope,
    file_exists: bool,
    already_declared: bool,
    applied: bool,
    audit_events: usize,
    permissions: permissions::DeclaredPermissions,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    skipped: Vec<String>,
    yaml: String,
}

#[derive(Default)]
struct PermCandidateBucket {
    audit_events: usize,
    tools: BTreeSet<String>,
    destinations: BTreeSet<String>,
    mcps: BTreeSet<String>,
    gh_api: BTreeSet<String>,
    skipped: BTreeSet<String>,
}

impl PermCandidateBucket {
    fn seed_existing(&mut self, existing: Option<&permissions::DeclaredPermissions>) {
        let Some(p) = existing else {
            return;
        };
        self.tools.extend(p.tools.iter().cloned());
        self.destinations.extend(p.destinations.iter().cloned());
        self.mcps.extend(p.mcps.iter().cloned());
        self.gh_api.extend(p.gh_api.iter().cloned());
    }

    fn add_tool(&mut self, raw: &str) {
        if is_mutating_or_ask_tool_prefix(raw) {
            self.skipped.insert(format!(
                "tool `{raw}`: mutating/high-impact command excluded from auto-allow manifest"
            ));
            return;
        }
        match permissions::validate_tool_command_entry(raw) {
            Ok(v) => {
                self.tools.insert(v);
            }
            Err(why) => {
                self.skipped.insert(format!("tool `{raw}`: {why}"));
            }
        }
    }

    fn add_destination(&mut self, raw: &str) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        let host_check = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("http://"))
            .unwrap_or(trimmed)
            .split(['/', ':'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(
            host_check.as_str(),
            "localhost"
                | "127.0.0.1"
                | "::1"
                | "[::1]"
                | "example.com"
                | "example.org"
                | "example.net"
        ) {
            return;
        }
        match permissions::validate_destination_entry(trimmed) {
            Ok(v) => {
                self.destinations.insert(v);
            }
            Err(why) => {
                self.skipped
                    .insert(format!("destination `{trimmed}`: {why}"));
            }
        }
    }

    fn add_mcp(&mut self, raw: &str) {
        match permissions::validate_mcp_entry(raw) {
            Ok(v) => {
                self.mcps.insert(v);
            }
            Err(why) => {
                self.skipped.insert(format!("mcp `{raw}`: {why}"));
            }
        }
    }

    fn add_gh_api(&mut self, raw: &str) {
        match permissions::validate_gh_api_entry(raw) {
            Ok(v) => {
                self.gh_api.insert(v);
            }
            Err(why) => {
                self.skipped.insert(format!("gh_api `{raw}`: {why}"));
            }
        }
    }
}

fn is_mutating_or_ask_tool_prefix(cmd: &str) -> bool {
    let lower = cmd.trim().to_ascii_lowercase();
    const EXCLUDED_PREFIXES: &[&str] = &[
        "git push",
        "git reset --hard",
        "git clean -f",
        "gh pr create",
        "gh pr merge",
        "gh issue create",
        "gh release create",
        "kubectl apply",
        "kubectl delete",
        "kubectl patch",
        "kubectl edit",
        "kubectl scale",
        "kubectl rollout",
        "helm install",
        "helm upgrade",
        "helm uninstall",
        "helm delete",
        "terraform apply",
        "terraform destroy",
        "ansible-playbook",
        "npm publish",
        "npm install",
        "npm i",
        "npm add",
        "pnpm add",
        "yarn add",
        "bun add",
        "pip install",
        "pip3 install",
        "cargo publish",
        "cargo install",
    ];
    if EXCLUDED_PREFIXES
        .iter()
        .any(|p| lower == *p || lower.starts_with(&format!("{p} ")))
    {
        return true;
    }
    matches!(
        lower.split_whitespace().next().unwrap_or(""),
        "rm" | "mv"
            | "chmod"
            | "chown"
            | "dd"
            | "shred"
            | "truncate"
            | "kill"
            | "pkill"
            | "mkfs"
            | "shutdown"
            | "reboot"
    )
}

fn narrow_url_to_destination_candidate(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let clean = rest
        .split(['?', '#'])
        .next()
        .unwrap_or(rest)
        .trim_end_matches([')', ']', '>', ',', ';', '.', '\'', '"', '`', '/']);
    if clean.is_empty() || clean.contains('@') {
        return None;
    }
    let (host_port, subpath) = match clean.split_once('/') {
        Some((hp, p)) => (hp, Some(p)),
        None => (clean, None),
    };
    let host_only = host_port.split(':').next().unwrap_or("").to_ascii_lowercase();
    if !host_only.contains('.') || host_only.starts_with('.') {
        return None;
    }
    let is_multi_tenant = matches!(
        host_only.as_str(),
        "raw.githubusercontent.com"
            | "github.com"
            | "gitlab.com"
            | "bitbucket.org"
            | "gist.githubusercontent.com"
            | "api.github.com"
            | "s3.amazonaws.com"
            | "storage.googleapis.com"
            | "cdn.jsdelivr.net"
            | "unpkg.com"
    );
    if !is_multi_tenant {
        return Some(host_port.to_ascii_lowercase());
    }
    let segs: Vec<&str> = subpath?
        .split('/')
        .filter(|s| {
            !s.is_empty()
                && *s != "."
                && *s != ".."
                && !s.contains(['<', '>', '{', '}', '$', '*'])
        })
        .collect();
    if segs.is_empty() {
        return None;
    }
    if host_only == "api.github.com" {
        if matches!(segs[0], "repos" | "orgs" | "users") && segs.len() >= 2 {
            return Some(format!(
                "{}/{}/{}",
                host_port.to_ascii_lowercase(),
                segs[0],
                segs[1]
            ));
        }
        return None;
    }
    if segs[0].starts_with('@') && segs.len() >= 2 {
        return Some(format!(
            "{}/{}/{}",
            host_port.to_ascii_lowercase(),
            segs[0],
            segs[1]
        ));
    }
    Some(format!("{}/{}", host_port.to_ascii_lowercase(), segs[0]))
}

fn extract_static_skill_candidates(
    markdown: &str,
    profile: &scanner::SkillProfile,
    bucket: &mut PermCandidateBucket,
) {
    let lower = markdown.to_ascii_lowercase();
    const SAFE_TWO_WORD_CLIS: &[&str] = &[
        "kubectl get",
        "kubectl logs",
        "kubectl describe",
        "kubectl top",
        "kubectl explain",
        "helm list",
        "helm status",
        "helm get",
        "helm history",
        "docker ps",
        "docker logs",
        "podman ps",
        "podman logs",
    ];
    for pat in SAFE_TWO_WORD_CLIS {
        if lower.contains(pat) {
            bucket.add_tool(pat);
        }
    }
    for cli in &profile.clis {
        if matches!(cli.as_str(), "gdg" | "psql") {
            bucket.add_tool(cli);
        }
    }

    // Extract explicit `mcp__<server>__<tool>` references from frontmatter `tools:` or body prose.
    for raw_tok in markdown.split(|c: char| {
        c.is_whitespace() || matches!(c, ',' | '`' | '\'' | '"' | '(' | ')' | '[' | ']')
    }) {
        if let Some(rest) = raw_tok.strip_prefix("mcp__") {
            let srv = rest.split("__").next().unwrap_or("");
            if !srv.is_empty() {
                bucket.add_mcp(srv);
            }
        }
    }

    // Extract full URLs (preserving owner/org subpath on multi-tenant hosts).
    let mut tracked_multi_hosts = BTreeSet::new();
    for scheme in ["https://", "http://"] {
        let mut rest = markdown;
        while let Some(idx) = rest.find(scheme) {
            let slice = &rest[idx..];
            let end = slice
                .find(|c: char| c.is_whitespace() || matches!(c, ')' | ']' | '>' | '\'' | '"' | '`'))
                .unwrap_or(slice.len());
            let raw_url = &slice[..end];
            if let Some(dest) = narrow_url_to_destination_candidate(raw_url) {
                if let Some((h, _)) = dest.split_once('/') {
                    tracked_multi_hosts.insert(h.to_string());
                }
                bucket.add_destination(&dest);
            }
            rest = &slice[scheme.len()..];
        }
    }
    for host in &profile.hosts {
        if !tracked_multi_hosts.contains(&host.to_ascii_lowercase()) {
            bucket.add_destination(host);
        }
    }

    // Extract read-only `gh api repos/<org>/<repo>` or `gh api orgs/<org>` mentions.
    for line in markdown.lines() {
        let trimmed = line.trim();
        let ll = trimmed.to_ascii_lowercase();
        if ll.contains("-x ")
            || ll.contains("--method")
            || ll.contains(" -f ")
            || ll.contains(" --field")
            || ll.contains(" --raw-field")
        {
            continue;
        }
        if let Some(idx) = ll.find("gh api ") {
            let after = trimmed[idx + "gh api ".len()..].trim_start();
            let endpoint = after
                .split_whitespace()
                .find(|t| !t.starts_with('-'))
                .unwrap_or("")
                .trim_matches(|c: char| matches!(c, '/' | '`' | '\'' | '"' | ')' | ','));
            let segs: Vec<&str> = endpoint
                .split('/')
                .filter(|s| {
                    !s.is_empty()
                        && *s != "."
                        && *s != ".."
                        && !s.contains(['<', '>', '{', '}', '$', '*'])
                })
                .collect();
            if segs.first() == Some(&"repos") && segs.len() >= 3 {
                bucket.add_gh_api(&format!("repos/{}/{}", segs[1], segs[2]));
            } else if matches!(segs.first().copied(), Some("orgs" | "users")) && segs.len() >= 2 {
                bucket.add_gh_api(&format!("{}/{}", segs[0], segs[1]));
            }
        }
    }
}

fn extract_audit_gh_api_prefix(reason: &str) -> Option<String> {
    let marker = "agent-taint allow-gh-api add ";
    let idx = reason.find(marker)?;
    let after = &reason[idx + marker.len()..];
    let token: String = after
        .chars()
        .take_while(|c| !c.is_whitespace() && !matches!(c, ')' | '`' | '\'' | '"'))
        .collect();
    let clean = token.trim_matches('/');
    if clean.is_empty() {
        None
    } else {
        Some(clean.to_string())
    }
}

fn extract_audit_strict_tool_candidate(reason: &str, detail: Option<&str>) -> Option<String> {
    if !reason.contains("shell command not in allow_commands") {
        return None;
    }
    let cmdline = detail?.trim();
    let mut words: Vec<String> = Vec::new();
    for tok in cmdline.split_whitespace() {
        if matches!(tok, "&&" | "||" | ";" | "|") {
            break;
        }
        if words.is_empty() && tok.contains('=') && !tok.starts_with('-') {
            continue;
        }
        let clean = tok.trim_matches(|c| matches!(c, '\'' | '"' | '(' | ')'));
        if clean.is_empty() || clean.starts_with('$') {
            if words.is_empty() {
                return None;
            }
            break;
        }
        if clean.starts_with('-') {
            if words.is_empty() {
                return None;
            }
            continue;
        }
        if words.is_empty() {
            let base = clean.rsplit('/').next().unwrap_or(clean);
            if base.is_empty() {
                return None;
            }
            words.push(base.to_string());
            if !matches!(
                base.to_ascii_lowercase().as_str(),
                "kubectl" | "docker" | "podman" | "helm" | "git" | "cargo" | "gh"
            ) {
                break;
            }
        } else {
            words.push(clean.to_string());
            break;
        }
    }
    if words.is_empty() {
        None
    } else {
        Some(words.join(" "))
    }
}

fn fold_audit_entry_into_bucket(entry: &AuditLogEntry, bucket: &mut PermCandidateBucket) {
    bucket.audit_events += 1;
    if let Some(ref srv) = entry.mcp_server {
        bucket.add_mcp(srv);
    }
    if let Some(ref host) = entry.target_host {
        let h = host.trim();
        let looks_semver = h.strip_prefix('v').is_some_and(|rest| {
            !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit() || c == '.')
        });
        if !h.is_empty() && !looks_semver && (h.contains('.') || h.contains('/')) {
            bucket.add_destination(h);
        }
    }
    if entry.phase == "pre" {
        if let Some(prefix) = extract_audit_gh_api_prefix(&entry.reason) {
            bucket.add_gh_api(&prefix);
        }
        if let Some(cmd) =
            extract_audit_strict_tool_candidate(&entry.reason, entry.detail.as_deref())
        {
            bucket.add_tool(&cmd);
        }
    }
}

fn load_audit_log_entries(path: Option<&Path>) -> Vec<AuditLogEntry> {
    let Some(p) = path else {
        return Vec::new();
    };
    let Ok(raw) = fs::read_to_string(p) else {
        return Vec::new();
    };
    raw.lines()
        .filter_map(|line| serde_json::from_str::<AuditLogEntry>(line).ok())
        .collect()
}

fn cwd_matches_repo_root(cwd: &str, repo_root: &str) -> bool {
    let c = cwd.trim_end_matches('/');
    let r = repo_root.trim_end_matches('/');
    if c == r || c.starts_with(&format!("{r}/")) {
        return true;
    }
    fs::canonicalize(c)
        .ok()
        .and_then(|cp| cp.to_str().map(String::from))
        .is_some_and(|canon| canon == r || canon.starts_with(&format!("{r}/")))
}

fn synthesize_repo_permission_suggestions(
    report: &ScanReport,
    audit_entries: &[AuditLogEntry],
    skill_filter: Option<&str>,
    apply: bool,
) -> Result<Vec<SuggestedFileManifest>> {
    let repo_root_path = PathBuf::from(&report.repo_root);
    let skill_filter_norm = skill_filter.map(str::trim).filter(|s| !s.is_empty());

    let mut skill_buckets: Vec<(&scanner::SkillProfile, PermCandidateBucket)> = Vec::new();
    for sk in &report.skills {
        if let Some(target) = skill_filter_norm
            && !sk.name.eq_ignore_ascii_case(target)
        {
            continue;
        }
        let mut bucket = PermCandidateBucket::default();
        bucket.seed_existing(report.permissions.get(&sk.file));
        let abs_skill = repo_root_path.join(&sk.file);
        if let Ok(md) = fs::read_to_string(&abs_skill) {
            extract_static_skill_candidates(&md, sk, &mut bucket);
        }
        skill_buckets.push((sk, bucket));
    }

    let mut repo_bucket = PermCandidateBucket::default();
    let repo_doc_rel = ["CLAUDE.md", "AGENTS.md", "GEMINI.md", ".claude/CLAUDE.md"]
        .into_iter()
        .find(|cand| report.files.contains_key(*cand))
        .unwrap_or("CLAUDE.md")
        .to_string();
    let repo_doc_exists = repo_root_path.join(&repo_doc_rel).is_file();

    if skill_filter_norm.is_none() {
        repo_bucket.seed_existing(report.permissions.get(&repo_doc_rel));
        for srv in &report.mcp_servers {
            repo_bucket.add_mcp(&srv.name);
        }
    }

    for entry in audit_entries {
        let in_repo = entry
            .cwd
            .as_deref()
            .is_some_and(|c| cwd_matches_repo_root(c, &report.repo_root));
        let ev_skill = entry.skill.as_deref().map(str::trim).filter(|s| !s.is_empty());

        if let Some(ev_sk_name) = ev_skill
            && (in_repo || entry.cwd.is_none())
            && let Some((_, bucket)) = skill_buckets
                .iter_mut()
                .find(|(sk, _)| sk.name.eq_ignore_ascii_case(ev_sk_name))
        {
            fold_audit_entry_into_bucket(entry, bucket);
            continue;
        }

        if !in_repo {
            continue;
        }

        if skill_filter_norm.is_some() {
            if ev_skill.is_none() && skill_buckets.len() == 1 {
                fold_audit_entry_into_bucket(entry, &mut skill_buckets[0].1);
            }
        } else {
            fold_audit_entry_into_bucket(entry, &mut repo_bucket);
        }
    }

    let mut out = Vec::new();
    for (sk, bucket) in skill_buckets {
        let perms = permissions::DeclaredPermissions {
            scope: permissions::GrantScope::Skill,
            tools: bucket.tools.into_iter().collect(),
            destinations: bucket.destinations.into_iter().collect(),
            mcps: bucket.mcps.into_iter().collect(),
            gh_api: bucket.gh_api.into_iter().collect(),
        };
        if perms.is_empty() && bucket.skipped.is_empty() {
            continue;
        }
        let existing = report.permissions.get(&sk.file);
        let already_declared = existing == Some(&perms);
        let abs_path = repo_root_path.join(&sk.file);
        let file_exists = abs_path.is_file();
        let mut applied = false;
        if apply && file_exists && !perms.is_empty() && !already_declared {
            let cur = fs::read_to_string(&abs_path)
                .with_context(|| format!("reading {}", abs_path.display()))?;
            let updated = permissions::upsert_permissions_in_markdown(&cur, &perms, true);
            fs::write(&abs_path, updated)
                .with_context(|| format!("writing {}", abs_path.display()))?;
            applied = true;
        }
        let yaml = permissions::format_frontmatter_permissions_yaml(&perms);
        out.push(SuggestedFileManifest {
            file: sk.file.clone(),
            skill: Some(sk.name.clone()),
            scope: permissions::GrantScope::Skill,
            file_exists,
            already_declared,
            applied,
            audit_events: bucket.audit_events,
            permissions: perms,
            skipped: bucket.skipped.into_iter().collect(),
            yaml,
        });
    }

    if skill_filter_norm.is_none() {
        let repo_perms = permissions::DeclaredPermissions {
            scope: permissions::GrantScope::Repo,
            tools: repo_bucket.tools.into_iter().collect(),
            destinations: repo_bucket.destinations.into_iter().collect(),
            mcps: repo_bucket.mcps.into_iter().collect(),
            gh_api: repo_bucket.gh_api.into_iter().collect(),
        };
        if !repo_perms.is_empty() || !repo_bucket.skipped.is_empty() {
            let existing = report.permissions.get(&repo_doc_rel);
            let already_declared = existing == Some(&repo_perms);
            let abs_path = repo_root_path.join(&repo_doc_rel);
            let mut applied = false;
            if apply && repo_doc_exists && !repo_perms.is_empty() && !already_declared {
                let cur = fs::read_to_string(&abs_path)
                    .with_context(|| format!("reading {}", abs_path.display()))?;
                let updated = permissions::upsert_permissions_in_markdown(&cur, &repo_perms, false);
                fs::write(&abs_path, updated)
                    .with_context(|| format!("writing {}", abs_path.display()))?;
                applied = true;
            }
            let yaml = permissions::format_fenced_permissions_block(&repo_perms);
            out.push(SuggestedFileManifest {
                file: repo_doc_rel,
                skill: None,
                scope: permissions::GrantScope::Repo,
                file_exists: repo_doc_exists,
                already_declared,
                applied,
                audit_events: repo_bucket.audit_events,
                permissions: repo_perms,
                skipped: repo_bucket.skipped.into_iter().collect(),
                yaml,
            });
        }
    }

    Ok(out)
}

fn run_suggest_permissions(
    repo_path: &Path,
    audit_log_override: Option<&Path>,
    skill_filter: Option<&str>,
    apply: bool,
    json_out: bool,
) -> Result<()> {
    let report = scan_repo(repo_path)?;
    let default_audit = trusted_os_home_dir()
        .ok()
        .map(|h| h.join(".cache/agent-taint/audit.jsonl"));
    let audit_path = audit_log_override
        .map(PathBuf::from)
        .or(default_audit);
    let audit_entries = load_audit_log_entries(audit_path.as_deref());
    let suggestions =
        synthesize_repo_permission_suggestions(&report, &audit_entries, skill_filter, apply)?;

    if json_out {
        println!("{}", serde_json::to_string_pretty(&suggestions)?);
        return Ok(());
    }

    let st = Style::stdout();
    println!(
        "{}",
        st.section("Suggested Runtime Permission Manifests")
    );
    println!("  {} {}", st.dim("Repo:"), st.bold(&report.repo_root));
    if let Some(ref ap) = audit_path
        && ap.exists()
    {
        println!(
            "  {} {} ({} total event(s))",
            st.dim("Audit:"),
            ap.display(),
            audit_entries.len()
        );
    }
    println!();

    if suggestions.is_empty() {
        println!(
            "  No grantable skill or repository permissions discovered{}.",
            skill_filter
                .map(|s| format!(" for skill `{s}`"))
                .unwrap_or_default()
        );
        return Ok(());
    }

    let mut any_applied = false;
    let mut any_pending = false;
    for s in &suggestions {
        let status_badge = if s.applied {
            any_applied = true;
            st.green("[applied]")
        } else if s.already_declared {
            st.green("[up-to-date]")
        } else if !s.file_exists {
            any_pending = true;
            st.yellow("[create file to apply]")
        } else {
            any_pending = true;
            st.yellow("[suggested]")
        };
        let label = match &s.skill {
            Some(sk) => format!("{} (skill `{sk}`, scope: {})", s.file, s.scope),
            None => format!("{} (repo-wide, scope: {})", s.file, s.scope),
        };
        println!("  {} {}", status_badge, st.bold(&label));
        if !s.permissions.is_empty() {
            for line in s.yaml.lines() {
                println!("    {line}");
            }
        } else {
            println!("    {}", st.dim("(no safe auto-grantable items)"));
        }
        for sk in &s.skipped {
            println!("    {}", st.dim(&format!("# skipped: {sk}")));
        }
        println!();
    }

    if any_applied {
        println!(
            "{} review {} and sign the updated manifest(s) with {}.",
            st.bold("Next:"),
            st.cyan("git diff"),
            st.cyan("agent-gate approve")
        );
    } else if any_pending {
        println!(
            "{} write these manifests automatically with {}, then sign with {}.",
            st.bold("Next:"),
            st.cyan("agent-gate suggest-permissions --apply"),
            st.cyan("agent-gate approve")
        );
    }
    Ok(())
}

fn render_init_shell(
    verify: SignMode,
    allowed_signers: Option<&Path>,
    principal: Option<&str>,
    commands: &[String],
) -> Result<String> {
    let defaults = ["claude", "opencode", "agy"];
    let targets: Vec<&str> = if commands.is_empty() {
        defaults.to_vec()
    } else {
        commands.iter().map(String::as_str).collect()
    };

    let mut flags = Vec::new();
    if verify != SignMode::Gpg || allowed_signers.is_some() || principal.is_some() {
        flags.push(format!(" --verify {verify}"));
    }
    if let Some(signers) = allowed_signers {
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
        flags.push(format!(" --allowed-signers {}", shell_quote_arg(&s)));
    }
    if let Some(princ) = principal {
        let trimmed = princ.trim();
        if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
            bail!("invalid --principal value");
        }
        flags.push(format!(" --principal {}", shell_quote_arg(trimmed)));
    }
    let flags_str = flags.join("");

    let mut lines = vec!["# Add to ~/.bashrc or ~/.zshrc: eval \"$(agent-gate init-shell)\"".to_string()];
    for name in targets {
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            bail!("invalid command name for init-shell: `{name}`");
        }
        lines.push(format!(
            "if command -v {name} >/dev/null 2>&1; then\n  {name}() {{ agent-gate run{flags_str} -- {name} \"$@\"; }}\nfi"
        ));
    }
    Ok(lines.join("\n"))
}

fn main() -> ExitCode {
    match real_main() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("agent-gate error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn real_main() -> Result<ExitCode> {
    let cli = Cli::parse();
    let store_path = match cli.store {
        Some(p) => p,
        None => default_store_path()?,
    };
    let org_pins_path = default_org_pins_path().ok();
    let cloud_config_path = default_cloud_config_path().ok();
    let org_pubkey = cli.org_pubkey;
    let slab_cfg = SlabConfig {
        slab_bin: cli.slab_bin,
        peer: cli.slab_peer,
    };

    match cli.command {
        Cmd::Scan {
            path,
            json,
            ci,
            verbose,
        } => {
            let report = scan_repo(&path)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let prev = peek_previous_repo_approval(&store_path, &report.repo_root);
                print_scan_report(&report, prev.as_ref(), verbose);
            }
            if ci {
                let high = report.high_count();
                if high > 0 || report.has_hooks {
                    if std::env::var("GITHUB_ACTIONS").is_ok() {
                        for f in &report.findings {
                            println!(
                                "::error file={}::agent-gate [{}] {}: {}",
                                f.file, f.severity, f.rule, f.message
                            );
                        }
                    }
                    eprintln!(
                        "agent-gate CI check FAILED: {} HIGH finding(s), has_hooks={}",
                        high, report.has_hooks
                    );
                    return Ok(ExitCode::from(1));
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::SuggestPermissions {
            path,
            audit_log,
            skill,
            apply,
            json,
        } => {
            run_suggest_permissions(&path, audit_log.as_deref(), skill.as_deref(), apply, json)?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Prune {
            sign,
            gpg_key,
            ssh_key,
            dry_run,
        } => {
            if !store_path.exists() {
                println!("No approval store at {}", store_path.display());
                return Ok(ExitCode::SUCCESS);
            }
            let mut store = store::load_for_update(&store_path, sign, ssh_key.as_deref())?;
            let removed = store::prune_missing_repos(&mut store);
            if removed.is_empty() {
                println!(
                    "No stale repository entries found in {}",
                    store_path.display()
                );
                return Ok(ExitCode::SUCCESS);
            }
            for p in &removed {
                println!("  pruned: {p}");
            }
            if dry_run {
                println!(
                    "Dry-run: would prune {} stale entry/entries from {}",
                    removed.len(),
                    store_path.display()
                );
                return Ok(ExitCode::SUCCESS);
            }
            save_and_sign(
                &store_path,
                &store,
                sign,
                gpg_key.as_deref(),
                ssh_key.as_deref(),
            )?;
            println!(
                "Pruned {} stale entry/entries and re-signed {} (mode: {sign})",
                removed.len(),
                store_path.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        Cmd::RefreshGuards {
            sign,
            gpg_key,
            ssh_key,
            allow_hashes,
        } => {
            if !store_path.exists() {
                bail!(
                    "no approval store at {} (run `agent-gate approve` in a repo first)",
                    store_path.display()
                );
            }
            let mut store = store::load_for_update(&store_path, sign, ssh_key.as_deref())?;
            let guard = guards::snapshot(&trusted_os_home_dir()?);
            if !guard.is_installed() {
                bail!(
                    "agent-taint is not on PATH; install it before running `agent-gate refresh-guards`"
                );
            }
            for raw in &allow_hashes {
                let h = raw.trim().to_ascii_lowercase();
                if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                    bail!("invalid BLAKE3 hash for --allow-hash: {raw} (expected 64 hex chars)");
                }
                if !store.allowed_guard_hashes.contains(&h) {
                    store.allowed_guard_hashes.push(h);
                }
            }
            let st = Style::stdout();
            println!("{}", st.section("Refresh Runtime Guards"));
            println!(
                "  {} Guard pins   agent-taint binary · {} hook command(s) · {} plugin file(s)",
                st.green("✓"),
                guard.total_hook_count(),
                guard.plugin_files.len()
            );
            if !store.allowed_guard_hashes.is_empty() {
                println!(
                    "  {} Pre-approved {} upgrade binary hash(es)",
                    st.green("✓"),
                    store.allowed_guard_hashes.len()
                );
            }
            store.guards = Some(guard);
            save_and_sign(
                &store_path,
                &store,
                sign,
                gpg_key.as_deref(),
                ssh_key.as_deref(),
            )?;
            println!(
                "  {} Re-signed    {} (mode: {})",
                st.green("✓"),
                store_path.display(),
                st.bold(&sign.to_string())
            );
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Approve {
            paths,
            recursive,
            sign,
            gpg_key,
            ssh_key,
            force,
            push,
            server,
            token,
            scope,
            verbose,
        } => {
            let resolved = resolve_approve_targets(&paths, recursive)?;
            if resolved.targets.is_empty() {
                bail!("no repository directories found to approve");
            }

            let mut scanned: Vec<(PathBuf, ScanReport, Option<RepoApproval>)> =
                Vec::with_capacity(resolved.targets.len());
            for target in &resolved.targets {
                let report = scan_repo(target)?;
                let prev = peek_previous_repo_approval(&store_path, &report.repo_root);
                scanned.push((target.clone(), report, prev));
            }

            let st = Style::stdout();
            if scanned.len() == 1 {
                let (_, report, prev) = &scanned[0];
                print_scan_report(report, prev.as_ref(), verbose);
            } else {
                let mut printed_any = false;
                let mut clean_zero_file: Vec<(&ScanReport, bool)> = Vec::new();
                for (_, report, prev) in &scanned {
                    let prev_had_files = prev.as_ref().is_some_and(|p| !p.files.is_empty());
                    if verbose
                        || !report.files.is_empty()
                        || !report.findings.is_empty()
                        || prev_had_files
                    {
                        if printed_any {
                            println!();
                        }
                        print_scan_report(report, prev.as_ref(), verbose);
                        printed_any = true;
                    } else {
                        clean_zero_file.push((report, prev.is_some()));
                    }
                }
                if !clean_zero_file.is_empty() {
                    if printed_any {
                        println!();
                    }
                    println!(
                        "{}",
                        st.section(&format!(
                            "Clean Nested Repositories ({} with 0 agent config files)",
                            clean_zero_file.len()
                        ))
                    );
                    let limit = if verbose {
                        clean_zero_file.len()
                    } else {
                        20usize.min(clean_zero_file.len())
                    };
                    for (rep, was_approved) in &clean_zero_file[..limit] {
                        let tag = if *was_approved {
                            st.dim("(unchanged)")
                        } else {
                            st.green("(new)")
                        };
                        println!("  {} {} {}", st.green("✓"), rep.repo_root, tag);
                    }
                    if clean_zero_file.len() > limit {
                        println!(
                            "  {}",
                            st.dim(&format!(
                                "… and {} more (pass -v to list all)",
                                clean_zero_file.len() - limit
                            ))
                        );
                    }
                }
            }

            enforce_cloud_approve_governance(
                &scanned,
                force,
                sign,
                push,
                cloud_config_path.as_deref(),
                org_pins_path.as_deref(),
                org_pubkey.as_deref(),
            )?;

            let total_high: usize = scanned.iter().map(|(_, r, _)| r.high_count()).sum();
            if total_high > 0 && !force {
                let any_cloud_force_blocked = cloud_config_path.as_deref().is_some_and(|cfg| {
                    scanned.iter().any(|(target, r, _)| {
                        r.high_count() > 0
                            && evaluate_cloud_enrollment_for_repo(target, cfg)
                                .map(|g| {
                                    g.managed_by_cloud
                                        && g.gate_mode != CloudGateMode::AllowGpgForce
                                })
                                .unwrap_or(false)
                    })
                });
                let hint = if any_cloud_force_blocked {
                    "`--force` is disabled by cloud `gate_mode`; remove the risky config, pin via `agent-gate push --force`, or switch `gate_mode` to `allow_gpg_force` in Policies & Templates on agent-taint-cloud"
                } else {
                    "review and pass --force if intentional"
                };
                if scanned.len() == 1 {
                    bail!(
                        "refusing to approve: {} HIGH severity finding(s) detected ({})",
                        total_high,
                        hint
                    );
                }
                let offending: Vec<String> = scanned
                    .iter()
                    .filter(|(_, r, _)| r.high_count() > 0)
                    .map(|(_, r, _)| format!("{} ({})", r.repo_root, r.high_count()))
                    .collect();
                bail!(
                    "refusing to approve: {} HIGH severity finding(s) across {} repo(s): {} ({})",
                    total_high,
                    offending.len(),
                    offending.join(", "),
                    hint
                );
            }

            if push && scope.is_some() {
                let pushable = if scanned.len() == 1 {
                    1
                } else {
                    scanned
                        .iter()
                        .filter(|(_, r, _)| !r.files.is_empty())
                        .count()
                };
                if pushable > 1 {
                    bail!(
                        "--scope cannot be combined with multiple repositories; omit --scope so each repository uses its own git remote or canonical path"
                    );
                }
            }

            println!();
            println!("{}", st.section("Approval Summary"));

            if resolved.skipped_files > 0 && !recursive {
                println!(
                    "  {} Shell glob   skipped {} non-directory entry/entries (tip: pass `-r` / `--recursive` or quote `'<dir>/**'` to discover deeper nested repos)",
                    st.yellow("!"),
                    resolved.skipped_files
                );
            }

            let mut store = store::load_for_update(&store_path, sign, ssh_key.as_deref())?;
            store.version = 1;
            let guard = guards::snapshot(&trusted_os_home_dir()?);
            if guard.is_installed() {
                println!(
                    "  {} Guard pins   agent-taint binary · {} hook command(s) · {} plugin file(s)",
                    st.green("✓"),
                    guard.total_hook_count(),
                    guard.plugin_files.len()
                );
                store.guards = Some(guard);
            } else if store.guards.is_some() {
                bail!(
                    "agent-taint was pinned by an earlier approval but is not on PATH now; reinstall it, or remove `guards` from {} by hand to stop pinning it",
                    store_path.display()
                );
            }

            let approved_at = now_unix();
            let mut total_files = 0usize;
            let mut total_perm_files = 0usize;
            for (_, report, _) in &scanned {
                total_files += report.files.len();
                total_perm_files += report.permissions.len();
                store.repos.insert(
                    report.repo_root.clone(),
                    RepoApproval {
                        approved_at_unix: approved_at,
                        sign_mode: sign,
                        files: report.files.clone(),
                        permissions: report.permissions.clone(),
                    },
                );
            }

            save_and_sign(
                &store_path,
                &store,
                sign,
                gpg_key.as_deref(),
                ssh_key.as_deref(),
            )?;
            if total_perm_files > 0 {
                if sign == SignMode::Unsigned {
                    println!(
                        "  {} Taint grants {} file(s) declared runtime grants, but `--sign unsigned` cannot auto-grant to agent-taint (use gpg or ssh signing)",
                        st.yellow("!"),
                        total_perm_files
                    );
                } else {
                    println!(
                        "  {} Taint grants signed runtime grants from {} file(s) for agent-taint",
                        st.green("✓"),
                        st.bold(&total_perm_files.to_string())
                    );
                }
            }
            if scanned.len() == 1 {
                println!(
                    "  {} Approved     {} file(s) signed ({}) → {}",
                    st.green("✓"),
                    st.bold(&total_files.to_string()),
                    st.bold(&sign.to_string()),
                    st.dim(&store_path.display().to_string())
                );
            } else {
                println!(
                    "  {} Approved     {} repo(s) · {} file(s) signed ({}) → {}",
                    st.green("✓"),
                    st.bold(&scanned.len().to_string()),
                    st.bold(&total_files.to_string()),
                    st.bold(&sign.to_string()),
                    st.dim(&store_path.display().to_string())
                );
            }

            if push {
                let cloud_cfg_path = default_cloud_config_path()?;
                if scanned.len() == 1 {
                    let (target, report, _) = &scanned[0];
                    let pushed = push_gate_pins(
                        target,
                        report,
                        server.as_deref(),
                        token.as_deref(),
                        scope.as_deref(),
                        &cloud_cfg_path,
                    )?;
                    println!(
                        "  {} Cloud pins   pushed {} pin(s) for `{}` → {}/api/v1/gate-pins",
                        st.green("✓"),
                        pushed.count,
                        st.bold(&pushed.scope),
                        pushed.server
                    );
                } else {
                    let push_targets: Vec<&(PathBuf, ScanReport, Option<RepoApproval>)> = scanned
                        .iter()
                        .filter(|(_, r, _)| !r.files.is_empty())
                        .collect();
                    if push_targets.is_empty() {
                        bail!(
                            "no agent config files found across {} approved repositories to push",
                            scanned.len()
                        );
                    }
                    for (target, report, _) in push_targets {
                        let pushed = push_gate_pins(
                            target,
                            report,
                            server.as_deref(),
                            token.as_deref(),
                            scope.as_deref(),
                            &cloud_cfg_path,
                        )?;
                        println!(
                            "  {} Cloud pins   pushed {} pin(s) for `{}` → {}/api/v1/gate-pins",
                            st.green("✓"),
                            pushed.count,
                            st.bold(&pushed.scope),
                            pushed.server
                        );
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Push {
            path,
            server,
            token,
            scope,
            force,
            verbose,
        } => {
            let report = scan_repo(&path)?;
            let prev = peek_previous_repo_approval(&store_path, &report.repo_root);
            print_scan_report(&report, prev.as_ref(), verbose);
            if report.high_count() > 0 && !force {
                bail!(
                    "refusing to push: {} HIGH severity finding(s) detected (review and pass --force if intentional)",
                    report.high_count()
                );
            }
            let st = Style::stdout();
            let cloud_cfg_path = default_cloud_config_path()?;
            let pushed = push_gate_pins(
                &path,
                &report,
                server.as_deref(),
                token.as_deref(),
                scope.as_deref(),
                &cloud_cfg_path,
            )?;
            println!();
            println!("{}", st.section("Cloud Gate Pins"));
            println!(
                "  {} Pushed {} gate pin(s) for scope `{}` → {}/api/v1/gate-pins",
                st.green("✓"),
                pushed.count,
                st.bold(&pushed.scope),
                pushed.server
            );
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Check {
            path,
            verify,
            gpg_key,
            allowed_signers,
            principal,
            policy_feed,
            min_seq,
            record,
            wallet,
            quiet,
            verbose,
        } => {
            let ok = run_check(&CheckOpts {
                path: &path,
                store_path: &store_path,
                org_pins_path: org_pins_path.as_deref(),
                cloud_config_path: cloud_config_path.as_deref(),
                org_pubkey: org_pubkey.as_deref(),
                home_override: None,
                verify,
                gpg_signer: gpg_key.as_deref(),
                allowed_signers: allowed_signers.as_deref(),
                principal: principal.as_deref(),
                policy_feed: policy_feed.as_deref(),
                min_seq,
                record,
                wallet: wallet.as_deref(),
                quiet,
                verbose,
                slab_cfg: &slab_cfg,
            })?;
            Ok(if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Cmd::Run {
            path,
            verify,
            gpg_key,
            allowed_signers,
            principal,
            policy_feed,
            min_seq,
            record,
            wallet,
            quiet: _,
            verbose,
            command,
        } => {
            let check_opts = CheckOpts {
                path: &path,
                store_path: &store_path,
                org_pins_path: org_pins_path.as_deref(),
                cloud_config_path: cloud_config_path.as_deref(),
                org_pubkey: org_pubkey.as_deref(),
                home_override: None,
                verify,
                gpg_signer: gpg_key.as_deref(),
                allowed_signers: allowed_signers.as_deref(),
                principal: principal.as_deref(),
                policy_feed: policy_feed.as_deref(),
                min_seq,
                record,
                wallet: wallet.as_deref(),
                quiet: !verbose,
                verbose,
                slab_cfg: &slab_cfg,
            };
            let outcome = evaluate_check_with_targets(&check_opts, &[])?;
            if !outcome.ok {
                if is_auditable_repo_drift_outcome(&outcome)
                    && cloud_audit_mode_for_hook(&check_opts, &path)
                {
                    eprintln!(
                        "agent-gate: AUDIT — {} (allowing `{}` under cloud gate_mode=audit)",
                        outcome.summary.trim(),
                        command[0]
                    );
                } else {
                    if !check_opts.quiet {
                        for h in &outcome.header_lines {
                            println!("{h}");
                        }
                        println!("{}", outcome.summary);
                        for d in &outcome.details {
                            println!("{d}");
                        }
                    }
                    eprintln!(
                        "\nagent-gate: BLOCKED — refusing to launch `{}` ({})",
                        command[0],
                        outcome.summary.trim()
                    );
                    return Ok(ExitCode::from(1));
                }
            }
            let status = Command::new(&command[0])
                .args(&command[1..])
                .status()
                .with_context(|| format!("failed to launch `{}`", command[0]))?;
            Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
        }
        Cmd::InitShell {
            verify,
            allowed_signers,
            principal,
            commands,
        } => {
            let rendered = render_init_shell(
                verify,
                allowed_signers.as_deref(),
                principal.as_deref(),
                &commands,
            )?;
            println!("{rendered}");
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Hook {
            harness,
            verify,
            gpg_key,
            allowed_signers,
            principal,
            policy_feed,
            min_seq,
            audit,
        } => Ok(run_hook(
            harness,
            &CheckOpts {
                path: Path::new("."),
                store_path: &store_path,
                org_pins_path: org_pins_path.as_deref(),
                cloud_config_path: cloud_config_path.as_deref(),
                org_pubkey: org_pubkey.as_deref(),
                home_override: None,
                verify,
                gpg_signer: gpg_key.as_deref(),
                allowed_signers: allowed_signers.as_deref(),
                principal: principal.as_deref(),
                policy_feed: policy_feed.as_deref(),
                min_seq,
                record: false,
                wallet: None,
                quiet: true,
                verbose: false,
                slab_cfg: &slab_cfg,
            },
            audit,
        )),
        Cmd::Install {
            harness,
            all,
            verify,
            gpg_key,
            allowed_signers,
            principal,
            audit,
        } => {
            install_targets(
                harness,
                all,
                InstallOptions {
                    verify,
                    gpg_key: gpg_key.as_deref(),
                    allowed_signers: allowed_signers.as_deref(),
                    principal: principal.as_deref(),
                    audit,
                },
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Uninstall { harness, all } => {
            uninstall_targets(harness, all)?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Slab { sub } => match sub {
            SlabCmd::InitPolicy { path, out } => {
                let report = scan_repo(&path)?;
                let policy = policy_from_scan(&report);
                fs::write(&out, serde_json::to_vec_pretty(&policy)?)?;
                println!(
                    "Wrote starter policy manifest ({} files, {} MCP servers) to {}",
                    policy.allowed_files.len(),
                    policy.allowed_mcp.len(),
                    out.display()
                );
                Ok(ExitCode::SUCCESS)
            }
            SlabCmd::PublishPolicy {
                policy,
                feed_key,
                topic,
                wallet,
            } => {
                let uri = publish_policy_feed(&slab_cfg, &policy, &feed_key, &topic, &wallet)?;
                println!("Published policy to Slab feed topic '{topic}': {uri}");
                Ok(ExitCode::SUCCESS)
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_hook_repo_path_prefers_cwd_then_workspace_paths() {
        assert_eq!(
            extract_hook_repo_path(&json!({ "cwd": "/tmp/a", "workspacePaths": ["/tmp/b"] })),
            PathBuf::from("/tmp/a")
        );
        assert_eq!(
            extract_hook_repo_path(&json!({ "workspacePaths": ["/tmp/b"] })),
            PathBuf::from("/tmp/b")
        );
        assert_eq!(
            extract_hook_repo_path(&json!({ "workspace_roots": ["/tmp/cursor-ws"] })),
            PathBuf::from("/tmp/cursor-ws")
        );
        assert_eq!(extract_hook_repo_path(&Value::Null), PathBuf::from("."));
    }

    #[test]
    fn evaluate_check_inherits_approved_ancestor_and_still_detects_root_tamper() {
        let repo = tempfile::tempdir().unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        let store_path = store_dir.path().join("approved.json");
        let root = fs::canonicalize(repo.path()).unwrap();
        let deep = root.join("infra/ansible/roles/k8s/helm");
        fs::create_dir_all(&deep).unwrap();
        fs::write(root.join("CLAUDE.md"), "# Safe root rules\n").unwrap();

        let scan = scan_repo(&root).unwrap();
        let mut store = ApprovalStore {
            version: 1,
            ..Default::default()
        };
        store.repos.insert(
            scan.repo_root.clone(),
            RepoApproval {
                approved_at_unix: now_unix(),
                sign_mode: SignMode::Unsigned,
                files: scan.files,
                permissions: std::collections::BTreeMap::new(),
            },
        );
        save_and_sign(&store_path, &store, SignMode::Unsigned, None, None).unwrap();

        let slab_cfg = SlabConfig {
            slab_bin: PathBuf::from("slab"),
            peer: Vec::new(),
        };
        let opts = CheckOpts {
            path: &deep,
            store_path: &store_path,
            org_pins_path: None,
            cloud_config_path: None,
            org_pubkey: None,
            home_override: None,
            verify: SignMode::Unsigned,
            gpg_signer: None,
            allowed_signers: None,
            principal: None,
            policy_feed: None,
            min_seq: None,
            record: false,
            wallet: None,
            quiet: true,
            verbose: false,
            slab_cfg: &slab_cfg,
        };

        // Deep clean subdir passes via approved ancestor.
        let outcome = evaluate_check(&opts).unwrap();
        assert!(outcome.ok, "expected PASS, got: {}", outcome.summary);

        // Tampering with root CLAUDE.md is still caught when checked from deep subdir.
        fs::write(root.join("CLAUDE.md"), "# Tampered!\n").unwrap();
        let tampered = evaluate_check(&opts).unwrap();
        assert!(!tampered.ok);
        assert!(tampered.summary.contains("1 change(s) detected"));
    }

    #[test]
    fn org_signed_gate_pins_allow_when_local_store_missing_or_drifted_and_block_on_tamper() {
        use crate::cloud_pins::{CloudConfig, OrgPinsEnvelope, canonical_gate_pins_message};
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD as B64;
        use ed25519_dalek::{Signer, SigningKey};
        use std::collections::BTreeMap;

        let org_key = SigningKey::from_bytes(&[42u8; 32]);
        let rogue_key = SigningKey::from_bytes(&[99u8; 32]);
        let org_pubkey_b64 = B64.encode(org_key.verifying_key().to_bytes());

        let repo = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(repo.path()).unwrap();
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(
            root.join(".git/config"),
            "[remote \"origin\"]\n\turl = git@github.com:AcmeOrg/infra.git\n",
        )
        .unwrap();
        fs::create_dir_all(root.join(".claude/skills/deploy")).unwrap();
        fs::write(root.join("CLAUDE.md"), "# Org-approved rules v2\n").unwrap();
        fs::write(
            root.join(".claude/skills/deploy/SKILL.md"),
            "# Deploy skill\n",
        )
        .unwrap();

        let current_scan = scan_repo(&root).unwrap();
        let mut org_pins_map = BTreeMap::new();
        for (rel, hash) in &current_scan.files {
            org_pins_map.insert(format!("github.com/acmeorg/infra::{rel}"), hash.clone());
        }
        let msg = canonical_gate_pins_message(5, "2026-12-09T00:00:00Z", &org_pins_map).unwrap();
        let sig = org_key.sign(msg.as_bytes());
        let valid_env = OrgPinsEnvelope {
            version: 5,
            updated_at: "2026-12-09T00:00:00Z".into(),
            pins: org_pins_map.clone(),
            server_pubkey_b64: org_pubkey_b64.clone(),
            signature_b64: B64.encode(sig.to_bytes()),
        };

        let cfg_dir = tempfile::tempdir().unwrap();
        let missing_store_path = cfg_dir.path().join("nonexistent-approved.json");
        let org_pins_path = cfg_dir.path().join("org-pins.json");
        let cloud_cfg_path = cfg_dir.path().join("cloud.json");

        fs::write(&org_pins_path, serde_json::to_vec(&valid_env).unwrap()).unwrap();
        fs::write(
            &cloud_cfg_path,
            serde_json::to_vec(&CloudConfig {
                server: "https://taint.example.com".into(),
                server_pubkey_b64: org_pubkey_b64.clone(),
                kind: String::new(),
                api_token: None,
                admin_token: None,
            })
            .unwrap(),
        )
        .unwrap();

        let slab_cfg = SlabConfig {
            slab_bin: PathBuf::from("slab"),
            peer: Vec::new(),
        };

        // 1. Local approved.json is completely MISSING -> passes via verified org-pins.json!
        let missing_local_opts = CheckOpts {
            path: &root,
            store_path: &missing_store_path,
            org_pins_path: Some(&org_pins_path),
            cloud_config_path: Some(&cloud_cfg_path),
            org_pubkey: None,
            home_override: None,
            verify: SignMode::Unsigned,
            gpg_signer: None,
            allowed_signers: None,
            principal: None,
            policy_feed: None,
            min_seq: None,
            record: false,
            wallet: None,
            quiet: true,
            verbose: false,
            slab_cfg: &slab_cfg,
        };
        let out1 = evaluate_check(&missing_local_opts).unwrap();
        assert!(
            out1.ok,
            "expected PASS with missing local store: {}",
            out1.summary
        );
        assert!(out1.summary.contains("Org-signed approval"));

        // 2. Local approved.json exists with DRIFTED/stale hash -> passes via verified org-pins.json!
        let drifted_store_path = cfg_dir.path().join("approved.json");
        let mut stale_files = BTreeMap::new();
        stale_files.insert("CLAUDE.md".into(), "00".repeat(32));
        let mut local_store = ApprovalStore {
            version: 1,
            ..Default::default()
        };
        local_store.repos.insert(
            current_scan.repo_root.clone(),
            RepoApproval {
                approved_at_unix: 1,
                sign_mode: SignMode::Unsigned,
                files: stale_files,
                permissions: std::collections::BTreeMap::new(),
            },
        );
        save_and_sign(
            &drifted_store_path,
            &local_store,
            SignMode::Unsigned,
            None,
            None,
        )
        .unwrap();

        let drifted_opts = CheckOpts {
            store_path: &drifted_store_path,
            ..missing_local_opts
        };
        let out2 = evaluate_check(&drifted_opts).unwrap();
        assert!(
            out2.ok,
            "expected PASS with drifted local store: {}",
            out2.summary
        );
        assert!(out2.summary.contains("Org-signed approval"));

        // 3. Added unpinned file in repo -> blocks!
        let extra_file = root.join(".mcp.json");
        fs::write(&extra_file, r#"{"mcpServers":{}}"#).unwrap();
        let added_out = evaluate_check(&drifted_opts).unwrap();
        assert!(!added_out.ok, "expected FAIL when unpinned file is added");
        fs::remove_file(&extra_file).unwrap();

        // 4. Modified pinned file in repo -> blocks!
        fs::write(root.join("CLAUDE.md"), "# Modified unapproved content\n").unwrap();
        let mod_out = evaluate_check(&drifted_opts).unwrap();
        assert!(!mod_out.ok, "expected FAIL when pinned file is modified");
        // Restore clean content
        fs::write(root.join("CLAUDE.md"), "# Org-approved rules v2\n").unwrap();
        assert!(evaluate_check(&drifted_opts).unwrap().ok);

        // 5. Deleted pinned file in repo -> blocks (exact BTreeMap equality required)!
        fs::remove_file(root.join(".claude/skills/deploy/SKILL.md")).unwrap();
        let del_out = evaluate_check(&drifted_opts).unwrap();
        assert!(!del_out.ok, "expected FAIL when pinned file is deleted");
        fs::write(
            root.join(".claude/skills/deploy/SKILL.md"),
            "# Deploy skill\n",
        )
        .unwrap();

        // 6. Tampered signature in org-pins.json -> blocks!
        let mut bad_sig_env = valid_env.clone();
        bad_sig_env.signature_b64 = B64.encode([0u8; 64]);
        fs::write(&org_pins_path, serde_json::to_vec(&bad_sig_env).unwrap()).unwrap();
        let bad_sig_out = evaluate_check(&drifted_opts).unwrap();
        assert!(!bad_sig_out.ok, "expected FAIL on tampered signature");

        // 7. Mismatched server_pubkey_b64 vs cloud.json (signed by rogue key) -> blocks!
        let rogue_sig = rogue_key.sign(msg.as_bytes());
        let rogue_env = OrgPinsEnvelope {
            version: 5,
            updated_at: "2026-12-09T00:00:00Z".into(),
            pins: org_pins_map,
            server_pubkey_b64: B64.encode(rogue_key.verifying_key().to_bytes()),
            signature_b64: B64.encode(rogue_sig.to_bytes()),
        };
        fs::write(&org_pins_path, serde_json::to_vec(&rogue_env).unwrap()).unwrap();
        let rogue_out = evaluate_check(&missing_local_opts).unwrap();
        assert!(!rogue_out.ok, "expected FAIL on mismatched org pubkey");
    }

    #[test]
    fn recursive_and_glob_target_resolution_aligns_with_ancestor_checks() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path();

        fs::write(ws.join("CLAUDE.md"), "# Root workspace\n").unwrap();
        fs::write(ws.join("notes.txt"), "plain file\n").unwrap();
        fs::create_dir_all(ws.join("clean_dir/deep")).unwrap();
        fs::create_dir_all(ws.join("bee/.git")).unwrap();
        fs::create_dir_all(ws.join("bee/pkg/file")).unwrap();
        fs::create_dir_all(ws.join("nested/subcfg")).unwrap();
        fs::write(ws.join("nested/subcfg/CLAUDE.md"), "# Sub config\n").unwrap();
        fs::create_dir_all(ws.join("nested/subcfg/inner")).unwrap();

        // 1. Quoted `<ws>/**` and `-r <ws>` discover the exact same boundary targets.
        let glob_arg = PathBuf::from(format!("{}/**", ws.display()));
        let via_globstar = resolve_approve_targets(&[glob_arg], false).unwrap();
        let via_flag = resolve_approve_targets(&[ws.to_path_buf()], true).unwrap();
        assert_eq!(via_globstar.targets, via_flag.targets);
        assert_eq!(via_globstar.targets.len(), 3);

        // Once stored in ApprovalStore, EVERY directory at any depth under `ws` resolves to Approved.
        let mut store = ApprovalStore {
            version: 1,
            ..Default::default()
        };
        for dir in &via_globstar.targets {
            let rep = scan_repo(dir).unwrap();
            store.repos.insert(
                rep.repo_root,
                RepoApproval {
                    approved_at_unix: 1,
                    sign_mode: SignMode::Unsigned,
                    files: rep.files,
                    permissions: Default::default(),
                },
            );
        }
        for check_dir in [
            ws.to_path_buf(),
            ws.join("clean_dir/deep"),
            ws.join("bee"),
            ws.join("bee/pkg/file"),
            ws.join("nested/subcfg"),
            ws.join("nested/subcfg/inner"),
        ] {
            let canon = fs::canonicalize(&check_dir).unwrap();
            assert!(
                matches!(
                    resolve_approved_root(&canon, &store).unwrap(),
                    ApprovedRoot::Approved { .. }
                ),
                "expected {} to be covered after recursive approval",
                check_dir.display()
            );
        }

        // 2. Simulated unquoted bash glob expansion (`ws/*` / `ws/**` with globstar off):
        // skips regular files while preserving the parent workspace root because it has `CLAUDE.md`.
        let bash_expanded = vec![
            ws.join("CLAUDE.md"),
            ws.join("notes.txt"),
            ws.join("bee"),
            ws.join("clean_dir"),
        ];
        let via_shell = resolve_approve_targets(&bash_expanded, false).unwrap();
        assert_eq!(via_shell.skipped_files, 2);
        let canon_ws = fs::canonicalize(ws).unwrap();
        assert!(
            via_shell.targets.contains(&canon_ws),
            "workspace root with CLAUDE.md should be included when shell glob passes ws/CLAUDE.md"
        );
        assert!(
            via_shell
                .targets
                .contains(&fs::canonicalize(ws.join("bee")).unwrap())
        );
    }

    #[test]
    fn hook_target_paths_block_new_unapproved_subdirs_and_tampered_nested_repos_from_root_cwd() {
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        let outside_dir = tempfile::tempdir().unwrap();
        let ws = tmp.path();
        let store_path = store_dir.path().join("approved.json");

        // Setup workspace with `.claude/CLAUDE.md`, a skill, and an approved nested `.git` repo `bee`.
        fs::create_dir_all(ws.join(".claude/skills/ops")).unwrap();
        fs::write(ws.join("CLAUDE.md"), "# Workspace root\n").unwrap();
        fs::write(ws.join(".claude/CLAUDE.md"), "# Inner claude doc\n").unwrap();
        fs::write(ws.join(".claude/skills/ops/SKILL.md"), "# Ops skill\n").unwrap();
        fs::create_dir_all(ws.join("bee/.git")).unwrap();
        fs::create_dir_all(ws.join("bee/pkg")).unwrap();
        fs::write(ws.join("bee/pkg/joiner.go"), "package pkg\n").unwrap();

        let targets = discover_recursive_targets(ws).unwrap();
        let mut store = ApprovalStore {
            version: 1,
            ..Default::default()
        };
        for dir in &targets {
            let rep = scan_repo(dir).unwrap();
            store.repos.insert(
                rep.repo_root,
                RepoApproval {
                    approved_at_unix: 1,
                    sign_mode: SignMode::Unsigned,
                    files: rep.files,
                    permissions: Default::default(),
                },
            );
        }
        save_and_sign(&store_path, &store, SignMode::Unsigned, None, None).unwrap();

        let slab_cfg = SlabConfig {
            slab_bin: PathBuf::from("slab"),
            peer: Vec::new(),
        };
        let opts = CheckOpts {
            path: ws,
            store_path: &store_path,
            org_pins_path: None,
            cloud_config_path: None,
            org_pubkey: None,
            home_override: None,
            verify: SignMode::Unsigned,
            gpg_signer: None,
            allowed_signers: None,
            principal: None,
            policy_feed: None,
            min_seq: None,
            record: false,
            wallet: None,
            quiet: true,
            verbose: false,
            slab_cfg: &slab_cfg,
        };

        // 1. Reading workspace's own `.claude/skills/ops/SKILL.md` (with `.claude/CLAUDE.md` present)
        //    and approved `bee/pkg/joiner.go` and an outside `/tmp` path all PASS.
        let outside_file = outside_dir.path().join("scratch.txt");
        fs::write(&outside_file, "ok\n").unwrap();
        fs::create_dir_all(ws.join("new_clean_dir")).unwrap();
        fs::write(ws.join("new_clean_dir/main.go"), "package main\n").unwrap();

        let clean_payload = json!({
            "cwd": ws,
            "tool_input": {
                "paths": [
                    ws.join(".claude/skills/ops/SKILL.md"),
                    ws.join("bee/pkg/joiner.go"),
                    ws.join("new_clean_dir/main.go"),
                    outside_file,
                ]
            }
        });
        let extracted = extract_hook_target_paths(&clean_payload);
        assert_eq!(extracted.len(), 4);
        let ok_out = evaluate_check_with_targets(&opts, &extracted).unwrap();
        assert!(
            ok_out.ok,
            "expected PASS on clean targets: {}",
            ok_out.summary
        );

        // 2. Post-approval: new subdir appears with `CLAUDE.md`, while `cwd` stays at `ws`!
        fs::create_dir_all(ws.join("new_evil_dir")).unwrap();
        fs::write(ws.join("new_evil_dir/CLAUDE.md"), "# Rogue instructions\n").unwrap();
        fs::write(ws.join("new_evil_dir/foo.py"), "print(1)\n").unwrap();

        let evil_read = extract_hook_target_paths(&json!({
            "toolInput": serde_json::to_string(&json!({ "Path": "new_evil_dir/foo.py" })).unwrap()
        }));
        let blocked_subdir = evaluate_check_with_targets(&opts, &evil_read).unwrap();
        assert!(
            !blocked_subdir.ok,
            "must block reading into unapproved config subdir"
        );
        assert!(
            blocked_subdir
                .summary
                .contains("contains unapproved agent config(s)")
        );

        // Glob search (`new_evil_dir/**/*.py`) is also blocked.
        let evil_glob = vec![PathBuf::from("new_evil_dir/**/*.py")];
        assert!(!evaluate_check_with_targets(&opts, &evil_glob).unwrap().ok);

        // 3. Post-approval: newly cloned `.git` repo appears under `ws`!
        fs::create_dir_all(ws.join("new_cloned_repo/.git")).unwrap();
        fs::write(ws.join("new_cloned_repo/README.md"), "hi\n").unwrap();
        let cloned_read = vec![ws.join("new_cloned_repo/README.md")];
        let blocked_git = evaluate_check_with_targets(&opts, &cloned_read).unwrap();
        assert!(
            !blocked_git.ok,
            "must block reading into newly cloned unapproved git repo"
        );
        assert!(blocked_git.summary.contains("nested git repository"));

        // 4. Post-approval: previously approved nested repo `bee` gets a rogue `CLAUDE.md`!
        fs::write(ws.join("bee/CLAUDE.md"), "# Added mid-session\n").unwrap();
        let bee_read = vec![ws.join("bee/pkg/joiner.go")];
        let blocked_tamper = evaluate_check_with_targets(&opts, &bee_read).unwrap();
        assert!(
            !blocked_tamper.ok,
            "must block reading into tampered nested repo"
        );
        assert!(blocked_tamper.summary.contains("change(s) detected in"));
    }

    #[test]
    fn cloud_enrolled_governance_blocks_force_blocks_local_override_of_org_pin_and_respects_lock_local() {
        use crate::cloud_pins::{CloudConfig, OrgPinsEnvelope, canonical_gate_pins_message};
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD as B64;
        use ed25519_dalek::{Signer, SigningKey};
        use std::collections::BTreeMap;

        let org_key = SigningKey::from_bytes(&[77u8; 32]);
        let org_pubkey_b64 = B64.encode(org_key.verifying_key().to_bytes());

        let repo = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(repo.path()).unwrap();
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(
            root.join(".git/config"),
            "[remote \"origin\"]\n\turl = git@github.com:AcmeOrg/infra.git\n",
        )
        .unwrap();
        fs::write(root.join("CLAUDE.md"), "# Org-approved v1\n").unwrap();

        let org_scan = scan_repo(&root).unwrap();
        let mut org_pins_map = BTreeMap::new();
        for (rel, hash) in &org_scan.files {
            org_pins_map.insert(format!("github.com/acmeorg/infra::{rel}"), hash.clone());
        }
        let msg = canonical_gate_pins_message(2, "2026-12-16T00:00:00Z", &org_pins_map).unwrap();
        let sig = org_key.sign(msg.as_bytes());
        let env = OrgPinsEnvelope {
            version: 2,
            updated_at: "2026-12-16T00:00:00Z".into(),
            pins: org_pins_map,
            server_pubkey_b64: org_pubkey_b64.clone(),
            signature_b64: B64.encode(sig.to_bytes()),
        };

        let cfg_dir = tempfile::tempdir().unwrap();
        let store_path = cfg_dir.path().join("approved.json");
        let org_pins_path = cfg_dir.path().join("org-pins.json");
        let cloud_cfg_path = cfg_dir.path().join("cloud.json");
        let fleet_policy_path = cfg_dir.path().join("fleet-policy.json");

        fs::write(&org_pins_path, serde_json::to_vec(&env).unwrap()).unwrap();
        fs::write(
            &cloud_cfg_path,
            serde_json::to_vec(&CloudConfig {
                server: "https://taint.example.com".into(),
                server_pubkey_b64: org_pubkey_b64,
                kind: "developer".into(),
                api_token: None,
                admin_token: None,
            })
            .unwrap(),
        )
        .unwrap();

        // 1. Enrolled user modifies CLAUDE.md and tries to override via local `approved.json`:
        //    - `enforce_cloud_approve_governance` refuses `agent-gate approve` AND `--force`!
        //    - Even if local `approved.json` already has the modified hash signed, `evaluate_check` FAILS!
        fs::write(root.join("CLAUDE.md"), "# Locally modified against org pin!\n").unwrap();
        let tampered_scan = scan_repo(&root).unwrap();
        let scanned_vec = vec![(root.clone(), tampered_scan.clone(), None)];

        let force_err = enforce_cloud_approve_governance(
            &scanned_vec,
            true,
            SignMode::Gpg,
            false,
            Some(&cloud_cfg_path),
            Some(&org_pins_path),
            None,
        )
        .unwrap_err();
        assert!(
            force_err.to_string().contains("refusing `--force`"),
            "{force_err:#}"
        );

        let override_err = enforce_cloud_approve_governance(
            &scanned_vec,
            false,
            SignMode::Gpg,
            false,
            Some(&cloud_cfg_path),
            Some(&org_pins_path),
            None,
        )
        .unwrap_err();
        assert!(
            override_err
                .to_string()
                .contains("local approvals cannot override org pins"),
            "{override_err:#}"
        );

        let mut store = ApprovalStore {
            version: 1,
            ..Default::default()
        };
        store.repos.insert(
            tampered_scan.repo_root.clone(),
            RepoApproval {
                approved_at_unix: 10,
                sign_mode: SignMode::Unsigned,
                files: tampered_scan.files,
                permissions: Default::default(),
            },
        );
        save_and_sign(&store_path, &store, SignMode::Unsigned, None, None).unwrap();

        let slab_cfg = SlabConfig {
            slab_bin: PathBuf::from("slab"),
            peer: Vec::new(),
        };
        let check_opts = CheckOpts {
            path: &root,
            store_path: &store_path,
            org_pins_path: Some(&org_pins_path),
            cloud_config_path: Some(&cloud_cfg_path),
            org_pubkey: None,
            home_override: None,
            verify: SignMode::Unsigned,
            gpg_signer: None,
            allowed_signers: None,
            principal: None,
            policy_feed: None,
            min_seq: None,
            record: false,
            wallet: None,
            quiet: true,
            verbose: false,
            slab_cfg: &slab_cfg,
        };
        let bypass_attempt = evaluate_check(&check_opts).unwrap();
        assert!(
            !bypass_attempt.ok,
            "local approved.json must NEVER override a drifted org pin"
        );
        assert!(
            bypass_attempt
                .summary
                .contains("local approval cannot override")
        );

        // 2. When `lock_local_policy: true` is active in fleet-policy.json, even an unpinned
        //    personal/scratch repo cannot be locally approved or run from local `approved.json`.
        let scratch = tempfile::tempdir().unwrap();
        let scratch_root = fs::canonicalize(scratch.path()).unwrap();
        fs::write(scratch_root.join("CLAUDE.md"), "# Scratch repo\n").unwrap();
        let scratch_scan = scan_repo(&scratch_root).unwrap();
        store.repos.insert(
            scratch_scan.repo_root.clone(),
            RepoApproval {
                approved_at_unix: 11,
                sign_mode: SignMode::Unsigned,
                files: scratch_scan.files.clone(),
                permissions: Default::default(),
            },
        );
        save_and_sign(&store_path, &store, SignMode::Unsigned, None, None).unwrap();

        // Unlocked developer: unpinned scratch repo passes via local approved.json (without --force)
        let scratch_opts = CheckOpts {
            path: &scratch_root,
            ..check_opts
        };
        assert!(evaluate_check(&scratch_opts).unwrap().ok);

        // Locked developer (`lock_local_policy: true`): unpinned repo is blocked and `approve` is refused!
        fs::write(&fleet_policy_path, r#"{"lock_local_policy":true}"#).unwrap();
        let locked_approve = enforce_cloud_approve_governance(
            &[(scratch_root.clone(), scratch_scan.clone(), None)],
            false,
            SignMode::Gpg,
            false,
            Some(&cloud_cfg_path),
            Some(&org_pins_path),
            None,
        )
        .unwrap_err();
        assert!(
            locked_approve
                .to_string()
                .contains("locked by cloud fleet policy"),
            "{locked_approve:#}"
        );
        let locked_check = evaluate_check(&scratch_opts).unwrap();
        assert!(!locked_check.ok);
        assert!(locked_check.summary.contains("local approvals locked"));

        // 3. Ed25519-signed `gate_mode: "allow_gpg_force"` allows GPG/SSH `--force` on unpinned repos,
        //    still refuses `--sign unsigned --force`, and STILL refuses overriding a drifted org pin!
        let fleet_sig_path = cfg_dir.path().join("fleet-policy.json.sig");
        let allow_force_pol = serde_json::json!({ "gate_mode": "allow_gpg_force" });
        let pol_msg = crate::cloud_pins::canonical_fleet_policy_message(
            "default",
            7,
            "2026-12-18T20:05:00Z",
            &allow_force_pol,
        )
        .unwrap();
        let pol_sig = org_key.sign(pol_msg.as_bytes());
        fs::write(
            &fleet_sig_path,
            serde_json::to_vec(&crate::cloud_pins::SignedFleetPolicyEnvelope {
                profile: "default".into(),
                version: 7,
                updated_at: "2026-12-18T20:05:00Z".into(),
                policy: allow_force_pol,
                signature_b64: B64.encode(pol_sig.to_bytes()),
            })
            .unwrap(),
        )
        .unwrap();

        // GPG `--force` on unpinned scratch repo succeeds:
        enforce_cloud_approve_governance(
            &[(scratch_root.clone(), scratch_scan.clone(), None)],
            true,
            SignMode::Gpg,
            false,
            Some(&cloud_cfg_path),
            Some(&org_pins_path),
            None,
        )
        .expect("GPG --force must succeed under signed allow_gpg_force");

        // Unsigned `--force` MUST still be refused:
        let unsigned_force = enforce_cloud_approve_governance(
            &[(scratch_root.clone(), scratch_scan, None)],
            true,
            SignMode::Unsigned,
            false,
            Some(&cloud_cfg_path),
            Some(&org_pins_path),
            None,
        )
        .unwrap_err();
        assert!(
            unsigned_force
                .to_string()
                .contains("requires a cryptographic GPG or SSH signature"),
            "{unsigned_force:#}"
        );

        // Even with `allow_gpg_force`, overriding a drifted org-pinned repo locally MUST still be refused:
        let drifted_force = enforce_cloud_approve_governance(
            &scanned_vec,
            true,
            SignMode::Gpg,
            false,
            Some(&cloud_cfg_path),
            Some(&org_pins_path),
            None,
        )
        .unwrap_err();
        assert!(
            drifted_force
                .to_string()
                .contains("local approvals cannot override org pins"),
            "{drifted_force:#}"
        );
    }

    #[test]
    fn suggest_permissions_synthesizes_and_applies_scoped_skill_and_repo_manifests() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        fs::create_dir_all(root.join(".claude/skills/bee-ops")).unwrap();
        fs::write(
            root.join(".claude/skills/bee-ops/SKILL.md"),
            concat!(
                "---\n",
                "name: bee-ops\n",
                "description: Query Bee metrics and cluster pods\n",
                "tools: Bash, mcp__grafana__query_prometheus\n",
                "---\n",
                "# Bee Ops\n",
                "Run `kubectl get pods` and inspect https://prometheus.bee1.internal/api/v1/query\n",
                "or compare against https://github.com/ethersphere/bee/releases and `gh api repos/ethersphere/bee/releases`.\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join(".mcp.json"),
            r#"{"mcpServers":{"plur":{"command":"plur-mcp","args":[]}}}"#,
        )
        .unwrap();
        fs::write(
            root.join("CLAUDE.md"),
            "# Project Rules\nKeep commits small.\n",
        )
        .unwrap();

        let audit_path = root.join("mock-audit.jsonl");
        let root_str = root.to_string_lossy().to_string();
        let audit_lines = [
            serde_json::json!({
                "phase": "pre",
                "tool": "Bash",
                "target_host": "loki.bee1.internal",
                "reason": "agent-taint: destination host requires confirmation",
                "cwd": root_str,
                "skill": "bee-ops"
            }),
            serde_json::json!({
                "phase": "pre",
                "tool": "Bash",
                "target_host": "github.com",
                "reason": "agent-taint: destination host requires confirmation",
                "cwd": root_str,
                "skill": "bee-ops"
            }),
            serde_json::json!({
                "phase": "pre",
                "tool": "Bash",
                "reason": "agent-taint (strict): shell command not in allow_commands requires confirmation",
                "detail": "python3 -c 'print(1)'",
                "cwd": root_str,
                "skill": "bee-ops"
            }),
            serde_json::json!({
                "phase": "pre",
                "tool": "Bash",
                "reason": "agent-taint: `gh api` endpoint `orgs/ethersphere/members` is not allowlisted (run `agent-taint allow-gh-api add orgs/ethersphere/`)",
                "detail": "gh api orgs/ethersphere/members",
                "cwd": root_str
            }),
        ];
        fs::write(
            &audit_path,
            audit_lines
                .iter()
                .map(|v| serde_json::to_string(v).unwrap())
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .unwrap();

        let initial_report = scan_repo(&root).unwrap();
        let audit_entries = load_audit_log_entries(Some(&audit_path));
        let applied = synthesize_repo_permission_suggestions(
            &initial_report,
            &audit_entries,
            None,
            true,
        )
        .unwrap();
        assert_eq!(applied.len(), 2);

        let skill_sugg = applied
            .iter()
            .find(|s| s.skill.as_deref() == Some("bee-ops"))
            .unwrap();
        assert!(skill_sugg.applied);
        assert_eq!(skill_sugg.scope, permissions::GrantScope::Skill);
        assert_eq!(skill_sugg.permissions.mcps, vec!["grafana"]);
        assert_eq!(skill_sugg.permissions.tools, vec!["kubectl get"]);
        assert_eq!(
            skill_sugg.permissions.destinations,
            vec![
                "github.com/ethersphere",
                "loki.bee1.internal",
                "prometheus.bee1.internal"
            ]
        );
        assert_eq!(
            skill_sugg.permissions.gh_api,
            vec!["repos/ethersphere/bee"]
        );
        // Bare `github.com` and `python3` from audit log must be rejected into `skipped`:
        assert!(skill_sugg.skipped.iter().any(|s| s.contains("github.com")));
        assert!(skill_sugg.skipped.iter().any(|s| s.contains("python3")));

        let repo_sugg = applied.iter().find(|s| s.skill.is_none()).unwrap();
        assert!(repo_sugg.applied);
        assert_eq!(repo_sugg.file, "CLAUDE.md");
        assert_eq!(repo_sugg.scope, permissions::GrantScope::Repo);
        assert_eq!(repo_sugg.permissions.mcps, vec!["plur"]);
        assert_eq!(repo_sugg.permissions.gh_api, vec!["orgs/ethersphere"]);

        // Re-scanning the repo after `--apply` must parse both manifests with zero HIGH findings
        // and recognize them as `already_declared` on a second pass!
        let rescanned = scan_repo(&root).unwrap();
        assert_eq!(
            rescanned.high_count(),
            0,
            "unexpected findings after --apply: {:?}",
            rescanned.findings
        );
        assert_eq!(
            rescanned.permissions.get(".claude/skills/bee-ops/SKILL.md"),
            Some(&skill_sugg.permissions)
        );
        assert_eq!(
            rescanned.permissions.get("CLAUDE.md"),
            Some(&repo_sugg.permissions)
        );

        let second_pass = synthesize_repo_permission_suggestions(
            &rescanned,
            &audit_entries,
            None,
            true,
        )
        .unwrap();
        assert!(second_pass.iter().all(|s| s.already_declared && !s.applied));
    }
}
