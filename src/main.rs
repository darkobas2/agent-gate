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
    CloudGateGovernance, OrgPinOutcome, default_cloud_config_path, default_org_pins_path,
    evaluate_cloud_enrollment_for_repo, push_gate_pins, resolve_org_check_root,
    verify_repo_against_org_pins,
};
use crate::install::{Harness, install_harness};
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
    /// Install user-level plugin/hook for Claude Code, Antigravity (agy), or OpenCode
    Install {
        /// Target AI coding harness
        #[arg(value_enum)]
        harness: Harness,
        /// Verification mode the hook will enforce (default: gpg)
        #[arg(long, value_enum, default_value_t = SignMode::Gpg)]
        verify: SignMode,
        /// Full GPG fingerprint the hook requires the approval store to be signed by
        #[arg(long)]
        gpg_key: Option<String>,
        /// Install hook in audit/learn mode (logs would-be blocks without blocking)
        #[arg(long)]
        audit: bool,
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
    verify_repo_against_org_pins(repo_root, report, org_pins, cloud_cfg, opts.org_pubkey)
}

fn cloud_governance_for(repo_root: &Path, opts: &CheckOpts<'_>) -> CloudGateGovernance {
    opts.cloud_config_path
        .and_then(|p| evaluate_cloud_enrollment_for_repo(repo_root, p).ok())
        .unwrap_or_default()
}

fn enforce_cloud_approve_governance(
    scanned: &[(PathBuf, ScanReport, Option<RepoApproval>)],
    force: bool,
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
        if force {
            if report.high_count() > 0 {
                bail!(
                    "refusing `--force` on cloud-enrolled endpoint ({}): {} HIGH-severity static finding(s) cannot be overridden locally; remove the risky config or ask a cloud admin to pin it via `agent-gate push --force` / agent-taint-cloud",
                    report.repo_root,
                    report.high_count()
                );
            }
            bail!(
                "refusing `--force` on cloud-enrolled endpoint ({}): `--force` is disabled on cloud-enrolled machines (0 HIGH static findings detected; run `agent-gate approve` without `--force`)",
                report.repo_root
            );
        }
        if gov.lock_local_approvals {
            bail!(
                "refusing local `agent-gate approve` for {}: local approvals are locked by cloud fleet policy (only org-signed `gate-pins:v1` pins from agent-taint-cloud are permitted)",
                report.repo_root
            );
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
    header_lines: Vec<String>,
    summary: String,
    details: Vec<String>,
}

/// Changes to agent-taint since it was pinned at approval; `None` when not pinned or unchanged.
fn guard_changes(store: &ApprovalStore) -> Option<Vec<String>> {
    let approved = store.guards.as_ref()?;
    let home = install::home_dir().ok()?;
    let changed = guards::diff_with_allowlist(
        approved,
        &guards::snapshot(&home),
        &store.allowed_guard_hashes,
    );
    (!changed.is_empty()).then_some(changed)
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

        if !opts.store_path.exists() {
            let org_root = resolve_org_check_root(&canon_path)?;
            let check_root = org_root.as_deref().unwrap_or(&canon_path);
            let candidate_report = scan_repo(check_root)?;
            match try_org_pins(check_root, &candidate_report, opts) {
                OrgPinOutcome::Approved { scope, version } => {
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
                    summary = format!(
                        "Org-signed approval (gate-pins:v1): FAIL ({reason}; no local store at {})",
                        opts.store_path.display()
                    );
                }
                OrgPinOutcome::NotConfigured | OrgPinOutcome::ScopeNotPinned { .. } => {
                    if cloud_governance_for(check_root, opts).lock_local_approvals {
                        report = candidate_report;
                        ok = false;
                        summary = format!(
                            "Cloud fleet policy: FAIL (local approvals locked; repo {} is not pinned in org-signed gate-pins:v1)",
                            report.repo_root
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
            let runtime_guard_err = guard_changes(&store);

            match resolve_approved_root(&canon_path, &store)? {
                ApprovedRoot::NotApproved => {
                    if let Some(changed) = runtime_guard_err {
                        report = scan_repo(&canon_path)?;
                        ok = false;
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
                        if let OrgPinOutcome::Approved { scope, version } = org_outcome {
                            report = candidate_report;
                            ok = true;
                            summary = format!(
                                "Org-signed approval (gate-pins:v1, scope {scope}, v{version}): PASS ({} files verified)",
                                report.files.len()
                            );
                        } else {
                            let gov = cloud_governance_for(check_root, opts);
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
                ApprovedRoot::NestedGitRepo {
                    nested_root,
                    ancestor,
                } => {
                    report = scan_repo(&nested_root)?;
                    if let Some(changed) = runtime_guard_err {
                        ok = false;
                        summary = format!(
                            "Runtime guard: FAIL ({} change(s) to agent-taint since approval; run `agent-gate refresh-guards` after upgrading)",
                            changed.len()
                        );
                        details.extend(changed.into_iter().map(|c| format!("  ! {c}")));
                    } else {
                        let org_outcome = try_org_pins(&nested_root, &report, opts);
                        if let OrgPinOutcome::Approved { scope, version } = org_outcome {
                            ok = true;
                            summary = format!(
                                "Org-signed approval (gate-pins:v1, scope {scope}, v{version}): PASS ({} files verified)",
                                report.files.len()
                            );
                        } else {
                            ok = false;
                            summary = format!(
                                "Local approval: FAIL ({} is a nested git repository inside approved {}; run `agent-gate approve {}`)",
                                nested_root.display(),
                                ancestor.display(),
                                nested_root.display()
                            );
                            append_org_pin_diagnostics(&org_outcome, &mut details);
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
                        summary = format!(
                            "Runtime guard: FAIL ({} change(s) to agent-taint since approval; run `agent-gate refresh-guards` after upgrading)",
                            changed.len()
                        );
                        details.extend(changed.into_iter().map(|c| format!("  ! {c}")));
                    } else {
                        let org_outcome = try_org_pins(&subdir, &report, opts);
                        if let OrgPinOutcome::Approved { scope, version } = org_outcome {
                            ok = true;
                            summary = format!(
                                "Org-signed approval (gate-pins:v1, scope {scope}, v{version}): PASS ({} files verified)",
                                report.files.len()
                            );
                        } else {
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
                ApprovedRoot::Approved { root, approval } => {
                    report = scan_repo(&root)?;
                    if let Some(changed) = runtime_guard_err {
                        ok = false;
                        summary = format!(
                            "Runtime guard: FAIL ({} change(s) to agent-taint since approval; run `agent-gate refresh-guards` after upgrading)",
                            changed.len()
                        );
                        details.extend(changed.into_iter().map(|c| format!("  ! {c}")));
                    } else {
                        let gov = cloud_governance_for(&root, opts);
                        let org_outcome = try_org_pins(&root, &report, opts);
                        match org_outcome {
                            OrgPinOutcome::Approved { scope, version } => {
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
                                summary = format!(
                                    "Org-signed approval (gate-pins:v1, scope {scope}, v{version}): FAIL ({} change(s) from org pin; local approval cannot override)",
                                    changes.len()
                                );
                                details.extend(changes.iter().map(format_file_change));
                            }
                            OrgPinOutcome::InvalidManifest(ref reason) => {
                                ok = false;
                                summary = format!(
                                    "Org-signed approval (gate-pins:v1): FAIL ({reason})"
                                );
                            }
                            OrgPinOutcome::NotConfigured | OrgPinOutcome::ScopeNotPinned { .. } => {
                                if gov.lock_local_approvals {
                                    ok = false;
                                    summary = format!(
                                        "Cloud fleet policy: FAIL (local approvals locked; repo {} is not pinned in org-signed gate-pins:v1)",
                                        report.repo_root
                                    );
                                    append_org_pin_diagnostics(&org_outcome, &mut details);
                                } else {
                                    let diff = diff_against_approval(&report, approval);
                                    if diff.is_clean() {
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

                    // When invoked as a PreToolUse hook with tool target paths inside this
                    // approved workspace, verify those subdirectories against the same loaded
                    // store so newly appeared `.git` repos or unapproved nested `CLAUDE.md` dirs
                    // cannot be read while `cwd` remains at the parent workspace root.
                    if ok && !extra_targets.is_empty() {
                        let target_dirs =
                            resolve_scoped_target_dirs(&canon_path, &root, extra_targets);
                        let mut verified_roots = BTreeSet::new();
                        verified_roots.insert(root.clone());

                        for target_dir in target_dirs {
                            match resolve_approved_root(&target_dir, &store)? {
                                ApprovedRoot::NotApproved => {}
                                ApprovedRoot::NestedGitRepo {
                                    nested_root,
                                    ancestor,
                                } => {
                                    let sub_rep = scan_repo(&nested_root)?;
                                    let org_outcome = try_org_pins(&nested_root, &sub_rep, opts);
                                    if !matches!(org_outcome, OrgPinOutcome::Approved { .. }) {
                                        report = sub_rep;
                                        ok = false;
                                        summary = format!(
                                            "Local approval: FAIL ({} is a nested git repository inside approved {}; run `agent-gate approve {}`)",
                                            nested_root.display(),
                                            ancestor.display(),
                                            nested_root.display()
                                        );
                                        append_org_pin_diagnostics(&org_outcome, &mut details);
                                        break;
                                    }
                                }
                                ApprovedRoot::SubdirHasConfigs {
                                    subdir,
                                    ancestor,
                                    files,
                                } => {
                                    let sub_rep = scan_repo(&subdir)?;
                                    let org_outcome = try_org_pins(&subdir, &sub_rep, opts);
                                    if !matches!(org_outcome, OrgPinOutcome::Approved { .. }) {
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
                                ApprovedRoot::Approved {
                                    root: sub_root,
                                    approval: sub_approval,
                                } => {
                                    if verified_roots.insert(sub_root.clone()) {
                                        let sub_rep = scan_repo(&sub_root)?;
                                        let sub_gov = cloud_governance_for(&sub_root, opts);
                                        let org_outcome =
                                            try_org_pins(&sub_root, &sub_rep, opts);
                                        match org_outcome {
                                            OrgPinOutcome::Approved { .. } => {}
                                            OrgPinOutcome::Drifted {
                                                ref scope,
                                                version,
                                                ref changes,
                                            } => {
                                                report = sub_rep;
                                                ok = false;
                                                summary = format!(
                                                    "Org-signed approval (gate-pins:v1, scope {scope}, v{version}): FAIL ({} change(s) from org pin in {}; local approval cannot override)",
                                                    changes.len(),
                                                    sub_root.display()
                                                );
                                                details.extend(
                                                    changes.iter().map(format_file_change),
                                                );
                                                break;
                                            }
                                            OrgPinOutcome::InvalidManifest(ref reason) => {
                                                report = sub_rep;
                                                ok = false;
                                                summary = format!(
                                                    "Org-signed approval (gate-pins:v1): FAIL ({reason})"
                                                );
                                                break;
                                            }
                                            OrgPinOutcome::NotConfigured
                                            | OrgPinOutcome::ScopeNotPinned { .. } => {
                                                if sub_gov.lock_local_approvals {
                                                    report = sub_rep;
                                                    ok = false;
                                                    summary = format!(
                                                        "Cloud fleet policy: FAIL (local approvals locked; nested repo {} is not pinned in org-signed gate-pins:v1)",
                                                        sub_root.display()
                                                    );
                                                    append_org_pin_diagnostics(
                                                        &org_outcome,
                                                        &mut details,
                                                    );
                                                    break;
                                                }
                                                let diff =
                                                    diff_against_approval(&sub_rep, sub_approval);
                                                if !diff.is_clean() {
                                                    report = sub_rep;
                                                    ok = false;
                                                    summary = format!(
                                                        "Local approval ({}): FAIL ({} change(s) detected in {})",
                                                        opts.verify,
                                                        diff.changes.len(),
                                                        sub_root.display()
                                                    );
                                                    details.extend(
                                                        diff.changes.iter().map(format_file_change),
                                                    );
                                                    append_org_pin_diagnostics(
                                                        &org_outcome,
                                                        &mut details,
                                                    );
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
            }
        }
    }

    Ok(CheckOutcome {
        report,
        ok,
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
    if let Some(cwd) = payload.get("cwd").and_then(|v| v.as_str())
        && !cwd.is_empty()
    {
        return PathBuf::from(cwd);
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
    let parsed_str_obj: Option<Value>;
    let tool_args = match payload
        .get("tool_input")
        .or_else(|| payload.get("toolInput"))
        .or_else(|| payload.get("parameters"))
        .or_else(|| payload.get("arguments"))
    {
        Some(Value::Object(_)) => payload
            .get("tool_input")
            .or_else(|| payload.get("toolInput"))
            .or_else(|| payload.get("parameters"))
            .or_else(|| payload.get("arguments")),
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

    let mut out = Vec::new();
    for raw in raw_strings {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.contains("://") {
            continue;
        }
        let expanded = if let Some(rest) = trimmed.strip_prefix("~/")
            && let Ok(home) = install::home_dir()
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

    let mut failure_msg: Option<String> =
        match evaluate_check_with_targets(&check_opts, &target_paths) {
            Ok(outcome) if outcome.ok => None,
            Ok(outcome) => {
                let mut msg = format!("agent-gate: BLOCKED — {}", outcome.summary.trim());
                if !outcome.details.is_empty() {
                    msg.push('\n');
                    msg.push_str(&outcome.details.join("\n"));
                }
                Some(msg)
            }
            Err(e) => Some(format!("agent-gate: BLOCKED — {e:#}")),
        };

    if audit && let Some(msg) = failure_msg.take() {
        append_gate_audit(opts.store_path, harness, &repo_path, &msg);
    }

    match harness {
        HookHarness::Claude => match failure_msg {
            None => ExitCode::SUCCESS,
            Some(msg) => {
                eprintln!("{msg}");
                ExitCode::from(2)
            }
        },
        HookHarness::Cursor => match failure_msg {
            None => {
                println!("{}", json!({ "permission": "allow", "decision": "allow" }));
                ExitCode::SUCCESS
            }
            Some(msg) => {
                println!(
                    "{}",
                    json!({
                        "permission": "deny",
                        "decision": "deny",
                        "reason": msg,
                        "user_message": msg,
                        "agent_message": msg,
                    })
                );
                ExitCode::from(2)
            }
        },
        HookHarness::Vscode => match failure_msg {
            None => {
                println!("{}", json!({ "permissionDecision": "allow" }));
                ExitCode::SUCCESS
            }
            Some(msg) => {
                println!(
                    "{}",
                    json!({
                        "permissionDecision": "deny",
                        "permissionDecisionReason": msg
                    })
                );
                ExitCode::SUCCESS
            }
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
            println!("{out}");
            ExitCode::SUCCESS
        }
    }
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
            let guard = guards::snapshot(&install::home_dir()?);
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
                "  {} Guard pins   agent-taint binary · {} Claude Code hook(s) · {} plugin file(s)",
                st.green("✓"),
                guard.claude_hooks.len(),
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
                push,
                cloud_config_path.as_deref(),
                org_pins_path.as_deref(),
                org_pubkey.as_deref(),
            )?;

            let total_high: usize = scanned.iter().map(|(_, r, _)| r.high_count()).sum();
            if total_high > 0 && !force {
                if scanned.len() == 1 {
                    bail!(
                        "refusing to approve: {} HIGH severity finding(s) detected (review and pass --force if intentional)",
                        total_high
                    );
                }
                let offending: Vec<String> = scanned
                    .iter()
                    .filter(|(_, r, _)| r.high_count() > 0)
                    .map(|(_, r, _)| format!("{} ({})", r.repo_root, r.high_count()))
                    .collect();
                bail!(
                    "refusing to approve: {} HIGH severity finding(s) across {} repo(s): {} (review and pass --force if intentional)",
                    total_high,
                    offending.len(),
                    offending.join(", ")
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
            let guard = guards::snapshot(&install::home_dir()?);
            if guard.is_installed() {
                println!(
                    "  {} Guard pins   agent-taint binary · {} Claude Code hook(s) · {} plugin file(s)",
                    st.green("✓"),
                    guard.claude_hooks.len(),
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
            let ok = run_check(&CheckOpts {
                path: &path,
                store_path: &store_path,
                org_pins_path: org_pins_path.as_deref(),
                cloud_config_path: cloud_config_path.as_deref(),
                org_pubkey: org_pubkey.as_deref(),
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
            })?;
            if !ok {
                eprintln!(
                    "\nagent-gate: BLOCKED — refusing to launch `{}`",
                    command[0]
                );
                return Ok(ExitCode::from(1));
            }
            let status = Command::new(&command[0])
                .args(&command[1..])
                .status()
                .with_context(|| format!("failed to launch `{}`", command[0]))?;
            Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
        }
        Cmd::InitShell { verify, commands } => {
            let defaults = ["claude", "opencode", "agy"];
            let targets: Vec<&str> = if commands.is_empty() {
                defaults.to_vec()
            } else {
                commands.iter().map(String::as_str).collect()
            };
            let verify_flag = if verify == SignMode::Gpg {
                String::new()
            } else {
                format!(" --verify {verify}")
            };
            println!("# Add to ~/.bashrc or ~/.zshrc: eval \"$(agent-gate init-shell)\"");
            for name in targets {
                if name.is_empty()
                    || !name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                {
                    bail!("invalid command name for init-shell: `{name}`");
                }
                println!(
                    "if command -v {name} >/dev/null 2>&1; then\n  {name}() {{ agent-gate run{verify_flag} -- {name} \"$@\"; }}\nfi"
                );
            }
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
            verify,
            gpg_key,
            audit,
        } => {
            install_harness(harness, verify, gpg_key.as_deref(), audit)?;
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
            &[(scratch_root.clone(), scratch_scan, None)],
            false,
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
    }
}
