mod guards;
mod install;
mod scanner;
mod slab_backend;
mod store;

use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::{Value, json};

use crate::install::{Harness, install_harness};
use crate::scanner::{ScanReport, scan_repo};
use crate::slab_backend::{
    SlabConfig, check_against_policy, fetch_policy_feed, policy_from_scan, publish_policy_feed,
    record_boot_attestation,
};
use crate::store::{
    ApprovalStore, ApprovedRoot, FileChange, RepoApproval, SignMode, default_store_path,
    diff_against_approval, load_verified, now_unix, resolve_approved_root, save_and_sign,
};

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
    /// Approve the current repository's agent config hashes in the local store
    Approve {
        /// Repository path (default: current directory)
        #[arg(default_value = ".")]
        path: PathBuf,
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

fn print_scan(report: &ScanReport) {
    println!("Repo: {}", report.repo_root);
    println!("Agent config files ({}):", report.files.len());
    for (path, hash) in &report.files {
        let short = if hash.len() > 16 { &hash[..16] } else { hash };
        println!("  {short}…  {path}");
    }
    if report.findings.is_empty() {
        println!("Static findings: none");
    } else {
        println!("Static findings ({}):", report.findings.len());
        for f in &report.findings {
            println!("  [{}] {} ({}): {}", f.severity, f.file, f.rule, f.message);
        }
    }
    if !report.skills.is_empty() {
        println!("Skill profiles ({}):", report.skills.len());
        for s in &report.skills {
            let caps = if s.capabilities.is_empty() {
                "read-only".to_string()
            } else {
                s.capabilities.join(", ")
            };
            let mut extras = Vec::new();
            if !s.clis.is_empty() {
                extras.push(format!("clis: {}", s.clis.join(", ")));
            }
            if !s.hosts.is_empty() {
                extras.push(format!("hosts: {}", s.hosts.join(", ")));
            }
            if extras.is_empty() {
                println!("  [{:<6}] {}  caps: {}", s.risk, s.name, caps);
            } else {
                println!(
                    "  [{:<6}] {}  caps: {}  ({})",
                    s.risk,
                    s.name,
                    caps,
                    extras.join("; ")
                );
            }
        }
    }
}

struct CheckOpts<'a> {
    path: &'a Path,
    store_path: &'a Path,
    verify: SignMode,
    gpg_signer: Option<&'a str>,
    allowed_signers: Option<&'a Path>,
    principal: Option<&'a str>,
    policy_feed: Option<&'a str>,
    min_seq: Option<u64>,
    record: bool,
    wallet: Option<&'a Path>,
    quiet: bool,
    slab_cfg: &'a SlabConfig,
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
    let mut header_lines = Vec::new();
    let mut details = Vec::new();
    let report;
    let ok;
    let summary;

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
        let store = load_verified(
            opts.store_path,
            opts.verify,
            opts.gpg_signer,
            opts.allowed_signers,
            opts.principal,
            opts.quiet,
        )?;
        match resolve_approved_root(&canon_path, &store)? {
            ApprovedRoot::NotApproved => {
                report = scan_repo(&canon_path)?;
                ok = false;
                summary = format!(
                    "Local approval: FAIL (repo {} not approved in {}; run `agent-gate approve`)",
                    report.repo_root,
                    opts.store_path.display()
                );
            }
            ApprovedRoot::NestedGitRepo {
                nested_root,
                ancestor,
            } => {
                report = scan_repo(&nested_root)?;
                ok = false;
                summary = format!(
                    "Local approval: FAIL ({} is a nested git repository inside approved {}; run `agent-gate approve {}`)",
                    nested_root.display(),
                    ancestor.display(),
                    nested_root.display()
                );
            }
            ApprovedRoot::SubdirHasConfigs {
                subdir,
                ancestor,
                files,
            } => {
                report = scan_repo(&subdir)?;
                ok = false;
                summary = format!(
                    "Local approval: FAIL (subdir {} inside approved {} contains unapproved agent config(s): {}; run `agent-gate approve {}`)",
                    subdir.display(),
                    ancestor.display(),
                    files.join(", "),
                    subdir.display()
                );
            }
            ApprovedRoot::Approved { root, approval } => {
                report = scan_repo(&root)?;
                if let Some(changed) = guard_changes(&store) {
                    ok = false;
                    summary = format!(
                        "Runtime guard: FAIL ({} change(s) to agent-taint since approval; run `agent-gate refresh-guards` after upgrading)",
                        changed.len()
                    );
                    details.extend(changed.into_iter().map(|c| format!("  ! {c}")));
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
                        for c in &diff.changes {
                            match c {
                                FileChange::Added(p) => details.push(format!("  + NEW      {p}")),
                                FileChange::Modified(p) => {
                                    details.push(format!("  ~ MODIFIED {p}"))
                                }
                                FileChange::Removed(p) => details.push(format!("  - REMOVED  {p}")),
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
        print_scan(&outcome.report);
        for line in &outcome.header_lines {
            println!("{line}");
        }
        if opts.policy_feed.is_none() {
            println!();
        }
        println!("{}", outcome.summary);
        for d in &outcome.details {
            println!("{d}");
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

fn run_hook(harness: HookHarness, opts: &CheckOpts<'_>, audit: bool) -> ExitCode {
    let payload = read_hook_payload();
    let repo_path = extract_hook_repo_path(&payload);
    let check_opts = CheckOpts {
        path: &repo_path,
        store_path: opts.store_path,
        verify: opts.verify,
        gpg_signer: opts.gpg_signer,
        allowed_signers: opts.allowed_signers,
        principal: opts.principal,
        policy_feed: opts.policy_feed,
        min_seq: opts.min_seq,
        record: false,
        wallet: None,
        quiet: true,
        slab_cfg: opts.slab_cfg,
    };

    let mut failure_msg: Option<String> = match evaluate_check(&check_opts) {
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
    let slab_cfg = SlabConfig {
        slab_bin: cli.slab_bin,
        peer: cli.slab_peer,
    };

    match cli.command {
        Cmd::Scan { path, json, ci } => {
            let report = scan_repo(&path)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_scan(&report);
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
            println!(
                "Re-pinning agent-taint: binary and {} Claude Code hook(s), {} plugin file(s)",
                guard.claude_hooks.len(),
                guard.plugin_files.len()
            );
            if !store.allowed_guard_hashes.is_empty() {
                println!(
                    "Pre-approved upgrade binary hashes: {}",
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
                "Refreshed runtime guard pins and re-signed {} (mode: {sign})",
                store_path.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Approve {
            path,
            sign,
            gpg_key,
            ssh_key,
            force,
        } => {
            let report = scan_repo(&path)?;
            print_scan(&report);
            if report.high_count() > 0 && !force {
                bail!(
                    "refusing to approve: {} HIGH severity finding(s) detected (review and pass --force if intentional)",
                    report.high_count()
                );
            }

            let mut store = store::load_for_update(&store_path, sign, ssh_key.as_deref())?;
            store.version = 1;
            let guard = guards::snapshot(&install::home_dir()?);
            if guard.is_installed() {
                println!(
                    "Pinning agent-taint: binary and {} Claude Code hook(s), {} plugin file(s)",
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
            store.repos.insert(
                report.repo_root.clone(),
                RepoApproval {
                    approved_at_unix: now_unix(),
                    sign_mode: sign,
                    files: report.files.clone(),
                },
            );

            save_and_sign(
                &store_path,
                &store,
                sign,
                gpg_key.as_deref(),
                ssh_key.as_deref(),
            )?;
            println!(
                "\nApproved {} file(s) for {} (mode: {sign}, store: {})",
                report.files.len(),
                report.repo_root,
                store_path.display()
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
        } => {
            let ok = run_check(&CheckOpts {
                path: &path,
                store_path: &store_path,
                verify,
                gpg_signer: gpg_key.as_deref(),
                allowed_signers: allowed_signers.as_deref(),
                principal: principal.as_deref(),
                policy_feed: policy_feed.as_deref(),
                min_seq,
                record,
                wallet: wallet.as_deref(),
                quiet,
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
                verify,
                gpg_signer: gpg_key.as_deref(),
                allowed_signers: allowed_signers.as_deref(),
                principal: principal.as_deref(),
                policy_feed: policy_feed.as_deref(),
                min_seq,
                record,
                wallet: wallet.as_deref(),
                quiet: !verbose,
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
                verify,
                gpg_signer: gpg_key.as_deref(),
                allowed_signers: allowed_signers.as_deref(),
                principal: principal.as_deref(),
                policy_feed: policy_feed.as_deref(),
                min_seq,
                record: false,
                wallet: None,
                quiet: true,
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
            verify: SignMode::Unsigned,
            gpg_signer: None,
            allowed_signers: None,
            principal: None,
            policy_feed: None,
            min_seq: None,
            record: false,
            wallet: None,
            quiet: true,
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
}
