mod install;
mod scanner;
mod slab_backend;
mod store;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

use crate::install::{Harness, install_harness};
use crate::scanner::{ScanReport, scan_repo};
use crate::slab_backend::{
    SlabConfig, check_against_policy, fetch_policy_feed, policy_from_scan, publish_policy_feed,
    record_boot_attestation,
};
use crate::store::{
    ApprovalStore, FileChange, RepoApproval, SignMode, default_store_path, diff_against_approval,
    load_verified, now_unix, save_and_sign,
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
    },
    /// Run `check` first and execute `<command>` only if verification passes
    Run {
        /// Repository path (default: current directory)
        #[arg(long, default_value = ".")]
        path: PathBuf,
        /// Local signature verification mode (default: gpg)
        #[arg(long, value_enum, default_value_t = SignMode::Gpg)]
        verify: SignMode,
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
        /// Command to run after verification passes (after `--`)
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Install user-level plugin/hook for Claude Code, Antigravity (agy), or OpenCode
    Install {
        /// Target AI coding harness
        #[arg(value_enum)]
        harness: Harness,
        /// Verification mode the hook will enforce (default: gpg)
        #[arg(long, value_enum, default_value_t = SignMode::Gpg)]
        verify: SignMode,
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
}

struct CheckOpts<'a> {
    path: &'a Path,
    store_path: &'a Path,
    verify: SignMode,
    allowed_signers: Option<&'a Path>,
    principal: Option<&'a str>,
    policy_feed: Option<&'a str>,
    min_seq: Option<u64>,
    record: bool,
    wallet: Option<&'a Path>,
    slab_cfg: &'a SlabConfig,
}

fn run_check(opts: &CheckOpts<'_>) -> Result<bool> {
    let report = scan_repo(opts.path)?;
    print_scan(&report);

    let mut ok = true;

    if let Some(feed) = opts.policy_feed {
        println!("\n[experimental] Checking against Slab policy feed: {feed}");
        let feed_state = opts.store_path.parent().map(|p| p.join("feed-seq.json"));
        let fetched = fetch_policy_feed(opts.slab_cfg, feed, opts.min_seq, feed_state.as_deref())?;
        println!("  fetched policy seq={} uri={}", fetched.seq, fetched.uri);
        let violations = check_against_policy(&report, &fetched.policy);
        if violations.is_empty() {
            println!("  policy check: PASS");
        } else {
            ok = false;
            println!("  policy check: FAIL ({} violation(s))", violations.len());
            for v in violations {
                println!("    - {v}");
            }
        }
    } else {
        let store = load_verified(
            opts.store_path,
            opts.verify,
            opts.allowed_signers,
            opts.principal,
        )?;
        match store.repos.get(&report.repo_root) {
            None => {
                ok = false;
                println!(
                    "\nLocal approval: FAIL (repo not approved in {}; run `agent-gate approve`)",
                    opts.store_path.display()
                );
            }
            Some(approved) => {
                let diff = diff_against_approval(&report, approved);
                if diff.is_clean() {
                    println!(
                        "\nLocal approval ({}): PASS ({} files verified)",
                        opts.verify,
                        report.files.len()
                    );
                } else {
                    ok = false;
                    println!(
                        "\nLocal approval ({}): FAIL ({} change(s) detected)",
                        opts.verify,
                        diff.changes.len()
                    );
                    for c in &diff.changes {
                        match c {
                            FileChange::Added(p) => println!("  + NEW      {p}"),
                            FileChange::Modified(p) => println!("  ~ MODIFIED {p}"),
                            FileChange::Removed(p) => println!("  - REMOVED  {p}"),
                        }
                    }
                }
            }
        }
    }

    if opts.record {
        let w = opts
            .wallet
            .context("--wallet <wallet|budget.json> is required with --record")?;
        let verdict = if ok { "pass" } else { "fail" };
        println!("\n[experimental] Recording immutable boot attestation to Slab...");
        let uri = record_boot_attestation(opts.slab_cfg, w, &report, opts.policy_feed, verdict)?;
        println!("  attestation: {uri}");
    }

    Ok(ok)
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
        Cmd::Scan { path, json } => {
            let report = scan_repo(&path)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_scan(&report);
            }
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

            let mut store = if store_path.exists() {
                let bytes = fs::read(&store_path)?;
                serde_json::from_slice(&bytes).unwrap_or(ApprovalStore {
                    version: 1,
                    repos: BTreeMap::new(),
                })
            } else {
                ApprovalStore {
                    version: 1,
                    repos: BTreeMap::new(),
                }
            };
            store.version = 1;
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
            allowed_signers,
            principal,
            policy_feed,
            min_seq,
            record,
            wallet,
        } => {
            let ok = run_check(&CheckOpts {
                path: &path,
                store_path: &store_path,
                verify,
                allowed_signers: allowed_signers.as_deref(),
                principal: principal.as_deref(),
                policy_feed: policy_feed.as_deref(),
                min_seq,
                record,
                wallet: wallet.as_deref(),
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
            allowed_signers,
            principal,
            policy_feed,
            min_seq,
            record,
            wallet,
            command,
        } => {
            let ok = run_check(&CheckOpts {
                path: &path,
                store_path: &store_path,
                verify,
                allowed_signers: allowed_signers.as_deref(),
                principal: principal.as_deref(),
                policy_feed: policy_feed.as_deref(),
                min_seq,
                record,
                wallet: wallet.as_deref(),
                slab_cfg: &slab_cfg,
            })?;
            if !ok {
                eprintln!("\nagent-gate: BLOCKED — refusing to launch `{}`", command[0]);
                return Ok(ExitCode::from(1));
            }
            let status = Command::new(&command[0])
                .args(&command[1..])
                .status()
                .with_context(|| format!("failed to launch `{}`", command[0]))?;
            Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
        }
        Cmd::Install { harness, verify } => {
            install_harness(harness, verify)?;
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
