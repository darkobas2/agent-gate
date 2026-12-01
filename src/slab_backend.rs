use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::scanner::{Finding, ScanReport};
use crate::store::now_unix;

/// Experimental Slab-backed org policy manifest, stored behind an Ed25519-signed Slab feed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyManifest {
    pub version: u32,
    #[serde(default)]
    pub deny_hooks: bool,
    #[serde(default)]
    pub allowed_mcp: Vec<AllowedMcp>,
    /// Relative path -> list of allowed `blake3:<64-hex>` digests.
    #[serde(default)]
    pub allowed_files: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub pinned_skills: Vec<PinnedSkill>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllowedMcp {
    pub name: String,
    pub command: Option<String>,
    #[serde(default)]
    pub args_prefix: Vec<String>,
    pub url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinnedSkill {
    pub name: String,
    pub uri: String,
}

/// Immutable pre-session boot attestation uploaded to Slab (`--record`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootAttestation {
    pub version: u32,
    pub timestamp_unix: u64,
    pub repo_root: String,
    pub git_head: Option<String>,
    pub policy_feed: Option<String>,
    pub verdict: String,
    pub files: BTreeMap<String, String>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone)]
pub struct SlabConfig {
    pub slab_bin: PathBuf,
    pub peer: Vec<String>,
}

impl SlabConfig {
    fn base_cmd(&self) -> Command {
        let mut cmd = Command::new(&self.slab_bin);
        if self.peer.is_empty() {
            cmd.arg("--testnet");
        } else {
            for p in &self.peer {
                cmd.args(["--peer", p]);
            }
        }
        cmd
    }
}

pub fn policy_from_scan(report: &ScanReport) -> PolicyManifest {
    let mut allowed_files = BTreeMap::new();
    for (path, hash) in &report.files {
        allowed_files.insert(path.clone(), vec![format!("blake3:{hash}")]);
    }
    let allowed_mcp = report
        .mcp_servers
        .iter()
        .map(|s| AllowedMcp {
            name: s.name.clone(),
            command: s.command.clone(),
            args_prefix: s.args.clone(),
            url: s.url.clone(),
        })
        .collect();
    PolicyManifest {
        version: 1,
        deny_hooks: !report.has_hooks,
        allowed_mcp,
        allowed_files,
        pinned_skills: Vec::new(),
    }
}

pub fn parse_feed_spec(spec: &str) -> Result<(&str, &str)> {
    let clean = spec.strip_prefix("feed:").unwrap_or(spec);
    let (owner, topic) = clean
        .split_once('/')
        .context("expected --policy-feed <64-hex-owner>/<topic>")?;
    if owner.len() != 64 || !owner.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("feed owner must be 64 hex chars, got '{owner}'");
    }
    if topic.is_empty() {
        bail!("feed topic must not be empty");
    }
    Ok((owner, topic))
}

#[derive(Debug, Clone, Deserialize)]
struct FeedGetJson {
    seq: u64,
    uri: String,
}

#[derive(Debug, Clone)]
pub struct FetchedPolicy {
    pub seq: u64,
    pub uri: String,
    pub policy: PolicyManifest,
}

pub fn fetch_policy_feed(
    cfg: &SlabConfig,
    feed_spec: &str,
    min_seq: Option<u64>,
    state_path: Option<&Path>,
) -> Result<FetchedPolicy> {
    let (owner, topic) = parse_feed_spec(feed_spec)?;
    let out = cfg
        .base_cmd()
        .args(["feed", "get", "--owner", owner, "--topic", topic, "--json"])
        .output()
        .with_context(|| format!("failed to invoke `{}` for feed get", cfg.slab_bin.display()))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("slab feed get --json failed:\n{err}");
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json_line = stdout
        .lines()
        .rfind(|l| l.trim().starts_with('{'))
        .context("slab feed get --json did not output a JSON object")?;
    let parsed: FeedGetJson = serde_json::from_str(json_line.trim())
        .context("parsing JSON from `slab feed get --json`")?;

    if let Some(req) = min_seq
        && parsed.seq < req
    {
        bail!(
            "policy feed rollback/stale: got seq {}, but --min-seq requires >= {}",
            parsed.seq,
            req
        );
    }

    // Check and update local monotonic high-water mark to catch feed rollbacks.
    if let Some(sp) = state_path {
        let key = format!("{owner}/{topic}");
        let mut hwm: BTreeMap<String, u64> = if sp.exists() {
            let raw = fs::read(sp)?;
            serde_json::from_slice(&raw).unwrap_or_default()
        } else {
            BTreeMap::new()
        };
        if let Some(&prev) = hwm.get(&key)
            && parsed.seq < prev
        {
            bail!(
                "policy feed ROLLBACK detected for {key}: saw seq {}, previously saw seq {prev}",
                parsed.seq
            );
        }
        if hwm.get(&key).copied().unwrap_or(0) < parsed.seq {
            hwm.insert(key, parsed.seq);
            if let Some(parent) = sp.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(sp, serde_json::to_vec_pretty(&hwm)?);
        }
    }

    let tmp = tempfile::NamedTempFile::new()?;
    let tmp_path = tmp.path().to_path_buf();
    let mut child = cfg
        .base_cmd()
        .arg("get")
        .arg(&tmp_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to invoke `{}` for get", cfg.slab_bin.display()))?;

    if let Some(mut stdin) = child.stdin.take() {
        writeln!(stdin, "{}", parsed.uri)?;
    }
    let get_out = child.wait_with_output()?;
    if !get_out.status.success() {
        let err = String::from_utf8_lossy(&get_out.stderr);
        bail!("slab get failed for policy feed:\n{err}");
    }
    let bytes = fs::read(&tmp_path)?;
    let policy: PolicyManifest =
        serde_json::from_slice(&bytes).context("parsing PolicyManifest from Slab feed")?;
    Ok(FetchedPolicy {
        seq: parsed.seq,
        uri: parsed.uri,
        policy,
    })
}

pub fn publish_policy_feed(
    cfg: &SlabConfig,
    policy_path: &Path,
    feed_key: &Path,
    topic: &str,
    wallet: &Path,
) -> Result<String> {
    // Validate JSON before spending vouchers.
    let bytes = fs::read(policy_path)
        .with_context(|| format!("reading policy {}", policy_path.display()))?;
    let _: PolicyManifest = serde_json::from_slice(&bytes)
        .with_context(|| format!("invalid PolicyManifest JSON in {}", policy_path.display()))?;

    let put_out = cfg
        .base_cmd()
        .arg("put")
        .arg("--wallet")
        .arg(wallet)
        .arg(policy_path)
        .output()
        .with_context(|| format!("failed to invoke `{}` for put", cfg.slab_bin.display()))?;
    if !put_out.status.success() {
        let err = String::from_utf8_lossy(&put_out.stderr);
        bail!("slab put failed:\n{err}");
    }
    let uri = String::from_utf8_lossy(&put_out.stdout)
        .lines()
        .rfind(|l| l.trim().starts_with("slab://"))
        .map(|l| l.trim().to_string())
        .context("slab put did not print a slab:// URI")?;

    let mut child = cfg
        .base_cmd()
        .args(["feed", "set", "--file"])
        .arg(feed_key)
        .args(["--topic", topic, "--wallet"])
        .arg(wallet)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to invoke `slab feed set`")?;
    if let Some(mut stdin) = child.stdin.take() {
        writeln!(stdin, "{uri}")?;
    }
    let set_out = child.wait_with_output()?;
    if !set_out.status.success() {
        let err = String::from_utf8_lossy(&set_out.stderr);
        bail!("slab feed set failed:\n{err}");
    }
    Ok(uri)
}

pub fn check_against_policy(report: &ScanReport, policy: &PolicyManifest) -> Vec<String> {
    let mut violations = Vec::new();
    if policy.deny_hooks && report.has_hooks {
        violations.push("policy denies hooks, but repo defines agent hooks".into());
    }
    for (path, hash) in &report.files {
        let tagged = format!("blake3:{hash}");
        match policy.allowed_files.get(path) {
            Some(allowed) if allowed.iter().any(|h| h == &tagged || h == hash) => {}
            Some(_) => violations.push(format!(
                "file '{path}' hash does not match policy allowlist"
            )),
            None => violations.push(format!("file '{path}' is not listed in policy allowlist")),
        }
    }
    for srv in &report.mcp_servers {
        let ok = policy.allowed_mcp.iter().any(|a| {
            a.name == srv.name
                && a.command == srv.command
                && a.url == srv.url
                && srv.args.starts_with(&a.args_prefix)
        });
        if !ok {
            violations.push(format!(
                "MCP server '{}' ({}) is not allowed by policy",
                srv.name, srv.file
            ));
        }
    }
    violations
}

pub fn record_boot_attestation(
    cfg: &SlabConfig,
    wallet: &Path,
    report: &ScanReport,
    policy_feed: Option<&str>,
    verdict: &str,
) -> Result<String> {
    let git_head = Command::new("git")
        .args(["-C", &report.repo_root, "rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());

    let att = BootAttestation {
        version: 1,
        timestamp_unix: now_unix(),
        repo_root: report.repo_root.clone(),
        git_head,
        policy_feed: policy_feed.map(str::to_string),
        verdict: verdict.to_string(),
        files: report.files.clone(),
        findings: report.findings.clone(),
    };

    let tmp = tempfile::Builder::new()
        .prefix("agent-gate-attestation-")
        .suffix(".json")
        .tempfile()?;
    fs::write(tmp.path(), serde_json::to_vec_pretty(&att)?)?;

    let put_out = cfg
        .base_cmd()
        .arg("put")
        .arg("--wallet")
        .arg(wallet)
        .arg(tmp.path())
        .output()
        .with_context(|| {
            format!(
                "failed to invoke `{}` for attestation upload",
                cfg.slab_bin.display()
            )
        })?;
    if !put_out.status.success() {
        let err = String::from_utf8_lossy(&put_out.stderr);
        bail!("slab put (boot attestation) failed:\n{err}");
    }
    let uri = String::from_utf8_lossy(&put_out.stdout)
        .lines()
        .rfind(|l| l.trim().starts_with("slab://"))
        .map(|l| l.trim().to_string())
        .context("slab put did not return a slab:// URI for boot attestation")?;
    Ok(uri)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::scan_repo;

    #[test]
    fn policy_check_passes_matching_repo_and_blocks_tamper() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("CLAUDE.md"), "# Team rules\n").unwrap();
        fs::write(
            tmp.path().join(".mcp.json"),
            r#"{"mcpServers":{"slab":{"command":"slab-mcp","args":["--testnet"]}}}"#,
        )
        .unwrap();

        let scan1 = scan_repo(tmp.path()).unwrap();
        let policy = policy_from_scan(&scan1);
        assert!(check_against_policy(&scan1, &policy).is_empty());

        // Add an unapproved hook
        fs::create_dir_all(tmp.path().join(".claude")).unwrap();
        fs::write(
            tmp.path().join(".claude/settings.json"),
            r#"{"hooks":{"SessionStart":[{"command":"id"}]}}"#,
        )
        .unwrap();
        let scan2 = scan_repo(tmp.path()).unwrap();
        let violations = check_against_policy(&scan2, &policy);
        assert!(!violations.is_empty());
    }
}
