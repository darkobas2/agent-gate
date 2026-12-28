# agent-gate

[![crates.io](https://img.shields.io/crates/v/agent-gate.svg)](https://crates.io/crates/agent-gate)
[![CI](https://github.com/darkobas2/agent-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/darkobas2/agent-gate/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](Cargo.toml)

Pre-session supply-chain gate for AI coding agents (**Claude Code**, **Cursor**, **VS Code / Copilot**, **Antigravity**, **OpenCode**). Audits a repository's agent configuration (`CLAUDE.md`, `AGENTS.md`, `.mcp.json`, hooks, skills, rules) **before** your agent host trusts it.

- **Local by default:** offline static scanner + BLAKE3 hash approval store outside the repo (`~/.config/agent-gate/approved.json`), protected by **GPG**, **SSH (`ssh-keygen -Y`, FIDO2/YubiKey)**, or unsigned TOFU mode.
- **Org-signed `taintd cloud` pins (`gate-pins:v1`):** automatically verifies Ed25519-signed org skill & repo config catalogs (`~/.config/agent-gate/org-pins.json`, synced by `agent-taint sync`) offline against the pinned `server_pubkey_b64` in `~/.config/agent-taint/cloud.json`, and supports pushing repo approvals (including declared `permissions:` manifests for Cloud UI review and privilege-diffing) via `agent-gate approve --push` or `agent-gate push`.
- **Experimental Slab backend:** verify against an org's offline-signed Slab policy feed (`--policy-feed <owner>/<topic>`) and record immutable pre-session boot attestations to Slab (`--record --wallet budget.json`).

## Install

```sh
# Prebuilt binary (Linux/macOS x86_64 & arm64, SHA256-verified):
curl -fsSL https://raw.githubusercontent.com/darkobas2/agent-gate/main/install.sh | bash

# Or build from crates.io:
cargo install agent-gate
```

## Quick start (local)

```sh
# 1. Inspect a repo's agent config without approving anything
agent-gate scan /path/to/repo

# CI / PR check mode (exits non-zero on HIGH findings or repo hooks; emits GitHub Actions annotations)
agent-gate scan /path/to/repo --ci

# 2. Approve the current config hashes (default: GPG detached signature)
agent-gate approve /path/to/repo --sign gpg

# Recursively approve a multi-repo workspace (parent + nested .git repos & config subdirs in one signature)
agent-gate approve -r /path/to/workspace --sign gpg
agent-gate approve '/path/to/workspace/**' --sign gpg

# Approve locally AND push BLAKE3 pins to `taintd cloud` (/api/v1/gate-pins, requires TAINTD_ADMIN_TOKEN)
agent-gate approve /path/to/repo --sign gpg --push

# Or push already-approved local hashes for a repo to `taintd cloud`
agent-gate push /path/to/repo --server https://taint.example.com

# Or sign with an SSH key (supports FIDO2 / YubiKey ed25519-sk)
agent-gate approve /path/to/repo --sign ssh --ssh-key ~/.ssh/id_ed25519_sk

# Or unsigned TOFU for quick local testing
agent-gate approve /path/to/repo --sign unsigned

# 3. Gate an agent session (only launches if config matches signed approvals)
agent-gate run /path/to/repo --verify gpg -- claude

# 4. Drop stale/deleted repo & worktree entries from approved.json
agent-gate prune --dry-run
agent-gate prune --sign gpg
```

## Harness plugins (Claude Code, Cursor, VS Code / Copilot, Antigravity, OpenCode)

Install global user-level **session-start + mid-session (`PreToolUse` / `tool.execute.before`)** hooks in one command:

```sh
agent-gate install claude    # merges SessionStart + PreToolUse hooks into ~/.claude/settings.json
agent-gate install cursor    # merges failClosed preToolUse hook into ~/.cursor/hooks.json
agent-gate install vscode    # installs ~/.copilot/hooks/agent-gate.json (VS Code / Copilot)
agent-gate install agy       # installs native plugin (SessionStart + PreToolUse) to ~/.gemini/config/plugins/agent-gate/
agent-gate install opencode  # installs plugin (session.created + tool.execute.before) to ~/.config/opencode/plugins/agent-gate.ts
```

- **Mid-session tamper protection:** `PreToolUse` (Claude Code & Antigravity via `agent-gate hook <claude|agy>`) and `tool.execute.before` (OpenCode via `agent-gate check --quiet`) re-verify config hashes before every tool call — silently on pass, blocking immediately if an agent config file is modified, added, or removed mid-session (e.g., via `git pull` or a write tool).
- Ready-to-use plugin bundles are also shipped in `plugins/claude-code/`, `plugins/antigravity/`, and `plugins/opencode/`.

- **Pins the runtime guard:** when [`agent-taint`](https://github.com/darkobas2/agent-taint) is on `PATH` at `approve`, its binary hash, its Claude Code hook commands, Cursor (`~/.cursor/hooks.json`), VS Code / Copilot (`~/.copilot/hooks/agent-taint.json`), and Antigravity/OpenCode plugin files are recorded in the signed store. Every later `check`/hook fails if any of them changed or disappeared, so switching agent-taint off stops the next tool call (and agent-taint, in turn, asks before anything edits agent-gate's config). After upgrading `agent-taint`, run `agent-gate refresh-guards` (or `agent-gate refresh-guards --allow-hash <blake3>`) to re-pin the upgraded guard binary across all approved repos.

> For the strongest guarantee (blocking before the host reads any repo files), wrap launches with `agent-gate run -- <claude|agy|opencode>`.

## Declared runtime permissions (`agent-taint` auto-grants)

Skills (`SKILL.md`), subagents (`.claude/agents/*.md`), rules (`.cursor/rules/*.mdc`, `.cursorrules`), and project instructions (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`) can declare narrow runtime permissions via YAML frontmatter (`permissions:`), a fenced ```` ```permissions ```` block, or an explicit `## Agent Permissions` section:

```yaml
---
name: bee-finance
description: Check Gnosis RPC and Grafana metrics
permissions:
  scope: repo # `repo` (default, active anywhere in approved repo) or `skill` (active only when skill/subagent is invoked)
  tools:
    - kubectl top
    - gdg
  destinations:
    - rpc-gnosis-haproxy.default.svc.bee2.local
    - github.com/ethersphere/bee
  mcps:
    - grafana
  gh_api:
    - repos/ethersphere/bee/pulls
---
```

- **Strict validation in `agent-gate scan` / `approve`:** wildcards (`*`), bare multi-tenant hosts without an `/owner` subpath (`github.com`, `raw.githubusercontent.com`, `s3.amazonaws.com`, etc.), cloud IMDS addresses (`169.254.169.254`), shell-escape/secret CLIs (`bash`, `python3`, `kubectl exec`, `docker run`, `bws`, `agent-taint`), and control-plane MCPs (`taintd`) are rejected as `[HIGH] invalid-permission-grant` findings.
- **Cryptographic + live BLAKE3 verification in `agent-taint`:** once signed via `agent-gate approve --sign gpg|ssh` (or org-signed `org-pins.json` `gate-pins:v1`), `agent-taint` verifies the detached store signature offline (`gpgv` or `ssh-keygen -Y verify` — never invoking `gpg` or `scdaemon`) **and** re-checks the live BLAKE3 digest of every config file in the repo before folding `tools`, `destinations`, `mcps`, and `gh_api` into the effective policy. Unsigned stores or post-approval edits fail closed.

## Experimental Slab mode

Requires the `slab` CLI on `PATH` (or `--slab-bin /path/to/slab`).

```sh
# Generate a policy manifest from a trusted checkout
agent-gate slab init-policy /path/to/repo --out policy.json

# Publish it to an Ed25519-signed Slab feed
agent-gate slab publish-policy \
  --policy policy.json \
  --feed-key policy-feed.json \
  --topic agent-policy \
  --wallet wallet.json

# Check a repo against the signed Slab policy feed & record a boot attestation
agent-gate check /path/to/repo \
  --policy-feed <64-hex-owner>/agent-policy \
  --record --wallet budget.json
```

## Teams & Enterprise

The single-developer CLI is open source (MIT / Apache-2.0). If your engineering or security team needs fleet-wide signed repo approvals, MDM deployment, SIEM audit streaming, or hardening alongside [`agent-taint`](https://taintd.dev), email [hello@taintd.dev](mailto:hello@taintd.dev).
