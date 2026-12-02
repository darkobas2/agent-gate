# agent-gate

[![crates.io](https://img.shields.io/crates/v/agent-gate.svg)](https://crates.io/crates/agent-gate)
[![CI](https://github.com/darkobas2/agent-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/darkobas2/agent-gate/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](Cargo.toml)

Pre-session supply-chain gate for AI coding agents (**Claude Code**, **Cursor**, **VS Code / Copilot**, **Antigravity**, **OpenCode**). Audits a repository's agent configuration (`CLAUDE.md`, `AGENTS.md`, `.mcp.json`, hooks, skills, rules) **before** your agent host trusts it.

- **Local by default:** offline static scanner + BLAKE3 hash approval store outside the repo (`~/.config/agent-gate/approved.json`), protected by **GPG**, **SSH (`ssh-keygen -Y`, FIDO2/YubiKey)**, or unsigned TOFU mode.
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

- **Pins the runtime guard:** when [`agent-taint`](https://github.com/darkobas2/agent-taint) is on `PATH` at `approve`, its binary hash, its Claude Code hook commands, Cursor (`~/.cursor/hooks.json`), VS Code / Copilot (`~/.copilot/hooks/agent-taint.json`), and Antigravity/OpenCode plugin files are recorded in the signed store. Every later `check`/hook fails if any of them changed or disappeared, so switching agent-taint off stops the next tool call (and agent-taint, in turn, asks before anything edits agent-gate's config). Re-run `approve` after upgrading agent-taint.

> For the strongest guarantee (blocking before the host reads any repo files), wrap launches with `agent-gate run -- <claude|agy|opencode>`.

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

The single-developer CLI is open source (MIT / Apache-2.0). If your engineering or security team needs fleet-wide signed repo approvals, MDM deployment, SIEM audit streaming, or hardening alongside [`agent-taint`](https://github.com/darkobas2/agent-taint), open an issue in [darkobas2/agent-gate](https://github.com/darkobas2/agent-gate/issues).
