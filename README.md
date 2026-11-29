# agent-gate

Pre-session supply-chain gate for AI coding agents. Audits a repository's agent configuration (`CLAUDE.md`, `AGENTS.md`, `.mcp.json`, hooks, skills, rules) **before** your agent host trusts it.

- **Local by default:** offline static scanner + BLAKE3 hash approval store outside the repo (`~/.config/agent-gate/approved.json`), protected by **GPG**, **SSH (`ssh-keygen -Y`, FIDO2/YubiKey)**, or unsigned TOFU mode.
- **Experimental Slab backend:** verify against an org's offline-signed Slab policy feed (`--policy-feed <owner>/<topic>`) and record immutable pre-session boot attestations to Slab (`--record --wallet budget.json`).

## Quick start (local)

```sh
# 1. Inspect a repo's agent config without approving anything
agent-gate scan /path/to/repo

# 2. Approve the current config hashes (default: GPG detached signature)
agent-gate approve /path/to/repo --sign gpg

# Or sign with an SSH key (supports FIDO2 / YubiKey ed25519-sk)
agent-gate approve /path/to/repo --sign ssh --ssh-key ~/.ssh/id_ed25519_sk

# Or unsigned TOFU for quick local testing
agent-gate approve /path/to/repo --sign unsigned

# 3. Gate an agent session (only launches if config matches signed approvals)
agent-gate run /path/to/repo --verify gpg -- claude
```

## Harness plugins (Claude Code, Antigravity, OpenCode)

Install global user-level **session-start + mid-session (`PreToolUse` / `tool.execute.before`)** hooks in one command:

```sh
agent-gate install claude    # merges SessionStart + PreToolUse hooks into ~/.claude/settings.json
agent-gate install agy       # installs native plugin (SessionStart + PreToolUse) to ~/.gemini/config/plugins/agent-gate/
agent-gate install opencode  # installs plugin (session.created + tool.execute.before) to ~/.config/opencode/plugins/agent-gate.ts
```

- **Mid-session tamper protection:** `PreToolUse` (Claude Code & Antigravity via `agent-gate hook <claude|agy>`) and `tool.execute.before` (OpenCode via `agent-gate check --quiet`) re-verify config hashes before every tool call — silently on pass, blocking immediately if an agent config file is modified, added, or removed mid-session (e.g., via `git pull` or a write tool).
- Ready-to-use plugin bundles are also shipped in `plugins/claude-code/`, `plugins/antigravity/`, and `plugins/opencode/`.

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
