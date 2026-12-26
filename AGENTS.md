# taintd.dev (`agent-gate`) — Project Rules

`agent-gate` is documented publicly on **https://taintd.dev**, served from `../agent-taint/docs/`.

## Mandatory Documentation & Website Sync Rule

Whenever you add, change, rename, or remove user-facing behavior in `agent-gate` — including CLI subcommands/flags (`src/main.rs`), static scanner or skill-bundle rules (`src/scanner.rs`), guard/hook pinning (`src/guards.rs`), permission manifest syntax, `gate-pins:v1` / `gate_mode` verification, or the crate version in `Cargo.toml` — you **must** update `../agent-taint/docs/` (and `README.md`) as part of the same task / release:

1. **`../agent-taint/docs/docs.html` (especially Section 8 `agent-gate`, Section 13 `Full CLI Reference`, and Section 15):** verify every CLI example and flag matches `src/main.rs`.
2. **`../agent-taint/docs/llms-full.txt` & `../agent-taint/docs/llms.txt`:** keep the `agent-gate` section, CLI quick reference, and release version in sync with `docs.html`.
3. **`../agent-taint/docs/index.html`, `../agent-taint/docs/install.sh` (plus `../agent-taint/install.sh`), and `../agent-taint/docs/sitemap.xml`:** update version tags, `agent-gate` capability bullets, `GATE_VERSION` examples, and `<lastmod>`.
