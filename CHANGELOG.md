# Changelog

Each entry says who notices: **host** (a program embedding the core, see `docs/EMBEDDING.md`), **plugin** (an interactive Claude Code user, see `README.md`), or both.

## 1.0.0 (2026-12-12)

First public release. The Claude Code plugin and the core package (`cc-fuzzer-core`) are both 1.0.0.

- **plugin:** coverage-guided fuzzing campaigns driven by model agents: `/cc-fuzzer:campaign` plans, writes and builds the harness (fuzzing, coverage and verify binaries, plus cmplog when AFL++ is present), seeds a corpus and launches libFuzzer or AFL++. Each tick either waits or runs one specialist: gap analysis, seed generation, a custom mutator, SymCC concolic execution, a fresh semgrep/CodeQL query, or crash triage.
- **plugin:** crash verification: an artifact filter, deterministic replay on the verify build and a configurable final step. Only verified crashes become findings, and `/cc-fuzzer:report` renders disclosure-aware reports.
- **plugin:** logic-bug oracles (`invariant`, `roundtrip`, `differential`, `metamorphic`) beside the crash oracle.
- **plugin:** YOLO self-driving mode, off by default (`/cc-fuzzer:yolo on`), fenced by tick, cost (`--max-cost`, default $10), no-progress and crash-storm caps.
- **plugin:** a three-tier static review (`/cc-fuzzer:fuzz-review`): a deterministic prescan with bundled semgrep rules, a Sonnet review and an Opus cross-file pass.
- **plugin:** hooks that refuse writes into `fuzz/findings/` other than through the promote path, refuse running a crash against the wrong build, and record each subagent's token usage in a spend ledger.
- **plugin:** a Nix flake that pins the toolchain (`nix run github:cloudripper/cc-fuzzer#init`); host tools also work.
- **plugin:** ctxctl is optional and off by default; set `CC_FUZZER_CTXCTL=1` to have the SessionStart hook check it.
- **host:** `cc_fuzzer_core`, stdlib only, Python 3.10+: crash triage (`crs.triage`: replay, minimization, verification, submission policy), patch validation (`crs.check_patch`), campaign state (schema v13), model routing by tier, feature flags, and an optional cull integration (off by default). See `docs/EMBEDDING.md`.
